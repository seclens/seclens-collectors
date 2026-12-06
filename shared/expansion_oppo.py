"""OPPO official vulnerability catalog metadata and a disabled monthly follow-up.

Scheduled collection uses ordinary anonymous page navigation and never fetches
notice detail articles. The explicit monthly diagnostic uses only the site's
native client; its intermittent empty HTTP 200 responses remain unresolved.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item
from shared.vendor_research import validate_url

logger = logging.getLogger(__name__)
PAGE = "https://security.oppo.com/cn/mend"
NOTICE_PAGE = "https://security.oppo.com/cn/notice"
API_PATH = "/cn/be/cn/osrc/safety/findSecurityUpdateDetails"
GROUPS = ("critical_patch", "high_patch", "moderate_patch", "low_patch", "nsi_path")


def recent_months(count=3, now=None):
    now = now or datetime.now(timezone.utc)  # noqa: UP017 - Python 3.10 nodes
    month_index = now.year * 12 + now.month - 1
    return [
        f"{(month_index - offset) // 12:04d}{(month_index - offset) % 12 + 1:02d}"
        for offset in range(count)
    ]


def month_value(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"20\d{2}(?:0[1-9]|1[0-2])", value
    ):
        raise ValueError("Invalid OPPO reporting month")
    return value


class PublicBrowser:
    """One owned browser/process group, one disposable profile, bounded lifetime."""

    def __init__(self, *, wall_seconds=180, url=PAGE, ready_expression=None):
        self.url = validate_url(url, ["security.oppo.com"])
        self.ready_expression = ready_expression
        self.deadline = time.monotonic() + min(240, max(45, wall_seconds))
        self.process = None
        self.connection = None
        self.profile = None
        self.sequence = 0
        self.next_request_at = 0

    def __enter__(self):
        import websocket

        binary = os.environ.get("SECLENS_BROWSER_BIN") or shutil.which("google-chrome")
        if not binary:
            raise RuntimeError("OPPO's public web UI requires installed Chrome")
        self.profile = tempfile.TemporaryDirectory(prefix="seclens-oppo-public-")
        try:
            self.process = subprocess.Popen(
                [
                    binary,
                    "--headless=new",
                    "--disable-gpu",
                    "--disable-dev-shm-usage",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--renderer-process-limit=2",
                    "--window-size=1280,900",
                    "--remote-debugging-address=127.0.0.1",
                    "--remote-debugging-port=0",
                    "--user-data-dir=" + self.profile.name,
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            port_file = Path(self.profile.name) / "DevToolsActivePort"
            startup_deadline = min(self.deadline, time.monotonic() + 15)
            while not port_file.exists():
                if (
                    self.process.poll() is not None
                    or time.monotonic() >= startup_deadline
                ):
                    raise RuntimeError("Owned OPPO browser did not start")
                time.sleep(0.1)
            port = int(port_file.read_text().splitlines()[0])
            with requests.Session() as local:
                local.trust_env = False  # Only the owned loopback browser endpoint.
                response = local.get(f"http://127.0.0.1:{port}/json/list", timeout=3)
                response.raise_for_status()
                # Chrome may also create an internal Hangouts background_page.
                # Never navigate or evaluate that extension instead of the page.
                page = next(
                    target for target in response.json() if target["type"] == "page"
                )
            self.connection = websocket.create_connection(
                page["webSocketDebuggerUrl"], timeout=1, suppress_origin=True
            )
            self.call("Page.enable")
            self.call("Runtime.enable")
            self.call("Runtime.runIfWaitingForDebugger")
            self.call("Page.navigate", {"url": self.url})
            self.wait_for(
                self.ready_expression
                or "document.body && document.body.innerText.length > 200 && document.querySelectorAll('.month-grid').length === 12 && document.querySelector('#__nuxt')?.__vue_app__?.config.globalProperties.$nuxt?.isHydrating === false && typeof globalThis.$fetch?.raw === 'function' && typeof window.bspWwas?.random === 'function'",
                seconds=45,
            )
            # The page's anonymous SDK and its initial requests can still be
            # settling after hydration. Avoid an immediate extra request burst.
            self.next_request_at = time.monotonic() + 5
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *args):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self.process is not None and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)
        if self.profile is not None:
            self.profile.cleanup()
            self.profile = None

    def call(self, method, params=None):
        import websocket

        self.sequence += 1
        identity = self.sequence
        self.connection.send(
            json.dumps({"id": identity, "method": method, "params": params or {}})
        )
        while time.monotonic() < self.deadline:
            try:
                message = json.loads(self.connection.recv())
            except websocket.WebSocketTimeoutException:
                continue
            if message.get("id") != identity:
                continue
            if "error" in message:
                raise RuntimeError("Owned browser protocol request failed")
            return message.get("result", {})
        raise TimeoutError("OPPO public browser exceeded its bounded lifetime")

    def evaluate(self, expression):
        result = self.call(
            "Runtime.evaluate", {"expression": expression, "returnByValue": True}
        )
        if result.get("exceptionDetails"):
            raise RuntimeError("OPPO public page interaction failed")
        return result.get("result", {}).get("value")

    def wait_for(self, expression, *, seconds=25):
        deadline = min(self.deadline, time.monotonic() + seconds)
        while time.monotonic() < deadline:
            if self.evaluate(expression):
                return
            time.sleep(0.25)
        raise TimeoutError("OPPO public UI did not reach the expected state")

    def fetch_month(self, value):
        value = month_value(value)
        if self.next_request_at > time.monotonic():
            time.sleep(self.next_request_at - time.monotonic())
        # The shipped Nuxt UI caches its initial POST body: later month clicks
        # can change the label while still posting the initial month. Use its
        # own $fetch client with a fresh public month body and its exact native
        # onRequest hook. Headers/signatures never leave the anonymous page.
        expression = (
            "(async () => { const path="
            + json.dumps(API_PATH)
            + ", body={safetyKey:"
            + json.dumps(value)
            + ", safetyUpdateType:'phone'}; const response=await globalThis.$fetch.raw(path, {"
            "baseURL:location.origin,method:'POST',credentials:'include',body,"
            "headers:{'Content-Type':'application/json'},timeout:20000,retry:0,"
            "onRequest({request,options}) { const signed=window.bspWwas.random("
            "'POST',body,options.baseURL+request.slice(6),options.headers);"
            "options.headers={...options.headers,...signed}; }});"
            "return {status:response.status,payload:response._data}; })()"
        )
        for attempt in range(3):
            result = self.call(
                "Runtime.evaluate",
                {"expression": expression, "returnByValue": True, "awaitPromise": True},
            )
            if result.get("exceptionDetails"):
                raise RuntimeError("OPPO's ordinary public monthly client failed")
            response = result.get("result", {}).get("value")
            self.next_request_at = time.monotonic() + 5
            if not isinstance(response, dict) or response.get("status") != 200:
                raise ValueError("OPPO's public monthly client returned no JSON table")
            payload = response.get("payload")
            if isinstance(payload, str) and not payload.strip():
                # A cold anonymous client can receive a transient HTTP 200
                # with an empty body even after Nuxt hydration has finished.
                # Re-read the same public month; never count it as unpublished.
                if attempt == 2:
                    raise ValueError(
                        f"OPPO official monthly API returned empty HTTP 200 "
                        f"after 3 bounded reads for {value}"
                    )
                time.sleep((5, 15)[attempt])
                continue
            if not isinstance(payload, dict) or len(json.dumps(payload)) > 2_000_000:
                raise ValueError("OPPO's public monthly client returned no JSON table")
            return payload
        raise ValueError("OPPO's public monthly client returned no JSON table")


def normalize_month(month, payload):
    month = month_value(month)
    if (
        not isinstance(payload, dict)
        or payload.get("success") is not True
        or str(payload.get("status")) != "200"
    ):
        raise ValueError("OPPO official monthly API did not confirm success")
    row = payload.get("data")
    if row is None or row == {}:
        return None
    if (
        isinstance(row, dict)
        and not row.get("year_month")
        and not any(row.get(key) for key in GROUPS)
    ):
        # The publisher serializes an unpublished month as an object whose
        # month/title/patch fields are all null, rather than data:null.
        return None
    if not isinstance(row, dict) or str(row.get("year_month")) != month:
        actual = row.get("year_month") if isinstance(row, dict) else type(row).__name__
        raise ValueError(
            f"OPPO monthly response differs from selected month {month}: {actual}"
        )
    cves = sorted(
        set(
            re.findall(
                r"CVE-\d{4}-\d{4,}", " ".join(str(row.get(k) or "") for k in GROUPS)
            )
        )
    )
    if not cves:
        return None
    sections = [
        "OPPO 官方手机安全补丁月份：" + month[:4] + "-" + month[4:],
        "本月版本维护包含 Android 安全公告所列的补丁程序。以下为 OPPO 官网原始分级列表：",
    ]
    labels = {
        "critical_patch": "Critical",
        "high_patch": "High",
        "moderate_patch": "Moderate",
        "low_patch": "Low",
        "nsi_path": "NSI",
    }
    sections.extend(
        labels[key] + ":\n" + str(row[key]) for key in GROUPS if row.get(key)
    )
    record = item(
        "oppo_security",
        "phone:" + month,
        PAGE + "#" + month[:4] + "-" + month[4:],
        "OPPO " + month[:4] + " 年 " + str(int(month[4:])) + " 月手机安全补丁公告",
        "\n\n".join(sections),
        None,
        scope="official_monthly_security_patch_table",
        extra={
            "primary_source": True,
            "publisher": "OPPO / OSRC",
            "report_month": month[:4] + "-" + month[4:],
            "publisher_date_unavailable": True,
            "cve_ids": cves,
            "category": "phone",
            "public_ui_selection": {"year": int(month[:4]), "month": int(month[4:])},
        },
    )
    return record


def notice_catalog_items(html):
    soup = BeautifulSoup(html, "html.parser")
    records = []
    for anchor in soup.select("a.notice-item"):
        title_node = anchor.select_one(".notice-title")
        date_node = anchor.select_one(".time-text")
        if title_node is None or not re.search(
            r"CVE-\d{4}-\d{4,}", title_node.get_text()
        ):
            continue
        title = title_node.get_text(" ", strip=True)
        date = date_node.get_text(strip=True) if date_node else ""
        if not re.fullmatch(r"20\d{2}-\d{2}-\d{2}", date):
            raise ValueError("Official OPPO catalog publication date is missing")
        url = validate_url(
            urljoin(NOTICE_PAGE, anchor.get("href", "")), ["security.oppo.com"]
        )
        parts = urlsplit(url)
        identifier = parse_qs(parts.query).get("notice_only_key", [""])[0]
        if parts.path != "/cn/noticeDetail" or not re.fullmatch(
            r"\d{1,30}", identifier
        ):
            raise ValueError("Unexpected official OPPO notice detail URL")
        teaser_node = anchor.select_one(".pc-only")
        teaser = teaser_node.get_text(" ", strip=True) if teaser_node else ""
        body = "\n".join(
            [
                title,
                "官方发布日期：" + date,
                teaser,
                "公告目录信息；正文请访问原文链接：" + url,
            ]
        )
        records.append(
            item(
                "oppo_security",
                "notice:" + identifier,
                url,
                title,
                body,
                date,
                scope="official_public_advisory_catalog_metadata",
                extra={
                    "primary_source": True,
                    "publisher": "OPPO / OSRC",
                    "detail_fetched": False,
                    "official_catalog_url": NOTICE_PAGE,
                    "catalog_published_date": date,
                    "catalog_window": "current official first page",
                    "monthly_patch_channel_status": "intermittent_http200_empty_not_enabled",
                    "fulltext_channel_status": "not_restored",
                },
            )
        )
    if not records:
        raise ValueError("No original OPPO vulnerability notice metadata is visible")
    return records


def collect_notice_catalog(cfg, *, limit=None):
    ready = "document.querySelector('#__nuxt')?.__vue_app__?.config.globalProperties.$nuxt?.isHydrating === false && !!document.querySelector('a.notice-item')"
    with PublicBrowser(
        wall_seconds=min(90, cfg.get("browser_wall_seconds", 90)),
        url=NOTICE_PAGE,
        ready_expression=ready,
    ) as browser:
        records = notice_catalog_items(
            browser.evaluate("document.documentElement.outerHTML")
        )
    return {"items": records[: limit or cfg.get("max_entries", 20)], "empty_months": []}


def collect(slug="oppo_security", state=None, client=None, *, limit=None, months=None):
    if slug != "oppo_security":
        raise ValueError("This adapter only collects OPPO's public patch table")
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    validate_url(PAGE, cfg["allowed_hosts"])
    if cfg.get("adapter") == "oppo_public_notice_catalog" and months is None:
        return collect_notice_catalog(cfg, limit=limit)
    months = months or recent_months(cfg.get("max_months", 3))
    if len(months) > 6:
        raise ValueError("OPPO monthly history exceeds its per-run bound")
    records, empty = [], []
    with client or PublicBrowser(
        wall_seconds=cfg.get("browser_wall_seconds", 180)
    ) as browser:
        for month in months:
            record = normalize_month(month, browser.fetch_month(month))
            if record is None:
                empty.append(month)
            else:
                records.append(record)
            if limit and len(records) >= limit:
                break
    if not records:
        raise ValueError("No actual published OPPO patch month was verified")
    return {"items": records, "empty_months": empty}


def run(slug="oppo_security"):
    logging.basicConfig(level=logging.INFO)
    result = collect(slug)
    state = load_state(slug)
    delivery = push_incremental(slug, result["items"], state=state)
    save_state(slug, state)
    logger.info(
        "%s: publications=%s empty_months=%s delivery=%s",
        slug,
        len(result["items"]),
        result["empty_months"],
        delivery,
    )
    return delivery
