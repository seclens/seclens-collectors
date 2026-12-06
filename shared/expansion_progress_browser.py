"""Bounded guest Chrome rendering for Progress's asynchronous public articles.

Chrome DevTools is bound to loopback in an isolated disposable profile. No
WebDriver installation, user cookies or authenticated browser sessions are used.
"""

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from contextlib import suppress
from pathlib import Path

import requests

from shared.expansion_batch_b import publisher_url

EXPRESSION = """(() => {
 const n = document.querySelector('article.content');
 if (!n || n.innerText.trim().length < 100) return null;
 const content = n.innerText;
 if (content.length > 100000) throw new Error('Public article exceeds 100000 chars');
 return {url:location.href,title:document.title,content,
         summary:(document.querySelector('article.summary')?.innerText || '').slice(0,10000)};
})()"""


def read_public_article(url, hosts):
    import websocket

    url = publisher_url(url, hosts)
    binary = shutil.which("google-chrome") or shutil.which("chromium")
    mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    binary = binary or (mac if Path(mac).exists() else None)
    if not binary:
        raise RuntimeError("Progress guest articles require existing Chrome")
    with tempfile.TemporaryDirectory(prefix="seclens-progress-browser-") as temp:
        profile, errors = Path(temp) / "profile", Path(temp) / "stderr.log"
        command = [
            binary,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            "--renderer-process-limit=2",
            "--blink-settings=imagesEnabled=false",
            "--disk-cache-size=1048576",
            "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1",
            "--user-data-dir=" + str(profile),
            "about:blank",
        ]
        with errors.open("wb") as stderr:
            process = subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=stderr,
                start_new_session=True,
            )
            deadline, socket, counter = time.monotonic() + 45, None, 0

            def check():
                if process.poll() is not None:
                    raise RuntimeError("Isolated Chrome exited unexpectedly")
                if time.monotonic() > deadline:
                    raise TimeoutError("Progress guest rendering exceeded 45 seconds")
                if errors.stat().st_size > 1_000_000:
                    raise ValueError("Browser diagnostics exceed size limit")

            def call(method, params):
                nonlocal counter
                counter += 1
                socket.send(
                    json.dumps({"id": counter, "method": method, "params": params})
                )
                for _ in range(2000):
                    check()
                    message = json.loads(socket.recv())
                    if message.get("id") == counter:
                        if message.get("error"):
                            raise ValueError("Public browser command failed")
                        return message.get("result", {})
                raise ValueError("Browser response event bound exceeded")

            try:
                active = profile / "DevToolsActivePort"
                while not active.exists():
                    check()
                    time.sleep(0.1)
                port = int(active.read_text().splitlines()[0])
                pages = requests.get(
                    f"http://127.0.0.1:{port}/json/list", timeout=3
                ).json()
                target = next(
                    (page for page in pages if page.get("type") == "page"), None
                )
                if not target:
                    raise ValueError("Isolated public browser has no page target")
                socket = websocket.create_connection(
                    target["webSocketDebuggerUrl"], timeout=5, suppress_origin=True
                )
                call("Page.navigate", {"url": url})
                while True:
                    check()
                    response = call(
                        "Runtime.evaluate",
                        {"expression": EXPRESSION, "returnByValue": True},
                    )
                    if response.get("exceptionDetails"):
                        raise ValueError(
                            "Public article rendering failed or exceeded text limit"
                        )
                    value = response.get("result", {}).get("value")
                    if value:
                        value["url"] = publisher_url(value["url"], hosts)
                        return value
                    time.sleep(0.5)
            finally:
                if socket:
                    socket.close()
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
