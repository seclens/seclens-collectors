"""Anonymous signing client for CNNVD web APIs.

CNNVD's public SPA signs every non-exempt API request before sending it:

1. ``X-Appid`` is a public constant shipped in the frontend bundle.
2. ``X-Timestamp`` is epoch milliseconds and ``X-Nonce`` is 32 random
   ``[A-Za-z0-9]`` characters.
3. ``signStr`` is ``METHOD + /cnnvdweb<path> + timestamp + nonce``.
   GET requests additionally append ``?`` plus the sorted, URL-encoded query.
4. ``POST /cnnvdweb/tourist/sign`` with ``{"signStr": ...}`` returns the
   value used as ``X-Sign``.
5. The real request carries the same ``X-Appid``/``X-Timestamp``/``X-Nonce``
   headers plus ``X-Sign``.

This is the same anonymous handshake the public site performs in a browser.
It is not a captcha bypass and does not require an account. Business code 200
is the only success condition; every other code is surfaced as
``CNNVDAPIError`` so callers never mistake a rejected request for an empty
page.
"""

from __future__ import annotations

import logging
import math
import random
import secrets
import string
import time
from typing import Any

import requests

BASE_URL = "https://www.cnnvd.org.cn"
API_PREFIX = "/cnnvdweb"
TOURIST_SIGN_PATH = f"{API_PREFIX}/tourist/sign"
APP_ID = "6i8417579268034679HXvp0Kb6r1C2A9"
PV_CODE_COOKIE = "pv_code"
DEFAULT_TIMEOUT = 30

logger = logging.getLogger(__name__)


class CNNVDAPIError(RuntimeError):
    """Raised when CNNVD returns a non-success business code."""

    def __init__(self, code: Any, message: str, path: str = "") -> None:
        self.code = code
        self.message = message
        self.path = path
        target = path or "request"
        super().__init__(f"CNNVD API rejected {target}: code={code}; {message}")


def generate_nonce() -> str:
    """Return a 32-character nonce in the format the CNNVD SPA generates."""
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choices(alphabet, k=32))


def generate_pv_code() -> str:
    """Return a 32-character hex visitor id for the ``pv_code`` cookie.

    The list endpoints (``searchVul``) reject requests without this cookie.
    The public site sets it on first visit; any 32-hex value is accepted.
    """
    return secrets.token_hex(16)


def build_sign_string(
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    params: dict[str, Any] | None = None,
) -> str:
    """Build the string the tourist-sign endpoint signs.

    ``path`` must include the ``/cnnvdweb`` prefix, matching the browser
    interceptor. Query parameters participate only for GET requests.
    """
    method = method.upper()
    sign_string = method + path
    if method == "GET" and params:
        pairs = []
        for key in sorted(params):
            value = params[key]
            if value is None:
                continue
            pairs.append(f"{key}={value}")
        if pairs:
            sign_string += "?" + "&".join(pairs)
    return sign_string + timestamp + nonce


class CNNVDSigner:
    """Sign and send anonymous requests to CNNVD web APIs."""

    def __init__(
        self,
        session: requests.Session | None = None,
        *,
        base_url: str = BASE_URL,
        app_id: str = APP_ID,
        timeout: int = DEFAULT_TIMEOUT,
        max_sign_retries: int = 1,
        min_request_interval: float = 0,
    ) -> None:
        self.session = session or requests.Session()
        self.base_url = base_url.rstrip("/")
        self.app_id = app_id
        self.timeout = timeout
        self.max_sign_retries = max_sign_retries
        if not math.isfinite(min_request_interval) or min_request_interval < 0:
            raise ValueError("min_request_interval must be finite and non-negative")
        self.min_request_interval = min_request_interval
        self._last_request_started: float | None = None

    def _wait_for_request(self) -> None:
        """Space signed operations; keep each signature and target adjacent."""
        if self._last_request_started is not None:
            remaining = self.min_request_interval - (time.monotonic() - self._last_request_started)
            if remaining > 0:
                time.sleep(remaining)
        self._last_request_started = time.monotonic()

    def _signature_headers(
        self, method: str, path: str, params: dict[str, Any] | None
    ) -> dict[str, str]:
        timestamp = str(int(time.time() * 1000))
        nonce = generate_nonce()
        sign_string = build_sign_string(method, path, timestamp, nonce, params)
        response = self.session.post(
            self.base_url + TOURIST_SIGN_PATH,
            json={"signStr": sign_string},
            headers={
                "Content-Type": "application/json;charset=UTF-8",
                "X-Appid": self.app_id,
                "X-Timestamp": timestamp,
                "X-Nonce": nonce,
            },
            timeout=self.timeout,
        )
        response.raise_for_status()
        try:
            body = response.json()
        except ValueError as exc:
            raise CNNVDAPIError(
                -1, "tourist/sign returned non-JSON response", TOURIST_SIGN_PATH
            ) from exc
        if body.get("code") != 200 or not body.get("data"):
            raise CNNVDAPIError(
                body.get("code"),
                body.get("message") or body.get("msg") or "tourist/sign failed",
                TOURIST_SIGN_PATH,
            )
        return {
            "X-Appid": self.app_id,
            "X-Timestamp": timestamp,
            "X-Nonce": nonce,
            "X-Sign": str(body["data"]),
        }

    def _post(
        self,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        form_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        request_headers: dict[str, str] = {}
        if json_body is not None:
            request_headers["Content-Type"] = "application/json;charset=UTF-8"
        elif form_body is not None:
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"

        attempts = self.max_sign_retries + 1
        last_error: CNNVDAPIError | None = None
        for attempt in range(attempts):
            self._wait_for_request()
            signature = self._signature_headers("POST", path, None)
            headers = {**request_headers, **signature}
            response = self.session.post(
                self.base_url + path,
                json=json_body,
                data=form_body,
                headers=headers,
                timeout=self.timeout,
            )
            response.raise_for_status()
            try:
                body = response.json()
            except ValueError as exc:
                raise CNNVDAPIError(-1, "non-JSON response body", path) from exc

            if body.get("code") == 200:
                return body

            last_error = CNNVDAPIError(
                body.get("code"),
                body.get("message") or body.get("msg") or "request failed",
                path,
            )
            if body.get("code") != 5111 or attempt == attempts - 1:
                raise last_error
            logger.warning(
                "CNNVD signature rejected for %s (attempt %d/%d); re-signing",
                path,
                attempt + 1,
                attempts,
            )
        raise last_error or CNNVDAPIError(-1, "request failed", path)

    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """POST a JSON payload with a fresh signature."""
        return self._post(path, json_body=payload)

    def post_form(self, path: str, fields: dict[str, Any]) -> dict[str, Any]:
        """POST a URL-encoded form with a fresh signature."""
        return self._post(path, form_body=fields)


__all__ = [
    "API_PREFIX",
    "APP_ID",
    "BASE_URL",
    "CNNVDAPIError",
    "CNNVDSigner",
    "PV_CODE_COOKIE",
    "TOURIST_SIGN_PATH",
    "build_sign_string",
    "generate_nonce",
    "generate_pv_code",
]
