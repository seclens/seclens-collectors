# OPPO 官方手机安全补丁公告

Official page: https://security.oppo.com/cn/mend

Requires installed Google Chrome and websocket-client on the domestic collector.
One fresh temporary profile reads the current and two preceding months using the page's own `$fetch` and exact published `onRequest` hook. This avoids the public UI's cached initial-month POST body. Its native JavaScript generates ordinary anonymous headers inside the page; no signature is guessed or persisted, no account profile is imported, and TLS checks stay enabled.

Published months retain their exact original CVE grouping and reporting month. The website supplies no day of publication, so `published_at` remains null. Empty months do not count as publications; at least one real month is required. Browser process group and temporary profile are cleaned on success and failure.

Read-only: `shared.expansion_oppo.collect(limit=2)`. Runtime per-source timeout is 420 seconds; browser wall limit is 180 seconds; each native request times out after 20 seconds.
