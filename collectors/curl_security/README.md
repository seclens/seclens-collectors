# curl / libcurl 安全公告

Official channel: https://curl.se/docs/security.html

Downloads the complete small vendor-maintained OSV-format catalog, including affected and fixed versions. Updates are fingerprinted.

Run `python collectors/curl_security/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/curl_security.json`, never committed.
