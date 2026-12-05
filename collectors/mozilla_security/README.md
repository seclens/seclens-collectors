# Mozilla Firefox / Thunderbird 安全公告

Official public channel: https://www.mozilla.org/en-US/security/advisories/

Reads the bounded latest official index and full detail pages. Fails on missing selectors, short bodies or delivery acknowledgement mismatch. Chinese pages are decoded from their HTML charset declarations.

Run `python collectors/mozilla_security/collector.py` with the node environment. All state stays in `.state/mozilla_security.json`. HTTP errors, HTML placeholders and incomplete confirmations fail without advancing delivery state.
