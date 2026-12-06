# Sophos X-Ops 安全研究

Official publisher: Sophos / X-Ops

Entry: https://www.sophos.com/en-us/blog

Feed: https://www.sophos.com/en-us/blog/feed

Run `python collectors/sophos_research/collector.py` with node ingest credentials. Schedule: 6 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/sophos_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
