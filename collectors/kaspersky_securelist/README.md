# Kaspersky Securelist 原创研究

Official publisher: Kaspersky / Securelist

Entry: https://securelist.com/

Feed: https://securelist.com/feed/

Run `python collectors/kaspersky_securelist/collector.py` with node ingest credentials. Schedule: 6 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/kaspersky_securelist.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
