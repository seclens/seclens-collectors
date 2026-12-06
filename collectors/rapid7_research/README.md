# Rapid7 原创研究与漏洞披露

Official publisher: Rapid7

Entry: https://www.rapid7.com/blog/

Feed: https://www.rapid7.com/rss.xml

Run `python collectors/rapid7_research/collector.py` with node ingest credentials. Schedule: 6 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/rapid7_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
