# Check Point Research 原创研究

Official publisher: Check Point Research

Entry: https://research.checkpoint.com/

Feed: https://research.checkpoint.com/feed/

Run `python collectors/checkpoint_research/collector.py` with node ingest credentials. Schedule: 4 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/checkpoint_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
