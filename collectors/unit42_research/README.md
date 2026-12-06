# Palo Alto Unit 42 原创研究

Official publisher: Palo Alto / Unit 42

Entry: https://unit42.paloaltonetworks.com/

Feed: https://unit42.paloaltonetworks.com/feed/

Run `python collectors/unit42_research/collector.py` with node ingest credentials. Schedule: 2 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/unit42_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
