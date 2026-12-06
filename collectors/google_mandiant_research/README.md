# Google Mandiant / GTIG 威胁研究

Official publisher: Google / Mandiant / GTIG

Entry: https://cloud.google.com/blog/topics/threat-intelligence

Feed: https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/

Run `python collectors/google_mandiant_research/collector.py` with node ingest credentials. Schedule: 4 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/google_mandiant_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
