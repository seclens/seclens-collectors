# FortiGuard Labs 威胁研究

Official publisher: Fortinet / FortiGuard Labs

Entry: https://www.fortinet.com/blog/threat-research

Feed: https://feeds.fortinet.com/fortinet/blog/threat-research

Run `python collectors/fortiguard_research/collector.py` with node ingest credentials. Schedule: 6 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/fortiguard_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
