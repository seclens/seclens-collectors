# Cisco Talos 原创安全研究

Official publisher: Cisco Talos

Entry: https://blog.talosintelligence.com/

Feed: https://blog.talosintelligence.com/rss/

Run `python collectors/cisco_talos/collector.py` with node ingest credentials. Schedule: 4 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/cisco_talos.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
