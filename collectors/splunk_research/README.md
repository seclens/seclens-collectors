# Splunk 检测规则与分析故事

Official publisher: Splunk Threat Research

Entry: https://research.splunk.com/

Feed: https://research.splunk.com/index.xml

Run `python collectors/splunk_research/collector.py` with node ingest credentials. Schedule: 12 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/splunk_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
