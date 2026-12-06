# Splunk 产品安全公告

Official publisher: Splunk

Entry: https://advisory.splunk.com/

Feed: https://advisory.splunk.com/feed.xml

Run `python collectors/splunk_advisories/collector.py` with node ingest credentials. Schedule: 2 hours, at most 25 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/splunk_advisories.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
