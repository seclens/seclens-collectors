# Proofpoint Threat Insight 原创研究

Official publisher: Proofpoint Threat Research Team

Entry: https://www.proofpoint.com/us/blog/threat-insight

Public HTML index: https://www.proofpoint.com/us/blog/threat-insight

No verified official RSS is required. The collector follows publisher article links and uses the visible editorial publication date.

Run `python collectors/proofpoint_research/collector.py` with node ingest credentials. Schedule: 6 hours, at most 15 pending publications per run; older pending entries drain across runs. No cross-publisher CVE deduplication. Content scope, first-party hosts and editorial filters are explicit in the manifest. HTTP validators activate only after the feed backlog is acknowledged. Checkpoints in `.state/proofpoint_research.json` advance after complete accepted + duplicates acknowledgement. See `docs/vendor-security-expansion-2026-12-06.md`.
