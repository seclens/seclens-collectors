# Candidate expansion batch A — 2026-12-06

This batch tracks candidate IDs 1–38. The CSV is authoritative for per-candidate readiness. `ready` means the complete configured first batch was fetched anonymously on the development Mac with original URLs and real publisher body/API content, and adapter regression checks passed. It does not mean production ingress or node rollout has happened. Root coordination owns production schema checks, node-specific connectivity, scoped authorization, acknowledged ingestion, and scheduler activation.

## Public source behavior

- HTML catalogs are restricted by publisher host allowlists, source-specific link patterns and article selectors. Empty catalogs, bot challenge pages and missing article bodies are errors.
- Baidu maintains multiple advisories inside one official document; each heading/fragment retains an independent identity. The same CVE in multiple announcements is retained.
- NetApp has migrated to a React frontend. Its public `/adv_api/advisory/` endpoint supplies complete advisory records and is explicitly ordered by `published_date`; the unbounded 59 MB RSS is not used by the collector.
- QNAP's official public catalog API includes the advisory text. Those entries are labeled `official_security_advisory_api`, rather than pretending HTML article retrieval occurred.
- HONOR's official inline literal catalog is parsed as data, never evaluated as code. Public `/global/security/.../` paths are used instead of internal `/content/honor/...` paths.
- Zscaler and ConnectWise supply official RSS; publication ordering is preserved or explicitly sorted from publisher dates.
- The original Synology UTC+8 timestamps are normalized to UTC. Missing publisher dates remain null with `extra.date_unavailable=true`; collection time is never used as publication time. TWCERT TVN currently has no publication date in the fetched directory/detail fields.
- Browser probes use new disposable profiles and do not read the user's browser cookies/profile. Hikvision's catalog was actually readable using Chrome on the domestic collector. Browser-dependent candidates remain blocked until article and runtime validation is complete. DrayTek still returned a Cloudflare challenge in real browser testing.

## Validation evidence

`tests/test_expansion_batch_a.py` tests calendar parsing, explicit timezone offsets, separate same-CVE notices, rejection of empty/challenge catalogs and off-publisher links, Baidu section isolation, HONOR path/comment handling, QNAP API success validation, TP-Link literal catalog parsing and acknowledgement failure handling. Private operational evidence under `/Users/william/seclens-ops/20261206-expansion-a` includes HTTP results, browser HTML, public source snapshots and full-batch payload samples. These are research snapshots, not production checkpoints.

No production credentials, profiles, cursor files or runtime state have been copied into this repository. No source was ingested by this workstream.
