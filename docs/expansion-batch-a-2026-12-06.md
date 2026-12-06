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

## Recovery wave and remaining article access

Five additional candidates were recovered after the initial 20-source freeze:

- **1 / Tianyi Cloud:** both current rich-editor and older plain-content templates now yield all ten catalog articles with their original dates.
- **9 / Uniview:** the global official domain replaces a mainland regional redirect that pointed at a 404 page. Current `data-search` and older article templates yield six advisories with dates.
- **10 / TP-Link:** the complete fifteen-article first batch includes TP-Link's official Omada support-domain redirects. Both public article templates are supported. Publication dates are not supplied in the parsed publication metadata, so `date_unavailable` remains explicit rather than using fetch time.
- **7 / Hikvision:** a real disposable browser is required by the official JavaScript challenge. Five full article bodies were verified on the Mac, including two distinct AEM article templates. The domestic collector's existing Chrome rendered the real catalog independently. The manifest declares `requires_browser=true`, `timeout_seconds=420`, and a five-article bound; the production runner must honor that per-source timeout. Do not install browsers on the constrained JP nodes or use an existing user browser profile.
- **8 / Dahua:** JP02 anonymously returned all 31 official catalog records. The mainland route redirects to a non-working region; deploy this domestic-publisher exception overseas. Original article URLs redirected and returned HTTP 403 during separate detail probes. Approved monitoring therefore preserves official titles, CVE descriptions, dates and original article links using `official_advisory_catalog_metadata`, `detail_fetched=false`, and an explicit `detail_unavailable_reason`. No HTML application shell is treated as advisory text. Restoring full article text remains a separately registered follow-up.

**29 / DrayTek** remains blocked: article requests returned Cloudflare HTTP 403 from both the Mac and JP02. Actual browser checks with independent temporary profiles and both 12-second and 30-second virtual-time budgets remained at the verification page. No CAPTCHA was bypassed and no restricted page was substituted with guessed content.

The source implementation remains compatible with production Python 3.10.12. Import and explicit UTC+8 parsing were executed in memory on both JP01 and JP02 without writing runtime state. The regression suite rejects accidental `datetime.UTC` imports, which are not available in Python 3.10.

## Production network correction: Arista

Candidate 30 passed a ten-article full batch on the development Mac, but node validation superseded its initial readiness: JP01, JP02 and the domestic collector received HTTP 200 JavaScript `Client Challenge` shells. Both official RSS paths returned the same shell. Two real anonymous domestic browser/CDP probes did not expose a usable publication catalog within the bound, including a probe using actual advisory-link readiness rather than relying on visible CVE text. The CSV therefore marks Arista blocked and it must remain disabled on production nodes until access is restored. The successful Mac snapshots are retained as parser evidence, not as proof of production reachability.

For Hikvision, the original `--dump-dom` approach waited too long for external page resources on the domestic node. The bounded browser client now reads the actual publication DOM through loopback CDP after real CVE content appears. This recovered a full original advisory body on the domestic collector; source template validation of all five articles also passed on the Mac. This mode is lazy-loaded only for browser-configured sources and requires `websocket-client` alongside the existing browser. It cleans up its owned process group and temporary profile after every fetch.
