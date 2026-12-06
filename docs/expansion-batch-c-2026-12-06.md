# Candidate expansion batch C: CERT, software and AI channels

This batch owns candidate IDs 71–100 from the December 6 research list. See
`expansion-batch-c-2026-12-06.csv` for one row per candidate and actual validation
status. A generated collector directory is not evidence of production enablement.

## Collection and provenance

- `shared.expansion_batch_c.collect()` performs read-only fetching, returning
  records and staged publisher revisions without changing runtime checkpoints.
- `run()` first calls the shared acknowledged ingest helper. Publisher revision
  state is persisted only after accepted + duplicates confirms the full batch.
- Identity is the publisher's advisory/article identifier, never its CVE alone.
  Different publishers, and different disclosures sharing a CVE, remain separate.
- Records retain the original publisher date and URL. Missing advisory dates
  fail collection; retrieval time is not substituted for publication time.
  CERT.br's monthly measurements explicitly retain a null publication date and
  a separate reporting month because the dataset does not publish an issue date.
- RSS/Atom content is labelled `official_publisher_feed_content`; it is not
  silently presented as a full article. Singapore fetches the article because
  the official feed contains title and URL without a usable body.
- PHP's Atom entries use enclosure links and an announcement URL in `entry/id`.
  Its adapter reads the publisher's `security` tag and fetches the announcement;
  it does not mistake a source archive URL/hash for an article URL.
- OpenSSH disclosures are separated despite the publisher's omitted HTML list
  closing tags. OpenBSD discovers the newest two release errata pages and selects
  `SECURITY FIX` entries, preserving release + erratum anchor identity.
- BACS migrated to `bacs.admin.ch`. Its public Nuxt server-rendered data carries
  dated news teasers although the first HTML view has little readable markup.
  The adapter reads this JSON reference table without evaluating JavaScript and
  explicitly labels the result `official_publisher_news_teaser`.
- Go and the five AI projects may overlap the existing OSV / GitHub aggregate
  channels. Their new sources track the maintainers' own records independently.
- Ollama's public repository advisory API is currently empty. Its latest 30
  release notes did not contain a security match, but the latest 100 contain two
  stable releases with explicit security fixes. Those original release bodies
  are collected as `official_release_security_notes`, excluding prereleases.
- CERT.br's statistics RSS stopped in 2023. The current statistics site's chart
  JavaScript directly identifies `/data/vulns/summary_stats.txt`; its monthly
  exposed-host/ASN measurements reach November 2026. Collect that current
  dataset, not the stale feed. These are measurements, not unique CVE counts or
  assertions of confirmed compromise.

## Node placement and bounded workload

All publishing endpoints in this batch are hosted overseas. Dify has Chinese
maintainers but publishes its security advisories on GitHub; route it overseas.
Prefer JP01 for the new GitHub API channels to separate its unauthenticated API
quota from JP02. The root coordinator owns final node allocation, token scopes,
profiles, first ingest, scheduling and deployment.

The normal per-run cap is 20 publications. BSI's higher-volume 250-entry feed
uses a 30-minute interval and cap of 100; CERT.br reads 12 monthly measurements
daily. Feed revisions drain in successive
runs rather than permanently selecting the first 20 entries. Go reads its small
official index then at most 20 individual OSV records per run. Requests are
bounded, rate limited and retain TLS certificate validation and publisher-host
checks. No credentials or runtime profiles belong in these files.

## Validation evidence and follow-up

Read-only live sample outputs, intermediate probes and validation receipts are
under `/tmp/seclens-batch-c/` on the development Mac. These are not runtime state
and no record has been ingested by this subtask. The CSV captures sample counts,
body sizes, dates and scopes without checking source content into documentation.

All 28 implemented sources have passed read-only collection with two actual
sample records each. CERT-In's directory and article samples were fetched via
JP02 because the development Mac's connection times out. These 56 samples are
validation evidence, not production accepted counts. Fifteen focused tests pass.

Focused tests cover acknowledgement failure/restart, backlog draining, shared
CVE identity, publisher URL boundaries, empty/private repository responses,
publication-date integrity and the short HTML OpenSSH/OpenBSD formats.

The root coordinator must separately review upstream freshness. OpenSSH's latest
published disclosure being old is a low-frequency source characteristic, not a
failed parser. The obsolete CERT.br RSS remains a publisher-side issue, but it
does not block the verified current measurement dataset described above.

ACSC and INCIBE currently time out from the Mac and both overseas nodes. CERT-In
has answered from JP01/JP02 but is intermittent; a nominal HTTP 200 RSS URL can
return an HTML script page. Do not count that response as a valid RSS feed.

An additional isolated headless Google Chrome attempt used a fresh temporary
profile for each of ACSC and INCIBE, without imported cookies, stealth options
or disabled certificate validation. It did not produce a readable DOM within
40 seconds; no task-specific browser process remained afterward. This is a
browser attempt without a usable result, not proof that either site is
permanently unreachable. The two candidates remain blocked for manual/network
follow-up; evidence is in `/tmp/seclens-batch-c/browser_probe.py` and the saved
HTTP probe receipts.
