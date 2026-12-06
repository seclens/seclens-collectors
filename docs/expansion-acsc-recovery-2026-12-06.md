# ASD / ACSC additional official policy publication channel

The original candidate 71 **alerts and advisories remains blocked**. This
follow-up adds an actual first-party policy/security-standard publication
channel; it does not classify policy releases as recovered vulnerability alerts.

## Official ownership and alternative route

The Australian Government's official
[ISM OSCAL page](https://www.cyber.gov.au/ism/oscal) directly links
[AustralianCyberSecurityCentre/ism-oscal](https://github.com/AustralianCyberSecurityCentre/ism-oscal)
as a GitHub mirror for improved automated ingestion. The official
[E4EIT OSCAL page](https://www.cyber.gov.au/e4eit/oscal) similarly links
[AustralianCyberSecurityCentre/e4eit-oscal](https://github.com/AustralianCyberSecurityCentre/e4eit-oscal).
Both repository READMEs link back to their authoritative government publication
page. These are institution-operated original document/release mirrors, rather
than third-party reposts.

JP01 returned HTTP 200 for both Atom feeds, both official mirror READMEs and
both release APIs. Atom exposes only a release's updated timestamp, which may
differ from its publication time. The implementation therefore uses the public
GitHub release API and retains `published_at` separately from `updated_at`.
It preserves the full original Markdown release note text, including security
control changes. It does not claim to ingest the full OSCAL control catalog.

## Actual module validation on JP01

A read-only run of the delivered `shared.expansion_acsc.collect()` module,
using its manifest projection in an isolated stdin process, returned **11
publications**: ten ISM release notes and one E4EIT release note.

- E4EIT v2026.10.15: published 2026-10-15T00:46:37Z; 120 original characters.
  This short original release note states its assessment evidence guide and
  OSCAL version. It is preserved honestly as release notes.
- ISM v2026.09.4: published 2026-09-03T23:39:10Z; 19,468 original characters.
  Its later updated time is 2026-09-03T23:51:36Z and is not substituted for
  publication time.
- ISM v2026.06.18: published 2026-06-18T09:23:52Z; 10,441 original characters.

Two public GitHub API calls per scheduled run (every 12 hours); no publisher
login, browser, credentials, signature or API-rate-limit bypass. No cross-source
CVE deduplication. Repository and release IDs identify distinct records; complete
ingest acknowledgement is required before durable delivery checkpoint. Seven
fixture tests and Ruff pass. No ingest, token changes or deployment was performed
by this subagent.

## Remaining alert access evidence

No repeated probes of the already-failed original homepage/list/RSS were
needed. New JP02 requests to ASD's separate `www.asd.gov.au/cybersecurity`,
`/news`, `/news/rss.xml`, cyber.gov.au's newer `/rss/advisories`,
`/access-publications-and-alerts` and bare-host `/rss/alerts` also reached read
timeouts. ASD's own cyber security page confirms its technical advice is
published on cyber.gov.au, rather than exposing a separate advisory mirror.
The official signup page provides an email subscription form protected by
reCAPTCHA; no signup, authentication or CAPTCHA bypass was attempted. No
institution-operated public alert mirror or public newsletter archive was
identified in this bounded follow-up.

Persistent read-only receipts and complete actual module samples are in
`/Users/william/seclens-ops/20261206-expansion-acsc-recovery/`.
