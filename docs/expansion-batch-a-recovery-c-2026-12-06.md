# Mobile / communication source recovery (candidate IDs 6, 11, 12, 13)

This follow-up owns only ZTE, Xiaomi, OPPO and vivo. It uses the separate
`shared.expansion_batch_a_mobile.py` helper without modifying the frozen batch A
or batch C helpers. The four-row CSV and companion ready JSON are the integration
handover; no production ingest, token changes or deployment are performed here.

## Ready sources

- **ZTE:** the current anonymous catalog is behind
  `/zte-iccp-isupport-gateway/zte-iccp-isupport-webbasic/bulletin/summary/page`.
  The `personal` / `enterprise` categories and public application-routing
  headers come directly from the site's shipped JavaScript. These application
  identifiers are not user credentials; no user/operator identity, cookie or
  authentication header is copied or fabricated. Both catalogs return public
  records. For a row with `permissionFlag=true`, the anonymous content endpoint
  returns the original advisory article. For `permissionFlag=false`, the
  collector never requests its restricted detail; it retains only the already
  public title, publisher date, CVE, description, score and update guidance with
  scope `official_public_advisory_catalog_metadata`.
- **Xiaomi:** anonymous `/bff/security-suggestions/c` and `/c/<id>` supply a
  66-record catalog and original description, affected/fixed versions, CVSS,
  publication date and revision history. The original website's `cveId` query
  parameter actually uses its internal numeric advisory identifier; it is not
  constructed from the CVE string. The latest original publication is
  2025-03-27; a later acknowledgement revision does not replace that date.
- **vivo:** the article is `.public.container-detail`, a **div** inside `main`.
  Earlier selectors expected a differently named container. Normal verified
  HTTPS requests now return complete advisory text with `h1.main-title` and the
  explicit original release date. A browser is unnecessary for this source.

The development Mac successfully collected two actual records from each ready
source. Xiaomi and vivo catalog/detail endpoints also returned HTTP 200 and
expected content markers from the domestic production collector in read-only
probes. Prefer the domestic node for all three. The root coordinator owns final
schema, token-scope, profile and first-ingest checks.

The runtime cap is ten publications, with bounded catalog pages and publisher
local revision checkpoints. Previously unseen items drain before old entries
are rechecked. Detail rechecks detect changes not surfaced in catalog metadata;
they occur daily, or weekly for Xiaomi's low-frequency catalog. The checked time
is runtime state only and is never substituted for a publisher date.

Ten focused tests pass, including full acknowledgement before checkpoint,
same-CVE distinct identities, publication/revision date separation, restricted
ZTE details never being fetched, correct vivo markup and rejection of verification
pages. Ruff passes for the new helper and tests.

## OPPO recovered within an explicit official catalog metadata scope

The default `oppo_security` collector now reads only the Chinese
[official public notice catalog](https://security.oppo.com/cn/notice).
It preserves actual CVE notice titles, publisher dates, publisher teaser text,
and the publisher's exact original detail links (`notice_only_key` identifiers).
It does not request detail articles. `content_scope` is
`official_public_advisory_catalog_metadata` and `detail_fetched=false`.
The body explicitly describes catalog information and links to the original
article; it does not masquerade as original article text. The bounded window is
the current official first page, filtered to CVE vulnerability notices.

Two separate fresh-browser default-module runs using the production
EnvironmentFile, ubuntu UID 1000 and production working directory both passed
in 1.263 and 1.311 seconds. Each returned the same two original public notices:
CVE-2026-22072 (publisher local date 2026-08-17) and CVE-2026-22078 (2026-06-29).
Chinese publisher dates are interpreted in Asia/Shanghai and converted to UTC.
No detail URL was requested during these two runs; no monthly API was called.
The browser runs with an owned process group/disposable profile, a 90-second
wall cap, and cleanup on success/failure. The source timeout remains 420 seconds.

**Monthly patch and full-text coverage remain unresolved.** The former monthly
route sometimes returned complete November/October tables, but repeat formal
environment runs received empty HTTP 200 bodies even after 5/15-second waits.
These are failures, distinct from confirmed successful JSON with null patch
fields. A complete catalog-plus-detail experiment also failed readiness; it was
withdrawn. Neither route is part of the scheduled metadata collector. The
original [CVE-2026-22072 article](https://security.oppo.com/cn/noticeDetail?notice_only_key=20261786950432017)
was independently read once and remains a useful manual exploration link; this
is not claimed as stable full-text monitoring.

The optional monthly diagnostic preserves bounded failure semantics: raw HTTP
status checks, five-second request spacing, at most three reads only for empty
HTTP 200 with 5/15-second waits, and strict month checks. No collection failure
advances delivery state. Seventeen focused OPPO tests plus ten stable mobile
recovery tests pass, including full acknowledgement before a catalog checkpoint;
Ruff passes. No production profile, deployment or ingest was performed here.

Final private proof and complete actual metadata samples:
`/Users/william/seclens-ops/20261206-global-expansion/oppo-catalog-formal-env-readonly-results.jsonl`
and `oppo-catalog-validation-summary.json`. Earlier monthly and detail samples
remain historical evidence and are not reused as catalog runtime validation.
