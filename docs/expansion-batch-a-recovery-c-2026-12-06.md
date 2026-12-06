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

## OPPO recovered: official public monthly patches

`shared.expansion_oppo.py` and `collectors/oppo_security/` are independent of
all frozen batch helpers. On the domestic node, a fresh anonymous Chrome
profile reads the official page and waits for Nuxt hydration to finish. The
website's month selector updates the displayed month but can retain the
initial POST body in its cached `useFetch` options. The collector therefore
uses the page's own `$fetch` client with a fresh public `safetyKey=YYYYMM` body
and the exact `onRequest` hook from its published `Details` JavaScript. The
website's already-loaded `bspWwas.random` function generates its ordinary
anonymous headers inside the page; no signature is guessed, hand-written,
exported or persisted, and no user cookies, account profile or credentials
are imported. This is the same public monthly endpoint as the website UI.

The actual production collector node passed a read-only complete default run:
December 2026 returns confirmed success with all patch fields null, so it is
skipped as unpublished; November and October return actual matching monthly
JSON tables. These are **two monthly publications**, containing respectively
217 and 29 CVE IDs, with body lengths 3341 and 525 characters. The original
severity grouping is retained. The publisher supplies only the reporting month,
so `published_at` remains null and `extra.report_month` records 2026-11 / 2026-10.
A mismatched response month, failed response or empty non-JSON body is rejected.

Chrome and websocket-client are required only on the preferred domestic node.
One owned browser process group and disposable profile have a 180-second wall
limit; the source manifest allows 420 seconds. Each native public request has a
20-second timeout and no automatic retry. The browser and profile are cleaned
on success and failure. At least one actual published monthly table is required
before delivery/checkpoint. Eight focused OPPO tests pass; the combined mobile
recovery suite has 18 tests. No ingest, token or node profile change was made by
this subagent.

The Chinese public `/cn/notice` catalog also renders current SRC notices and
original vulnerability acknowledgements (including CVE-2026-22072 and
CVE-2026-22078). It is recorded as a future enrichment path; the present source
scope is monthly original patch tables only. The empty English catalog is not
used as evidence that OPPO has no announcements.

Read-only receipts, source-script excerpts and samples are under
`/Users/william/seclens-ops/20261206-expansion-c-mobile/`; original A-group
discovery evidence remains under
`/Users/william/seclens-ops/20261206-expansion-a/`.
