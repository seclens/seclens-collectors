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

## OPPO follow-up

The Mac's isolated browser was blocked while fetching the public global WASM
resource. On the domestic node, a disposable ordinary headless Chrome profile
successfully rendered the official Chinese monthly update page and its complete
device rollout list. The default December 2026 detail table currently has no
CVE rows. The public frontend identifies a signed monthly JSON request and
normal month-selection controls. Anonymous direct requests return empty bodies
or HTTP 404, and historical monthly patch content has not yet passed validation.

OPPO remains outside the ready list until an actual monthly patch publication
can be fetched. A populated device list and a month selector alone are not
reported as a verified CVE feed. No CAPTCHA is bypassed, no login state is
imported and TLS checks remain enabled.

Read-only receipts, source-script excerpts and samples are under
`/tmp/seclens-mobile-c/`; original A-group discovery evidence remains under
`/Users/william/seclens-ops/20261206-expansion-a/`.
