# International source recovery: candidates 20, 21, 23, 28, 31, 32, 33, 37

All eight transferred candidates have runnable collector bundles and read-only
live samples. `expansion-batch-a-recovery-b-2026-12-06.csv` accounts for each
candidate; `expansion-batch-a-recovery-b-ready-2026-12-06.json` is the explicit
allocation input. Ready means implementation and sample validation, not production
ingestion. Deployment receipts and scoped token changes belong to the coordinator.

## Public discovery and evidence

| Candidate | Source | Verified discovery and content |
| --- | --- | --- |
| 20 | Nutanix | Anonymous `/api/v1/pages/securityAdvisories` returns 67 advisories. The newest public PDF yields 5,583 text characters, dated 2026-12-05. No login, guest cookie transfer or browser is required. |
| 21 | Veeam | The public KB RSS exposes recent updated KBs. Explicit security-title filtering now includes “Security Fixes”, and KB4962 yields 3,839 characters. The current feed contains only the 20 latest KB updates; it is not a full historical security catalog. |
| 23 | Barracuda | Public catalog links without `.html` can fail while the vendor's AEM `.html` documents work. Three real samples recovered full original articles. The gateway/alias handling below preserves unresolved records explicitly. |
| 28 | D-Link | The original US supportannouncement SAP directory exposes current advisories. The SAP10526 body is 7,101 characters. Its `Published on` label, not unrelated historical vulnerability dates, yields 2026-11-21 04:20 GMT. |
| 31 | Ubiquiti | The public `community.svc.ui.com/api/v1/feed/threads` security tag yields 45 published security bulletins. A minimal anonymous read-only GraphQL query retrieves bulletin073's full 4,348-character advisory. No comment, view-registration mutation or login query is performed by the collector. |
| 32 | Progress | The vendor's public Salesforce sitemap identifies 39 product security bulletins. Anonymous Chrome rendering on the domestic node yields 4,883 original article characters including affected/fixed-version tables. Plain HTTP and premature DOM reads only show loading placeholders and are rejected. |
| 33 | ManageEngine | The website's public advisory API requires the same explicit `criteria` parameter as its frontend. Bounded pagination retrieves 326 official records; the latest sampled record is dated 2026-12-04 and includes summary, product, version, fix and references. Scope is `official_advisory_database_record`, not a claim to have fetched the linked external article. |
| 37 | Netskope | The official resources sitemap identifies 28 NSKPSA advisories. JP01 retrieves 3,949 characters of original advisory text, while the Mac path returned403. The advisory's visible “First Published” date overrides its later CMS publication timestamp. |

The API and sitemap channels use `shared/expansion_batch_a_international_api.py`.
The three initial HTML/RSS recoveries use
`shared/expansion_batch_a_international.py`, reusing the frozen batch-A helpers.
The original batch-A CSV and original batch-B helper were not modified.

## Barracuda partial article recovery

Try the official catalog URL, then its public `.html` alias. HTTP502/503 receives
at most two retries per URL (1-second and 2-second delays). If both URLs remain
HTTP404/502/503, emit only the official catalog title, date and original URL with
`content_scope=official_advisory_catalog_metadata`, `detail_fetched=false` and a
specific `article_fetch_error`. HTTP403, malformed articles and challenge pages
remain failures rather than successful article content.

The runtime `article_access_issues` ledger is persisted after complete ingest
acknowledgement, and the next run retries the article. If original text recovers,
the stable catalog identity is updated with that text. Known URL/egress examples
are listed in `barracuda-article-access-followup-2026-12-06.csv`.

## Allocation and runtime

Seven recovered sources are lightweight overseas assignments. Progress is an
overseas publisher with a **domestic browser-resource exception**: use the existing
domestic Chrome installation and concurrency1. Its separate
`shared/expansion_progress_browser.py` starts Chrome in a disposable profile with
DevTools bound to loopback. It waits for the actual public article body, up to45
seconds, and restricts article text to100,000 characters and diagnostics to1MB.
It closes the local socket and process group in all exit paths. No user Chrome
profile, persistent cookies, WebDriver or new browser installation is used.

Progress declares `websocket-client>=1.6,<2`, already present in the domestic
runtime. Nutanix declares `pypdf>=5,<7`. Other recovered sources require requests
and BeautifulSoup only. Source wrappers use the standard `SECLENS_URL` and a
separately scoped `SECLENS_TOKEN` at deployment time; read-only probes used neither.

The new API helper bounds response size and redirects through the existing
publisher client. Metadata revisions omit Ubiquiti view counters, preserve vendor
publication IDs, and advance only after accepted+duplicates acknowledgement.
Pending histories drain in small batches; known records are refreshed daily.
No cross-publisher or cross-product CVE suppression is performed.

## Validation

- 17 isolated recovery tests pass: six HTML/RSS/alias tests and eleven API,
  date-precedence, same-CVE, pagination, public-release and checkpoint tests.
- Targeted Ruff checks pass using the main system's pyproject configuration.
- Genuine samples for all eight are outside Git in
  `/Users/william/seclens-ops/20261206-expansion-a-recovery-b/`.
- Netskope's sample was fetched on JP01; Progress's Chrome sample was fetched on
  the domestic node. Neither operation ingested data or changed production state.
- Temporary code-only probe directories under `/tmp/seclens-expansion-a-api-validation`
  on JP01/domestic contain no credentials or state. No Caddy/nginx/tflink settings
  were changed by these probes.
