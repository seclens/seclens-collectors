# Original B full-batch recovery (2026-12-06)

Parent production smoke tests discovered failures outside the initial one-article samples. Recovery keeps existing verified content selectors and publisher URL boundaries.

## Red Canary

The third configured feed entry, `https://redcanary.com/blog/threat-detection/phishing-ai-agent/`, serves a 5.6 MB legacy WordPress document containing malformed decimal character references such as `&#160BY DOMAIN`. Python HTMLParser may consume subsequent markup or raise while parsing these missing semicolons. The source-specific option `repair_missing_numeric_semicolons` repairs only numeric references without their terminating semicolon; valid references, quotes, surrounding markup and the complete verified `main` article remain intact. It does not change the XML feed or other sources.

Read-only complete configured batch on JP01 returned five original publisher articles: 16,467 / 9,677 / 5,272 / 11,996 / 11,891 characters. Red Canary's official feed redirects four entries to its Zscaler publishing destination; the stable feed IDs and complete bodies are retained. Manifest version 1.0.1.

## Orca

Official `/research/` cards expose titles and explicit publication dates. Several linked `/resources/research/` articles intermittently return 302 redirects to the identical URL. The corresponding `/resources/blog/` alias was also tested and self-redirects. An isolated Chrome profile produced no usable document for the MALFEX URL. No verified replacement permalink was found.

The source-specific `catalog_metadata_on_access_error` option keeps affected official card text with `content_scope=official_research_catalog_metadata`, `detail_fetched=false`, original article URL and `article_fetch_error`. Successful detail pages keep `original_publisher_article`. This is an explicit partial channel, not a fulltext claim. Verified card selectors supply clean titles and actual publication dates, including metadata-only records. Other sources retain strict failures; publisher-boundary validation errors never become metadata.

The collector returns the article-access ledger without modifying runtime state. Discovery revisions, checked timestamps and that ledger are committed only after complete delivery acknowledgement. Routine 24-hour refresh retries the original article; a successful body replaces metadata and removes its ledger entry after acknowledgement. Pending historical discovery is still drained before routine refresh. No articles are silently skipped.

Read-only complete configured batch on domestic collector returned three complete bodies (6,602 / 3,563 / 3,293 characters) and two explicit official catalog records (135 / 121 characters). Each has the official October publication date. The two detail URLs are recorded in `orca-article-access-followup-2026-12-06.csv`. Manifest version 1.0.1. JP01/JP02 catalog access remains network-sensitive; keep this source on the domestic network exception selected by the parent.

## Verification

- 46 original B tests pass, including missing-semicolon markup preservation, metadata scope/date/URL, retry recovery, incomplete-ack checkpoint refusal and publisher boundary errors.
- The original B and international A recovery tests combined pass: 63 tests.
- Ruff passes for the changed helper and tests using the server repository configuration.
- Read-only validation archives contain code/manifests only. No runtime profile, token, state, service configuration or ingestion was touched by this subagent.
- Private evidence: `/Users/william/seclens-ops/20261206-expansion-b/redcanary-jp01-full5-fixed.json` and `orca-domestic-full5-fixed.json`.
