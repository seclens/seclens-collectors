# ASD / ACSC official security policy releases

The official pages https://www.cyber.gov.au/ism/oscal and https://www.cyber.gov.au/e4eit/oscal explicitly link these ASD/ACSC GitHub mirrors for automated ingestion. The collector reads the latest ten releases from each repository and preserves complete original Markdown release notes, original `published_at`, separate `updated_at`, stable repository/release identities and source links.

Scope is **official security-standard release notes**, including ISM control changes and E4EIT release notes. This is an additional policy channel. It does not include the full OSCAL control catalog and does not claim that the blocked cyber.gov.au alerts/advisories channel has recovered. Small initial E4EIT notes are retained as the complete notes actually published, not expanded into a fabricated full document.

Prefer JP01. Two anonymous GitHub API requests per run, twice daily; no credentials, browser, API-limit retries or cross-source deduplication. A failed/partial acknowledgement never advances the durable delivery checkpoint. Read-only validation: `shared.expansion_acsc.collect(limit=2)`.
