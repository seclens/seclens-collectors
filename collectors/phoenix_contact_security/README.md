# Phoenix Contact 产品安全公告

Official entry: https://www.phoenixcontact.com/en-pc/service-and-support/psirt

Run `python collectors/phoenix_contact_security/collector.py` with node ingest credentials.

Requests are bounded, rate limited, and restricted to explicit official publisher hosts.
No cross-publisher CVE deduplication. Discovery revisions advance after accepted + duplicates confirmation.
Publication dates remain null when the publisher provides no reliable date.
Full HTML, PDF, CSAF or explicitly declared publisher fulltext-feed content is retained; summaries are not silently substituted.

Validation and outstanding access issues: `docs/expansion-batch-b-2026-12-06.csv`.
