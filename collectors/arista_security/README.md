# Arista产品安全公告

Official entry: https://www.arista.com/en/support/advisories-notices/securityadvisory

Run `python collectors/arista_security/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("arista_security", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
