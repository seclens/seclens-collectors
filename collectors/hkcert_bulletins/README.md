# HKCERT安全公告

Official entry: https://www.hkcert.org/security-bulletin

Run `python collectors/hkcert_bulletins/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("hkcert_bulletins", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
