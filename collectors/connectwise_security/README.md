# ConnectWise安全公告

Official entry: https://www.connectwise.com/company/trust/security-bulletins

Run `python collectors/connectwise_security/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("connectwise_security", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
