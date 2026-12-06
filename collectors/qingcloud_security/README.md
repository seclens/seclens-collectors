# 青云安全通告

Official entry: https://www.qingcloud.com/company-activities/security-notice/

Run `python collectors/qingcloud_security/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("qingcloud_security", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
