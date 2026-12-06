# UCloud安全公告

Official entry: https://m.ucloud.cn/mobile/ucsafe/

Run `python collectors/ucloud_security/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("ucloud_security", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
