# 金山云安全公告

Official entry: https://www.ksyun.com/cms/noticelist_p1_t3

Run `python collectors/ksyun_security/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("ksyun_security", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
