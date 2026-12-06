# 百度智能云高危漏洞预警

Official entry: https://cloud.baidu.com/doc/SVW/s/7jwvybqty

Run `python collectors/baidu_cloud_security/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("baidu_cloud_security", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
