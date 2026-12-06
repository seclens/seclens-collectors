# 腾讯科恩实验室原创研究

Official entry: https://keenlab.tencent.com/

Run `python collectors/tencent_keen_research/collector.py` with the runner-provided ingest environment.
To verify without ingestion, call `shared.expansion_batch_a.collect("tencent_keen_research", limit=2)`.

Publisher request rate is bounded to one per second; failed or incomplete ingestion never advances acknowledgement fingerprints. Publication dates are taken from publisher metadata and are never replaced with collection time.
