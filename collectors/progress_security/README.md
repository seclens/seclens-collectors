# Progress产品安全公告

Official entry: https://community.progress.com/

Call `shared.expansion_batch_a.collect("progress_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/progress_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
