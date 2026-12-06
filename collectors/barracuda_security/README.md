# Barracuda产品安全公告

Official entry: https://trust.barracuda.com/security

Call `shared.expansion_batch_a.collect("barracuda_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/barracuda_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
