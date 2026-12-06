# Zscaler产品安全公告

Official entry: https://www.zscaler.com/security-advisories

Call `shared.expansion_batch_a.collect("zscaler_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/zscaler_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
