# Veeam产品安全公告

Official entry: https://www.veeam.com/knowledge-base.html?type=security

Call `shared.expansion_batch_a.collect("veeam_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/veeam_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
