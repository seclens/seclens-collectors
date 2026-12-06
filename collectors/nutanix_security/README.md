# Nutanix产品安全公告

Official entry: https://www.nutanix.com/trust/security-advisories

Call `shared.expansion_batch_a.collect("nutanix_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/nutanix_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
