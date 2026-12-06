# Netskope产品安全公告

Official entry: https://www.netskope.com/company/security-compliance-and-assurance/security-advisories-and-disclosures

Call `shared.expansion_batch_a.collect("netskope_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/netskope_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
