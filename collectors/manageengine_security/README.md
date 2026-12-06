# ManageEngine产品安全公告

Official entry: https://www.manageengine.com/security/advisory/

Call `shared.expansion_batch_a.collect("manageengine_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/manageengine_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
