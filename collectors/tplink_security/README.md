# TP-Link产品安全公告

Official entry: https://www.tp-link.com/us/product-security/

Call `shared.expansion_batch_a.collect("tplink_security", limit=2)` to validate without ingestion. The normal entrypoint is `python collectors/tplink_security/collector.py`.

Public fetches are bounded and rate limited. Failed ingestion does not advance acknowledgement fingerprints.
