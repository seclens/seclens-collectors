# Trend Micro / TrendAI 安全公告

Original publisher: Trend Micro / TrendAI PSIRT

Public source: https://success.trendmicro.com/en-US/vulnerability-response/?lang=en&scid=2

Content scope: `official_security_bulletin_index_metadata`. Initial collection and subsequent public-index windows are bounded to 15 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/trendmicro_security/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
