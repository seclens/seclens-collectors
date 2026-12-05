# CNCERT 原始预警与研究报告

Original publisher: CNCERT/CC

Public source: https://www.cert.org.cn/

Content scope: `issuer_original_public_research_report`. Initial collection and subsequent public-index windows are bounded to 8 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/cncert_research/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
