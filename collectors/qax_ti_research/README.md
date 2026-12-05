# 奇安信威胁情报中心原始研究

Original publisher: QiAnXin Threat Intelligence Center

Public source: https://ti.qianxin.com/blog/

Content scope: `publisher_original_research_content_or_abstract`. Initial collection and subsequent public-index windows are bounded to 10 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/qax_ti_research/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
