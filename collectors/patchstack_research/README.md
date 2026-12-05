# Patchstack 原始漏洞披露与分析

Original publisher: Patchstack

Public source: https://patchstack.com/feed/1.xml

Content scope: `publisher_vulnerability_disclosure_or_analysis_feed`. Initial collection and subsequent public-index windows are bounded to 15 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/patchstack_research/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
