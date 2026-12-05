# Wordfence 原始漏洞研究

Original publisher: Wordfence

Public source: https://www.wordfence.com/blog/feed/

Content scope: `publisher_vulnerability_research_feed`. Initial collection and subsequent public-index windows are bounded to 10 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/wordfence_research/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
