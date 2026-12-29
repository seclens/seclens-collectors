# CVERC 原始调查与预警报告

Original publisher: National Computer Virus Emergency Response Center

Public source: https://www.cverc.org.cn/

Content scope: `issuer_original_public_research_report`. Initial collection and subsequent public-index windows are bounded to 12 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/cverc_research/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
