# Apache Solr 安全公告

Original publisher: Apache Solr Project

Public source: https://solr.apache.org/security-news.html

Content scope: `official_vulnerability_section`. Initial collection and subsequent public-index windows are bounded to 15 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/apache_solr_security/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
