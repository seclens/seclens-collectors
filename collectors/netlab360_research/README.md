# 360 Netlab 原创研究

Original publisher: 360 Netlab

Public source: https://blog.netlab.360.com/rss/

Content scope: `publisher_original_research_feed_content`. Initial collection and subsequent public-index windows are bounded to 5 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/netlab360_research/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
