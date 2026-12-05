# SonicWall PSIRT 安全公告

Original publisher: SonicWall PSIRT

Public source: https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml

Content scope: `official_advisory_feed_content`. Initial collection and subsequent public-index windows are bounded to 15 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/sonicwall_security/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
