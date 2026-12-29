# CVERC 流行计算机病毒月报

Original publisher: National Computer Virus Emergency Response Center

Public source: https://www.cverc.org.cn/ (year index: `/content/bingdudongtai.htm` → `/content/bddtYYYY.htm`)

Content scope: `issuer_monthly_popular_virus_trend_report`. One issue per month
(`/yubao/yubao_YYYYMM.htm`, 「YYYY年M月流行计算机病毒列表及趋势研判」). Only the newest
year page is read; at most `max_entries` (3) issues are collected, newest first —
2022–2025 have no year page and are not backfilled.

Fields: external id `yubao_YYYYMM`; title from `h2.subject`; body from `#text`
(title and date lines stripped); `published_at` parsed from the body line
「发布时间：YYYY-M-D」 (the site has no `<time>`/meta date); the appendix
`/yubao/cverc_viruslist_YYYYMM.txt` (plain MD5 sample list) is hashed into
`attributes.appendix_url` / `appendix_format` / `appendix_md5_count` rather than
copied into the body.

Commented-out list entries in the site's HTML are ignored (html.parser does not
create elements inside comments). Run `python collectors/cverc_virus_monthly/collector.py`
with ingest credentials; confirmed fingerprints live in `.state/`.
