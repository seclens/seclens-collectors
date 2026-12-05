# 英国 NCSC 原始报告

Publisher: UK National Cyber Security Centre

Official channel: https://www.ncsc.gov.uk/section/keep-up-to-date/reports

Primary basis: issuing agency of the report or joint report.

Content scope: `issuer_report_feed_abstract`. Latest bounded window only; no full historical coverage. Publication dates remain original; fetching an old record does not make it recent.

All records retain publisher, primary_basis and publication_url. Reports and draft notices may contain official abstracts and document links; PDF/Word text is not extracted. EPSS is a risk-model estimate, not proof of exploitation; only current top 100 scores are collected. Amnesty retains its own feed summaries because full pages may deny access. Citizen Lab includes its own research landing pages, including abstracts of papers authored by its researchers.

No browser, challenge bypass or publisher credentials. Requests are spaced one second apart, details cached for 24h, and fingerprints committed only after complete ingest acknowledgement. Empty/malformed content and HTTP errors fail visibly. Run `python collectors/ncsc_reports/collector.py`; runtime stays in `.state/ncsc_reports.json`.
