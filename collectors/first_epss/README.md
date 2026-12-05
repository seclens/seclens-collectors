# FIRST EPSS 漏洞利用概率

Publisher: FIRST EPSS Special Interest Group

Official channel: https://www.first.org/epss/

Primary basis: model maintainer publishing its own daily probability estimates.

Content scope: `risk_model_measurement`. Latest bounded window only; no full historical coverage. Publication dates remain original; fetching an old record does not make it recent.

All records retain publisher, primary_basis and publication_url. Reports and draft notices may contain official abstracts and document links; PDF/Word text is not extracted. EPSS is a risk-model estimate, not proof of exploitation; only current top 100 scores are collected. Amnesty retains its own feed summaries because full pages may deny access. Citizen Lab includes its own research landing pages, including abstracts of papers authored by its researchers.

No browser, challenge bypass or publisher credentials. Requests are spaced one second apart, details cached for 24h, and fingerprints committed only after complete ingest acknowledgement. Empty/malformed content and HTTP errors fail visibly. Run `python collectors/first_epss/collector.py`; runtime stays in `.state/first_epss.json`.
