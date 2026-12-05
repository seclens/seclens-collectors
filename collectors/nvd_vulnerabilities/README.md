# NVD CVE 漏洞与产品信息

Official channel: https://nvd.nist.gov/

Initial modified-time lookback is one hour plus five-minute overlap, NOT a full historical CVE import. Reads complete windows up to 200 CVEs, halves dense windows until complete, advances watermark only after every acknowledgement. Requests are spaced at least 6.2 seconds; no API key needed. Contains CVSS, CWE, CPE products, references and status. CPE coverage can lag publication. Duplicate CVEs across other sources remain attributable to each source.

Run `python collectors/nvd_vulnerabilities/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/nvd_vulnerabilities.json`, never committed.
