# Siemens 工业产品安全公告

Official public channel: https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json

Official ProductCERT ROLIE feed and full CSAF 2.0 JSON documents, latest 20 by update time. Includes affected products, CVEs, scores, remediations and revision tracking. Cached for 24 hours.

Run `python collectors/siemens_security/collector.py` with the node environment. All state stays in `.state/siemens_security.json`. HTTP errors, HTML placeholders and incomplete confirmations fail without advancing delivery state.
