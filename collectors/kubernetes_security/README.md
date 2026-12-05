# Kubernetes 官方 CVE 通告

Original publisher: Kubernetes Security Response Committee

Public source: https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json

Content scope: `official_cve_feed_content`. Initial collection and subsequent public-index windows are bounded to 15 records. This is not a complete historical mirror. Source identity, original URL, available dates and content scope are retained.

Run `python collectors/kubernetes_security/collector.py` with node ingest credentials. Confirmed record fingerprints live in `.state/`; each batch is saved only after its accepted + duplicates count matches the submitted count. Failed batches remain pending for retry. Empty unexpected pages and access challenges are failures.
