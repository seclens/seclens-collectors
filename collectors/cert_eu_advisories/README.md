# CERT-EU Advisory Collector

Official source: https://cert.europa.eu/publications/security-advisories/

Feed: https://cert.europa.eu/publications/security-advisories-rss

The feed summary is stored as body_text and explicitly marked extra.content_scope=feed_summary. Full article access is not claimed.

Use the profile runner with concurrency 1 and an hourly interval. Dependencies are requests and beautifulsoup4. Set SECLENS_URL and SECLENS_TOKEN in the node EnvironmentFile. The first run imports the current feed only, not a historical crawl.

Delivery uses shared.delivery: conditional HTTP requests, content fingerprints, acknowledged batches, and atomic checkpoints in .state/cert_eu_advisories.json. HTTP errors, HTML challenge pages, missing required details, and unexpected empty feeds fail visibly. Do not delete state to repair network errors.
