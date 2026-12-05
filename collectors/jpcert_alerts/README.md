# JPCERT Alerts Collector

Official source: https://www.jpcert.or.jp/english/

Feed: https://www.jpcert.or.jp/english/rss/jpcert-en.rdf

Full article text is required, fetched at least one second apart and cached for 24 hours. A failed detail request aborts collection.

Use the profile runner with concurrency 1 and an hourly interval. Dependencies are requests and beautifulsoup4. Set SECLENS_URL and SECLENS_TOKEN in the node EnvironmentFile. The first run imports the current feed only, not a historical crawl.

Delivery uses shared.delivery: conditional HTTP requests, content fingerprints, acknowledged batches, and atomic checkpoints in .state/jpcert_alerts.json. HTTP errors, HTML challenge pages, missing required details, and unexpected empty feeds fail visibly. Do not delete state to repair network errors.
