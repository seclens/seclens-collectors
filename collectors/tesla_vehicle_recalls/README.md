# Tesla 美国车辆安全召回

Official channel: https://www.nhtsa.gov/recalls

US NHTSA safety recalls for Model S (2012+), X (2016+), 3 (2017+), Y (2020+), Cybertruck (2024+) through next model year. Roadster, Semi and China-only campaigns are not covered. Physical safety and OTA recalls are NOT automatically cybersecurity vulnerabilities. No VIN or personal information is queried. One request/second, once daily, deduplicated by campaign. Entire query round must succeed before ingest.

Run `python collectors/tesla_vehicle_recalls/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/tesla_vehicle_recalls.json`, never committed.
