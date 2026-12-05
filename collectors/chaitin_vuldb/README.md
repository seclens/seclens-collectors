# Chaitin VulDB Collector

Collects latest vulnerabilities from Chaitin Stack API and sends them to SecLens.

## Env
- `SECLENS_URL`
- `SECLENS_TOKEN`
- `CHAITIN_VULDB_API_URL` (optional)

## Run
```bash
pip install -r collectors/chaitin_vuldb/requirements.txt
python collectors/chaitin_vuldb/collector.py
```

Runtime optimization: `.state/chaitin_vuldb.json` retains confirmed fingerprints. Unchanged records are not resubmitted; complete accepted+duplicates acknowledgements are required. Empty or malformed API vulnerability lists fail visibly.
