# ABB / B&R public security advisories

Read the official PSIRT ROLIE/CSAF feed and its public JSON advisories. Legacy
search.abb.com PDF links can lead to authentication; this adapter follows only
public documents on psirt.abb.com and does not attempt login.

At most five changed documents are submitted per run. Remaining feed entries
drain over subsequent runs. Entry revisions and delivery fingerprints advance
only after complete ingest acknowledgement. Publication time comes from CSAF's
initial release date, while subsequent revision time is preserved separately.

`SECLENS_URL` and `SECLENS_TOKEN` are provided by the node's private `.env`.
