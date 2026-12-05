# prometheus 官方安全公告

Official channel: https://github.com/prometheus/prometheus/security/advisories

Public published repository advisories only; bootstrap latest 20, then updated-time overlap and pagination up to five pages. Includes full description, affected versions, patched versions, CVE/GHSA, CVSS and withdrawal status. Anonymous API budget is shared across this node; stagger six-hour schedules. Empty repositories are not included.

Run `python collectors/prometheus_security_advisories/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/prometheus_security_advisories.json`, never committed.
