# Elastic 安全公告

Official channel: https://discuss.elastic.co/c/announcements/security-announcements/31

Bootstrap takes the latest bounded feed entries; feed body is retained and explicitly labeled feed_summary. Jenkins requires cached full article text. Older feed history is not a full archive.

Run `python collectors/elastic_security/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/elastic_security.json`, never committed.
