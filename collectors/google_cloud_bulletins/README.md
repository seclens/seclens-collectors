# Google Cloud 安全公告

Official channel: https://cloud.google.com/

Bootstrap takes the latest bounded feed entries; feed body is retained and explicitly labeled feed_summary. Jenkins requires cached full article text. Older feed history is not a full archive.

Run `python collectors/google_cloud_bulletins/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/google_cloud_bulletins.json`, never committed.
