# GitLab 安全版本公告

Official channel: https://about.gitlab.com/releases/categories/releases/

Bootstrap takes the latest bounded feed entries; feed body is retained and explicitly labeled feed_summary. Jenkins requires cached full article text. Older feed history is not a full archive.

Run `python collectors/gitlab_security_releases/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/gitlab_security_releases.json`, never committed.
