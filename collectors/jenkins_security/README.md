# Jenkins 安全公告

Official channel: https://www.jenkins.io/security/advisories/

Bootstrap takes the latest bounded feed entries; feed body is retained and explicitly labeled feed_summary. Jenkins requires cached full article text. Older feed history is not a full archive.

Run `python collectors/jenkins_security/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/jenkins_security.json`, never committed.
