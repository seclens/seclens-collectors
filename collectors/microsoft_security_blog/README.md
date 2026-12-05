# Microsoft 安全研究

Official channel: https://www.microsoft.com/en-us/security/blog/

Bootstrap takes the latest bounded feed entries; feed body is retained and explicitly labeled feed_summary. Jenkins requires cached full article text. Older feed history is not a full archive.

Run `python collectors/microsoft_security_blog/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/microsoft_security_blog.json`, never committed.
