# AWS 安全研究与实践

Official channel: https://aws.amazon.com/blogs/security/

Bootstrap takes the latest bounded feed entries; feed body is retained and explicitly labeled feed_summary. Jenkins requires cached full article text. Older feed history is not a full archive.

Run `python collectors/aws_security_blog/collector.py` with the node token in the environment. Requires only the lightweight shared runtime; no browser. State is `.state/aws_security_blog.json`, never committed.
