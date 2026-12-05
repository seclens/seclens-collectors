# SAP 公开补丁日安全公告

Official public channel: https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html

Reads the latest two published monthly Patch Day tables. Includes note ID, product/version summary, CVSS and severity. Public summaries only; full SAP Notes require customer access and are not scraped. Future Patch Day placeholders are skipped.

Run `python collectors/sap_security_notes/collector.py` with the node environment. All state stays in `.state/sap_security_notes.json`. HTTP errors, HTML placeholders and incomplete confirmations fail without advancing delivery state.
