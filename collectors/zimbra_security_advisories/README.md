# Zimbra Security Advisories

[发布方入口](https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories)

Zimbra 官方安全公告表（wiki 页面）。表格包含 Bug#、Summary、CVE-ID、CVSS Score、Zimbra Rating、Fix Release or Patch Version、Reporter。

- 只收录最新的 3 个修复版本（按页面顺序，即最新版本优先），避免首次运行时灌入历史全表。
- 页面没有发布日期列，`published_at` 留空（由服务端按 fetched_at 兜底），`extra.publication_date_available=false`。
- RSS `security-advisory-feed.php` 只有 wiki 修订 diff，不采用；直接解析页面表格。

默认每 12 小时检查一次。在 runner profile 的 `enabled` 中加入 `zimbra_security_advisories` 可启用。
