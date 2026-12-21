# oss-security 邮件列表

[发布方入口](https://www.openwall.com/lists/oss-security/)

oss-security 邮件列表（Openwall）。无 RSS：抓取月索引页（当月与上月），按 CVE/安全关键词过滤后，抓取消息详情页，保留完整邮件头与正文。

- 每次最多投递 `max_entries`（12）条新消息，按时间倒序；未投递的合格消息会在后续定时运行继续补齐。
- 消息详情缓存 7 天，避免重复请求。
- `external_id` 使用消息 URL 路径，例如 `/lists/oss-security/2026/12/19/1`。

默认每小时检查一次。在 runner profile 的 `enabled` 中加入 `oss_security` 可启用。
