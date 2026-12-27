# Tailscale Security Bulletins

[发布方入口](https://tailscale.com/security-bulletins/)

Tailscale 官方安全公告 RSS（54 条历史）。RSS 标题只有编号，采集器会把 `Description` 首句并入标题，并保留 `extra.advisory_id`。

另有 changelog RSS（`https://tailscale.com/changelog/index.xml`）可补充客户端版本修复，本采集器暂未启用。

默认每 4 小时检查一次。在 runner profile 的 `enabled` 中加入 `tailscale_security` 可启用。
