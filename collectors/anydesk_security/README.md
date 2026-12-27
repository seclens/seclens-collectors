# AnyDesk Trust Center / Security Advisory

[发布方入口](https://trust.anydesk.com/)

AnyDesk Trust Center 更新页。页面托管在 Vanta，靠 JavaScript 渲染，采集器使用 Selenium + headless Chrome 读取 `tbody tr` 条目（需部署在有 Chrome 的节点）。

过滤「Subscribe to ...」订阅提示条目；保留标题、发布时间、正文与链接。

限制：anydesk.com 主站对脚本访问返回 403；仅依赖信任中心更新（约月级更新）。

默认每 6 小时检查一次。在 runner profile 的 `enabled` 中加入 `anydesk_security` 可启用。
