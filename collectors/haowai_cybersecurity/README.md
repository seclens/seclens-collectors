# 号外 · 网络安全公众号 RSS

- 入口：https://haowai.thesignalwise.com/feeds/categories/cybersecurity.xml
- Slug：`haowai_cybersecurity`，分组“社区情报”。
- 推荐每小时采集；首次处理完整可见窗口。2026-12-06 首次探测为 100 篇、58 个公众号作者，窗口随更新滚动。
- 保留平台 GUID、微信原文 URL、`dc:creator`、分类、摘要和 RSS 发布时间。正文范围标记为 `platform_feed_summary`，不把订阅摘要当作完整文章，不直接请求微信详情。
- 与 Doonsec 分别存储；不按 CVE、标题或跨来源 URL 抑制收录。来源自身已确认的 GUID / 内容修订使用现有可靠增量投递。
- 每次一个有界 RSS 请求（2 MB 上限），单批最多 50 条提交；只有所有批次确认后才更新 ETag。无变化时使用条件请求，由 runner 发送空心跳。
- 预发只读验证：`collect()` 不读取运行时 token、不入库、不写状态。正式运行：`python collectors/haowai_cybersecurity/collector.py`，由节点环境提供 `SECLENS_URL` / `SECLENS_TOKEN`。

RSS 为滚动窗口，不承诺通过此入口回填平台全部历史；调度持续监控后续窗口。新增来源前将 slug 增加到对应节点的 scoped token 授权，并按现有单并发、错峰 profile 启用。
