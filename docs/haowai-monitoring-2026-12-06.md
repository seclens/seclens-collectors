# 号外网络安全 RSS 接入

用户指定入口为 `https://haowai.thesignalwise.com/feeds/categories/cybersecurity.xml`。本机及 JP02 直接请求均为 HTTP 200，RSS 2.0、UTF-8、支持 ETag；2026-12-06 首次探测窗口为 100 篇、58 个 `dc:creator` 公众号作者。窗口会滚动，后续作者及文章数量随订阅变化。

新增 `haowai_cybersecurity`，展示名“号外 · 网络安全公众号”，归“社区情报”，与 Doonsec 分别注册和投递。不按跨来源标题、CVE 或原文 URL 去重；来源自己的 GUID / 内容指纹仅用于可靠重试与增量传输。

只获取号外平台公开 RSS，保留每篇公众号原文链接、作者、分类、RSS 发布时间及摘要。`content_scope=platform_feed_summary`，`detail_fetched=false`，不把摘要描述为完整公众号正文。标签为 `wechat` / `platform-feed`，不把平台收集的所有文章统称为官方公告或原创研究。

每小时采集一次，符合 JP02 profile 的最小一小时间隔。单次 RSS 响应上限 2 MB；首次提交完整可见窗口，不以初始最大条数截断。按 50 条分批投递，只有完整窗口全部收到 `accepted + duplicates == 提交数量` 后才保存新的 ETag；失败批次不前移确认点，已确认批次保留。HTTP 304 仅接受已有成功窗口且 manifest 相同的状态。runner 继续报告心跳。

测试覆盖同 CVE 多篇保留、作者与来源溯源、摘要范围、空 / 非 RSS / 异常日期 / 越域链接拒绝、304 前提、manifest 变更及分批部分回执重试。collector 测试共 183 项通过，100 条真实取数样本另经服务端 `BulletinCreate` schema 验证，验证阶段未入库。

## 发布

JP02 保存 `.env`、profile、完整 `.state` 和每源游标备份；仅停止该节点 collector timer 并等待在途任务完成。保护 Caddy / tfLink 服务进程及配置。给 JP02 当前 scoped token 仅新增本 slug，再用隔离 bootstrap profile 正式采集；确认来源注册、回执、心跳和检查点后才合并生产 enabled / scheduler 并恢复 timer。日本节点 enabled / token scope 预期从 124 增至 125；国内节点配置及 53 项授权保留。

服务端通过 manifest 自动注册来源和分组，公开来源缓存过期后展示；无需新增服务端采集代码或数据库 schema。首轮入库数字以生产回执为准，RSS 100 条目录不等于验证前已入库。运维证据及备份目录：`/home/ubuntu/seclens-ops/20261206-haowai/`。

回退时从日本节点 enabled 中移除此来源并恢复完整的原 token 授权列表，保留已收到的数据与检查点；不要清空 `allowed_slugs`，其语义为不限来源，也不要用旧的整体 scheduler 覆盖其他来源新进度。
