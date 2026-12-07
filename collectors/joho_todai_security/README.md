# Joho no Todai / 情報の灯台 · 安全新闻（英文）

- 入口：https://joho-todai.com/en/rss/ ，站点：https://joho-todai.com/en/ 。
- Slug：`joho_todai_security`，社区情报分组，JP02 每小时运行（沿用节点 60 分钟最小间隔）。
- 这是独立科技媒体的混合英文订阅，不标记为厂商官方安全公告。2026-12-07 探测窗口 20 条，无 RSS category；`/en/tag/security/rss/` 返回 404，不能用作分类订阅。
- 优先使用将来 RSS 可能提供的 Security/Cybersecurity 分类；否则按标题和发布方摘要中的明确安全信号筛选，覆盖 CVE、漏洞利用、入侵/勒索/钓鱼、加密认证、提示注入等。单独出现 AI、Linux、GPU、游戏或 leak 不作为收录条件，避免一般科技资讯和水冷漏液误入。记录选择规则及命中依据。
- 只保留 RSS 提供的摘要（最多 1200 字符）、署名、发布时间和原文链接；不抓文章详情、不保存 RSS 的完整文章字段、不访问会员内容。站点[条款](https://joho-todai.com/en/terms/)允许按其提供目的使用 RSS；[编辑政策](https://joho-todai.com/en/editorial-policy/)要求适当署名并区分全文转载。
- 来源自身 GUID 标识稳定；不按 CVE、标题或跨来源 URL 合并其他媒体报道。完整确认投递后保存指纹与 ETag/Last-Modified，零条安全命中也能确认窗口；失败不推进确认状态。304 不重放旧文章，由 runner 发送空心跳。
- 每次一个 2 MB 上限的有界 RSS 请求，无平台登录。只读验证 `collect()` 不加载 token、不投递、不写状态；正式运行 `python collectors/joho_todai_security/collector.py`。
- RSS 是滚动窗口；关键词筛选存在漏选可能，不保证覆盖站点全部历史及所有安全相关文章。异常格式、无源条目或来源越界链接报错，不伪装正常空结果。

来源来自社区推荐 #2。联系资料只留在后台审核记录，不进入 manifest、公开文档或公告数据。
