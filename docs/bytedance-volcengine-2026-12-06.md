# 字节跳动与火山引擎官方安全渠道接入

核验日期：2026-12-06。采集对象为官方发布的安全公告、处置说明、态势报告、技术研究和 SRC 公告目录。不同来源报道同一 CVE 继续收录，来源自己的 ID 和内容指纹用于重试、更新与检查点。

| slug | 官方入口 | 公开样本 | 周期 |
| --- | --- | ---: | --- |
| `volcengine_security` | [火山引擎安全公告](https://www.volcengine.com/notice/187) | 78 | 1 小时 |
| `volcengine_security_reports` | [AI 安全态势](https://www.volcengine.com/notice/208) | 8 | 12 小时 |
| `volcengine_velinux_security` | [veLinux 安全修复说明](https://docs.volcengine.com/docs/ecs/security-advisory?lang=zh) | 12 | 12 小时 |
| `bytedance_security_research` | [字节安全技术研究](https://security.bytedance.com/techs/) | 30 | 24 小时 |
| `bytesrc_announcements` | [ByteSRC 公告目录](https://src.bytedance.com/announcement) | 28 | 12 小时 |

样本共 156 条；该数字是接入时目录快照，实际入库结果以生产服务端回执为准。

## 公开接口与内容边界

- 火山引擎公告使用官网匿名前端调用的 `/api/notice/noticeList`，参数为 `Type` / `Limit` / `Offset`。需发送官网使用的公开路由版本头 `x-use-bff-version: 1`；没有该头会进入另一后端并返回 `UnauthorizedAccess`。无需账户、Cookie 或密钥。读取完整分页并核对结果；当前 73 条安全公告，另从平台公告中筛出 5 条安全、漏洞、证书或紧急处置相关记录。其他产品和计费公告不混入。
- 安全态势为独立 Type 208，保留官方月报，不作为普通漏洞公告。当前最新为 2026 年 10 月报告，官网发布时间为 2026-11-12。
- 字节技术文章读取官网实际使用的 ByteCDN Gatsby `page-data/techs[/页码]/page-data.json`，核对页码与总数，提取完整 HTML 正文为文本。当前共 3 页、30 篇，最新发布时间仍为 2024-12-23；历史文章不伪造为新资讯。
- veLinux 从官方安全文档目录获取修复及“不受影响”说明。旧 `www` 文档链接可能出现等待页；使用官方 `docs.volcengine.com` 域名、文档标明的 canonical 地址和 `lang=zh`。未提供初次发布时间时保留空值，不拿“最近更新时间”冒充发布日期。若正文未渲染但文档标题与目录身份匹配，只保留明确标注的目录元数据；等待页、错误页和导航文本不会当作正文入库。Mac 正常样本 12 条均取得正文；JP02 节点样本中 eMudhra 修复说明偶发仅有目录信息，已单独登记。后续取得正文时沿用相同来源 ID 更新记录。
- ByteSRC 使用 `/api/v2/public/announcement?page=...&page_size=100`，不需要登录。当前 28 条，目录最新时间为 2026-04-27。条目原文多数指向飞书文档或微信公众号，保留官方标题、时间、摘要（如有）及原文链接；`content_scope=official_announcement_metadata`、`detail_fetched=false`，不宣称已获取外链全文，不读取漏洞提交报告、用户资料或排名数据。
- `security-volc.openve.cn` 的公开 CVE 库另有约 8 万条目录，不能把所有条目都解释为 veLinux 已确认受影响的公告。本轮接入产品修复说明，不批量导入该泛 CVE 库。

## 实现与验证

独立采集入口位于 `collectors/<slug>/`，共用 `shared/bytedance_publications.py`，不导入服务端代码。`collect()` 仅取数；`run()` 使用既有分批投递与完整回执检查，失败不推进未确认记录。每个客户端请求间隔至少 1 秒，正文有大小限制，文档缓存 24 小时。

示例配置：`profiles/bytedance_volcengine.example.json`。通过 manifest 自动注册来源及已有分组，无需服务端数据库迁移或硬编码来源列表。

- `pytest tests -q`：201 项通过，覆盖各来源取数、完整分页、同 CVE 多条记录、真实时区、历史日期、越域拒绝、异常/不完整响应、文档迁移、目录元数据与正文边界，以及已有增量投递回执回归。
- 新模块、入口及测试的 Ruff 检查通过。
- 真实公开样本逐条通过服务端 `BulletinCreate` 校验；取样阶段不加载生产令牌，不投递、不保存生产检查点。
- 采集节点匿名联网核验与首轮正式入库结果保存在节点独立运维回执目录，不能把只读取数当作已上线。

后续人工核验入口见 [跟进清单](bytedance-volcengine-followup-2026-12-06.csv)。

## 部署与回退

部署前备份 JP02 的 Git、`.env`、profile、完整 `.state` 及各源游标，暂停其 timer 并等待在途任务结束。仅给现有 JP02 scoped token 添加本次 5 个 slug；国内节点原 53 项授权保持不变。先用独立 bootstrap profile 运行这 5 个源，核对来源注册、入库、202 回执与成功心跳后，再合并 enabled 和各源调度状态并恢复 timer。

预期 JP02 enabled/token scope 为 125 → 130，全站注册来源为 178 → 183。不要修改 Caddy、tfLink、应用 `.env` 或通知服务；服务端来源统计和首页数字沿用缓存自动更新。

回退时只移除本次 5 个 enabled 和 token 授权，保留已入库数据与检查点，恢复 timer；不要清空 `allowed_slugs`，也不要用旧整体调度文件覆盖其他来源的新进度。运维目录为 `/home/ubuntu/seclens-ops/20261206-volcengine/`。
