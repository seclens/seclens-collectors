# 企业基础设施、国内软件和中国汽车召回扩展（2026-12-05）

本批 17 个候选来源追加到 JP02：SAP、Citrix、F5、VMware、泛微、金仓、东方通、openEuler、市场监管总局召回中心、Siemens、Mozilla、PostgreSQL、OpenSSL、Node.js、Django、Ruby、RustSec。以前一批 83 个为基线，全部真实入库验收后全局为 100 个来源，国内 52、JP02 48；国内 enabled 和游标保持原样。来源数量不同于独立 CVE、厂商或受影响产品数量。

## 来源和数据范围

| 来源 | 接入内容与边界 | 周期 |
| --- | --- | --- |
| SAP | 最近两个已发布补丁日的公开表格：Note ID、产品/版本、严重性、CVSS。完整 SAP Note 需客户访问，明确 public_patch_day_summary | 12 小时 |
| Citrix / NetScaler / XenServer | 当前公开门户的安全公告列表及完整 issue、affected versions、resolution。最多列表前 30 条；覆盖取决于厂商公开列表 | 6 小时 |
| F5 BIG-IP / NGINX | MyF5 近 7 日新增/更新的公开安全公告和完整产品版本/修复表。每轮临时获取匿名搜索授权，不使用账户登录、不持久化授权 token、不使用已失败的 RSS 链接 | 6 小时 |
| VMware | 官方安全博客及官方仓库中最近五个有专门修复指南的 VMSA 目录，分别标记 feed_summary 和 official_remediation_guidance。完整 VMSA 列表仍受访问校验限制；官方指南仓库也明确声明不覆盖全部公告 | 6 小时 |
| 泛微 | E-cology、E-Mobile、E-Bridge、运维平台、微搜等公开补丁元数据和日期、版本说明、下载链接。标记 public_patch_metadata；不下载/安装补丁，不虚构 CVE | 12 小时 |
| 金仓 | 官网公开安全公告及完整详情；本次索引仍主要列出 2024 年公告，不能因此宣称已获得 2026 年完整漏洞库 | 每天 |
| 东方通 | 新闻中心中明确属于安全升级/漏洞/补丁/加固的公告与完整正文；其他新闻不入库 | 12 小时 |
| openEuler | 官方安全公告 list/detail JSON，最近 30 条，保留系统、组件、受影响包、CVE、参考及修复信息 | 6 小时 |
| 中国汽车召回 | 市场监管总局召回中心公开专栏及完整正文，记录 CN 地区、召回编号和 OTA 提及标志。vehicle-safety / product-recall 分类，无 VIN 查询、不等同于网络漏洞 | 12 小时 |
| Siemens | ProductCERT ROLIE 与完整 CSAF 2.0，按更新时间取最近 20 篇，包含产品树、CVE、评分、处置与修订记录 | 6 小时 |
| Mozilla | Firefox / Thunderbird 最近 15 篇官方 MFSA，完整正文 | 6 小时 |
| PostgreSQL | 官方索引最近 20 个 CVE 及完整详情 | 12 小时 |
| OpenSSL | 官网最近 30 个 CVE 章节：说明、严重性、受影响和修复版本 | 12 小时 |
| Node.js | 最近 10 篇安全更新文章，包含安全发布预告与已发布更新；完整正文 | 6 小时 |
| Django / Ruby | 官方 RSS 中标题明确标注安全主题的文章，保留 feed 原文 | 6 小时 |
| RustSec | 官方 Rust 组件安全通告 feed，最近 30 条；不假定每条都有 CVE | 6 小时 |

以上都是有界初始历史或滚动窗口，不是各厂商的全量历史库。相同 CVE 可能同时出现在原有 NVD、厂商与 OSV 来源中，保留各自来源归属。

## 公开接口验证

- Citrix 在官方社区说明迁移后旧 RSS 再次退役。新门户公开接口使用 `domain: support.citrix.com` 进行站点路由，无用户身份凭据；200 空响应或业务失败均不是成功。
- F5 按 K9957 当前页面生成的 RSS v4 链接在实测中返回 400；本批改用 MyF5 正常访客使用的公开搜索与 Knowledge API，完整正文校验身份、类型、Online 状态和非受限标志。匿名搜索 grant 只在进程内使用，绝不写入 state、manifest、profile 或日志。
- Broadcom 完整 VMSA 列表接口返回 Cloudflare 403。没有执行访问校验或绕过访问控制；VMware 的已接入部分仅限可公开直接读取的博客和选定 VMSA 修复指南。
- 召回中心栏目是公开 CMS 动态单元。读取专栏中实际声明的单元参数和公开生成接口，不采集首页招聘或其他新闻。
- 原先 requests 会把部分中文网页错误解码为 Latin-1；新页面适配器读取 HTML 声明的编码，避免正文乱码。

## 尚存缺口

达梦未找到稳定公开漏洞索引；金蝶、用友的候选入口存在 DNS/动态页面等限制；致远公开机制文档不是实际公告列表。它们没有作为本批专用来源启用，继续由现有通用漏洞渠道补充。麒麟候选站点证书链验证失败，统信旧入口失效，openGauss 候选 API 返回 HTML；没有关闭 TLS 验证、把静态机制页面包装成漏洞数据，或把空数据计为新增来源。中国汽车召回首次只取当前公开栏目的最新一页，不宣称已补齐全部历史 Tesla/其他车型召回。

## 资源与发布

JP02 维持单并发、MemoryHigh 256 MiB、MemoryMax 384 MiB、CPUQuota 50%、低 CPU/I/O 优先级。所有新状态只写 `.state/`；详情默认缓存 24 小时，公开页面/API 请求间隔至少一秒，框架与授权参数不固化。各来源按现有确定性锚点错峰，不在每次 timer 都全量重跑。

先真实取数而不入库、验证服务端 schema 和单测，再暂停 timer 并等待在途任务结束；备份 `.env`、profiles、`.state`、旧游标、systemd 配置及 Git bundle。只扩展当前 JP02 token 的 allowed_slugs 和该节点 enabled，保留旧 31 个源的状态和调度。代码须先推送 canonical origin/main，再以校验过的 Git bundle 部署。

首次投递逐源核对 accepted+duplicates、完整正文或明确的内容范围、来源身份、检查点和健康心跳，再恢复 timer；检查 Caddy、tfLink 及 cleanup cron 配置哈希和 HTTPS healthz。回执目录为 `/home/ubuntu/seclens-ops/20261205-source-expansion-2/`。

回滚：暂停 JP02 timer、等待在途任务结束，恢复 `97baa4c` 及原 31 个 enabled，把 token 收窄回原范围；保留所有已确认记录和最新检查点，不用旧快照覆盖断点。Caddy、tfLink、清理 cron 和国内节点保持运行。
