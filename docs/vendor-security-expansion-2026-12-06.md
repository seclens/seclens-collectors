# 海外安全厂商官方渠道扩容（2026-12-06）

本批实现 14 个独立渠道：13 个公开 RSS，加 Proofpoint 公开网页目录。Palo Alto 产品安全公告已经接入，继续保留 `paloalto_security`，新增 Unit 42 研究渠道。Trellix 两个待解决入口登记在同目录 CSV，不创建虚假的正常来源。

## 渠道与调度

部署节点为 JP02；每节点单并发，沿用 runner 按 slug 生成的错峰锚点、失败退避和 384 MiB 服务内存限制。Caddy 和 tfLink 是实际在用的服务，部署保持其进程与配置。生产入库数量与健康状态以本次发布回执为准。

| 渠道 | slug | 周期 | 每轮上限 | 内容范围 | 官方入口 |
|---|---|---|---|---|---|
| Palo Alto Unit 42 原创研究 | `unit42_research` | 2h | 25 | research | [原始发布者](https://unit42.paloaltonetworks.com/) |
| Splunk 产品安全公告 | `splunk_advisories` | 2h | 25 | security-advisory | [原始发布者](https://advisory.splunk.com/) |
| Splunk 检测规则与分析故事 | `splunk_research` | 12h | 25 | detection-engineering | [原始发布者](https://research.splunk.com/) |
| Google Mandiant / GTIG 威胁研究 | `google_mandiant_research` | 4h | 25 | research | [原始发布者](https://cloud.google.com/blog/topics/threat-intelligence) |
| Cisco Talos 原创安全研究 | `cisco_talos` | 4h | 25 | research | [原始发布者](https://blog.talosintelligence.com/) |
| Check Point Research 原创研究 | `checkpoint_research` | 4h | 25 | research | [原始发布者](https://research.checkpoint.com/) |
| SentinelLABS 原创安全研究 | `sentinelone_labs` | 4h | 25 | research | [原始发布者](https://www.sentinelone.com/labs/) |
| CrowdStrike 安全技术研究 | `crowdstrike_blog` | 6h | 25 | research | [原始发布者](https://www.crowdstrike.com/en-us/blog/) |
| Sophos X-Ops 安全研究 | `sophos_research` | 6h | 25 | research | [原始发布者](https://www.sophos.com/en-us/blog) |
| Kaspersky Securelist 原创研究 | `kaspersky_securelist` | 6h | 25 | research | [原始发布者](https://securelist.com/) |
| ESET 原创安全研究 | `eset_research` | 6h | 25 | research | [原始发布者](https://www.welivesecurity.com/) |
| Rapid7 原创研究与漏洞披露 | `rapid7_research` | 6h | 25 | research | [原始发布者](https://www.rapid7.com/blog/) |
| FortiGuard Labs 威胁研究 | `fortiguard_research` | 6h | 25 | research | [原始发布者](https://www.fortinet.com/blog/threat-research) |
| Proofpoint Threat Insight 原创研究 | `proofpoint_research` | 6h | 15 | research | [原始发布者](https://www.proofpoint.com/us/blog/threat-insight) |

## 内容与统计口径

- 产品安全公告、原创研究和检测规则是不同类型；Splunk 规则与分析故事归入“检测与分析”，不把规则、测试数据或故事总数解释为漏洞数量。
- 不按 CVE 对不同发布者的公告去重；各来源自己的原始文章身份与内容修订仍用于可靠增量投递。
- Unit 42、Splunk、CrowdStrike、Sophos、ESET、Rapid7、FortiGuard、Proofpoint 抓取官方详情正文；Mandiant、Talos、Check Point、SentinelLABS、Securelist 保留官方订阅原文，并明确标记 feed content scope。
- Talos 排除转载式 newsletter 和人物访谈；Check Point 排除 Global Cyber Attack Reports；ESET 只取 ESET research；Rapid7 筛选研究、漏洞披露、应急分析与其自身维护的 Metasploit 内容；混合厂商博客排除营销奖项、Gartner、webinar 等条目。会议原创演讲仍可作为发布者内容。
- Splunk 先按路径排除 attack_data、data_sources、playbook 等测试/辅助数据，再对有效规则与故事应用每轮限制。有效历史队列跨轮排空，已经确认的窗口不会堵住后面的历史条目。
- Proofpoint 使用公开目录和 `.blog-content__date` 可见编辑发布日期，优先于可能较早的 CMS 创建时间。当前只覆盖公开列表可见窗口，不宣称回填全部历史。
- CrowdStrike RSS 的非标准带时区日期单独解析；不把抓取时间充当发布时间。Fortinet 官方 feed 跳转后保留原始文章 canonical URL。

## 运行与验收

`shared/vendor_research.py` 将 `collect()` 与 `run()` 分离。不入库冒烟用空内存状态调用 collect，不读取 token、不写生产游标。HTTP 响应有大小限制，跳转逐跳校验发布者白名单，失败页面或空 feed 显式报错。每来源详情请求间隔至少 1 秒。

每轮默认最多 25 条，Proofpoint 15 条。RSS 的 ETag / Last-Modified 只在该 feed backlog 完整确认后用于条件请求。原始修订签名只在 `accepted + duplicates == 提交数量` 后写入检查点；部分回执不跳过未确认内容。升级 manifest 后重新确认窗口，避免旧修订被当成新版本已完成。

本批自动化测试覆盖同 CVE 多篇保留、正文 SPL、筛选与窗口顺序、跨轮队列、升级检查点、部分回执、304、越域跳转、日期与 metadata。发布前执行不入库真实取数，再用隔离 bootstrap profile 正式入库，核对回执后才合并生产 profile 和 scheduler 状态；保留 `.env`、原有 `.state` 和游标。

## 人工跟进

见 `vendor-channel-access-issues-2026-12-06.csv`。用户提供的浏览器网络记录已确认 Trellix 研究页及文章目录返回 HTTP 200；同一目录在本机、JP02 和国内采集节点无 Cookie 请求仍返回 HTTP 403。状态应为“用户浏览器可访问，自动采集访问受限”，不能写成网站整体不可达。具体接口、数据范围和复测结果见 [Trellix 浏览器证据](trellix-browser-evidence-2026-12-06.md)。研究页与 support 产品支持门户分开跟踪，后者的公开公告列表及认证范围尚待确认；不会用其他媒体转载充当 FireEye/Trellix 官方原文。

原调研里 Proofpoint 的两个推测 RSS 地址为 404，现改为已验证公开 HTML 列表；因此它不是待接入失败源。

真实取数补充：ESET 的部分研究文章从 WeLiveSecurity 跳转到 `www.eset.com/blog/en/research/`，两者均为厂商原始域名；白名单逐跳验证后保留新 canonical。Fortinet 兼容旧版分栏正文和新版 cmp-text，Rapid7 兼容旧版固定 ID 与新版 article 模板，避免把模板迁移误记为无内容。

预发真实取数验收：14 个渠道全部通过，共 189 条不入库样本；Splunk 混合 RSS 的 5,058 条中，当前路径筛选后有 2,725 条规则与故事候选，每轮按 25 条逐步排空。该数字不是漏洞数，也不是本次已入库数量。

## 发布授权与回滚

发布前将节点 profile 的 enabled 集合与 CollectorToken.allowed_slugs 对照，先备份原授权范围，再仅增加本批 14 个 slug。此次 JP02 从 110 项扩至 124 项，国内节点范围不变。授权范围未扩展时，正常取数仍会被 Ingest API 以 403 拒绝；不要把该错误记成上游厂商不可达。保留 token-before / token-after 运维回执，不导出原始令牌。

回滚时停 timer 并等在途任务结束，将本批 slug 从 enabled 移出，保留已采集记录和每源检查点；恢复上一代码版本及备份的完整授权列表。不要把 allowed_slugs 置空，因为其语义是不限制来源。不要回灌旧的整份运行状态覆盖回滚前其他来源的新进度。主系统不需要 schema 回滚。

生产首轮验收：新增 14 个来源全部心跳正常，正式提交 / accepted 为 189 / 189，duplicates 为 0，14 份来源检查点已建立；来源总数从 163 增至 177。JP02 enabled 从 110 增至 124，国内原有 53 个来源配置保留。单并发首轮耗时约 4 分 31 秒，采集进程观测峰值约 77 MiB，受 384 MiB 内存上限约束；timer 恢复 active，Caddy / tfLink 进程和配置哈希保持不变。测试为 collector 176 项、主系统分类与缓存 5 项通过。详细运行、授权和备份证据在两台主机的 `/home/ubuntu/seclens-ops/20261206-vendor-integration/`，本段数量专指首轮验收。
