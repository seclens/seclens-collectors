# 机构与原始研究渠道（2026-12-05）

本批按发布关系筛选：研究作者、披露协调者、规则制定者、执法预警发布者、风险模型维护者。网站是官方域名并不足以认定一手；转载、新闻摘编、厂商补丁汇编不纳入本批。机构的原始联合报告和原作者在自己站点发布的论文摘要可接入。

来源数指独立的发布流，不是机构数，也不是独立 CVE 数。NIST 的标准征求意见与既有 NVD 是不同内容流；国内 TC260 已有征求意见，本批只补标准发布、计划与提案通知，排除征求意见标题，不重复计算原有流。

| 发布流 | 一手依据 | 采集范围 |
|---|---|---|
| [CERT/CC](https://www.kb.cert.org/vuls/) | CMU 披露协调者发布的漏洞说明 | 最近 20 篇以内，feed 正文；不声称 CERT/CC 是所有漏洞的发现者 |
| [ZDI](https://www.zerodayinitiative.com/advisories/published/) | 协调披露者提供研究者署名、披露时间线 | 最近 20 条，公告正文 |
| [Citizen Lab](https://citizenlab.ca/research/) | 多伦多大学研究团队自己的研究目录 | 当前 research 索引卡片，最多 10 个原始研究页；弃用迁站后仍只列旧稿的 category RSS，排除新闻与人员事件 |
| [Project Zero](https://projectzero.google/) | 漏洞研究作者自己的分析与披露政策 | 最近 10 篇 feed 正文；并非所有文章都是新增漏洞 |
| [Amnesty Security Lab](https://securitylab.amnesty.org/) | 安全实验室自己的调查、工具与联合声明 | 最近 12 条原作者 feed 摘要；网页拒绝访问时不绕过，也不冒充全文 |
| [英国 NCSC](https://www.ncsc.gov.uk/section/keep-up-to-date/reports) | 报告发布或共同发布机构 | report 专用 feed，最近 20 个报告摘要，排除综合新闻流 |
| [NIST CSRC](https://csrc.nist.gov/publications/drafts-open-for-comment) | 标准制定机构自己的草案征求意见 | 当前开放征求意见 feed；工作草案不是已生效标准，原始日期保留 |
| [ENISA](https://www.enisa.europa.eu/publications) | 欧盟网安机构自己发布或合著的报告与指南 | 最近 12 个公开落地页、摘要及文档链接；不提取 PDF 正文 |
| [FBI IC3](https://www.ic3.gov/PSA) | 调查机构直接发布公共预警 | 当前 RSS 中网络犯罪相关条目与 HTML 正文；过滤无关物理威胁，不自动把指控当定罪 |
| [全国网安标委](https://www.tc260.org.cn/tc260/tzgg/list.shtml) | 标准发布与编制计划发布者 | 当前通知页中的标准发布、计划、提案；保留附件链接，不解析附件 |
| [FIRST EPSS](https://www.first.org/epss/) | 模型维护者发布其自行计算的评分 | 每日按分数排序的前 100 个 CVE；0–1 概率及百分位，校验日期，非全量、非确认在野利用 |

| [奇安信 XLab](https://blog.xlab.qianxin.com/about/) | 研究者自己发布僵尸网络追踪、蜜罐观测与样本分析 | 中文研究 feed 正文，最多 10 条；过滤英文配套版本和标题标记的周报/月报/转载 |

## 数据与运行约束

每条记录保留 `primary_source`、`publisher`、`primary_basis`、`publication_url`、`content_scope`。能取得的作者、原始发布时间和文档链接一并保留。不同机构对事件的归因或判断保留为发布方陈述，不由采集器升级为独立证实的事实。

发布流链接限定原发布者域名和指定路径；Amnesty 校验 feed 作者。入口错误、挑战页、正文选择器缺失、空结果及 EPSS 超期/非法分数直接失败。公共详情缓存 24 小时、每秒最多一个请求；feed 每 6/12 小时，评分每日一次。日本节点继续单并发及 384 MiB 上限，原有业务服务保留。

先在隔离 candidate 目录验证真实获取并截获 payload，禁止投递；随后用生产服务端 schema 验证。发布前停 timer 并等待在途任务，备份运行配置与状态。只有 accepted+duplicates 等于提交数才提交断点。冒烟的缓存可以迁入，确认指纹与 ETag 不可从假投递迁入。

## 暂不接入与下一轮候选

- 网信办网信发布原始监管通知：已核实正确栏目，当前 HTTP 403；不将拒绝页记成空成功。
- 中国信通院原创白皮书：入口 HTTP 412，原始报告身份明确，尚无稳定可采入口。
- CNCERT/CVERC：本次入口均返回 HTTP 403；未来优先自身测量、恶意代码分析和事件调查，排除新闻转载与每周新闻汇编。
- Shadowserver、RIPE NCC 原始测量与研究、各国数据保护监管处罚原文：继续验证公开接口和更新方式；不把第三方整理站当替代来源。
- 360 Netlab 当前 feed 主要为专题周报，未整流接入。
- SANS/APNIC 的混合流、一般安全新闻聚合及 CERT 厂商补丁摘编：不因为网站权威就整站纳入本批一手范围。

## 回滚

暂停 JP02 timer，等在途任务结束，恢复本批之前的代码与 48 源 enabled 列表，并收窄节点 token 到原范围。保留当前已确认记录与最新断点，不用旧备份覆盖新状态。国内节点、Caddy、tfLink 和上传清理任务均保持原状。

## 上游 Atom 身份冲突

Project Zero 的两篇不同文章复用了同一 Atom ID。适配器保留与原 ID 匹配的文章身份，为另一篇分配其原始 URL，并在 `identities` 注册表持久记录归属；文章离开再回到 feed 时也不回退为冲突 ID。已有非冲突 ID 保持稳定，避免重复入库。注册表不是已投递断点；投递指纹仍只在完整确认后保存。
