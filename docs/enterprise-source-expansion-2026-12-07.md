# 企业软件与云原生渠道扩展（2026-12-07）

用户明确授权落实前轮 30 个候选，并修复已复现的 Tomcat 分支遗漏。逐项状态见同名 CSV。

## 实现和验证

29 个官方渠道已经实现并通过真实取数检查，待完成生产部署后更新验收。13 个 Apache 项目使用 ASF 官方中央公告目录：保留具体 CVE、受影响版本、修复建议、披露引用与修改时间；中央目录是自 2023 年起的实验性汇总，不冒充全历史项目公告。Jetty、Harbor、Argo CD、Rancher、Cilium 使用维护者 GHSA。

Salesforce 采匿名公开消息，严格要求 publicView/isVisible；当前消息窗口加 10 条不重复的官方历史归档摘要。归档的 scope 明确为 official_archive_catalog_metadata，不请求登录保护的客户详情。ServiceNow 使用官网自身匿名 SDK 的公开初始化流程，只接受 ServiceNow 租户下 published=true、accessLevel=public、shouldDisplay=true 的安全公告/CVE 发布；令牌和初始化材料不持久化、不提交、不打印。客户 KB 引用仍可能要求登录。

龙蜥使用官网的匿名会话与同源公开 API，限定 ANSA 安全勘误与已发布条目；排除普通缺陷勘误及后台人员字段。OpenCloudOS 接官方列表和 CSAF/VEX 明细，保留产品、修复包、处置建议和引用。TiDB 使用官方漏洞披露表，保留影响版本和修复版本，不把未解析的日期或抓取时间填成发布日期。

Heroku、Nacos 仅保留官方发布中的安全相关条目。etcd GitHub release 主体是安装说明，改用含安全修复说明的官方博客 RSS。HashiCorp 限定 HCSEC 公告。RSS 原始 XML 直接解析，避免 HTML 转换破坏 pubDate；发布与修改时间分开处理。

Tomcat 9/10/11 每条分支各自保留最近 15 条，合并后不再应用第二次全局 15 条限制；修复旧分支独有 CVE 被丢弃的问题，保留同一 CVE 的多分支正文。以 CVE-2026-93446 的真实遗漏复现及独立回归用例验证。

## 节点与访问限制

国内优先：龙蜥、OpenCloudOS、TiDB。其余 26 个海外端点计划放 JP01。JP02 保持原来源所有权，部署 Tomcat 修复。三节点环境、profile、调度状态和逐源状态先备份；仅暂停 timer 并等待在途任务结束，不杀正在采集的进程。扩展各自既有 Token 的允许 slug，仍须三个集合互不重叠。首轮正式入库、成功心跳和再次运行确认完成后才合并到常规定时 profile。

Snowflake 官方安全公告页在本机、国内节点、JP01 返回 HTTP 403，浏览器仍停留于客户端挑战。登记为 blocked_not_deployed；未将服务可用性订阅、第三方转载或未验证空壳配置计为接入。下一步是在厂商认可的访问方式或可读取的官方公告端点出现后恢复。

Caddy、Nginx、tfLink 和 JP01 cloudflared 不在本次修改范围；没有新增浏览器到日本节点。现有游标、.env、私有 profile 与 Token 不进入版本库。

## 验收

源实现复用现有完整确认后保存检查点的投递机制；未收到完整确认不推进状态。取数失败明确报错，不用空结果伪装成功。测试包括私有/隐藏消息排除、租户校验、CVE 分段、修复版本保留、RSS 日期、旧分支独有 CVE 与多分支合并。部署和入库回执保存在本机及目标节点私有 ops 目录。
