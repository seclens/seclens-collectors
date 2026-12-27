# SecLens 每周来源发现批次接入（2026-12-27）

用户 2026-12-27 17:07 指示「除了零二幺和零二二，其他你推荐的都实现起来，然后发布」。本批批准并接入 12 个来源（台账 `SRC-009`–`SRC-020`，批次 `20261227-weekly-01`）；`SRC-021`（VirusTotal 博客）与 `SRC-022`（Hackread）按指示跳过、保持「暂不接入」。逐项状态见同名 CSV。

## 实现

- 共享模块 `shared/weekly_sources_batch2.py`（复用批次 1 的抓取/投递助手），12 个来源各自有 `collectors/<slug>/` 独立包，未修改既有采集器；全仓 411 项测试通过（本批新增 11 项），Ruff 通过。
- **RSS/Atom 源 9 个**：`darkwebinformer`、`hibp_breaches`、`ransomlook`、`zerotier_security`、`tailscale_security`、`rustdesk_releases`、`securityaffairs`、`cyberscoop`、`thedfirreport`。
  - Dark Web Informer 全部条目标 `unverified-claim` 标签与 `extra.unverified=true`，`content_scope=unverified_claim_feed_summary`，不当已证实事实；
  - HIBP 解析受影响账号数（`extra.breached_accounts`）与泄露名称；
  - RansomLook 解析 `Victim By group` 到 `extra.victim/group`，并把双斜杠链接规范化；无摘要条目使用明确标注的 feed 缺省说明；
  - ZeroTier 只覆盖 ZeroTierOne 的 GitHub Releases（状态页是 JS SPA、无公开 RSS，README 已注明）；RustDesk 过滤 nightly 构建；
  - Tailscale 安全公告把 `Description` 首句并入标题（RSS 原标题只有编号 `TS-YYYY-NNN`）；
  - CyberScoop 仅保留链接域名为 `cyberscoop.com` 的条目，过滤姊妹站 DefenseScoop/FedScoop/StateScoop。
- **HTML 源 2 个（国内节点）**：`oray_security`（贝锐安全应急响应中心，只收标题含「安全通告」的条目，抓详情页正文与发布日期）、`huorong_virus_report`（火绒病毒报告列表与文章正文）。
- **浏览器源 1 个（国内节点）**：`anydesk_security`（AnyDesk Trust Center 的 `updates` 页由 Vanta JS 渲染，使用 Selenium + headless Chrome 读取；过滤「Subscribe to ...」订阅提示）。
- 依赖：AnyDesk 采集器使用节点已有的 selenium/selenium-stealth/webdriver-manager 与 chrome；其余仅 requests/beautifulsoup4/PyYAML。

## 分组与清单

| slug | group_slug | source_order | 节点 |
| --- | --- | ---: | --- |
| darkwebinformer | community_intel | 85 | jp01 |
| hibp_breaches | community_intel | 90 | jp01 |
| ransomlook | threat_intel（威胁情报，order 12） | 55 | jp01 |
| zerotier_security | vendor_security | 705 | jp01 |
| tailscale_security | vendor_security | 706 | jp01 |
| rustdesk_releases | vendor_security | 707 | jp01 |
| oray_security | vendor_security | 708 | domestic |
| anydesk_security | vendor_security | 709 | domestic |
| huorong_virus_report | primary_intelligence | 585 | domestic |
| securityaffairs | community_news | 455 | jp01 |
| cyberscoop | community_news | 460 | jp01 |
| thedfirreport | primary_intelligence | 590 | jp01 |

## 部署与授权

- 代码提交 `fc91b34` 已推送 canonical origin；JP01 与国内节点 fast-forward 到该提交（`.env`、profile、调度状态与受保护服务校验前后一致）。
- 分配：JP01 9 个，国内节点 3 个（oray_security、anydesk_security、huorong_virus_report）；JP02 本批未新增。
- Token：JP01 Token #6 允许来源 117 → 126；国内 Token #4 78 → 81；其他 Token 未变，三个采集 Token 允许集合无重叠。
- 接入前只读验证：JP01 9 个源分别 15 / 20 / 50 / 10 / 20 / 9 / 10 / 7 / 10 条；国内 `oray_security` 7、`anydesk_security` 1、`huorong_virus_report` 12 条。
- 正式首轮投递并心跳确认后并入生产 profile 与调度状态：JP01 启用 117 → 126，国内 78 → 81，两个 timer 均为 active。

## 生产验收结果

| slug | 节点 | 当前入库 | 首轮 | 后续运行 |
| --- | --- | ---: | --- | --- |
| darkwebinformer | jp01 | 15 | success + heartbeat ok | 无新增 |
| hibp_breaches | jp01 | 20 | 同上 | 无新增 |
| ransomlook | jp01 | 50 | 同上 | 无新增 |
| zerotier_security | jp01 | 10 | 同上 | 无新增 |
| tailscale_security | jp01 | 20 | 同上 | 无新增 |
| rustdesk_releases | jp01 | 9 | 同上 | 无新增 |
| securityaffairs | jp01 | 10 | 同上 | 无新增 |
| cyberscoop | jp01 | 7 | 同上 | 无新增 |
| thedfirreport | jp01 | 10 | 同上 | 无新增 |
| oray_security | domestic | 7 | 同上 | 无新增 |
| anydesk_security | domestic | 1 | 同上 | 无新增 |
| huorong_virus_report | domestic | 12 | 同上 | 无新增 |

- 首轮入库共 171 条，全部状态 202 且 `heartbeat:ok`；重复运行无新增（幂等确认）。
- 12 个来源已由 Ingest API 自动注册并启用，来源总数 327 → 339；公开来源页 `/sources` 可检索到 12 个新来源。
- AnyDesk Trust Center 当前公开更新 2 条，过滤订阅提示后收录 1 条 Security Advisory（2026-11-20）。

## 限制与注意

- Dark Web Informer 为未核实卖家自述/线索，标签已标注，不应按事实展示；
- ZeroTier 状态页无 RSS，本源只覆盖版本发布，安全事件需结合其他渠道；
- AnyDesk Trust Center 依赖浏览器渲染，节点需有 Chrome；页面结构变化会显式报错；
- 火绒病毒报告栏目偶尔混入科普文章；贝锐安全通告按标题关键词过滤；
- RansomLook 与既有 `ransomware_live` 主题重叠（交叉验证用途）；Security Affairs 编译稿较多，注意与一手源去重；
- 跳过项：SRC-021 VirusTotal 博客、SRC-022 Hackread（用户指示跳过，未接入）。

## 回退与留档

- 回退：停止两节点 timer → 用节点 `seclens-ops/20261227-weekly-source-onboarding/runtime-before.tar.gz` 恢复 `.env`、`profiles/default.json`、`.state` → 代码 checkout `fc91b34^` → 撤回 Token #4/#6 新增 slug。已入库记录保留，不做双采。
- 回执：节点与应用服务器 `/home/ubuntu/seclens-ops/20261227-weekly-source-onboarding/`（before、readonly-results、bootstrap/repeat 调度状态、activation、grant-receipt）。
- 台账：`/Users/william/seclens-ops/alma-weekly-source-discovery/ledger.json` 已把 12 项标为已接入、2 项标为暂不接入。
