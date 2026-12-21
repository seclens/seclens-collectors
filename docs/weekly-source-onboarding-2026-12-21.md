# SecLens 每周来源发现批次接入（2026-12-21）

用户 2026-12-20 23:43 审核「这一批都加入」、23:48「同意，安排接入」，2026-12-21 09:21 授权「可以开发完成后部署；每个来源用自己的 collector；group_slug 你来定义」。本批 8 个来源（台账 `SRC-001`–`SRC-008`，批次 `20261220-weekly-01`）全部接入，逐项状态见同名 CSV。

## 实现

- 共享适配器 `shared/weekly_sources.py`；8 个来源各自有 `collectors/<slug>/` 独立包（`collector.py`、`manifest.json`、`README.md`、`config.example.yaml`、`requirements.txt`），未新增三方依赖。
- RSS 源（`bleepingcomputer_security`、`therecord`、`sans_isc_diaries`、`ivanti_security_updates`、`greynoise_blog`）：只使用 feed 摘要（`content_scope` 标为媒体的 feed summary），不抓详情页。
  - BleepingComputer 只保留 `/news/security/` 路径，排除 `dc:creator` 为 `Sponsored by ...` 的赞助内容；
  - SANS ISC 排除 `ISC Stormcast` 播客条目，保留 Handler/Guest Diary，并解码 CDATA 内的 HTML 实体；
  - Ivanti 按标题保留 Patch Tuesday / Security Update / Security Advisory / Security Bulletin；
  - GreyNoise 保留 ThreatWatch、CVE 与在野利用/扫描遥测，排除产品与营销公告。
- `zimbra_security_advisories`：直接解析 wiki 公告表（`Bug#`、`Summary`、`CVE-ID`、`CVSS Score`、`Zimbra Rating`、`Fix Release or Patch Version`、`Reporter`）。默认只收最新 3 个修复版本（首次 33 行，对应 10.1.23 / 10.1.22 / 10.1.21）。页面没有发布日期，`published_at` 留空并标 `publication_date_available=false`，不伪造日期；CVSS 为数值时才给出严重度。
- `oss_security`：抓取当月与上月月索引（`/lists/oss-security/<YYYY>/<MM>/`），按 CVE/CWE/安全关键词过滤，再抓消息详情页取 `Date`/`From` 头与完整正文。每次最多投递 12 条新消息（新→旧），游标按已投递的外部 ID 跳过，历史积压随定时运行逐轮补齐；详情页缓存 7 天。
- `secrss`：解析 `#article-list` 列表（近 30 天），再抓文章页 `article .article-body`；保留标题、日期、栏目、作者、摘要与正文。以聚合转载/译文为主，标 `primary_source=false`。
- 测试：`tests/test_weekly_sources.py` 11 项（过滤规则、赞助稿排除、Zimbra 表结构与不造日期、oss 月索引与已投递跳过、安全内参列表/正文、坏链接与越界域名拒绝、包完整性）；全仓 400 项测试通过，Ruff 通过。

## 分组

| slug | group_slug | source_order |
| --- | --- | ---: |
| bleepingcomputer_security | community_news | 440 |
| therecord | community_news | 445 |
| secrss | community_news | 450 |
| sans_isc_diaries | primary_intelligence | 575 |
| greynoise_blog | primary_intelligence | 580 |
| zimbra_security_advisories | vendor_security | 701 |
| ivanti_security_updates | vendor_security | 702 |
| oss_security | community_intel | 80 |

## 部署与授权

- 代码提交 `309a145` 已推送 canonical origin；JP01 与国内节点 fast-forward/重置到该提交，`.env`、profile、调度状态与受保护服务校验前后一致。
- 来源分配：JP01 7 个（bleepingcomputer_security、therecord、sans_isc_diaries、zimbra_security_advisories、ivanti_security_updates、greynoise_blog、oss_security）；国内节点 `secrss`。JP02 本批不新增。
- Token：JP01 Token #6 允许来源 110 → 117；国内 Token #4 77 → 78；其他 Token 未变，三个采集 Token 允许集合无重叠。
- 接入前只读验证：JP01 七个源分别 14 / 5 / 6 / 33 / 11 / 8 / 12 条；国内 `secrss` 15 条。
- 正式首轮投递并心跳确认后，把新源并入生产 profile 与调度状态：JP01 启用 110 → 117，国内 77 → 78，两个 timer 均为 active。

## 生产验收结果

| slug | 节点 | 当前入库 | 首轮 | 后续运行 |
| --- | --- | ---: | --- | --- |
| bleepingcomputer_security | jp01 | 14 | success + heartbeat ok | 无新增 |
| therecord | jp01 | 5 | 同上 | 无新增 |
| sans_isc_diaries | jp01 | 6 | 同上 | 无新增 |
| zimbra_security_advisories | jp01 | 33 | 同上 | 无新增 |
| ivanti_security_updates | jp01 | 11 | 同上 | 无新增 |
| greynoise_blog | jp01 | 8 | 同上 | 无新增 |
| oss_security | jp01 | 36 | 同上 | 逐轮补积压（每轮 ≤12 条，无重复） |
| secrss | domestic | 20 | 同上 | 补齐列表剩余后稳定 |

- 8 个来源已由 Ingest API 自动注册并启用，来源总数 319 → 327；公开来源页 `/sources` 可检索到 8 个新来源。
- 首轮入库 104 条（14+5+6+33+11+8+12+15），截至验收共 133 条（oss-security 与安全内参分批补齐）；`ingest_logs` 中状态 202、心跳 `heartbeat:ok`，重复运行无重复入库。
- `oss_security` 为分批补齐：验收时 36 条 = 3 轮 × 12 条，历史积压会继续按小时补齐至近两个月匹配消息耗尽；`secrss` 补齐列表剩余 5 条后两轮空跑稳定在 20 条。

## 限制与注意

- 5 个 RSS 源只保留 feed 摘要，不含正文全文；详情抓取若日后需要按各源单独评估。
- Zimbra 页面无发布日期（`published_at` 为空，展示回退到入库时间），月度级别更新。
- Ivanti 独立 PSIRT 页面匿名不可用（404/需登录），只用安全栏目 feed 的月度博客；可能跳月。
- GreyNoise 为标题关键词过滤，产品/营销类文章已被排除，但仍可能存在误判，后续按反馈调整。
- oss-security 为纯文本列表，话题分散；当前按 CVE/CWE/安全关键词过滤，可能漏选或误选。
- `secrss` 以聚合转载与译文为主，原创比例有限。

## 回退与留档

- 回退：停止两节点 timer → 用节点 `seclens-ops/20261221-weekly-source-onboarding/runtime-before.tar.gz` 恢复 `.env`、`profiles/default.json`、`.state`（含调度状态）→ 代码 `git checkout 309a145^` 或前一提交 → 撤回 Token #4/#6 新增 slug。已入库记录保留，不做双采。
- 回执：节点与应用服务器 `/home/ubuntu/seclens-ops/20261221-weekly-source-onboarding/`（before、bootstrap/repeat/final-check 调度状态、activation、grant-receipt、readonly-results 等）。
- 台账（工作区外）：`/Users/william/seclens-ops/alma-weekly-source-discovery/ledger.json` 已把 8 个来源标为已接入。
