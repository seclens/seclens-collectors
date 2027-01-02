# SecLens 每周来源大清单批次接入（2027-01-02 热点溯源）

用户 2027-01-02 16:19 指示：除了「中文监管 / 官方 / CERT（6）」这组 CAND-050~055 跳过外，其余候选全部纳入；VirusTotal 博客（原 SRC-021，2026-12-27 暂缓）本轮也加入。本批共接入 **43 个来源**：42 个新来源（SRC-023 ~ SRC-064）+ 恢复 SRC-021（virustotal_blog）。逐项状态见同名 CSV。

## 实现

- 共享模块 `shared/weekly_sources_batch3.py`；43 个来源各自 `collectors/<slug>/` 独立包（collector.py、manifest.json、README.md、config.example.yaml、requirements.txt），未新增第三方依赖。
- 35 个 RSS/Atom 来源用同一个声明式适配器；另有 7 个 HTML/JSON 站点各有解析器：Dragos Blog、安全客（Anquanke）、看雪（Kanxue 首页列表，title 属性 + 卡片摘要）、数世咨询（dwcon 详情 .detail，支持 年月日 与 / 两种日期）、安全牛（aqniu.net 公开 JSON 接口 POST findAllArticles，fetch_size=60 后按 releaseTime 排序取最新）、SecWiki（仅链接聚合元数据）、墨知/墨菲安全（murphysec 博客列表 + zhi.oscs1024.com 详情）。
- 交互细节：
  - The Register feed 在 JP01 被 "Are we human?" 挑战页面拦截（返回 HTML 而非 XML），改派到国内节点（国内节点可正常拿到 api.theregister.com 的 XML），并给 manifest 增加 api.theregister.com 主机。
  - `feed_entries` 新增可选 `skip_missing_title`（batch3 传 True），避免 Embrace The Red 等 feed 中个别空标题草稿导致整源失败。
  - 通用 feed 适配器跳过发布时间在未来 2 天之后的条目（Dark Reading 的 `[VIRTUAL EVENT]` 预告曾触发 ingest 的 422 未来日期校验）。
  - HTML 列表源：当所有条目都已投递（无新候选）时返回空结果而不是报错（修复看雪 repeat 时的误报失败）；详情页死链/过短条目跳过并记日志。
- 测试：全仓 428 项通过（本批新增 tests/test_weekly_sources_batch3.py 9 项；同时修复了 batch-1 oss-security 测试与 tesla 测试对当前日期的硬编码，使其跨年仍可运行）；Ruff 通过。

## 分组与节点

- JP01（32 个）：17 个研究/威胁情报 + CISA Newsroom + CISA ICS Advisories + MS-ISAC/CIS + Europol + WaterISAC + AIID + VULONE + Krebs + Dark Reading + Ars Technica + Cybersecurity Dive + Industrial Cyber + Risky Business + DataBreaches + Troy Hunt + Full Disclosure + BoanNews + VirusTotal 博客
- 国内节点（8 个）：安全客、看雪、数世咨询、安全牛、HackerNews 中文、SecWiki、墨知、The Register（共 8）
- SRC-021 重新加入 = virustotal_blog（JP01）
- 分组：primary_intelligence（研究/情报 17 + AIID + VULONE + VirusTotal = 20，source_order 715-734）；national_platforms（CISA Newsroom/ICS、MS-ISAC，686-688）；threat_intel（Europol 60、WaterISAC 61）；community_intel（Full Disclosure 95）；community_news（其余媒体/中文社区，465-481）

## 部署与授权

- 代码提交 `6bd3a86`（主功能）+ `160ec99`（未来日期过滤）+ `032c920`（空候选不算失败）；JP01 与国内节点均 fast-forward 到 `032c920`，`.env`、profile、调度状态、受保护服务前后校验一致。
- Token：JP01 Token #6 124 → 159；国内 Token #4 82 → 90；其他 Token 未变，三个节点集合仍无重叠。
- 只读验证：JP01 35/35、国内 8/8 有数据（国内包含 The Register）。
- 首轮投递：JP01 + 国内全部 success + heartbeat:ok；重复运行全部 success（修完两处边缘问题后）。

## 生产验收结果

- 来源总数 340 → **383**（+43）；43 个来源已由 Ingest API 自动注册并启用；公开 /sources 可检索到 43 个新来源。
- 首轮及复跑累计入库 **555 条**（HTML/中文翻页源首轮后又补了些，例如 dragos 19、anquanke 20、dwcon 14、aqniu 20、secwiki 30、murphysec 12；其余 RSS 首轮与复跑 0 新增，重复无重复入库）。
- 所有新来源 ingest_logs 最新状态 202、`heartbeat:ok`；无失败来源。
- JP01 启用 124 → 159；国内 82 → 90；两个 timer 均 active。

## 说明与限制

- WaterISAC 含 TLP 标记内容，需遵守共享范围（README 已注明）。
- Europol RSS 无发布日期字段，published_at 为空。
- 安全牛 100 字正文来自其列表 API；仅保存标题+摘要级内容（content_scope=media_article_summary），未抓详情页。
- SecWiki 仅存标题+外链元数据（无日期/正文）。
- 看雪是首页列表摘要（community_thread_summary），非全文。
- 未来日期条目会被跳过（活动预告类）。
- 中文监管组 CAND-050~055（工信部/全国人大网/SFC/CNCERT 银狐/支付清算协会/江苏网信网）按用户指示本轮跳过，台账保持「暂不接入」。

## 回退与留档

- 回退：停两节点 timer → 用 `seclens-ops/20270102-hotspot-sources/runtime-before.tar.gz` 恢复 .env/profile/.state → 代码回退到 `6bd3a86` 之前 → 撤回 Token #4/#6 新增 slug。
- 回执：节点与应用服务器 `/home/ubuntu/seclens-ops/20270102-hotspot-sources/`；本地同目录。
- 台账：`/Users/william/seclens-ops/alma-weekly-source-discovery/ledger.json` 43 项 integration.state=已接入、completed_at=2027-01-02T17:00:54+08:00。
