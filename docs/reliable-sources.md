# 增量渠道接入与运行

已有生产 profile 可以直接追加 `profiles/official_sources.example.json` 中的五个 slug。不要同时启动包含相同 slug 的两个 profile。

## 接入约定

RSS/Atom 来源只需 manifest、配置和调用 `shared.feed_collector.run_feed` 的入口。适配器支持条件请求；收到验证码或 HTML 页面会报错，不把它当作空更新。

JSON/API 来源复用 `shared.delivery.push_incremental`。只上传新增或内容改变的条目，每批获得完整确认后原子保存检查点。抓取时间不参与内容比较。失败后续传尚未确认的批次。CISA 已使用相同机制，不再每轮重传完整目录。

历史发布日期由服务端接受。标签最多 100 个字符，长产品名称保留在 extra 中，短标签带哈希防止碰撞。

## 可观测性

runner 状态增加 last_success_at、consecutive_failures 和 duration_seconds；失败不会覆盖最后成功时间。CNVD、FreeBuf、RSAC 的访问/验证码失败退出非零。没有新内容与请求失败必须分开处理。

主站 `/admin/source-health` 查看失败心跳与恢复情况，采集机查看 `.state/scheduler_state.json` 和 `journalctl -u seclens-collectors.service`。同一调度状态文件使用进程锁，避免手工运行与 timer 重叠。

## 多节点

每台节点使用独立的 Collector Token，allowed_slugs 限定为该节点负责的来源；SECLENS_URL、SECLENS_TOKEN 只放主机 `.env`。在节点之间分配互不重叠的 enabled 列表，主站不运行采集脚本。境内与境外节点根据真实连通性分配，不绕过验证码或来源访问限制。

迁移先暂停旧节点 timer，等待本轮结束，备份并迁移该节点的 `.state/` 和各来源 cursor/cache，再启用新节点。不要删除断点来修复网络故障；不要把主机运行配置提交到仓库。

## 新来源

JP02 的首批轻量节点配置、业务服务保留边界及迁移步骤见 `docs/jp02-deployment.md`。
新增 JVN、JPCERT/CC、Debian、CERT-EU、CISA 综合公告；完整正文与 RSS 摘要通过
`extra.content_scope` 区分，详情错误不会伪装成成功空更新。

- Cisco PSIRT：官方 RSS，无需 API 凭据。https://sec.cloudapps.cisco.com/security/center/rss.x?i=44
- Fortinet PSIRT：https://community.fortinet.com/fortigate-3/technical-tip-fortinet-product-vulnerabilities-news-feeds-143896
- Palo Alto Networks：https://security.paloaltonetworks.com/
- CERT-FR：https://cert.cyber.gouv.fr/flux-rss/
- OSV：官方修改索引增量同步，默认首次回溯 24 小时、每轮 100 条。https://google.github.io/osv.dev/data/

新节点先用 `--dry-run` 验证 profile，再验证官方源获取、标准化 payload 和实际入库。不能仅凭 timer active 判断采集健康。

## 当前旧来源接入限制（2026-11-28 核验）

CNNVD 官网前端已将 API 前缀改为 `/cnnvdweb`，接口返回 code=5111 要求签名参数。2026-12-04 已从官方前端还原匿名游客签名流程（`/cnnvdweb/tourist/sign`），公告列表与公告详情可用，见 `shared/cnnvd_signing.py` 和 `collectors/cnnvd_announcement/`。漏洞库旧列表接口已退役；新链路为 `POST /homePage/searchVul`（签名 + `pv_code` Cookie，支持分页，total≈42.8 万）+ `POST /homePage/searchVulById`（记录 `id` 即详情 `vulId`），已实测可匿名采集；注意 `filterVul` 的 `id` 与详情 `vulId` 不是同一 ID 空间。XML 整包下载仍受权限控制。仍不能将业务错误码 200 HTTP 响应当成成功空数据。
腾讯云对采集器返回 EO_Bot_Ssid 校验脚本，保持失败并等待官方接口/白名单；不执行校验脚本来绕过限制。其游标仅在入库确认后推进。
政府采购返回 403，Seebug 上游返回 521；Chrome/THN 的现有网络出口不可达。需要来源授权/恢复或具备可达性的采集节点后再验收。

## 主流企业与产品覆盖扩展

2026-12 的 23 个新增来源、近期漏洞依据、尚未稳定接入的厂商清单、Tesla 地区与安全类别边界，以及 JP02 错峰/资源/回滚方式见 [覆盖扩展说明](source-expansion-2026-12.md)。JP02 example profile 扩为 31 个来源；实际启用数量以生产验收回执为准。

第二批企业基础设施、国内软件和中国汽车召回渠道及其公开接口/内容边界，见 [第二批覆盖说明](source-expansion-wave2-2026-12.md)。完整 VMSA 列表、SAP 需登录详情、国内部分厂商入口等缺口均单独列出。

## 机构与一手研究发布流

原始研究、协调披露、机构标准与报告、网络犯罪预警和 FIRST 风险评分的接入依据、范围、摘要/全文边界、未接入原因及回滚见 [一手渠道清单](primary-channels-2026-12.md)。不能把官网转载自动当一手，也不能把风险评分或草案当作新漏洞。

## 海外安全厂商研究补充

新增 Unit 42、Splunk、Google/Mandiant、Talos、Check Point Research、SentinelLABS、CrowdStrike、Sophos、Securelist、ESET、Rapid7、FortiGuard Labs、Proofpoint，内容和访问缺口见 [本批接入文档](vendor-security-expansion-2026-12-06.md)。
