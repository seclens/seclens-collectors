# 一手渠道扩容与人工跟进清单（2026-12-06）

范围：用户指定的 A/B/C，共 62 个候选厂商、项目或机构；D 类不接入。实现覆盖 48 个候选对象，拆为 51 个独立渠道；剩余 14 个保留人工跟进。此处为本批实施清单，生产入库和最终健康状态以部署回执为准。

## 节点与调度

国内新增 3 个：CVERC、统信、国家网信办；JP02 新增 48 个。统信在 JP02 连接超时而国内实测正常；CVERC 在本机访问失败、国内完整取数通过。每节点单并发，沿用现有资源限制、错峰锚点和失败退避。Caddy、tfLink 不在本次变更范围。

优先使用公开 RSS、JSON/CSAF 和官方页面；浏览器仅用于确认迁移入口及公开页面的请求契约。没有处理验证码、绕过登录或关闭 TLS 校验。高通使用公开页面实际的 text/plain JSON 目录请求；致远由旧补丁页追到新的公开补丁 API。

## 已实现渠道

| 名称 | 节点 | 周期 | 当前窗口上限 | 内容范围 | 原始入口 |
|---|---|---|---|---|---|
| Rocky Linux 安全公告 | jp02 | 1h | 15 | `official_security_feed_summary` | [原始入口](https://errata.rockylinux.org/api/v2/advisories:rss) |
| FreeBSD 安全公告 | jp02 | 12h | 15 | `official_signed_advisory_text` | [原始入口](https://www.freebsd.org/security/feed.xml) |
| SUSE 安全更新公告 | jp02 | 1h | 15 | `official_security_update_metadata` | [原始入口](https://www.suse.com/support/update/) |
| AlmaLinux 安全公告 | jp02 | 24h | 25 | `official_security_metadata_with_package_sample` | [原始入口](https://errata.almalinux.org/) |
| Android 平台安全公告 | jp02 | 12h | 3 | `official_monthly_platform_security_bulletin` | [原始入口](https://source.android.com/docs/security/bulletin/asb-overview) |
| Google Pixel 安全公告 | jp02 | 12h | 3 | `official_monthly_device_security_bulletin` | [原始入口](https://source.android.com/docs/security/bulletin/pixel) |
| Android Automotive OS 安全公告 | jp02 | 12h | 3 | `official_monthly_automotive_security_bulletin` | [原始入口](https://source.android.com/docs/security/bulletin/aaos) |
| Apache HTTP Server 2.4 安全公告 | jp02 | 12h | 15 | `official_vulnerability_section` | [原始入口](https://httpd.apache.org/security/vulnerabilities_24.html) |
| Apache Tomcat 9/10/11 安全公告 | jp02 | 12h | 15 | `official_vulnerability_section` | [原始入口](https://tomcat.apache.org/security-11.html) |
| CVE Program 原始记录 | jp02 | 12h | 30 | `official_published_or_rejected_cve_record` | [原始入口](https://www.cve.org/Downloads) |
| HPE 产品安全通告 | jp02 | 12h | 15 | `official_advisory_feed_summary` | [原始入口](https://support.hpe.com/hpesc/public/api/document/sec_bull_rss_feed) |
| HPE Aruba Networking CSAF 公告 | jp02 | 12h | 10 | `official_csaf_security_advisory` | [原始入口](https://csaf.arubanetworking.hpe.com/) |
| IBM 产品安全公告 | jp02 | 12h | 20 | `official_bulletin_cve_product_index_metadata` | [原始入口](https://www.ibm.com/support/pages/bulletin/search) |
| SonicWall PSIRT 安全公告 | jp02 | 12h | 15 | `official_advisory_feed_content` | [原始入口](https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml) |
| Check Point 产品安全公告 | jp02 | 12h | 20 | `official_product_advisory_affected_versions_metadata` | [原始入口](https://support.checkpoint.com/security-advisories) |
| SolarWinds 产品安全公告 | jp02 | 12h | 15 | `official_advisory_page` | [原始入口](https://www.solarwinds.com/trust-center/security-advisories) |
| Sophos 产品安全公告 | jp02 | 12h | 15 | `official_advisory_feed_summary` | [原始入口](https://www.sophos.com/en-us/security-advisories/feed) |
| Trend Micro / TrendAI 安全公告 | jp02 | 12h | 15 | `official_security_bulletin_index_metadata` | [原始入口](https://success.trendmicro.com/en-US/vulnerability-response/?lang=en&scid=2) |
| JetBrains 已修复安全问题 | jp02 | 12h | 30 | `official_fixed_security_issue_metadata` | [原始入口](https://www.jetbrains.com/privacy-security/issues-fixed/) |
| Intel 官方 CSAF 安全公告 | jp02 | 12h | 10 | `official_csaf_security_advisory` | [原始入口](https://www.intel.com/content/www/us/en/security-center/default.html) |
| AMD 产品安全公告 | jp02 | 12h | 10 | `official_product_security_bulletin` | [原始入口](https://www.amd.com/en/resources/product-security.html) |
| Qualcomm 月度安全公告 | jp02 | 12h | 3 | `official_monthly_chipset_security_bulletin` | [原始入口](https://docs.qualcomm.com/product/publicresources/securitybulletin/) |
| Samsung Mobile 月度安全更新 | jp02 | 12h | 3 | `official_monthly_mobile_security_release` | [原始入口](https://security.samsungmobile.com/securityUpdate.smsb) |
| Wordfence 原始漏洞研究 | jp02 | 12h | 10 | `publisher_vulnerability_research_feed` | [原始入口](https://www.wordfence.com/blog/feed/) |
| WPScan 原始漏洞研究 | jp02 | 12h | 10 | `publisher_vulnerability_research_feed` | [原始入口](https://wpscan.com/blog/feed/) |
| Patchstack 原始漏洞披露与分析 | jp02 | 12h | 15 | `publisher_vulnerability_disclosure_or_analysis_feed` | [原始入口](https://patchstack.com/feed/1.xml) |
| MariaDB Community 安全修复 | jp02 | 12h | 25 | `official_cve_fixed_version_metadata` | [原始入口](https://mariadb.com/docs/server/security/cve/community-server) |
| MongoDB 产品与驱动安全通报 | jp02 | 12h | 15 | `official_security_alert_card` | [原始入口](https://www.mongodb.com/alerts) |
| Kubernetes 官方 CVE 通告 | jp02 | 12h | 15 | `official_cve_feed_content` | [原始入口](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json) |
| Istio 安全公告 | jp02 | 12h | 15 | `official_security_bulletin` | [原始入口](https://istio.io/latest/news/security/) |
| Envoy 官方安全公告 | jp02 | 12h | 15 | `official_public_security_content` | [原始入口](https://github.com/envoyproxy/envoy/security/advisories) |
| Apache Struts 安全公告 | jp02 | 12h | 10 | `official_product_security_bulletin` | [原始入口](https://cwiki.apache.org/confluence/display/WW/Security+Bulletins) |
| Apache Solr 安全公告 | jp02 | 12h | 15 | `official_vulnerability_section` | [原始入口](https://solr.apache.org/security-news.html) |
| Apache Kafka 安全公告 | jp02 | 12h | 15 | `official_vulnerability_section` | [原始入口](https://kafka.apache.org/community/cve-list/) |
| Apache ActiveMQ 安全公告 | jp02 | 12h | 10 | `official_security_announcement_text` | [原始入口](https://activemq.apache.org/security-advisories) |
| Apache Tika 安全公告 | jp02 | 12h | 15 | `official_cve_affected_version_metadata` | [原始入口](https://tika.apache.org/security.html) |
| 新华三 H3C 安全通告 | jp02 | 12h | 15 | `official_advisory_public_fields` | [原始入口](https://www.h3c.com/cn/Service/Online_Help/psirt/) |
| 锐捷产品安全通告 | jp02 | 12h | 15 | `official_product_security_advisory` | [原始入口](https://www.ruijie.com.cn/psirt/) |
| 深信服产品安全公告 | jp02 | 12h | 15 | `official_security_advisory_content` | [原始入口](https://www.sangfor.com.cn/sec_center/bulletins) |
| 绿盟科技原始技术分析摘要 | jp02 | 12h | 10 | `publisher_technical_analysis_excerpt` | [原始入口](https://blog.nsfocus.net/) |
| 山石网科安全公告索引 | jp02 | 12h | 10 | `official_advisory_title_date_link_only` | [原始入口](https://www.hillstonenet.com.cn/support-and-training/psirt/) |
| 奇安信威胁情报中心原始研究 | jp02 | 12h | 10 | `publisher_original_research_content_or_abstract` | [原始入口](https://ti.qianxin.com/blog/) |
| 360 Netlab 原创研究 | jp02 | 6h | 5 | `publisher_original_research_feed_content` | [原始入口](https://blog.netlab.360.com/rss/) |
| 用友产品安全公告 | jp02 | 12h | 15 | `official_product_security_advisory` | [原始入口](https://security.yonyou.com/) |
| 致远互联安全补丁公告 | jp02 | 12h | 10 | `official_public_patch_advisory_fields` | [原始入口](https://cloud.seeyon.com/community/safety-column/security-patch) |
| 银河麒麟 CVE 安全通告 | jp02 | 1h | 15 | `official_cve_description_metadata` | [原始入口](https://support.kylinos.cn/#/security/cve) |
| 统信 UOS 安全公告 | domestic | 1h | 15 | `official_security_advisory_index_metadata` | [原始入口](https://src.uniontech.com/) |
| CNCERT 原始预警与研究报告 | jp02 | 12h | 8 | `issuer_original_public_research_report` | [原始入口](https://www.cert.org.cn/) |
| CVERC 原始调查与预警报告 | domestic | 12h | 8 | `issuer_original_public_research_report` | [原始入口](https://www.cverc.org.cn/) |
| 国家网信办原创网络安全公告 | domestic | 12h | 8 | `issuer_original_security_regulatory_notice` | [原始入口](https://www.cac.gov.cn/wxzw/wlaq/A093705index_1.htm) |
| openGauss 产品安全公告 | jp02 | 12h | 15 | `official_security_bulletin_and_fix_metadata` | [原始入口](https://opengauss.org/zh/security-advisories/) |

## 完整性、首次窗口与使用范围

除 CVE Program 的后续发布增量外，本批大部分渠道读取有限的当前目录窗口，以 ID 和内容指纹去重、发现窗口内修订；不承诺回填全部历史或捕获长期停机期间滑出目录的条目。应结合现有 CVE/NVD/OSV 等渠道补充覆盖，不能把首轮样本数当作漏洞覆盖率。

CVE Program 首次只取最新公开 delta 发布中的 30 条；建立发布边界后处理最近 50 次发布以内的全部待处理 delta，单轮上限 5,000 条。超出窗口/资源上限则失败并保留边界，需运维补采。每个投递批次核对 accepted + duplicates == 提交数；已确认的指纹可逐批保存，但整个发布的游标仅在所有批次确认后推进。测试覆盖 61 条分两批、第二批失败后只重试未确认 11 条。

AlmaLinux 流式读取目录，仅保存最近 25 条安全更新，软件包字段保留最多 40 项样本并记录完整包数；一天一次，避免每轮把大目录加载进小内存。Intel 取较新公告编号的当前窗口；Tomcat 合并支持分支中相同 CVE 的说明。WordPress 三个研究渠道只收发布方自己的技术分析/披露 RSS，不等同于接入它们完整的商业漏洞数据库。绿盟保留公开技术分析摘要，奇安信 PDF 报告保留原始链接和摘要。

SUSE、IBM、Trend Micro、统信、MariaDB 等部分接口是公开目录/版本元数据，保留明确 content_scope；山石只收标题、日期与链接，不复制受限制正文。缺失日期保留为空，不用站点迁移时间冒充首次发布时间。国家网信办只接受“来源：中国网信网”的原始署名，跳过外部转载与专家解读。360 Netlab 排除周报、月报、译文、转载，目前窗口中只剩 1 篇原创文章。

## 需要人工跟进

[可筛选的 CSV 清单](source-access-followup-2026-12-06.csv) 与 [全部候选及采集范围 JSON](source-expansion-2026-12-06.json)。

| 渠道 | 状态/问题 | 本次结果 | 人工下一步 |
|---|---|---|---|
| [Dell](https://www.dell.com/support/security/en-us) | 未接入 / 访问受限 | HTTP 请求及匿名 Chrome 均为 403 Access Denied。 | 用日常人工浏览器确认地区/出口限制，询问厂商 RSS/CSAF 或授权下载入口。 |
| [BeyondTrust](https://www.beyondtrust.com/trust-center/security-advisories) | 未接入 / 访问受限 | HTTP 请求及匿名 Chrome 均为 Cloudflare 403 blocked。 | 人工访问并向厂商确认允许的自动订阅接口。 |
| [360 CERT](https://cert.360.cn/) | 未接入 / TLS 问题 | 普通 HTTPS 和 Chrome 均遇证书校验错误；没有关闭 TLS 校验。 | 核实官网入口和证书链/有效期，待厂商修复后重试。 |
| [信通院](https://www.caict.ac.cn/kxyj/qwfb/bps/) | 未接入 / 访问受限 | HTTP 及 Chrome 均为 412，站点提示触发访问防护并要求稍后重试。 | 人工确认出口是否被限制，联系机构获取公开白皮书订阅入口。 |
| [Juniper](https://supportportal.juniper.net/s/knowledge?language=en_US) | 未接入 / 目录加载问题 | 修正入口后浏览器可见知识库导航，但公告搜索未返回可验证的稳定列表；旧 RSS 说明入口无效。 | 人工打开 Security Advisories 分类并确认公开 RSS/CSAF；区分需登录的支持内容。 |
| [Ivanti](https://hub.ivanti.com/s/searchallcontent?language=en_US#sortCriteria=date%20descending&f-sfkbknowledgearticletypec=Security%20Advisory) | 未接入 / 目录加载问题 | 旧论坛入口迁移；新站匿名 Chrome 可打开搜索外壳，未获得可持续采集的公告结果集。 | 人工确认搜索过滤器及稳定订阅地址，或申请厂商公开接口。 |
| [Progress](https://www.progress.com/trust-center) | 未接入 / 公开目录未确认 | 安全入口转到 Trust Center；要求按具体产品进入支持中心，尝试的 Telerik 安全目录为 404。 | 分别确认 MOVEit、Telerik、WS_FTP 等产品的官方安全公告/RSS 地址。 |
| [Zscaler](https://www.zscaler.com/security-advisories) | 未接入 / 渠道语义待确认 | 旧 trust 公告路径为 404；另一个同名栏目含威胁研究和对外部漏洞防护说明，不能据此当作自家产品 PSIRT。 | 向厂商确认产品安全公告；研究栏目如需接入，先明确原创筛选和使用范围。 |
| [天融信](https://www.topsec.com.cn/) | 未接入 / 公开目录未确认 | 尝试的 /security 为 404；官网可访问，未验证持续更新的一手漏洞公告索引。 | 联系天融信 CERT/PSIRT 获取原创公告订阅或原始研究目录；不接转载周报。 |
| [安恒](https://www.dbappsecurity.com/) | 未接入 / 入口迁移/目录未确认 | 旧域名入口迁移，尝试的 /vul 无有效公告列表；官网可访问。 | 确认安恒 CERT 或研究院原始发布地址/订阅，不用产品营销页面代替。 |
| [达梦](https://www.dameng.com/) | 未接入 / 公开目录未确认 | 尝试的安全公告地址为 404；官网可访问，未确认稳定公开安全公告列表。 | 向达梦支持确认 PSIRT、补丁公告是否需要客户账号和内容使用授权。 |
| [金蝶](https://trust.kingdee.com/security-notice) | 未接入 / 门户数据及使用范围待确认 | 旧 security 域名解析失败；修正后的 PSIRT 页面返回 404 但有门户外壳，未拿到真实公告条目，页面另有转载限制。 | 人工确认新 PSIRT 列表能否加载，及公告元数据/正文用于商用服务的许可。 |
| [蓝凌](https://www.landray.com.cn/) | 未接入 / 公开目录未确认 | 官网可访问，未发现可验证的一手漏洞公告索引。 | 联系蓝凌安全响应/支持，获取正式通告地址或客户订阅授权。 |
| [宝兰德](https://www.bessystem.com/content/939b04ada9a1492d9f1082e26fc09c11/info?p=103) | 未接入 / 仅找到单篇历史公告 | 已在浏览器找到真实 BES 安全升级说明；/security 为 404，尚无持续更新的安全公告索引。 | 请宝兰德提供公告分类入口或订阅；不把固定旧文章伪装成持续运行渠道。 |
| [Wordfence](https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production) | 已接入但范围有限 / 数据库接口需授权 | 原创研究订阅已接入；完整漏洞数据 API 本次返回 401，缺少可用授权。 | 申请 API 凭据并确认商用数据使用条款，再增加数据库渠道。 |
| [WPScan](https://wpscan.com/api/) | 已接入但范围有限 / 数据库接口需授权 | 原创研究订阅已接入；完整 WPScan 漏洞数据库需要 API token/相应许可。 | 提供可用 API 授权和商用许可；研究订阅不能替代全量漏洞库。 |
| [Patchstack](https://patchstack.com/database/) | 已接入但范围有限 / 数据库范围需确认 | 原创研究订阅已接入；完整数据库接口与研究 RSS 的范围不同，未配置数据库授权。 | 向 Patchstack 确认可用接口、套餐和商用授权。 |
| [山石网科](https://www.hillstonenet.com.cn/support-and-training/psirt/) | 已接入但范围有限 / 正文使用限制 | 已接公告标题、原文链接和可用日期；网站正文有商用复制传播限制，本批不复制正文。 | 如需正文，向山石网科确认授权范围。 |

## 原有异常来源

扩容前只读查询：112 个已注册渠道，102 healthy、10 failed。原有异常为 atlassian_security、ccgp_central_procurement、ccgp_local_procurement、cloudflare_blog、cnvdb、freebuf_community、nist_csrc_drafts、seebug_vuldb、tencent_cloud_security、vipread。它们不计入本批新增失败，最终状态另在生产回执中记录。

## 运维与回滚

发布前停相关 collector timer，等待在途任务，备份 .env、profiles、.state 和各 cursor/cache、原代码 Git bundle。先隔离目录只读冒烟、服务端 schema 验证，再增加对应节点 token 的 source scope 与 profile；不复制或输出原始 token。首轮投递、心跳、source-health、调度状态及确认数均写入回执。

新增单源出现问题可从 enabled 移除并加入 disabled，保留已确认游标；整批回滚使用备份代码与旧 profile/scopes，避免覆盖已经确认的状态。应用仓库不部署。生产回执目录：两节点 /home/ubuntu/seclens-ops/20261206-source-expansion-all/。
