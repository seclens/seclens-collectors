# 主流产品覆盖扩展（2026-12-05）

本批在 JP02 增加 23 个来源：9 个厂商 RSS/Atom、11 个上游仓库安全公告、curl、NVD、Tesla 美国车辆召回。加上原有 60 个，全局目标为 83 个独立来源，国内节点 52 个、JP02 31 个。只有完成真实入库验收的渠道才计入上线数量；来源数不等于厂商数、产品数或去重 CVE 数。

## 覆盖范围

| 范围 | 已有渠道 | 本批扩展 |
| --- | --- | --- |
| 公有云 | AWS 公告、Amazon Linux、阿里云公告/AVD/Linux、华为；腾讯云存在访问校验故障 | Google Cloud、GKE、AWS 安全研究 |
| 企业办公、终端与身份 | Microsoft MSRC、Apple、Adobe、Oracle、Atlassian、NVIDIA、联想 | Microsoft 安全研究、Keycloak |
| DevOps、容器与供应链 | GitHub Advisory、OSV、Red Hat、Ubuntu、Debian | GitLab、Jenkins、containerd、runc、Moby/Docker Engine、Helm |
| 数据、监控、存储与入口 | 通用漏洞库和上游渠道 | Redis、Elastic、Grafana、Prometheus、MinIO、Traefik、Caddy、curl/libcurl、NGINX 技术动态 |
| 网络设备 | Cisco、Fortinet、Palo Alto、华为等 | NVD 的 CPE 厂商/产品属性补充 |
| 智能汽车 | 暂无专用渠道 | Tesla 美国 NHTSA 召回，包含 OTA 标志及处置建议 |
| 横向漏洞覆盖 | CNNVD、CNVD、JVN、CISA、OSV 等；各源实际健康单独核验 | NVD 修改时间增量、CVE/CVSS/CWE/CPE/参考链接 |

仓库公告：Grafana、Redis、Prometheus、containerd、runc、Moby、Helm、Keycloak、MinIO、Traefik、Caddy。直接读取各项目维护者公开发布的 repository advisories，不把 GitHub issue、未经确认的报告或空仓库计作公告渠道。

Google Cloud/GKE 可能引用同一 CVE，Grafana 的研究与公告也是不同内容渠道。同一 CVE 在 NVD、厂商与 OSV 中出现会保留来源归属；不要把这些条目相加宣称新增唯一漏洞。

## 近 15 日的优先级依据

- Jenkins 2026-11-25 公告包含 Pipeline/Script Security 沙箱绕过、Gradle XXE、Warnings 任意代码执行等，直接影响企业 CI/CD：https://www.jenkins.io/security/advisory/2026-11-25/
- GitLab 2026-11-25 多分支修复公告：https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-6-2-released/
- Elastic 2026-12-01 多个 Kibana 安全更新：https://discuss.elastic.co/t/kibana-8-19-20-9-4-5-security-update-esa-2026-xqrv-4rjr/392163
- Google Cloud 11 月底公告已存在于官方 feed：https://cloud.google.com/feeds/google-cloud-security-bulletins.xml

这些是近期官方发布/更新的依据，不代表已经发现用户环境受影响。Tesla 本次接入的依据是长期产品风险覆盖，没有声称最近 15 日出现新的 Tesla 网络漏洞。

## 数据边界与下一批

Tesla 采用美国监管机构公开接口，覆盖 Model S 2012+、X 2016+、3 2017+、Y 2020+、Cybertruck 2024+ 至下一车型年，按召回编号去重、合并查询涉及车型年。召回涉及的软件、机械、碰撞安全分别保留原文；所有条目归为 vehicle-safety / product-recall，不能默认当作网络攻击漏洞。中国市场专属召回、Roadster、Semi 不在该渠道覆盖范围。官方数据说明：https://www.nhtsa.gov/nhtsa-datasets-and-apis

后续重点是 VMware/Broadcom、Citrix、F5、HPE/Aruba、Dell、IBM、SAP、Juniper、SonicWall、Check Point、Intel/AMD/Qualcomm、OpenSSL/OpenSSH、PostgreSQL、Apache，以及国内 OA/协作、数据库、中间件、堡垒机与虚拟化厂商（如泛微、致远、蓝凌、用友、金蝶、深信服、奇安信、天融信、山石、绿盟、达梦、人大金仓、麒麟、统信、宝兰德、东方通）。这些产品可以先由 NVD/CNNVD/国家级及现有厂商渠道补充，但不能宣称每家都已有独立稳定采集器。国内智能汽车可另扩展市场监管总局召回公告，覆盖比亚迪、吉利/极氪、理想、小米、蔚来、小鹏和中国 Tesla。

探测发现：VMware 旧 RSS、Mozilla 旧 feed、PostgreSQL 旧 news.rss、SUSE 旧 RSS 均失效；Arista、Citrix、IBM 的猜测 RSS 路径返回 HTML；Vault、Consul、Kubernetes、Ansible、OpenSSL、Tomcat、CPython 等仓库未在 repository advisories 接口返回公开记录。它们没有纳入本批专用来源；这是接口覆盖缺口，不表示这些产品没有漏洞。优先寻找现行官方公告/API、CSAF、OSV、邮件列表归档，再制定稳定解析器。

## 轻量运行与检查点

- 单并发，保持 JP02 的 MemoryMax=384M、CPUQuota=50%，不部署浏览器。保留 Caddy、tfLink、清理 cron、SSH、DNS、时间同步。
- 每个来源使用 slug 哈希生成固定调度锚点，把 1 小时/4 小时/6 小时/12 小时/24 小时周期分散到全天；timer 每 5 分钟只检查到期任务。
- GitHub 匿名预算按节点共享。11 个仓库每 6 小时运行，bootstrap 各 20 条，后续按 updated 时间拉取、保留边界相同时间记录，最多 5 页，积压超限报错并保留断点。403/429 不伪装为空数据，也不循环重试冲击上游。
- RSS bootstrap 最多 30 条，Jenkins 12 篇完整正文且缓存 24 小时；其他 RSS 明确 content_scope=feed_summary，即使 feed 提供较长正文也不冒充已拉独立详情。NGINX 通用博客仅保留标题匹配安全、TLS、量子加密、认证等主题的条目。
- curl 完整小目录按内容指纹增量；Tesla 每天一次、请求间隔至少 1 秒，整轮查询完整成功才提交。
- NVD 首次回溯约 1 小时，索引延迟 5 分钟，窗口重叠 5 分钟，后续每次向前最多 6 小时。不做全量历史导入。每轮窗口最多 200 条，密集时缩短时间窗，确保拿到完整窗口而非截掉分页后跳到最新时间；请求间隔至少 6.2 秒。只有 accepted+duplicates 全部确认才推进 modified_through。重叠区本身过密时显式失败，需运维调整容量，不丢弃数据以制造成功。
- 所有新检查点只写 `.state/`，符合 systemd 写路径限制；不改其他节点游标。

## 发布与回滚

先暂停 JP02 timer，等待在途服务结束，备份 `.env`、profiles、`.state`、旧游标、systemd 配置和 Git bundle。部署从 canonical origin/main 推送后生成的 bundle，原节点 token 的 allowed_slugs 由原 8 扩到已验证的 31，保留 raw token 的唯一节点副本。

真实取数无入库冒烟、服务端 schema 校验、测试通过后再启用新源。首次真实投递核对每个来源 accepted+duplicates、正文、origin_url、CVE/安全类别、检查点及健康心跳；检查 Caddy/tfLink HTTPS 仍返回 200。国内 52 个 enabled 保持不变。

回滚本批仅需暂停 JP02 timer、等待在途任务结束、恢复旧代码和旧 enabled 列表，再收窄 token 范围；新增断点及已经确认的数据保留。不要恢复过期状态覆盖新断点，不要停用 Caddy/tfLink，不要重新在国内节点同时启用已迁移的 3 个来源。
