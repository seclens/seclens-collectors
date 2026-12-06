# JP01 轻量采集节点

用户于 2026-12-06 授权将 `ubuntu@152.70.108.37` 用于 SecLens 采集，参考 JP02。节点有约 1 GiB 内存、两个共享 vCPU，业务进程受 supervisor 等原机制管理；不能假设所有业务都有同名 systemd 单元。

## 必须保护的业务

Caddy、Nginx（如存在）、supervisor、gost、cloudflared 以及原有监听端口和配置全部保留。不替换反向代理、不使用 80/443、不安装浏览器常驻进程。部署前后核对受保护配置 SHA-256、进程 PID 与监听地址。

nezha-agent 已获用户单独卸载授权；停止和禁用单元后，仅移除探针二进制、探针配置和其 systemd 单元。私有备份和保护核验回执在 `/home/ubuntu/seclens-ops/20261206-global-expansion/`，不放入 Git。

## Collector 约束

- 仓库路径 `/home/ubuntu/seclens-collectors`，canonical origin `git@github.seclens:seclens/seclens-collectors.git`。
- 从已经推送并验证的 Git bundle 建立 checkout，不复制 GitHub 私钥。
- 单并发、低 CPU / I/O 优先级，CPU 上限 25% 单核，内存硬上限 256 MiB、软阈值 192 MiB；没有 swap 依赖。
- 只允许 `.state/` 写入。新 collector 的检查点、缓存统一在该目录；需要不同目录的遗留来源不能直接迁移到本单元。
- 安装请求与 HTML 解析依赖；仅为需要处理官方 PDF 的适配器安装 pypdf。单个大文件有下载和解析边界，不能假设 PDF 全文永远可提取。
- 独立的 Collector Token 仅授权本节点分配来源。令牌仅存 mode-0600 `.env`，不复用 JP02 或国内原始令牌。
- 首轮真实入库及重复运行验证后再启用 timer；定时器与 JP02 错开两分钟。

国内来源优先交国内节点。海外来源在 JP01 / JP02 间按实际网络、资源与任务时长分配，保持一个 slug 只由一个节点调度；迁移时保存原游标、已确认指纹和调度状态。

## 验收和回退

验收包括新来源入库、来源心跳、断点、空跑不重复投递、节点资源限制和业务保护核验。失败来源进入逐项清单，不能只配置一个空的健康来源。

回退先停止 JP01 timer 并等在途任务结束，再撤销其来源所有权和 token 授权。已确认状态与入库数据保留；只有迁移来源需要按已保存状态恢复原节点，禁止双采。
