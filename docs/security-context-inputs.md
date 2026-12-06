# 标准安全字段的采集输入（2026-12-07）

服务端按 `source_slug + external_id` 保持原公告身份，保留厂商正文、extra 与 raw，在入库时生成 `extra.normalized_security`；读取 API 同时提供顶层 `security`。旧采集请求兼容，不需要全部插件同时升级。此保留名称由服务端重新计算，采集器不应填写它。

完整契约及 JSON Schema 位于主仓库 `docs/contracts/security-context-v1.md` 与 `security-context-v1.schema.json`。`known_affected` 等是发布方的产品影响陈述，不代表已扫描或确认某客户资产；`asset_impact` 固定为 `not_evaluated`。正文中的 CVE 提及与每个产品自己的 CVE 关联分开。版本表达保留原语义，不把不同分支、OSV 多区间或不同 CVE 的修复版本拼接成一个范围。

## 本轮采集补强

- `opencloudos_security`：完整官方 CSAF/VEX 保存在 `extra.advisory_data = {"format":"csaf","data":...}`；正文长度限制不会再导致机器可读产品与修复关系丢失。明细响应按既有缓存和完整确认机制投递。
- `anolis_security`：同样保留经筛选的官方勘误数据，格式为 `anolis`，剔除后台操作人员等字段。按系统/架构保留更新 RPM 工件；不据此推断所有更旧的软件包都受影响。
- `apache_tomcat_security`：正文保留对应分支的官方修复版本标题，包括“not yet released”状态。服务端同时输出条件与警示，不能把未来构建当作已发布补丁。

source manifest 版本分别升为 1.0.1、1.0.1、1.0.2。投递指纹变化会更新既有记录，原有身份、游标、来源归属和调度周期保持。其余采集器由服务端处理现有 GHSA/OSV、完整历史 CSAF JSON、明确的官方版本区段等；无法可靠识别时输出未知/部分结构化，禁止填写猜测的产品、修复版本或发布日期。

采集侧 355 项隔离测试通过；新增针对性测试涵盖完整结构化输入保留、人员信息剔除、未发布修复版本及多分支 CVE 保留。生产上线与全库补全结果在主仓库契约文档登记。
