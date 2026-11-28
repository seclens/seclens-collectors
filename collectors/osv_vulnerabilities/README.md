# OSV

官方资料：https://google.github.io/osv.dev/data/

数据接口：https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv

在 profile 的 `enabled` 中添加 `osv_vulnerabilities`，每小时执行。依赖见 requirements.txt。
使用环境变量 SECLENS_URL、SECLENS_TOKEN。无需浏览器登录或绕过验证码。
状态写入 `.state/osv_vulnerabilities.json`，投递确认后才保存；失败时退出非零，下轮继续。
同一状态目录只允许一个 runner 执行，迁移时保留状态文件。

OSV 首次默认从最近 24 小时开始，每轮最多处理 100 条修改，后续依照修改时间和 ID 继续。
可用 OSV_INITIAL_LOOKBACK_HOURS、OSV_MAX_RECORDS 调整；不会拉取整个漏洞库。
状态必须连同 `cursor` 保留，已撤回记录会通过 extra.withdrawn 标识并更新原记录。

默认覆盖 PyPI、npm、Go、Maven；用 OSV_ECOSYSTEMS 逗号分隔配置生态列表，避免首次灌入整个 OSV 数据集。
