# TC260 标准征求意见

从官网新版“标准征求意见”页面使用的公开 API 采集：
`https://www.tc260.org.cn/tc260/bzzqyj/yjzj_list.shtml`。
旧 `/portal/suggestion` 仍可访问，但内容停留在 2026 年 8 月；新版通过 `projectOpinion/list` 动态加载。

- 分页读取全部公开征求意见记录，包含已结束项目；每页 50 条，上限 1,000 条，目录缺页、总数变化、业务错误和详情 ID 不一致都会失败，不会把部分目录当作完成。
- 每条记录读取官方 `standard/getProject/<id>`，保留公告与标准名称、项目内容、适用范围、起止日期及官方公开附件链接。只白名单采集公开项目字段，不复制接口中的个人联系方式或后台审计字段。
- 发布时间使用官方 `projectOpinion.sTime`，按北京时间解释；截止日期、CMS 创建时间和附件更新时间不冒充发布时间。
- 内容范围为 `issuer_public_consultation_and_project_fields`。旧项目未提供公开附件时明确记录零附件，仍保留其已公开的项目字段；不声称已取得 PDF 正文。附件链接不等于已下载附件。
- 使用 `.state/tc260_consultations.json` 保存已确认指纹，按记录内容发现修订。每批 `accepted + duplicates == 提交数` 后才保存该批状态。部分失败可重试尚未确认的记录。
- 原有 `.cursor` 保留作回滚依据，新版不会按旧列表首条游标跳过新版网站的数据。
- 官网详情短期缓存 24 小时，列表更新会刷新对应条目。建议每 4 小时运行。

运行：`python collectors/tc260_consultations/collector.py`。从环境读取 `SECLENS_URL` 和 `SECLENS_TOKEN`；不提交运行配置和状态文件。
