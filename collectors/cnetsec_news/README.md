# 东方安全 · 安全要闻（cnetsec_news）

`cnetsec_news` 读取东方安全[安全要闻](https://www.cnetsec.com/news/)栏目的公开列表，在 SecLens 的「安全新闻」（`security_news`）分组里显示为「东方安全」。

## 收录范围

只收防御性安全要闻：行业政策、标准、行业报告、修复建议、公开披露。

**硬红线**：以下内容一律不收录 —— 攻击复现、PoC、利用链、攻击载荷、漏洞利用方法、恶意样本、完整正文转载，以及 `/news/` 之外的任何栏目。任何有助于漏洞复现、利用开发或自主攻击的内容都不进入 SecLens。

过滤分三层，任一不通过即整条丢弃：

1. 标题白名单：必须命中政策/标准/报告/补丁/修复类句式。
2. 标题黑名单：命中「复现」「利用方法」「PoC」「payload」「攻击实战」等词直接拒绝，且不会发起详情请求。
3. 正文范围检查（只在内存中判断，不保存）：正文出现复现、利用细节、载荷、样本，或含 `pre`/`code`/`iframe` 与指向利用代码的外链时拒绝。「安全公告 / 风险通告」还必须同时给出修复措施（补丁、升级版本等）才收录。

任何一步遇到异常 HTML（验证码页、结构变更）都抛错并以非零码退出，不会被当成「成功但没有更新」。

## 投递字段

| 位置 | 字段 | 含义 |
| --- | --- | --- |
| `source` | `external_id` | 站内数字文章 ID，去重键 |
| `source` | `origin_url` | 东方安全文章原链 `https://www.cnetsec.com/article/<id>.html` |
| `content` | `title` | 标题，取自列表，与详情页标题核对一致 |
| `content` | `summary` | 当前详情页模板没有独立摘要，使用文章标题 |
| `content` | `published_at` | 发布日期，按北京时间换算成 UTC ISO 8601 |
| `content` | `language` | 语言，固定为 `zh` |
| `extra` | `feed_provider` | **媒体来源**，固定为「东方安全」 |
| `extra` | `original_publisher` | **一手出处**，页面「声明：本文来自…」声明的发布方 |
| `extra` | `original_url` | 页面明确给出的原文链接（作者链接或「阅读原文」），没有则省略 |
| `extra` | `author` / `editor` | 页面标注的作者或责编 |

媒体来源与一手出处是两个独立字段，不合并：东方安全是转载媒体，`original_publisher` 才是原文/原报告的发布方（如 `CCIA网安产业联盟`、`CNVD漏洞平台`、`工信微报`）。

详情页的网页描述取自正文首段。正文仅用于内存中的收录范围检查。

## 抓取规则

- 调度：`manifest.schedule = 10800`，即每 180 分钟一次。
- 首次与每次回溯：只保留运行时刻前 7 天内发布的项目。
- 翻页：首页不足时最多再读一页（`/list/1_2.html`），不追第三页。
- 去重：站内数字文章 ID。`/article/<id>.html` 与 `/dfaq_wordpress/?p=<id>` 归一化成同一个 ID。投递确认后才写入 `.state/cnetsec_news.json`，第二轮不会重复投递。
- 访问：只读 `GET`，同站 https，顺序取数，间隔不低于 2 秒并遵守 `robots.txt`（当前站点返回 404，按允许处理）；不跟随站外跳转，不绕过任何限制。
- RSS 与 sitemap 均为 404，因此只走 HTML 列表。

## 验证

```sh
python -m pytest tests/test_cnetsec_news.py -q
python collectors/cnetsec_news/collector.py --dry-run
python run_collectors.py --profile <profile> --dry-run
```

测试使用 `tests/fixtures/cnetsec_news/` 下的精简 HTML 样例，保留列表分页和详情页结构，正文用合成文本代替。`--dry-run` 只解析并打印候选与计数。

## 状态

实现与离线验证完成，尚未部署：生产节点未启用本来源，`SecLens` 服务端无需改代码（ingest 会按 manifest 自动 upsert 来源行）。
