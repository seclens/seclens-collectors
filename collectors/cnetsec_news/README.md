# 东方安全 · 安全要闻（cnetsec_news）

`cnetsec_news` 读取东方安全[安全要闻](https://www.cnetsec.com/news/)栏目的公开列表，在 SecLens 的「安全新闻」（`security_news`）分组里显示为「东方安全」。

## 收录条件与判断方式

收录判断由 Python 正则和 HTML 解析完成，全程无需 LLM。[采集程序](collector.py)

1. 从「安全要闻」列表取候选，最多读两页，每页最多 10 条。按站内文章 ID 跳过已经确认投递的记录。
2. 用标题匹配网络安全政策、法规、标准、行业或研究报告、补丁和修复公告。产品测评、峰会、沙龙和攻击复现类标题会在这一阶段被过滤。
3. 到详情页核对标题和发布时间，只收采集时点往前 7 天内发布的文章。正文有攻击复现、PoC、恶意样本、代码块、嵌入框架或利用代码链接等迹象时跳过。安全公告和风险通告还要出现补丁、升级或缓解措施等表述。

规则依据字面表述。同一主题换一种标题写法可能漏收。详情正文只在内存里用于检查和提取署名、出处。抽查的网页描述来自正文首段，因此摘要直接用标题。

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

## 抓取规则

- 调度：`manifest.schedule = 10800`，即每 180 分钟一次。
- 列表提供有效的「下一页」链接时，读取 `/list/1_2.html`。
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

### 采集成功但没新增

`listed` 是本轮读到的不同文章 ID 数，`seen` 是已经确认投递、因此直接跳过的数量，`excluded` 是被标题、时间或内容规则排除的合计。成功心跳、`accepted=0` 表示本轮没有新增入库。列表或详情页结构异常、详情时间缺失等解析错误会以非零状态退出。

2026 年 12 月 10 日首轮生产采集读取两页共 20 条，服务端确认心跳成功，新增 0 条。11 月 27 日发布的产业分析报告符合主题，发布时间超出了当次的 7 天窗口。

## 状态

2026 年 12 月 10 日已在国内生产采集节点启用。公开来源归档在首条合格文章入库后可访问。
