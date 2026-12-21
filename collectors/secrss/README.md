# 安全内参

[发布方入口](https://www.secrss.com/)

安全内参（SecRSS）列表页与文章页。无可用 RSS（/rss、/feed 均 404）：抓取首页 `#article-list` 列表，按日期（近 30 天）筛选后抓取文章页正文。

- 保留标题、日期、栏目、作者、摘要与正文（`article .article-body`）。
- 以聚合转载与译文为主，原文出处以文章页为准，不视为一手来源（`extra.primary_source=false`）。

默认每小时检查一次。在 runner profile 的 `enabled` 中加入 `secrss` 可启用。
