# Dragos Blog（OT/ICS 威胁研究）

[发布方入口](https://www.dragos.com/)

Dragos 博客列表页 HTML 抓取 + 详情页正文（RichTextArticleBody）。RSS blog.rss 仅有季度报告，因此采用 HTML。

默认每 12 小时检查一次。在 runner profile 的 `enabled` 中加入 `dragos_blog` 可启用。
