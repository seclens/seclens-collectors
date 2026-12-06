# Trellix 研究页浏览器记录复核（2026-12-06）

## 结论

用户提供的 `Research_Trellix_Stories-2026-12-06T03-19-24-390Z.json` 网络记录确认，`https://www.trellix.com/blogs/research/` 在该浏览器会话返回 HTTP 200，标题为 `Research | Trellix Stories`。页面另行通过 JSON 接口加载文章。此前采集节点 HTTP 403 和本机自动浏览器错误不能证明该网站整体不可达，也不能据此推断研究内容需要 support 账号登录。

当前仍未启用 Trellix 自动采集：需要先完成采集节点不依赖个人浏览器会话的持续访问及原文取数验证。这次目录响应不等于已入库，也不证明所有详情正文均可获取。

## 实际目录接口

研究文章列表（GET；省略前端时间戳参数）：

```text
https://www.trellix.com/corpcomsvc/topicslisting?q=&newsPagePath=%2Fcontent%2Fmainsite%2Fen%2Fblogs%2Fresearch
```

记录中返回 HTTP 200，根字段 `topics` 包含 376 条、376 个不同 URL。字段为 `title`、`summary`、`thumbnail`、`url`、`target`、`releaseDate`。其中 369 条日期可按 `%b %d, %Y` 解析，7 条未给日期，67 条没有摘要；不能把缺失日期替换成抓取时间。本次响应中可解析的发布日期范围为 2018-11-08 至 2026-11-18，仅代表此次目录快照。

返回 URL 使用 `/content/mainsite/en/blogs/research/...html` 的 CMS 内部路径。页面展示路径与文章 canonical 应从官方页面或接口验证，不凭目录字符串声称详情已成功读取。

最近文章接口（厂商路径 `Warpper` 为原拼写）：

```text
https://www.trellix.com/corpcomsvc/getRecentBlogsFromWarpper?blogsCount=5
```

记录中返回 HTTP 200，`SearchResult` 有 5 条，包含 `title`、`url`、`releaseDate`、`content_description`、`digest`。它混有 `/blogs/platform/` 和 `/blogs/research/` 文章，不能把全部结果直接当作研究情报。

## 无个人会话复测

| 环境 | 研究目录接口 | 最近文章接口 |
| --- | --- | --- |
| 本机，普通 HTTP 客户端 | HTTP 403 | HTTP 403 |
| JP02，普通 HTTP 客户端 | HTTP 403 | HTTP 403 |
| 国内采集节点，普通 HTTP 客户端 | HTTP 403 | 超时 |

上述请求未携带 Cookie 或 Authorization。补充常规浏览器 User-Agent、Accept、Referer、X-Requested-With 后，本机和 JP02 的研究目录请求均超时；单独修改常规请求头尚未恢复访问。全新 Chrome 会话访问研究页发生 `ERR_HTTP2_PROTOCOL_ERROR`；该次页面内 API 调用因导航销毁上下文而未完成，不应记成一次 API 403。尚不能仅凭这些差异确定是网络、浏览器会话还是站点访问策略所致。

原始记录含会话及跟踪数据，只保存在权限受限的运维目录 `/Users/william/seclens-ops/20261206-trellix-browser-evidence/`，不提交原始请求头、Cookie、CSRF 值或遥测内容。复测没有重放个人会话。后续优先核对官方订阅、公开 API 使用条件或可长期运行的正常浏览器访问路径；不把静态导出文件伪装成持续采集来源。

## Support / PSIRT 单独跟进

用户提示 `support.trellix.com` 可能需要登录，本次记录只包含研究页，未证明支持门户是否全部要求登录，也未证明安全公告是否另有公开入口。问题清单分别记录研究目录的自动化访问限制和产品公告公开入口待确认；不把 support 认证需求套用到研究页。
