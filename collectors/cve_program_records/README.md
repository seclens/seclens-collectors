# CVE Program 原始记录

原始发布者：CVE Program；官方仓库 CVEProject/cvelistV5 的公开发布 delta。

首次仅取最新 delta 中 30 条并建立发布边界；后续处理最近 50 次发布范围内的全部待处理 delta，单轮上限 5,000 条。超过窗口或资源上限会失败并保留边界，需人工补采，不会静默跳过。不是全部历史漏洞镜像。

每批 accepted + duplicates 必须等于提交数，才保存该批指纹。只有全部批次确认后才保存 release_tag；中途失败重试只投递尚未确认的记录。内容为官方 PUBLISHED 或 REJECTED CVE JSON，保留状态和原始 URL。

运行 `python collectors/cve_program_records/collector.py`；从环境取得 ingest 凭据，状态保存在 `.state/`，不要提交到 Git。
