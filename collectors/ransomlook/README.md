# RansomLook

[发布方入口](https://www.ransomlook.io/)

RansomLook 开源勒索团伙/受害者跟踪 RSS（最近 50 条）。标题 `Victim By group` 解析到 `extra.victim` / `extra.group`；链接中的双斜杠已规范化。

限制：与既有 `ransomware_live` 主题重叠，属交叉验证用途；条目不定期重复（按 RSS guid 去重）。

默认每小时检查一次。在 runner profile 的 `enabled` 中加入 `ransomlook` 可启用。
