# Have I Been Pwned 泄露公告

[发布方入口](https://haveibeenpwned.com/)

Have I Been Pwned 官方泄露公告 RSS（20 条），只收已核实的公开泄露事件，标题带受影响账号数并解析到 `extra.breached_accounts` 与 `extra.breach_name`。

限制：只收已核实泄露，时效滞后于暗网线索；更新不固定（数天到数周）。

默认每 6 小时检查一次。在 runner profile 的 `enabled` 中加入 `hibp_breaches` 可启用。
