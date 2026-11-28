# Palo Alto Networks

官方资料：https://security.paloaltonetworks.com/

数据接口：https://security.paloaltonetworks.com/rss.xml

在 profile 的 `enabled` 中添加 `paloalto_security`，每小时执行。依赖见 requirements.txt。
使用环境变量 SECLENS_URL、SECLENS_TOKEN。无需浏览器登录或绕过验证码。
状态写入 `.state/paloalto_security.json`，投递确认后才保存；失败时退出非零，下轮继续。
同一状态目录只允许一个 runner 执行，迁移时保留状态文件。
