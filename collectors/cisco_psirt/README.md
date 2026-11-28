# Cisco PSIRT

官方资料：https://sec.cloudapps.cisco.com/security/center/rss.x?i=44

数据接口：https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml

在 profile 的 `enabled` 中添加 `cisco_psirt`，每小时执行。依赖见 requirements.txt。
使用环境变量 SECLENS_URL、SECLENS_TOKEN。无需浏览器登录或绕过验证码。
状态写入 `.state/cisco_psirt.json`，投递确认后才保存；失败时退出非零，下轮继续。
同一状态目录只允许一个 runner 执行，迁移时保留状态文件。
