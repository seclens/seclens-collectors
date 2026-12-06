# 操作系统级采集节点巡检

2026-12-06 按用户要求安装独立的 `seclens-collector-inspection.timer` / `.service`，在国内采集节点、JP01 和 JP02 每周二、周五北京时间 02:00 自检，不依赖本地 Mac 或 Lark bridge。日本节点使用明确的 `Asia/Shanghai` 日历表达式，保留系统 UTC 时区。

程序位于 `/opt/seclens-inspection`，配置和程序由 root 所有，以 `ubuntu` 身份运行；结果和问题登记保存在 `/var/lib/seclens-inspection`。检查生产 profile 实际启用来源、scheduler、timer 和磁盘；oneshot 服务在采集间隔期 inactive 不算故障。仅对意外停止且仍 enabled 的调度单元恢复，对严重过期且没有在途任务的调度触发原有 due-only runner，不强制重放、不改变来源启停、周期或游标。

节点使用新建的受限上传身份把本轮脱敏 JSON 回传应用服务器。身份只允许固定报告接收命令，不能执行远程运维命令；没有复制原 SSH 私钥。主机密钥固定校验，原业务 `.env`、profile、状态文件和 Caddy / tfLink 均保留。主服务器统一登记来源异常，并与服务端入库 / 心跳交叉核验。

完整实现与策略维护在服务端仓库 `scripts/inspection/`、`docs/systemd/`、`docs/operations/scheduled-production-inspection.md`。应用端独立 Codex 智能分析在安装时发现登录授权已失效，已明确登记；节点基础自检、有限恢复与回传不受影响。不要以“timer active”声称所有来源健康或智能分析可用。

```sh
systemctl list-timers seclens-collector-inspection.timer
sudo systemctl start --no-block seclens-collector-inspection.service
journalctl -u seclens-collector-inspection.service --since today
sudo systemctl disable --now seclens-collector-inspection.timer
```

原业务 `seclens-collectors.timer` / `seclens-collectors-jp01.timer` / `seclens-collectors-jp02.timer` 与本巡检 timer 是不同的单元，不能互相替换或停错。
