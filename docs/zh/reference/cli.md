# CLI 命令

本页说明 Hysteria-R 的命令行接口：配置加载、命令、全局选项、日志，以及原型阶段的固定目标模式。命令涉及的字段见[配置说明](configuration.md)；快速上手演练见 [README](https://github.com/kaecho/Hysteria-R/blob/main/README.zh-CN.md)。

## 配置加载

支持 YAML 与 JSON 配置。未指定 `-c` 时，按以下顺序查找配置文件：

1. `./config.yaml`
2. `./config.yml`
3. `$HOME/.hysteria/config.yaml` 或 `$HOME/.hysteria/config.yml`
4. `/etc/hysteria/config.yaml` 或 `/etc/hysteria/config.yml`

若均不存在，命令会以 `reading config.yaml` 报错。未知字段会被拒绝（字段名严格区分大小写）。全部字段见 [config.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/config.rs)、[配置说明](configuration.md)与各专题指南。

## 命令

| 命令 | 用途 |
| --- | --- |
| `client -c client.yaml` | 运行所有本地监听器（SOCKS5/HTTP/转发/TProxy/Redirect/TUN）。`lazy: true` 在首个请求时才建立连接；`fastOpen: true` 将目标连接确认推迟到首次读取；`--qr` 已弃用（将 URI 日志与二维码打印到 stdout）。见 [TUN](../guides/tun.md)、[透明代理](../guides/transparent.md)与[端口跳跃](../guides/port-hopping.md)。 |
| `server -c server.yaml` | 启动服务端；默认监听 `:443`；未配置 ACL 时，已认证用户默认直连；支持端口段/自动防火墙、Realms、Mimic 与 masquerade HTTP/HTTPS 监听。见 [Realms](../guides/realm.md)、[Mimic](../guides/mimic.md)、[Masquerade](../guides/masq.md)与[端口跳跃](../guides/port-hopping.md)。 |
| `check [--server] -c config.yaml` | 解析并校验配置、证书、ACL/Geo 数据、ECH/ACME/出站/resolver/嗅探以及 TUN/透明代理/Mimic 字段；不绑定端口，也不访问网络（`--server` 用于服务端配置）。见[配置说明](configuration.md)。 |
| `share [-c client.yaml] [--notext] [--qr]` | 生成包含口令的分享 URI；`--qr` 在终端显示二维码；`--notext --qr` 仅显示二维码；输出应视为敏感信息。 |
| `ping [ADDRESS] -c client.yaml` | 不带地址时：报告认证后的 QUIC RTT（`RTT X.XX ms`）；带地址时：经代理向目标执行 TCP ping（`TCP connect X.XX ms`）。 |
| `speedtest -c client.yaml` | 要求服务端启用 `speedTest`；默认每个方向按时间测 10 秒（可用 `--duration` 修改）；`--data-size N`（非零）切换为按数据量模式；支持 `--skip-upload`、`--skip-download` 与 `--use-bytes`（以 MB/s 输出）。 |
| `cert [--host a,b] [--cert server.crt] [--key server.key] [--valid-for 365d] [--overwrite]` | 生成自签证书（P-256）、私钥（0600）、SHA-256 指纹与示例 TLS 配置；`--host` 接受逗号分隔的 DNS/IPv4/IPv6；默认主机名为系统主机名（获取失败时回退到 localhost）；默认拒绝覆盖。见 [TLS](../guides/tls.md)。 |
| `ech --public-name NAME [--config-id N] [--max-name-length N] [--aead LIST]... [-o ech.pem] [--overwrite]` | 生成 X25519/HKDF-SHA256 ECH 密钥（`ECH KEYS` + `ECH CONFIGS`，0600）并打印示例服务端/客户端配置；输出与官方 `hysteria ech` 一致（随机密钥除外）；`--aead` 可重复指定或使用逗号分隔。见 [ECH](../guides/ech.md)。 |
| `acl translate [FILE\|-]` | 将 legacy ACL 文本转换为等价的 `acl.rules` YAML；使用 `-` 或省略参数时从 stdin 读取；输出与官方逐字节一致（已覆盖的测试用例）。见 [ACL](../guides/acl.md)。 |
| `acl test <host:port> [-c server.yaml] [--proto tcp\|udp] [--auth ID] [--client IP[:port]] [--ipv4 IP] [--ipv6 IP] [--no-resolve]` | 模拟服务端的解析/ACL/出站选择，并打印 `Request/Resolved/Rule/Outbound[/Hijacked]`；不会连接目标；会调用 `warm_geo`（可能下载 Geo 数据）。见 [ACL](../guides/acl.md)。 |
| `check-update` | 查询 GitHub Releases API 并报告是否有新版本可用；失败时以非零状态退出。 |
| `version` | 打印版本（`hysteria-r 0.4.2`）。 |

## 全局选项

| 选项 | 环境变量 | 取值 | 默认值 |
| --- | --- | --- | --- |
| `-l`, `--log-level` | `HYSTERIA_LOG_LEVEL` | `debug`, `info`, `warn`, `error` | `info` |
| `-f`, `--log-format` | `HYSTERIA_LOG_FORMAT` | `console`, `text`, `json` | `console` |
| `--disable-update-check` | `HYSTERIA_DISABLE_UPDATE_CHECK=1/true/yes` | — | — |

## 日志

日志写入 stderr，格式与官方 Hysteria v2.14.2（zap）一致：

### Console 格式

- `console`：`RFC3339 本地时间<TAB>彩色大写级别<TAB>消息<TAB>{"field": value}`（INFO 蓝色、DEBUG 品红、WARN 黄色、ERROR/FATAL 红色；字段为带空格的 JSON，例如 `2027-01-01T12:15:51+08:00	INFO	connected to server	{"addr": "1.2.3.4:443", "udpEnabled": true, "tx": 0, "count": 1}`）。

### JSON 格式

- `json`：紧凑 JSON，键顺序为 `level`、`time`（epoch 毫秒浮点数）、`msg`、字段；例如 `{"level":"info","time":1798776951033.3164,"msg":"server up and running","listen":"0.0.0.0:443"}`。

### 日志级别与生命周期事件

- `FATAL` 始终输出（配置/启动/命令失败等顶层错误，退出码 1）；`--log-level error` 仍会显示 FATAL。
- `--log-level info` 输出官方生命周期事件：`client mode`、`connected to server`、`SOCKS5 server listening` / `HTTP proxy server listening` / `TCP|UDP forwarding listening` / `TCP|UDP transparent proxy listening` / `TCP redirect listening` / `TUN listening`、`server mode`、`server up and running`、`client connected` / `client disconnected`、`realm registered` / `realm deregistered`、`ECH enabled ...`、`masquerade HTTP(S) server up and running`、`traffic stats server up and running`、`received signal, shutting down gracefully`、`server stopped`、`update available` 等。
- `--log-level debug` 还会额外输出 `SOCKS5 TCP/UDP request|closed|error`、`HTTP CONNECT|HTTP request|closed|error`、`TCP|UDP request|closed|error`、`TUN TCP/UDP ...`、透明代理/Realm 的请求与关闭事件等。

### 旧版日志行与绑定地址

- 旧版裸 `server ready ...`、`client ready ...` 与 `TUN listening on ...` 日志行不再输出；脚本与测试改为解析 `server up and running` 的 `listen` 字段，以及各监听器 `... listening` 日志中的 `addr` 或 `interface` 字段（`server up and running` 与监听器日志报告实际绑定的地址，便于处理 `listen: ...:0`）。

### 调试环境变量

- 未显式指定日志级别时，`HYSTERIA_BRUTAL_DEBUG`/`HYSTERIA_BBR_DEBUG`/`HYSTERIA_REALM_DEBUG`/`HYSTERIA_TUN_DEBUG` 会把默认日志级别提升为 debug；BBR/Brutal/TUN 的调试输出走统一 logger（console 与 json 均可用）。

## 校验与监听器要求

- `client` 至少需要一个本地监听器：`socks5`、`http`、`tcpForwarding`、`udpForwarding`、`tcpTProxy`、`udpTProxy`、`tcpRedirect` 或 `tun`。
- `check` 会加载证书、ACL/Geo 数据与 ECH 密钥，但不发起网络连接；`check --server` 不校验端口是否已被占用。

## 固定目标模式

两端还保留了原型阶段的固定目标参数模式，使用 `HYSTERIA_AUTH` 环境变量；该模式不与配置文件混用：

```sh
./target/release/hysteria-r server --listen 127.0.0.1:8443 \
  --cert server.crt --key server.key --target 127.0.0.1:9000 --udp
./target/release/hysteria-r client --server 127.0.0.1:8443 --sni localhost \
  --ca server.crt --listen 127.0.0.1:19000 --target 127.0.0.1:9000 --udp
```

## 相关页面

- [配置说明](configuration.md)
- [限制与未实现](limitations.md)
- [开发、测试与发布](development.md)
- [兼容性与测试记录](compatibility.md)
