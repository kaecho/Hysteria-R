# 配置说明

字段由 [config.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/config.rs) 定义，相对路径按进程工作目录解析。配置语法与官方 Hysteria v2.14.2 对齐；完整字段对照见[官方 v2.14.2 配置字段兼容矩阵](compatibility.md#官方-v2-14-2-配置字段兼容矩阵)，各专题指南见下文链接。

## 严格解析

- **严格解析**：字段名与官方一致且区分大小写；未知字段会报错，并给出最相近字段的建议（如 `sniff.enabled` → `did you mean sniff.enable?`、`tls.sni_guard` → `tls.sniGuard`），错误信息不回显配置值。官方 viper 会静默忽略未知字段，因此拼写错误可能被掩盖。

## 官方开关字段

- **官方开关字段**：`sniff.enable` 是官方字段（**不是** `enabled`）；`mimic.enabled` 与 `realm.portMapping.enabled` 使用 `enabled`。

## 类型选择器与零值

- **类型选择器与零值**：`obfs.type`、`transport.type`、`auth.type`、`congestion.type`、`tls.sniGuard` 等大小写不敏感，并接受上游别名（`auth.type: cmd`/`https`、空 `obfs.type` = `plain` 等）；`0` 与 YAML `null`/空值按上游默认值处理。

## 客户端配置

### 服务端地址与认证

- `server`：`host:port`、`host`（默认 443）、端口段/并集（`host:20000-50000`、`host:443,8443,9000-9100`）、`hy2://`/`hysteria2://` 分享 URI（支持 `sni`、`pinSHA256`、`insecure`、`obfs`、`obfs-password` 与 `ech` 参数；`obfs=plain` 不要求 `obfs-password`），或 Realms URI `realm://`/`realm+http://`（见 [Realms](../guides/realm.md)）。
- `auth`：口令或 `username:password`。

### TLS 与 ECH

- `tls`：`sni`、`ca`、`pinSHA256`、`insecure`、`clientCertificate`/`clientKey`（mTLS）、`ech`（内联 base64/base64 文件/`ech.pem`）；`insecure` 无法绕过 ECH 拒绝；见 [TLS](../guides/tls.md) 与 [ECH](../guides/ech.md)。

### 本地代理监听器

- `socks5` / `http`：`listen`、`username`、`password`、`realm`（HTTP）、`disableUDP`（SOCKS5）；同一地址上可共用端口。SOCKS5 CONNECT/UDP ASSOCIATE；HTTP/1.1 转发/CONNECT/Upgrade + HTTP/2 h2c（见[代理协议边界](limitations.md#代理协议边界)）。

### TCP 与 UDP 转发

- `tcpForwarding` / `udpForwarding`：`listen`、`remote`、`timeout`（UDP 默认 60s，1s–86400s）。

### 透明代理

- `tcpTProxy` / `udpTProxy` / `tcpRedirect`：Linux 透明代理；`autoFirewall: true` 自动安装/清理规则；UDP TProxy `[::]` 为双栈；见[透明代理](../guides/transparent.md)。

### TUN

- `tun`：TUN 模式（`name`、`mtu`、`timeout`、`address`、`route`）；见 [TUN](../guides/tun.md)。

### Realms

- `realm`：`stunServers`、`stunTimeout`、`punchTimeout`、`heartbeatInterval`、`insecure`、`ipMode`、`portMapping`；见 [Realms](../guides/realm.md)。

### Mimic

- `mimic`：`enabled`、`interface`、`xdpMode`、`path`、`extraArgs`；见 [Mimic](../guides/mimic.md)。

### 混淆

- `obfs`：`type` 为 `salamander`、`gecko` 或 `plain`（省略/空等价于 `plain`）；Gecko 支持 `minPacketSize`/`maxPacketSize`（默认 512/1200，≤2048）；见 [Gecko](../guides/gecko.md)。

### 端口跳跃

- `transport.udp`：`hopInterval` 或 `minHopInterval`+`maxHopInterval`（≥5s，无上限；`0s` 视为未设置）；见[端口跳跃](../guides/port-hopping.md)。

### QUIC 与 socket 选项

- `quic`：`maxIdleTimeout`（默认 30s，4s–120s）、`keepAlivePeriod`（客户端默认 10s，2s–60s）、`disablePathMTUDiscovery`、`maxIncomingStreams`（默认 1024，8–1000000）、接收窗口（流默认 8 MiB，连接默认 20 MiB；`init*` ≤ `max*` 且 ≥16 KiB）、`disableChromeParrot`（默认 false，即启用 ChromeParrot）、`sockopts.{bindInterface,fwmark,fdControlUnixSocket}`（仅 Linux 客户端）；见 [ChromeParrot](../guides/chrome-parrot.md) 与[传输、Socket 选项与认证](../guides/network-options.md)。

### 拥塞控制与带宽

- `congestion`：`type` 为 `bbr`（默认）或 `reno`；`bbrProfile` 为 `standard`（默认）/`conservative`/`aggressive`；见 [BBR 与 Brutal](../guides/bbr.md)。
- `bandwidth`：`up`、`down`、`disableLossCompensation`；整数单位为字节/秒，`10 Mbps` 这类字符串单位为比特/秒，非零速率最低为 65536 字节/秒。

### 连接行为

- `lazy`、`fastOpen`：延迟连接与 Fast Open。

## 服务端配置

### 监听地址

- `listen`：`IP:port`、`:port`、`[::]:port`，支持端口段/并集（`:20000-50000`、`[::]:20000-50000`、逗号分隔的并集）并自动安装防火墙重定向（Linux），或 Realms URI `realm://...`（见 [Realms](../guides/realm.md)）。默认 `:443`；主机名会被拒绝；`mimic` 不能与端口段同时使用。

### TLS

- `tls`：`cert`、`key`、`clientCA`（mTLS）、`sniGuard`（默认 `dns-san` / `strict` / `disable`）；静态证书支持热更新；见 [TLS](../guides/tls.md)。启用 `acme` 时，`tls.cert`/`tls.key` 必须留空；未启用 `acme` 时两者均必填。

### ACME

- `acme`：HTTP-01/TLS-ALPN-01/DNS-01、通配符（DNS-01）、Let's Encrypt/staging/ZeroSSL/自定义 directory、EAB、`dir`（未设置时可使用 `HYSTERIA_ACME_DIR`；默认 `acme`）、`listenHost`、`http.altPort`/`tls.altPort`、`caFile`/`insecure`；`type` 省略时使用 legacy 模式（同时启用 HTTP-01+TLS-ALPN-01；可使用 `disableHTTP`/`disableTLSALPN`/`altHTTPPort`/`altTLSALPNPort`），若要仅使用 HTTP-01，请显式设置 `type: http`；见 [ACME](../guides/acme.md)。

### ECH

- `ech`：`keyPath`（`ECH KEYS` 文件）；见 [ECH](../guides/ech.md)。

### Mimic

- `mimic`：外部 Mimic 集成；见 [Mimic](../guides/mimic.md)。

### 认证

- `auth`：`password`、`userpass`（`username:password`，用户名大小写不敏感）、`http`（`url`、`insecure`）、`command`（程序路径）；`type` 大小写不敏感，并接受上游别名 `cmd`/`https`；HTTP 回调 POST `{"addr","auth","tx"}`，期望返回 200 + `{"ok":true,"id":"..."}`（8 秒超时，不跟随重定向）；命令认证的参数依次为地址、凭据与速率，stdout（≤1024 字节）作为用户 ID；见[传输、Socket 选项与认证](../guides/network-options.md)。

### ACL、出站、resolver 与嗅探

- `acl` / `outbounds` / `resolver` / `sniff`：表达式或 legacy ACL、`direct`/`socks5`/`http` 出站、自定义 DNS、HTTP/TLS/QUIC 嗅探与 Geo 自动下载；`sniff` 的开关是官方字段 `sniff.enable`（不是 `enabled`；`mimic.enabled` 与 `realm.portMapping.enabled` 使用 `enabled`）；见 [ACL](../guides/acl.md) 与 [GeoIP/GeoSite](../guides/geoip.md)。

### Masquerade

- `masquerade`：`type` 为 `404`/`string`/`file`/`proxy`，`listenHTTP`/`listenHTTPS`/`forceHTTPS`；`string.statusCode: 0` 默认为 200；见 [Masquerade](../guides/masq.md)。

### 传输、拥塞与带宽

- `obfs`、`quic`、`congestion`、`bandwidth`：与客户端相同；`ignoreClientBandwidth: true` 忽略客户端的带宽声明并切换为自适应控制；`disableUDP: true` 关闭 UDP；`quic.disableStatelessReset` 关闭 stateless reset。

### 超时、测速与流量统计

- `udpIdleTimeout`（默认 60s，2s–600s）、`speedTest`、`trafficStats`。
- `trafficStats`：`listen` 与独立的 `secret`（必须非空）；HTTP `Authorization` 头直接提供密钥；支持 `GET /online`、`GET /traffic`、`GET /traffic?clear=1`、`POST /kick`（用户 ID 的 JSON 数组）与 `GET /`；管理端口为明文 HTTP，仅应在受控的本地网络中访问。

### 连接与会话上限

- 认证前有 10 秒初始化/认证期限；每个服务端进程最多允许 64 个 QUIC 连接，每个连接最多允许 128 个并发代理流与 128 个 UDP 会话，每个本地代理监听器最多允许 256 个 TCP 连接；见[传输、Socket 选项与认证](../guides/network-options.md#连接与会话上限)。

## 相关页面

- [CLI 命令](cli.md)
- [限制与未实现](limitations.md)
- [兼容性与测试记录](compatibility.md)
- [快速开始](../getting-started/quick-start.md)
- [示例配置](../getting-started/examples.md)
