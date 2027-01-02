# 配置客户端

本教程配置 Hysteria-R 客户端、启动其本地代理，并让常见应用通过隧道连接。内容还涵盖分享链接、TUN 模式、转发与故障排查。生产服务端请见[部署服务端](server-deployment.md)。

::: tip 前置条件
- 已在本地安装 `hysteria-r` 二进制（见[安装](installation.md)）。
- 服务端地址与凭据：域名或 IP 及端口、认证密钥（或 `username:password`），以及受信任的证书、自定义 CA、证书指纹（`pinSHA256`）或服务端管理员提供的分享 URI 之一。
:::

## 1. 编写客户端配置

在同一个本地端口上提供 SOCKS5 与 HTTP 代理的最小配置：

```yaml
# client.yaml
server: vpn.example.com:443
auth: "user:password"
tls:
  sni: vpn.example.com
socks5:
  listen: 127.0.0.1:1080
http:
  listen: 127.0.0.1:1080
```

- `server` 接受 `host:port`、`host`（默认 443）、端口段/并集（`host:20000-50000`、`host:443,8443,9000-9100`），或 `hy2://`/`hysteria2://` 分享 URI。
- `auth` 为口令或 `username:password`。由服务端决定接受哪种认证模式（`password`、`userpass`、HTTP 或 command）；见[认证方式](../guides/network-options.md#认证方式)。
- `tls.sni` 是用于校验服务端证书的名称，默认取服务端主机名。服务端 `tls.sniGuard` 默认值（`dns-san`）要求它匹配证书中的 DNS SAN。
- 如果服务端使用公共 CA（例如 Let's Encrypt）且 `tls.sni` 与证书匹配，则无需配置 `tls.ca`。
- 自签或私有 CA 请设置 `tls.ca: server.crt`（或 `pinSHA256`）。`tls.ca` 会替代系统信任库，因此仍需的其他根证书也要写入该文件。

### 使用分享 URI

`hysteria-r share -c client.yaml` 会打印一个 `hysteria2://` URI，包含地址、凭据与支持的选项（`sni`、`insecure`、`pinSHA256`、`obfs`、`obfs-password`、`ech`）。它不会嵌入 `tls.ca` 或客户端密钥，且 URI 包含你的凭据——请将其视为机密。

```sh
hysteria-r share -c client.yaml
# hysteria2://user%3Apassword@vpn.example.com:443/?sni=vpn.example.com

hysteria-r share -c client.yaml --qr           # 同时显示终端二维码
hysteria-r share -c client.yaml --notext --qr  # 仅显示二维码
```

你可以把 URI 直接粘贴到 `server` 中；客户端会在加载配置时展开它：

```yaml
server: "hysteria2://user%3Apassword@vpn.example.com:443/?sni=vpn.example.com"
tls:
  ca: /etc/hysteria-r/server.crt   # 使用公共 CA 时可省略
socks5:
  listen: 127.0.0.1:1080
```

端口并集会被保留在 URI 中，但跳跃间隔不会；如有需要，请在客户端设置 `transport.udp.hopInterval`。见[端口跳跃](../guides/port-hopping.md)。

## 2. 选择本地入口

客户端至少需要一个本地监听：`socks5`、`http`、`tcpForwarding`、`udpForwarding`、`tcpTProxy`、`udpTProxy`、`tcpRedirect` 或 `tun`。它们可以组合使用。

### SOCKS5 与 HTTP 代理

```yaml
socks5:
  listen: 127.0.0.1:1080
  # username: proxy-user      # 可选：本地代理认证（用户名与密码成对配置）
  # password: proxy-password
  # disableUDP: false
http:
  listen: 127.0.0.1:1080      # 同一地址：SOCKS5 与 HTTP 共用端口
  # username: proxy-user
  # password: proxy-password
```

- SOCKS5 支持 CONNECT 与 UDP ASSOCIATE。与上游一致，不支持 BIND（返回码 7）与 UDP 分片（FRAG ≠ 0）。
- HTTP 代理支持 HTTP/1.1 转发、CONNECT、HTTP/1.1 Upgrade（101 双向桥接）与 HTTP/2 h2c prior knowledge，包括用于 WebSocket 的 HTTP/2 extended CONNECT。这些 HTTP/2 与 Upgrade 特性是 Hysteria-R 超出上游 v2.14.2 的扩展。不支持非 CONNECT 的绝对 `https://` URI（请使用 CONNECT），且 CONNECT 目标必须显式包含端口。
- 配置本地 `username`/`password` 后，两个监听器都会对每个请求进行认证。

### TCP 与 UDP 转发

```yaml
tcpForwarding:
  - listen: 127.0.0.1:19000
    remote: 127.0.0.1:9000
udpForwarding:
  - listen: 127.0.0.1:19000
    remote: 127.0.0.1:9000
    timeout: 60s
```

每个条目将本地 `listen` 地址经服务端转发到固定的 `remote`。UDP 的 `timeout` 默认为 60 秒（1s–86400s）。

### TUN 模式（Linux，root）

TUN 创建虚拟网卡，并将 TCP、UDP 与 ICMP echo 路由进隧道。Linux 完整支持；macOS 为实验性；Windows 仅支持 IPv4 且需手动配置路由。

```sh
sudo ./target/release/hysteria-r check -c examples/tun.yaml
sudo ./target/release/hysteria-r client -c examples/tun.yaml
```

`examples/tun.yaml` 仅将 `198.51.100.0/24` 与 `2001:db8::/64` 路由进 TUN 设备，并排除回环、私有与组播网段，适合回环实验。使用完整默认路由（`ipv4: []`、`ipv6: []`）时，务必排除 Hysteria 服务端地址（或将 QUIC socket 绑定到物理网卡），以避免路由环路。路由表、清理与限制见 [TUN 模式](../guides/tun.md)。

### Linux 透明代理

在 Linux 网关或路由器上，`tcpTProxy`/`udpTProxy`（配合策略路由的 TPROXY）与 `tcpRedirect`（nat REDIRECT）无需客户端配置即可透明代理流量。设置 `autoFirewall: true` 可自动安装并清理 nftables/iptables 规则（需要 root 或 `CAP_NET_ADMIN`，并使用通配监听地址）。见[透明代理](../guides/transparent.md)。

## 3. 校验并启动

`check` 会校验配置、证书、ACL/Geo 数据、ECH 密钥、出站、resolver 与嗅探设置，但不连接服务端：

```sh
hysteria-r check -c client.yaml
```

启动客户端：

```sh
hysteria-r client -c client.yaml
```

查找 `client mode`、`connected to server` 以及监听器事件：

```text
... INFO client mode
... INFO connected to server {"addr": "203.0.113.10:443", "udpEnabled": true, "tx": 0, "count": 1}
... INFO SOCKS5 server listening {"addr": "127.0.0.1:1080"}
... INFO HTTP proxy server listening {"addr": "127.0.0.1:1080"}
```

`addr` 为解析后的服务端 IP 与端口。`lazy: true` 会延迟到首个请求时才连接服务端；`fastOpen: true` 在首次读取时确认目标连接。默认情况下，客户端在启动时连接，并按需重连。

### 以 systemd 服务运行（可选）

对于常驻的 Linux 路由器或代理主机，创建 `/etc/systemd/system/hysteria-r-client.service`：

```ini
[Unit]
Description=Hysteria-R client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria-r client -c /etc/hysteria-r/client.yaml
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
# TUN、透明代理与自动防火墙需要 root 或 CAP_NET_ADMIN。
# 仅在高位端口上提供代理的部署可以以非特权用户运行：
# User=hysteria
# Group=hysteria

[Install]
WantedBy=multi-user.target
```

然后执行 `sudo systemctl daemon-reload && sudo systemctl enable --now hysteria-r-client`。

## 4. 让应用指向客户端

在浏览器、系统代理设置或应用中填入本地代理地址（示例中为 `127.0.0.1:1080`）：

```sh
# SOCKS5（DNS 由代理解析）
curl --proxy socks5h://127.0.0.1:1080 https://example.com/

# HTTP 代理
curl --proxy http://127.0.0.1:1080 https://example.com/

# 启用本地代理认证
curl --proxy http://proxy-user:proxy-password@127.0.0.1:1080 https://example.com/

# 使用任意 IP 回显服务验证出口地址
curl --proxy socks5h://127.0.0.1:1080 https://api.ipify.org
```

如果目标位于 `localhost`，请加上 `--noproxy ''`，避免 curl 对回环地址绕过代理。

## 5. 验证与调优

```sh
# 认证后的 QUIC RTT
hysteria-r ping -c client.yaml

# 经代理连接目标的 TCP 连接时间
hysteria-r ping -c client.yaml 127.0.0.1:9000

# 吞吐测试（要求服务端开启 speedTest: true）
hysteria-r speedtest -c client.yaml --duration 5s
hysteria-r speedtest -c client.yaml --data-size 1048576 --use-bytes
```

常用客户端选项：

- **拥塞与带宽：** `congestion.type: bbr`（默认）或 `reno`；`congestion.bbrProfile: standard|conservative|aggressive`；固定速率 `bandwidth.up`/`bandwidth.down`（兼容 Brutal）。见 [BBR 与 Brutal](../guides/bbr.md)。
- **QUIC 调优：** `quic.maxIdleTimeout`、`keepAlivePeriod`、接收窗口、`maxIncomingStreams`、`disablePathMTUDiscovery` 与 `quic.sockopts`（Linux）。见[传输、Socket 选项与认证](../guides/network-options.md)。
- **抗审查：** ChromeParrot 默认启用（`quic.disableChromeParrot: true` 可关闭）；Gecko/Salamander 混淆；ECH；Realms；端口跳跃；Mimic。见 [ECH](../guides/ech.md)、[Realms](../guides/realm.md)、[ChromeParrot](../guides/chrome-parrot.md)、[Gecko](../guides/gecko.md)、[端口跳跃](../guides/port-hopping.md) 与 [Mimic](../guides/mimic.md)。
- **日志：** `-l debug` 增加逐请求事件；`-f json` 切换为 JSON 日志。

## 故障排查

| 现象 | 检查项 |
| --- | --- |
| `check` 因未知字段报错 | 字段名区分大小写且与官方 v2.14.2 一致；错误信息会提示最接近的字段（例如 `sniff.enabled` → `sniff.enable`）。 |
| 连接超时 | 到服务端端口的 UDP 被阻断、端口/地址错误，或服务端未运行。请检查服务端日志与云安全组。 |
| TLS 握手或证书错误 | `tls.sni` 必须匹配服务端证书 SAN；`sniGuard: dns-san`/`strict` 会拒绝缺失或不匹配的 SNI；自定义 CA 会替代系统根证书；如使用 `pinSHA256`，请核对其值。 |
| ECH 连接失败 | ECH 为 fail-closed：未启用 ECH 或密钥已轮换的服务端会拒绝握手；`tls.insecure` 无法绕过 ECH。请检查当前的 `tls.ech` 值。 |
| 部分应用可用代理、部分不可用 | 部分应用不支持 SOCKS5 UDP 或要求 HTTP CONNECT；请使用匹配的监听器或 TUN。若启用了本地认证，请在应用中配置凭据。 |
| TUN 无法联网或出现环路 | 以 root/CAP_NET_ADMIN 运行、安装 iproute2，并在使用默认路由时排除服务端地址。检查 `ip rule` 与 `ip route show table 2022`。 |
| 一切正常但吞吐偏低 | 将 `bandwidth.down`/`up` 设置为实际链路速率，或尝试其他 BBR 档位；检查 `ping` 与服务端日志中是否有重传或路径 MTU 问题。 |

如需更深入的调试，请两端都以 `-l debug` 运行并对比结构化事件。[兼容性与测试记录](../reference/compatibility.md)与各指南列出了已知限制。

## 下一步

- [TUN 模式](../guides/tun.md)——Linux 上的全局或分流路由。
- [透明代理](../guides/transparent.md)——Linux 上的网关式代理。
- [端口跳跃](../guides/port-hopping.md)——轮换服务端 UDP 端口。
- [ECH](../guides/ech.md) 与 [Realms](../guides/realm.md)——高级抗审查与 NAT 穿透。
- [ACL、出站、DNS 与嗅探](../guides/acl.md)——服务端路由（客户端只需与服务端设置匹配）。
