# 部署服务端

本教程在 Linux VPS 上部署 Hysteria-R 服务端，使用真实域名、自动 TLS 证书、防火墙与 systemd。教程使用内置 ACME（HTTP-01），无需外部工具即可签发与续期证书。DNS-01/通配符证书、静态证书、端口跳跃及其他选项请参阅下文链接的指南。

::: tip 前置条件
- 一台具有公网 IPv4 地址（IPv6 可选）并具备 root/sudo 权限的 Linux 服务器。
- 一个 A/AAAA 记录指向该服务器的域名。示例使用 `vpn.example.com`，请替换为你自己的域名。
- 已将 `hysteria-r` 二进制安装到 `/usr/local/bin/hysteria-r`（见[安装](installation.md)）。
- 主机防火墙与云服务商安全组均放行入站 UDP 443（QUIC）与 TCP 80（ACME HTTP-01）。
:::

## 1. 准备 DNS 与防火墙

启动 ACME 前，先确认域名解析到该服务器：

```sh
dig +short vpn.example.com
```

放行所需端口。使用 `ufw`：

```sh
sudo ufw allow 443/udp comment 'Hysteria-R QUIC'
sudo ufw allow 80/tcp comment 'ACME HTTP-01'
sudo ufw status
```

同时还需在云服务商的安全组或防火墙中放行 UDP 443 与 TCP 80。内置 ACME 监听只负责处理挑战，不能替代安全组规则。

## 2. 创建配置

创建配置目录与服务端配置：

```sh
sudo install -d -m 0750 /etc/hysteria-r
sudo install -d -m 0750 /var/lib/hysteria-r
sudo tee /etc/hysteria-r/server.yaml >/dev/null <<'YAML'
listen: :443

acme:
  domains:
    - vpn.example.com
  email: admin@example.com
  ca: letsencrypt          # letsencrypt / staging / zerossl / 自定义 directory URL
  dir: /var/lib/hysteria-r/acme
  type: http               # TCP 80 上的 HTTP-01；通配符证书请用 type: dns
  http:
    altPort: 80

auth:
  type: password
  password: "replace-with-a-long-random-password"

speedTest: true
udpIdleTimeout: 60s

acl:
  inline:
    - direct(all)

masquerade:
  type: proxy
  proxy:
    url: "https://example.com"
    rewriteHost: true
    xForwarded: true
YAML
sudo chmod 0600 /etc/hysteria-r/server.yaml
```

注意：

- `acme.domains` 必须覆盖客户端用作 `tls.sni` 的主机名（此处为 `vpn.example.com`）。配置 `acme` 时，必须省略 `tls.cert` 与 `tls.key`。
- 首张证书在启动期间同步签发（默认超时 120 秒，由 `HYSTERIA_ACME_ISSUE_TIMEOUT` 控制）。若签发失败，服务端会报错退出，而不会在没有证书的情况下启动。
- `masquerade` 在 UDP 443 上为未认证的 HTTP/3 请求提供服务。此配置不会启动 TCP HTTP/HTTPS 监听，因此不会与 TCP 80 上的 ACME HTTP-01 监听冲突。如果添加 `listenHTTP`/`listenHTTPS`，请选择不与 ACME 挑战冲突的端口（或改用 DNS-01）；见 [Masquerade](../guides/masq.md) 与 [ACME](../guides/acme.md)。
- `acl.inline: direct(all)` 允许每个已认证用户访问任意目标。多用户或受限部署请见 [ACL、出站、DNS 与嗅探](../guides/acl.md) 与[认证方式](../guides/network-options.md#认证方式)。
- 测试时可使用 `ca: staging` 以避免 Let's Encrypt 速率限制，之后切回 `letsencrypt` 并删除 staging 缓存目录。

### 备选方案：静态证书

如果你自行管理证书（例如使用 certbot、acme.sh 或企业 CA），请移除 `acme` 段并改为配置 `tls`：

```yaml
tls:
  cert: /etc/hysteria-r/server.crt
  key: /etc/hysteria-r/server.key
  sniGuard: dns-san        # 默认值；要求 SNI 匹配证书中的 DNS SAN
```

证书的 SAN 必须覆盖客户端用作 SNI 的名称。静态证书会在文件 mtime 变化时热更新，因此续期脚本无需重启服务端即可替换证书；见 [TLS 与 SNI Guard](../guides/tls.md)。

如需快速进行自签测试，可运行 `hysteria-r cert --host vpn.example.com,203.0.113.10`，并将 `server.crt`（或其 `pinSHA256`）分发给客户端。证书包含 DNS SAN 时请保留 `sniGuard: dns-san`；仅在 IP/无 SNI 测试中使用 `sniGuard: disable`。

## 3. 校验配置

`check --server` 会校验字段、证书/ACME 配置、ACL、Geo 数据及其他被引用的文件，但不绑定端口、不联系 ACME CA：

```sh
sudo /usr/local/bin/hysteria-r check --server -c /etc/hysteria-r/server.yaml
```

## 4. 使用 systemd 运行

创建 `/etc/systemd/system/hysteria-r.service`：

```ini
[Unit]
Description=Hysteria-R server
Documentation=https://kaecho.github.io/Hysteria-R/zh/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria-r server -c /etc/hysteria-r/server.yaml
WorkingDirectory=/etc/hysteria-r
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
StateDirectory=hysteria-r
# 可选加固：以非特权用户运行。服务需要
# CAP_NET_BIND_SERVICE 才能绑定 TCP 80 与 UDP 443，使用自动防火墙 /
# 服务端端口段时还需要 CAP_NET_ADMIN。请确保该用户可读 /etc/hysteria-r
# （例如 root:hysteria 0750，server.yaml 0640）。
# User=hysteria
# Group=hysteria
# AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

启用并启动服务：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now hysteria-r
sudo systemctl status hysteria-r --no-pager
sudo journalctl -u hysteria-r -f
```

启动成功后，应能看到 ACME 挑战监听、证书签发（或缓存加载）以及服务端绑定：

```text
... INFO acme: HTTP-01 challenge listener {"addr": "[::]:80"}
... INFO acme: obtained certificate {"domains": "vpn.example.com", "expiresIn": "89d 23h 59m"}
... INFO server up and running {"listen": "0.0.0.0:443"}
```

`server up and running` 事件报告实际绑定的地址。如果服务在启动期间退出，请检查 `journalctl` 中的 ACME 错误（DNS、80 端口、速率限制）或配置错误。

## 5. 从客户端验证

在另一台机器上创建客户端配置（或让服务端管理员用 `hysteria-r share` 生成分享链接）：

```yaml
# client.yaml
server: vpn.example.com:443
auth: "replace-with-a-long-random-password"
tls:
  sni: vpn.example.com
socks5:
  listen: 127.0.0.1:1080
http:
  listen: 127.0.0.1:1080
```

使用 Let's Encrypt 证书且 SNI 匹配时，系统信任库即可验证服务端，无需 `tls.ca`。校验并运行：

```sh
hysteria-r check -c client.yaml
hysteria-r client -c client.yaml
```

在另一个终端中：

```sh
# 认证后的 QUIC RTT
hysteria-r ping -c client.yaml

# 测速（服务端开启 speedTest: true）
hysteria-r speedtest -c client.yaml --duration 5s

# 通过隧道代理流量
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 https://example.com/

# 为移动端客户端生成分享 URI / 二维码
hysteria-r share -c client.yaml --qr
```

如果 `ping` 成功但代理请求失败，请检查服务端 ACL 与日志。如果握手失败，请确认 `tls.sni` 与证书 SAN 匹配，且 UDP 443 端到端可达。

## 6. 运维服务

- **日志：** `journalctl -u hysteria-r -f`。在服务端启动命令中加入 `-f json` / `-l debug`（或设置 `HYSTERIA_LOG_FORMAT` / `HYSTERIA_LOG_LEVEL`）可输出 JSON 日志与逐请求事件。
- **更新：** 替换二进制并执行 `systemctl restart hysteria-r`。静态证书会热更新；ACME 证书自动续期；ECH 密钥在启动时加载，轮换后需要重启。
- **备份：** 妥善保管并备份 `/etc/hysteria-r/server.yaml`、ACME 缓存目录（`/var/lib/hysteria-r/acme`）以及任何 ECH 密钥文件（`ech.pem`）。
- **管理 API（可选）：** `trafficStats` 通过明文 HTTP 暴露在线用户与流量计数。请将其限制在 localhost 或受控网络，并使用独立密钥：

  ```yaml
  trafficStats:
    listen: 127.0.0.1:9999
    secret: "replace-with-another-long-random-secret"
  ```

  ```sh
  curl -H "Authorization: replace-with-another-long-random-secret" http://127.0.0.1:9999/online
  curl -H "Authorization: replace-with-another-long-random-secret" http://127.0.0.1:9999/traffic
  ```

- **端口跳跃（可选）：** 使用 `listen: :20000-50000` 绑定首个端口，并在 Linux 上自动安装 nftables/iptables 重定向规则，或手动配置重定向。记得在云安全组中放行整个 UDP 端口段。见[端口跳跃](../guides/port-hopping.md)。
- **混淆与抗审查：** ChromeParrot 默认启用；可叠加 Gecko、ECH 与 Realms。见 [ECH](../guides/ech.md)、[Gecko](../guides/gecko.md)、[ChromeParrot](../guides/chrome-parrot.md) 与 [Realms](../guides/realm.md)。

## Docker 备选方案

GHCR 镜像可使用 host 网络运行相同配置（推荐用于 UDP 443 与 ACME）：

```sh
docker run -d --name hysteria-r --restart unless-stopped \
  --network host \
  -v /etc/hysteria-r:/etc/hysteria-r:ro \
  -v hysteria-r-acme:/var/lib/hysteria-r/acme \
  ghcr.io/kaecho/hysteria-r:0.4.2 \
  server -c /etc/hysteria-r/server.yaml
```

镜像默认以 root 运行，以便绑定低位端口并使用防火墙功能；如果更改卷挂载，请同步调整容器内的 ACME 缓存路径。

## 安全检查清单

- 将示例口令替换为长随机密钥；多用户场景优先使用 `userpass` 或 HTTP/命令认证。
- `server.yaml` 权限保持 `0600`（以专用用户运行时为 `0640`），且切勿提交到仓库。
- 生产证书保持 `tls.sniGuard` 为默认的 `dns-san`（或 `strict`）。
- 将 ACL 限制在用户所需的流量范围；除非确有需要，共享服务端上避免使用 `direct(all)`。
- 不要将 `trafficStats` 管理 API 暴露到公网；它使用明文 HTTP。
- 保持系统时钟准确（NTP）；证书校验与 ACME 依赖于此。
- 仅开放实际使用的端口；使用端口跳跃时，开放整个 UDP 端口段。

## 下一步

- [配置客户端](client-setup.md)——分享链接、本地代理、TUN 与故障排查。
- [ACME](../guides/acme.md)——DNS-01、通配符、ZeroSSL、EAB 与缓存锁。
- [端口跳跃](../guides/port-hopping.md)——服务端端口段与自动防火墙。
- [Masquerade](../guides/masq.md)——反向代理与 HTTP/HTTPS 监听。
- [兼容性与测试记录](../reference/compatibility.md)——含实测结果的真实公网部署记录。
