# 快速开始

本教程在同一台机器上运行 Hysteria-R 服务端与客户端，然后测试 SOCKS5、HTTP 代理、TCP/UDP 转发、ping 与测速。教程使用 [`examples/`](https://github.com/kaecho/Hysteria-R/tree/main/examples) 中的配置，并假设你位于仓库根目录。

::: tip 前置条件
已构建或已安装的 `hysteria-r` 二进制（见[安装](installation.md)）。如果使用发布归档，请先解压，并在包含 `examples/` 的目录中运行示例。
:::

## 1. 生成证书

回环示例使用 `localhost` 的自签证书：

```sh
./target/release/hysteria-r cert --host localhost
```

该命令会在当前目录写入 `server.crt` 与 `server.key`，并打印 `pinSHA256` 指纹与示例 TLS 配置。示例通过相对路径引用 `server.crt` 与 `server.key`，因此请在同一个目录中运行后续命令。

## 2. 校验示例配置

`check` 会解析配置、证书、ACL 及其他被引用的文件，但不绑定端口、不建立网络连接：

```sh
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r check -c examples/client.yaml
```

## 3. 启动服务端

在第一个终端中：

```sh
./target/release/hysteria-r server -c examples/server.yaml
```

服务端监听 `127.0.0.1:8443`（QUIC/UDP），并记录结构化的 `server up and running` 事件：

```text
... INFO server up and running {"listen": "127.0.0.1:8443"}
```

`examples/server.yaml` 仅允许通过 TCP 与 UDP 访问 `127.0.0.1:9000`，启用 `speedTest`，并为未认证的 HTTP/3 请求提供一个小型字符串伪装站点。

## 4. 启动测试目标与客户端

在 `127.0.0.1:9000` 上启动一个简单的 HTTP 服务器，以便通过隧道访问目标（第二个终端）：

```sh
python3 -m http.server 9000 --bind 127.0.0.1
```

然后启动客户端（第三个终端）：

```sh
./target/release/hysteria-r client -c examples/client.yaml
```

客户端使用 SNI `localhost` 连接 `127.0.0.1:8443`，依据 `server.crt` 验证服务端证书，并启动：

- `127.0.0.1:1080` 上的 SOCKS5 与 HTTP 代理（共用端口）；
- 从 `127.0.0.1:19000` 到 `127.0.0.1:9000` 的 TCP 与 UDP 转发。

在日志中查找 `client mode`、`connected to server`、`SOCKS5 server listening`、`HTTP proxy server listening` 以及 `TCP forwarding listening` / `UDP forwarding listening`。

## 5. 测试隧道

```sh
# SOCKS5 代理
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/

# HTTP 代理
curl --noproxy '' --proxy http://127.0.0.1:1080 http://127.0.0.1:9000/

# TCP 转发
curl http://127.0.0.1:19000/

# 认证后的 QUIC 往返时间
./target/release/hysteria-r ping -c examples/client.yaml

# 经代理连接目标的 TCP 连接时间
./target/release/hysteria-r ping -c examples/client.yaml 127.0.0.1:9000

# 测速（示例服务端设置了 speedTest: true）
./target/release/hysteria-r speedtest -c examples/client.yaml --duration 2s
./target/release/hysteria-r speedtest -c examples/client.yaml --data-size 1048576
```

`--noproxy ''` 告诉 curl 不要对回环目标绕过代理；测试外部站点时请去掉该参数。

## 6. 停止与检查

在客户端与服务端终端中按 `Ctrl-C`。收到 `SIGINT`/`SIGTERM` 时，服务端会停止接受新连接，通过 QUIC `CONNECTION_CLOSE` 通知已连接的客户端，短暂排空后记录 `received signal, shutting down gracefully`，随后记录 `server stopped`。

## 示例配置说明

| 文件 | 关键设置 |
| --- | --- |
| [`examples/server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) | `listen: 127.0.0.1:8443`；`userpass` `demo:local-demo-only`；回环场景使用 `sniGuard: disable`；ACL 仅允许 `127.0.0.1` 的 TCP/UDP `9000`；`speedTest: true`；字符串伪装站点 |
| [`examples/client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml) | `server: 127.0.0.1:8443`；`sni: localhost`；`ca: server.crt`；`127.0.0.1:1080` 上的 SOCKS5 与 HTTP；TCP/UDP 转发 `19000 -> 9000` |

::: warning 仅限回环
示例口令、自签证书、`sniGuard: disable` 与宽松的本地 ACL 仅用于本地测试。对外暴露服务端前，请替换凭据、使用客户端可验证的证书、配置适合你流量的 ACL，并阅读[部署服务端](server-deployment.md)。
:::

## 配置基础

- **配置搜索顺序**（省略 `-c` 时）：`./config.yaml`、`./config.yml`、`$HOME/.hysteria/config.yaml|yml`、`/etc/hysteria/config.yaml|yml`。
- **相对路径**（证书、ACL 文件、Geo 数据、ECH 密钥、ACME 缓存）按进程工作目录解析。
- **严格解析**：未知字段会被拒绝并给出建议（例如 `sniff.enabled` → `did you mean sniff.enable?`）。字段名区分大小写，与官方 Hysteria v2.14.2 一致。
- **SNI Guard**：服务端 `tls.sniGuard` 默认为 `dns-san`，要求客户端 SNI 匹配证书中的 DNS SAN。回环示例显式设置 `sniGuard: disable`；生产服务端应保留默认值或使用 `strict`。
- **日志**：`-l/--log-level`（`debug`、`info`、`warn`、`error`）与 `-f/--log-format`（`console`、`json`）是全局选项。日志输出到 stderr。

## 下一步

- [部署服务端](server-deployment.md)——TLS/ACME、防火墙、systemd 与真实客户端验证。
- [配置客户端](client-setup.md)——分享 URI、本地代理、TUN、转发与故障排查。
- [配置说明](../reference/configuration.md)——客户端与服务端字段一览。
- [示例配置](examples.md)——全部 24 个示例及校验方法。
- [进阶指南](../guides/tun.md)——TUN、透明代理、端口跳跃、ACL、ECH、Realms 等。
