# Realms（UDP 打洞）

Realms 是 Hysteria 2 的 UDP 打洞方案：客户端与服务端各自通过一个 HTTP(S) rendezvous（会合）服务交换地址，用 STUN 发现自己的公网 UDP 地址，随后在 NAT 上互相打洞，并把打洞成功的同一个 UDP socket 交给 QUIC。它适合两端都在 NAT 后、无法直接监听公网端口的场景；打洞失败时不会回退到中继。

Hysteria-R 的客户端与服务端均实现了 Realms，地址格式、rendezvous 协议、STUN、`HYRLMv1` 打洞包、心跳/重注册与可选的网关端口映射与上游 Hysteria v2.14.2 对齐，并已与官方二进制完成双向互通（见[兼容性记录](../reference/compatibility.md)）。

示例：[examples/realm-client.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-client.yaml) 与 [examples/realm-server.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-server.yaml)。

> **需要外部 rendezvous 服务**：Hysteria-R 只实现 Realms 的客户端/服务端运行时，**不包含 rendezvous 服务端**。请使用兼容 Hysteria Realms 的 rendezvous 服务（HTTPS 或 HTTP），并在 URI 中填写其地址、token 与 realmID。

## 地址格式

客户端 `server` 与服务端 `listen` 均使用 realm URI：

```text
realm://token@rendezvous-host[:port]/realmID[?lport=N&stun=host:port...]
realm+http://token@rendezvous-host[:port]/realmID[?lport=N&stun=host:port...]
```

| 部分 | 说明 |
| --- | --- |
| `realm://` | 通过 HTTPS 访问 rendezvous，默认端口 443 |
| `realm+http://` | 通过明文 HTTP 访问 rendezvous，默认端口 80（仅测试/受控网络） |
| `token` | 访问 rendezvous 的 realm token（必填，会作为 `Authorization: Bearer` 发送；URL 中需 percent-encode） |
| `realmID` | 单个路径段，标识一个 realm；客户端与服务端必须一致 |
| `lport=N` | 可选，绑定本地 UDP 源端口（1–65535，最多一次）；客户端用于 STUN/打洞，服务端用于注册。省略时使用临时端口 |
| `stun=host:port` | 可重复；覆盖 `realm.stunServers` 配置。主机可省略端口（默认 3478）；IPv6 用 `[addr]:port` |

`realmID` 不能为空或包含 `/`；URI 不支持 fragment；端口 0 非法。`realm+http` 与 `realm` 只影响 rendezvous 的传输，Hysteria 数据面始终是 QUIC/UDP。

## 客户端配置

```yaml
server: "realm://replace-with-realm-token@rendezvous.example.com:443/my-realm?lport=4433&stun=stun.example.com:3478"
auth: "demo:local-demo-only"
tls:
  sni: server.example.com       # 真实服务端域名；省略时取 rendezvous 主机名
  ca: server.crt                # 验证服务端 QUIC 证书；与服务端 tls.cert 对应
realm:
  stunServers:                  # 可选；URI 的 stun= 参数优先
    - stun.example.com:3478
  stunTimeout: 4s               # 默认 4s（1ms–600s）
  punchTimeout: 10s             # 默认 10s（1ms–600s）
  insecure: false               # 仅跳过 rendezvous HTTPS 证书校验；不影响 QUIC TLS 校验
  ipMode: dual                  # v4 / v6 / dual（默认 dual；空值等同 dual）
  portMapping:
    enabled: false              # 尝试 NAT-PMP / PCP / UPnP IGD 端口映射（尽力而为）
    timeout: 10s                # 默认 10s（1ms–600s）
    lifetime: 10m               # 默认 10m（1ms–24h）
socks5:
  listen: 127.0.0.1:1080
```

- `realm.insecure` 只用于 rendezvous 的 HTTPS 连接（例如自签测试服务）；Hysteria 服务端 QUIC 证书仍按 `tls.sni`/`tls.ca`/`pinSHA256`/`tls.insecure` 独立校验。
- `tls.sni` 省略时默认使用 rendezvous 主机名（而不是 realmID）；请按服务端证书实际 SAN 设置。
- 客户端 `server` 为 realm URI 时，**不能**同时配置端口跳跃（`transport.udp.hopInterval`/`minHopInterval`/`maxHopInterval` 会报错），也不能使用 `mimic`。

## 服务端配置

```yaml
listen: "realm://replace-with-realm-token@rendezvous.example.com:443/my-realm?lport=4433"
tls:
  cert: server.crt
  key: server.key
auth:
  type: password
  password: "replace-with-a-strong-password"
realm:
  stunServers:
    - stun.example.com:3478
  stunTimeout: 4s
  punchTimeout: 10s
  heartbeatInterval: 25s        # 可选；默认按 rendezvous 返回的 session TTL 的一半
  insecure: false
  ipMode: dual
  portMapping:
    enabled: false
    timeout: 10s
    lifetime: 10m
acl:
  inline:
    - direct(all)
```

- `listen` 写 realm URI 时进入 Realms 服务端模式：不会绑定普通 QUIC 监听地址，而是先绑定 UDP socket、做 STUN、向 rendezvous 注册、等待连接并打洞，再把打洞 socket 交给 QUIC。`listen` 为空时仍默认 `:443`，与 Realms 无关。
- `lport` 在服务端 URI 中同样有效，用于固定注册/打洞的本地 UDP 端口。
- 服务端支持 `tls.sniGuard`、ECH、ACME、`obfs`（Salamander/Gecko）、`auth`、`acl`、`outbounds`、`masq` 等常规配置；`mimic` 与 Realms 互斥（配置会报错），`listen` 为 realm URI 时也不接受端口范围。
- 服务端退出时会尝试向 rendezvous 注销；会话丢失（401/404）时自动重新注册并刷新 STUN 地址；显式 `heartbeatInterval` 生效，否则使用 session TTL 的一半。

## 工作流程

1. 客户端与服务端分别绑定 UDP socket（可选 `lport`、可选网关端口映射），向 STUN 服务器查询自己的公网映射地址。
2. 服务端向 rendezvous 注册（`POST /v1/{realmID}`，`Bearer <token>`），获得 session ID 与 TTL；随后周期性发送心跳（`POST /v1/{realmID}/heartbeat`，`Bearer <session>`）并订阅 SSE 事件流（`GET /v1/{realmID}/events`）。
3. 客户端向 rendezvous 发起连接请求（`POST /v1/{realmID}/connect`，携带自身地址与打洞元数据）；服务端通过 SSE 收到事件后，向 rendezvous 回传自身地址（`POST /v1/{realmID}/connects/{nonce}`）。
4. 双方拿到对端候选地址后发送 `HYRLMv1` 打洞包（带盐的 SHA-256 混淆），在超时内确认可达的对端地址；打洞成功后把该 socket 交给 QUIC，后续 Hysteria 协议（TLS 1.3、HTTP/3、认证、TCP/UDP 代理）与普通模式完全一致。
5. 连接期间服务端维持心跳与事件流；会话失效时重新注册，下一次连接重新打洞。

Rendezvous 协议端点（均以 `Authorization: Bearer` 认证）：

| 方法与路径 | 用途 |
| --- | --- |
| `POST /v1/{realm}` | 服务端注册，返回 `session_id` 与 `ttl` |
| `DELETE /v1/{realm}` | 服务端注销（使用 session 凭据） |
| `POST /v1/{realm}/heartbeat` | 服务端心跳，可返回新的 TTL |
| `POST /v1/{realm}/connect` | 客户端发起连接，携带地址与打洞元数据 |
| `POST /v1/{realm}/connects/{nonce}` | 服务端回传连接响应 |
| `GET /v1/{realm}/events` | 服务端 SSE 事件流（打洞事件） |

请求/响应字段与上游 `extras/realm` 的 `RegisterResponse`、`HeartbeatRequest`、`ConnectRequest`、`ConnectResponse`、`PunchEvent` 一致。`portMapping` 依次尝试 NAT-PMP（RFC 6886）、PCP（RFC 6887）、UPnP IGD，失败时打印警告并继续使用 STUN 发现的地址。

## 启动与验证

```sh
# 生成服务端证书（SAN 需覆盖 tls.sni / 客户端 tls.sni）
./target/release/hysteria-r cert --host server.example.com

# 纯配置校验（不访问 rendezvous/STUN）
./target/release/hysteria-r check --server -c examples/realm-server.yaml
./target/release/hysteria-r check -c examples/realm-client.yaml

# 运行（需要可用的 rendezvous 与 STUN）
./target/release/hysteria-r server -c examples/realm-server.yaml
./target/release/hysteria-r client -c examples/realm-client.yaml
```

`examples/realm-*.yaml` 使用占位 rendezvous 地址、token 与 realmID；运行前请替换为真实值。`check` 只做配置校验，不联网。

排障时可设置 `HYSTERIA_REALM_DEBUG=1`（未显式指定日志级别时把默认级别提升为 debug）或 `--log-level debug`。Realm 事件与官方一致：`realm registered {"realm": ..., "addresses": [...], "ttl": ...}`、`realm deregistered`、`realm session lost`、`realm re-register failed`、`realm heartbeat failed`、`realm events stream failed`、`realm punch failed`、`realm port mapping ...` 等；客户端有 `realm client mode detected`、`realm client STUN discovery started/completed`、`realm client connect request started`、`realm client punch completed`、`realm client handing socket to QUIC`。底层 demux/socket 调试仍以 `[realm]` 前缀输出。常见错误：

| 现象 | 可能原因 |
| --- | --- |
| `realm.connect request failed` / `realm.register failed` | rendezvous 地址、token、realmID 错误，或 HTTPS 证书校验失败（测试环境可设 `realm.insecure: true`） |
| `realm.stun discovery failed` | STUN 服务器不可达、UDP 被阻断、`ipMode` 与网络地址族不符 |
| `realm.punch failed` | 双方 NAT 类型不兼容（如对称 NAT）、UDP 被阻断或超时过短 |
| 注册成功但连接超时 | 服务端/客户端 `ipMode` 不一致，或只配置了单一地址族的 STUN/网络 |
| 端口映射告警 | 网关不支持 NAT-PMP/PCP/UPnP 或发现失败；不影响 STUN 打洞 |

## 测试

`tests/realm.rs` 在进程内启动本地 rendezvous HTTP(S) 服务、STUN 服务与回显目标，覆盖：

```sh
# Rust 客户端 ↔ Rust 服务端（10 个常规用例；3 个官方互通用例 ignored）
cargo test --release --locked --test realm -- --nocapture

# 官方 v2.14.2 互通（3 个；需要 HYSTERIA_OFFICIAL）
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test realm -- --ignored --nocapture
```

本机实测：常规 **10 passed; 3 ignored**；官方互通 **3 passed**（`official_client_to_rust_server_realm`、`rust_client_to_official_server_realm`、`official_client_to_rust_server_realm_salamander`）。常规用例覆盖：HTTP/HTTPS rendezvous、IPv4/IPv6/dual `ipMode`、Salamander 混淆、客户端/服务端 `lport`、会话丢失后自动重注册、打洞超时与 connect 错误上报。官方互通使用本地 rendezvous + STUN 服务与 `realm+http://`，验证官方客户端 → Rust 服务端、Rust 客户端 → 官方服务端，以及官方客户端 + Salamander → Rust 服务端。

## 限制

- **仅 UDP**：Realms 打洞的是 UDP socket，Hysteria 数据面为 QUIC；不提供 TCP 打洞或 TCP 回退。
- **单对端地址**：打洞成功后使用单个对端 UDP 地址；不支持端口跳跃（客户端配置端口跳跃会报错；服务端 `listen` 为 realm URI 时无端口范围）。`mimic` 与 Realms 互斥。
- **依赖外部服务**：需要可达的 rendezvous 服务与至少一个 STUN 服务器；Hysteria-R 不内置 rendezvous 服务端，也不提供中继回退。
- **NAT 兼容性**：对称 NAT、CGNAT、严格防火墙或 UDP 被阻断时可能打洞失败；`portMapping` 仅在网关支持 NAT-PMP/PCP/UPnP 且发现成功时有效，且为尽力而为。
- **IPv6**：`ipMode: v6` 需要 IPv6 STUN 与网络；`dual` 会同时尝试两个地址族。上游互通测试覆盖 `v4`，IPv6/dual 由 Rust 进程内测试覆盖。
- **服务端生命周期**：服务端重注册与心跳依赖 rendezvous 会话；rendezvous 长时间不可用时连接会失败，恢复后自动重注册。
- **未验证组合**：Realms 与 TUN、透明代理、ACME+ECH、`ipMode: dual` 下官方客户端互通等组合未纳入自动化测试。
