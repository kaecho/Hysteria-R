# 传输、Socket 选项与认证

本文汇总 QUIC 传输参数、客户端 UDP socket 选项（`quic.sockopts`）、认证方式与连接/会话上限。ECH 见 [ECH](ech.md)，ChromeParrot 见 [ChromeParrot](chrome-parrot.md)，拥塞/带宽见 [BBR 与 Brutal](bbr.md)。

## QUIC 选项

客户端与服务端共用 `quic` 段：

```yaml
quic:
  maxIdleTimeout: 30s            # 默认 30s；4s–120s
  keepAlivePeriod: 10s           # 仅客户端；默认 10s；2s–60s；实际取 min(配置, idle/2)
  disablePathMTUDiscovery: false # true 关闭 QUIC 路径 MTU 探测
  maxIncomingStreams: 1024       # 默认 1024；8–1000000
  initStreamReceiveWindow: 8388608   # 可选；≥16 KiB 且 ≤ maxStreamReceiveWindow
  maxStreamReceiveWindow: 8388608    # 默认 8 MiB
  initConnReceiveWindow: 20971520    # 可选；≥16 KiB 且 ≤ maxConnReceiveWindow
  maxConnReceiveWindow: 20971520     # 默认 20 MiB
  disableChromeParrot: false     # 仅客户端；默认 false（启用 ChromeParrot，见 chrome-parrot.md）
  disableStatelessReset: false   # 仅服务端；true 时不对未知连接发送 stateless reset
  sockopts:                      # 仅客户端、仅 Linux；见下文
    bindInterface: eth0
    fwmark: 1
    fdControlUnixSocket: /run/hysteria/fd.sock
```

- `maxIncomingStreams` 只调节 QUIC 流上限；应用层每连接并行代理流/ UDP 会话上限仍为 128。
- 接收窗口约束：`init*` 必须 ≤ 对应 `max*`，且都 ≥ 16384 字节；`init*` 未设置时沿用 `max*`（或默认值）。
- `keepAlivePeriod` 只在客户端生效；实际发送间隔不会超过 `maxIdleTimeout / 2`。
- `disablePathMTUDiscovery` 关闭 MTU 探测（用于路径 MTU 异常的网络）。
- `disableStatelessReset`：仅服务端；为 `true` 时服务端 endpoint 不向无法识别的数据报发送 stateless reset（通过 vendored quinn-proto 的 endpoint 开关实现，对应上游 `quic.disableStatelessReset`）。客户端配置该字段无效果（仍会接受校验）。
- `sockopts` 在服务端配置会报 `quic.sockopts is only supported for clients`；非 Linux 配置任意 `sockopts` 字段会报 `quic.sockopts is only supported on Linux`。

## 客户端 UDP socket 选项（`quic.sockopts`）

仅 Linux 客户端；作用于客户端 QUIC 使用的 UDP socket（包括端口跳跃/Realms 绑定的 socket）：

| 字段 | 作用 | 权限/行为 |
| --- | --- | --- |
| `bindInterface` | `SO_BINDTODEVICE` 绑定出站网卡 | 需要 `CAP_NET_RAW`（或 root）；网卡名非空且不含 NUL |
| `fwmark` | `SO_MARK` 设置防火墙标记（u32） | 需要 `CAP_NET_ADMIN`；用于策略路由（如 `ip rule fwmark ...`） |
| `fdControlUnixSocket` | 将已绑定 UDP socket 的 fd 通过 Unix socket 以 `SCM_RIGHTS` 发送给外部进程，等待 1 字节确认 | 连接超时 3 秒；对端需支持接收 fd 并回写 1 字节；路径非空 |

- 选项在 socket 绑定后依次应用（`bindInterface` → `fwmark` → `fdControlUnixSocket`）；任一步失败会导致客户端创建失败并报错。
- `fdControlUnixSocket` 匹配上游 `quic.sockopts.fdControlUnixSocket` 语义：发送 `sendmsg`（无 payload，`SCM_RIGHTS` 携带 fd），随后读取 1 字节 ACK；无 ACK 或连接失败视为错误。
- 在非 Linux 平台配置任一字段会在 `check`/启动时报错；Linux 上需要对应 capability，权限不足时报 `Operation not permitted`。
- 这些选项只影响客户端出站 UDP socket，不改变服务端监听 socket。

## 认证方式

`auth` 仅服务端配置；客户端 `auth` 为口令字符串（`password`）或 `用户名:密码`（`userpass`）。

| `auth.type` | 字段 | 行为 |
| --- | --- | --- |
| `password` | `password` | 与客户端 `auth` 做常量时间比较；成功用户 ID 为 `user` |
| `userpass` | `userpass` 映射（`用户名: 密码`） | 客户端 `auth` 拆为 `用户名:密码`；用户名转小写后查表；成功 ID 为小写用户名 |
| `http` | `http.url`（`http://`/`https://`）、`http.insecure` | 向 URL POST JSON `{"addr":"<ip:port>","auth":"<凭据>","tx":<u64>}`；8 秒超时、不跟随重定向、不使用代理；期望 HTTP 200 且响应 JSON `{"ok":true,"id":"..."}`；`id` ≤1024 字节，响应体 ≤64 KiB；失败视为认证失败；`http.insecure: true` 跳过认证服务 HTTPS 证书校验（仅私有/自签认证服务用） |
| `command` | `command`（程序路径） | 依次传入参数 `<客户端地址>`、`<凭据>`、`<tx>`；退出码 0 且 stdout ≤1024 字节（取 trim 后内容）作为用户 ID；stdin 关闭、stderr 丢弃；参数可能被本机其它进程看到 |

- `auth.http.insecure`：已实现；为 `true` 时 HTTP 认证客户端跳过 HTTPS 证书校验（用于自签/私有 CA 的认证回调）。上游 HTTP 认证超时为 10 秒，Hysteria-R 为 8 秒（细微差异）。
- 认证前有 10 秒初始化/认证期限；认证失败会关闭连接。`auth.http`/`command` 返回的 ID 会作为 ACL 的 `auth.id`。
- 多用户场景可用 `userpass` 或 HTTP/命令认证返回不同 ID，配合 ACL 按 `auth.id` 分流。

## 连接与会话上限

| 项 | 上限/默认 |
| --- | --- |
| 每个服务端进程的 QUIC 连接数 | 64（超出拒绝） |
| 每连接并行代理流 | 128 |
| 每连接 UDP 会话 | 128（`udpIdleTimeout` 默认 60s，2s–600s） |
| 每个本地代理监听器（SOCKS5/HTTP/转发/透明代理 TCP） | 256 个 TCP 连接；HTTP/2 流复用同一 TCP 连接 |
| 每个 TCP TProxy / TCP Redirect 监听器 | 128 并发流 |
| 每个 UDP TProxy 监听器 | 128 会话；空闲超时由 `udpTProxy.timeout` 控制 |
| UDP 单包（Hysteria 数据报层） | 4096 字节（含目标地址/头）；空包丢弃 |
| 服务端 UDP 会话默认空闲超时 | 60s（`udpIdleTimeout`） |
| TUN | 256 TCP 流 / 128 UDP 会话；UDP 负载 ≤4096 |
| 本地代理握手超时 | 10s；HTTP 响应空闲 60s |
| 认证前期限 | 10s |

- `disableUDP: true`（服务端）关闭 UDP 能力；客户端 UDP 转发/TUN/透明代理 UDP 需要服务端启用 UDP。
- `speedTest: true` 开启服务端测速（`hysteria-r speedtest`）；`ignoreClientBandwidth: true` 忽略客户端带宽声明并改用自适应拥塞控制。
- `trafficStats`：管理 API 见[配置说明：超时、测速与流量统计](../reference/configuration.md#超时、测速与流量统计)；即使绑定回环也要求独立 `secret`。

## 验证

```sh
# sockopts 单元测试（bind+fwmark 在无 CAP_NET_ADMIN 时自动跳过）
cargo test --release --locked --lib sockopts -- --nocapture
# 认证/连接限制回归
cargo test --release --locked --test loopback -- --nocapture
```

- 库单元测试覆盖 `sockopts` 字段校验、`SO_MARK` 回读（权限不足时跳过）、`bindInterface`/`fdControlUnixSocket` 校验；`loopback.rs` 覆盖密码/多用户/HTTP/命令认证、速率协商、mTLS、限制与统计等（15 个用例）。
- `quic.sockopts` 的 `bindInterface`/`fdControlUnixSocket` 需要特权/外部进程，未做自动化端到端测试；`fwmark` 在具备 `CAP_NET_ADMIN` 时由单元测试验证。

## 限制

- `quic.disableStatelessReset` 仅服务端生效（客户端配置无效果）；`quic.sockopts` 仅 Linux 客户端；`bindInterface`/`fwmark` 需要相应 capability；`fdControlUnixSocket` 依赖外部 fd 接收进程。
- `auth.command` 参数在进程列表可见；`auth.http` 当前不支持自定义请求头/双向 TLS；HTTP 认证响应体与 ID 长度受限；超时 8 秒（上游 10 秒）。
- 服务端不提供每用户独立带宽配额（只有全局/连接级带宽协商与 `ignoreClientBandwidth`）。
