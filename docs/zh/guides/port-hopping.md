# 端口跳跃

端口跳跃让客户端在一条 QUIC 连接上周期性地更换服务端 UDP 端口，用于缓解运营商或中间设备针对单个 UDP 端口的限速与阻断。若限制针对 UDP 本身而非某个端口，端口跳跃无效，需要改用混淆、ChromeParrot 或 Mimic 等（见 [Gecko](gecko.md)、[ChromeParrot](chrome-parrot.md)、[Mimic](mimic.md)）。

Hysteria-R 的客户端支持与上游 [Hysteria v2.14.2 端口跳跃](https://v2.hysteria.network/zh/docs/advanced/Port-Hopping/)一致的地址格式和 `transport.udp` 选项。v0.4.0 起，**服务端也支持 `listen: :20000-50000` / 逗号并集**：绑定端口并集的首个端口，并在 Linux 上自动安装 nftables/iptables 重定向规则（退出时清理）；也可以继续用运维手动配置的 REDIRECT/DNAT 规则。

示例：[examples/port-hopping.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/port-hopping.yaml)（客户端）、[examples/server-port-range.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/server-port-range.yaml)（服务端端口段）。

## 客户端配置

`server` 的端口部分支持以下写法（可带 IPv6 方括号，省略端口时默认 443）。以下为可选项示例，实际配置只写一行：

```yaml
# 单端口（不启用跳跃）
server: example.com:443
# 端口范围
# server: example.com:20000-50000
# 多个端口与范围的并集
# server: example.com:443,8443,9000-9100
# IPv6
# server: "[2001:db8::1]:20000-20002"
```

规则：

- 范围 `a-b` 要求 `a <= b` 且两端都不为 0；逗号并集按配置顺序解析并去重，最多 65536 个端口。
- 端口列表超过一个时自动启用端口跳跃；只配置一个端口时不会跳跃。
- `server` 也可以直接写 `hy2://` / `hysteria2://` 分享 URI，端口段同样受支持；`hysteria-r share` 生成的 URI 会保留端口并集，但**不包含**跳跃间隔（接收方需自行配置，未配置时按默认 30s）。
- 使用 Realms（`server: realm://...`）时不能配置端口跳跃；`mimic.enabled: true` 时也不能使用多端口（二者互斥，配置会报错）。

### 跳跃间隔

```yaml
transport:
  type: udp            # 可省略；当前只接受 udp 或空
  udp:
    hopInterval: 30s   # 固定间隔，默认 30s
```

或使用随机间隔：

```yaml
transport:
  udp:
    minHopInterval: 15s
    maxHopInterval: 45s
```

校验规则（配置加载和 `check` 时执行）：

- `hopInterval` 与 `minHopInterval`/`maxHopInterval` 不能同时设置。
- `minHopInterval` 和 `maxHopInterval` 必须成对出现，且 `min <= max`。
- 每个间隔必须不小于 `5s`（与上游一致，无上限）；`0s` 视为未设置。
- 多端口且未设置任何间隔时，按固定 `30s` 处理。

### 切换行为

- **初始端口**：Rust 客户端固定使用配置中的**第一个端口**；上游官方客户端则在端口并集中随机选择初始端口。
- **后续切换**：每次跳跃从并集中随机选择一个**与当前端口不同**的端口（先随机尝试，失败时回退到第一个不同端口）。官方客户端可能选到当前端口，但仍会更换本地源端口。
- **实现方式**：每次跳跃绑定一个新的临时本地 UDP socket，并保留上一个 socket 直到下一次跳跃，以接收在途回包；收到的数据报都会以逻辑服务端地址（首个端口）交给 Quinn，因此 Quinn 将其视为路径迁移，已有 QUIC 连接、TCP 流和 UDP 会话可以继续使用，不会重放已发送的数据。
- **超时与失败**：跳跃本身不保证穿透所有 NAT；若网络丢弃旧映射，QUIC 会按自身的路径迁移和重传机制处理，可能造成短暂卡顿或连接断开。
- 跳跃由客户端单方面执行，服务端无需配置间隔；两端不需要相同的端口顺序。

## 服务端：端口范围与自动防火墙

### 自动模式（推荐，Linux）

服务端 `listen` 直接写端口范围或并集：

```yaml
listen: :20000-20002
tls:
  cert: server.crt
  key: server.key
auth:
  type: password
  password: "replace-with-a-strong-password"
acl:
  inline:
    - direct(all)
```

行为：

- 解析 `listen`：`IP:port`、`[IPv6]:port`、`:port`，以及端口范围/并集（`:20000-50000`、`[::]:20000-50000`、`443,8443,9000-9100`）。主机名会被拒绝；范围不能包含端口 0；并集按升序规范化（`20002,20000` 等价 `20000-20002`）。
- 绑定并集中的**首个（最小）端口**（如 `:20000-20002` 绑定 `0.0.0.0:20000`），其余端口由自动防火墙重定向到该端口。
- 自动防火墙（Linux）：优先使用 nftables（`nft` 在 `PATH` 中时），否则 `iptables`/`ip6tables`；可用 `HYSTERIA_FIREWALL_BACKEND=nftables|iptables` 强制。规则对通配绑定只匹配本地目的地址（`fib daddr type local` / `-m addrtype --dst-type LOCAL`），同时覆盖 `PREROUTING`（转发流量）与 `OUTPUT`（本机发出的流量），将端口并集中除首个端口外的 UDP 端口重定向/ DNAT 到首个端口。IPv4/IPv6 按监听地址族安装。
- 所有生成的表/链/规则由 `Cleanup` guard 管理：`Server` 退出（`Ctrl-C`/`SIGTERM`/future 丢弃）时逆序删除；启动失败会回滚。
- 需要 root 或 `CAP_NET_ADMIN`（以及 `nft`/`iptables`/`ip6tables`）；权限不足或命令缺失会报清晰错误（如 `permission denied` 提示使用 root/capability）。非 Linux 平台不支持自动端口范围重定向（会报错）；`mimic` 与端口范围互斥（`mimic cannot be used with a server port range`）。
- `listen: :20000-50000` 只绑定首个端口 `20000`；云防火墙/安全组仍需放行整个 UDP 端口段（自动防火墙只处理本机内核重定向，不能修改云安全组）。
- `check --server` 只校验 `listen` 解析与端口范围，不绑定端口、不安装防火墙规则。

### 手动模式（任意平台/已有规则）

如果不想让 Hysteria-R 自动管理防火墙（例如服务端在容器/另一台主机后，或使用 nftables 持久化规则），可以让服务端只监听单个端口，并由运维把端口段重定向到该端口。以下规则假设服务端监听 `8443`，客户端使用 `20000-50000`。

#### iptables（IPv4）

```sh
# 生产环境：按入接口重定向（把 eth0 换成实际网卡）
sudo iptables -t nat -A PREROUTING -i eth0 -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443

# 本机回环测试：重定向本机发出的 UDP（规则只影响本机）
sudo iptables -t nat -A OUTPUT -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443
```

#### iptables（IPv6）

```sh
sudo ip6tables -t nat -A PREROUTING -i eth0 -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443
```

#### nftables

```text
define INGRESS_INTERFACE = "eth0"
define PORT_RANGE = 20000-50000
define SERVER_PORT = 8443

table inet hysteria_porthopping {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname $INGRESS_INTERFACE udp dport $PORT_RANGE counter redirect to :$SERVER_PORT
  }
}
```

保存为 `porthopping.nft` 后执行 `sudo nft -f porthopping.nft`；删除用 `sudo nft delete table inet hysteria_porthopping`。iptables 规则可用 `iptables -t nat -D ...` 删除，或按发行版方式持久化。

注意：

- `REDIRECT` 把目标地址改写为本机、目标端口改写为监听端口，仅适用于服务端本机监听；若服务端在另一台主机或容器后，需要改为 DNAT 并保证回包路由。
- 服务端监听 `:8443` 时 `listen` 解析为 IPv4 `0.0.0.0:8443`；IPv6 客户端需服务端监听 `[::]:8443` 并配置 ip6tables 规则（或使用 `[::]:20000-20002` 自动双栈重定向）。
- 云防火墙/安全组也要放行整个 UDP 端口段，而不仅是监听端口。
- 若服务端使用官方 Hysteria v2.14.2，它同样支持 `listen: :20000-50000` 在 Linux 上自动配置 nftables/iptables；Rust 服务端已对齐该能力。

## 本地验证

```sh
# 客户端与服务端配置校验（不绑定端口/不安装规则）
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check -c examples/port-hopping.yaml
./target/release/hysteria-r check --server -c examples/server-port-range.yaml

# Rust 客户端 ↔ Rust 服务端端口跳跃（进程内 UDP 前端 + 连接迁移）
cargo test --release --locked --test features -- --nocapture

# 服务端端口段 + 自动防火墙 + Rust 客户端跳跃（netns；nftables/iptables）
cargo test --release --locked --test interop_netops server_port_range_rust_hop -- --nocapture

# 官方互通（9 个 interop 用例，含端口跳跃双向；需要 HYSTERIA_OFFICIAL 与 netns/iptables）
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop -- --ignored --nocapture

# 官方端口段 + 自动防火墙双向（interop_netops 的 4 个官方用例之一）
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop_netops -- --ignored --nocapture
```

`tests/features.rs` 用进程内 UDP 前端模拟端口段重定向，验证跳跃后同一连接和流继续可用（2 个用例：Gecko TCP/UDP、端口跳跃连接迁移）。`tests/interop.rs` 的 `port_hopping_rust_client_official_server` 与 `port_hopping_official_client_rust_server` 在 netns 内用 `OUTPUT` 链 `REDIRECT` 验证跳前/跳后 TCP/UDP；`tests/interop_netops.rs` 验证 Rust 服务端 `listen: 127.0.0.1:20000-20002` 自动防火墙（nftables 与 iptables 两种后端）+ Rust 客户端跳跃、官方服务端端口段 + Rust 客户端、Rust 服务端端口段 + 官方客户端。本机实测：interop **9/9**；interop_netops 非 ignored **3 passed**（防火墙矩阵 + nftables/iptables 服务端端口段），官方 ignored **7 passed**（3 个辅助 + 4 个官方用例，含端口段双向与透明代理组合）；详见[兼容性记录](../reference/compatibility.md)。

手工回环验证（在仓库根目录，先生成证书，并另起一个监听 `127.0.0.1:9000` 的 HTTP 服务）：

```sh
./target/release/hysteria-r cert --host localhost
# 服务端自动端口段（需要 root/CAP_NET_ADMIN 安装规则）
./target/release/hysteria-r server -c examples/server-port-range.yaml
# 另一个终端，启动客户端
./target/release/hysteria-r client -c examples/port-hopping.yaml
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/
```

`examples/port-hopping.yaml` 使用 `20000-20002` 三个端口和 `hopInterval: 10s`，便于观察切换；生产环境可改为 `20000-50000` 并设置更长的随机间隔。`examples/server-port-range.yaml` 监听 `127.0.0.1:20000-20002`，只绑定 `20000` 并自动安装规则；回环测试时本机 `OUTPUT` 流量会被重定向。

## 与其它功能组合

- **Gecko / Salamander**：混淆层包裹在跳跃 socket 之上，可以同时启用（每个分片仍按当前端口发送）。已验证 Rust 客户端（Gecko + 端口段）→ 官方服务端在 netns `REDIRECT` 下跳前/跳后 TCP 通过；`interop_netops` 验证官方 Gecko 服务端（端口段 + 自动防火墙）+ Rust 客户端（Gecko + 端口跳跃 + 透明 `autoFirewall`）组合。
- **ECH**：ECH 只影响 TLS 握手内容，与端口跳跃互不冲突；`interop_netops` 的官方 ECH 服务端 + 透明代理用例覆盖 ECH+透明代理，ECH+端口跳跃组合未单独自动化。
- **透明代理**：`tests/transparent.rs` 的 `transparent_port_hopping_end_to_end` 验证透明 TProxy（`autoFirewall`）+ 服务端端口段 + 客户端跳跃；`interop_netops` 进一步覆盖 Gecko + 端口段 + 透明代理。
- **Mimic**：与端口跳跃/服务端端口范围互斥（Mimic 需要固定对端/本地端口），配置会报错。
- **Realms**：与端口跳跃互斥（客户端配置端口跳跃会报错；Realms 使用单对端地址）。
- **TUN**：可与端口跳跃同时配置，但未纳入自动化测试。
- **分享 URI**：`hysteria-r share -c examples/port-hopping.yaml` 输出类似 `hysteria2://...@127.0.0.1:20000-20002/?sni=localhost`，不含 `hopInterval`。

## 限制

- 服务端自动端口范围与自动防火墙**仅 Linux**；非 Linux 需手动配置 REDIRECT/DNAT。服务端 `listen` 主机名会被拒绝（需写 IP 或 `:port`/`[::]:port`）。
- 自动防火墙需要 root/`CAP_NET_ADMIN` 及 `nft` 或 `iptables`/`ip6tables`；它只做本机内核重定向，不修改云安全组/上游路由器；不清理运维手动添加的规则。`SIGKILL`/崩溃可能残留规则（表名 `hysteria_*` / 链 `HYSTERIA-*`），需手动检查清理。
- 客户端初始端口固定为首个端口（与官方随机初始端口不同）；官方客户端 ↔ Rust 服务端、Rust 客户端 ↔ 官方服务端均已实测互通。
- 端口跳跃不改变 QUIC 的加密身份；若网络直接阻断 UDP 或识别 QUIC，需要混淆（Salamander/Gecko）、ChromeParrot 或 Mimic，而非仅端口跳跃。
- 端口并集很大时会在加载配置时展开为端口列表（最多 65536 个），内存占用很小；跳跃间隔与端口选择不保证与官方客户端逐包一致。
- `interop_netops` 的官方组合测试需要 `unshare -Urn`、`nft`/`iptables` 与 `HYSTERIA_OFFICIAL`；无权限时自动 skip。
