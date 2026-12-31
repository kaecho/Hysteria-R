# Linux 透明代理（TPROXY / Redirect）

Hysteria-R 在 Linux 上提供三个透明代理入口，配置名与上游 Hysteria v2.14.1 一致：

| 入口 | 配置字段 | 协议 | 机制 | 需要 |
| --- | --- | --- | --- | --- |
| TCP TProxy | `tcpTProxy: {listen}` | TCP | `IP_TRANSPARENT` / `IPV6_TRANSPARENT`，`accept` 后 `local_addr()` 即原始目标 | mangle `TPROXY` 规则 + 策略路由 |
| UDP TProxy | `udpTProxy: {listen, timeout}` | UDP | `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`，`recvmsg` 取原始目标 | mangle `TPROXY` 规则 + 策略路由 |
| TCP Redirect | `tcpRedirect: {listen}` | TCP | `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` 取重定向前的目标 | nat `REDIRECT`/DNAT 规则 |

拦截规则（iptables/nftables、策略路由）由运维配置，Hysteria-R 不自动管理；这一点与上游一致。透明代理仅支持 Linux，非 Linux 平台在配置校验阶段就会报错。

示例：[examples/tproxy.yaml](../examples/tproxy.yaml)（TCP+UDP TProxy）与 [examples/redirect.yaml](../examples/redirect.yaml)（TCP Redirect）。

## 前置条件

- Linux 内核支持 TPROXY（`xt_TPROXY` / nftables `tproxy` 表达式）、`IP_TRANSPARENT`、`SO_ORIGINAL_DST`；使用 nftables 时需 `nft`，使用 iptables 时需 `iptables`/`ip6tables` 与 `iproute2`。
- 配置/修改防火墙与策略路由需要 root 或 `CAP_NET_ADMIN`；监听 1024 以下端口还需要 `CAP_NET_BIND_SERVICE`。
- **绑定 TPROXY 监听需要 `CAP_NET_ADMIN`（内核也接受 `CAP_NET_RAW`）**：非特权用户启动 `tcpTProxy`/`udpTProxy` 会报 `binding tcpTProxy on 0.0.0.0:2500 ... Operation not permitted`。**TCP Redirect 监听不需要该 capability**（普通 socket），只有监听低端口时才需要 `CAP_NET_BIND_SERVICE`。
- TPROXY 命中的流量本身不需要开启 IP 转发（测试 netns 中 `ip_forward=0` 也能工作）；只有作为网关转发**未被代理**的流量时才需要 `sysctl -w net.ipv4.ip_forward=1`（IPv6 对应 `net.ipv6.conf.all.forwarding=1`）。
- 建议使用专用用户运行客户端并仅授予必要 capability，避免环路并降低权限：

```sh
useradd --system hysteria
setcap CAP_NET_ADMIN,CAP_NET_BIND_SERVICE+ep /path/to/hysteria-r
sudo -u hysteria /path/to/hysteria-r client -c /etc/hysteria-r/client.yaml
```

每次替换二进制后需要重新 `setcap`。

## 客户端配置

三个入口是**独立监听器**，可以只启用其中一个，也可以同时启用；TCP 与 UDP 的端口号可以相同（不同协议 socket）也可以不同。注意 `tcpTProxy` 与 `tcpRedirect` 都是 TCP 监听，不能使用同一个 `addr:port`；`tcpTProxy` 与 `udpTProxy` 共用 `:2500` 则没有问题。

```yaml
# 同时代理 TCP 和 UDP（IPv4）
tcpTProxy:
  listen: :2500
udpTProxy:
  listen: :2500
  timeout: 60s

# 或只代理 TCP，使用 Redirect（不需要策略路由）
tcpRedirect:
  listen: :3500
```

字段与校验：

- `tcpTProxy.listen`、`udpTProxy.listen`、`tcpRedirect.listen`：监听地址，支持 `IP:port` 或 `:port`。
- `udpTProxy.timeout`：UDP 会话空闲超时，默认 `60s`，范围 `1s`–`86400s`。
- **地址族**：
  - `:2500` 解析为 `0.0.0.0:2500`，仅 IPv4。
  - `[::]:2500` 对 **TCP TProxy** 和 **TCP Redirect** 是双栈监听（`IPV6_V6ONLY=0`），可同时接受 IPv6 与 IPv4-mapped 连接；对 **UDP TProxy** 则是 IPv6-only（内核的 IPv4 TPROXY UDP 查找不匹配双栈 IPv6 socket）。
  - 因此 `tcpTProxy`/`tcpRedirect` 用 `[::]:port` 即可同时代理 IPv4/IPv6 TCP；`udpTProxy` 若要同时代理 IPv4 和 IPv6，需要分别运行 `:port`（IPv4）与 `[::]:port`（IPv6）两个配置/进程，并分别下发 iptables 与 ip6tables 规则。上游文档中 `:2500` 双栈行为在 Hysteria-R 中不适用。
- 只配置透明代理入口也算有监听器，`client` 可以正常启动（不再要求同时配置 SOCKS5/HTTP/转发）。
- 若希望客户端先就绪再等待首次流量（例如服务端尚未启动），设置 `lazy: true`；默认会在启动时先连接服务端。

## TProxy 配置（TCP + UDP）

以下示例使用 `tcpTProxy`/`udpTProxy` 监听 `2500`，fwmark `0x1`，路由表 `100`。如果只需要代理局域网流量，可跳过"代理本机流量"部分。

### 1. 策略路由（不可省略）

```sh
# IPv4
sudo ip rule add fwmark 0x1 lookup 100
sudo ip route add local default dev lo table 100

# IPv6
sudo ip -6 rule add fwmark 0x1 lookup 100
sudo ip -6 route add local default dev lo table 100
```

### 2. iptables 规则

IPv4：

```sh
sudo iptables -t mangle -N HYSTERIA

# 跳过已由 TProxy 接管的流量
sudo iptables -t mangle -A HYSTERIA -p tcp -m socket --transparent -j MARK --set-mark 0x1
sudo iptables -t mangle -A HYSTERIA -p udp -m socket --transparent -j MARK --set-mark 0x1
sudo iptables -t mangle -A HYSTERIA -m socket -j RETURN

# 绕过私有和特殊 IPv4 地址
for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
  sudo iptables -t mangle -A HYSTERIA -d "$net" -j RETURN
done

# 重定向到 TProxy 端口（2500 必须与 tcpTProxy/udpTProxy.listen 一致）
sudo iptables -t mangle -A HYSTERIA -p tcp -j TPROXY --on-port 2500 --on-ip 127.0.0.1 --tproxy-mark 0x1
sudo iptables -t mangle -A HYSTERIA -p udp -j TPROXY --on-port 2500 --on-ip 127.0.0.1 --tproxy-mark 0x1

# 启用
sudo iptables -t mangle -A PREROUTING -j HYSTERIA
```

如果还需要代理**本机**发出的流量（运行 Hysteria-R 的设备自身），追加 OUTPUT 链规则，并用专用用户 `hysteria` 跳过 Hysteria-R 自己的流量以避免环路：

```sh
sudo iptables -t mangle -N HYSTERIA_MARK
sudo iptables -t mangle -A HYSTERIA_MARK -m owner --uid-owner hysteria -j RETURN
for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
  sudo iptables -t mangle -A HYSTERIA_MARK -d "$net" -j RETURN
done
sudo iptables -t mangle -A HYSTERIA_MARK -p tcp -j MARK --set-mark 0x1
sudo iptables -t mangle -A HYSTERIA_MARK -p udp -j MARK --set-mark 0x1
sudo iptables -t mangle -A OUTPUT -j HYSTERIA_MARK
```

IPv6（使用 `[::]:2500` 监听时；`--on-ip ::1`）：

```sh
sudo ip6tables -t mangle -N HYSTERIA
sudo ip6tables -t mangle -A HYSTERIA -p tcp -m socket --transparent -j MARK --set-mark 0x1
sudo ip6tables -t mangle -A HYSTERIA -p udp -m socket --transparent -j MARK --set-mark 0x1
sudo ip6tables -t mangle -A HYSTERIA -m socket -j RETURN
sudo ip6tables -t mangle -A HYSTERIA ! -d 2000::/3 -j RETURN
sudo ip6tables -t mangle -A HYSTERIA -p tcp -j TPROXY --on-port 2500 --on-ip ::1 --tproxy-mark 0x1
sudo ip6tables -t mangle -A HYSTERIA -p udp -j TPROXY --on-port 2500 --on-ip ::1 --tproxy-mark 0x1
sudo ip6tables -t mangle -A PREROUTING -j HYSTERIA
```

本机流量的 IPv6 OUTPUT 规则同理，使用 `ip6tables -t mangle -N HYSTERIA_MARK`、`-m owner --uid-owner hysteria -j RETURN` 和 `! -d 2000::/3 -j RETURN`。

### 3. nftables 规则

```nft
define TPROXY_MARK = 0x1
define HYSTERIA_USER = "hysteria"
define HYSTERIA_TPROXY_PORT = 2500
define TPROXY_L4PROTO = { tcp, udp }
define BYPASS_IPV4 = {
  0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3
}

table inet hysteria_tproxy {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;

    # 跳过已由 TProxy 接管的流量
    meta l4proto $TPROXY_L4PROTO socket transparent 1 counter mark set $TPROXY_MARK
    socket transparent 0 socket wildcard 0 counter return

    # 绕过私有和特殊地址
    ip daddr $BYPASS_IPV4 counter return
    ip6 daddr != 2000::/3 counter return

    # 重定向到 TProxy 端口
    meta l4proto $TPROXY_L4PROTO counter tproxy to :$HYSTERIA_TPROXY_PORT meta mark set $TPROXY_MARK accept
  }
}

# 仅代理本机流量时需要
table inet hysteria_tproxy_local {
  chain output {
    type route hook output priority mangle; policy accept;

    meta skuid $HYSTERIA_USER counter return
    ip daddr $BYPASS_IPV4 counter return
    ip6 daddr != 2000::/3 counter return
    meta l4proto $TPROXY_L4PROTO counter meta mark set $TPROXY_MARK
  }
}
```

保存为 `tproxy.nft` 后执行 `sudo nft -f tproxy.nft`。上面使用 `inet` 表同时处理 IPv4/IPv6：TCP 侧用 `[::]:2500` 双栈监听即可覆盖两个地址族；UDP 侧 `[::]:2500` 仅 IPv6，若同时下发 IPv4/IPv6 UDP TPROXY 规则，需要另起一个 `:2500` 的 IPv4 监听（例如第二个进程/配置）。只代理 IPv4 时删除 `ip6 daddr` 行即可。

> **验证范围说明**：以上 nftables 片段已用 `nft -c -f` 在 netns 内检查语法（`meta skuid "hysteria"` 需要系统存在该用户；测试时可用数值 UID 替代）。端到端测试实际使用 iptables/ip6tables（nf_tables 后端）；nft 原生语法未做端到端验证，使用前请结合 `nft list ruleset` 与计数器确认。

## TCP Redirect 配置

Redirect 只支持 TCP，不需要策略路由，规则比 TProxy 简单；如果内核支持 TProxy，上游建议优先使用 TProxy。配置：

```yaml
tcpRedirect:
  listen: :3500
```

### iptables

```sh
sudo iptables -t nat -N HYSTERIA
for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
  sudo iptables -t nat -A HYSTERIA -d "$net" -j RETURN
done
sudo iptables -t nat -A HYSTERIA -p tcp -j REDIRECT --to-ports 3500
sudo iptables -t nat -A PREROUTING -p tcp -j HYSTERIA

# 仅代理本机流量时（注意用 owner 匹配避免环路）
sudo iptables -t nat -A OUTPUT -p tcp -m owner ! --uid-owner hysteria -j HYSTERIA
```

IPv6：

```sh
sudo ip6tables -t nat -N HYSTERIA
sudo ip6tables -t nat -A HYSTERIA ! -d 2000::/3 -j RETURN
sudo ip6tables -t nat -A HYSTERIA -p tcp -j REDIRECT --to-ports 3500
sudo ip6tables -t nat -A PREROUTING -p tcp -j HYSTERIA
```

### nftables

```nft
define HYSTERIA_REDIRECT_PORT = 3500
define BYPASS_IPV4 = {
  0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3
}

table inet hysteria_redirect {
  chain prerouting {
    type nat hook prerouting priority filter; policy accept;
    meta l4proto tcp counter jump hysteria
  }
  chain output {
    type nat hook output priority filter; policy accept;
    meta l4proto tcp meta skuid != "hysteria" counter jump hysteria
  }
  chain hysteria {
    ip daddr $BYPASS_IPV4 counter return
    ip6 daddr != 2000::/3 counter return
    meta l4proto tcp counter redirect to :$HYSTERIA_REDIRECT_PORT
  }
}
```

不需要 OUTPUT 链（只代理局域网/转发流量）时删除 `output` 链即可。`meta skuid "hysteria"` 需要系统存在该用户（`useradd --system hysteria`）；也可以改成实际 UID 数值或按你的 nft 版本调整。

## 启动与验证

```sh
# 生成证书并校验配置（check 不绑定端口，也不修改防火墙）
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check -c examples/tproxy.yaml
./target/release/hysteria-r check -c examples/redirect.yaml

# 启动（需要 CAP_NET_ADMIN；先按上文配置好规则）
sudo -u hysteria ./target/release/hysteria-r client -c examples/tproxy.yaml
```

正常启动后会打印监听地址，例如：

```text
client ready 0.0.0.0:2500
```

验证思路：

- 从被代理的客户端访问一个公网 HTTP 服务，观察 `iptables -t mangle -L -v -n` 或 `nft list ruleset` 的计数器增长，以及 Hysteria-R 的 `tcpTProxy`/`udpTProxy` 日志。
- 用 `dig @8.8.8.8 example.com` 验证 UDP TProxy（DNS 走 UDP 53；注意 8.8.8.8 不在绕过列表中）。
- 用 `curl http://example.com` 验证 TCP TProxy/Redirect。
- 检查 `ip rule` 与 `ip route show table 100` 是否存在，TProxy 不生效时先查这两项。

## 回滚

停止客户端后按添加顺序的逆序删除规则。iptables 示例：

```sh
# TProxy IPv4
sudo iptables -t mangle -D PREROUTING -j HYSTERIA
sudo iptables -t mangle -D OUTPUT -j HYSTERIA_MARK
sudo iptables -t mangle -F HYSTERIA
sudo iptables -t mangle -X HYSTERIA
sudo iptables -t mangle -F HYSTERIA_MARK
sudo iptables -t mangle -X HYSTERIA_MARK
sudo ip rule del fwmark 0x1 lookup 100
sudo ip route del local default dev lo table 100

# TProxy IPv6
sudo ip6tables -t mangle -D PREROUTING -j HYSTERIA
sudo ip6tables -t mangle -F HYSTERIA
sudo ip6tables -t mangle -X HYSTERIA
sudo ip -6 rule del fwmark 0x1 lookup 100
sudo ip -6 route del local default dev lo table 100

# Redirect IPv4
sudo iptables -t nat -D PREROUTING -p tcp -j HYSTERIA
sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner hysteria -j HYSTERIA
sudo iptables -t nat -F HYSTERIA
sudo iptables -t nat -X HYSTERIA
```

nftables 回滚：`sudo nft delete table inet hysteria_tproxy`、`sudo nft delete table inet hysteria_tproxy_local`、`sudo nft delete table inet hysteria_redirect`，并删除 `ip rule`/`ip route`。规则持久化请使用发行版工具（`iptables-save`/`netfilter-persistent`、`nft list ruleset > /etc/nftables.conf`、systemd 单元等），并在异常退出后确认清理。

## 行为与限制

- **TCP TProxy**：监听 socket 设置 `IP_TRANSPARENT`/`IPV6_TRANSPARENT`；`accept` 后 `local_addr()` 即原始目标（IPv4-mapped IPv6 归一化为 IPv4），随后通过已认证的 QUIC 连接转发。每个 listener 最多同时处理 128 个 TCP 流；错误（连接失败、目标拒绝等）输出到 stderr，不影响监听器。
- **UDP TProxy**：监听 socket 设置 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`；每个 `(源地址, 原始目标地址)` 对应一个会话和一条 QUIC UDP 关联。回包使用绑定到原始目标地址的 connected socket（`IP_TRANSPARENT`）发送，因此客户端看到的源地址仍是原始目标。每个 listener 最多 128 个会话；空闲超时由 `udpTProxy.timeout` 控制（默认 60s）；单包上限 4096 字节（`datagram::MAX_PACKET`），0 字节或超过上限的 UDP 数据报被丢弃；会话表满时新会话被丢弃。会话表在下一次数据报到达时回收已结束任务，空闲会话由超时定时器结束。
- **TCP Redirect**：普通监听 socket，通过 `SO_ORIGINAL_DST`（IPv4）或 `IP6T_SO_ORIGINAL_DST`（IPv6）恢复重定向前的目标；每个 listener 最多 128 个并发流。只支持 TCP，不处理 UDP。
- **内核分片**：TPROXY target 会启用内核 `nf_defrag`，进入 TPROXY 的 IP 分片会先被重组；但应用层 UDP 负载仍受 4096 字节上限约束，超限丢弃。本次未对 IP 分片场景单独做端到端测试。
- **地址族**：`:port` 仅 IPv4；`[::]:port` 对 TCP TProxy 与 TCP Redirect 为双栈，对 UDP TProxy 为 IPv6-only。TCP 双栈监听可接受 IPv4-mapped 连接，目标地址会被归一化为 IPv4；UDP 双栈需要两个监听配置/进程。
- **不自动配置系统**：不管理 iptables/nftables、策略路由、IP 转发或防火墙持久化；不检测规则冲突；不提供 `tun`、`fwmark`/`bindInterface` 等出站 socket 选项。
- **非 Linux**：模块保证可编译，但配置 `tcpTProxy`/`udpTProxy`/`tcpRedirect` 会在 `check`/启动时报 `... is only supported on Linux`；不提供 macOS/Windows 透明代理。
- **不支持 TUN、Mimic、Realms**；不代理 ICMP；TCP Redirect 不代理 UDP；UDP TProxy 不做分片（依赖上层 UDP 数据报 ≤4096 字节）。
- **环路与安全**：代理本机流量时必须跳过 Hysteria-R 自身流量（独立用户 + owner/skuid 匹配）并绕过私有/特殊地址；不要把 TProxy/Redirect 监听端口暴露给不可信的本机用户；建议仅授予 `CAP_NET_ADMIN`（及低端口所需的 `CAP_NET_BIND_SERVICE`），不要长期以完整 root 运行。
- **与端口跳跃/Gecko/ECH 组合**：透明入口只是本地监听器，出站 QUIC 仍可配置混淆、端口跳跃或客户端 ECH；本次发布未单独验证这些组合，生产使用前请实测。

## 测试

`tests/transparent.rs` 包含 6 个端到端测试，每个测试在全新的用户+网络命名空间（`unshare -Urn`）内创建 veth 对和第二个 netns，只在私有 netns 内配置 iptables/ip6tables，不触碰宿主网络：

- IPv4：
  - `tcp_tproxy_end_to_end`：mangle `TPROXY --on-port 15001 --tproxy-mark 1` + 策略路由，验证 TCP 回显。
  - `udp_tproxy_end_to_end`：mangle `TPROXY --on-port 15003 --tproxy-mark 1` + 策略路由，验证 UDP 回显。
  - `tcp_redirect_end_to_end`：nat `REDIRECT --to-ports 15002`，验证 TCP 回显。
- IPv6：
  - `tcp_tproxy_ipv6_end_to_end`：`[::]:15001` 双栈监听，ip6tables `TPROXY` + IPv6 策略路由，验证 IPv6 回显以及 IPv4-mapped 流量复用同一监听。
  - `udp_tproxy_ipv6_end_to_end`：`[::]:15003`（IPv6-only），ip6tables `TPROXY` + IPv6 策略路由，验证 IPv6 UDP 回显。
  - `tcp_redirect_ipv6_end_to_end`：`[::]:15002`，ip6tables nat `REDIRECT`，验证 IPv6 TCP 回显。

若环境不支持非特权 user+netns、veth 或对应的 TPROXY/REDIRECT 目标（例如受限容器或非 Linux），测试会打印 `skipping ...` 并返回成功，不会失败或污染宿主；IPv6 用例还要求 `ip6tables` 与 IPv6 地址配置可用，否则单独跳过。测试本身不需要 root（使用 unprivileged user namespaces）；生产运行仍需要 `CAP_NET_ADMIN`（TCP Redirect 监听除外）。另有 5 个单元测试覆盖 `sockaddr` v4/v6 解析、截断/未知 family 拒绝、`cmsg` 原始目标提取、忽略无关 `cmsg` 和 IPv4-mapped 归一化（计入库单元测试）。

```sh
# 需要 Linux 且允许 unshare -Urn；否则自动 skip
cargo test --release --locked --test transparent -- --nocapture
```

本次发布实测（Linux 7.3.11 x86_64、非 root、iptables v1.8.13 nf_tables、`unshare -Urn` 可用）：**6 passed; 0 failed; 1 ignored**，约 2.3–2.4s。每个 e2e 用例自动以 `unshare -Urn -- <test-bin> --exact <test> --nocapture` 重新执行自身（环境变量 `HYSTERIA_TRANSPARENT_NETNS_CHILD=1`），在私有 netns 内用 `unshare -n sleep 300` 建客户端 netns + veth + iptables/ip6tables 规则，Drop 时清理规则、策略路由、veth 与子进程。完整结果见[兼容性记录](compatibility.md)。

## 故障排查

| 现象 | 检查 |
| --- | --- |
| `binding tcpTProxy ... Operation not permitted` | 进程缺少 `CAP_NET_ADMIN`；用 root 或 `setcap CAP_NET_ADMIN,CAP_NET_BIND_SERVICE+ep` |
| 流量未进入 TProxy | 确认 mangle `PREROUTING` 命中计数增长；确认 `ip rule` 与 `ip route show table 100` 存在；确认 `--tproxy-mark` 与 fwmark 一致 |
| 连接被绕过/直连 | 检查绕过列表（私有网段、`127.0.0.0/8` 等）是否覆盖了目标；本机流量检查 `OUTPUT` 链与 owner 匹配 |
| 出现环路、客户端流量异常 | 确认已跳过 Hysteria-R 自身用户流量；确认服务端地址未被 TPROXY 规则捕获；必要时把服务端 IP 加入绕过列表 |
| Redirect 目标错误 | `SO_ORIGINAL_DST` 仅在 nat `REDIRECT`/DNAT 后有效；确认规则在 nat 表且目标端口与 `listen` 一致 |
| UDP TProxy 无回包 | 确认 `ip rule`/路由存在；检查会话上限（128）与超时；确认单包不超过 4096 字节 |
| IPv6 不生效 | `:port` 仅 IPv4；IPv6 需要 `[::]:port` 监听与 `ip -6 rule/route`、`ip6tables` 规则。TCP TProxy/Redirect 的 `[::]:port` 是双栈，UDP TProxy 的 `[::]:port` 仅 IPv6，需要另起 `:port` 监听 IPv4 |
