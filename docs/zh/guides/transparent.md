# Linux 透明代理（TPROXY / Redirect）

Hysteria-R 在 Linux 上提供三个透明代理入口，配置名与上游 Hysteria v2.14.2 一致：

| 入口 | 配置字段 | 协议 | 机制 | 需要 |
| --- | --- | --- | --- | --- |
| TCP TProxy | `tcpTProxy: {listen, autoFirewall}` | TCP | `IP_TRANSPARENT` / `IPV6_TRANSPARENT`，`accept` 后 `local_addr()` 即原始目标 | mangle `TPROXY` 规则 + 策略路由 |
| UDP TProxy | `udpTProxy: {listen, timeout, autoFirewall}` | UDP | `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`，`recvmsg` 取原始目标 | mangle `TPROXY` 规则 + 策略路由 |
| TCP Redirect | `tcpRedirect: {listen, autoFirewall}` | TCP | `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` 取重定向前的目标 | nat `REDIRECT`/DNAT 规则 |

拦截规则可以继续由运维手动配置（iptables/nftables + 策略路由），也可以为每个监听器设置 `autoFirewall: true`，由 Hysteria-R 自动安装并在退出时清理规则与策略路由。透明代理仅支持 Linux，非 Linux 平台在配置校验阶段就会报错。

示例：[examples/tproxy.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/tproxy.yaml)（手动 TProxy）、[examples/transparent-auto.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/transparent-auto.yaml)（`autoFirewall`）、[examples/redirect.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/redirect.yaml)（TCP Redirect）。

## 前置条件

- Linux 内核支持 TPROXY（`xt_TPROXY` / nftables `tproxy` 表达式）、`IP_TRANSPARENT`、`SO_ORIGINAL_DST`；使用 nftables 时需 `nft`，使用 iptables 时需 `iptables`/`ip6tables` 与 `iproute2`。
- 配置/修改防火墙与策略路由需要 root 或 `CAP_NET_ADMIN`；监听 1024 以下端口还需要 `CAP_NET_BIND_SERVICE`。
- **绑定 TPROXY 监听需要 `CAP_NET_ADMIN`（内核也接受 `CAP_NET_RAW`）**：非特权用户启动 `tcpTProxy`/`udpTProxy` 会报 `binding tcpTProxy on 0.0.0.0:2500 ... Operation not permitted`。**TCP Redirect 监听不需要该 capability**（普通 socket），只有监听低端口时才需要 `CAP_NET_BIND_SERVICE`。
- TPROXY 命中的流量本身不需要开启 IP 转发（测试 netns 中 `ip_forward=0` 也能工作）；只有作为网关转发**未被代理**的流量时才需要 `sysctl -w net.ipv4.ip_forward=1`（IPv6 对应 `net.ipv6.conf.all.forwarding=1`）。
- 建议使用专用用户运行客户端并仅授予必要 capability：

```sh
useradd --system hysteria
setcap CAP_NET_ADMIN,CAP_NET_BIND_SERVICE+ep /path/to/hysteria-r
sudo -u hysteria /path/to/hysteria-r client -c /etc/hysteria-r/client.yaml
```

每次替换二进制后需要重新 `setcap`。

## 客户端配置

三个入口是**独立监听器**，可以只启用其中一个，也可以同时启用；TCP 与 UDP 的端口号可以相同（不同协议 socket）也可以不同。`tcpTProxy` 与 `tcpRedirect` 都是 TCP 监听，不能使用同一个 `addr:port`；`tcpTProxy` 与 `udpTProxy` 共用 `:2500` 则没有问题。

```yaml
# 同时代理 TCP 和 UDP（IPv4），手动配置防火墙规则
tcpTProxy:
  listen: :2500
udpTProxy:
  listen: :2500
  timeout: 60s

# 或自动安装规则/策略路由（要求通配监听地址；Linux）
# tcpTProxy:
#   listen: :2500
#   autoFirewall: true
# udpTProxy:
#   listen: :2500
#   timeout: 60s
#   autoFirewall: true

# 或只代理 TCP，使用 Redirect（不需要策略路由）
tcpRedirect:
  listen: :3500
```

字段与校验：

- `tcpTProxy.listen`、`udpTProxy.listen`、`tcpRedirect.listen`：监听地址，支持 `IP:port` 或 `:port`。
- `udpTProxy.timeout`：UDP 会话空闲超时，默认 `60s`，范围 `1s`–`86400s`。
- `autoFirewall`（三个入口均支持，默认 `false`）：自动安装本监听器所需的 nftables/iptables 规则；TPROXY 还会安装共享策略路由（fwmark `0x1`、表 `100`）。要求监听地址是通配地址（`:port`、`0.0.0.0:port` 或 `[::]:port`），仅 Linux；非通配地址或非 Linux 会在 `check`/启动时报错。
- `tcpTProxy` 与 `tcpRedirect` 不能使用相同监听地址；`tcpTProxy` 与 `udpTProxy` 可共用端口。
- **地址族**：
  - `:2500` 解析为 `0.0.0.0:2500`，仅 IPv4。
  - `[::]:2500` 对 **TCP TProxy** 与 **TCP Redirect** 是双栈监听（`IPV6_V6ONLY=0`），可同时接受 IPv6 与 IPv4-mapped 连接。
  - `[::]:2500` 对 **UDP TProxy** 自 v0.4.0 起也是**双栈**：同时绑定 IPv6-only socket 与同端口的 IPv4 socket，两个地址族的流量都由同一个 `udpTProxy` 监听器处理；`autoFirewall` 会同时安装 IPv4 与 IPv6 规则。
- 只配置透明代理入口也算有监听器，`client` 可以正常启动（不再要求同时配置 SOCKS5/HTTP/转发）。
- 若希望客户端先就绪再等待首次流量（例如服务端尚未启动），设置 `lazy: true`；默认会在启动时先连接服务端。

## 自动防火墙（`autoFirewall: true`）

设置 `autoFirewall: true` 后，客户端在**所有监听 socket 绑定成功之后**才安装规则；任一步失败会回滚已安装的规则/策略路由并关闭 socket。规则在监听器/客户端退出（包括 `Ctrl-C`/`SIGTERM`）时自动清理。

安装内容：

- **TPROXY（`tcpTProxy`/`udpTProxy`）**：
  - 共享策略路由：`ip rule add fwmark 0x1 lookup 100` + `ip route add local default dev lo table 100`（IPv4 与/或 IPv6，取决于监听地址族）；已存在的规则/路由不会被重复添加，也不会在退出时删除（避免破坏运维既有配置）。
  - mangle 表规则：`PREROUTING` 与 `OUTPUT` 两个钩子；先对已由 TPROXY 接管的透明 socket 打 mark/放行，再对 `fib daddr type local`（或 `-m addrtype --dst-type LOCAL`）RETURN，随后绕过私有/特殊地址与 Hysteria 服务端地址，最后 `TPROXY --on-port <listen-port> --tproxy-mark 0x1`；`OUTPUT` 对本机流量打 mark，经策略路由回环到 `PREROUTING` 后由 TPROXY 接管。
  - 每个 TPROXY 监听器生成独立表/链（名称带地址/端口/协议/排除项哈希，如 `hysteria_auto_<hash>` 或 `HYSTERIA-AUTO-<hash>-PRE/OUT`），便于多监听器共存与精确清理。
- **REDIRECT（`tcpRedirect`）**：nat 表 `PREROUTING`/`OUTPUT` 规则，绕过私有/特殊地址与服务端地址后 `REDIRECT --to-ports <listen-port>`；不安装策略路由。
- **绕过范围**：回环、私有/特殊 IPv4 网段（`0.0.0.0/8`、`10.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4`、`240.0.0.0/4`）、非 `2000::/3` 的 IPv6 地址；以及**当前客户端配置的 Hysteria 服务端地址与端口**（启动时解析服务端主机并加入排除，避免代理自身 QUIC 流量形成环路）。因此 `autoFirewall` 不能与 Realms 一起使用（服务端地址在运行时才确定），配置会报错。
- **后端选择**：优先使用 nftables（`nft` 在 `PATH` 中时），否则使用 `iptables`/`ip6tables`；可用环境变量 `HYSTERIA_FIREWALL_BACKEND=nftables` 或 `iptables` 强制指定。缺少命令、权限不足（`Operation not permitted`）或规则应用失败会返回清晰错误并回滚。
- **清理**：`Cleanup` guard 在监听器 Drop 时逆序删除本进程添加的规则、链、表；自动安装的策略路由规则/表路由若为本进程添加也会删除，已存在的则保留。
- **与手动规则的关系**：`autoFirewall` 不检测/不删除运维手动添加的规则；同一监听器不要同时手动配置重复规则。`check` 只校验 `autoFirewall` 的配置约束（通配地址、Linux、服务端地址可解析、与 Realms 互斥），不安装规则。
- **环路注意**：自动规则已排除服务端地址/端口与私有网段，因此本机访问公网目标会被代理；如果服务端位于私有网段，它会被私有网段绕过规则排除；如仍有环路，请检查 `ip rule`/路由优先级或改用手动规则。

## 手动配置（TProxy）

以下示例使用 `tcpTProxy`/`udpTProxy` 监听 `2500`，fwmark `0x1`，路由表 `100`。如果只需要代理局域网流量，可跳过“代理本机流量”部分。使用 `autoFirewall: true` 时无需手动执行本节规则。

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

```text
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

保存为 `tproxy.nft` 后执行 `sudo nft -f tproxy.nft`。上面使用 `inet` 表同时处理 IPv4/IPv6：TCP 侧用 `[::]:2500` 双栈监听即可覆盖两个地址族；UDP 侧 `[::]:2500` 自 v0.4.0 起也为双栈监听（同时绑定 IPv6 与 IPv4 socket），一个监听器即可覆盖两个地址族。只代理 IPv4 时删除 `ip6 daddr` 行即可。

> **验证范围说明**：以上 nftables 片段已用 `nft -c -f` 在 netns 内检查语法（`meta skuid "hysteria"` 需要系统存在该用户；测试时可用数值 UID 替代）。端到端测试主要使用 iptables/ip6tables（nf_tables 后端）；`autoFirewall` 的 nftables 与 iptables 两种后端均有 netns 端到端测试；手写 nft 原生语法未逐一做端到端验证，使用前请结合 `nft list ruleset` 与计数器确认。

## TCP Redirect 配置

Redirect 只支持 TCP，不需要策略路由，规则比 TProxy 简单；如果内核支持 TProxy，上游建议优先使用 TProxy。配置：

```yaml
tcpRedirect:
  listen: :3500
  # autoFirewall: true   # 可选：自动安装 nat REDIRECT 规则（要求通配地址）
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

```text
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
./target/release/hysteria-r check -c examples/transparent-auto.yaml
./target/release/hysteria-r check -c examples/redirect.yaml

# 手动规则模式：先按上文配置规则，再启动（需要 CAP_NET_ADMIN）
sudo -u hysteria ./target/release/hysteria-r client -c examples/tproxy.yaml

# autoFirewall 模式：由程序安装/清理规则（需要 CAP_NET_ADMIN）
sudo ./target/release/hysteria-r client -c examples/transparent-auto.yaml
```

正常启动后会打印监听地址（官方 zap 兼容日志格式），例如：

```text
2027-01-01T04:35:10+01:00	INFO	TCP transparent proxy listening	{"addr": "0.0.0.0:2500"}
2027-01-01T04:35:10+01:00	INFO	UDP transparent proxy listening	{"addr": "0.0.0.0:2500"}
```

`--log-level debug` 会额外输出 `TCP transparent proxy connect|closed|error`、`UDP transparent proxy connect|closed|error`、`TCP redirect connect|closed|error`（字段 `addr`、`reqAddr`、`error`）。

验证思路：

- 从被代理的客户端访问一个公网 HTTP 服务，观察 `iptables -t mangle -L -v -n` 或 `nft list ruleset` 的计数器增长，以及 Hysteria-R 的透明代理 `connect`/`closed`/`error` 调试日志（`--log-level debug`）。
- 用 `dig @8.8.8.8 example.com` 验证 UDP TProxy（DNS 走 UDP 53；注意 8.8.8.8 不在绕过列表中）。
- 用 `curl http://example.com` 验证 TCP TProxy/Redirect。
- 检查 `ip rule` 与 `ip route show table 100` 是否存在，TProxy 不生效时先查这两项。
- `autoFirewall` 模式可观察 `nft list ruleset` 或 `iptables -t mangle -S` 中 `hysteria_auto_*`/`HYSTERIA-AUTO-*` 规则；停止客户端后确认已清理。

## 回滚

手动规则模式停止客户端后按添加顺序的逆序删除规则。iptables 示例：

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

`autoFirewall` 模式由进程自动清理；若进程被 `SIGKILL` 或崩溃，可能残留规则，可手动检查并删除 `hysteria_auto_*` 表或 `HYSTERIA-AUTO-*` 链，以及由程序添加的 `fwmark 0x1` 规则/表 100 路由。

## 行为与限制

- **TCP TProxy**：监听 socket 设置 `IP_TRANSPARENT`/`IPV6_TRANSPARENT`；`accept` 后 `local_addr()` 即原始目标（IPv4-mapped IPv6 归一化为 IPv4），随后通过已认证的 QUIC 连接转发。每个 listener 最多同时处理 128 个 TCP 流；错误（连接失败、目标拒绝等）输出到 stderr，不影响监听器。
- **UDP TProxy**：监听 socket 设置 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`；每个 `(源地址, 原始目标地址)` 对应一个会话和一条 QUIC UDP 关联。回包使用绑定到原始目标地址的 connected socket（`IP_TRANSPARENT`）发送，因此客户端看到的源地址仍是原始目标。每个 listener 最多 128 个会话；空闲超时由 `udpTProxy.timeout` 控制（默认 60s）；单包上限 4096 字节（`datagram::MAX_PACKET`），0 字节或超过上限的 UDP 数据报被丢弃；会话表满时新会话被丢弃。会话表在下一次数据报到达时回收已结束任务，空闲会话由超时定时器结束。
- **TCP Redirect**：普通监听 socket，通过 `SO_ORIGINAL_DST`（IPv4）或 `IP6T_SO_ORIGINAL_DST`（IPv6）恢复重定向前的目标；每个 listener 最多 128 个并发流。只支持 TCP，不处理 UDP。
- **内核分片**：TPROXY target 会启用内核 `nf_defrag`，进入 TPROXY 的 IP 分片会先被重组；但应用层 UDP 负载仍受 4096 字节上限约束，超限丢弃。未对 IP 分片场景单独做端到端测试。
- **地址族**：`:port` 仅 IPv4；`[::]:port` 对 TCP TProxy、TCP Redirect 与 UDP TProxy 均为双栈（UDP 由 IPv6-only + IPv4 两个 socket 组成）；`autoFirewall` 按监听地址族安装 IPv4/IPv6 规则。
- **手动模式不自动配置系统**：未设置 `autoFirewall` 时，不管理 iptables/nftables、策略路由或 IP 转发；不检测规则冲突。`autoFirewall` 只管理本监听器生成的规则与共享策略路由，不清理既有手动规则。
- **非 Linux**：模块保证可编译，但配置 `tcpTProxy`/`udpTProxy`/`tcpRedirect` 会在 `check`/启动时报 `... is only supported on Linux`；不提供 macOS/Windows 透明代理。
- **不代理 ICMP**；TCP Redirect 不代理 UDP；UDP TProxy 不做应用层分片（依赖上层 UDP 数据报 ≤4096 字节）。
- **环路与安全**：代理本机流量时必须跳过 Hysteria-R 自身流量并绕过私有/特殊地址；`autoFirewall` 已排除服务端地址/端口，但手动模式仍需自行排除。不要把 TProxy/Redirect 监听端口暴露给不可信的本机用户；建议仅授予 `CAP_NET_ADMIN`（及低端口所需的 `CAP_NET_BIND_SERVICE`），不要长期以完整 root 运行。
- **与端口跳跃/Gecko/ECH 组合**：透明入口只是本地监听器，出站 QUIC 仍可配置混淆、端口跳跃或客户端 ECH。v0.4.0 已验证透明代理 + Gecko、透明代理 + 端口跳跃、透明代理 + ECH（Rust 客户端 → Rust ECH 服务端，以及 `interop_netops` 中的 Rust 客户端 → 官方 ECH 服务端）；`interop_netops` 还验证了官方 Gecko 服务端 + 端口段 + 透明 `autoFirewall` 组合。完整矩阵见[兼容性记录](../reference/compatibility.md)。
- **与 TUN/Realms/Mimic**：透明代理与 TUN 是独立入口，可同时配置但未验证组合；Realms 与 `autoFirewall` 互斥（无法确定服务端地址）；Mimic 与透明代理未验证组合。

## 测试

`tests/transparent.rs` 在全新的用户+网络命名空间（`unshare -Urn`）内创建 veth 对和第二个 netns，只在私有 netns 内配置 iptables/ip6tables/nftables，不触碰宿主网络；无权限或缺少工具时自动跳过：

```sh
cargo test --release --locked --test transparent -- --nocapture
```

本机实测：**16 passed; 0 failed; 1 ignored**（ignored 为 netns 辅助函数；约 7.6s），覆盖：

- 基础入口：IPv4 TCP TProxy、UDP TProxy、TCP Redirect；IPv6 TCP TProxy、UDP TProxy、TCP Redirect；
- UDP TProxy 双栈：`[::]:port` 同时服务 IPv4 与 IPv6；
- `autoFirewall`：TCP TProxy（默认 nftables 与强制 iptables 两种后端）、TCP TProxy 双栈、UDP TProxy 双栈、TCP Redirect（含双栈）；
- 组合：透明代理 + Gecko、透明代理 + ECH（Rust 客户端 → Rust ECH 服务端）、透明代理 + 端口跳跃（服务端端口段 + `autoFirewall`）。

`tests/interop_netops.rs` 进一步覆盖自动防火墙与官方互通（netns 内运行；7 个 ignored 中 3 个为辅助函数、4 个为官方互通）：

```sh
# 非 ignored：防火墙重定向矩阵 + 服务端端口段 + Rust 客户端跳跃（nftables/iptables）
cargo test --release --locked --test interop_netops -- --nocapture

# 官方互通（4 个）：官方服务端端口段 + Rust 客户端、Rust 服务端端口段 + 官方客户端、
# 透明代理 + 官方 ECH 服务端、透明代理 + 官方 Gecko + 端口段
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop_netops -- --ignored --nocapture
```

`firewall_redirect_matrix` 验证 `firewall::setup_udp_redirect` 在 nftables/iptables 下对通配/IPv4/IPv6 绑定的本地与转发探测、远端目标不误伤以及规则清理；另 5 个库单元测试覆盖 `sockaddr` v4/v6 解析、`cmsg` 原始目标提取、IPv4-mapped 归一化等。

## 故障排查

| 现象 | 检查 |
| --- | --- |
| `binding tcpTProxy ... Operation not permitted` | 进程缺少 `CAP_NET_ADMIN`；用 root 或 `setcap CAP_NET_ADMIN,CAP_NET_BIND_SERVICE+ep` |
| `autoFirewall requires a wildcard listen address` | `autoFirewall` 只支持 `:port`/`0.0.0.0:port`/`[::]:port`；改为通配监听或改用手动规则 |
| `autoFirewall` 启动报缺少 `nft`/`iptables`/`ip` | 安装对应工具或设置 `HYSTERIA_FIREWALL_BACKEND`；确保 `ip`（iproute2）在 `PATH` |
| 流量未进入 TProxy | 确认 mangle `PREROUTING` 命中计数增长；确认 `ip rule` 与 `ip route show table 100` 存在；确认 `--tproxy-mark` 与 fwmark 一致；`autoFirewall` 模式检查 `nft list ruleset`/`iptables -S` 是否有 `hysteria_auto_*`/`HYSTERIA-AUTO-*` |
| 连接被绕过/直连 | 检查绕过列表（私有网段、`127.0.0.0/8` 等）是否覆盖了目标；本机流量检查 `OUTPUT` 链与 owner 匹配；`autoFirewall` 会额外排除服务端地址/端口 |
| 出现环路、客户端流量异常 | 确认已跳过 Hysteria-R 自身用户流量；确认服务端地址未被规则捕获；`autoFirewall` 用户请确认服务端地址可解析且未被私有网段误伤 |
| Redirect 目标错误 | `SO_ORIGINAL_DST` 仅在 nat `REDIRECT`/DNAT 后有效；确认规则在 nat 表且目标端口与 `listen` 一致 |
| UDP TProxy 无回包 | 确认 `ip rule`/路由存在；检查会话上限（128）与超时；确认单包不超过 4096 字节；双栈监听确认 IPv4/IPv6 规则都已安装 |
| IPv6 不生效 | `:port` 仅 IPv4；IPv6 需要 `[::]:port` 监听与 `ip -6 rule/route`、`ip6tables`/nft 规则；`autoFirewall` 会自动按监听地址族安装 |
| 残留规则 | `autoFirewall` 被 `SIGKILL` 后可能残留；检查并删除 `hysteria_auto_*` 表/`HYSTERIA-AUTO-*` 链与程序添加的 `fwmark 0x1` 规则/表 100 路由 |
