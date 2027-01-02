# ACL、出站、DNS 与协议嗅探

服务端的请求管线为 **Resolver → 协议嗅探（可选）→ ACL → Outbound**：先按 `resolver` 解析目标域名，必要时嗅探 TCP/QUIC 中的真实域名并改写目标，再按 ACL 规则选出出站（`direct`、`reject` 或自定义 `outbounds`），最后建立连接。ACL 支持表达式规则（`acl.rules` / `acl.rulesFile`）与 legacy 规则（`acl.file` / `acl.inline`），两者共用同一个匹配引擎；GeoIP/GeoSite 支持自动下载与定时更新。

示例：[examples/acl-rules.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/acl-rules.yaml)（表达式 ACL）、[examples/outbounds.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/outbounds.yaml)（resolver + sniff + outbounds）、[examples/geoip.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/geoip.yaml)（GeoIP/GeoSite）。Geo 数据格式与匹配细节见 [GeoIP/GeoSite](geoip.md)。

## 配置入口

```yaml
acl:
  # 四种规则来源只能选其一（互斥）：
  rules:                       # 表达式规则（或内联 legacy 片段）
    - outbound: direct
      match: 'dst.host == "example.com" && dst.port == 443'
    - outbound: reject
      match: 'geoip("private", client.ip)'
    - outbound: proxy
      match: 'auth.id == "alice" && proto == "tcp"'
      hijack: 203.0.113.10     # 可选：把目标改写为指定 IP（保留端口）
    - outbound: reject
      match: 'true'
  # rulesFile: rules.yaml      # YAML 列表文件，条目格式与 acl.rules 相同
  # inline:                    # legacy 文本规则（字符串数组）
  #   - reject(geoip:private)
  #   - direct(all)
  # file: acl.txt              # legacy 文本规则文件（每行一条，# 注释）
  geoip: geoip.dat             # 显式路径（可选）；省略时在规则引用 geoip 时自动下载
  geosite: geosite.dat         # 显式路径（可选）；省略时在规则引用 geosite 时自动下载
  geoUpdateInterval: 168h      # 自动下载数据库的刷新间隔，默认 7 天
```

- `acl.file`、`acl.inline`、`acl.rules`、`acl.rulesFile` 四者互斥；同时配置多个会报错。
- `acl.rulesFile` 是 YAML 条目列表（文件内容以 `- outbound: ...` 开头），**不是** legacy 文本；legacy 文本请用 `acl.file` 或在 `rules` 中用 `legacy` / `legacyFile` 片段。
- `acl.geoip`/`acl.geosite` 显式指定路径时，文件缺失/损坏/为空在 `check --server` 和启动时报错，且不会自动下载/更新；省略时启用自动下载（见下文）。
- 未配置任何 ACL 规则来源时，服务端对已认证用户默认直连（`direct`）；配置了规则但全部未命中时，使用默认出站（`default`，即 `outbounds` 中第一个，未配置则为内置 `direct`）。
- 规则按顺序匹配，**首条命中生效**。白名单场景请在末尾加 `- outbound: reject` + `match: 'true'`（或 legacy `reject(all)`）。

## 规则条目

`acl.rules` / `acl.rulesFile` 的每个条目是以下三种形式之一（`rules[i]` 为错误定位）：

```yaml
- outbound: direct            # 1) 表达式规则
  match: 'dst.port == 443'    #    可选；省略或 true 表示匹配所有请求
  hijack: 203.0.113.10        #    可选；必须是 IP 地址（IPv6 亦可）

- legacy: |                   # 2) 内联 legacy 规则文本（可多行）
    reject(geoip:private)
    direct(all)

- legacyFile: legacy.txt      # 3) legacy 文本文件；相对路径按进程工作目录解析
```

- 每个条目必须且只能设置一种形式（表达式字段、`legacy`、`legacyFile`）；`outbound` 在表达式规则中必填。
- `outbound` 名称大小写不敏感，必须是内置 `direct`/`reject`/`default` 或 `outbounds` 中定义的名字；未定义会在启动/`check` 时报 `outbound ... not found`。
- `hijack` 把目标主机改写为指定 IP（端口不变），随后仍按出站连接；`hijack` 只接受 IP 字面量，不支持域名。
- 错误信息带来源定位，例如 `error at rules[0]: ...`、`error at rules[1] line 2: ...`。

## Legacy 规则语法

legacy 规则与 v0.3.0 相同（Geo 部分见 [GeoIP/GeoSite](geoip.md)）：

```text
outbound(address)
outbound(address, proto/port)
outbound(address, proto/port, rewrite_address)
```

- `outbound`：`direct`、`default`、`reject` 或自定义出站名（legacy 规则也支持自定义出站名）。
- `address`：IP、CIDR、域名（精确）、通配符（`*`）、`suffix:example.org`、`all`/`*`、`geoip:<code>`、`geosite:<name>[@attr...]`。
- `proto/port`：`tcp`/`udp`/`*`，端口为单个端口、范围或 `*`。
- 第三个参数（IP 重写）仅支持 `direct`/`default`，且不能与 `geoip:`/`geosite:` 同时使用。
- legacy 规则在加载时被翻译为表达式规则，与 `acl.rules` 走同一求值器；`hysteria-r acl translate` 可把 legacy 文本转换为等价的 `acl.rules` YAML。

## 表达式语言

表达式是 [expr-lang](https://expr-lang.org) 的一个自包含子集，编译期做名称/字段/类型检查，运行期错误（例如 `int("x")`）视为“不匹配”。

### 变量

| 变量 | 类型 | 含义 |
| --- | --- | --- |
| `proto` | string | `"tcp"` 或 `"udp"` |
| `dst.host` | string | 目标主机（小写、去末尾点；可能是 IP 字面量） |
| `dst.port` | int | 目标端口 |
| `dst.ipv4` / `dst.ipv6` | string | 解析到的 IPv4 / IPv6 地址；未解析到时为空字符串 |
| `auth.id` | string | 认证用户 ID（`password` 认证为 `user`；`userpass` 为用户名；HTTP/命令认证为返回的 ID） |
| `client.ip` / `client.port` | string / int | 客户端地址；IP 未知时为空字符串、端口为 0 |
| `$env` | struct-like | 整个环境（如 `$env.auth.id`、`$env.dst.port`、`$env.proto`）；支持成员访问，不是任意 map 索引 |
| `let` 绑定 | 任意 | `let x = ...; ...` |

`client?.ip` 可选链在客户端 IP 未知时返回空字符串（`Client` 对象本身不会为 nil，与上游环境一致）；`??` 为 nil 合并。

### 语法与运算

- 字面量：布尔、整数（十进制/`0x` 十六进制）、浮点、字符串（双引号、单引号、反引号）、`nil`、列表 `[...]`、map `{"k": v}`、整数范围 `1..5`（含端点）。
- 运算符：`||`/`or`、`&&`/`and`、`!`/`not`、`== != < <= > >=`、`in`、`not in`、`+ - * / % ** ^`、`..`、`?:`、`? :`、`|`（管道）、`matches`、`contains`、`startsWith`、`endsWith`（也可写成 `not ...`）。
- 内置函数（可用函数式或方法式调用，如 `dst.host.endsWith(".cn")`、`auth.id.lower()`）：
  `len`、`type`、`abs`、`ceil`、`floor`、`round`、`int`、`float`、`string`、`trim`、`trimPrefix`、`trimSuffix`、`upper`、`lower`、`split`、`splitAfter`、`replace`、`repeat`、`join`、`indexOf`、`lastIndexOf`、`hasPrefix`、`hasSuffix`、`startsWith`、`endsWith`、`contains`、`matches`、`min`、`max`、`sum`、`mean`、`median`、`first`、`last`、`get`、`take`、`keys`、`values`、`reverse`、`uniq`、`concat`、`flatten`、`sort`、`toJSON`、`fromJSON`、`toBase64`、`fromBase64`。
- 列表/字符串索引：`split("a,b", ",")[1]`、`fromJSON("[1,2]")[1]`；`"port" in dst`、`proto in {"tcp": 1}`。
- `matches` 使用 Rust `regex`（RE2 风格、未锚定）；非法正则在编译期报错。

### 匹配函数

| 函数 | 语义 |
| --- | --- |
| `domain("pattern")` | 目标主机匹配精确域名；`pattern` 含 `*` 时按通配符（`*` 匹配任意字符序列，含点） |
| `suffix("example.com")` | 匹配 `example.com` 本身及其子域名（按标签边界；`notexample.com` 不匹配） |
| `cidr("10.0.0.0/8")` 或 `cidr("1.2.3.4")` | 匹配目标解析到的 IPv4/IPv6；支持裸 IP；IPv4-mapped IPv6 按 IPv4 处理 |
| `geoip("cn")` | 按 GeoIP 数据匹配目标解析到的地址；`geoip:private` 在无数据时回退内置私有网段 |
| `geosite("google@ads")` | 按 GeoSite 数据匹配目标域名；支持 `@attr` 属性（AND） |
| `legacy("geoip:cn")` 等 | 使用 legacy 地址语法：`all`/`*`、`suffix:`、CIDR/IP、`geoip:`、`geosite:`、域名/通配符 |

- 所有匹配函数都接受 **1 个参数**（匹配目标 `dst`）或 **2 个参数**（第一个参数仍须是字符串字面量；第二个参数是字符串、`dst` 或 `$env`，用于显式指定要匹配的值）。例如 `geoip("private", client.ip)`、`cidr("10.0.0.0/8", client.ip)`、`suffix("example.com", dst.host)`。
- 域名匹配不区分大小写并忽略末尾的点；`xn--` punycode 标签会解码为 Unicode 后匹配。
- 匹配器在编译期构建并缓存，同一 `(类型, 模式)` 的规则共享实例。

### 不支持或与上游有差异的语法

- 不支持闭包/谓词（`all`、`any`、`filter`、`map`、`reduce` 等）与 `#`/`$` 谓词变量。
- 不支持 `if cond { ... } else { ... }` 条件表达式（可用三元 `?:`）。
- 时间相关内置函数（`now`、`date`、`duration`、`timezone`）被禁用，以保证 ACL 结果可缓存且确定。
- 不支持对结构体的任意方法调用、非字符串键的 map 索引、用户自定义函数。
- `matches` 使用 Rust `regex` 而非 Go `regexp`；常见 RE2 子集行为一致，极少数特性（如反向引用）不支持并在编译期报错。
- `hijack` 与 legacy 的 IP 重写只接受 IP，不接受域名。

## 出站（Outbounds）

`outbounds` 是服务端可用的出站列表，ACL 规则通过 `outbound` 名称选择：

```yaml
outbounds:
  - name: proxy
    type: socks5
    socks5:
      addr: 127.0.0.1:1080
      username: user          # 可选；与 password 成对
      password: pass
  - name: http-proxy
    type: http
    http:
      url: "http://user:pass@127.0.0.1:8080"   # 或 https://...；用户名/密码可写在 URL 中
      insecure: false                          # HTTPS 代理证书校验；仅测试用
  - name: local-v4
    type: direct
    direct:
      mode: "4"               # auto（默认）/ 4 / 6 / 46 / 64
      bindIPv4: 192.0.2.10    # 可选：直连出站源地址
      bindIPv6: "2001:db8::10"
      bindDevice: eth0        # 可选：Linux SO_BINDTODEVICE
      fastOpen: false         # 可选：Linux TCP_FASTOPEN_CONNECT
```

| 类型 | 行为 | 限制 |
| --- | --- | --- |
| `direct` | 本地直连；`mode: auto` 对 TCP 进行 IPv4/IPv6 happy-eyeballs、对 UDP 优先 IPv4；`4`/`6`/`46`/`64` 控制地址族偏好；`bindIPv4`/`bindIPv6` 绑定源地址；`bindDevice` 绑定网卡（Linux）；`fastOpen` 使用 Linux TCP Fast Open | `bindDevice`/`fastOpen` 仅 Linux；`fastOpen` 在非 Linux 报错 |
| `socks5` | SOCKS5 CONNECT 与 UDP ASSOCIATE；可选用户名/密码认证；域名直接交给代理解析（不本地解析） | 需要可用的 SOCKS5 代理；不支持 SOCKS5 BIND |
| `http` | HTTP/HTTPS 代理 CONNECT（TCP）；URL 中的用户名/密码以 Basic 认证发送；`insecure` 跳过 HTTPS 代理证书校验 | 仅 TCP；UDP 请求会被拒绝 |

- 内置出站：`direct`（`mode: auto`）、`reject`；`default` 指向第一个自定义出站，未配置自定义出站时指向 `direct`。用户定义的 `direct`/`reject`/`default` 会覆盖内置行为。
- 名称不能为空或重复（大小写不敏感）；未知 `type`、非法 `mode`、非法 `bindIPv4`/`bindIPv6`、非法 `socks5.addr`、非 `http(s)` 的 `http.url` 在启动/`check` 时报错。
- 未配置 `outbounds` 时行为与 v0.3.0 一致：ACL 的 `direct`/`reject` 直连或拒绝；`default` 为直连。
- 直连与出站连接超时默认 10 秒；连接错误返回给客户端，不自动切换其它出站。

## 自定义 DNS（resolver）

`resolver` 决定 ACL 之前如何解析目标域名，默认使用系统 DNS：

```yaml
resolver:
  type: udp                  # system（默认）/ udp / tcp / tls（或 tcp-tls）/ https（或 http）
  udp:
    addr: 1.1.1.1:53         # 也支持 1.1.1.1（默认 53）、[v6]:port
    timeout: 2s              # 默认 2s；100ms–60s
  # tcp:
  #   addr: 1.1.1.1:53
  # tls:
  #   addr: 1.1.1.1:853
  #   sni: cloudflare-dns.com   # 可选，覆盖 TLS SNI
  #   insecure: false
  # https:
  #   addr: https://cloudflare-dns.com/dns-query   # 或 dns.google（补全为 https://dns.google:443/dns-query）
  #   sni: ""
  #   insecure: false
```

- `system`（或省略 `type`）：使用操作系统解析器；配置了 ACL 时启用系统 resolver，未配置 ACL 且 `type` 为空时直连出站内部按需解析。
- `udp`/`tcp`：按 hickory-proto 线格式发送 A 与 AAAA 查询；UDP/TCP/DoT 对单次查询重试 2 次；跟随 CNAME 链最多 16 跳；返回第一个 IPv4 与第一个 IPv6 及最后错误。
- `tls`：DNS-over-TLS（RFC 7858），默认端口 853；`sni` 覆盖证书校验名称；`insecure` 跳过证书校验（仅私有测试 DNS 用）。
- `https`：DNS-over-HTTPS（RFC 8484，POST `application/dns-message`）；reqwest 已启用 HTTP/2 特性，DoH 通过 ALPN 协商 HTTP/2（服务端仅支持 HTTP/1.1 时回退）；裸 `host[:port]` 自动补全为 `https://host[:port]/dns-query`；`insecure` 跳过证书校验。
- 目标是 IP 字面量时不查询 DNS，直接使用该 IP。
- 解析失败时 ACL 仍会以无 IP 的请求参与匹配（GeoIP/CIDR 不命中，GeoSite/域名规则仍可命中）；若最终选择直连出站且解析结果为空，连接会报 `resolve error: ...`；SOCKS5/HTTP 出站则把域名交给代理解析。
- 仅当 `resolver` 显式配置或存在 ACL 时，服务端才会在 ACL 前解析；无 ACL 时直连出站自行解析。
- 超时 100ms–60s；非法地址/类型在 `check --server` 报错。

## 协议嗅探（sniff）

当客户端把域名解析成 IP 后再连接（或直接访问 IP）时，ACL 只能看到 IP。`sniff` 会在转发前读取 TCP 流或 QUIC Initial 包，恢复 HTTP `Host` 或 TLS/QUIC SNI，并把目标主机改写为该域名，使域名/GeoSite 规则生效：

```yaml
sniff:
  enable: true         # 官方字段名是 enable（不是 enabled）
  timeout: 4s          # 默认 4s；0 使用默认；1ms–24h
  rewriteDomain: false # 默认 false：目标已是域名时不嗅探；true 时也改写已有域名
  tcpPorts: "80,443"   # 可选；省略/空 = 所有 TCP 端口；支持逗号并集、范围、all/*
  udpPorts: "443"      # 可选；省略/空 = 所有 UDP 端口
```

> **注意字段名**：官方 Hysteria v2.14.2 的开关字段是 `sniff.enable`（`mapstructure:"enable"`），不是 `enabled`；`enabled` 只用于 `mimic.enabled` 与 `realm.portMapping.enabled`。官方配置加载器（viper）会静默忽略未知字段，因此写成 `sniff.enabled: true` 时官方服务端不会报错，但嗅探实际处于关闭状态。Hysteria-R 采用严格解析：遇到 `sniff.enabled` 会报错并提示 `did you mean sniff.enable?`，同时不会回显配置中的敏感值。

- **TCP**：最多读取 64 KiB 或直到 `timeout`；识别 HTTP 请求头（`Host`）与 TLS ClientHello（SNI）；已读取的字节会原样转发给目标，不丢数据。无法识别时保持原目标。
- **UDP**：解密 QUIC Initial 包（RFC 9001/9369）提取 ClientHello SNI；最多缓存前 8 个包（跨包 ClientHello 可恢复）；识别后把整个 UDP 会话的目标改写为嗅探到的域名（端口不变），客户端仍使用原始目标地址。无法识别时按原目标继续。
- 嗅探只对满足 `check` 条件的请求执行：目标为 IP 字面量（或 `rewriteDomain: true`）、端口命中对应列表、目标不是内部 `@...` 地址。已嗅探改写的目标会用于后续所有包/ACL/出站；域名不合法或无法识别时不改写。
- 嗅探是**尽力而为**：加密流量只能看到 SNI/`Host`；非 HTTP/TLS/QUIC 流量不会改写。启用嗅探会增加首包延迟（最多 `timeout`）。
- `sniff` 与 `acl`、`resolver`、`outbounds` 组合使用；`acl test` 不模拟嗅探（按给定目标匹配）。

## Geo 自动下载与更新

- 省略 `acl.geoip`/`acl.geosite` 且规则引用对应数据时，服务端启动会从 Loyalsoldier/v2ray-rules-dat 自动下载 `geoip.dat`/`geosite.dat` 到当前工作目录（可分别用 `HYSTERIA_GEOIP_URL`、`HYSTERIA_GEOSITE_URL` 覆盖 URL）。
- 触发条件：文件缺失、为空、无法解析，或文件修改时间早于 `geoUpdateInterval`（默认 7 天，`0` 表示默认）。下载先写临时文件、解析校验成功后原子重命名；下载或校验失败时保留并使用已有文件。
- 后台任务按 `geoUpdateInterval` 刷新并原子替换规则集；刷新失败时保留旧规则集并打印警告。
- `check --server` 为离线校验：**不会联网下载**；自动模式下若文件缺失，引用它的规则会延迟到启动时解析（校验通过）；显式路径缺失/损坏则直接报错。
- `acl test` 会像服务端一样 `warm_geo`（可能触发自动下载）。
- 显式配置的 `geoip`/`geosite` 路径不会被自动下载或更新；请自行定期更新。仓库不内置 `.dat` 文件（`.gitignore` 已忽略根目录的 `geoip.dat`/`geosite.dat`）。

## CLI：`acl translate` 与 `acl test`

```sh
# 把 legacy ACL 文本转换为等价的 acl.rules YAML（只检查语法，不校验出站/Geo 名）
./target/release/hysteria-r acl translate acl.txt
cat acl.txt | ./target/release/hysteria-r acl translate -

# 用服务端配置模拟一次请求的 ACL/出站选择（不发起连接、不嗅探）
./target/release/hysteria-r acl test -c server.yaml example.com:443 --proto tcp --ipv4 93.184.216.34
./target/release/hysteria-r acl test -c server.yaml 1.1.1.1:53 --proto udp --client 203.0.113.7 --auth alice
./target/release/hysteria-r acl test -c server.yaml example.com:443 --no-resolve
```

`acl test` 选项：`--proto tcp|udp`（默认 tcp）、`--auth <id>`、`--client <ip[:port]>`、`--ipv4 <ip>`、`--ipv6 <ip>`、`--no-resolve`。输出与上游格式一致：

```text
Request:   tcp example.com:443, auth.id "alice"
Resolved:  ipv4 93.184.216.34
Rule:      rules[0]: direct, match: dst.host == "example.com" && dst.port == 443
Outbound:  direct (built-in)
Hijacked:  203.0.113.10:443        # 仅在规则设置 hijack 时出现
```

- `Rule:` 为 `rules[i]`（表达式规则）、`rules[i] line N`（内联 legacy 片段）或 `line N`（`acl.file`/`acl.inline`）；未命中显示 `none matched, using the default outbound`。
- `Resolved:` 显示 ACL 看到的解析结果（hijack 之前）；`--ipv4`/`--ipv6`/`--no-resolve` 时标注 `(given)`；解析失败显示 `failed: ...`。
- 没有配置 ACL 时 `acl test` 报错 `no ACL configured ...`；目标非法、协议非法、客户端地址非法也会报错。
- `acl test` 会加载完整服务端配置并 `warm_geo`（自动下载）；不会绑定监听端口、不会连接目标。
- `acl translate` 输出 `acl:\n  rules:\n    - outbound: ...`；空行/`#` 注释被忽略；语法错误带行号。转换结果可放入 `acl.rules`（YAML 缩进按 `acl:` 片段直接使用）。

## 验证与测试

```sh
# 纯配置校验（不联网）
./target/release/hysteria-r check --server -c examples/acl-rules.yaml
./target/release/hysteria-r check --server -c examples/outbounds.yaml
./target/release/hysteria-r check --server -c examples/geoip.yaml

# 相关测试
cargo test --release --locked --test acl_expr -- --nocapture
cargo test --release --locked --test acl_geo -- --nocapture
cargo test --release --locked --test outbound -- --nocapture
cargo test --release --locked --test resolver -- --nocapture
cargo test --release --locked --test sniff -- --nocapture
```

本机实测：`acl_expr` 19、`acl_geo` 10、`outbound` 16、`resolver` 8（+1 ignored）、`sniff` 8 个用例全部通过（另有库内单元测试覆盖表达式、匹配器、Geo 解析、出站/嗅探/解析器细节）。`acl_expr` 覆盖：表达式语义/编译错误、legacy 与表达式引擎一致性、`acl translate` 与官方输出一致、`rules`/`rulesFile`/`legacy`/`legacyFile`、`acl test` 输出格式与错误、Geo 属性/自动下载/离线校验、配置校验；`outbound` 覆盖直连模式/绑定、SOCKS5/HTTP 代理（含认证/HTTPS/insecure）、Engine 路由、UDP、规则文件、嗅探 TCP HTTP 与 UDP QUIC 端到端；`resolver` 覆盖 system/udp/tcp/DoT/DoH、CNAME、超时/重试、配置解析；`sniff` 覆盖端口并集、TCP HTTP/TLS、QUIC Initial、超时/上限与改写条件。

## 限制与已知差异

- 表达式语言是 expr-lang 子集，不支持闭包/谓词、`if` 块、时间函数与用户函数；`matches` 用 Rust regex。
- `geoip:` 规则不支持 `@attr`；`geosite` 仅匹配目标域名（IP 字面量不反查）。
- `geoip:private` 在无数据库或数据库缺 `PRIVATE` 时使用内置私有网段；其它 Geo 代码需要数据文件。
- Geo 自动下载默认访问 `cdn.jsdelivr.net`（Loyalsoldier 仓库）；离线/受限网络请预置文件或设置镜像环境变量。
- `hijack` 只接受 IP；表达式规则可对任意 matcher/outbound 设置 `hijack`；legacy 语法的第三参数重写仍只允许非 geo 的 `direct`/`default`（且 `reject` 不允许）。
- 协议嗅探只识别 HTTP `Host`、TLS/QUIC SNI；不做 TLS 解密、不做 HTTP/2 `:authority` 以外的协议识别；加密流量只能看到 SNI；`acl test` 不模拟嗅探。
- 自定义 resolver 的 DoH 通过 ALPN 协商 HTTP/2（回退 HTTP/1.1）；无 DNSSEC、无 ECS、无自定义 hosts；A/AAAA 查询并发但每个族只返回第一个地址。
- SOCKS5 出站不支持 BIND；HTTP 出站不支持 UDP；直连的 `bindDevice`/`fastOpen` 仅 Linux。
- 规则匹配缓存 1024 条；规则/Geo 更新后原子替换并清空缓存。
