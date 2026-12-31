# ACL 的 GeoIP / GeoSite

Hysteria-R 在服务端 ACL 中支持 v2fly 格式的 GeoIP/GeoSite 数据文件，以及上游 legacy ACL 的 `geoip:`、`geosite:` 规则。匹配语义对齐 Hysteria v2.14.1（包括 `inverse_match`、`name@attr` 属性过滤和 IPv4-mapped IPv6 处理）。Hysteria-R **不自动下载**数据文件，需要自行获取并在服务端配置路径。

示例：[examples/geoip.yaml](../examples/geoip.yaml)。ACL 基础语法见[兼容性记录](compatibility.md#配置要点)。

## 数据文件

使用 v2fly `geoip.dat` / `geosite.dat` 格式（protobuf 的 `GeoIPList` / `GeoSiteList`，定义见上游 `extras/outbounds/acl/v2geo/v2geo.proto`），**不是** sing-box 的 JSON 规则集。

推荐来源（与上游 Hysteria 的自动下载源一致）：

```sh
# Loyalsoldier/v2ray-rules-dat（文件名与 Hysteria 上游一致）
curl -L -o geoip.dat   https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat
curl -L -o geosite.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat
```

也可以使用 v2fly 的发布文件：

```sh
# v2fly/geoip 的 geoip.dat
curl -L -o geoip.dat https://github.com/v2fly/geoip/releases/latest/download/geoip.dat
# v2fly/domain-list-community 的 dlc.dat 即 geosite 格式，可重命名为 geosite.dat
curl -L -o geosite.dat https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
```

说明：

- 仓库**不内置** `.dat` 文件，也不在启动时联网下载；请自行下载并放到服务端可读路径，必要时定期更新。
- 数据文件路径相对服务端进程工作目录解析。也可以写绝对路径。
- 启动/`check --server` 时会解析并校验**整个**数据文件（GeoIP 的全部 CIDR、GeoSite 的全部域名与属性）；只有正则会在规则引用到对应站点时才编译。文件缺失、为空（0 字节）、损坏或格式错误都会报错并给出路径。Loyalsoldier 当前发布文件约 17 MB（GeoIP）+ 13 MB（GeoSite），v2fly 的 `dlc.dat` 约 2–3 MB，首次加载耗时与内存随文件大小增长。
- `geoip:private` 是例外：未配置 `acl.geoip`，或配置的数据库中没有 `PRIVATE` 条目时，使用内置私有网段列表（与 v2fly `PRIVATE` 一致，见下文）。

## 服务端配置

```yaml
acl:
  geoip: geoip.dat          # 可选：GeoIP 数据文件
  geosite: geosite.dat      # 可选：GeoSite 数据文件
  inline:                   # 或使用 acl.file（二者只能选一个）
    - reject(geoip:private)
    - reject(geosite:category-ads-all)
    - reject(geosite:google@ads)
    - direct(geosite:cn, tcp/443)
    - reject(geoip:cn)
    - direct(all)
```

- `acl.geoip`、`acl.geosite` 可与 `acl.inline` 或 `acl.file` 并用；`acl.file` 与 `acl.inline` 仍然互斥。
- `acl.file` 是纯文本规则文件，每行一条 legacy 规则，`#` 后为注释；`acl.inline` 是规则字符串数组。
- 规则按顺序匹配，**首条命中生效**；未命中默认直连。需要白名单时用 `reject(all)` 收尾。
- 启动时加载并校验数据文件与所有规则；`hysteria-r check --server -c server.yaml` 可在不启动服务的情况下验证（使用静态证书时需要证书文件可读；ACME 模式只做纯配置校验）。
- 数据文件较大（Loyalsoldier 最新版约 17 MB + 13 MB，v2fly `dlc.dat` 约 2–3 MB），加载耗时与内存随文件大小增长。

## 规则语法

沿用 legacy ACL 语法（与现有规则一致）：

```text
outbound(address)
outbound(address, proto/port)
outbound(address, proto/port, rewrite_address)
```

- `outbound`：`direct`、`default`（直连）或 `reject`。
- `address` 新增两种：
  - `geoip:<code>`：国家/地区代码（大小写不敏感），如 `geoip:cn`、`geoip:us`、`geoip:private`；不支持属性（`geoip:cn@xx` 会报错）。
  - `geosite:<name>[@attr...]`：GeoSite 分类名，如 `geosite:google`、`geosite:cn`、`geosite:category-ads-all`；`@attr` 可叠加多个，表示布尔属性 AND，如 `geosite:google@cn@ads`。
- `proto/port`：`tcp`、`udp`、`*`；端口可以是 `80`、`80-90`、`*`。省略时匹配所有协议和端口。
- 第三个参数（目标 IP 重写）只支持 `direct`/`default` 的非 geo 规则；`geoip:`/`geosite:` 规则与重写互斥，配置时会报错。
- 大小写：动作、协议、地址和 `@attr` 均按小写处理；域名匹配不区分大小写并忽略末尾的点。

示例：

```text
reject(geoip:cn)
reject(geoip:private)
reject(geosite:category-ads-all)
reject(geosite:google@ads)
direct(geosite:cn, tcp/443)
direct(geosite:cn, tcp/80)
direct(all)
```

注意顺序：上例中 `reject(geosite:google@ads)` 必须在 `direct(all)` 之前；`direct(geosite:cn, tcp/443)` 只放行 TCP/443，其它端口的 CN 域名会继续匹配后面的规则。

## 匹配语义

### GeoIP

- 数据文件中的每个条目包含若干 IPv4/IPv6 CIDR，以及可选的 `inverse_match` 标志；`inverse_match: true` 时，不在列表中的地址才算命中。
- 客户端请求的是域名时，服务端先解析域名（系统 DNS），再对每个候选 IP 逐一检查规则：每个候选 IP 独立按首条命中规则判断，被 `reject` 的地址被丢弃，其余地址用于拨号。因此 GeoIP 规则会作用于最终解析到的 IP，无论客户端请求的是域名还是 IP。
- IPv4-mapped IPv6 地址（如 `::ffff:1.2.3.4`）按 IPv4 匹配。
- 未配置 `acl.geoip` 时，`geoip:private` 回退到内置列表：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/3`、`::/127`、`fc00::/7`、`fe80::/10`、`ff00::/8`。
- 配置了 `acl.geoip` 但数据库中没有 `PRIVATE` 条目时，`geoip:private` 仍使用上述内置列表。
- 其它 `geoip:` 代码在无数据库时会报 `GeoIP database not available; configure acl.geoip`；数据库中没有该代码时报 `GeoIP country code ... not found in ...`。

### GeoSite

- 数据中的域名条目有四种匹配类型：
  - `Full`：精确匹配域名；
  - `RootDomain`：匹配域名本身及其所有子域名（`example.com` 与 `a.example.com`）；
  - `Plain`：子串匹配（如 `google` 可匹配 `google.com`、`mygoogle.example`）；
  - `Regex`：正则匹配（RE2 风格；Rust 侧用 `regex` crate，未锚定，与 Go `regexp` 的搜索语义一致）。
- 域名比较不区分大小写，并忽略末尾的点。
- `@attr` 过滤为布尔属性 AND：例如 `geosite:google@cn` 只匹配带 `cn` 属性的条目；`geosite:google@cn@ads` 要求同时带 `cn` 和 `ads`。数据中属性值为 `false`/`0` 视为不具备该属性，`true`/非 0/无值视为具备。`@!cn` 按字面属性键 `!cn` 匹配（v2fly 数据中存在该属性）。
- GeoSite 只匹配**目标域名**；如果客户端直接以 IP 字面量访问，通常不会命中 GeoSite 规则（IP 字面量不会做反向 DNS）。
- 未知站点名会报 `GeoSite name ... not found ...`；引用到非法正则会在加载时报 `invalid GeoSite regex`。

## 完整示例

```yaml
# examples/geoip.yaml（需先下载 geoip.dat / geosite.dat）
listen: 0.0.0.0:8443
tls:
  cert: server.crt
  key: server.key
auth:
  type: userpass
  userpass:
    demo: replace-me
acl:
  geoip: geoip.dat
  geosite: geosite.dat
  inline:
    - reject(geoip:private)
    - reject(geosite:category-ads-all)
    - reject(geosite:google@ads)
    - direct(geosite:cn, tcp/443)
    - direct(geosite:cn, tcp/80)
    - reject(geoip:cn)
    - direct(all)
```

验证：

```sh
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check --server -c examples/geoip.yaml
```

未下载数据文件时，`check` 会报 `loading acl.geoip ... reading GeoIP database geoip.dat ... No such file or directory`，这是预期行为。

## 错误与限制

- **数据文件错误**：缺失或不可读报 `loading acl.geoip ... reading GeoIP database ...`；空文件报 `GeoIP database <path> is empty`（GeoSite 同理）；损坏/格式错误报 `parsing GeoIP database ...` 或 `parsing GeoSite database ...`；未知 country/site、非法规则带 `ACL line N` 提示。
- **不自动下载**：与上游 Hysteria 不同，Hysteria-R 不会自动从网络下载或定期更新 `geoip.dat`/`geosite.dat`；需要自行获取和更新。
- **无表达式 ACL**：只支持 legacy 语法（`acl.inline` / `acl.file`）；不支持上游 v2.14.0 起的 `acl.rules` 表达式、`acl test`、`acl translate`、`auth.id` 等变量、出站列表（outbounds）与协议嗅探。
- **无自定义 DNS / resolver**：域名解析使用系统 DNS；GeoIP 只匹配解析后的地址，GeoSite 只匹配目标域名。
- **规则与重写互斥**：`geoip:`/`geosite:` 不能与第三个参数（IP 重写）同时使用；`reject` 规则也不支持重写。
- **正则兼容性**：数据中的正则按 Rust `regex` 语法编译；极少数 Go/RE2 特性（如反向引用）不被支持，会在引用对应站点时于启动/`check` 阶段报错，而不是静默跳过。
- **性能**：GeoIP 匹配为 CIDR 列表线性/前缀匹配；GeoSite 正则在加载时编译。数据文件很大时首次加载较慢，属于预期。
- **规则顺序敏感**：首条命中即生效；`reject` 与 `direct` 的排列会直接影响结果，建议把 `reject` 放在前面、`direct(all)` 放最后。
