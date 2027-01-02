# ACL 的 GeoIP / GeoSite

Hysteria-R 在服务端 ACL 中支持 v2fly 格式的 GeoIP/GeoSite 数据文件，以及 legacy ACL 的 `geoip:`、`geosite:` 规则与表达式 ACL 的 `geoip()`、`geosite()` 匹配函数。匹配语义对齐 Hysteria v2.14.2（包括 `inverse_match`、`name@attr` 属性过滤、IPv4-mapped IPv6 处理与 `geoip:private` 回退）。

v0.4.0 起，未显式配置数据文件路径时，服务端会在规则引用 Geo 数据时**自动下载** `geoip.dat`/`geosite.dat`，并按 `acl.geoUpdateInterval` 定时刷新；也可继续显式指定本地文件。ACL 规则语法、出站、resolver 与嗅探见 [ACL、出站、DNS 与协议嗅探](acl.md)。

示例：[examples/geoip.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/geoip.yaml)。

## 数据文件

使用 v2fly `geoip.dat` / `geosite.dat` 格式（protobuf 的 `GeoIPList` / `GeoSiteList`，定义见上游 `extras/outbounds/acl/v2geo/v2geo.proto`），**不是** sing-box 的 JSON 规则集。

### 自动下载（默认）

- 省略 `acl.geoip`/`acl.geosite`，且规则引用了对应数据时，服务端启动时从 Loyalsoldier/v2ray-rules-dat 下载到当前工作目录的 `geoip.dat`/`geosite.dat`：
  - `https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat`
  - `https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat`
- 可用环境变量 `HYSTERIA_GEOIP_URL`、`HYSTERIA_GEOSITE_URL` 覆盖下载地址（镜像/内网）。
- 文件缺失、为空、无法解析，或修改时间早于 `acl.geoUpdateInterval`（默认 7 天）时触发下载；下载先写临时文件，解析校验成功后原子重命名；失败时保留并使用已有文件。
- 服务端启动后（`warm_geo`）加载/下载规则实际引用的数据库，并启动后台刷新任务；刷新失败保留旧规则集并打印警告。
- `check --server` 为离线校验：**不会联网下载**；自动模式下缺失的数据库延迟到启动时解析（校验通过）；已有文件会用于校验。

### 显式路径（不自动更新）

```yaml
acl:
  geoip: geoip.dat
  geosite: geosite.dat
```

- 显式指定路径时按原样加载；文件缺失、为空、损坏或格式错误会在 `check --server`/启动时直接报错；**不会自动下载或刷新**，请自行更新。
- 路径相对服务端进程工作目录解析，也可写绝对路径。

### 手动获取

```sh
# Loyalsoldier/v2ray-rules-dat（与自动下载源一致）
curl -L -o geoip.dat   https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat
curl -L -o geosite.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat

# 或 v2fly 发布文件
curl -L -o geoip.dat https://github.com/v2fly/geoip/releases/latest/download/geoip.dat
curl -L -o geosite.dat https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
```

- 仓库**不内置** `.dat` 文件（根目录 `geoip.dat`/`geosite.dat` 已在 `.gitignore` 中）；Loyalsoldier 当前发布文件约 17 MB（GeoIP）+ 13 MB（GeoSite），首次加载耗时与内存随文件大小增长。
- 启动/`check --server` 会解析并校验**整个**数据文件（GeoIP 全部 CIDR、GeoSite 全部域名与属性）；只有正则会在规则引用到对应站点时才编译。文件缺失、为空（0 字节）、损坏或格式错误都会报错并给出路径。
- `geoip:private` 是例外：未配置/未下载 `geoip.dat`，或数据库中没有 `PRIVATE` 条目时，使用内置私有网段列表（见下文）。

## 服务端配置

```yaml
acl:
  geoip: geoip.dat          # 可选；省略 = 自动下载（规则引用时）
  geosite: geosite.dat      # 可选；省略 = 自动下载（规则引用时）
  geoUpdateInterval: 168h   # 自动下载数据库的刷新间隔；默认 7 天；0 表示默认
  inline:                   # 或 acl.file / acl.rules / acl.rulesFile（四者互斥）
    - reject(geoip:private)
    - reject(geosite:category-ads-all)
    - reject(geosite:google@ads)
    - direct(geosite:cn, tcp/443)
    - reject(geoip:cn)
    - direct(all)
```

表达式 ACL 写法（与 legacy 等价）：

```yaml
acl:
  rules:
    - outbound: reject
      match: 'geoip("private")'
    - outbound: reject
      match: 'geosite("category-ads-all")'
    - outbound: reject
      match: 'geosite("google@ads")'
    - outbound: direct
      match: 'geosite("cn") && proto == "tcp" && dst.port == 443'
    - outbound: reject
      match: 'geoip("cn")'
    - outbound: direct
      match: 'true'
```

- `acl.geoip`、`acl.geosite` 可与任意 ACL 规则来源并用；规则来源互斥（`file`/`inline`/`rules`/`rulesFile`）。
- 规则按顺序匹配，**首条命中生效**；未命中默认直连。白名单场景用 `reject(all)` / `match: 'true'` 收尾。
- 启动时加载并校验数据文件与所有规则；`hysteria-r check --server -c server.yaml` 可离线验证；`hysteria-r acl test` 会按服务端流程 `warm_geo`（可能触发自动下载）。
- 若只配置了 `acl.geoip`/`acl.geosite` 但没有任何规则引用，显式路径仍会被加载校验；自动路径不会下载未引用的数据库。

## 规则语法

### Legacy 规则

```text
outbound(address)
outbound(address, proto/port)
outbound(address, proto/port, rewrite_address)
```

- `outbound`：`direct`、`default`、`reject` 或自定义出站名。
- `address` 的 Geo 形式：
  - `geoip:<code>`：国家/地区代码（大小写不敏感），如 `geoip:cn`、`geoip:us`、`geoip:private`；不支持属性（`geoip:cn@xx` 会报错）。
  - `geosite:<name>[@attr...]`：GeoSite 分类名，如 `geosite:google`、`geosite:cn`、`geosite:category-ads-all`；`@attr` 可叠加多个，表示布尔属性 AND，如 `geosite:google@cn@ads`。
- `proto/port`：`tcp`、`udp`、`*`；端口可以是 `80`、`80-90`、`*`。省略时匹配所有协议和端口。
- 第三个参数（目标 IP 重写）只支持 `direct`/`default` 的非 geo 规则；`geoip:`/`geosite:` 规则与 legacy 重写互斥。
- 大小写：动作、协议、地址和 `@attr` 均按小写处理；域名匹配不区分大小写并忽略末尾的点。

### 表达式匹配函数

| 形式 | 语义 |
| --- | --- |
| `geoip("cn")` | 匹配目标解析到的 IPv4/IPv6 是否属于 `cn` |
| `geoip("private", client.ip)` | 显式匹配 `client.ip`（第二参数可为字符串、`dst` 或 `$env`） |
| `geosite("google")` | 匹配目标域名是否属于 `google` |
| `geosite("google@ads")` | 带 `@attr` 属性过滤（AND） |
| `geosite("cn", dst.host)` | 显式匹配指定主机名 |
| `legacy("geoip:cn")` / `legacy("geosite:cn@ads")` | 使用 legacy 地址语法 |

表达式规则还可以自由组合 `geoip()`/`geosite()` 与 `proto`、`dst.port`、`auth.id`、`client.ip` 等条件，并可设置 `hijack`（IP 重写）——`hijack` 是表达式规则字段，不与 Geo 匹配互斥。legacy 规则中的第三个参数重写仍保持旧限制（仅非 geo 的 `direct`/`default`）。

## 匹配语义

### GeoIP

- 数据文件中的每个条目包含若干 IPv4/IPv6 CIDR，以及可选的 `inverse_match` 标志；`inverse_match: true` 时，不在列表中的地址才算命中。
- 客户端请求的是域名时，服务端先按 `resolver` 解析域名，再对解析到的 IPv4/IPv6 检查规则：`geoip()`/`geoip:` 匹配解析结果。服务端管线按请求整体匹配首条规则（一个请求同时携带解析到的 IPv4/IPv6；被选中的 `reject` 拒绝整个请求）；兼容接口 `Policy::resolve` 仍保留按地址逐一过滤的旧语义（供库调用/旧测试使用）。
- IPv4-mapped IPv6 地址（如 `::ffff:1.2.3.4`）按 IPv4 匹配。
- 未配置/未下载 `geoip.dat` 时，`geoip:private` 回退到内置列表：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/3`、`::/127`、`fc00::/7`、`fe80::/10`、`ff00::/8`。
- 配置了 `acl.geoip` 但数据库中没有 `PRIVATE` 条目时，`geoip:private` 仍使用上述内置列表。
- 其它 `geoip:` 代码在无数据库时会报 `GeoIP database not available; configure acl.geoip`（自动模式下启动时下载）；数据库中没有该代码时报 `GeoIP country code ... not found in ...`。

### GeoSite

- 数据中的域名条目有四种匹配类型：
  - `Full`：精确匹配域名；
  - `RootDomain`：匹配域名本身及其所有子域名（`example.com` 与 `a.example.com`）；
  - `Plain`：子串匹配（如 `google` 可匹配 `google.com`、`mygoogle.example`）；
  - `Regex`：正则匹配（RE2 风格；Rust 侧用 `regex` crate，未锚定，与 Go `regexp` 的搜索语义一致）。
- 域名比较不区分大小写，并忽略末尾的点。
- `@attr` 过滤为布尔属性 AND：`geosite:google@cn` 只匹配带 `cn` 属性的条目；`geosite:google@cn@ads` 要求同时带 `cn` 和 `ads`。数据中属性值为 `false`/`0` 视为不具备该属性，`true`/非 0/无值视为具备。`@!cn` 按字面属性键 `!cn` 匹配（v2fly 数据中存在该属性）。
- GeoSite 只匹配**目标域名**；如果客户端直接以 IP 字面量访问，通常不会命中 GeoSite 规则（IP 字面量不会做反向 DNS）。可配合协议嗅探（`sniff`）从 HTTP `Host`/TLS/QUIC SNI 恢复域名后再匹配。
- 未知站点名会报 `GeoSite name ... not found ...`；引用到非法正则会在加载时报 `invalid GeoSite regex`。

## 完整示例

```yaml
# 基于 examples/geoip.yaml（显式路径：需先下载数据文件，或删除 geoip/geosite 两行改用自动下载）
listen: 127.0.0.1:8443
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

# 模拟请求（会加载/下载 Geo 数据）
./target/release/hysteria-r acl test -c examples/geoip.yaml 8.8.8.8:443 --ipv4 8.8.8.8
```

未下载数据文件时，`check --server` 对显式 `acl.geoip: geoip.dat` 会报 `loading acl.geoip ... reading GeoIP database geoip.dat ... No such file or directory`（预期行为）；删除 `geoip`/`geosite` 显式路径后则走自动下载（`check` 离线不下载，启动时下载）。

## 错误与限制

- **数据文件错误**：缺失或不可读报 `loading acl.geoip ... reading GeoIP database ...`；空文件报 `GeoIP database <path> is empty`（GeoSite 同理）；损坏/格式错误报 `parsing GeoIP database ...` 或 `parsing GeoSite database ...`；未知 country/site、非法规则带 `ACL line N` / `rules[i]` 提示。
- **自动下载依赖网络**：默认访问 `cdn.jsdelivr.net`；离线/受限网络请预置文件并显式配置路径，或设置 `HYSTERIA_GEOIP_URL`/`HYSTERIA_GEOSITE_URL` 镜像。自动模式下 `check` 不联网，真正的下载发生在 `server` 启动或 `acl test`。
- **显式路径不更新**：显式 `acl.geoip`/`acl.geosite` 不会自动刷新；需要更新请替换文件并重启，或改用自动模式。
- **数据体积**：完整数据库约 30 MB，首次解析/加载耗时与内存随文件大小增长；后台刷新会重新解析并原子替换规则集。
- **规则与重写**：legacy `geoip:`/`geosite:` 不能与第三个参数（IP 重写）同时使用；表达式规则可用 `hijack` 字段重写 IP。
- **正则兼容性**：数据中的正则按 Rust `regex` 语法编译；极少数 Go/RE2 特性（如反向引用）不被支持，会在引用对应站点时于启动/`check` 阶段报错，而不是静默跳过。
- **GeoSite 与 IP 目标**：GeoSite 只匹配目标域名；IP 字面量不反查，必要时启用 `sniff`。
- **无 `geoip:private` 之外的离线回退**：除 `private` 外，未配置数据文件时任何 `geoip:` 规则都会报错（自动模式会尝试下载）。
- **规则顺序敏感**：首条命中即生效；`reject` 与 `direct` 的排列会直接影响结果，建议把 `reject` 放在前面、`direct(all)` 放最后。

## 测试

```sh
cargo test --release --locked --test acl_geo -- --nocapture
cargo test --release --locked --test acl_expr -- --nocapture
```

- `tests/acl_geo.rs` **10 passed**：GeoIP 解析/匹配与协议端口、GeoSite 匹配（Full/RootDomain/Plain/Regex）、IPv4-mapped、`@attr`、`inverse_match`、`geoip:private` 回退、缺失/损坏/空数据与非法规则、rewrite 互斥、`check --server`。
- `tests/acl_expr.rs` **19 passed**：表达式与 legacy 一致性、`geoip("private", client.ip)`/`geosite("test")` 表达式匹配、`rulesFile`、`acl translate`/`acl test`、Geo 自动下载与离线校验（mock HTTP）、显式缺失文件报错等。
- 库单元测试 `parses_upstream_v2fly_databases` 为 `#[ignore]`，需要 `/tmp/hysteria-upstream` 下的 v2fly 数据文件（`cargo test --release --locked --lib -- --ignored` 可运行）。
- 官方 v2.14.2 对照：`acl translate` 与 `acl test` 输出在已测用例上与官方逐字节一致（见 `tests/acl_expr.rs::acl_translate_matches_official_output`、`acl_test_api_matches_official_format`）。
