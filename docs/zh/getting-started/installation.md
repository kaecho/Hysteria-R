# 安装

Hysteria-R 以预编译二进制、多架构容器镜像和源码三种形式分发。请选择与你的平台和工作流匹配的方式。

## 支持的平台

| 平台 | 发布产物 | 状态 |
| --- | --- | --- |
| Linux x86_64 | glibc 归档、静态 musl 归档 | 主要平台；完整功能验证（TUN、透明代理、自动防火墙、Realms、Mimic） |
| Linux aarch64 | glibc 归档、静态 musl 归档 | 发布归档在 CI 中构建并验证；Linux 特性依赖相同的内核能力 |
| macOS x86_64 / arm64 | 原生归档 | CI 中运行完整测试套件与运行时冒烟测试；透明代理与 Mimic 仅限 Linux，TUN 为实验性 |
| Windows x86_64 | Zip 归档（`hysteria-r.exe`） | CI 中运行完整测试套件与运行时冒烟测试；透明代理与 Mimic 仅限 Linux，TUN 仅支持 IPv4/手动路由 |
| 其他平台 | 从源码构建 | Rust 支持，但 CI 仅测试上述平台 |

Linux glibc 归档在 Ubuntu 24.04 上构建，要求 **glibc 2.39 或更高版本**。在较旧的发行版、Alpine 或精简容器中，请使用 `linux_*_musl` 静态归档。

## 方式一：预编译发布归档

从 [GitHub Releases](https://github.com/kaecho/Hysteria-R/releases/latest) 下载适用于你的平台的归档：

```text
hysteria-r_0.4.2_linux_x86_64.tar.gz        # glibc 2.39+
hysteria-r_0.4.2_linux_x86_64-musl.tar.gz   # 静态 musl
hysteria-r_0.4.2_linux_aarch64.tar.gz       # glibc 2.39+
hysteria-r_0.4.2_linux_aarch64-musl.tar.gz  # 静态 musl
hysteria-r_0.4.2_macos_x86_64.tar.gz
hysteria-r_0.4.2_macos_aarch64.tar.gz
hysteria-r_0.4.2_windows_x86_64.zip
SHA256SUMS
```

校验下载内容并安装二进制：

```sh
# Linux
sha256sum -c SHA256SUMS

# macOS
shasum -a 256 -c SHA256SUMS

# Linux/macOS 安装示例
tar -xzf hysteria-r_0.4.2_linux_x86_64.tar.gz
sudo install -m 0755 hysteria-r /usr/local/bin/hysteria-r
hysteria-r version
```

```powershell
# Windows（PowerShell）
Expand-Archive hysteria-r_0.4.2_windows_x86_64.zip -DestinationPath C:\hysteria-r
C:\hysteria-r\hysteria-r.exe version
```

每个归档包含二进制（`hysteria-r` 或 `hysteria-r.exe`）、`README.md`、`LICENSE.upstream.md`，以及 `examples/server.yaml` 与 `examples/client.yaml` 初始配置。

## 方式二：Docker 与 GHCR

稳定版本会把多架构镜像（`linux/amd64`、`linux/arm64`）发布到 GitHub Container Registry：

```sh
docker pull ghcr.io/kaecho/hysteria-r:0.4.2
docker pull ghcr.io/kaecho/hysteria-r:latest   # 仅稳定版本会更新 latest
docker run --rm ghcr.io/kaecho/hysteria-r:0.4.2 version
```

镜像基于 `debian:trixie-slim`，包含 `ca-certificates` 与 `tzdata`，入口点为 `hysteria-r`，默认工作目录为 `/etc/hysteria-r`。默认以 root 运行，因为服务端监听 UDP 443，且 Linux 透明代理/防火墙功能需要额外权限；如果只使用高位端口，可通过 `--user` 切换用户或移除 capabilities。

使用只读配置目录运行服务端：

```sh
docker run --rm -p 443:443/udp \
  -v "$PWD/deploy:/etc/hysteria-r:ro" \
  ghcr.io/kaecho/hysteria-r:0.4.2 \
  server -c /etc/hysteria-r/server.yaml
```

如需使用 ACME、端口跳跃或 masquerade 的 TCP 监听，请发布所需的 TCP/UDP 端口，并为 ACME 缓存目录挂载可写卷。

## 方式三：从源码构建

要求：

- **Rust 1.101.0**（CI 与发布工作流固定的工具链）与 Cargo。
- C 工具链（`cc`、`ar`、`make`），用于 rustls、Quinn 与 rcgen 所使用的 AWS-LC 后端。
- **不需要 Go 工具链。** 仓库不包含 Go 代码，也不包含对官方实现的绑定；官方二进制仅在互通测试中充当对端。

```sh
cargo build --release --locked
./target/release/hysteria-r version
```

如果 rustup 没有默认工具链且 Rust 安装在 `/usr/bin` 下，请先在 shell 中执行 `export PATH="/usr/bin:$PATH"`。

构建使用 `vendor/rustls` 与 `vendor/quinn-proto` 下的仓库内补丁（通过 `Cargo.toml` 中的 `[patch.crates-io]` 接入）。请保留 `vendor/` 目录：服务端 ECH 终止与 ChromeParrot 支持依赖这些补丁。

从源码构建本地容器镜像：

```sh
docker build -t hysteria-r:local .
docker run --rm hysteria-r:local version
```

测试命令、CI 矩阵、发布归档与 GHCR 发布见[开发、测试与发布](../reference/development.md)。

## 验证安装

```sh
hysteria-r version
# hysteria-r 0.4.2

hysteria-r --help
```

## 下一步

- [快速开始](quick-start.md)——运行一对回环服务端/客户端，并测试 SOCKS5、HTTP、转发、ping 与测速。
- [部署服务端](server-deployment.md)——在 VPS 上部署带 TLS、防火墙规则与 systemd 的生产服务端。
- [配置客户端](client-setup.md)——配置本地代理、TUN、转发与分享链接。
- [CLI 命令](../reference/cli.md)——所有命令与全局选项。
