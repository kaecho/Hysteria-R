# 开发、测试与发布

本页说明本地验证、官方互通测试、ACME Pebble 端到端测试、CI 任务与发布流程。测试源码位于 [tests/](https://github.com/kaecho/Hysteria-R/tree/main/tests)。完整测试矩阵与实测结果见[兼容性与测试记录](compatibility.md)。

## 本地验证

### 标准检查

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
cargo test --release --locked --test network -- --ignored --nocapture
```

- 常规测试使用临时证书与动态端口；仅限 Linux 的测试（`transparent`、`tun`、`mimic`、`interop_netops`）在 macOS/Windows 上通过 `#![cfg(target_os = "linux")]` 编译为空；未设置 `HYSTERIA_OFFICIAL` 时 `interop*` 测试自动跳过；Pebble 不可用时 ACME Pebble 测试自动跳过。

### 官方 v2.14.2 互通

官方 v2.14.2 互通（需要 `HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2`，可从 `app/v2.14.2` 源码构建；netns 测试需要 `unshare -Urn` 与 `nft`/`iptables`）：

```sh
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_ech -- --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test chrome_parrot -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test realm -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_netops -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_v04 -- --ignored --nocapture --test-threads=1
```

### ACME Pebble 端到端

ACME Pebble 端到端（自动发现 `PEBBLE_BIN`、`/tmp/gobin/pebble` 或 `go env GOPATH` 下的 Pebble 测试目录；均未找到时跳过）：

```sh
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme_dns -- --nocapture
```

### 本地验证结果

- 全量 **557 passed + 37 ignored**（0 failed）；`config_compat` **12/12**、`shutdown` **2/2**、`mimic` **3/3**；官方 v2.14.2 互通：interop **9/9**、ech **11/11**、interop_ech **4/4**、chrome_parrot 官方 **4/4**、realm 官方 **3/3**、interop_netops 官方 **7/7**（含 3 个 helper）、interop_v04 **8/8**（7 个官方 + 1 个 helper）、ACME Pebble **15 + 6**、TUN **6 + 1**、transparent **16 + 1**、network **3 + 2**；详细矩阵与弱网数据见[兼容性与测试记录](compatibility.md)。全部 24 个[示例配置](https://github.com/kaecho/Hysteria-R/tree/main/examples)均已用构建出的二进制通过 `check`/`check --server` 逐个校验（自签证书、`ech` 生成的 `ech.pem` 与 Geo 数据放在临时目录中，未提交）。

### 运行时冒烟与发布工具自测

- 运行时冒烟（不需要 root 或外部服务）：`python3 scripts/runtime_smoke.py --binary target/release/hysteria-r`（见 [scripts/runtime_smoke.py](https://github.com/kaecho/Hysteria-R/blob/main/scripts/runtime_smoke.py)）；发布工具自测：`python3 scripts/test_release_tooling.py`（见 [scripts/test_release_tooling.py](https://github.com/kaecho/Hysteria-R/blob/main/scripts/test_release_tooling.py)）。

## CI/CD 与发布

仓库：[kaecho/Hysteria-R](https://github.com/kaecho/Hysteria-R)。v0.4.0 的 CI 与发布工作流已在 GitHub 上实际运行成功：Linux/macOS（arm64、x86_64）/Windows 运行时测试与冒烟、musl 静态构建、Docker 与发布工具自测均通过；Release 发布了 7 个归档 + `SHA256SUMS`，GHCR 多架构镜像 `ghcr.io/kaecho/hysteria-r:0.4.0`（含 `latest`）已推送并设为公开。v0.4.1 的 Release（[运行 53145532438](https://github.com/kaecho/Hysteria-R/actions/runs/53145532438)）与 GHCR 镜像 `ghcr.io/kaecho/hysteria-r:0.4.1`（含 `latest`）以同样方式发布；CI 记录与 macOS 测试修复见[兼容性与测试记录](compatibility.md)。v0.4.2 的 CI（[运行 53270353427](https://github.com/kaecho/Hysteria-R/actions/runs/53270353427)）全部任务通过（含 macOS arm64/x86_64、Windows、musl、Docker），Release（[运行 53271715269](https://github.com/kaecho/Hysteria-R/actions/runs/53271715269)）与 GHCR 镜像 `ghcr.io/kaecho/hysteria-r:0.4.2`（含 `latest`）已发布；v0.4.2 测试与发布验证见[兼容性与测试记录](compatibility.md)。配置与验证记录如下。

### CI

[.github/workflows/ci.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/ci.yml) 在分支推送、Pull Request 与手动触发时运行（只读权限；同一 ref 的旧运行会被取消）：

- `fmt`：`cargo fmt --check`；`clippy`：`cargo clippy --locked --all-targets -- -D warnings`；
- `test`：Linux `cargo test --release --locked` + 构建 release 二进制 + `scripts/runtime_smoke.py` 运行时冒烟；
- `runtime-macos`：`macos-26`（arm64）与 `macos-26-intel`（x86_64）运行全量测试 + 运行时冒烟；
- `runtime-windows`：`windows-2025`（x86_64）运行全量测试 + 运行时冒烟；
- `musl`：在 `ubuntu-24.04` 与 `ubuntu-24.04-arm` 上使用 `musl-tools` 构建静态 `x86_64-unknown-linux-musl`/`aarch64-unknown-linux-musl`，校验不存在 `PT_INTERP`，打包/校验并运行运行时冒烟；
- `tooling`：`scripts/test_release_tooling.py` 自测发布工具（ELF/Mach-O/PE 格式、打包、校验和）+ 元数据/打包冒烟；
- `docker`：构建源码 [Dockerfile](https://github.com/kaecho/Hysteria-R/blob/main/Dockerfile) 并运行冒烟；使用 stub 验证 [Dockerfile.release](https://github.com/kaecho/Hysteria-R/blob/main/Dockerfile.release) 的布局。

工具链固定为 Rust 1.101.0，各 action 版本也已固定；[.github/dependabot.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/dependabot.yml) 按周对 GitHub Actions 更新分组（工具链与基础镜像有意不自动升级）。

### 发布

[.github/workflows/release.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/release.yml) 在推送 `v*` 标签或手动 `workflow_dispatch` 时运行：

1. `prepare`：校验标签与 `Cargo.toml`/`Cargo.lock` 一致（标签必须为 `v<version>`，如 `v0.4.2`）；预发布版本（如 `0.4.0-rc.1`）会标记为预发布，不替换 `latest`。
2. `build`：构建并打包 7 个目标：Linux x86_64/aarch64（glibc，Ubuntu 24.04 基线，要求 glibc 2.39+）、Linux x86_64/aarch64（静态 musl，不依赖 glibc）、macOS x86_64/arm64 与 Windows x86_64。
3. `publish`：生成 `SHA256SUMS`，校验所有归档（格式/架构/musl 静态链接，并实际运行 Linux x86_64 glibc 与 musl 二进制及运行时冒烟），发布 GitHub Release，并将其设为 latest（稳定版）。
4. `image`：在发布校验通过后，使用原生 Linux 二进制组装并推送多架构镜像 `ghcr.io/kaecho/hysteria-r`（`linux/amd64`、`linux/arm64`；仅此任务具有 `packages: write` 权限）。

发布资产（7 个归档 + `SHA256SUMS`）：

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

归档包含 `hysteria-r`（Windows 为 `hysteria-r.exe`）、[`README.md`](https://github.com/kaecho/Hysteria-R/blob/main/README.md)、[`LICENSE.upstream.md`](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md) 以及 [`examples/server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) 与 [`examples/client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml)。下载后使用以下命令校验：

```sh
sha256sum -c SHA256SUMS        # Linux
shasum -a 256 -c SHA256SUMS    # macOS
```

在较旧的 Linux 发行版（glibc < 2.39、Alpine 等）上，请使用 `linux_*_musl` 静态产物。

### GHCR 镜像

```sh
docker pull ghcr.io/kaecho/hysteria-r:0.4.2
docker pull ghcr.io/kaecho/hysteria-r:latest      # 仅稳定版更新 latest
```

镜像由各架构的原生 Linux 二进制组装（[Dockerfile.release](https://github.com/kaecho/Hysteria-R/blob/main/Dockerfile.release)，运行时为 `debian:trixie-slim` + `ca-certificates`/`tzdata`，入口 `hysteria-r`，默认工作目录 `/etc/hysteria-r`）。标签：`0.4.2`、`v0.4.2`；稳定版额外更新 `latest`；预发布仅推送版本标签，不移动 `latest`。镜像在 GitHub Release 校验通过后发布。

### Docker 与本地发布辅助

```sh
docker build -t hysteria-r:local .          # 从源码构建（Dockerfile）
docker run --rm hysteria-r:local version
docker run --rm -p 443:443/udp -v "$PWD/examples:/etc/hysteria-r:ro" \
  hysteria-r:local server -c /etc/hysteria-r/server.yaml
```

[Makefile](https://github.com/kaecho/Hysteria-R/blob/main/Makefile) 提供本地辅助目标，如 `make check`、`make build`、`make package`、`make package-musl`、`make release-local`、`make release-local-musl`、`make verify-all`（校验全部 7 个归档）、`make runtime-smoke`、`make test-tooling`、`make test-network`、`make docker`、`make docs`（`npm ci` + VitePress 构建）与 `make docs-dev`；发布脚本位于 [scripts/](https://github.com/kaecho/Hysteria-R/tree/main/scripts)。

**本地验证（ci-dev2）**：`scripts/runtime_smoke.py` 在 Linux 上对 glibc 二进制与本地交叉构建的 x86_64 musl 静态二进制均通过（ping/speedtest/TCP/UDP）；使用 Rust 1.101 + musl 交叉工具链本地构建 x86_64-musl 与 aarch64-musl 成功（静态 ELF、无解释器；aarch64 仅做格式校验）；`scripts/test_release_tooling.py` 9 项检查通过；stub 打包/校验 7 个资产通过。在 GitHub 上，macOS/Windows/musl CI、Release 的 7 个资产与 GHCR 多架构镜像均已在 v0.4.0 实际验证；真实公网部署记录见[兼容性与测试记录](compatibility.md#v0-4-0-发布与真实公网部署验证)。

## 文档站点

文档站点使用 VitePress 构建，为双语站点：英文（默认）位于 `docs/`，中文位于 `docs/zh/`，导航、侧边栏与搜索索引按语言分别生成；布局参考 [Hysteria 官方文档](https://v2.hysteria.network/zh/)：首页为特性卡片与链接，文档侧边栏分为快速开始、进阶与参考文档；构建时校验死链，并按 `lastUpdated` 显示各页最后更新时间。

- 本地构建：`npm ci && npm run docs:build`（输出到 `docs/.vitepress/dist`）；本地预览：`npm run docs:dev`。`make docs` / `make docs-dev` 为等价的 Makefile 目标。
- 自动部署：[.github/workflows/docs.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/docs.yml) 在推送到 `main` 或手动触发时构建并部署到 GitHub Pages；Pull Request 只执行构建与死链校验，不部署。
- 发布地址：<https://kaecho.github.io/Hysteria-R/>（英文）与 <https://kaecho.github.io/Hysteria-R/zh/>（中文）。

## 相关页面

- [兼容性与测试记录](compatibility.md)
- [配置说明](configuration.md)
- [CLI 命令](cli.md)
- [限制与未实现](limitations.md)
- [CHANGELOG.md](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)
- [README](https://github.com/kaecho/Hysteria-R/blob/main/README.zh-CN.md)
