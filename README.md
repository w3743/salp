# 樽海鞘（Salp）

[项目管理](docs/PROJECT_MANAGEMENT.md) · [贡献指南](CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [安全策略](SECURITY.md) · [发布与外部托管](docs/RELEASE_AND_HOSTING.md) · [许可证（AGPL-3.0）](LICENSE)

樽海鞘（Salp）是一个基于 Go 与 `wazero` 的跨平台、无中心网络基础设施与插件平台。节点可配置接入同一共享网络，支持官方与社区插件、IPv6 终端流量卸载、多终端 CAS 分片分发、WASM 去中心化建站（`*.salp.localhost`）以及基于免费公开托管的带外应急更新。

> 历史说明：早期 v1 Windows 单体实现（`pioneer-hub` 及 W8/W9 验收脚本）已归档在 Git 历史（标签 `v2.0.1` / 提交 `094ef26`），主分支当前仅保留精简后的 Salp 2.0 跨平台模块化源码。

## 仓库结构

| 目录 | 说明 |
|---|---|
| [`cmd/salp`](cmd/salp) | 唯一入口：`salp serve` 运行节点，`salp` 或 `salp tui` 打开终端界面，`salp mcp` 提供 Agent 接口 |
| [`pkg/node`](pkg/node) | 桌面和服务端共享内核、配置与本地 API |
| [`pkg/`](pkg/) | 核心底座库（身份准入、IPv6/EasyTier 传输、五级选路与流控、CAS 分片、盲存信箱、HTTP-over-Salp 网关、WASM 插件宿主、带外应急更新） |
| [`plugins/`](plugins/) | 官方插件实现（`im`、`voice`、`drive`、`ledger`、`socks5`、`tunnel`） |
| [`proto/`](proto/) | Protobuf 协议定义 |
| [`specs/`](specs/) | Salp 2.0 协议规格与测试向量 |
| [`examples/salp-site-wasm`](examples/salp-site-wasm) | WASM 去中心化网站示范工程 |
| [`scripts/`](scripts/) | 跨平台构建与回归检查脚本 |
| [`deploy/`](deploy/) | Docker 与 systemd 部署模板 |
| [`docs/`](docs/) | 架构状态、路由策略、发布与外部托管说明 |

## 快速安装

### 一行命令行安装（推荐，自动校验 SHA-256 并注册全局命令）

- **Windows（PowerShell）**：

```powershell
irm https://w3743.github.io/salp/install.ps1 | iex
```

- **Linux / macOS**：

```sh
curl -fsSL https://w3743.github.io/salp/install.sh | sh
```

### 直接下载单文件（免管理员）

从 [GitHub Releases](https://github.com/w3743/salp/releases/latest) 下载对应平台的可执行文件直接运行。首次启动会自动将其安装到用户目录并注册到用户 `PATH`（Windows：`%LOCALAPPDATA%\Salp\bin\salp.exe`；Linux/macOS：`~/.local/bin/salp`），之后在任意终端输入 `salp` 即可启动。

- 手动安装/更新全局命令：`salp install`
- 卸载全局命令：`salp uninstall`
- 后续新版本会在后台自动校验并静默替换，**下次打开即为最新版**。

## 使用

运行 `salp`（或 `salp tui`）进入终端界面；`salp desktop` 和 `salp tui` 使用同一入口。桌面不再内置浏览器页面、托盘或单独的 GUI 可执行文件。`salp desktop --autostart` 只启动后台节点，`salp tui` 可以连接已运行的本地桌面节点。服务端继续用 `salp serve`，Agent 仍可用 CLI/MCP。

## 本地开发与校验

需要 Go 1.26.0+：

```bash
# 格式、静态检查与全量单元测试
./scripts/regression.sh          # Linux / macOS
pwsh ./scripts/regression.ps1    # Windows

# 四平台交叉编译（产物输出到 dist/cross，不进入 Git）
./scripts/build-cross.sh
```

## 源码与外部托管约定

本仓库仅保留源代码、测试、文档与构建脚本，不提交编译产物。正式制品与应急镜像全部由 GitHub Actions 自动构建并分发：

- **CI 校验**：[`.github/workflows/ci.yml`](.github/workflows/ci.yml)
- **GitHub Releases 制品**：[`.github/workflows/release.yml`](.github/workflows/release.yml)（推送 `v*` 标签自动发布各平台二进制与 `SHA256SUMS`）
- **外部应急更新镜像**：[`.github/workflows/release-mirrors.yml`](.github/workflows/release-mirrors.yml)（同步 GitHub Pages、Cloudflare Pages 与 GitLab 镜像，详见 [docs/RELEASE_AND_HOSTING.md](docs/RELEASE_AND_HOSTING.md)）

从旧版本迁移：见 [Agent 接入与部署迁移](docs/AGENT_SKILL.md)。
