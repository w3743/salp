# 樽海鞘 Salp · v0.0.8

Salp 把多台设备连进同一个私人网络，提供终端协作界面、命令行和 MCP 接口。当前优先夯实**联网、安全、贡献、插件**及基础安装/更新能力；上层协作插件按端到端闭环逐个推进。跨设备群聊广播、完整文件同步、无公网首次组网和长期稳定性仍在开发与验收中。

**[执行路线图](docs/ROADMAP.md)** · [版本状态](docs/STATUS.md) · [全部文档](docs/README.md) · [安全边界](SECURITY.md)

## 开始使用

从 [v0.0.8 发布页](https://github.com/w3743/salp/releases/tag/v0.0.8) 选择对应的压缩包，核对 `SHA256SUMS` 后解压。Windows 使用 `salp.exe`，Linux 和 macOS 使用 `salp`。也可以从本仓库根目录运行安装脚本，指定当前版本。

| 系统 | 构建目标 | 从源码目录安装发布包 |
| --- | --- | --- |
| Windows | amd64、arm64 | `pwsh ./scripts/install.ps1 -Version v0.0.8` |
| Linux | amd64、arm64 | `SALP_VERSION=v0.0.8 sh ./scripts/install.sh` |
| macOS | arm64 | `SALP_VERSION=v0.0.8 sh ./scripts/install.sh` |

重新打开终端。用 `salp version --json` 核对版本，运行 `salp` 打开终端界面。首次运行桌面入口会尝试安装到当前用户目录。手动安装或移除全局命令可用 `salp install` 和 `salp uninstall`。

## 选择下一步

- **连接两台电脑**　默认桌面配置会尝试公共中继。只在局域网测试时，先按[私网指南](docs/PRIVATE_NETWORK_SETUP.md)设置独立目录和本地引导。加入后执行认证探测。
- **使用协作功能**　从[消息、网盘与语音](docs/IM_WORKSPACE.md)了解哪些操作需要真实对端。重要文件请保留原件。
- **运行服务或接入 Agent**　使用 `salp serve` 或 `salp mcp`。参阅[开发与部署](docs/DEVELOPMENT.md)和 [Agent 指南](docs/AGENT_SKILL.md)。
- **参与开发**　从[双机基线](docs/ROADMAP.md)开始。发布包与开发构建的版本规则见[发布说明](docs/RELEASE_AND_HOSTING.md)。

[贡献指南](CONTRIBUTING.md) · [项目管理](docs/PROJECT_MANAGEMENT.md) · [行为准则](CODE_OF_CONDUCT.md) · [获取支持](SUPPORT.md) · [许可证](LICENSE)
