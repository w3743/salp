# 贡献指南

感谢你关注樽海鞘（Salp）。在开始贡献前，请先阅读 [README.md](README.md) 与 [项目管理](docs/PROJECT_MANAGEMENT.md)。在独立密码学审计和目标场景验收均有可核查证据前，请不要将当前代码或候选包用于真实敏感数据、真实资产或对外生产环境。

参与本项目即表示你同意遵守 [行为准则](CODE_OF_CONDUCT.md)，并同意你的贡献以 [AGPL-3.0](LICENSE) 许可证发布。

## 开始之前

- **安全漏洞不要提交公开 Issue**。请按 [SECURITY.md](SECURITY.md) 通过 GitHub 私密漏洞报告渠道提交。
- 提交前搜索现有 Issue 与 Pull Request，避免重复。
- 构建目标为 Linux 和 Windows（amd64/arm64）、macOS（arm64）。CI 在 Linux 和 Windows 上运行。交叉编译和实机验证分开记录。

## 开发环境

需要 Go 1.26.0 或更高版本。在仓库根目录运行对应的检查脚本：

```text
./scripts/regression.sh        # Linux / macOS
pwsh ./scripts/regression.ps1   # Windows
```

涉及桌面或内置插件时，另运行 `go test -count=1 -timeout 300s -tags builtin_official_plugins ./pkg/node ./internal/tui`。遇到跳过的测试，请记录原因和影响。详见[开发与验收](docs/DEVELOPMENT.md)。

## 提交变更

1. 从 `main` 创建分支，保持变更聚焦。
2. 提交信息使用清晰的类型前缀，例如 `feat:`、`fix:`、`docs:`、`test:`、`chore:`、`release:`。
3. 修改行为时同步添加或更新测试；修复缺陷时尽量补充回归测试。
4. 提交前确保：
   - `gofmt -l .` 没有输出；
   - `go vet ./...` 通过；
   - 相关测试通过（完整检查请运行上面的回归脚本）；
   - 文档、[README.md](README.md)、发布说明或安全边界说明已按需更新。
5. 不要提交以下内容：
   - `dist/`、`*.exe`、`*.zip` 等构建产物；
   - `mesh.json`、`mesh.*.json`、`fixed-network.json`（含私有地址或 `network_secret`）；
   - 密钥、口令、运行时状态、本地日志与历史归档。

## 安全相关变更

- 涉及协议、密码学、授权、更新信任链、网络边界或本地存储的变更，请在 PR 中说明威胁模型与影响范围，并参考 [安全策略](SECURITY.md)。
- 不要在没有新证据的情况下宣称项目“已完成审计”“完全抗量子”或“可用于生产”。相关声明需要对应版本的验证或独立审计证据。

## 文档与语言

项目文档以中文为主，代码注释和提交信息可以使用中文或英文，但请保持同一文件内风格一致。

## 许可证

本项目采用 [GNU Affero General Public License v3.0](LICENSE)。提交贡献即表示你确认有权按该许可证授权你的贡献。
