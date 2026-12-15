# 仓库协作约定

- 所有改动优先在特性分支开发并通过 Pull Request 合并至 `main`，不要在未确认的情况下直接推送受保护分支。
- 提交前运行 `./scripts/regression.sh`（Linux/macOS）或 `pwsh ./scripts/regression.ps1`（Windows），确保 `gofmt -l .`、`go vet ./...`、`go test -count=1 ./...` 全部通过。
- 严格遵守源码与制品分离：仅提交源代码、测试、文档与脚本，禁止提交任何编译产物（`.exe`、二进制、`.zip`、`.wasm`）、本地配置（`mesh.json`、`fixed-network.json`）、密钥或临时日志。
