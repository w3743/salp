# 第三方组件声明

## EasyTier / easytier-go

- 项目：EasyTier — <https://github.com/EasyTier/EasyTier>
- 使用模块：`github.com/easytier/easytier/easytier-go`
- 固定版本：`v0.0.0-20261215033417-01905ce1bb82`
- 运行方式：在客户端进程内通过 wazero 运行 EasyTier 官方构建的 `wasm32-wasip1` 核心；本仓库不复制 EasyTier 的 Rust 源码，只通过 Go 模块依赖调用。
- 许可证：**LGPL-3.0**。许可证全文见 [`third_party/easytier-go/LICENSE`](../third_party/easytier-go/LICENSE)。
- 上游 Go 宿主说明：<https://github.com/EasyTier/EasyTier/blob/main/easytier-go/README.md>

EasyTier 是一个 Rust 实现的去中心化组网组件。本仓库使用它的 Go 宿主与 WASM 核心，不修改 EasyTier 源码。分发二进制时需遵守 LGPL-3.0 的声明、许可证提供及可替换/重新链接等义务，建议在正式发布前由项目负责人做合规复核。

间接 Go 依赖：

- `github.com/metacubex/wazero`
- `golang.org/x/sys`
- `google.golang.org/protobuf`

这些依赖的许可证随各自模块分发；Go 模块缓存与 `go.sum` 可用于复核版本。
