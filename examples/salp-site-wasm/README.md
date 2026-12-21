# Salp WASM 去中心化全栈建站模板（`salp-site-wasm`）

本示例演示任意持有有效 `AdmissionCert` 的入网用户如何在 `wazero` 沙箱内构建并发布一个免公网 IP、免域名备案的去中心化动态网站：

1. **后端与状态层**：编译为 `.wasm`，通过 `salp_kv_get` / `salp_kv_put` 读写本插件隔离命名空间下的持久化状态，无宿主机文件系统或原始 socket 权限。
2. **静态资源多终端加速**：图片可由 `/_cas/<sha256>` 获取。网关只内联识别为常见位图的块；没有可信 MIME 元数据的其他块按下载处理，不能作为脚本、样式或 HTML 执行。
3. **独立子域同源隔离与访问方式**：
   - 本地访问：`http://<site>.salp.localhost:<port>/`
   - 跨网免安装远程访问（HTTP-over-Salp）：`http://<site>--<publisher_pubkey_prefix>.salp.localhost:<port>/`（自动走 `/pub/<publisher_pubkey_prefix>/<site>/1.0` mTLS 流，由底座注入不可伪造的「非官方社区站点」安全提示栏）。

## 构建与发布

需要 Go 1.24+（仓库要求 Go 1.26）。导出函数必须使用 `//go:wasmexport`（不能使用 `//export`），且 `main()` 必须快速返回（不要阻塞在循环、`time.Sleep` 或 `select{}` 上）：

```bash
GOOS=wasip1 GOARCH=wasm go build -o plugin.wasm .
salp plugin pack --dir . --id myblog --version 1.0.0
salp plugin publish --dir .
```

宿主兼容标准 `go build`（空/非阻塞 `main()`，`_start` 以 `proc_exit(0)` 退出后保持模块可用）以及 `-buildmode=c-shared` reactor 模式（`_initialize`）。注意 PluginKV 当前为内存易失存储。
