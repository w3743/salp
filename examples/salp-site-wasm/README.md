# Salp WASM 去中心化全栈建站模板（`salp-site-wasm`）

本示例演示任意持有有效 `AdmissionCert` 的入网用户如何在 `wazero` 沙箱内构建并发布一个免公网 IP、免域名备案的去中心化动态网站：

1. **后端与状态层**：编译为 `.wasm`，通过 `salp_kv_get` / `salp_kv_put` 读写本插件隔离命名空间下的持久化状态，无宿主机文件系统或原始 socket 权限。
2. **静态资源多终端加速**：图片、样式与脚本块存入 `salp_cas_put_block`，访客浏览器通过 `/_cas/<sha256>` 自动从全网多台 IPv6 `RoleEdgeRelay` 终端并发拉片。
3. **独立子域同源隔离与访问方式**：
   - 本地访问：`http://<site>.salp.localhost:<port>/`
   - 跨网免安装远程访问（HTTP-over-Salp）：`http://<site>--<publisher_pubkey_prefix>.salp.localhost:<port>/`（自动走 `/pub/<publisher_pubkey_prefix>/<site>/1.0` mTLS 流，由底座注入不可伪造的「非官方社区站点」安全提示栏）。

## 构建与发布

```bash
tinygo build -o plugin.wasm -target=wasm .
salpctl plugin pack --dir . --id myblog --version 1.0.0
salpctl plugin publish --dir .
```
