# 源码与外部托管发布说明

本仓库遵循**源码与制品分离**原则：Git 代码分支（`main` 及特性分支）只保存源代码、测试、文档与构建脚本，不提交任何编译产物（`.exe`、Linux/macOS 二进制、`.zip`、`.wasm`、数据库或本地密钥）。

## 托管分工

| 托管位置 | 存放内容 | 负责工作流 |
|---|---|---|
| Git 代码库（`main`） | 源代码、测试、文档、CI/构建脚本 | `.github/workflows/ci.yml` |
| GitHub Releases | 各平台编译产物（统一 `salp` 与 Agent 接入说明）与 `SHA256SUMS` | `.github/workflows/release.yml` |
| GitHub Pages / Cloudflare Pages / GitLab Pages | 应急更新索引 `official-fallback.json`、静态导航页与 `cas/<sha256>` 分片树 | `.github/workflows/release-mirrors.yml` |

## 首次启用外部托管（一次性配置）

1. **开启 GitHub Pages**：打开仓库 **Settings → Pages**，将 **Build and deployment → Source** 设为 **GitHub Actions**。
2. **可选外部镜像 Secrets**：如需同时同步 Cloudflare Pages 或 GitLab 镜像，在 **Settings → Secrets and variables → Actions** 中添加：
   - `CLOUDFLARE_API_TOKEN`、`CLOUDFLARE_ACCOUNT_ID`（以及可选 `CLOUDFLARE_PAGES_PROJECT`，默认 `salp-fallback`）
   - `GITLAB_MIRROR_URL`（带令牌的 GitLab 镜像仓库推送地址）

## 日常发版流程

- **自动发版（推荐）**：推送语义化标签（如 `git tag v0.0.3 && git push origin v0.0.3`），GitHub Actions 会自动触发 `Release`（`release.yml`），编译 Linux/Windows/macOS（`amd64`/`arm64`）全套二进制、生成 `SHA256SUMS` 并创建 GitHub Release。
- **更新应急镜像（手动触发 + 离线 2/3 根签名）**：`Publish Free Public Fallback Mirrors`（`release-mirrors.yml`）目前为 `workflow_dispatch` 手动触发，推送 `v*` 标签不会自动更新静态镜像：
  1. 先运行一次 **Actions → Publish Free Public Fallback Mirrors → Run workflow**，填入 `tag` 与单调递增的 `sequence`（留空 `signed_fallback_v2_json_b64`），下载产物 `fallback-signing-input`（即待签名的 `official-fallback-v2.json`）。
  2. 本地使用离线发行根私钥执行 2/3 签名并校验：
     ```bash
     salp fallback sign-mirror official-fallback-v2.json --key=<root1_seed> --key=<root2_seed>
     salp fallback verify-mirror official-fallback-v2.json --root=<root1_pub> --root=<root2_pub> --root=<root3_pub> --min-seq=1
     ```
  3. 将签名后的 `official-fallback-v2.json` 转为 Base64，再次运行 **Actions → Publish Free Public Fallback Mirrors → Run workflow**，填入 `tag`、`sequence` 和 `signed_fallback_v2_json_b64`，即可无私钥泄露地将清单与 CAS 分片部署到 GitHub Pages（及已配置的 Cloudflare Pages / GitLab 镜像）。

新发布使用 `official-fallback-v2.json`；旧版 v1 的读取兼容与已发布制品不变。不要用未签名清单覆盖现有镜像。

### 启动时自动检查和暂存

桌面端和服务端启动后在后台并行探测预设的 HTTPS 镜像；也可用节点配置 `fallback_mirrors` 指定地址，不扫描局域网、不抓取搜索结果。启动检查只接受 v2 清单，要求至少三个独立的**发行更新根公钥**中达到 2/3 阈值签名，且清单未过期。发布流程可用仓库变量 `SALP_FALLBACK_ROOT_PUBLIC_KEYS` 注入逗号分隔的不带填充的 Base64URL 公钥；自建版可在节点配置设置 `update_root_public_keys`。不要复用设备入网、插件签名密钥，不要将发行私钥放进 CI。

- 优先选择本机系统和架构支持的最高发行序号，同时要求语义版本比当前版本新；稳定版不跳到预览版。开发构建、没有配置足够更新根公钥或设置 `disable_startup_update: true` 时，不发出启动探测。
- 优先复用本地分片缓存、再尝试签名清单里的 WebSeed；分片下载失败时尝试同一清单签名的整包地址（如有）。整包长度和 SHA-256 均通过后才写入数据目录下的 `update-stage/`（同时原子写入 `staged.json` 元数据）。超时、镜像不可达、签名错误或找不到适配版本不影响启动。
- 暂存完成后不会强行中断正在运行的节点；可通过以下本地 API 或终端界面（`运维` 页 `[u]` 检查/应用更新、`[r]` 回滚更新）执行安全替换与回滚，替换时将旧程序保留为同目录下的 `<exe>.old`（直至下一次应用更新时覆盖），并在下次启动时清理遗留的 `<exe>.failed`：
  - `GET /api/update`（`readonly`）：查询当前版本、暂存更新、备份路径与重启提示状态（亦内嵌在 `GET /api/status` 的 `update` 字段中）。
  - `POST /api/update/check`（`recovery`）：立即探测镜像并暂存经过校验的新版本。
  - `POST /api/update/apply`（`admin` + CSRF）：二次校验暂存文件哈希后，同卷原子备份 `<exe>.old` 并替换当前可执行文件（重启后生效）。
  - `POST /api/update/rollback`（`admin` + CSRF）：将 `<exe>.old` 原子恢复为当前可执行文件（重启后生效）。
- 仅发布 GitHub Release 不等于静态更新源已经就绪：还需按上述两步流程部署已签名的 `official-fallback-v2.json` 及对应分片；未签名的清单不会被客户端接受。
