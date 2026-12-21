# 发布、镜像与回退

## 版本号原则（保持谦虚）

版本号必须保持谦虚、克制，严格反映实际已验证的成熟度，不得提前抬高版本号：

- **默认停留在 `v0.0.x` 小步递增**：在双机离线组网、数据持久化、跨路由连接和长期稳定性等核心里程碑尚未完成真实设备验收前，后续发行标签仅按 `v0.0.7`、`v0.0.8` 等补丁号谨慎递增，不得因文档整理、重构或局部功能完成而跳升至 `v0.1.0` 或 `v1.0.0`。
- **按实测证据晋级**：只有当[路线图](ROADMAP.md)对应的真实设备验收门禁全部通过并经维护者确认后，才考虑进入下一个次版本；未经验证的能力必须在说明中明确标注「未测」或「受阻」。
- **开发构建保持 `dev`**：日常源码构建和特性分支不预占正式版本号，正式标签仅在发布前由维护者确认并注入。
- **不以历史高版本为参照**：历史 `2.x` 标签仅为过往记录，后续演进统一从 `v0.0.6` 起谦虚推进。

## v0.0.6 的版本规则

| 用途 | 值 | 来源 |
| --- | --- | --- |
| 基线与发布标签 | `v0.0.6` | Git 标签指向 `4991b83`。保留已发布标签，后续变更使用新标签 |
| 发布程序 | `v0.0.6` | `SALP_VERSION` 经交叉构建脚本注入 `internal/agentcli.Version`。用 `salp version --json` 核对 |
| 镜像清单 | `0.0.6` | 工作流默认从标签去掉前导 `v`。`sequence` 是独立递增序号 |
| 插件最低核心版本 | `0.0.6` | 本分支在[宿主](../pkg/pluginhost/trust.go)统一六个官方插件和新打包清单的默认值。已有签名清单保留原值 |
| 未指定版本的源码构建 | `dev` | 供开发验证，启动检查不会把它当正式版本 |

插件自身版本、协议路径、清单格式 v2、依赖和许可证分别演进。最低核心版本只在所需宿主 API 改变时复核。该字段参与签名，重新打包后需按原有流程重新签发。历史 2.x 的语义版本高于 0.0.6，请勿假设它能经自动更新降到本基线。

## 发布前自动更新适配必检（硬门禁）

每次发布（打标签与同步镜像）前，**必须逐项检查新版本能否适配既有自动更新链路**，任一项未通过或未交代兼容方案时，不得宣称该版本支持自动更新：

1. **版本与序号单调递增**：确认新标签语义版本严格高于上一已发布稳定版、正式版不误带预览后缀，且 `official-fallback-v2.json` 的 `sequence` 严格递增（稳定版客户端不会自动切换到预览版，也不会降级）。
2. **清单格式与信任链向后兼容**：确认 `SALP_UPDATE_ROOTS` / `SALP_FALLBACK_ROOT_PUBLIC_KEYS`、2/3 门限签名、`official-fallback-v2.json` 字段及 `cas/<sha256>` 分片格式仍可被上一正式版客户端的 [更新器](../pkg/updater/startup.go) 正常识别与校验；若发生破坏性变更，必须先发过渡版本。
3. **升级、退出替换与回退闭环**：确认通过带外镜像与邻居节点拉取分片、写入 `update-stage/`、退出时安全替换可执行文件及 `.old` 回退均可正常工作，且新版本兼容旧版数据目录与配置文件（回退不会恢复已迁移的数据）。
4. **Release 与签名镜像一致**：确认 GitHub Release 5 平台制品与 [镜像工作流](../.github/workflows/release-mirrors.yml) 发布的签名 `official-fallback-v2.json`、`sequence` 及分片 SHA-256 完全一致；完成适配检查与镜像同步前，必须在发布说明中诚实标注「镜像/自动更新待同步」。

## 发布包

1. [项目管理](PROJECT_MANAGEMENT.md)规定在短分支验收，合并前检查 Linux 和 Windows 的 [CI](../.github/workflows/ci.yml)。记录目标提交、回退包、未测平台、已知问题和配置兼容性。
2. 维护者确认后推送新的 `v*` 标签触发 [Release](../.github/workflows/release.yml)。手动触发时指定已有目标标签，工作流可能覆盖同名附件。不要为修改文档移动历史标签。
3. [构建脚本](../scripts/build-cross.sh)生成 Linux 和 Windows 的 amd64/arm64，以及 macOS arm64，共 5 个目标。每包含统一程序和 `AGENT_SKILL.md`。核对 Windows ZIP、其余 tar.gz 与 `SHA256SUMS`，用解压后的程序查版本。
4. 发布包和静态更新镜像分开验收。Git 只保存源码、文档、测试和脚本。私钥、配置、安装包和运行日志留在仓库外。

## 手动发布更新镜像

[镜像工作流](../.github/workflows/release-mirrors.yml)采用两轮手动触发。推送标签只触发 Release。镜像内容包括 `official-fallback-v2.json`、`cas/<sha256>` 分片、安装脚本和导航页。

1. 仓库 Pages 来源选 GitHub Actions。`SALP_FALLBACK_ROOT_PUBLIC_KEYS` 配置至少三把独立发行根公钥，使用逗号分隔的无填充 Base64URL。私钥保留在离线环境。可选镜像参数为 `CLOUDFLARE_API_TOKEN`、`CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_PAGES_PROJECT` 和 `GITLAB_MIRROR_URL`。
2. 首轮填写明确标签和单调递增的 `sequence`，留空 `signed_fallback_v2_json_b64`，下载 `fallback-signing-input`。记录同一轮的版本、序号和制品哈希。
3. 离线核对清单。使用 `salp fallback sign-mirror` 取得至少两份独立根签名，再用 `salp fallback verify-mirror` 核验根和最低序号。签名工具的 `--key` 接收私钥材料，只在受控离线环境操作，避免命令历史与进程记录泄露。
4. 第二轮使用相同的标签、版本和序号，将签名清单编码为 Base64 后填入对应字段。工作流会核对签名和构建结果，核对失败应停止发布。发布后逐个验证已启用镜像的清单及分片下载。

## 客户端更新与回退

- 启动检查依赖可识别的发行版本、受支持平台、有效的发行根及可访问的签名镜像。`update_root_public_keys` 可用于自建发行根，`fallback_mirrors` 配置镜像。不要复用入网或插件私钥。
- [更新器](../pkg/updater/startup.go)检查序号、版本、签名、有效期和目标架构，稳定版不会自动切到预览版。复用分片或签名清单中的下载地址，核对长度和 SHA-256，写入 `update-stage/`。
- 通过 `salp`、`salp desktop` 或 `salp serve` 新建节点时默认启用自动应用。`disable_auto_apply_update: true` 保留检查并关闭自动替换，`disable_startup_update: true` 关闭启动更新。`salp tui` 独立拉起节点时走另一条初始化路径，请检查实际更新状态。
- 本地 `GET /api/update` 可查看版本和备份。`POST /api/update/check` 触发检查，`POST /api/update/apply` 应用暂存，`POST /api/update/rollback` 在备份仍存在时恢复。按本机权限与 CSRF 要求调用。
- 替换成功后当前进程继续运行，新文件下次启动生效。[节点启动](../pkg/node/node.go)会清理 `.old` 与 `.prev`，请在重启前确认回退窗口。若已清理，停止节点并使用预留的已核验旧包恢复，先检查数据格式兼容性。程序回退不会恢复用户数据。
