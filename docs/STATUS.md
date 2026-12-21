# Salp v0.0.6 项目状态

基线为 [v0.0.6](https://github.com/w3743/salp/tree/v0.0.6)（`4991b83`）。本文按该标签的源码描述可用范围。分支上的文档和兼容性元数据调整不改变已有发行包。实机结果需附带设备、构建和测试记录。

## 本版变化

| 标签 | 可追溯的变更 |
| --- | --- |
| [v0.0.4](https://github.com/w3743/salp/releases/tag/v0.0.4) | 更新暂存、应用和回滚接口 |
| [v0.0.5](https://github.com/w3743/salp/releases/tag/v0.0.5) | 终端聊天、网盘与语音视图调整 |
| [v0.0.6](https://github.com/w3743/salp/compare/v0.0.5...v0.0.6) | 用户目录安装、后台应用更新、gzip 更新分片、方向键与鼠标操作 |

## 能力与限制

| 模块 | 当前实现 | 仍需验证或补齐 |
| --- | --- | --- |
| [启动与安装](../cmd/salp/main.go) | 单一程序提供桌面、节点、CLI、MCP 和安装命令 | 各目标系统首次安装、重复安装、卸载及 PATH 恢复 |
| [更新](../pkg/node/startup_update.go) | 配置发行根后可校验、暂存和替换。新进程启动时清理旧备份 | 实际镜像是否可用，升级中断和不同入口的恢复表现 |
| [网络](../pkg/node/shared_fabric.go) | 默认桌面可尝试公共中继，支持显式引导和公共群发现 | 断公网且全新配置的两台设备能否自动引导、换址重连 |
| [私网](../pkg/node/onboarding.go) | 设备绑定邀请、成员认证、撤销。每个配置目录一个私网 | 30 天成员证书续期、跨设备管理和多私网 |
| [通信](../plugins/im/) | 群组界面、离线消息接口、信箱机制 | 成员同步、跨机重启后消息一致、离线去重 |
| [网盘](../plugins/drive/service.go) | 文件分片、哈希校验和副本规划，当前文件表与分片保存在内存 | 目录同步、实际副本、双端重启后下载 |
| [语音](../pkg/node/builtin_official_plugins.go) | 房间界面和插件服务，内置接线尚未提供有效群密钥 | 采集、播放、双向通话与弱网实测 |
| [扩展](../pkg/pluginhost/) | 内置、IPC、WASM 运行时与能力管理 | 插件升级兼容、隔离复核和应用交付体验 |

## 验证范围

[CI](../.github/workflows/ci.yml) 定义了 Linux、Windows 回归、内置插件测试和 Linux 共享网络集成场景。构建矩阵另含 macOS arm64。工作流定义只能说明检查项目，具体通过情况以关联提交的运行记录为准。

### 本分支的 Windows 检查

- 常规回归和带 `builtin_official_plugins` 的节点、TUI 测试通过。按发布方式注入标签后，`salp version --json` 返回 `v0.0.6`。
- **额外回环测试未通过默认端口场景。** `TestSharedFabricPrivateMembership` 在首次成员探测时超时。本机 EasyTier GUI 正在监听 TCP 11010。保留原进程，使用临时 Go 测试覆盖文件，将两个测试监听和引导地址调整到回环 31110、31111 后通过。该对照同时改变了绑定范围和端口，未单独确定根因，也未修改正式监听逻辑。
- 双机测试前应先记录 11010、11011 的监听归属。端口已占用时先做[共存验证](LAN_ONBOARDING_PLAN.md)，不得将已有程序的 TCP 响应计为 Salp 监听成功。

### 路线图特性分支进展（未发版，仍保持 `v0.0.6` 基线）

- `feat/roadmap-humble-version-and-milestones` 已补充谦虚版本号约束（[发布与托管](RELEASE_AND_HOSTING.md#版本号原则保持谦虚)）、局域网零配置发现报文/UDP 接收循环/与公共群发现隔离验证/网卡切换与公共网禁播保护/端口回退辅助（`11010–11012`）与 `/api/network/autolisten` `/api/network/nearby` `/api/network/path` `/api/network/cert` `/api/status(fabric_listen_port)`（且三个只读 `GET` 端点已纳入 `readonly` 权限域）、免复制 SAS 配对会话管理器与本地管理 API（`/api/pairing/*`）、单飞重连与指数退避协调器、跨路由主备中继故障切换选择器、多私网根证书隔离测试、30 天成员证书到期检查与续期辅助、审计日志查询参数脱敏与空 `auth` 防护、IM 消息持久化/ACK/重试/去重与群加解密落盘/私有群成员撤销/离线信箱发送方关机后多次拉取去重验证、Drive 磁盘分片/清单持久化/按需拉取/配额保护/副本不足提示与撤回共享 HTTP 接口/线协议群组授权校验/HTTP 端到端重启下载测试、Voice 禁言拦截、PluginHost 禁用即注销协议与生命周期测试、SelfInstall 卸载清理残留 `.tmp`、Ledger `Quote` 防溢出与负字节拒绝、Gateway 回环绑定保护、TUI 网络路径/端口显示与网盘副本分离显示及私有群 `group_id` 下载修复、CLI 默认 `dev` 版本测试、更新失败保留原可执行文件测试、以及 MCP 工具权限撤回测试；内置 IM/Drive 持久化目录与语音群密钥解析（`im.Service.GroupEpochKey`）已接入 `buildBuiltinBundle`。
- 以上新增能力已通过本机单元测试、`-tags builtin_official_plugins` 节点与 TUI 测试、`windows/arm64` / `linux/amd64` / `linux/arm64` 交叉编译检查（仅验证编译，不代表实机运行）和全仓库回归（`gofmt`、`go vet`、`go test -count=1 ./...`）；真实双机离线组网、跨路由器、以及 5～10 台设备 72 小时运行仍为未测或受阻状态。

本页未收录 Windows AMD64 与 ARM64 真实双机通过记录、跨路由器验收、5～10 台设备 72 小时运行或独立审计结论。请使用可恢复的测试设备与样本数据。详见[安全策略](../SECURITY.md)与[首轮验收](LAN_ONBOARDING_PLAN.md)。
