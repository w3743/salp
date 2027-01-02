# Salp v0.0.14 项目状态

基线为 [v0.0.14](https://github.com/w3743/salp/releases/tag/v0.0.14)（代码主线 `main@42dc627`）。本文按真实端到端可用性记录状态，不把单元测试或交叉编译等同于真机验收；当前排期与验收主入口见 [FOUNDATION_DELIVERY_PLAN.md](FOUNDATION_DELIVERY_PLAN.md)。

## 近期版本

| 标签 | 可追溯的变更 |
| --- | --- |
| [v0.0.4](https://github.com/w3743/salp/releases/tag/v0.0.4) | 更新暂存、应用和回滚接口 |
| [v0.0.5](https://github.com/w3743/salp/releases/tag/v0.0.5) | 终端聊天、网盘与语音视图调整 |
| [v0.0.6](https://github.com/w3743/salp/compare/v0.0.5...v0.0.6) | 用户目录安装、后台应用更新、gzip 更新分片、方向键与鼠标操作 |
| [v0.0.7](https://github.com/w3743/salp/compare/v0.0.6...v0.0.7) | 谦虚版本规则、局域网发现与配对原语、IM/Drive 持久化、安全修复、退出时安全应用更新与 `salp.log` 日志 |
| [v0.0.8](https://github.com/w3743/salp/compare/v0.0.7...v0.0.8) | 群消息视图内联输入框与终端 `POST /groups/send` 接口（仅本机落盘，跨设备广播未接通） |
| [v0.0.9](https://github.com/w3743/salp/compare/v0.0.8...v0.0.9) | 邻居节点更新分发、跨设备群聊广播、群聊图片发送/持久化与终端彩色半块渲染、DM 去重持久化、节点与 TUI 崩溃捕获（`salp-crash.log`）及公共群连接限流 |
| [v0.0.10](https://github.com/w3743/salp/compare/v0.0.9...v0.0.10) | TUI 紧凑设备计数/设备页/群管理/单合成框/剪贴板粘贴、虚拟 LAN 一期（用户态端口转发＋UDP＋定向广播中继）、IM 重复 DM 帧前置拒绝、Clash Verge 共存方案文档 |
| [v0.0.11](https://github.com/w3743/salp/compare/v0.0.10...v0.0.11) | 更新检查与请求超时解耦、checking toast 修复 |
| v0.0.11-N（fleet dev，未 tag） | 机群在跑开发构建（2026-12-24 至 v0.0.11-40）：voice 签名/重放/空房路径/空房广播/默认 self-key/status 旗标暴露（#78~#89）、nonce 重放防御＋序修（#91/#92）、deploy-fleet 幂等部署＋sha 基线自动＋健康脚本入仓（#90/#93/#94）、README 运维节（#95） |
| [v0.0.12](https://github.com/w3743/salp/compare/v0.0.11...v0.0.12) | 会话工作发布：房持久化（#99）、运维脚本全仓内化＋sudo 推送（#100~#104）、CI race＋shellcheck 门（#97/#98）、文档三件套（#95/#96/#105）；补验五平台 5/5、`github.io` 435/435（`seq=12`） |
| [v0.0.13](https://github.com/w3743/salp/releases/tag/v0.0.13) | 只读校验工具 `verify-release`（#193）、镜像流程复用 Release 二进制（#194）、离线签名链 `sign-release.ps1`（#196）、semver 解析器修复（#197）、`github.io` 443/443（`seq=13`）、预演 9/9 |
| [v0.0.14](https://github.com/w3743/salp/releases/tag/v0.0.14) | 双机离线组网台账闭合（#208）、清单 `seq=14` 2/3 签名、`github.io` 443/443、预演 10/10；后续 `42dc627` 推进身份续期与撤销学习（`v0.0.15` 验收准备中） |

## 核心底座状态（第一梯队：先行主线）

按[项目管理](PROJECT_MANAGEMENT.md#优先级与注意力约束)，先夯实联网、安全、贡献、插件及基础安装/更新/回退：

| 底座能力 | 状态 | 当前可用范围 | 端到端缺口 / 未测项 |
| --- | --- | --- | --- |
| **联网**（[node](../pkg/node/shared_fabric.go) / [discovery](../pkg/node/lan_onboarding.go)） | 🟡 部分闭环 | 公共中继接入、显式私网引导、公共群在线成员发现（TCP `8810` / UDP `17913`）、局域网发现报文、端口回退与中继故障切换原语 | 断公网双机零配置自动组网、跨路由器直连/切换、默认端口冲突共存与休眠/换址重连均未完成真机验收 |
| **安全**（[identity](../pkg/identity/) / [onboarding](../pkg/node/onboarding.go) / [gateway](../pkg/gateway/)） | 🟡 部分闭环 | Ed25519 设备身份、设备绑定邀请、成员撤销与 CRL、SAS 配对会话、私网隔离、网关回环绑定保护、审计参数脱敏 | 30 天成员证书真实续期流程、多设备遗失恢复、独立安全审计未测 |
| **贡献**（[ledger](../plugins/ledger/) / [routing](../pkg/routing/)） | 🟡 仅底层/单机 | 算力与带宽账本数据结构、`Quote` 防溢出保护、路由配额钩子与中继流量配比配置 | 跨节点真实贡献计量、防作弊对账、与实际转发/副本资源的结算闭环未验证 |
| **插件**（[pluginhost](../pkg/pluginhost/)） | 🟡 仅底层/单机 | 内置、IPC、WASM 运行时、能力与信任校验、禁用即注销协议、MCP 工具权限撤回 | 真实第三方插件安装/升级/回退、跨版本宿主兼容、权限隔离实测未验收 |
| **安装与自动更新**（[selfinstall](../pkg/selfinstall/) / [updater](../pkg/updater/)） | 🟢 已有链路（待多端实测） | 单一程序分发、用户目录安装/卸载、双签 `official-fallback-v2.json` 镜像验证、暂存、退出时替换与 `.old` 回滚；已接入邻居节点更新分发（私网流复用器与公共/局域网 TCP 监听器均支持 2/3 根签名清单 + SHA-256 分片拉取与链式做种，并经双节点回环测试验证）；`v0.0.8` 签名镜像已上线（`sequence=8`） | 各平台首次/重复安装卸载、真实多机局域网邻居更新、升级中断恢复与不同启动入口一致性仍需真机覆盖 |

## 官方业务插件状态（第二梯队：按闭环推进）

| 插件 | 状态 | 真实情况（不夸大） | 阻塞/缺口 |
| --- | --- | --- | --- |
| **IM 群聊 / 私信**（[plugins/im](../plugins/im/)） | 🟡 回环闭环（待真机验收） | 已接入跨设备 `public` 群广播（复用公共/局域网 TCP 监听器）与私群流广播（`/salp/official/group/1.0`）、群聊图片发送/持久化与终端彩色半块渲染、密文去重、DM 去重持久化与重启历史回填，并经双节点回环与重启测试验证 | 真实跨物理机群聊与图片收发、成员同步、双端同时重启对账与离线私信实机验收尚未完成 |
| **Drive 网盘**（[plugins/drive](../plugins/drive/)） | 🟡 双节点回环闭环（待真机验收） | 文件表与分片经 `ConfigureStore` 落盘到节点数据目录，重启保留真实 `LocalSaved`；目录记录与墓碑以 `(group_id, file_id)` 为键，文件内容 ID 仍为 SHA-256、分片按哈希去重，manifest 为 v3 并兼容读取 v1/v2；同内容上传到两个群时各自保留名称、副本确认与删除状态，删一群或同步墓碑不影响另一群，兼容旧无群调用遇多群歧义时报错，TUI 删除携带 `group_id`；删除与目录合并先把包含墓碑和更新后分片引用的 manifest 原子落盘，成功后才回收无引用分片，manifest 写入失败时目录记录、分片缓存与群授权完整回滚且分片不丢失（`TestDeleteRollsBackWhenManifestPersistFails`）；节点装配接入 `SetWireAuthorizer(imSvc.IsGroupMember)`，list/get_chunk/put_chunk/has_chunks 强制非空 `group_id`、群成员与分片归属校验，空 group/跨组/撤销成员/未授权 C 被拒；取块只选同群在线成员的 mux 流；上传后可向同群在线成员逐块 `put_chunk` 推送副本，接收方验 SHA-256 落盘后确认，发送方收到确认才写 `ConfirmedPeers`；`/api/confirm_replica` 与 live 健康检查实测持有者可达且分片可取；文件表带毫秒版本与删除墓碑并按 LWW 合并，节点按 `drive_sync_interval_sec`（默认 30 秒）后台周期同步所在群目录；下载支持多 peer 顺序回退、单块重试与损坏分片拒收；节点装配接入存储/分片配额与 relay 列表；TUI 分开显示仅目录可见、本机已保存、远端已确认副本；新增 HTTP 流式分块上传/下载（`/api/upload/stream/*`、`/api/download/stream`，分块校验、幂等重试、取消清理、`Range` 断点续传），TUI 上传/下载已切到流式接口并带分块重试与断点续传。上述链路与跨群记录隔离（`TestDriveSameContentIsIndependentPerGroupAndSurvivesRestart`、`TestDriveSameHashWireAndTableSyncAreGroupScoped`）经回环测试验证（`./scripts/drive-acceptance.ps1`） | 真实双物理机桌面入口完整验收未完成；TUI 暂无实时进度条；上传会话仅在节点进程内存，节点重启后未完成的上传需重新发起；旧整文件 Base64 接口保留兼容且仍受 8 MiB 请求体限制 |
| **Voice 语音**（[plugins/voice](../plugins/voice/)） | ⚪ 界面壳子 | 房间状态与禁言控制逻辑、UI 视图 | 无真实音频采集、编解码、播放与弱网双向通话 |
| **SOCKS5 / Tunnel**（[plugins/socks5](../plugins/socks5/) / [plugins/tunnel](../plugins/tunnel/)） | 🟡 基础实现 | 本地代理与 TCP 隧道协议实现及单测 | 未纳入双机端到端场景验收 |

## 验证范围与已知阻塞

- **已验证**：Linux 与 Windows CI 回归（`gofmt`、`go vet`、`go test -count=1 ./...`）、`builtin_official_plugins` 节点与 TUI 测试、网盘双节点回环验收（`scripts/drive-acceptance.ps1`：3 MiB 随机文件副本推送、离线独立副本取回、双端重启、重复投递、损坏分片拒收、live 健康检查）、5 平台交叉编译、`v0.0.8` GitHub Release 制品与 `official-fallback-v2.json`（2/3 门限签名，`sequence=8`）部署验证。
- **未测 / 受阻**：
  - Windows AMD64 与 ARM64 真实双机断公网首次组网及重启恢复（详见[执行路线图](ROADMAP.md)与[局域网验收计划](LAN_ONBOARDING_PLAN.md)）。
  - 本机 EasyTier GUI 占用 TCP `11010` 时，`TestSharedFabricPrivateMembership` 默认端口场景曾出现超时；双机测试前需先核对 `11010`、`11011`、`11012` 监听归属。
  - 跨路由器连接、5～10 台设备 72 小时稳定运行、以及独立安全审计均为未测。

> 状态口径：未经过真实双节点端到端验证的能力一律按「仅本机」「部分闭环」「未测」或「受阻」标注。详见[安全策略](../SECURITY.md)与[项目管理](PROJECT_MANAGEMENT.md)。
