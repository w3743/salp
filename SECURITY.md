# 安全策略

## 支持范围

本项目仍处于验收前阶段，尚未完成第三方独立密码学/协议审计与 目标环境实机验收。目前仅对 `main` 分支的最新提交提供尽力而为的安全修复；不提供生产环境支持或有约束力的响应时限。

当前文档基线为 [v0.0.6](docs/STATUS.md)。在独立审计和实机验收完成前，请只使用可恢复设备和测试数据。请勿在真实敏感数据或真实资产场景中部署。历史 `2.0.1` 候选包（序号 18）使用隔离测试根，仅限原验收环境。

## 报告漏洞

**请不要在公开 Issue、讨论区或 Pull Request 中披露未修复的漏洞。**

请使用 GitHub 的私密漏洞报告功能：

<https://github.com/w3743/salp/security/advisories/new>

报告时请尽量包含：

- 受影响的提交、组件或文件；
- 问题描述与安全影响；
- 最小化复现步骤、测试或 PoC；
- 受影响的配置与前提条件；
- 你已知的缓解方式或修复建议。

维护者会在确认问题后通过私密报告渠道与你沟通修复和披露安排。请给维护者合理的修复时间，再公开细节。

## 不在报告范围内的内容

- EasyTier、wazero 等第三方组件自身的实现问题：请同时参考 [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) 并向对应上游报告；本项目仍欢迎你告知集成层面的影响。
- 已在 [README.md](README.md) 与 [docs/STATUS.md](docs/STATUS.md) 中明确列出的已知限制，例如没有外部审计、签名仍为经典算法、内置 overlay 的全局 `network_secret` 信任边界等。如果你认为这些限制可以被进一步利用，仍然欢迎报告。
- 需要物理接触已解锁设备、或依赖未修补的操作系统/硬件漏洞的攻击场景。请在报告中明确说明前提条件。

准备审查时请标注目标提交、运行平台、涉及的认证与授权边界和验证记录。历史设计资料见[历史索引](docs/HISTORY.md)。

## 共享网络与手动 Overlay

默认桌面会尝试公共中继。共享网络提供传输可达性，访问私有服务仍须成员认证。只做离线实验时，使用[独立配置与本地引导](docs/PRIVATE_NETWORK_SETUP.md)。以下手动 Overlay 条件适用于显式配置相应功能的节点。

- 设置 `network_name` 的节点必须先配置 `root_public_keys` 和 `admission_cert_file`。文件为受信根签发的 Salp AdmissionCert JSON，网络名和 Ed25519 公钥须与本机配置及身份匹配。离线签发后再启用 overlay；节点不自动签发或续签。现有 JoinRelay 不作为无证节点的冷启动入口。仅运行本地 CLI/MCP 不需要证书。
- 应用层连接使用双向 TLS 1.3，不回退旧明文协议；通信双方均需升级。知道预期身份时，拨号目标使用 `peerID@address`，否则只验证对端属于当前信任网络。
- `allow_lan` 和自动角色选举的 `allow_edge_relay` 默认为关闭；Bridge 还需在双栈边缘中继配置明确的 `bridge_destinations`。DoH 恢复提示使用 v2 并要求至少两把受信根签名。
- 这些改动并不隐藏底层 IP、全局流量模式或 EasyTier 自身的元数据。独立 UDP 打洞辅助函数未接入生产路径；离线私信的限制见下文。站点网关的浏览器防护也不等同于完整匿名环境。

### 离线私信

- 客户端使用包含 `builtin_official_plugins` 的构建。双方配置同一组邮箱中继身份 `offline_mailbox_peers`（各项为 `peerID@host:port`），并私下核验公钥、交换每对联系人独立的随机 32 字节信箱密钥。建议配置三台以上；按槽位选择最多三个中继，至少一个中继成功落盘即接受投递。
- `offline_contacts_file` 指向权限受限的 JSON 数组，每项是 `{"keys": {...}, "mailbox_seed": "<标准 base64>"}`；`keys` 使用对方本机管理接口 `GET /api/im/offline/contact` 导出的内容。中继仅在已凭证入网的 `edge_relay` 上显式启用 `serve_offline_mailbox`。
- 本机管理员调用 `POST /api/im/offline/send`（`peer_id` 和 `text`），使用 `GET /api/im/offline/inbox` 读信，或 `POST /api/im/offline/sync` 立即拉取；运行中的节点也会自动拉取。
- 无旧信封回退。每封离线消息以独立混合加密握手初始化内部 ratchet，避免进程重启丢失会话；不声称跨离线消息持续推进同一条 ratchet。收件节点验签、解密并密封落盘后才确认删除；这不等于磁盘安全擦除。中继仍可见连接层身份、时间及密文大小档，不保证匿名。

### 桌面启动与本机凭据

当前桌面使用统一的 `salp` 终端入口。管理 API 保持在回环地址。不要把管理凭据、设备码、邀请或密封配置交给插件或发布到公开日志。Agent 使用[独立的最小权限凭据](docs/AGENT_SKILL.md)。桌面安装、登录自启和后台更新是三个独立操作，升级前请阅读[回退窗口](docs/RELEASE_AND_HOSTING.md)。

可设置 `sealer_require_hardware: true`（无支持的硬件时拒绝启动），或在 Linux/macOS 配置 `sealer_passphrase_file`，使用权限为 0600 的独立口令文件。已有身份不会自动迁移到不同密封方式；切换前请另备测试数据目录。使用同目录软件密钥时会输出风险提示。

Mux 上的签名节点探测绑定当前 TLS 1.3 会话及对端公钥。这个措施不提供匿名性。尚未实现匿名票据、多跳路由、增量撤销表裁剪或公网浏览器 WebRTC 的全面隔离。

### 贡献账本与签名转账

- **每节点独立账本，无全局结算**：各节点维护各自的贡献账本（`plugins/ledger`），当前没有跨节点全局结算协议。同一笔有效签名的转账若被分别提交到 N 个节点，可在 N 个节点的各自账本内各入账一次；全网余额汇总**不等于**签名转账总额。
- **单节点 `transfer_id` 去重与持久化**：每个节点在 `<DataDir>/plugins/ledger/transfers.json` 中原子持久化有界的 `transfer_id` 去重集合（默认上限 4096 条，保留期 1 小时，覆盖 ±600 秒时间偏差窗口），重启不会重新打开重放窗口；集合被未过期 ID 占满时按 fail-closed 拒绝新转账。去重文件损坏或版本不受支持时，节点拒绝加载而非静默清空。
- **统一严格验证（`XFR2`）**：线协议处理入口 `applySignedTransfer` 统一调用 `ContributionTransfer.Verify()`，强制 `Version == 1`、非空且不超过 256 字节的 `transfer_id`、`from_pub != to_pub`、金额位于 `(0, 500000]`、有效时间戳位于 ±600 秒偏差窗口内，以及覆盖 `Version` 的 `XFR2` Ed25519 签名（不兼容旧 `XFR1`）。
- **限速与回执（`XAK2`）**：服务端默认对每个 `(from_pub, to_pub)` 组合限速 60 秒内 10 笔、对每个 `from_pub` 限速 60 秒内 30 笔。接收回执使用 `XAK2` 域并绑定原转账的 `transfer_ts`，验证时强制 ±600 秒新鲜度且回执时间与转账时间偏差不超过 ±600 秒；节点仅在持有收款方签名私钥（`to_pub` 匹配本机公钥）时随响应签发回执。
- **已知残余边界**：内置插件流管道当前不向账本服务传递对端的传输层 PeerID（由后续 `pluginhost` 管道身份改造 SALP-M14 单独跟踪），因此提交帧的对端身份暂未绑定至 `from_pub`；路由 `CheckQuotas` 计费接线仍属独立议题（SALP-M1）。`Ledger.Quote` 对乘法溢出饱和到 `math.MaxInt64`，`Ledger.Allow` 拒绝负字节数，`Ledger.Refund` 仅退还已记录的未偿扣费金额。
