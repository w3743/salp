# Salp 安全审计报告 I：漏洞清单

- **审计对象**：`github.com/w3743/salp` @ commit `4991b83`（`feat: silent auto-update, global install, gzip chunks, and arrow/mouse TUI (#27)`）
- **审计日期**：2026-12-21
- **审计视角**：红队/黑客视角。审计者控制：恶意 overlay 成员节点、恶意公共群组成员、恶意局域网主机、恶意社区插件发布者、恶意中继（信箱/join/边缘中继）、恶意免费托管镜像、本机非特权进程、浏览器页面、被动流量分析者。
- **审计方法**：全量代码阅读（约 30,000 行 Go）+ 规格对照（specs/01–06）+ 6 个并行子系统深审 + **40+ 个可运行 PoC**（Go 1.27.4 / windows/arm64，全部执行通过）。所有"已确认"结论均追踪到具体代码路径并（除注明外）以 PoC 验证。
- **交付物位置**：本报告与《REPORT-2-修补方案.md》同目录；各子系统原始审计记录见 `findings/*.md`；PoC 源码位于审计仓库克隆 `salp_audit/poc/` 下。

---

## 0. 执行摘要

Salp 2.0 的**密码学与传输层设计相当扎实**：mTLS 1.3 强制双向证书、peer 身份从 TLS 证书派生（线上无自报身份，结构性消除了 mux 层仿冒）、AdmissionCert 规范化 JSON 签名、私有网络 box 密封邀请、内容寻址存储全程哈希校验、网关站点隔离（script-free 不透明源 iframe + 白名单头/ cookie）经 PoC 验证无逃逸。

但审计发现**三类系统性问题**：

1. **大量"已实现但未接线"的子系统（dormant surface）**。规格书承诺的核心机制在出厂构建中没有生产调用方：路由计费（`CheckQuotas` 零调用方 → 账本与整形器完全休眠）、WASM 站点栈（`DispatchHTTP`/`RegisterSite`/`SiteCASHost` 无调用方/无实现）、证书哈希撤销（`RevokeCert` 零调用方）、设备撤销执行（`VerifyDeviceRevocation` 零调用方）、账户层 gossip、INV3/INV4 加入（生产仅 dry-run）、IPv6 打洞、候选路由 gossip 等。**这意味着：当前真实的攻击面比规格书小得多，但每一个被接线的 dormant 机制都会立即携带其潜伏缺陷上线**（本报告对每个 dormant 机制的潜伏缺陷也给出了评估）。

2. **WASM 插件子系统端到端不可用（对真实 Go 插件而言）**。三层叠加故障：示例插件使用 `//export`（go1.24–1.27 下**零导出**）；唯一接线的 agent-tool 路径 `InvokeJSON` 用无参 `WithStartFunctions()` 清除了默认 `_start`（Go 运行时永不初始化）；共享引擎未启用 `WithCloseOnContextDone`（5 秒超时对纯 guest 循环**永不生效**），且空 `main()` 触发 `proc_exit` 在实例化时即关闭模块（此后每次调用都"成功但报错"）。CI 之所以全绿，是因为测试固件是**手工拼装的 60 字节 wasm**（无 `_start`、无 main、无 proc_exit），与真实 Go 产物形状完全不同。

3. **信任边界上的"只写不读"与自报身份**。多处的撤销/验证机制写入了状态却无执行路径（设备撤销、证书哈希撤销、全局 peer 撤销）；公共群组的 gossip/LAN beacon 完全无签名（任何 fabric 成员/局域网主机可投毒 roster，并被回拨泄露完整 roster）；群聊 epoch key 是 bearer token（**发送者可伪造**——IM 信任模型的核心缺口）。

**用户重点关注的四个方向结论**：

| 关注点 | 结论 |
|---|---|
| 地址泄露 | 中危若干：LAN beacon/roster gossip/未认证本地 GET 向外发布 fabric IP、LAN 地址、GUA IPv6、设备名（=主机名）；join relay 明文转发 ServiceURL 并提供 DNS/错误 oracle。公共 fabric 对全体网格成员暴露节点公网 IP:port（已文档化）。EasyTier 主机名随机（好）。 |
| 身份泄露 | peerID 为跨网络稳定全局身份；account_id/display_name/设备证书经 beacon+gossip+未认证 API 暴露给非成员；群聊发送者可伪造（高危）；voice 帧签名未验证（身份可伪造）；信箱 sender 公钥对中继可见（已文档化）+ 官方插件 sender key 跨节点相同（可关联）。 |
| 恶意刷贡献值 | 签名转账抗伪造，但**无 transfer_id 去重**（±600s 内可重放，且同一签名可在 N 个节点各自入账）；**计费整体休眠**（无人付费、中继无收益 → 当前无可刷对象，接线后需防 relay 自报字节）；服务端验证绕过 `Verify()`（Version 未签名未检查）；int64 溢出可令计费反转；ack 不绑定转账时间戳。 |
| 插件攻击 | 当前真实插件攻击面 = 内置插件（受信 Go 代码，帧级认证薄弱：drive 无认证、voice 签名未验证）+ agent-tool WASM（纯计算、2s 超时、无宿主能力——但 Go 插件根本跑不通）；信任层级/命名空间/工件哈希验证本身严密；潜伏缺陷：引擎超时不生效、单插件可冻结整个引擎、`salp_verify_peer` 恒真、KV 配额双重失效、manifest plugin_id 路径穿越。 |

**统计**：Critical 0 · High 4 · Medium 19 · Low 35 · Info 12（去重合并后共 70 项；详见汇总表。其中 16 项来自插件宿主/分发深审切片 `findings/pluginhost.md`）。

> 与 SECURITY.md 的关系：该项目自述"验收前阶段、无外部审计"。本报告确认其文档化限制（全局 `network_secret` 公开、中继可见连接层身份、底层 IP 不隐藏、无匿名票据/多跳）基本属实，并额外发现了**文档未覆盖**的暴露面（LAN beacon 关联面、未认证本地 GET 广度、roster 可投毒、群聊发送者伪造、WASM 生命周期故障等）。

---

## 1. 审计范围与方法

### 1.1 范围

- 全部 238 个 Go 源文件（约 30k 行），重点：`pkg/identity`、`pkg/netauth`、`pkg/transport`（mux/mTLS/PING2/netgrade/egress/ipv6/discovery/easytier）、`pkg/routing`（router/shaper/quota）、`pkg/mailbox`（store/slots/rpc/replicator）、`plugins/im`（ratchet/MLS/noise/group/sealed-offline）、`plugins/ledger|drive|voice|socks5|tunnel`、`pkg/pluginhost`（manager/trust/corehost/capabilities/wasm）、`pkg/updater`（index/community/official/revocation/chunks/slots/fallback/apply/startup）、`pkg/node`（node/auth/account/onboarding/public_group_sync/shared_fabric/offline/sealing/startup_update/plugin_tools）、`pkg/gateway`、`pkg/cas`、`pkg/sealer`、`pkg/mcp`、`internal/agentcli`、`internal/tui`、`cmd/salp`、`scripts/install.*`、`examples/*`。
- 规格：`specs/01_identity_admission.md` … `specs/06_ipv6_sites_and_fallback.md`、`SECURITY.md`、`docs/*`。
- 不在范围：EasyTier/wazero 上游自身实现（集成层面已查）；第三方托管（GitHub Pages 等）的运营安全。

### 1.2 方法

1. **规格-实现对照**：对每个规格承诺找出生产调用链；断链者记为 dormant 并评估其潜伏缺陷。
2. **攻击者建模**：对每条信任边界（远程成员、中继、发布者、镜像、本机进程、浏览器）枚举可伪造/可重放/可投毒/可冻结/可穿越的操作。
3. **PoC 验证**：关键结论均以可运行测试固化（见附录 §6）。PoC 全部在本审计环境实际执行。
4. **密码学走查**：AdmissionCert 规范化、ratchet/MLS/Noise、sealed-offline、HKDF scoped key、GCM AAD 绑定、签名域分离。

### 1.3 严重度定义

- **Critical**：宿主级代码执行、私钥泄露、主路径认证绕过。
- **High**：核心信任模型失效（如发送者可伪造）、可用性整体受损（引擎冻结）、经济系统可被系统性放大。
- **Medium**：单点信任假设被削弱、可投毒/可重放但有界、dormant 机制接线后立即成立的问题。
- **Low**：局部语义缺陷、有前提条件的利用、信息泄露超出文档范围。
- **Info**：文档化限制确认、规格漂移、死代码清点。

---

## 2. 攻击面总览

```mermaid
flowchart TB
    subgraph 远程攻击者
        A1[恶意 overlay 成员<br/>AdmissionCert 准入]
        A2[恶意公共群组成员<br/>fabric TCP :8810]
        A3[恶意信箱/Join/边缘中继]
        A4[恶意社区插件发布者]
        A5[恶意免费镜像<br/>GitHub/CF/GitLab Pages]
    end
    subgraph 本机攻击者
        B1[同机其他用户进程<br/>loopback 无 UID 隔离]
        B2[浏览器页面<br/>*.salp.localhost / localhost]
        B3[局域网 L2 主机<br/>UDP :17913 beacon]
    end
    A1 --> T[EasyTier fabric + mTLS mux]
    A2 --> T
    A3 --> T
    T --> NODE[salp 节点]
    B3 --> NODE
    B1 --> API[本地 API :8848<br/>secure 中间件]
    B2 --> API
    B2 --> GW[网关 *.salp.localhost]
    A4 --> PH[插件宿主<br/>WASM/内置/IPC]
    A5 --> UP[更新器<br/>fallback 镜像]
    UP --> NODE
    PH --> NODE
    NODE -.dormant.-> D[CheckQuotas/站点栈/<br/>证书撤销/INV3 等]
```

**关键结构性事实**（决定多数发现的严重度）：

- mux 层身份**全部**来自 TLS 证书（`certPeerID`），线上无自报 peer 字段 → mux 层仿冒类攻击结构性不存在（规格书 02 描述的 "SLP1|…|peer" 帧格式并未实现，属规格漂移，实现反而更强）。
- 公共 fabric 的 `network_secret` 是公开的 rendezvous 参数，**不是**认证边界（已文档化）→ 任何知道网络名的人都能接入 fabric 层；应用层认证靠 AdmissionCert mTLS。
- 本地 API 只绑数值回环地址，Host+Origin 双检 defeat DNS rebinding（PoC 验证）；但回环**不隔离本机用户**，且 readonly GET 完全免认证。
- 网关对社区站点强制 `sandbox=""` 不透明源 iframe + `script-src 'none'` + 头白名单 + cookie 名过滤 + 强制 COMMUNITY 信任层级（PoC 验证无逃逸）。

---

## 3. 发现汇总表

| ID | 严重度 | 方向 | 标题（一句话） | 状态 |
|---|---|---|---|---|
| SALP-H1 | High | 插件攻击 | WASM 引擎超时不生效：恶意 guest 死循环永久占住请求 goroutine；start 循环冻结整个引擎（e.mu） | 已确认+PoC |
| SALP-H2 | High | 插件攻击 | Go wasip1 插件生命周期三重故障：`//export` 零导出、`InvokeJSON` 清除 `_start`、空 main 触发 proc_exit 即时关闭模块 | 已确认+PoC |
| SALP-H3 | High | 身份泄露 | 群聊无逐发送者认证：epoch key 是 bearer token，`From` 为自报字段；MLS（能修它的代码）未接线；成员只增不减 | 已确认+PoC |
| SALP-H4 | High | 刷贡献值 | 签名转账无去重：±600s 内可重放，同一签名在 N 个节点各自入账；服务端绕过 `Verify()`；无每对端/每日上限 | 已确认+PoC |
| SALP-M1 | Medium | 刷贡献值 | 计费整体休眠：`CheckQuotas` 零生产调用方；`RecordForegroundEgress` 无人喂；账本从不扣费、整形器比率从不执行 | 已确认 |
| SALP-M2 | Medium | 插件攻击 | `salp_verify_peer` 恒真：`LocalCoreHost.Trust` 从未被赋值，WASM 插件的 peer 验证是空操作 | 已确认+PoC |
| SALP-M3 | Medium | 插件攻击 | KV 配额双重失效：数字 scope 过不了 `Authorize`；`KVQuotaBytes` 从未设置 → `Consume` 永不执行 | 已确认+PoC |
| SALP-M4 | Medium | 插件攻击 | manifest `plugin_id`/`version` 无字符校验 → 工件落盘路径穿越出 artifacts 目录 | 已确认+PoC |
| SALP-M5 | Medium | 身份泄露 | 公共群组 gossip/LAN beacon 无签名：任意 fabric 成员/LAN 主机投毒 roster；SeenAt 抢注覆写真实 peer 的 IP；回拨泄露完整 roster+证书 | 已确认+PoC |
| SALP-M6 | Medium | 地址/身份泄露 | 未认证本地 GET 面：`/api/status`、`/api/account`、`/api/netgrade` 向任意本机进程/用户暴露 peerID、display_name、device_name（=主机名）、设备证书、roster（含 LAN 地址）、GUA IPv6、listen/fabric 地址 | 已确认+PoC |
| SALP-M7 | Medium | 地址泄露 | Join relay：bearer Token 与 ServiceURL 明文旁路"不透明"载荷；单次邀请槽位可被中继成员抢注；开放公共互联网转发器 + DNS/错误 oracle；hop limit 装饰性；nonce 不存储 | 已确认+PoC |
| SALP-M8 | Medium | 身份泄露 | 账户设备撤销只写不读：`VerifyDeviceRevocation` 零调用方、撤销不进 gossip；被撤设备保留账户组成员身份至证书到期（最长 3650 天） | 已确认+PoC |
| SALP-M9 | Medium | 身份泄露 | 注册服务撤销 fail-open：撤销状态 Unknown/Stale 时跳过检查，被撤服务密钥继续签发成员证书 | 已确认+PoC |
| SALP-M10 | Medium | 插件攻击 | 群 epoch key 劫持：既有群邀请接受任意签名者；EpochKey/Name 不在签名摘要内；转发成员可静默换钥 | 已确认+PoC |
| SALP-M11 | Medium | 刷贡献值 | 信箱配额可被单一发送者耗尽 + 过期信封永久占额（`DeleteExpired` 无生产调用方）；blind store 无密文大小上限 | 已确认+PoC |
| SALP-M12 | Medium | 插件攻击 | Slot RPC 仅以"知道 slot ID"为授权：陌生人可 put/pull 任意槽；不可 ack 的垃圾占满容量；无逐发送者限速 | 已确认+PoC |
| SALP-M13 | Medium | 地址泄露 | 信箱幂等只比较 (protocol, ciphertext)：第二收件人静默丢信、TTL 冻结、低熵 ID 可被抢注（ID-squatting DoS） | 已确认+PoC |
| SALP-M14 | Medium | 插件攻击 | Drive 线协议：任意 peer 可 list 全部组记录（文件名泄露）、跨组读任意 chunk、内存无上限、无计费；内置管道无 peer 身份/ACL | 已确认+PoC |
| SALP-L1 | Low | 地址泄露 | fabric IPv4 是 peerID 的确定性函数（`sha256("salp-fabric-address-v1:"+peerID)`）→ 虚拟地址零匿名性，可与身份互相推导 | 已确认 |
| SALP-L2 | Low | 地址泄露 | `GET /api/netgrade` 每次请求都触发探测并改写共享状态（副作用+可重复放大），GUA IPv6 免认证可读 | 已确认+PoC |
| SALP-L3 | Low | 地址泄露 | `/api/update` 免认证泄露本地路径（staged_path/backup_path/mirror/last_error） | 已确认 |
| SALP-L4 | Low | 地址泄露 | 一键安装脚本（install.sh/ps1）：SHA256 与二进制同渠道下发（TOFU）；fallback 清单在 shell 中不验根签名即取版本号 | 已确认（代码） |
| SALP-L5 | Low | 身份泄露 | `VerifyAdmissionCert` 接受空 `peer_id`（规格规则 5 偏离）→ 以 peerID 为键的撤销查询静默落空；`rootPub` 长度≠32 时静默跳过 issuer 锚定 | 已确认+PoC |
| SALP-L6 | Low | 身份泄露 | 所有者私有 CRL 文件被删/被换旧快照时静默重置（无封存序列基线）；客户侧有回滚保护、所有者侧没有 | 已确认（追踪） |
| SALP-L7 | Low | 身份泄露 | `handleAccountRecover` 无 409 守卫静默替换已有账户；跨账户设备证书 bind 成功 → `/api/status` 与 `/api/account` 报告不同 account_id | 已确认+PoC |
| SALP-L8 | Low | 身份泄露 | 证书哈希撤销永不生效（`RevokeCert` 零调用方）；全局 peer 密钥撤销未接线（仅私有 CRL 填充 revokedPeers） | 已确认 |
| SALP-L9 | Low | 身份泄露 | 身份层 INV3/INV4 解析无签名（service_url/bootstrap_peers/expiry 可被篡改）；INV4 丢弃 release 锚；两种不兼容 "INV3:" 方言共享前缀 | 已确认（追踪） |
| SALP-L10 | Low | 身份泄露 | Voice 帧签名从不验证（`CanonicalFrameBytes` 零调用方）：SenderPub/SenderName 可伪造、可重放；出厂构建中协议帧摄入为死代码（resolver 恒 false） | 已确认+PoC |
| SALP-L11 | Low | 刷贡献值 | ratchet 失步：DH ratchet step 先于 skip-limit 检查执行，一帧垃圾永久毒化在线会话（离线路径免疫） | 已确认+PoC |
| SALP-L12 | Low | 刷贡献值 | Quote/Allow int64 溢出可令大额流动免费甚至"反转为入账"；Refund 无对应扣费记录可超退 | 已确认+PoC |
| SALP-L13 | Low | 刷贡献值 | Ack 不绑定转账时间戳、无新鲜度检查：十年前的 ack 今天仍验证通过 | 已确认+PoC |
| SALP-L14 | Low | 刷贡献值 | 线协议比 `Verify()` 宽松：Version 未签名未检查（=2 接受）、A→A 自转接受、空 TransferID 接受；`Verify()` 生产零调用方 | 已确认+PoC |
| SALP-L15 | Low | 刷贡献值 | `mailbox_seed` 熵完全由用户输入（仓库无生成器）；弱种子 → 槽位可被离线字典攻击推导 | 已确认+PoC |
| SALP-L16 | Low | 刷贡献值 | 群邀请 Seq=1 与建群 Seq 碰撞（首张邀请被当"重放"拒绝）；被邀请者永不进入 Members；无移除路径 | 已确认+PoC |
| SALP-L17 | Low | 刷贡献值 | 离线同步完全串行（最多 768 次 RPC）置于 25s 预算内：一个慢中继饿死后续联系人 | 已确认+PoC |
| SALP-L18 | Low | 插件攻击 | PING2 在非 TLS 连接上静默降级：无通道绑定、无签名者↔peer 绑定、捕获的重放可通过（mux 路径免疫；直接 net.Conn 调用者中招） | 已确认+PoC |
| SALP-L19 | Low | 插件攻击 | Netgrade 安全降级永不触发：生产调用点不注入电源/计费/上行探测 → 电池/计费热点/慢上行主机照样当选 edge_relay；punchable 种子循环为死代码 | 已确认（追踪） |
| SALP-L20 | Low | 插件攻击 | IPv4 LAN discovery 将 beacon 的 `0.0.0.0:<port>` 原样入库 → 不可拨号 peer（dual-stack v2 已修，v4 未修；当前 dormant） | 已确认+PoC |
| SALP-L21 | Low | 插件攻击 | `GossipPeers` 信任自报 PeerID、按自报 ID 去重（轮换假 ID 绕过）、seenMsg 无界、向任意伙伴回全量 peer 集（当前 dormant） | 已确认（追踪） |
| SALP-L22 | Low | 插件攻击 | 更新应用 TOCTOU：staged 二进制在"验证后、复制前"窗口可被同用户进程替换（复制后不再哈希） | 已确认（追踪） |
| SALP-L23 | Low | 插件攻击 | `handleFallbackRecover` 接受调用方提供的 `local_sequence` 作为降级下限（admin/recovery scope）→ 可弱化防降级检查 | 已确认（追踪） |
| SALP-L24 | Low | 其他 | CLI `--token`/`SALP_TOKEN` 暴露在进程 argv/environ（多用户 Unix 可读） | 已确认 |
| SALP-L25 | Low | 其他 | 审计日志只记录非 GET 与 invoke：只读访问不留痕；GET 查询串不记录 | 已确认 |
| SALP-L26 | Low | 其他 | 示例模板 salp-site-wasm：路径未转义反射 + 非原子计数器（被网关 CSP/sandbox 缓解，但模板会被抄袭） | 已确认+PoC |
| SALP-L27 | Low | 其他 | 一键安装 `tar -xzf` 解包 + 先运行后验证的启动顺序（与 L4 同渠道 TOFU 叠加） | 已确认（代码） |
| SALP-I1 | Info | 横切 | 规格漂移：SLP1 帧格式未实现（实现更强）；INV3/INV4 生产 501；voice 协议帧死代码；等 | 已确认 |
| SALP-I2 | Info | 横切 | CI 盲区：wasm 测试固件为手工拼装模块（无 `_start`/main/proc_exit），真实 Go 产物的三类故障全部不可见；examples 从不进 CI 构建 | 已确认+PoC |
| SALP-I3 | Info | 横切 | Dormant 子系统清点（14 项，见 §5.1）——接线即上线其潜伏缺陷 | 已确认 |
| SALP-I4 | Info | 地址泄露 | 公共 fabric 对全体网格成员+EasyTier 公共中继暴露节点公网 IP:port（已文档化）；fallback 镜像在 P2P 隔离时看到节点 IP（设计使然） | 已确认 |
| SALP-I5 | Info | 身份泄露 | 官方插件信箱 sender key = 发布者公钥 → 所有运行同一官方插件的节点共用同一 sender 公钥，跨节点可关联（文档化限制的延伸） | 已确认 |
| SALP-I6 | Info | 刷贡献值 | 配额舍入向上取整偏向收款方；碎片化小流严格贵于单笔大流 | 已确认+PoC |
| SALP-I7 | Info | 插件攻击 | 桌面 CSRF 密钥 = 完整 admin，发给任意回环进程（文档化模型；浏览器被 Sec-Fetch/Origin 排除） | 已确认+PoC |
| SALP-I8 | Info | 插件攻击 | MCP 工具投毒残留：社区插件 description/schema/输出原文进入 agent（有上限+标签+文档缓解） | 已确认 |
| SALP-I9 | Info | 横切 | CAS/网关/锁/自安装/TUI 净化等经 PoC 验证无发现（见 §5.3 已验证清单） | 已确认+PoC |
| SALP-M15 | Medium | 插件攻击 | CapabilityGuard scope 前缀匹配无段边界：`/salp/official/im` 同时授权 `/salp/official/immutable/*`；`/pub/<4hex>` 越界匹配其他发布者 | 已确认+PoC |
| SALP-M16 | Medium | 插件攻击 | `EnablePlugin(false)` 不停止任何东西：被禁用插件继续服务入站流；WASM 插件 enable→disable→enable 循环卡死 | 已确认+PoC |
| SALP-M17 | Medium | 身份泄露 | `MailboxPull` 用节点全局密钥拉信，而 `SelfIdentity` 广告 scoped 假名 → 寄给假名的信永远拉不到；拉回的信封又泄露全局公钥 | 已确认+PoC |
| SALP-M18 | Medium | 插件攻击 | 运行时授权不持久化：重启复活安装期授权集（fail-open 方向）；handlePluginGrant 不校验插件 ID/范围语法 | 已确认+PoC |
| SALP-M19 | Medium | 插件攻击 | 入站撤销 gossip 只写信任库、从不 `PurgeRevoked`：无 SyncPeers 的纯入站拓扑中，被撤插件永不停止 | 已确认（追踪） |
| SALP-L28 | Low | 插件攻击 | 官方索引 seq=0 击败防降级：floor=0 时任意序列接受；seq=0 可覆写更高 Current() 并回传 gossip | 已确认+PoC |
| SALP-L29 | Low | 插件攻击 | 任何准入发布者可撤销任何工件哈希（无撤销者↔原发布者绑定）：一把密钥全网 grief | 已确认（追踪） |
| SALP-L30 | Low | 插件攻击 | CommunityGuard 缺口：条目证书指纹撤销未查、空工件哈希接受、全局 first-seen-wins 哈希囤积 | 已确认（追踪） |
| SALP-L31 | Low | 插件攻击 | 限速窗口信任攻击者自报 published_at；AcceptLoaded 重载不修剪 publishTimes | 已确认（追踪） |
| SALP-L32 | Low | 插件攻击 | 持久化官方索引超过 365 天使节点启动**致命**失败；>365 天的迟到撤销记录被新 peer 拒绝 | 已确认（追踪） |
| SALP-L33 | Low | 插件攻击 | CheckAndRecover 暂存 `salp-core-seq-N.bin`（无 staged.json），LoadStagedUpdate 只认哈希后缀名 → 恢复流暂存的工件永远无人应用 | 已确认（追踪） |
| SALP-L34 | Low | 插件攻击 | IPC 运行时加固缺口：bind 后才 chmod 0600、/tmp 符号链接预占、Windows SD 解析失败退默认、令牌熵由调用方提供（当前未接线） | 已确认（追踪） |
| SALP-L35 | Low | 插件攻击 | UI 响应器生产恒 nil；若接线，无 requestID 归属检查（插件 A 可应答插件 B 的请求）；`ui:mount` 只认字面 `"*"` | 已确认（追踪） |
| SALP-I10 | Info | 插件攻击 | MailboxPut 收件人/ID/过期/ReplicaPeers 全部调用方可控；store 只限条数不限字节（WASM 路径 16MiB 上限是唯一字节界） | 已确认（追踪） |
| SALP-I11 | Info | 插件攻击 | chunk 总预算按 1MiB/块记账而 store 允许 4MiB/块 → 组装内存可达名义上限 4 倍（256MiB） | 已确认（追踪） |
| SALP-I12 | Info | 插件攻击 | 死能力类型：net:listen、quota:hook、ui:local_site、http:public_site、cas:rw 声明了但守卫从不检查 | 已确认 |

---
## 4. 详细发现

> 每项含：位置 / 攻击者模型 / 机理 / 影响 / 验证。完整证据链与 PoC 源码见 `findings/<slice>.md` 与 `salp_audit/poc/`。

### 4.1 地址泄露（用户关注点 1）

#### SALP-L1 [Low] fabric IPv4 是 peerID 的确定性函数 —— 虚拟地址零匿名性
- **位置**：`pkg/node/shared_fabric.go:126-130`（`defaultFabricIPv4`）
- **机理**：`100.64.(64+h[0]&63).h[1].(1+h[2]%254)`，其中 `h = SHA-256("salp-fabric-address-v1:" + peerID)`。知道 peerID 即可**推算**节点的 fabric IPv4；反之，roster/gossip 中的 IP 可直接反查身份对应关系。虚拟地址本应提供的"身份与位置解耦"不存在。
- **影响**：地址-身份关联表对任何看到 roster 的人免费给出（与 SALP-M5/M6 叠加）。
- **验证**：代码走查（公式无熵源）。
- **修补提示**：见报告 II §3.5。

#### SALP-M5 [Medium] 公共群组 gossip/LAN beacon 无签名 —— roster 可投毒 + 回拨泄露
- **位置**：`pkg/node/public_group_sync.go:371`（fabric TCP :8810 `handleConn`）、`:547`（LAN beacon 合并）、`:136`（`mergeEntries` 无签名验证）、`:573`（`onNewPeer` 回拨）、`:317`（fanout 选择）；消费端 `pkg/node/node.go:641-719`（`handleStatus`）与 `plugins/im/service.go:169`（`EnsurePublicGroup`）。
- **攻击者模型**：(a) 共享 EasyTier fabric 上任意成员（`network_secret` 公开 → 非成员也可接入 fabric 层）能连 TCP :8810；(b) 受害者 LAN 上任意主机向 UDP :17913 发 beacon（真实 socket 绑 0.0.0.0）。
- **机理**：gossip 帧与 beacon 均为纯 JSON，**没有任何签名把自报 peer_id 绑定到发送者**。`mergeEntries` 接受任意条目（peer_id ≤128 字符、SeenAt ∈ [now−10min, now+2min]、fabric IPv4 在 100.64/10 内即可）；只有 account_id 需要绑定自报 peer_id 的有效 DeviceCert。合并规则 `e.SeenAt > prev.SeenAt` 允许攻击者用 +2min 的未来 SeenAt **覆写真实 peer 的 FabricIPv4/LANAddr**；随后 `pickTargets` fanout 会拨向攻击者指定的地址（黑洞/引流）。新 peer 触发 `onNewPeer` → 节点回拨攻击者公布的 fabric IP:8810 并发送**完整 buildFrame**（自身 peer_id + fabric IP + account_id + 设备证书 + 每一个已知 peer 条目）——攻击者由此收到受害者的完整 roster 与身份。
- **影响**：在线状态/元数据污染（假成员进入 `/api/status` 与 IM 公共群成员集）、roster+身份经回拨泄露、gossip 引流。无权限提升（公共群仅展示/gossip 目标语义）。
- **验证**：PoC `poc/localapi-audit/roster_poc_test.go`（LAN 路径端到端执行；fabric TCP 路径代码追踪 + 空闲连接探针确认 handler 活跃）。
- **修补提示**：见报告 II §2.2。

#### SALP-M6 [Medium] 未认证本地 GET 面 —— 身份+地址+拓扑的广度暴露
- **位置**：`pkg/node/auth.go:263-267`（readonly 免认证直通）、`:181-193`（methodScope readonly 清单）、`pkg/node/node.go:641-720`、`pkg/node/account.go:138-175`。
- **攻击者模型**：同机任意进程；多用户 Unix 主机上**任意其他用户**（`secure()` 只查回环性，无 SO_PEERCRED/UID 检查）。
- **机理**：以下端点无凭证即可读：`/api/status`（peer_id、account_id、device_name=**主机名默认值**、公共群成员 ID、每个 peer 的 fabric IPv4+**LAN 地址**+account_id+在线状态、listen_addr、fabric_ipv4、api_port、网络名、owner 标志、mode、uptime、版本）、`/api/account`（**追加** display_name、账户/设备公钥、完整设备证书、撤销记录含自由文本 reason）、`/api/netgrade`（GUA IPv6 地址、实测上行、AC/计费标志、NAT 锥形、IPv6 可打洞性；且每次请求触发探测并改写 `d.netProf`——SALP-L2）、`/api/traffic`、`/api/plugins`、各索引端点、`/api/update`（本地路径——SALP-L3）、`/api/chunks/<hash>`。无 CORS 头（浏览器页面读不到 body，但本机进程全读）。
- **影响**：多用户主机上的跨用户身份/地址读取；单用户桌面实际影响有限（同用户进程本可读 0600 文件）。
- **验证**：PoC `poc/localapi-audit/routes_poc_test.go`（TestUnauthenticatedReadonlyLeak + TestRouteScopeEnumeration，执行通过）。
- **修补提示**：见报告 II §2.3。

#### SALP-M7 [Medium] Join relay 明文旁路 + 开放转发 + oracle（地址泄露与身份泄露双重）
- **位置**：`pkg/identity/join_relay.go:29-40`（`JoinRelayRequest`：Token/ServiceURL 明文与"不透明" Payload 并列）、`:100-131`（HandleStream 仅验证非空 + hop 窗口；`resp.Error = err.Error()`）、`:135-196`（forward：生产默认 `AllowTarget == nil`）、`pkg/node/node.go:369-371`（生产注册）、`pkg/netauth/enroll.go:582-712`（槽位按设备密钥绑定，MaxUses 默认 1）。
- **机理**：(1) 每个中继成员明文看到 **bearer Token + ServiceURL** + invite_id/nonce/network_id + 载荷大小与时间。(2) ServiceURL 不与邀请绑定，生产无 AllowTarget → 任意成员可让中继 POST 到**任意公共 http/https host:port**（私网/回环/链路本地被 egress 策略阻挡——已验证）；中继成为面向公共互联网的开放转发器。(3) 原始上游错误串回传调用方 → 经成员出口对任意公共主机名/端口的 **DNS/连接 oracle**。(4) hop limit 装饰性：[1,4] 内接受、递减、从不约束（中继总是单跳直达）。(5) nonce 从不存储 → 相同帧可自由重放（服务侧按设备绑定幂等限制了损害）。(6) **槽位抢注**：注册服务按设备密钥绑定槽位而非按邀请持有者身份——学到 token 的中继成员可先用自己的设备密钥消耗默认单次槽位，真正加入者永久得到 `invite_exhausted`（PoC3）。(7) 加入服务看到的是**中继的**出口 IP 而非加入者的；恶意成员可把 ServiceURL 指向自己的收集器，收到 Token + 密封载荷。
- **验证**：PoC `poc/identityaudit/poc2/main.go`、`poc3/main.go`（执行通过）。
- **修补提示**：见报告 II §2.4。

#### SALP-I4 [Info] 设计内地址暴露确认
- 公共 fabric（EasyTier P2P 端点交换）向**全体网格成员**与所连公共中继暴露节点公网 IP:port——SECURITY.md 已文档化（"这些改动并不隐藏底层 IP"）。
- fallback 镜像（GitHub/Cloudflare/GitLab Pages）在 P2P 隔离或手动触发时看到节点 IP 与抓取时间（`pkg/updater/fallback.go` CheckAndRecover；P2P 健康时零外部请求——已验证）。
- Socks5：目标看到**代理的**出口 IP 而非客户端的；客户端查询的域名泄露给代理运营方的上游 DNS（设计）；`plugins/socks5/socks5.go` + `pkg/transport/egress/policy.go`（Resolve：全部解析答案必须公共、混答拒绝、数字 IP 钉住 → 无 DNS rebinding TOCTOU、单标签拒绝）。
- EasyTier `Hostname` = `randomSecret()[:16]`（32 字节 crypto/rand 截断）——**机器主机名不进入 overlay**（好；`pkg/node/node.go:354-366`）。
- 邀请码携带所有者 fabric IP/port/peerID 与 INV3 bootstrap_peers（≤8，显式非通配 host:port）给邀请持有者——连接所必需，但属于"发给潜在加入者的地址清单"。
- 私有网络错误只回传稳定类别码（`privateFailure`，`pkg/node/onboarding.go:495-520`）——overlay 错误不泄露本地端点（好）。

### 4.2 身份泄露（用户关注点 2）

#### SALP-H3 [High] 群聊无逐发送者认证 —— epoch key 是 bearer token，发送者是可伪造声明
- **位置**：`plugins/im/group_crypto.go:14-50`（`SealGroupPayload/OpenGroupPayload`，AAD 仅 `GRPMSG3:<groupID>:<epoch>`）、`plugins/im/service.go:520-545`（`OpenGroupMessage` 无 Members 检查，`Sender` 按声明记录）、`:656-668`（`handleFrame` "group_msg"：`frame.From` 自由声明）、`plugins/im/mls.go:442-470`（MLS `Seal/OpenApplication` **确实**用 AAD `MLSAPP1:<group>:<epoch>:<sender>` 绑定发送者并检查成员身份——但 MLS 是死代码：仅 `noise_mls_test.go` 调用；`GroupState.MLS` 在生产路径从不被读）。
- **攻击者模型**：任意群成员（或任何持有 epoch key 的人，**包括前成员——不存在移除路径**，见 SALP-L16）在 `/salp/official/group/1.0` 上发帖；帧级 `From` 未绑定 overlay peer ID，因为内置管道桥（`net.Pipe`）丢弃了传输层已认证身份。
- **机理**：群密文 = 共享 epoch key 下的 AES-GCM，AAD 只绑定 groupID+epoch。**没有任何密码学手段把消息绑定到发送者**：`SealGroupMessage(groupID, sender, text)` 把 sender 当自由字符串；`OpenGroupMessage` 从不检查 `sender ∈ g.Members`；记录的 `GroupMessage.Sender` 就是帧声明的内容。任何持钥者可以以"owner"、任意成员、甚至非成员身份发帖。
- **影响**：群聊完整性 = "知道 epoch key"——发送者身份（IM 信任模型的核心）可伪造；规格承诺的"MLS/签名邀请授权"只兑现一半（邀请签名了，MLS 未接线）。另外**不存在移除路径**（Members 只增），epoch key 除新邀请外永不轮换。
- **验证**：PoC `poc/blind_mailbox_im/group_offline_test.go`（TestGroupEpochKeyHijackByNonOwner：以 `From:"owner-spoofed"` 发帖、以 `"not-a-member"` 开信，执行通过）。
- **修补提示**：见报告 II §1.2。

#### SALP-M8 [Medium] 账户设备撤销只写不读
- **位置**：`pkg/identity/account.go:381-448`（`RevokeDevice`/`VerifyDeviceRevocation`）、`pkg/node/account.go:392-421`（存储+展示）、`:138-175`（statusSummary 展示）、`pkg/node/public_group_sync.go:120-127`（`verifiedAccountID` 只查 `VerifyDeviceCert`）、`pkg/node/account.go:354-390`（bind 重新接受被撤证书）；grep：`VerifyDeviceRevocation` **零非测试调用方**。
- **机理**：`RevokeDevice` 产生签名 `DeviceRevocation` 并持久化/展示，但：无任何执行路径（`VerifyDeviceCert` 无撤销输入）；撤销不进任何 gossip 帧（`publicPeerEntry`/`publicGroupFrame`/`publicLANBeacon` 无撤销字段）→ 永不离开签发设备；被撤设备可重新 bind 其证书（只重查证书有效性+peer-id 匹配）。撤销实际效力只到证书自身到期——默认 365 天，`valid_days` 上限 **3650 天**（`pkg/node/account.go:332-335`）。另有潜在 hazards：`nextSeq` 按设备持久化而非按账户——一个账户根多设备签发时相同 Seq 表示不同事件。
- **对比**：私有网络 CRL 路径**确实**在传输层执行（`checkAdmission` → `IsRevokedPeer`）——账户层没有等价物。
- **验证**：PoC `poc/identityaudit/poc4/main.go`（被撤证书在签发时、+300 天、重新 bind 时均通过验证，执行通过）。
- **修补提示**：见报告 II §2.1。

#### SALP-M9 [Medium] 注册服务撤销 fail-open
- **位置**：`pkg/netauth/verify.go:423-487`（`VerifyEnrollmentServiceGrant`：仅 `if rev.Status == RevocationStatusSynced && rev.List != nil` 才查 `RevokedDevicePubs`）、`pkg/netauth/enroll.go:566-580`（无清单 → Unknown；清单过期 → Stale）、`:643-657`（HandleJoin 对 nil error 放行）；对比 `pkg/netauth/verify.go:322-345`（`VerifyNetworkAdmin` 第 6 步对同样状态 fail-closed）。
- **机理**：`NewEnrollService` 不要求撤销清单 → 默认部署 `Status=Unknown` → 撤销检查整体跳过。根密钥事后签发"撤销服务密钥"清单但服务未同步（或清单过期 → Stale）时，检查再次跳过 → 被撤服务无限期签发 30 天成员证书（实际受 grant TTL ≤7 天约束，若根停止续授）。管理员路径 fail-closed、成员签发路径 fail-open——不对称且未文档化。
- **验证**：PoC `poc/identityaudit/poc6/main.go`（含被撤服务密钥的 stale 清单 → HandleJoin 200；同清单 fresh → 403 `service_revoked`，执行通过）。
- **修补提示**：见报告 II §2.1。

#### SALP-L5 [Low] 空 peer_id 证书 + 错长 root 静默跳过锚定
- **位置**：`pkg/identity/verify.go:65-67`（`if cert.PeerID != "" && ...` —— 空值绕过绑定检查）、`:108`（`claims.PeerID == ""` 传播）、`:73-76`（`len(rootPub) == 32 &&` 守卫——nil/短 root ⇒ 无 issuer 检查）；下游：`pkg/updater/community.go:164`、`pkg/pluginhost/corehost.go:106-134`、`pkg/identity/trust.go:118-137`。
- **机理**：规格规则 5 要求 `peer_id` 等于派生值，代码在 `peer_id == ""` 时跳过 → 此类证书通过验证且 `claims.PeerID == ""`。`IsRevokedPeer("", pub)` 只查两种 base64 形式 → **按 peer ID 撤销**的发布者/peer 逃过所有以 `claims.PeerID` 为键的消费者（TLS 准入路径安全：`checkAdmission` 从公钥重新派生）。`VerifyAdmissionCert(cert, nil, now)`（或任何长度≠32 的 rootPub）接受**任意** issuer 密钥——锚定被静默禁用而非拒绝。相关时间窗不一致：`VerifyAdmissionCert` 允许 issued_at 未来 5min，但 `checkAdmission` 额外要求 `now >= claims.IssuedAt` 严格成立——略快时钟签发的证书验证通过但 overlay 启动失败（fail-safe 方向）。
- **验证**：PoC `poc/identityaudit/poc1/main.go`（执行通过）。
- **修补提示**：见报告 II §3.1。

#### SALP-L7 [Low] 账户恢复静默替换 + 跨账户 bind 分裂报告
- **位置**：`pkg/node/account.go:258-309`（`handleAccountRecover` 无 `d.account.account != nil` 守卫，对比 `handleAccountCreate:213-216` 的 409）、`:354-390`（bind 只查证书有效性+peer-id）、`pkg/node/node.go:641-720`（handleStatus 用 `identityHint()` → `deviceCert.AccountID`）。
- **机理**：对已持有账户的设备用**不同**恢复码再次 recover → 无确认/409 直接覆写 `account.sealed`，旧账户种子孤立，设备证书在新根下重签。bind 另一账户根的证书也成功 → 此后 `/api/status` 报告证书的 AccountID 而 `/api/account` 报告本地账户 ID——一台设备两个账户身份，无调和。
- **验证**：PoC `poc/identityaudit/poc5/main.go`（执行通过）。
- **修补提示**：见报告 II §3.1。

#### SALP-L9 [Low] 身份层邀请解析无签名
- **位置**：`pkg/identity/invite.go:66-99`（`ParseInviteCode`：仅结构+过期检查——无根签名、无 token 哈希；接受 padded base64）、`:41-61`（INV4 省略 ReleaseFP/MinReleaseSeq）、`pkg/netauth/types.go:308-329` + `verify.go:546-616`（**另一种** INV3 方言：根签名 `JoinInvite` over `TokenHash`）、`pkg/node/node.go:966-981`（生产：仅 dry-run 预览；非 dry 的 INV3/INV4 → 501）。
- **机理**：身份层 `ParseInviteCode` 把 `service_url`/`bootstrap_peers`/`expires_at`/`token` 当无签名 JSON 信任：攻击者可延长过期、重指服务 URL、替换 bootstrap 端点而无任何密码学信号。netauth 方言**是**根签名的（over TokenHash，token 经哈希绑定），但两种格式仅靠验证失败区分。INV4 丢弃 release 锚。当前仓库内影响有限（生产加入路径仅 dry-run），但任何仅信任 `ParseInviteCode` 输出的消费者都在信任可被篡改的字段。
- **修补提示**：见报告 II §3.1。

#### SALP-L10 [Low] Voice 帧签名从不验证
- **位置**：`plugins/voice/voice.go:110-124`（`CanonicalFrameBytes` 定义后**零调用方**）、`plugins/voice/service.go:117-168`（`IngestFrame` 信任 `frame.SenderPub/SenderName/Timestamp`；无 seq 单调/去重）、`pkg/node/builtin_official_plugins.go:29-31`（内置 keyResolver 恒返回 `(nil,false)`）。
- **机理**：`IngestFrame` 用共享房间密钥解密但从不检查 SigB64；AEAD AAD 由**声明的** SenderPub/Timestamp 计算 → 伪造者自洽，任何持钥者可以任何人身份发帖（PoC：空 SigB64 + 受害者公钥+名字 → 摄入成功）。相同帧可自由重放（无 seq 去重；latestSeq 只升）。另外出厂构建中 resolver 恒 false → **每个协议帧**都报 "room key unavailable"——voice 协议对帧是死代码，只有 HTTP 房间管理（join/leave/mute/rooms）工作。
- **验证**：PoC `poc/ledger-storage-slice/poc_test.go`（TestVoiceForgedSenderAndReplay，执行通过）。
- **修补提示**：见报告 II §2.8。

#### SALP-I5 [Info] 官方插件 sender key 跨节点关联
- **位置**：`pkg/pluginhost/corehost.go:196-215`（`MailboxPut` 强制 `env.SenderPubKey = h.PublisherPub`）。
- **机理**：插件经信箱发出的信封 sender = **插件发布者公钥**（非调用方提供——好）。但对官方插件，这意味着所有运行同一官方插件的节点共用同一 sender 公钥 → 信箱中继/观察者可将不同节点的信封关联到"同一插件身份"。加上 recipient_pubkey 对中继可见（文档化），构成"谁给哪个插件身份发信"的流量关联面。社区插件经 `SelfIdentity` 获得 HKDF scoped 假名（`salp-scope-v1:<pubkeyhex>:<pluginID>` → ed25519 seed——无 scope 混合缺陷，已验证），但 mux 连接层仍使用节点身份（远端看到节点 peerID 而非 scoped 身份）。
- **修补提示**：见报告 II §2.6。

### 4.3 恶意刷贡献值（用户关注点 3）

#### SALP-H4 [High] 签名转账无去重 + 每节点账本无结算
- **位置**：`plugins/ledger/service.go:82-97`（`applySignedTransfer`：仅金额范围 + ±600s skew + 发送者 Ed25519 签名；**无 TransferID 去重存储**——kv:rw 在 manifest 中声明但 Service 从不持久化任何东西）、`plugins/ledger/ledger.go:59-77`（Transfer）、`plugins/ledger/plugin.go:17`。
- **攻击者模型**：恶意接收者/中继/发送者本人——任何能把签名 `ContributionTransfer` 帧投递到任意节点账本服务的人（内置协议对**任何准入 peer** 开放，`manager.go:249` builtinProtocolHandler 是无 ACL 的裸字节管道）。
- **机理**：
  1. ±1200s 有效期内同一签名帧可重放 N 次，每次重放都执行 `Transfer(From,To,amount)`；唯一约束是**该账本上**发送者余额（PoC：3 次重放给接收者入账 3×；第 4 次 "have 0 need 500000" 失败）。
  2. 账本按节点独立、无全局结算：同一签名投递到 N 个节点的账本 → 在全部 N 个独立入账。一份签名全网铸造 2×500000（PoC 实测）。
  3. 提交者传输层身份**不绑定** `FromPub`——任何 peer 可中继/复制/重提捕获的签名帧（签名证明来源，不证明投递）。
  4. 无每对端/每日转账上限（PoC：连续 20 笔最大额转账全部接受）。
- **影响**：贡献值系统性放大（一份签名支付的重复/多重计数）；各节点总和与签名现实发散；"余额"是按账本的 fiction——发送者在一个账本被榨干而在另一个账本依然富有。
- **验证**：PoC `poc/ledger-storage-slice/poc_test.go`（TestReplaySameTransferNCredited、TestSameTransferCreditedOnTwoNodes、TestNoPerPeerRateCap，执行通过）。
- **修补提示**：见报告 II §1.3。

#### SALP-M1 [Medium] 计费整体休眠 —— 消费侧不存在
- **位置**：`pkg/routing/router.go:227`（`CheckQuotas` —— 唯一 hook 调用者；全仓库仅 router_test.go 与 ledger_test.go 调用）、`pkg/node/node.go:297-298`（注册 shaper+ledger hooks，从不触发）、`pkg/routing/shaper.go:101`（`RecordForegroundEgress` 无生产调用方）、各中继路径直接写流（`pkg/mailbox/rpc.go:111`、`pkg/gateway/http_gateway.go:169+383`、`pkg/transport/ipv6/bridge.go:48`、`pkg/identity/join_relay.go:88`）。
- **机理**：(1) 账本 `Allow` 从不触发 → 流从不从余额扣费；(2) `IdleUploadShaper.Allow`/`AcquireRelayQuota` 从不触发 → 中继比率上限（默认 4MiB/s × 0.30）从不在任何数据路径执行；(3) `RecordForegroundEgress` 无调用方 → 前景窗口恒 0 → 即使接线 CheckQuotas，前景让行也永不触发；(4) shaper 的 `TotalRelayedBytes` 只进本地 Snapshot/UI，从不进账本。PoC：真实 `ipv6.ServeDualStackBridge` handler 过真实 mux，400KiB 岛屿→桥→上游，`TotalRelayedBytes == 0` 且 hook 调用计数 == 0，而对照组 `rtr.CheckQuotas(..., 400KiB)` 正确双扣。
- **关联库级缺陷**（潜伏，接线时生效）：`CheckQuotas` fail-closed 但无跨 hook 退款（先扣后拒 → 早扣丢失）；`DefaultRateLimiter` 每个新 peerID 桶**满 burst 起步**、按原始字符串键控（格式变化/peerID 轮换重置上限）、桶 map 无界、`Refund` 无未偿追踪（可退从未记的字节）。
- **影响**：edge_relay 无上限转发第三方字节、零计费零整形；贡献经济的"消费侧"在出厂构建中不存在——**当前无可刷对象**，但接线者必须决定扣谁的 peerID（调用方提供 → 未来 relay 可超报）。
- **修补提示**：见报告 II §1.4。

#### SALP-L12 [Low] Quote/Allow int64 溢出反转计费
- **位置**：`plugins/ledger/ledger.go:84-93`（Quote：`(bytes + bytesPerMiB - 1) / bytesPerMiB` 然后 `price * mib`）、`:110-124`（Allow：`cost == 0` 直通；`balance -= cost`）。
- **机理**：(1) price×mib 溢出恰为 0 → 流动免费（PoC：price 2^62 × 4MiB → cost 0 → 不扣费通过）；(2) bytes 接近 2^63 时 `bytes + MiB - 1` 回绕为负 → 负 mib → price 2^21+1 时 cost 为负 → Allow 的 `balance < cost` 检查平凡通过且 `balance -= cost` **给 peer 入账**（PoC：余额 100 → 8796093022308）；(3) 中段溢出产生垃圾但为正的 cost。Refund 无配对：重新 quote 并入账，无扣费关联 → 可对零扣费退款 2MiB 凭空铸造 2 单位（PoC）。
- **验证**：PoC TestQuoteOverflowInvertsCharge（执行通过）。Transfer 本身安全（金额 ≤500000、单锁 check-before-mutate、from==to 空操作）。
- **修补提示**：见报告 II §1.3。

#### SALP-L13 [Low] Ack 不绑定转账时间戳、无新鲜度检查
- **位置**：`plugins/ledger/transfer.go:29-37`（`ContributionTransferAck`）、`:60-70`（`CanonicalAckBytes` 签 TransferID/From/To/Amount + ack 自身 Timestamp，**不含转账的 Timestamp**）、`:113-123`（`Ack.Verify` 无 skew/时间戳检查）。
- **机理**：ack 不含转账时间戳 → 无法证明转账发生于何时；同 ID/金额但不同时间戳的两笔转账 admit 完全相同的 ack 载荷。`Ack.Verify` 不做任何时间戳验证 → 十年前签的 ack 今天仍验证（PoC）。接收者签 ack 时可任意回填/前填时间。另外 `ContributionTransferAck` 的构造/消费在生产路径**完全缺席**（ack 机制休眠）。
- **验证**：PoC TestAckReplayForeverValid（执行通过）。
- **修补提示**：见报告 II §1.3。

#### SALP-L14 [Low] 线协议比 Verify() 宽松；Version 未签名
- **位置**：`plugins/ledger/transfer.go:46-58`（`CanonicalTransferBytes` 省略 Version）、`:100-111`（Verify：Version==1、非空 ID、From≠To）、`plugins/ledger/service.go:82-97`（applySignedTransfer 只查金额/skew/签名）。
- **机理**：`applySignedTransfer`（唯一生产验证路径——`Verify()` 全仓库零非测试调用方）接受 Version=2（PoC）与 A→A 自转（ok:true 空操作，PoC），容忍空 TransferID；Version 被排除在签名载荷外 → 可在不破坏签名的情况下变更。
- **验证**：PoC TestWirePathMoreLenientThanVerify（执行通过）。
- **修补提示**：见报告 II §1.3。

#### SALP-L15/L16/L17 [Low] 信箱侧贡献/配额经济缺陷
- **L15** `mailbox_seed` 熵完全用户输入（仓库无生成器；`plugins/im/offline.go:29-32,82-95` 只验证 len==32+唯一性+密钥有效性——全零或口令派生种子被接受）；弱种子 → 槽位（HMAC-SHA256(seed, "salp-offline-slot-v1:<recipient-pub>:<day>")）可被离线字典攻击推导，第三方获得槽位级可见性与填充权（密文仍盲——ML-KEM-768+X25519 密封盒、发送者 Ed25519 盒内认证、跨槽重放拒绝已验证）。
- **L16** 建群 Seq=1 与首张邀请 Seq=1 碰撞（"replayed group invite" 拒绝——PoC  Initially 在此失败）；被邀请者 TargetPub 永不插入 Members；Members 只增、无移除 API、epoch key 仅在新邀请时轮换。
- **L17** `SyncOfflineInbox` 完全串行：最多 contacts(≤128) × days(2) × replicas(≤3) = 768 次顺序 `store.Pull` RPC（每次新开 mux 流、8s 超时）置于 25s 周期预算内；一个慢/恶意中继烧完预算 → 后续联系人被饿死（round-robin `o.next` 只重排不并行）。
- **验证**：poc/blind_mailbox_im（slot_store_test.go、group_offline_test.go 等，8/8 通过）。
- **修补提示**：见报告 II §2.6。

#### SALP-M11 [Medium] 信箱配额：单发送者耗尽 + 过期信封永久占额
- **位置**：`pkg/mailbox/store.go:216-234`（`DeleteExpired` —— **零生产调用方**）、`:100-131`（计数）、`:161-196`（Pull 跳过但从不删除过期）、`:133-160`（无逐发送者限制、无密文大小上限）；ack 路径：`AckEnvelope` 仅 mailbox_test.go 调用（无 ack host function、无 Ack RPC）。
- **机理**：过期信封被 pull 跳过但**永久**计入 `counts[recipient]` 与 `len(envs)` → 配额（maxPerRecipient=1024、maxTotal=100000）被死条目填满，诚实发送者的 put 开始失败。唯一补救 `DeleteExpired` 无调用方。单一身份可耗尽受害者整个配额（PoC TestSingleSenderFillsVictimQuota）。blind store 密文无大小上限（slot store 固定桶，安全）。
- **验证**：PoC TestExpiredEnvelopesLeakQuotaForever（1024 短命信封过期 → pull 返回 0 → 新 put 失败 "recipient capacity reached"；DeleteExpired 回收恰好 1024 → put 成功，执行通过）。
- **修补提示**：见报告 II §2.6。

#### SALP-M13 [Medium] 信箱幂等语义缺陷（静默丢信/TTL 冻结/ID 抢注）
- **位置**：`pkg/mailbox/store.go:133-160`（同 ID 分支：仅当 Ciphertext 与 ProtocolID 相同返回 nil——RecipientPubKey/SenderPubKey/ExpireAt **不比较**；密文不同 → "envelope id collision" 拒绝）、`:250-258`（`IDForCiphertext` 绑定 recipient+ciphertext 但不绑定 protocol/expiry）。
- **机理**：(a) 已知 ID + 相同密文/协议但不同收件人 → 返回成功、什么都不存 → 第二收件人**静默丢信**；(b) 同 ID 新 expire_at → 成功但过期**不更新**（插件延长 TTL 被静默忽略）；(c) 先到先得：攻击者用自己的密文预注册可预测 ID → 诚实发送者后续 put 失败 "envelope id collision" —— ID 空间拒绝服务。
- **验证**：PoC TestIdempotentPutIgnoresRecipientAndExpiry（执行通过）。
- **修补提示**：见报告 II §2.6。

#### SALP-M12 [Medium] Slot RPC 授权仅限"知道 slot ID"
- **位置**：`pkg/mailbox/rpc.go:106-150`（handler 仅 `stream.PeerID() != ""` + 协议匹配——无逐槽授权、put 无发送者/收件人绑定、pull 无收件人过滤）、`pkg/mailbox/slots.go:120-175`（Put：仅格式验证；128/槽、8192 总；过期仅在目标槽内或全局溢出时驱逐）、`:176-208`（Pull：槽即唯一作用域）、`:209-228`（Ack：token 门控——恶意中继不能提前 ack，因为 token 密封在密文内，好）。
- **机理**：知道槽 ID 的任何人（两个联系人、中继、或猜中信箱种子的人——SALP-L15）可向任意槽 put 格式良好信封并 pull 任意槽的全部内容（密文+ack-token 哈希+计数）。不可被非 token 持有者 ack 的垃圾信封占据 128 条目预算至粗过期（≤7 天），并迫使接收者同步时反复重解密（部分页返回时 cursor 重置）。两个 store 均无逐发送者限速。
- **验证**：PoC TestSlotStoreStrangerCanPutAndPull（陌生人向受害者槽 put 127 信封、pull 全部 128（含接收者的）、ack 真实信封失败（token 错误）、ack 自己的垃圾、容量 128 生效，执行通过）。"≥1 副本成功即投递"的容错（offline.go:203-217）缓解单副本填充但不缓解全部配置副本的系统性填充。
- **修补提示**：见报告 II §2.6。

#### SALP-I6 [Info] 舍入与碎片化
- Quote 向上取整（部分 MiB 进位）偏向收款方；碎片化小流严格贵于单笔大流（PoC 量化）。本地 admin credit 端点（`/api/desktop/ledger/api/credit`）正额无上限（受信 admin，设计）。SetCost 生产零调用方 → 所有流价格默认 0。

### 4.4 插件攻击（用户关注点 4）

#### SALP-H1 [High] WASM 引擎超时不生效 + 单插件可冻结整个引擎
- **位置**：`pkg/pluginhost/wasm/engine.go:52-70`（`NewEngine`：`wazero.NewRuntimeConfig().WithMemoryLimitPages(...)` —— **无 `WithCloseOnContextDone(true)`**）、`pkg/pluginhost/wasm/site_hostfuncs.go:190`（`DispatchHTTP` 用 `context.WithTimeout(ctx, e.cfg.Timeout)` 包裹 `handler.Call`，但无 ensureTermination 时该超时对纯 guest 循环无效）、`pkg/pluginhost/wasm/engine.go:104-140`（`Instantiate` 全程持有 `e.mu` 包括 `InstantiateModule`）。
- **根因**（metacubex/wazero v1.11.0 fork 源码验证）：fork 的 `CloseModuleOnCanceledOrTimeout` 机制（interpreter.go:624、wazevo/call_engine.go:273）只在 `ensureTermination` 为真时安装周期性 ctx 检查；而 `ensureTermination` 由 `RuntimeConfig.WithCloseOnContextDone(true)` 开启（config.go:149-170 文档明确："disabled by default... forces the interpreter and compiler runtimes to insert the periodical checks"）。Salp 共享引擎未开启它。
- **攻击者模型**：恶意/有缺陷的社区 WASM 插件。
- **机理与影响**：
  1. **guest 死循环不可中断**：`DispatchHTTP` 的 5s（默认）超时与调用方 deadline 都不打断纯 guest 循环 → 请求 goroutine 永久占住（http.Server 无每请求超时）。PoC：300ms deadline 下 DispatchHTTP 2s 后仍阻塞（对照：同模块在 interpreter+WithCloseOnContextDone 运行时被即时中断——`InvokeJSON` 路径正确，因其使用 `NewRuntimeConfigInterpreter().WithCloseOnContextDone(true)`）。
  2. **start 循环冻结整个引擎**：`Instantiate` 持有 `e.mu` 跨越 `InstantiateModule`；无限 start 函数 → 锁永久持有 → `Close`、其他插件的 `Instantiate`、所有插件的 `DispatchHTTP`（模块查找也要 e.mu）全部阻塞。**一个恶意插件冻结整个 WASM 子系统**。PoC：start 循环 500ms 后 Close 阻塞 >1.5s。
  3. **shutdown wedge**：引擎 Close 在插件自旋时行为取决于模块关闭路径（PoC 中 engine Close 完成，但 A/B 运行时 Close 等待活动调用）——关闭语义不一致，接线后需明确。
- **验证**：PoC `poc/omp_wasmfreeze/engine_test.go`（TestGuestLoopIgnoresContextDeadline + TestInfiniteStartFreezesWholeEngine，spin.wasm/startloop.wasm 为 GOOS=wasip1 构建的真实 Go 模块，执行通过）。**独立复现**：`findings/pluginhost.md` PLUGINHOST-1（poc/pluginhost-slice：cfg.Timeout=300ms 下 DispatchHTTP 3s 仍阻塞；开启 WithCloseOnContextDone 的对照组 0.3s 即中断）。
- **GC STW 全进程冻结（本审计独立实证，2026-12-21）**：泄漏一个 compiler 后端的 guest 自旋后，下一次大分配（在第二个运行时上 `CompileModule`）使**整个 Go 进程停摆**——STW 无法完成，因为自旋 M 在运行 wazevo 机器码且无 safepoint 轮询。A/B 实证：`GOGC=on` → 测试二进制卡在 CompileModule（连它自己的 -timeout 计时器都被冻结，40s 超时 100s 才显形）；`GOGC=off` → 完全相同时序 0.67s 通过。**严重度放大**：共享引擎用 compiler 后端（NewRuntimeConfig 默认），节点持续分配 → 单个恶意插件可在下一个 GC 周期冻结**整个节点进程**（不止插件 goroutine）。注意 `InvokeJSON` 路径用 interpreter 后端（执行 Go 操作码、有 safepoint、可抢占）——GC 安全；风险集中在共享引擎路径。进程内常设测试无法断言该停摆（停摆会冻结测试自身的计时器），修复后自旋调用在引擎超时处死亡、GC 恢复完成，回归测试即上文超时行为断言（见 poc/omp_wasmfreeze/README.md）。
- **修补提示**：见报告 II §1.1（`WithCloseOnContextDone` 同时封住超时失效与 GC 停摆两个后果）。

#### SALP-H2 [High] Go wasip1 插件生命周期三重故障 —— WASM 子系统端到端不可用
- **位置与机理**（三层叠加，全部 PoC 确认）：
  1. **示例/模板零导出**：`examples/salp-echo-wasm/main.go:22` 与 `examples/salp-site-wasm/main.go:39,48` 使用 `//export` 指令。实测 go1.24.0 / go1.26.0 / go1.27.4（windows/arm64）下 `//export` **不产生任何 wasm 导出**（导出段仅 `_start`+`memory`）；`//go:wasmexport`（go1.24+）正常产生导出。宿主侧 `DispatchHTTP` 查找 `salp_on_http_request`、`InvokeJSON` 查找 `salp_alloc`+entry、内置桥契约 `salp_plugin_handle_stream` —— 全部落空。仓库 CI 从不构建 examples（独立 go.mod + `//go:build wasip1` 标签，`go test ./...` 不触及；regression.sh 仅 gofmt+vet+test）。
  2. **InvokeJSON 清除 `_start`**：`pkg/pluginhost/wasm/agent.go:33` 使用 `wazero.NewModuleConfig().WithStartFunctions()` —— **无参调用清空默认值**（fork config.go:513-516/691：默认 `startFunctions: []string{"_start"}`；"Clearing the default is supported, via WithStartFunctions()"）。于是 `_start` 不运行 → Go 运行时永不初始化 → 任何导出调用 abort 于 `runtime.notInitialized` → `alloc.Call` 报错 → "invalid tool buffer"。**唯一接线的 WASM guest 执行路径对每个真实 Go 插件都失败**。PoC：教科书式 Go wasip1 工具模块（salp_alloc+echo 导出、空 main）→ `InvokeJSON` 失败 "invalid tool buffer"（90ms）。
  3. **proc_exit 即时关闭模块**：Go wasip1 的空 `main()` 返回 → 运行时调用 `proc_exit(0)` → fork 的 `procExitFn` 执行 `mod.CloseWithExitCode`（imports/wasi_snapshot_preview1/proc.go:29-33）→ **模块在实例化完成时即已关闭**。此后：共享引擎（compiler 后端、无 ensureTermination）guest 代码仍会执行（入口不检查关闭态），但每次调用结束后 `FailIfClosed` 返回 ExitError → `DispatchHTTP` 对**成功的** handler 也报 "trap: module closed with exit_code(0)"（PoC：即时返回 0 的 handler → 报错）；`InvokeJSON` 的 `alloc.Call` 同时返回有效指针与错误 → 走错误分支。
- **main 形状实测矩阵**（`poc/omp_agenttool/variants_test.go`，全部执行）：
    | main 形状 | InstantiateModule 结果 | 模块状态 |
    |---|---|---|
    | 空 `main(){}` | 返回 nil（成功） | **已关闭**（proc_exit(0)）——调用会执行，但每次调用都附带幻影 ExitError |
    | `main(){ for{} }` 自旋 | **永久阻塞**（共享引擎中持有 e.mu） | 存活但宿主拿不到句柄 |
    | `main(){ time.Sleep(time.Hour) }` | **永久阻塞**（计时器挂起使死锁检测器不触发，_start 不返回） | 同上 |
    | `select{}` | <100ms 返回 **exit_code(2)** | 死亡（全部 goroutine 睡眠 → 死锁检测器 → wasip1 proc_exit(2)；无后台 poller 保持调度器忙碌） |
    | 反应堆（chan+包级 ticker） | <100ms 返回 **exit_code(2)** | 死亡（ticker 未能阻止 wasip1 上的死锁退出） |
  即：**没有任何 main 形状能让 Go wasip1 模块在实例化后既存活又可被宿主获得句柄**——空 main 存活但"带幻影错误"，阻塞 main 要么冻结实例化（自旋/睡眠）要么直接死亡（select/反应堆）。这是宿主代码与 Go wasip1 生命周期之间未弥合的设计缺口，而非单个笔误。
- **CI 为何全绿**：`pkg/node/agent_test.go:129-141` 的固件是**手工拼装的 60 字节 wasm**（无 start 段、无 main、无 proc_exit、无 WASI 导入）——与真实 Go 产物形状完全不同；`pkg/pluginhost/wasm/example_test.go` 仅 Validate+Instantiate（不查导出、不发起调用）。
- **影响**：规格 04 的 "RUNTIME_WASM_SANDBOX + 受控宿主函数" 在出厂构建中对真实插件**不可用**；当前真实插件攻击面收缩为内置插件（受信 Go）+ agent-tool（但 Go 工具跑不通）。接线修复后，SALP-H1/M2/M3/M4 的潜伏缺陷立即上线。
- **验证**：PoC `poc/omp_agenttool/`（invoke_test.go、ret_test.go、debug_test.go：三层故障逐一复现，执行通过）；`poc/omp_wasmfreeze/`。
- **修补提示**：见报告 II §1.1。

#### SALP-M2 [Medium] salp_verify_peer 恒真
- **位置**：`pkg/pluginhost/manager.go:470-478`（StartPlugin 创建 `NewLocalCoreHost` 后设置 Identity/Mux/MuxProvider/Mailbox/UIRespondFunc —— **从不设置 `host.Trust`**）、`pkg/pluginhost/corehost.go:106-112`（`VerifyPeer`：`if h.Trust == nil { return true, nil }`）、`pkg/pluginhost/wasm/hostfuncs.go:96-113`（`salp_verify_peer` 还以 `cert=nil` 调用 —— 即使 Trust 被设置，证书也传不进来，只剩按 peerID 的撤销查询）。
- **机理**：WASM 插件调用 `salp_verify_peer` 永远得到 "1"（admitted）。插件据此决定信任对端时（如 IM 类插件的握手准入），验证是空操作。
- **验证**：PoC `poc/omp_kvscopecheck/kv_test.go`（TestVerifyPeerNilTrustAlwaysTrue，执行通过）。
- **修补提示**：见报告 II §2.5。

#### SALP-M3 [Medium] KV 配额双重失效
- **位置**：`pkg/pluginhost/capabilities.go:104-125`（`Authorize`：数字 scope 与 `"<pluginID>:<key>"` 字符串不匹配 → 拒绝）、`pkg/pluginhost/corehost.go:51,286-296`（`KVQuotaBytes` 字段存在但**全仓库无人设置**（manager.StartPlugin 不设、engine.Config.KVQuotaBytes 无人消费）→ `if h.KVQuotaBytes > 0` 恒假 → `Guard.Consume` 永不执行）、`pkg/pluginhost/wasm/engine.go:34-35`（默认 1MiB 仅存入 cfg，未传递）。
- **机理**：(1) manifest 声明 `kv:rw` scope "1048576"（文档化的配额形式）→ `checkKV` 的 `Authorize` 对任何键都拒绝 → 插件**完全无法使用 KV**；(2) 即使授予 `*`/`<id>:*` 使 Authorize 通过，字节配额也不执行（Consume 不可达）→ 数字配额纯属装饰。两种失效叠加：配额要么挡住访问、要么不挡用量。
- **验证**：PoC TestNumericKvScopeDenied（数字 scope Authorize 拒绝 + Consume 在同样 scope 下接受——证明语义分裂，执行通过）。
- **修补提示**：见报告 II §2.5。

#### SALP-M4 [Medium] manifest plugin_id/version 路径穿越
- **位置**：`pkg/pluginhost/manager.go:404-417`（`InstallPlugin`：`dest := filepath.Join(m.dir, "artifacts", manifest.GetPluginId()+"-"+manifest.GetVersion())` —— 无字符校验）、`pkg/updater/community.go:120`（CommunityGuard 仅查 plugin_id 非空）、`pkg/node/node.go:1069-1100`（handleCommunityInstall：scoped token 走 `validName` 检查，**admin principal 跳过**）。
- **机理**：恶意社区发布者在 manifest 中设 `plugin_id: "../../escaped"` → 工件（哈希已验证）被写到 `<DataDir>/plugins/artifacts/../../escaped-1.0.0/plugin.wasm` = `<DataDir>/escaped-1.0.0/plugin.wasm` —— **越出 manager 目录**。admin 本地安装路径（`/api/plugins/install`）与 admin 触发的 community install 同样中招。写入内容受哈希约束（不能任意写），但**位置**不受约束；`os.WriteFile` 会截断已存在的同名文件。
- **验证**：PoC `poc/omp_traversal/traversal_test.go`（安装成功、工件落于 manager 目录之外、inside=false，执行通过）。
- **修补提示**：见报告 II §2.5。

#### SALP-M10 [Medium] 群 epoch key 劫持
- **位置**：`plugins/im/service.go:640-690`（`acceptGroupInvite`：签名摘要仅覆盖 `GRPINV:<GroupID>:<Epoch>:<Seq>:<EventID>:<TargetPub>`；既有群分支只查 `Seq > g.Seq` + EventID 未见过——从不检查签名者是否群主、从不交叉核对 `inv.OwnerPub` 与 `g.OwnerID`；`EpochKey` 与 `Name` 在签名摘要之外）。
- **机理**：受害者接受 owner 邀请（Seq=n，K0）→ 攻击者发 Seq=n+1、OwnerPub=攻击者密钥、EpochKey=K_att、用攻击者自己的密钥签名的邀请 → 既有群分支接受（无 owner 检查）并替换 `g.EpochKey` → 攻击者以 K_att 密封/打开一切；真 owner 的后续消息（K0）在受害者节点 GCM open 失败。另外因 EpochKey 不在签名摘要内，**转发**邀请的成员可静默换钥而新成员无法检测；Name 同样未认证。
- **验证**：PoC group_offline_test.go（owner 邀请 Seq=2/K0 接受；攻击者邀请 Seq=3/自钥/K_att 接受；攻击者密封消息可开；owner 密封消息随后失败，执行通过）。
- **修补提示**：见报告 II §2.5。

#### SALP-M14 [Medium] Drive 线协议无认证/无边界
- **位置**：`plugins/drive/service.go:196-224`（handleWire list/get_chunk/put_chunk）、`:100-103`（全局 chunks map）、`:151-160`（相同内容覆写记录）、`:163-175`（DeleteFile 留孤儿 chunk）；`pkg/pluginhost/manager.go:249-282`（内置管道不携带 peer 身份）。
- **机理**：drive 无 Authorize 回调（不同于 socks5/tunnel），且内置运行时看不到 `stream.PeerID()`（net.Pipe）→ 逐 peer 策略结构性不可能。`op=list` 返回**所有组**的 FileRecords（name、group_id、size、sha256、chunk hashes、replica plan、created_at）——文件名（用户识别性元数据）跨组泄露；`op=get_chunk` 按哈希服务任意 chunk（chunk map 全局，组作用域只存在于文件记录上）→ 读到 team-beta 列表的 peer 可取 team-beta 的 chunk；`op=put_chunk` 接受 ≤~3MiB 帧入无界 map（无上限、无驱逐、无计费——CheckQuotas 休眠）；DeleteFile 删记录不删 chunk；fileID=sha256(data) 且 name/group 不入 ID → 相同内容在新组重存会翻转记录的 GroupID。
- **验证**：PoC TestDriveWireLeaksAllGroupsAndUnbounded（list 泄露两组记录；跨组 get_chunk 返回数据；200 个唯一 put_chunk 全部接受；GroupID 翻转到 team-gamma，执行通过）。
- **修补提示**：见报告 II §2.7。

#### SALP-M15 [Medium] CapabilityGuard scope 前缀匹配无段边界（PLUGINHOST-2）
- **位置**：`pkg/pluginhost/capabilities.go:96-113`（`Authorize`：`strings.HasPrefix(scope, "/") && strings.HasPrefix(requested, scope)` —— 纯字符串前缀，无 `/` 段边界）。
- **机理**：scope `/salp/official/im` 授权对 `/salp/official/immutable/1.0`（及任何 `/salp/official/im*`）的 dial/put/pull。社区命名空间内更尖锐：发布者命名空间是 16-hex 前缀，用户授予 scope `/pub/3eb1`（意图一个发布者）同时匹配 `/pub/3eb1<其余12位hex>/...` 下**其他发布者**的协议（前 4 hex 相同即命中）。`EnforceNamespace` 仍约束信任层级，但用户可见的 scope 限制静默宽于其字面。
- **验证**：PoC TestSiblingScopePrefixConfusion（执行通过）。
- **修补提示**：见报告 II §2.5。

#### SALP-M16 [Medium] disable ≠ stop（PLUGINHOST-3）
- **位置**：`pkg/pluginhost/manager.go:620-633`（EnablePlugin(false) 只翻转 `rec.Enabled`、删除 started 标记、持久化——不注销协议、不关闭运行时）、`:455-517`（StartPlugin 仅在入口检查 Enabled）、`pkg/transport/mux.go:290-307`（RegisterProtocol 拒绝重复）。
- **机理**：禁用后内置协议 handler 仍注册在 mux、WASM 模块仍实例化——入站流继续被桥接、宿主调用继续通过守卫（守卫从不查 Enabled）。PoC：被禁用的内置插件仍接受并服务了一条入站流。反向：WASM 插件 enable→disable→enable→start 报 "already instantiated"（engine.modules 仍持有），除非显式 stop 介入。
- **影响**："禁用"不是停止——可疑插件在操作员禁用后继续接收与行动；enable/disable 循环卡死 WASM 插件。
- **验证**：PoC TestDisabledPluginStillServesInbound（执行通过）。
- **修补提示**：见报告 II §2.5。

#### SALP-M17 [Medium] MailboxPull 全局密钥 vs SelfIdentity scoped 假名错位（PLUGINHOST-4）
- **位置**：`pkg/pluginhost/corehost.go:246-268`（MailboxPull：`h.Identity.PublicKey()` → 全局收件人）、`:85-104`（SelfIdentity：社区插件 → `ScopedPublicKey("plugin:<pubkey-hex>:<pluginID>")`）、`pkg/mailbox/store.go:163-198`（inbox 按 {protocolID, recipientPub} 键控）。
- **机理**：社区插件被告知（经 `salp_self_identity`）它是 scoped 假名 P；发送者把信封寄给 P → 存入 inbox {proto, P}；而 `MailboxPull` 查询 inbox {proto, 全局} → **寄给 P 的信永远拉不到**。同时全局 inbox 中每个信封的 JSON 都携带 `RecipientPubKey = 全局公钥` → 社区插件**可以**从中恢复节点全局公钥（违背 scoped 身份承诺）。同一节点上声明相同 protocol ID 的所有插件共享全局 inbox（同发布者两个插件互见信封）。
- **验证**：PoC TestMailboxPullUsesGlobalNotScopedIdentity（拉回 [e-global] 而广告身份是 scoped 键；e-scoped 缺失，执行通过）。
- **修补提示**：见报告 II §2.5。

#### SALP-M18 [Medium] 运行时授权不持久化——重启复活安装期授权集（PLUGINHOST-7）
- **位置**：`pkg/node/node.go:866-889`（handlePluginGrant → 只调 `d.manager.Guard().Grant`——记录不更新、不持久化）、`pkg/pluginhost/manager.go:139-147`（loadRecords 重新授予 `rec.GetGrantedCapabilities()`）、`:355-372+425-447`（GrantedCapabilities 只在 install/register 时写入）。
- **机理**：`Guard().Grant` 只改内存守卫；`PluginRecord.GrantedCapabilities` 保留安装期集合并被 persistLocked/loadRecords 往返。重启后安装期集合逐字复活：运行期收窄丢失（更宽的授权回来——fail-open 方向，安全相关），运行期加宽也丢失。PoC：安装时 `net:dial *`、运行期收窄到 `/pub/abc/`、重启 → 守卫再次持有 `net:dial *`。另外 handlePluginGrant 接受未安装插件 ID 的授权、不校验 scope 语法。
- **验证**：PoC TestRuntimeGrantNotPersistedResurrectsInstallGrants（执行通过）。
- **修补提示**：见报告 II §2.1。

#### SALP-M19 [Medium] 入站撤销 gossip 从不 purge 运行中插件（PLUGINHOST-8）
- **位置**：`pkg/node/node.go:372-380`（gossip 协议 handler → `official.HandleGossipStream` / `revocations.HandleGossipStream`——无 manager 钩子）、`pkg/updater/official_store.go:135-157` + `revocation.go:130-155`（Apply/Add 只改信任库）、`pkg/node/node.go:533-563`（startSyncLoop：`PurgeRevoked` 只在**出站** SyncWithPeer 后；`len(cfg.SyncPeers)==0` 时循环直接返回）、`:1193,1222`（手动 API 路径有 purge）。
- **机理**：规格 05 承诺撤销落地时"在线节点停止插件、关闭流、移除索引条目"。入站流只把哈希/公钥复制进信任库，无人调 `Manager.PurgeRevoked` → 运行中插件继续运行、流保持打开、社区索引条目继续列出，直到：(a) 下一次出站同步（需要配置 SyncPeers，默认 30s）、(b) 操作员打本地 API、(c) 重启（StartPlugin 时 CheckRevocation）。**无 SyncPeers 的纯入站 gossip 拓扑中，被撤插件永不停止**。信任库撤销确实阻止新安装（已验证），但"停止现有"语义缺失。
- **验证**：接线级追踪（PurgeRevoked 调用点枚举：node.go:554,557,1193,1222——gossip handler 中无）。
- **修补提示**：见报告 II §3.2。

#### SALP-L28…L35 [Low] 分发/宿主边界缺陷束（PLUGINHOST-9…16）
- **L28 seq=0 防降级洞**（`official_store.go:70-77`：回滚检查要求 `e.seq!=0 && s.seq!=0`；floor 更新同样门控；`index.go:80-122` VerifyOfficialIndex 不要求 Sequence≠0，时间戳窗是唯一新鲜度检查）→ floor=0 的新节点接受任意序列的旧索引；floor=5 时根签名的 seq=0 索引仍被接受并覆写 Current()（5→0）且不降 floor——而 Current() 正是节点回传 gossip 与上报的内容。PoC TestSeqZeroIndexDefeatsAntiDowngrade（执行通过）。撤销本身 additive（永不反撤销），损害有界。
- **L29 任意撤销任意哈希**（`revocation.go:64-114`：VerifyPublisherRevocation 只查签名者自己的证书/主体/签名+哈希形状+时间窗；从不查找被引用插件的原发布者）→ 发布者 M 签 {V 的 plugin_id, V 的工件哈希, M 的密钥} → 全网接受、RevokeHash 标记 V 的工件、PurgeRevoked 全网停删 V 的插件；同哈希再发布被 CheckRevocation 拒绝。规格把撤销表述为"发布者自撤"，代码不强制。一把被 compromise 的密钥可全网 grief。
- **L30 CommunityGuard 缺口**（`community.go:110-174`：条目证书只查有效性+subject+IsRevokedPeer，**条目自身 AdmissionCert 的指纹撤销（IsRevokedCert）不查**——只在之后对 manifest 证书查；不要求非空 artifact_sha256；`seenHashes` 全局 first-seen-wins → 任何发布者可预注册平凡哈希、永久阻挡其他发布者发布那些字节）。
- **L31 限速窗口信任自报时间戳**（`community.go:190-207` Add 按墙钟 now 修剪；`:211-231` AcceptLoaded 把重载配额条目放在攻击者选择的 published_at 上、不修剪、无界；Validate 不把 published_at 约束到 now）→ 时钟前跳提前清空 24h 窗口；未来日期的条目占据未来槽位；publishTimes 随发布者生命周期历史增长。nonce/哈希重放状态本身跨重启正确持久化（AcceptLoaded 重注册——index_test.go 验证）。
- **L32 陈旧持久化索引致命**（`index.go:113-121` 时间戳窗拒绝 `ts.Before(now-365d)`；`official_store.go:55-61` Open 用 time.Now() 全量重验持久化索引；`node.go:268-271` open 错误致命）→ 根密钥停止重发索引一年后，节点启动失败直到手动删文件；同一窗口使 >365 天的发布者签名撤销记录对新 peer 不可采纳（既有条目经未验证重载保留）。
- **L33 恢复流暂存孤儿**（`fallback.go:449-460` CheckAndRecover 暂存 `StageDir/salp-core-seq-<seq>.bin`、无 staged.json；`startup.go:105-123` StartupStage 暂存 `salp-core-<seq>-<hash>.bin`+写 staged.json；`apply.go:34-37+82-108` LoadStagedUpdate 派生哈希后缀名并要求 staged.json）→ 恢复 CLI 路径暂存的工件**永远无人应用**；序列相等的不同内容互相覆盖 seq 同名文件（VerifyFallbackBundle 允许 Sequence==localSeq）。
- **L34 IPC 加固缺口**（`runtime_ipc_unix.go:14-28`：默认端点 `/tmp/salp-<name>.sock`、bind 前 os.Remove、**bind 后**才 chmod 0600（短暂世界可连窗口）+ /tmp 攻击者可预建符号链接/目录（DoS/错位）；`runtime_ipc_windows.go:19-27`：user.Current() 解析失败时回退 winio 默认 SD（SYSTEM+Administrators）而非仅当前用户；`runtime_ipc.go`：令牌为调用方提供字符串、常数时间比较、1024 字节上限、5s 截止——机制健全但熵全靠调用方；`manager.go:509-513`：StartPlugin 的 NATIVE_IPC 只查层级、从不 spawn/connect；Serve/Dial 无生产调用方）。
- **L35 UI 响应器**（`node.go:417`、`onboarding.go:370,380`：ConfigureRuntime 生产恒传 nil；`corehost.go:318-333`：UIRespond 以字面 `"*"` scope 检查 ui:mount 后原样转发 requestID——无归属校验；hostfuncs.go:266-283：body 仅受 16MiB 读上限约束）。接线后需 requestID→插件归属映射。
- **修补提示**：见报告 II §3.5。

#### SALP-I10/I11/I12 [Info]（PLUGINHOST-17/18/19）
- **I10** MailboxPut 正面项先行：sender 不可伪造（被覆写为发布者密钥）、协议在 JSON meta 与类型化信封双侧验证、信封 ID 重放幂等/冲突报错正确。残留：RecipientPubKey/EnvelopeID/ExpireAt/**ReplicaPeers**（任意 peer ID 列表，随复制保留——插件控制拓扑元数据，中继/收件人可见）全部调用方可控；官方插件空发布者密钥产生空 SenderPubKey 信封（PutEnvelope 不要求 sender）；store 限条数不限字节（WASM 路径 16MiB 是唯一字节界；IPC/gRPC 路径若接线则无界）。
- **I11** chunk 总预算按 1MiB/块记账（`community.go:127-135`）而 ChunkStore 允许 4MiB/块（`node.go:264`）、Assemble 无独立总上限 → 64 块名义上限实际可达 256MiB 内存组装（4×）。
- **I12** 声明但从不被守卫检查的能力类型：`net:listen`、`quota:hook`、`ui:local_site`、`http:public_site`、`cas:rw`（grep：仅 NetDial/MailboxPut/MailboxPull/KVRW/UIMount 出现在强制路径）。接线站点/CAS 表面时需补真实强制。另：SiteCASHost 生产无实现（gateway_test.go 的 adapter 是仓库内唯一实现 → 所有 salp_cas_*/salp_kv_scan/salp_http_* 宿主函数生产返回 -1）；webapp.Store 无生产调用方；签名静态应用本身经验证健全（域分离 `salp.static-web-app.v1\0`、全 manifest 签名、DisallowUnknownFields）。

#### SALP-L18 [Low] PING2 非 TLS 连接静默降级
- **位置**：`pkg/transport/mtls.go:98-110`（`probeChannel` 对非 TLS 返回 `nil,nil`）、`:193-199`（响应密钥检查以 `len(binding) > 0` 与 `*streamConn` 为守卫）、`:308-314`（请求侧同理）。
- **机理**：无通道绑定时签名消息退化为 `PING2|nonce|signPub|ts`，且**两处签名者↔身份检查均被跳过** → (a) 任意自洽密钥签名的响应被接受（即使流声称不同 peer 身份）；(b) 捕获的 (request, response) 对在 ±120s 窗口内可重放（无会话密钥绑定）。mux 路径始终有 TLS 1.3 → 强制成立；降级只影响直接 `net.Conn` 调用者。当前生产调用者（onboarding PingDropPeer、ServeProbeStream）都经 mux → 潜伏。
- **验证**：PoC `poc/transportaudit/poc_test.go`（TestPing2PlaintextDropsPeerBinding：net.Pipe 明文探针接受不匹配签名者；同构失配过真实 mux TLS 流被拒，A/B 执行通过）。
- **修补提示**：见报告 II §3.3。

#### SALP-L19 [Low] Netgrade 安全降级永不触发
- **位置**：`pkg/transport/netgrade.go:124-131`（OnACPower/IsMeteredLink/MeasuredUpBps 缺省）、`:179-194`（defaultIPv6SocketProbe 种子循环死代码——恒 `punchable=true`）、`:158-166`（提升门）；`pkg/node/node.go:290,729`（生产 GradeOptions 只传 Seeds+AllowEdgeRelay）。
- **机理**：注释承诺"不让电池供电、计费热点、低上行终端背负第三方中继负载"，但生产调用点不注入这些字段 → 降级分支 `!OnACPower || IsMeteredLink || MeasuredUpBps < min` 永假 → 任何有 GUA 的主机（即使电池/计费/慢上行）在 `allow_edge_relay` 下都当选 edge_relay；shaper 基线恒为 4MiB/s。punchable 种子地址族检查为死代码。
- **修补提示**：见报告 II §3.3。

#### SALP-L20/L21 [Low] discovery 包潜伏缺陷（当前无生产消费者）
- **L20**：IPv4 LAN discovery 将 beacon 的 `0.0.0.0:<port>` 原样入库（仅当 ListenAddr 为**空**才回退源地址）→ 默认绑定下所有 peer 坍缩为不可拨号地址；dual-stack v2 已用 `resolveBeaconEndpoint` 修复，v4 路径未修。PoC TestLANDiscoveryZeroAddressBeacon（执行通过）。
- **L21**：`GossipPeers.HandleConn` 信任载荷自报 PeerID（不与任何 TLS 身份绑定——HandleConn 甚至收不到 transport.Stream）、1s 反重放窗口按**自报** ID 键控（轮换假 ID 绕过）、seenMsg 无界（每自报 ID 内存增长）、每个接受帧触发含全量 peer 集（默认 max 256 地址）的回复。
- **修补提示**：见报告 II §3.3。

#### SALP-L22/L23 [Low] 更新器边界缺陷
- **L22**：`ApplyStagedUpdate`（`pkg/updater/apply.go:115-190`）在验证 staged 文件后打开复制，**复制后不再哈希** —— 验证与复制之间的窗口内同用户进程可替换内容（LoadStagedUpdate 与 ApplyStagedUpdate 各自验证一次，但复制后无校验）。StageDir 0700 → 威胁限于同用户。
- **L23**：`handleFallbackRecover`（`pkg/node/node.go:799-830`）接受请求体 `local_sequence` 覆盖真实 CoreSequence 作为防降级下限 → recovery/admin scope 调用者可弱化检查（staged 旧序列二进制；apply 时再验证部分缓解）。
- **相关已验证良好项**：`LoadStagedUpdate` 不信任 JSON 中的 StagedPath（从 stageDir+seq+hash 派生）并重新哈希验证；`ChunkStore.Get` 读时重验哈希；`Put` 按计算哈希存储；fallback 清单 512KiB 上限、HTTPS-only、无 userinfo/fragment；`hasFallbackThreshold` 按**不同根**计数（重复签名不重复计）且阈值 `ceil(2n/3)` 正确；DoH 提示要求 ≥2 根、字段去重、`len(fields)!=4` 拒绝；更新根（UpdateRootPublicKeys，≥3）与网络根**分离**（configureStartupUpdater 独立 TrustStore）。
- **修补提示**：见报告 II §3.5。

#### 插件分发管线已验证项（无发现）
- 信任层级判定（`VerifyPluginPackage`）：官方 = ≥ceil(2n/3) 个**不同**锚定根对规范化 manifest 签名有效；社区 = 发布者 AdmissionCert 对任意锚定根有效 + subject==publisher + 网络绑定 + 发布者签名有效；撤销先于一切检查。规范化载荷覆盖**全部**行为字段（含 artifact_sha256/size、capabilities、protocol_ids、agent_tools）——仅 official_sig_chain 与 publisher_sig 除外（正确）。
- CommunityGuard（`pkg/updater/community.go:112-215`）：发布者证书+签名、清单大小、chunk 哈希格式（64 位小写 hex，逐字符验证）、nonce 重放（按发布者+nonce）、工件哈希全局去重（先到先得）、24h 滚动发布上限（默认 10）、撤销三连查（hash/publisher/peer）。
- 命名空间强制（`EnforceNamespace`）：官方仅 `/salp/official/*`；社区仅 `/pub/<sha256(pub)[:8]hex>/*`；InstallPlugin 与 startBuiltin/ConfigureRuntime 三处一致执行；协议所有权表防两个插件抢注同一协议。
- 安装时工件哈希+大小双验（VerifyPluginPackage 与 handleCommunityInstall 各自独立验证）；StartPlugin 对 WASM 再验一次哈希（TOCTOU 防御）；agent invoke 时第三次重验（信任层级+工件哈希+scope）。

### 4.5 其他攻击面（用户关注点 5："我没想到的"）

#### 本地 API 威胁模型
- **SALP-I7 [Info]** 桌面模式 CSRF 密钥 = 完整 admin：`GET /api/settings`（X-Salp-Terminal:1、无 Authorization、回环、无 Origin/Sec-Fetch）返回 32 字节 `d.csrf` + data_dir/listen/autostart；持 `X-Salp-CSRF` 即得**全部 /api/* 的 admin 授权**（令牌铸造、插件安装/授权/动作、网络创建/加入/撤销、账户操作、带镜像覆盖的 fallback 恢复）。浏览器被排除（任何 Origin/Sec-Fetch-Site → 403，PoC 验证）——实际仅终端可达。多用户 Unix 上任意用户可获取（与 SALP-M6 叠加）。文档化模型内，但完整 admin 爆炸半径值得注意。PoC TestDesktopCSRFBootstrap（执行通过）。
- **SALP-L24 [Low]** agentcli `--token`/`SALP_TOKEN` 暴露于进程 argv/environ（多用户 Unix `/proc` 可读）。无 shell 执行（纯 HTTP 到字面回环 IP、Proxy: nil、重定向安全）——已验证。
- **SALP-L25 [Low]** 审计日志只记录非 GET 与 `/api/plugins/invoke`；只读访问不留痕；查询串不记录；`/api/cas/{sha256}`、`/api/chunks/{sha256}` 路径脱敏；0600、2MB 轮转、admin scope 读取。
- **DNS rebinding**：Host 必须为 localhost/console.salp.localhost/回环 IP；Origin 必须等于 Host → 站点页面连 API 状态码都读不到（Origin≠Host → 403 先于认证）。无 CORS 头（任何位置）。尾部点分歧（`console.salp.localhost.` 网关路由到 console 但 `localHost` 拒绝 /api/*）——fail-closed，无漏洞孔。PoC TestHostHeaderDefeatsRebinding + TestGatewayHostRouting（执行通过）。
- **路径规范化**：RawPath/反斜杠/unclean 路径全部拒绝（`secure()` 首检）；PoC 验证。HEAD→GET 映射一致；尾斜杠经 ServeMux 重定向后一致落入 admin scope（无绕过）。

#### 网关站点隔离（PoC 验证无逃逸）
- 社区 HTML → `sandbox=""` 不透明源 srcdoc iframe（html.EscapeString 转义）+ 外层 `script-src 'none'`、`base-uri 'none'`、`form-action 'self'`、`object-src 'none'`、`frame-ancestors 'self'`、`connect-src 'none'`、`img-src 'self' data:`。script/base/meta-refresh/form/target-top/CSS url() 逃逸向量全部中和。
- `X-Salp-Trust-Tier` **不可伪造**：响应头白名单（Content-Type/Content-Language/Cache-Control/ETag/Last-Modified/Content-Range/Accept-Ranges/Location）+ Set-Cookie 过滤（仅 Domain=="" 且名称不含 salp_admin/zhq_/csrf）；层级由网关注入；远程站点强制 COMMUNITY + 发布者指纹绑定 URL 标签。
- 请求侧凭据剥离（sanitizePluginRequest）：头白名单 + cookie 名过滤 + UA 覆写 + RemoteAddr 清空——宿主 admin 凭据（Authorization/X-Salp-CSRF/cookie）不进入站点 handler（双向验证）。
- 重定向：外部/协议相对（`//`）/反斜杠/CR-LF 的 Location 一律拒绝（`isRelativeRedirect`）。
- CAS：`/_cas/<sha256>` 仅 GET/HEAD、哈希验证、本地位或 swarm、sniffed 图像内联其余 attachment+nosniff；仅站点源可达（console 源 404）。
- 站点标签解析：大小写、尾点、`--` 保留、点分子域、unicode 同形字——全部验证（`validSiteLabel` ASCII 字符集、`validPublisherPrefix` 16 位小写 hex）。
- **注意**：官方层级 HTML **可以执行脚本**（CSP `default-src 'self' 'unsafe-inline' data: blob:`）——官方插件为根签名受信代码，设计使然；但意味着官方插件被 compromise 时浏览器侧无脚本屏障。

#### 更新与自安装
- **SALP-L4 [Low]** 一键安装（`scripts/install.sh`/`install.ps1`）：TAG 取自 GitHub API latest.json（sed 提取，无签名验证）或 fallback 清单（**shell 中不验根签名**即取 core_version）；二进制与 SHA256SUMS **同渠道**下发 → SHA-256 只防传输损坏、不防恶意 release（TOFU）；`tar -xzf` 解包后**先运行** `salp install`/`salp version` 再做任何 salp 侧验证。与 SALP-L27 叠加。
- 已验证良好：`resolveExecutableTarget` EvalSymlinks（符号链接 exe 正确解析）；apply 的 rename 序列（target→.old 备份、tmp→target，失败回滚）；`.old` 保留一个启动周期供回滚；`.failed` 清理；selfinstall 用户目录 0755/用户所有、tmp+rename 安装、PATH 大小写不敏感去重；autostart 每用户 HKCU Run/XDG/LaunchAgents、空格安全引用；desktop lock 用 OS 级 flock/LockFileEx（崩溃安全、无过期锁窃取）+ `desktop-instance.json` 0600 + HMAC proof route 防端口 squatting。
- **SALP-L3 [Low]** `/api/update` 免认证泄露 staged_path/backup_path/mirror_used/last_error（本地 FS 路径）。

#### MCP / Agent 接口
- **SALP-I8 [Info]** MCP 工具投毒残留：社区插件的 tool description（≤512B）/input schema（≤8KiB，必须 type:object）/调用输出**原文**进入 agent（仅加 "[Community Unverified Sandbox]" 标签与名称前缀）；指令样文本可引导指令遵循型 agent（经典 MCP tool poisoning / 间接 prompt injection）。爆炸半径为 agent 行为而非宿主权限（调用时重验信任层级+工件哈希+逐插件 scope）。docs/AGENT_SKILL.md 已文档化该残留风险。
- MCP HTTP：仅绑数值回环、独立 ≥32 字符 bearer（必须不同于节点令牌、常数时间比较）、拒绝 Origin、仅 POST+application/json、1MiB 上限——PoC 验证。默认端口 8849 与桌面 fallback 端口段冲突（外观问题）。
- TUI：所有节点来源字符串经 `terminalText` 在客户端边界净化（控制 rune → 空格，含错误消息——PoC 验证）→ 不可信插件名/聊天文本的 ANSI/OSC 注入被中和。剪贴板仅用户触发（peer IDs、pubkeys、恢复码——显式复制才泄露身份；OSC 52 + clip/pbcopy/wl-copy）。

#### 密封与密钥
- 软件密封（Argon2id + AES-256-GCM，`pkg/sealer/software.go`）：每 label 派生独立密钥、AAD 绑定 label、随机 nonce、`SLP1` magic、0600；口令文件强制 0600 + ≥16 字节 + 常规文件检查；同目录软件密钥输出风险提示（`pkg/node/sealing.go:56-58`）。Windows DPAPI/CNG-TPM、macOS Keychain、Linux systemd-creds 分支在各自文件。
- 身份持久化：`identity.sealed`（sealer 封装）+ 加载时 peerID↔pubkey 重新派生验证（`parseIdentity`）——好。
- 潜在注意：`identity regeneration` 重置一切以 PeerID 为键的状态（账本余额、信箱、roster 归属）——文档化的迁移注意事项。

#### 规格漂移与 CI 盲区（横切）
- **SALP-I1 [Info]** 规格漂移清单：specs/02 的 "SLP1|len|peer" 帧格式未实现（实现为 TLS 证书派生身份——**更强**，但规格应更新）；INV3/INV4 生产路径 501（仅 dry-run）；voice 协议帧摄入死代码；`Replicator`（rendezvous 哈希复制）与 noise.go/mls.go 无生产调用方；webapp（签名静态应用）仅 tools/sign-web-app 使用；`ContributionTransferAck` 死代码；ledger `SetCost` 零调用方。
- **SALP-I2 [Info]** CI 盲区（见 SALP-H2）：wasm 固件形状失真 + examples 不进 CI + 规格-实现对照无自动化检查。**建议**把"规格承诺 → 生产调用方存在性"做成回归检查（如 grep 断言关键符号有非测试调用方）。

### 4.6 已验证无发现区域（PoC/追踪）

为避免重复审计，以下区域经系统检查**无发现**：

- **mux 层**：精确匹配协议分发、证书身份、有界握手字段（protocol ≤256B、peer 串 ≤512B）、8s 握手截止、逐证书身份并发(64)+速率(128 burst)预算、ALPN 双侧检查、无明文回退、`peerID@address` 钉住（VerifyConnection+pinPeer）。
- **mTLS 准入**：每次握手强制验证 AdmissionCert（根签名、network_id 绑定、subject-key 绑定、签发/过期窗、peer+证书双撤销）；链长强制 1；Ed25519 强制；TLS 1.3 强制。
- **PING2 密码学**（TLS 路径）：16B crypto/rand nonce、hex 验证、签名字母表无 `|` 注入、nonce 回声、±120s 双向窗、RFC 8446 exporter 通道绑定、捕获重放失败。
- **路由选择（库级）**：硬过滤符合规格（价格+bid 回退、update 流绕过、load<1.0、带宽、新鲜本地样本）、稳定排序+确定性 tie-break、price=0 不恒胜（latency 先于 price）、本地新鲜样本覆盖候选自报 latency。
- **egress 策略**：混合公私 DNS 答案拒绝、单标签拒绝、zone ID 拒绝、绝对名查询、数字钉住、CGNAT/reserved/doc 前缀排除、IPv6 限 2000::/3。
- **CAS 完整性**：`PutBlock` 从数据派生键（错误数据+有效键不可能）、`GetBlock` 每次磁盘读重哈希、swarm/webseed 每块哈希先验后存、根哈希流式后验证、webseed 响应 ≤MaxBlockSize+1；hasBlock 仅 stat（Info 级小隙）、strike 驱逐不衰减（Info）。
- **私有网络邀请**：box.SealAnonymous 到接收者 X25519（owner 不可读）、24h ImportBy、根签名 over payload、subject 绑定、CRL 在 owner 握手+重启时执行、`privateFailure` 类别码不泄露端点。
- **私有 CRL（客户侧）**：域分离二进制编码、严格排序键（防 duplicate/可塑编码）、签名覆盖全体、additive-only（Includes）、序列单调、owner 不可自撤、原子写。
- **账户恢复码**：32 字节种子+4 字节截断 SHA-256 校验和、规范化重编码检查、常数时间比较；`/api/account` 创建后不再暴露种子/恢复码（测试验证）。
- **Scoped 假名**：HKDF-SHA256(seed, nil salt, "salp-scope-v1:"+scope) → ed25519 seed；版本化域前缀、无 scope 碰撞/跨 scope 混合缺陷。
- **AdmissionCert 规范化 JSON**：双侧重规范化 → 仓库内 duplicate-key/大小写/HTML 转义/float  tricks 全部失效；无链处理（平面证书、自签 TLS leaf、链长强制 1）。
- **TUI/桌面/自安装/autostart/审计**：见 §4.5 相应条目（均无发现或仅 Info）。
- **Socks5/Tunnel**：Authorize 强制、CONNECT-only（无 UDP assoc）、BND.ADDR 0.0.0.0:0、私网目标拒绝（LAN SSRF 阻断）、tunnel 仅预配置操作者目标（非开放中继）；均未计费/未限速/未接入 node bundle（Info）。

---

## 5. 横切主题

### 5.1 Dormant 子系统清点（接线即上线）

| 机制 | 规格承诺 | 当前状态 | 接线后的潜伏缺陷 |
|---|---|---|---|
| `Router.CheckQuotas` | 账本+整形器逐流扣费 | 零生产调用方 | 无跨 hook 退款；扣费 peerID 由调用方提供（relay 可超报） |
| `IdleUploadShaper` | 空闲中继比率+前景让行 | 注册但从不触发；前景无人喂 | 比率上限从不执行 |
| `DefaultRateLimiter` | 逐 peer 令牌桶 | 零调用方 | 满 burst 起步、原始字符串键控、无界 map、Refund 无追踪 |
| WASM 站点栈（DispatchHTTP/RegisterSite/SiteCASHost） | *.salp.localhost 动态站点 | 无调用方/无实现 | 见 SALP-H1/H2 |
| `salp_plugin_handle_stream` 桥 | WASM 插件服务协议流 | 宿主从不调用 | 见 SALP-H2 |
| 证书哈希撤销（RevokeCert） | 规格规则 6 四类撤销之一 | 零调用方 | IsRevokedCert 恒假 |
| 全局 peer 密钥撤销 | 同上 | 仅私有 CRL 填充 | 全局 overlay 无撤销路径 |
| 设备撤销执行（VerifyDeviceRevocation） | 账户设备管理 | 零调用方 | 见 SALP-M8 |
| INV3/INV4 加入 | 邀请码加入 | 生产 501（dry-run） | 身份层解析无签名（SALP-L9） |
| `Replicator`（信箱复制） | rendezvous 哈希多副本 | 仅测试调用方 | SelectReplicas 可被可预测 envelope_id 影响 |
| voice 协议帧 | 房间语音 | resolver 恒 false | 帧签名未验证（SALP-L10） |
| IPv6 punch/pinhole/roaming | GUA 终端卸载 | 无生产调用方 | AEAD 令牌机制已验证，接线需重验 |
| discovery 包（LAN/gossip） | 零配置发现 | 无消费者（public_group_sync 自带实现） | SALP-L20/L21 |
| `webapp` 签名静态应用 | SIGNED_WEB_APPS | 仅 sign-web-app 工具 | — |
| CAS SwarmFetcher peer 路径 | 多终端分片取块 | `NewSwarmFetcher(casStore, nil, 8)` —— transport nil | 仅 webseed 回退可用 |
| `ContributionTransferAck` | 接收方共签 | 死代码 | ack 不绑定转账 ts（SALP-L13） |

### 5.2 测试固件与产物形状失真

CI 的 wasm 固件（手工拼装 60 字节）与真实 Go wasip1 产物在**四个维度**上不同：导出机制（//export vs //go:wasmexport）、start 段（无 vs _start+main）、proc_exit（无 vs 有）、WASI 导入（无 vs 有）。任何基于该固件的"通过"都不能外推到真实插件。建议：CI 增加"用仓库自带 examples 构建 + 调用导出"的端到端测试（需先修 examples 的指令）。

### 5.3 "已实现未接线"作为安全策略的双面性

正面：当前攻击面确实小（很多承诺的机制还没上线）。负面：(a) 规格读者/插件作者按规格书构建的插件会撞上空契约；(b) 每个接线 PR 都独立地重新引入其潜伏缺陷，且无规格-实现一致性检查；(c) 安全审计必须对"代码存在但不可达"的机制做双重标注（本报告已做）。

---

## 6. 验证附录（PoC 清单）

全部 PoC 位于审计克隆 `C:/Users/S3743/AppData/Local/Temp/salp_audit/poc/`，Go 1.27.4 windows/arm64 实际执行：

| PoC 目录 | 覆盖发现 | 结果 |
|---|---|---|
| `poc/omp_wasmfreeze/`（spin.wasm/startloop.wasm 为 GOOS=wasip1 构建） | SALP-H1（超时不生效、引擎冻结、Close wedge、A/B 对照） | 通过（断言按设计） |
| `poc/omp_agenttool/`（tool.wasm/block.wasm/ret.wasm） | SALP-H2 三层故障逐一复现 | 通过 |
| `poc/omp_kvscopecheck/` | SALP-M2（VerifyPeer 恒真）、SALP-M3（KV 配额双重失效） | 通过 |
| `poc/omp_traversal/` | SALP-M4（plugin_id 路径穿越） | 通过 |
| `poc/identityaudit/poc1..poc6/` | SALP-L5、M7、M8、M9、L7、L9 相关 | 6/6 通过 |
| `poc/transportaudit/` | SALP-L18、L20、M1（dormant 对照） | 3/3 通过 |
| `poc/blind_mailbox_im/` | SALP-H3、M10、M11、M12、M13、L11、L15、L16、L17 | 8/8 通过；仓库自带 `go test ./pkg/mailbox/... ./plugins/im/...` 亦绿 |
| `poc/ledger-storage-slice/` | SALP-H4、L12、L13、L14、L10（voice）、M14（drive） | 9/9 通过 |
| `poc/localapi-audit/` | SALP-M5、M6、I7、L2、L3、L6 及网关/TUI/MCP 验证 | 15/15 通过 |
| `poc/pluginhost-slice/` | SALP-H1（独立复现+GC STW 角度）、M15、M16、M17、M18、L28 及信任层级/分发管线验证 | 10/10 通过 |
| `poc/omp_agenttool/`（补充） | SALP-H2 main 形状实测矩阵（空 main/自旋/睡眠/select{}/反应堆五种形态的实例化结果）；反应堆模式在 wasip1 上亦以 exit_code(2) 死亡 | 5/5 符合预期 |

仓库自身回归：`go test ./...`（除 poc/ 外）在本审计环境全绿——佐证 §5.2 的"CI 全绿但真实产物故障"结论。

---

*报告 I 完。修补方案见同目录 `REPORT-2-修补方案.md`。各子系统完整证据链见 `findings/` 目录。*
