# Salp 安全审计报告 II：修补方案

- **对应报告**：《REPORT-1-漏洞清单.md》（70 项发现，commit `4991b83`）
- **设计原则**（每项修补都按此权衡）：
  1. **修根因而非症状**：优先恢复"规格承诺的机制真正执行"，而非在症状处打补丁（例如：不在 `DispatchHTTP` 里吞错误，而是弥合宿主与 Go wasip1 生命周期的设计缺口）。
  2. **Fail-closed 优先**：信任判定在状态不明时倾向拒绝（参照仓库自身 `VerifyNetworkAdmin` 第 6 步的既有惯例），但**可用性敏感路径**（节点启动、信箱投递）显式选择 fail-open 时必须记录理由。
  3. **不推翻已验证健全的部分**：mTLS/mux/PING2(TLS)/网关隔离/CAS/私有 CRL/邀请盒密封等经 PoC 验证的区域只做增量修改，避免回归。
  4. **每项修补绑定回归测试**：审计 PoC（`salp_audit/poc/`）直接提升为仓库测试（见 §7 映射表）；修补引入的新不变量必须有测试钉住。
  5. **协议变更趁验收前**：项目自述验收前阶段、无兼容负担——签名域/帧格式变更（XFR2、GRPINV2、gossip 签名）现在做成本最低。
  6. **Dormant 机制二选一**：每个"已实现未接线"的机制要么在本验收周期接线（连同其潜伏缺陷一起修），要么在 SECURITY.md/规格中显式标注 dormant——不允许继续"规格说 A、代码做 B、CI 测 C"。

## 0. 总览：修复批次与依赖

```mermaid
flowchart LR
    P0[P0 验收前必做<br/>H1 H2 H3 H4 + M10] --> P1[P1 验收周期内<br/>M1 M5-M9 M11-M19<br/>撤销执行族/守卫族]
    P1 --> P2[P2 加固与一致性<br/>L1-L35 束]
    SYS[横切：规格-实现一致性回归<br/>CI 固件形状修正<br/>dormant 清点策略] -.贯穿.-> P0
    SYS -.贯穿.-> P1
    SYS -.贯穿.-> P2
```

| 批次 | 内容 | 预估工作量 | 阻塞验收？ |
|---|---|---|---|
| P0 | SALP-H1/H2（WASM 引擎与生命周期）、SALP-H3（群发送者认证）、SALP-H4（转账去重）、SALP-M10（epoch 劫持） | ~2-3 周 | 是——四大 High 全部涉及核心信任模型或旗舰功能可用性 |
| P1 | 撤销执行族（M8/M9/M19/L8）、守卫族（M2/M3/M15/M16/M17/M18）、gossip 签名（M5）、本地 API 收窄（M6/L2/L3/I7）、join relay（M7）、信箱族（M11/M12/M13）、计费接线决策（M1）、drive（M14） | ~3-4 周 | 是——多数是"规格承诺的执行语义"缺失 |
| P2 | L1-L35 其余项、I10-I12 | ~2 周 | 否，但建议验收前完成 L 级中的分发管线束（L28-L33） |
| 横切 | 一致性回归测试、CI 固件修正、dormant 策略 | ~1 周 | 与 P0 并行启动 |

---

## 1. P0：验收前必做

### 1.1 SALP-H2 + SALP-H1：WASM 引擎与 Go wasip1 生命周期（同一组修改，一起做）

**问题回顾**：(a) 引擎无 `WithCloseOnContextDone` → 5s 超时对纯 guest 循环永不生效，自旋插件占住 goroutine/OS 线程并可冻结 GC STW；start 循环持有 `e.mu` 冻结整个引擎。(b) Go wasip1 插件三重故障：示例 `//export` 零导出；`InvokeJSON` 无参 `WithStartFunctions()` 清除 `_start`（运行时不初始化）；空 main → `proc_exit(0)` 即时关闭模块（每次调用带幻影错误）。实测矩阵表明**没有任何 main 形状**能让模块实例化后既存活又可被宿主取回句柄。

**修补方案**（四步，缺一不可）：

**第 1 步 — 引擎超时真正生效**（`pkg/pluginhost/wasm/engine.go` NewEngine）：
```go
rConfig := wazero.NewRuntimeConfig().
    WithMemoryLimitPages(cfg.MaxMemoryPages).
    WithCloseOnContextDone(true)   // ← 新增
```
- **理由**：这是 fork 文档指定的机制（config.go:149-170："forces the interpreter and compiler runtimes to insert the periodical checks"）。开启后：`DispatchHTTP` 的 `WithTimeout(ctx, e.cfg.Timeout)` 对纯 guest 循环生效；`InstantiateModule` 携带的 ctx 截止同样生效（start 循环在超时后被杀，不再永久持有 e.mu）。
- **代价**：fork 文档承认"a bit of extra cost"（周期性检查）。插件工作负载的宿主调用频率低、循环短，代价可忽略；对照 PoC（pluginhost-slice：开启后 0.3s 中断 vs 关闭后 3s 仍阻塞）证明有效。
- **备选方案与否决理由**：解释器运行时（更慢、内存更大）——否决，编译后端+周期检查是 fork 的正途；调用方 goroutine 包装+放弃——否决，goroutine 泄漏且 e.mu 问题依旧。
- **配套**：`Instantiate` 内若调用方 ctx 无更早 deadline，则包一层 `context.WithTimeout(ctx, e.cfg.Timeout)`，使"无限 start 函数"在 5s 后被杀而非永久冻结。被杀后模块已关闭 → StartPlugin 返回错误，下次启动重试（可接受语义）。

**第 2 步 — 弥合 Go wasip1 生命周期**（设计决策 + 三处代码）：
- **设计决策**：确立**空 main 模式**为规范插件形态（实测矩阵中唯一"实例化成功"的形态），宿主侧容忍 Go wasip1 的稳态关闭语义。fork 文档明言："ExitCode zero value means success while any other value is an error"（sys/error.go:21）——据此：
```go
// 新增共享助手（pkg/pluginhost/wasm/exit.go）
// tolerateGoWasip1Close 把 Go wasip1 模块 _start 结束时的 proc_exit(0)
// 稳态关闭视为成功；非零退出码仍是错误。
func tolerateGoWasip1Close(err error) error {
    var ee *sys.ExitError
    if errors.As(err, &ee) && ee.ExitCode() == 0 {
        return nil
    }
    return err
}
```
- **应用点 1**：`agent.go` InvokeJSON —— (i) `wazero.NewModuleConfig().WithStartFunctions()` 改为 `wazero.NewModuleConfig()`（恢复默认 `_start`，修复 notInitialized）；(ii) `alloc.Call`/`run.Call` 的错误经 `tolerateGoWasip1Close` 包裹后再判断（alloc 同时返回有效指针与幻影错误的情形按成功处理，以 `len(p)==1 && p[0] valid` 为准）。
- **应用点 2**：`site_hostfuncs.go` DispatchHTTP —— `handler.Call` 返回后：先判 `int32(uint32(res[0])) < 0`（guest 显式错误码，保留），再对 err 经 `tolerateGoWasip1Close` 包裹（区分"guest trap"与"稳态关闭"）。
- **应用点 3**：文档 + 示例改造 —— `examples/*/main.go` 的 `//export` 全部改为 `//go:wasmexport`（go1.24+；仓库 go.mod 要求 1.26，无兼容负担）；插件作者指南写明：**空 main**（禁止阻塞 main——自旋/睡眠会冻结实例化，`select{}`/反应堆在 wasip1 上以死锁退出码 2 死亡）；导出必须用 `//go:wasmexport`。
- **理由（为何不是别的方案）**：让 main 阻塞保持模块存活——实测在 wazero 同步实例化下不可行（自旋/睡眠冻结实例化；select/反应堆死亡）。宿主跳过 start 段自行初始化——Go 导出函数需要 `_start` 初始化运行时，先有鸡还是先有蛋，不可行。改 wazero fork 让 proc_exit 不关闭模块——侵入第三方依赖，升级成本高；宿主侧容忍是边界内最小修改。
- **风险**：`ExitCode()==0` 容忍会把"handler 中途主动 proc_exit(0)"也视为成功——语义上可接受（exit 0 = 成功）；若未来需要区分"正常结束"与"中途退出"，需在宿主协议层加显式完成信号（记录为后续项，非本期）。

**第 3 步 — CI 固件形状修正**（防复发）：
- `pkg/node/agent_test.go` 增加（或替换）一个用 `GOOS=wasip1 GOARCH=wasm` 现场构建的 Go 工具固件（仓库内加 `examples/salp-tool-wasm` 最小示例），端到端走 `/api/plugins/install` → `/api/plugins/invoke` 断言成功。手工拼装固件保留作边界测试（畸形模块拒绝），但**不再作为"能用"的证据**。
- CI 增加 job：构建 `examples/salp-echo-wasm` 与 `examples/salp-site-wasm`（GOOS=wasip1），用本审计的导出段 dump 逻辑断言期望导出存在（`salp_plugin_handle_stream` / `salp_alloc`+`salp_on_http_request`）。

**第 4 步 — 验证**：本审计 PoC 直接提升：`poc/omp_wasmfreeze`（超时/冻结/对照）、`poc/omp_agenttool`（三层故障 + main 形状矩阵）→ `pkg/pluginhost/wasm/` 与 `pkg/node/` 测试。修补后全部必须转绿且断言反转（超时生效、Go 工具端到端成功、矩阵行为符合文档）。

### 1.2 SALP-H3：群聊逐发送者认证（IM 信任模型核心）

**问题回顾**：群密文 AAD 仅绑 `GRPMSG3:<groupID>:<epoch>`；`frame.From` 自报；`OpenGroupMessage` 不查成员表；MLS（唯一绑定 sender 的实现）未接线；成员只增不减。

**修补方案**（两步走：先止血，后战略）：

**止血（本期）——发送者绑定进 AAD + 逐消息签名**：
1. `group_crypto.go`：AAD 升级为 `GRPMSG4:<groupID>:<epoch>:<senderPub>`（域版本提升，旧密文不兼容——验收前可接受）；`SealGroupMessage` 要求 sender 的 Ed25519 公钥，消息体附 `senderSig = Sign(senderPriv, canonical(groupID|epoch|ciphertextHash|ts))`。
2. `service.go`：`OpenGroupMessage` 验证 senderSig ↔ 声称的 sender；**新增** `sender ∈ g.Members` 检查（利用现有 Members 表——它现在是装饰，止血后它成为强制边界）；`handleFrame` 把 `frame.From` 与帧内 sender 公钥交叉核对（From 降级为显示名）。
3. `group_crypto.go`/`service.go`：新增 `RemoveGroupMember(groupID, pub)`（owner 签名授权）——Members 不再只增；移除后该成员持旧 epoch key 仍可**解密**（对称密钥的固有性质，文档化）但不能再**发帖**（签名+成员检查双重阻挡），直到下次邀请轮换 key。
- **理由**：在不动 MLS 的前提下恢复"发送者不可伪造"这一 IM 最低信任要求；改动集中在两个文件、一个 AAD 域；成员检查让现有 Members 表从装饰变为强制。
- **备选方案与否决理由**：直接接线 MLS（mls.go 已写好 Seal/OpenApplication + AAD sender 绑定 + 成员检查）——战略上正确但工程量大（epoch 管理、welcome、与现有 GroupState 的迁移），建议作为下一版本主线；本期止血避免验收窗口风险。仅改 AAD 不加签名——否决：AAD 绑定只防"密文被挪用到其他 sender 字段"，不防"持钥者以任意 sender 签名新密文"（epoch key 仍是 bearer），签名才把消息绑到具体设备密钥。

**战略（下一版本）——MLS 接线**：把 `GroupState.MLS` 从死代码变为生产路径（SealApplication/OpenApplication 已实现 sender 绑定与成员检查），止血层的 GRPMSG4 作为 MLS 不可用时的降级（显式标注信任差异）。

**关联修补 SALP-M10（epoch key 劫持）一并做**：
1. `service.go` acceptGroupInvite：群状态钉住 `OwnerID`（owner 公钥）；**既有群分支**要求签名者 == OwnerID（或显式委托密钥列表）；新群分支要求签名者 == 首任 owner。
2. 签名摘要域升级 `GRPINV2:`，**把 EpochKey 与 Name 纳入签名摘要**（当前二者在摘要外——转发成员可静默换钥/改名）。
3. `CreateGroup` 的 Seq 从 2 起（或邀请 Seq 独立计数），修复首张邀请与建群 Seq=1 碰撞（SALP-L16）。
- **验证**：`poc/blind_mailbox_im/group_offline_test.go` 提升为仓库测试并扩展：非成员发帖拒绝、非 owner 邀请拒绝、换钥邀请被拒、移除成员后发帖拒绝、首张邀请成功。

### 1.3 SALP-H4：贡献转账去重与验证统一

**问题回顾**：无 TransferID 去重（±600s 重放 + N 节点各自入账）；`applySignedTransfer` 绕过 `Verify()`（Version 未签名未检查、A→A 接受、空 ID 接受）；提交者不绑定 FromPub；ack 机制死代码。

**修补方案**：
1. **去重存储**：`Service` 增加有界 `transfer_id` 集合（内存 + 持久化到 DataDir，上限建议 4096 条 FIFO 或按时间窗 1h——转账频率低，4096 足够覆盖 skew 窗口 1200s 内的全部重放）。`applySignedTransfer` 在 Transfer 前查集合、命中即拒绝（返回 "transfer replayed"）。
   - **理由**：规格语义是"一笔签名支付"；去重键用 TransferID（签名已覆盖它——`CanonicalTransferBytes` 含 TransferID，攻击者无法伪造同 ID 不同金额）。FIFO 上界的代价：极 old 的 ID 可被重放——但 skew 窗口只有 ±600s，超出窗口的旧转账本来就被拒，FIFO 窗口 ≥ skew 窗口即完备。
   - **持久化**：重启不丢去重状态（否则重启即重放窗口）。用 sealer 封装的追加写或简单 JSON（量小）。
2. **验证统一**：`applySignedTransfer` 改为调用 `req.Verify()`（Version==1、非空 TransferID/From/To、From≠To、金额域、签名）+ skew 检查 + 去重检查。`Verify()` 从死代码变为唯一生产验证路径。
3. **Version 入签名**：`CanonicalTransferBytes` 域升级 `XFR2` 并纳入 Version（当前 Version 可被未签名变更）。XFR1→XFR2 不兼容——验收前无负担。
4. **跨节点语义文档化**：每节点账本独立、无全局结算——在 SECURITY.md/规格显式写明"同一签名可在 N 个节点各自入账；全网汇总不等于签名总额"，或（可选）增加结算步骤（本期建议仅文档化，结算是经济设计决策）。
5. **每对端限速（可选，建议本期做）**：`Transfer` 增加按 (from,to) 的窗口计数（如 60s 内 ≤ N 笔），防止 skew 窗口内的突发刷量。上限值作为配置项，默认宽松。
6. **ack 机制**：要么接线（接收方共签 + `Ack.Verify` 加入转账时间戳绑定与新鲜度检查——修 SALP-L13：`CanonicalAckBytes` 域升级 XAK2 纳入转账 ts，Verify 加 skew 检查），要么在规格标注 dormant。建议接线（代码已存在，成本低）。
- **验证**：`poc/ledger-storage-slice` 的 TestReplaySameTransferNCredited/TestSameTransferCreditedOnTwoNodes/TestNoPerPeerRateCap/TestWirePathMoreLenientThanVerify/TestAckReplayForeverValid/TestQuoteOverflowInvertsCharge 提升为仓库测试（断言反转：重放被拒、Version=2 被拒、A→A 被拒、旧 ack 被拒、溢出饱和）。

### 1.4 SALP-M1（P0 级决策）：计费休眠 —— 接线或显式标注

**问题回顾**：`CheckQuotas` 零生产调用方 → 账本从不扣费、整形器比率从不执行、前景让行永不触发。贡献经济"消费侧"不存在。

**修补方案**（二选一，必须显式决策）：

**方案 A（推荐）——接线**：
1. 在中继数据路径调用计费：`pkg/mailbox/rpc.go`（slot put/pull 字节）、`pkg/gateway/http_gateway.go`（tunnel 进出字节）、`pkg/transport/ipv6/bridge.go`（桥接字节）、`pkg/identity/join_relay.go`（转发字节）——在每处转发完成后调 `router.CheckQuotas(ctx, flowType, forwardingPeerID, bytes)`。
2. **扣费对象语义**：扣**转发 peer**（中继节点自己的余额）——这是"中继付费、网络免费使用"的模型；若经济设计是"发送方付费"，则扣发起 peer。无论哪种，**必须文档化**，因为调用方提供 peerID 意味着未来中继可超报（见下）。
3. **跨 hook 退款**：`CheckQuotas` 改为两阶段——先全部预检（不扣），再统一扣；或后序 hook 拒绝时回滚前序已扣（修"先扣后拒丢失"缺陷）。推荐预检-统扣（简单、无部分状态）。
4. **喂前景计数**：`RecordForegroundEgress` 接入本地出口计数器（netgrade 已有 measured uplink；前景 = 非中继转发流量）。否则整形器的"前景让行"永远是假 idle。
5. **DefaultRateLimiter 先修再挂**（当前无人用，接线前必须修）：新桶按 ratio 起步而非满 burst；桶 map 加上限（LRU 或随 peer TTL 清理）；`Refund` 记录未偿 charge（防止退从未记的字节）。
6. **中继收益路径（经济决策，可延后）**：当前账本只有 Credit（人工/转账）没有"服务收益"。若目标是"贡献值可赚"，需要中继按转发字节获得 credit 的路径——这是经济设计，建议验收前只决策"消费侧接线"，收益侧留待经济设计定稿。
- **代价**：每笔转发增加一次锁获取 + 账本查询（微秒级）；可接受。
- **风险**：接线后账本余额成为路由硬约束（余额不足 → 流被拒）——需要初始余额策略（建议：新节点默认信用额度，配置项）。

**方案 B——显式标注 dormant**：在 SECURITY.md + 规格 02 写明"本期计费休眠；QuotaHook 已注册但未接入数据路径"；把 `CheckQuotas`/`AcquireRelayQuota`/`RecordForegroundEgress` 加入 dormant 清点（§1.5 横切）。成本低，但"贡献值"功能名不副实。

**无论 A/B**：`ShaperSnapshot` 的 UI 指标在 dormant 模式下应标注"未生效"，避免 TUI 用户误读。

### 1.5 横切（与 P0 并行）：规格-实现一致性回归 + dormant 策略

1. **一致性回归测试**（新增 `scripts/spec_consistency_test.go` 或 `internal/speccheck/`）：对规格关键符号断言"存在非测试生产调用方"。清单（来自审计的 dormant 清点）：`CheckQuotas`、`AcquireRelayQuota`、`RecordForegroundEgress`、`DeleteExpired`、`RevokeCert`、`VerifyDeviceRevocation`、`DispatchHTTP`、`RegisterSite`、`SiteCASHost` 实现、`SetCost`、`ContributionTransferAck.Verify`、`CanonicalFrameBytes`、`IPCRuntime.Serve/Dial`、`webapp.Store`、`Replicator.Put`、ipv6 punch/pinhole/roaming、`discovery.*`。测试形式：AST/grep 断言每个符号的调用点集合（排除 _test.go 与定义处）⊆ 期望集合；dormant 符号登记在清单文件中，**接线 PR 必须同步更新清单**（否则测试失败）。
   - **理由**：本次审计最大的系统性发现就是"规格说 A、代码做 B、CI 测 C"。一致性测试把三方钉在一起。
2. **Dormant 标注**：SECURITY.md 增加"dormant 机制"小节，列出上表（或链接），说明每项的接线状态与已知潜伏缺陷（引用本报告 ID）。
3. **CI 固件形状**：见 §1.1 第 3 步。

---
## 2. P1：验收周期内（信任边界执行语义）

### 2.1 撤销执行族（SALP-M8 / M9 / M19 / L8）—— 共同主题："写入了状态，没有人读"

这一族的根因相同：**撤销/吊销记录被签名、持久化、展示，但缺少执行路径**。统一修补策略：为每个撤销源指定唯一的执行点，并加回归测试。

**SALP-M8（设备撤销只写不读）**：
1. `verifiedAccountID`（public_group_sync.go:120）增加撤销输入：账户存储维护 `revokedDevicePubs` 集合（从 `device-revocations.sealed` 加载），`verifiedAccountID` 在 `VerifyDeviceCert` 通过后追加检查 `!revoked[cert.DevicePubKey]`。
2. `handleAccountDeviceBind`（account.go:354）同样检查撤销集合——被撤证书不可重新 bind。
3. **Gossip 传播**：`publicPeerEntry`/`publicGroupFrame`/`publicLANBeacon` 增加 `revocations []DeviceRevocation` 字段（帧 kind 升级 `salp-public-group-v2`/`salp-public-lan-v2`，保留 v1 解析兼容一个版本）；接收端 `mergeEntries` 应用对端传来的**本账户**相关撤销记录（验证：记录签名 + AccountID 匹配）。这样撤销跟随账户归属传播，而不依赖逐设备 gossip。
4. `nextSeq` 改为**按账户根**持久化（当前按设备——多设备同根时 Seq 语义冲突，IDA-2 隐患）。
- **验证**：poc/identityaudit/poc4 提升；新增"撤销后 bind 被拒"、"gossip 携带撤销"测试。

**SALP-M9（注册服务撤销 fail-open）**：
1. `VerifyEnrollmentServiceGrant`（netauth/verify.go:423）对 `RevocationStatusUnknown/Stale` 改为 **fail-closed**（镜像 `VerifyNetworkAdmin` 第 6 步），返回明确错误码 `revocation_state_unknown`。
2. **运维配套**：文档要求部署方为 enroll service 配置撤销清单同步；`NewEnrollService` 在缺失清单时记录警告（不静默）。
- **备选**：Stale 时限制签发 TTL（而非拒绝）——更可用但语义复杂；推荐 fail-closed（与 admin 路径一致，验收前一致性优先）。
- **验证**：poc/identityaudit/poc6 提升（断言反转：stale → 403）。

**SALP-M19（入站撤销 gossip 不 purge）**：
1. `OfficialIndexStore`/`RevocationStore` 增加可选 `onChange func()` 回调；node.go 注册 gossip handler 时注入 `func() { _ = d.manager.PurgeRevoked(ctx) }`。
2. 或者（更小侵入）：node.go 包装 gossip handler——`HandleGossipStream` 返回后检查信任库版本变化并调用 PurgeRevoked。推荐回调方案（语义清晰）。
- **验证**：新增"无 SyncPeers 节点收到入站撤销 → 插件被停"接线测试。

**SALP-L8（证书哈希/全局 peer 撤销未接线）**：
1. 扩展 `PublisherRevocation` 记录：增加 `cert_fingerprints [][]byte` 与 `peer_keys [][]byte` 字段（记录域升级，签名覆盖新字段）。
2. `RevocationStore.Add`/`ApplyOfficialRevocations` 相应调用 `trust.RevokeCert(fp)` / `trust.RevokePeer(key)`。
3. 规格规则 6 的四类撤销（peer keys / publisher keys / cert hashes / artifact hashes）全部获得生产填充路径。
- **注意**：`IsRevokedCert` 按**原始字节** SHA-256 匹配——同一逻辑证书的不同 JSON 编码哈希不同。修补时应在撤销记录中同时存**规范化证书字节**的哈希，验证端对 manifest 证书先规范化再查（或双查：原始+规范化）。否则"换一种编码重发证书"绕过指纹撤销。
- **验证**：新增"规范化/非规范化编码的同一证书均被指纹撤销命中"测试。

### 2.2 SALP-M5：公共群组 gossip/LAN beacon 签名

**修补方案**：
1. **帧签名**：`publicGroupFrame`/`publicLANBeacon` 增加 `sig` 字段——节点 Ed25519 私钥对规范化帧字节（除 sig 外全字段，域分离 `salp-public-frame-v1\0`）签名；接收端验证 `sig ↔ 自报 peer_id`（peer_id 从签名密钥派生：`PeerIDFromPublic`——一次 SHA-256，成本低）。
2. **未签名条目的处理**：LAN 上非 Salp 主机/旧版本节点仍可能发明文 beacon。决策：**接受但降级**——未签名条目进入 roster 时标记 `trusted=false`，(a) 不出现在 `/api/status` 的 `public_peers`（或标注），(b) **不作为回拨目标**（`onNewPeer`/`pickTargets` 只用 trusted 条目），(c) SeenAt 不覆盖 trusted 条目。这样既保留零配置发现体验，又阻断投毒→回拨泄露链。
3. **SeenAt 覆写规则**：改为逐 sender 单调（`e.SeenAt > prev.SeenAt && e.SenderKey == prev.SenderKey` 才覆写字段；异键同 peer_id 视为冲突，保留 trusted 侧）。阻断"+2min 未来 SeenAt 抢注覆写"。
4. **回拨泄露缓解**：`exchangeWith` 发送完整 buildFrame 前，若对端仅由 beacon 发现且未验证，发送**缩减帧**（仅自身条目，不含全 roster）；完整帧仅对 mTLS 验证的 fabric 对端发送。
- **理由**：签名是根修（自报身份 ↔ 密钥绑定）；降级策略保护发现体验；回拨缩减切断"投毒 → 诱导回拨 → 完整 roster 泄露"链。
- **验证**：poc/localapi-audit/roster_poc_test.go 提升（断言反转：未签名 beacon 不进 trusted roster、不回拨全帧；签名 beacon 正常合并）。

### 2.3 SALP-M6 / L2 / L3 / I7：本地 API 暴露面收窄

**修补方案**（分层，按信息敏感度）：
1. **文档化威胁模型**（立即）：SECURITY.md 写明"本地 API 假设单用户桌面；多用户主机上回环不隔离用户"。
2. **敏感度分层**（本期）：
   - 保持免认证的：`/api/status` 的**非身份字段**（role、version、uptime、mode、plugin/mailbox 计数）与纯索引端点（`/api/community-index` 等——本就是公开内容）。
   - 移入 readonly bearer 的：`/api/account`（display_name、设备证书、撤销 reason）、`/api/netgrade` 的 GUA IPv6 字段、`/api/status` 的 account_id/device_name/public_peers（含 LAN 地址）、`/api/update` 的本地路径字段。实现：`methodScope` 把这些路径从 readonly 免费清单移入需要 token 的清单；响应按 token 有无裁剪字段（无 token → 裁剪版；readonly token → 全量）。
   - **理由**：peer_id 在网络内本就公开（证书），无需隐藏；display_name/hostname/GUA/LAN 地址是**用户级**信息，应该要凭证。裁剪而非拒绝，保持旧客户端可用（渐进迁移）。
3. **多用户硬化（可选，建议排期）**：Unix 上 `SO_PEERCRED` 取对端 UID，与节点运行用户比对；不匹配 → 只允许裁剪版响应。Windows 无名等价物 → 文档化单用户假设。配置开关 `local_api_user_scoped`（默认 off，文档说明）。
4. **I7（桌面 CSRF=完整 admin）**：两个选项——(a) 维持现状+文档（当前推荐：文档已覆盖"回环信任"模型，爆炸半径在报告 I 中标注）；(b) 把 CSRF 引导的授权从 `admin` 收窄为终端实际所需集合（tokens 读写、plugins 查看、settings、account 查看），写操作仍需 admin token。建议本期做 (a)，(b) 列入后续（收窄需要枚举终端操作集，防止误伤 TUI 功能）。
- **验证**：poc/localapi-audit/routes_poc_test.go 提升；新增"无 token GET /api/account → 401；readonly token → 全量字段"测试。

### 2.4 SALP-M7：Join relay 加固

**修补方案**：
1. **Token 入密封层**：`DialJoinViaPeer` 把 bearer Token 放进**对服务加密的不透明载荷**内（服务持有解密密钥），`JoinRelayRequest.Token` 字段降级为可选兼容（一个版本后移除）。中继成员不再明文看到 token。
   - **配套**：加入者签名——`JoinRelayRequest` 增加 `joiner_sig`（加入者设备密钥对 `invite_id|service_url|nonce|payload_hash` 签名），**服务**验证（端到端绑定，不依赖中继）。这样即使 token 仍旁路泄露，服务也能验证"声称的加入者 == 签名的加入者"。
2. **槽位抢注**（IDA-1/poc3）：注册服务把邀请槽位绑定到**邀请签发时记录的加入者设备密钥**（邀请码本身携带目标设备公钥——INVITE 已按设备密封，服务在签发时知道目标）；首次使用验证 `joiner_sig` 的设备 == 绑定设备。抢注者即使有 token 也过不了设备绑定。
3. **生产 AllowTarget**：默认 `AllowTarget` 从 nil 改为"仅放行邀请登记的 service host"——但中继不知道邀请……折中：中继侧默认放行（egress 策略已限公共地址），**服务侧**用 joiner_sig 验证 service_url 与邀请一致 → 恶意中继改指 service_url 时服务拒绝。可选：中继操作者配置 `join_relay_allow_hosts` 白名单（部署层加固）。
4. **hop limit 诚实化**：要么实现真正的多跳转发（中继链，每跳递减并在响应中回传路径），要么从规格/文档移除"hop"语义（当前实现是单跳直达，hop_limit 只是入口校验）。推荐后者（验收前简化），规格同步更新。
5. **Nonce 重放**：中继存储 `(invite_id, nonce)` 最近 N 个（内存，TTL ≥ skew 窗），重复即拒。
6. **错误 oracle**：`resp.Error` 从原始 `err.Error()` 改为**类别码**（`dns`/`connect`/`tls`/`timeout`/`http_status`，参照 `privateFailure` 的既有模式）；详细错误仅本地日志。
7. **地址泄露**：ServiceURL 明文旁路是"中继看到加入者要去哪"——签名/密封后 service_url 仍可被中继看到（路由需要）；文档化"中继知道目标服务地址，不知道载荷"。目标服务看到中继出口 IP（拓扑元数据）——文档化（已部分覆盖）。
- **验证**：poc/identityaudit/poc2/poc3 提升（断言反转：token 不在明文帧、抢注者被设备绑定拒绝、hop 语义一致、错误为类别码）。

### 2.5 能力守卫族（SALP-M2 / M3 / M15 / M16 / M17 / M18）

**SALP-M2（verify_peer 恒真）**：
1. `manager.StartPlugin`：`host.Trust = m.trust`（一行，根修）。
2. `salp_verify_peer` 宿主函数当前传 `cert=nil`——**决策**：(a) 扩展 ABI 传入证书字节（新增 `salp_verify_peer_cert(peer_ptr, peer_len, cert_ptr, cert_len, out_ptr, out_cap)`，保留旧函数为 peer-ID 撤销查询）；(b) 文档化"当前仅 peer-ID 撤销查询"。推荐 (a)（插件做准入判断需要证书有效性/到期信息），旧函数保留兼容。
- **验证**：poc/omp_kvscopecheck TestVerifyPeerNilTrustAlwaysTrue + poc/pluginhost-slice TestVerifyPeerIgnoresRevocationWithoutTrustStore 提升（断言反转：Trust 接线后撤销生效）。

**SALP-M3（KV 配额双重失效）**：
1. **语义拆分**：`kv:rw` 的 **scope**（访问控制）与 **数字配额**（用量控制）分离：
   - `checkKV`：访问授权用 `Authorize(pluginID, "kv:rw", "<pluginID>:<key>")` —— 保留（`*`/`<id>:*`/前缀 scope 通过）。
   - 数字 scope 的处理：`Grant` 时把数字 scope 登记为**配额**而非访问 scope；`Authorize` 对 kv:rw 增加规则——存在配额 scope 时，访问由 `*`/前缀 scope 决定，配额由 `Consume` 执行。具体：`CapabilityGuard` 增加 `quotas map[pluginID]map[capType]int64`；`Grant` 分离数字/非数字 scope；`Consume` 改读 `quotas`。
2. **KVQuotaBytes 接线**：`manager.StartPlugin` 设置 `host.KVQuotaBytes`——来源优先级：grant 的数字 scope > `engine.Config().KVQuotaBytes`（默认 1MiB）> 无限制（显式文档）。`KVPut` 的 `Consume` 调用移出 `if h.KVQuotaBytes > 0` 守卫（配额为 0/无限制时 Consume 自身放行）。
3. **KV 持久化决策**：当前 KV 纯内存（重启清空）——规格未承诺持久化；建议文档化"KV 是易失的"，或（可选）sealer 封装落盘。本期文档化。
- **验证**：poc/omp_kvscopecheck TestNumericKvScopeDenied + poc/pluginhost-slice TestNumericKvGrantUnusableAndProductionQuotaUnbounded 提升（断言反转：数字 grant 可用且 1MiB 后拒绝）。

**SALP-M4（manifest plugin_id/version 路径穿越）**：
1. `Manager.InstallPlugin` 对 `manifest.GetPluginId()` 与 `GetVersion()` 施加字符校验——复用 `plugin_slots.go` 的 `validPluginPathID` 模式（`[a-zA-Z0-9._-]`、≤128、排除 `.`/`..`；version 另允许 `+` 以容纳 semver build metadata）。
2. 纵深防御：`dest` 计算后再 `filepath.Rel(m.dir, dest)` 校验结果不以 `..` 开头（即使校验遗漏也不越界）。
3. `CommunityGuard.Validate` 同步施加同字符校验（把穿越挡在索引层而非安装层）。
- **理由**：slot store 已经这么做（`validPluginPathID`）——两个子系统对同一字段校验不一致是缺陷根源；对齐到既有模式是最小惊讶原则。写入内容受哈希约束（不能任意写），但位置必须受约束。
- **验证**：poc/omp_traversal 提升（断言反转：`../../escaped` plugin_id 被拒绝）。

**SALP-M15（scope 前缀无段边界）**：
1. `Authorize` 的第三条规则改为段边界匹配：
```go
if strings.HasPrefix(scope, "/") &&
    (requested == scope ||
     (strings.HasPrefix(requested, scope) && requested[len(scope)] == '/')) {
    return nil
}
```
2. **Grant 时校验 scope 语法**：`/` 开头的 scope 必须以 `/` 或 `*` 结尾（`validName` 风格校验），否则拒绝授予——把"歧义 scope"挡在授予时而非匹配时。
3. 通配符规则（`HasSuffix(scope, "*")`）保留（显式通配是用户意图），但同样要求 `*` 前有合法前缀。
- **兼容性**：现存 scope 若不以 `/`/`*` 结尾（如 IM manifest 的 `/salp/official/im/`——已带尾斜杠，安全），升级后行为更严格——检查 `plugins/*/plugin.go` 的 manifest scope 全部符合新语法（审计所见均带尾斜杠或 `*`）。
- **验证**：poc/pluginhost-slice TestSiblingScopePrefixConfusion 提升（断言反转：`/salp/official/im` 不再授权 `/salp/official/immutable/1.0`；`/pub/3eb1` 不再匹配 `/pub/3eb1bd43.../`）。

**SALP-M16（disable ≠ stop）**：
1. `EnablePlugin(id, false)` 调用 `StopPlugin` 的拆卸路径（注销协议、关闭运行时、删 started）；`EnablePlugin(id, true)` 后需显式 `StartPlugin`（或自动 start——决策：推荐**不自动**，保持 enable/disable/start 三态清晰，TUI/CLI 文案同步）。
2. 守卫层兜底：`LocalCoreHost` 的每个方法入口增加 `rec.Enabled` 检查（需要 host 持有 Enabled 引用或回调）——防御"禁用后残留流"的竞态窗口。
- **验证**：poc/pluginhost-slice TestDisabledPluginStillServesInbound 提升（断言反转：禁用后入站流被拒）。

**SALP-M17（MailboxPull 全局 vs scoped 错位）**：
1. **一致性原则**：`SelfIdentity` 广告什么身份，`MailboxPull` 就用什么收件人。实现：`LocalCoreHost` 缓存 `SelfIdentity` 的派生结果（scoped 或全局公钥），`MailboxPull` 用同一公钥查 inbox。
2. **隐私**：返回给插件的信封 JSON **剔除 `RecipientPubKey`**（插件不需要它——它知道自己的身份），阻断"从拉回的信封恢复全局公钥"的泄漏路径。`SenderPubKey` 保留（插件需要知道谁发的）。
3. **共享 inbox 语义**：同 protocol ID 的多插件共享收件人时互见信封——文档化，或（可选）收件人派生纳入 pluginID（`ScopedPublicKey("mailbox:"+proto+":"+pluginID)`）——后者更彻底但改变地址约定，建议文档化即可。
- **验证**：poc/pluginhost-slice TestMailboxPullUsesGlobalNotScopedIdentity 提升（断言反转：scoped 信封可拉取；返回 JSON 无 RecipientPubKey）。

**SALP-M18（运行时授权不持久化）**：
1. `handlePluginGrant`：验证插件 ID 存在（`d.manager.Get`）、scope 语法合法（§2.5-M15 的校验）；成功后**写穿** `rec.GrantedCapabilities` + `persistLocked`。
2. `loadRecords` 不变（重放持久化的当前授权集）。
3. 语义文档化："最新授权决策在重启后存活"。
- **验证**：poc/pluginhost-slice TestRuntimeGrantNotPersistedResurrectsInstallGrants 提升（断言反转：重启后守卫持有收窄集）。

### 2.6 信箱族（SALP-M11 / M12 / M13）

**SALP-M11（过期信封永占配额）**：
1. **GC 接线**：node 增加周期定时器（建议 5min）调用 `mailbox.DeleteExpired(now)`；或（更省）`PutEnvelope`/`PullEnvelopes` 内惰性驱逐过期条目（参照 SlotStore 的既有做法）。推荐**两者都做**（定时器兜底 + 惰性即时）。
2. **密文大小上限**：`PutEnvelope` 增加 `maxCiphertextBytes`（建议 1MiB，配置项）；超限拒绝。当前 blind store 无字节界（WASM 路径 16MiB 是唯一界，IPC 路径无界——SALP-I10）。
3. **ack 路径**：增加 ack 宿主函数（`salp_mailbox_ack(env_ptr, env_len)`）或文档化"盲信箱无 ack，依赖过期"。规格 03 写了 `AckEnvelope removes an entry after recipient acknowledgement`——建议接线（与 M13 的收件人绑定一起设计）。
- **验证**：poc/blind_mailbox_im TestExpiredEnvelopesLeakQuotaForever + TestSingleSenderFillsVictimQuota 提升。

**SALP-M12（slot RPC 授权过宽）**：
1. **逐 peer 限速**：`RegisterSlotRPC` 的 handler 已有 `stream.PeerID()`——按 peerID 增加 put 速率限制（令牌桶，如 10 put/min/peer）与并发限制（现有 queue 32 保留）。
2. **垃圾可驱逐**：不可 ack 的条目（token 未知）当前占满 128 槽至粗过期——增加"过期优先驱逐"（Pull 时发现过期条目顺手删除，SlotStore 已有部分逻辑——统一到 Put/Pull 路径）。
3. **授权决策**：slot 模型以"知道 seed = 拥有槽位"为语义——**文档化**（seed 是唯一授权秘密，SALP-L15 的弱种子问题因此重要）；可选加固：put 要求条目携带发送者对槽位 day 的签名（发送者密钥在 sealed 信封内已有——把"发送者签名覆盖 slot+day"提升到 RPC 层可验证，使陌生人 put 需要发送者密钥参与）。推荐文档化+限速（本期），签名提升列入后续。
4. **盲 store 逐发送者限速**：`PutEnvelope` 增加按 sender 的窗口计数（与 M11 的密文上限同批实现）。
- **验证**：poc/blind_mailbox_im TestSlotStoreStrangerCanPutAndPull 提升（断言反转：超限 peer 被 429/拒绝）。

**SALP-M13（幂等语义）**：
1. **收件人入比较**：同 ID 分支比较 `(protocol, ciphertext, recipient)`——全同才幂等返回；recipient 不同 → 明确错误 `envelope id collision (recipient)`（不再静默成功）。
2. **TTL 更新**：同 ID 同密文同收件人、`expire_at` 更晚 → **更新**过期时间并返回成功（当前静默忽略）；更早 → 拒绝（防缩短已承诺的 TTL）。
3. **ID 熵指南**：文档化"EnvelopeID 应 ≥128 bit 随机或 `IDForCiphertext` 派生"；`IDForCiphertext` 本身健全（recipient+ciphertext 哈希）但**不绑定 protocol/expiry**——建议升级绑定（`IDForCiphertextV2`，域分离）。
- **验证**：poc/blind_mailbox_im TestIdempotentPutIgnoresRecipientAndExpiry 提升（断言反转：第二收件人得到明确错误；TTL 延长生效）。

### 2.7 SALP-M14：Drive 线协议边界

1. **组作用域**：`op=list` 增加可选 `group_id` 参数（缺省返回全部——兼容，但响应标注"跨组"）；`op=get_chunk` 校验请求者声明的组（或至少把 chunk 访问记入统计）。决策点：chunk 是内容寻址（知道哈希即可取）——**文档化"哈希即能力"**，组作用域只保护 list 元数据。
2. **内存上限**：chunk map 增加字节上限（配置项，建议 64MiB）+ LRU 或最旧驱逐；`DeleteFile` 同时删除孤儿 chunk（引用计数或删前扫描）。
3. **计费**：`op=put_chunk` 字节走 `CheckQuotas`（依赖 §1.4 的接线决策）。
4. **peer 身份入管道**：`manager.builtinProtocolHandler` 当前用 `net.Pipe` 裸桥接——`stream.PeerID()` 在 handler 里**可得**但没传进管道。修补：管道帧头前置 4 字节 peerID 长度 + peerID（或扩展 `BuiltinPlugin` 接口传入 peer 身份）。这让 drive/ledger/voice 获得逐 peer 策略能力（当前结构性不可能）。**这是内置插件安全模型的基础设施修复**，建议 P1 内做。
- **验证**：poc/ledger-storage-slice TestDriveWireLeaksAllGroupsAndUnbounded 提升；新增"管道携带 peerID"测试。

### 2.8 SALP-L10：Voice 帧认证

1. `IngestFrame` 验证 `SigB64`（用现成的 `CanonicalFrameBytes`——它已定义但零调用方）：`ed25519.Verify(frame.SenderPub, CanonicalFrameBytes(frame-without-sig), sig)`。
2. **seq 去重**：`latestSeq` 改为逐 sender 的滑动窗口（防重放 + 防乱序饥饿）。
3. **resolver 接线**：`builtin_official_plugins.go:29-31` 的 keyResolver 恒 `(nil,false)` → 接入真实房间密钥存储（或文档化"协议帧休眠，HTTP 房间管理可用"）。
- **验证**：poc/ledger-storage-slice TestVoiceForgedSenderAndReplay 提升（断言反转：空签名帧被拒）。

---

## 3. P2：加固与一致性

### 3.1 身份层（SALP-L5 / L6 / L7 / L9）

**L5（空 peer_id + 错长 root）**：
1. `VerifyAdmissionCert`：`peer_id` 为空时**从 subject_pubkey 派生并填充**（而非跳过检查）；派生值与证书内值不一致时拒绝。规格规则 5 恢复为强制。
2. `rootPub`  supplied 但长度 ≠32 → 返回错误（不再静默跳过锚定）；`rootPub == nil` 保留"自签验证"语义但**文档化**（当前所有仓库内调用方都传 32 字节根，行为不变）。
3. 时间窗统一：`checkAdmission` 的严格 `now >= IssuedAt` 与 `VerifyAdmissionCert` 的 5min skew 调和——建议统一为"skew 容差 + 文档"（准入路径也容忍 5min，或两者都严格）。当前不一致是 fail-safe 方向（证书验证通过但 overlay 启动失败），调和消除运维困惑。
- **验证**：poc/identityaudit/poc1 提升（断言反转：空 peer_id 被填充或拒绝；nil/20-byte root 报错）。

**L6（所有者 CRL 静默重置）**：
1. 把 `lastCRLSequence` 封存进私有网络 profile（`private-network.sealed` 已有 sealer 封装——增加字段）或独立封存文件。
2. `openPrivateCRL`：文件缺失/被换时，若持久序列 > 新快照序列 → **拒绝启动私有网络**（而非静默签空 CRL），返回明确错误码；操作者可显式确认重置（新 API 或配置旗标）。
3. 客户侧 `applyLocked` 的既有回滚保护不变（已验证健全）。
- **验证**：新增"删文件重启 → 拒绝/告警"测试（需要 DataDir 操作，集成测试）。

**L7（账户恢复静默替换）**：
1. `handleAccountRecover`：已存在账户时返回 409（镜像 `handleAccountCreate` 的守卫），或要求显式 `replace: true` 请求字段。
2. `handleAccountDeviceBind`：本地已加载账户时，交叉核对 `cert.AccountID == account.AccountID`（或报告两个 ID 并排——推荐核对+明确错误）。
3. `statusSummary` 与 `handleStatus` 的 account_id 来源统一（都经 `identityHint` 或都经 `s.account`），消除分裂报告。
- **验证**：poc/identityaudit/poc5 提升。

**L9（身份层邀请无签名）**：
1. 决策：安全攸关的加入流程**只用** netauth 根签名 `JoinInvite`（over TokenHash）；身份层 `ParseInviteCode` 保留为"预览/兼容"用途并在响应中标注 `signed: false`。
2. INV4 携带 release 锚（ReleaseFP/MinReleaseSeq）——或文档化"短邀请放弃锚定，锚定来自客户端固定网络配置"（当前 netauth INV4 的设计意图，写明即可）。
3. 两种 "INV3:" 方言：建议不同前缀（`INV3:` vs `JINV3:`）或解析器先尝试 netauth 验证、失败再走身份层解析并标注。
- **验证**：新增"篡改 expires_at 的身份层邀请 → signed:false 暴露"测试。

### 3.2 分发管线与宿主边界（SALP-L28 … L35）

**L28（seq=0 防降级洞）**：
1. `VerifyOfficialIndex` 要求 `Sequence != 0`（或把 seq=0 定义为"floor-only，永不覆写 Current()"）。
2. `OfficialIndexStore.Apply`：seq=0 条目在 `s.seq > 0` 时拒绝覆写 Current()（或仅更新撤销列表、不动 Current）。
- **验证**：poc/pluginhost-slice TestSeqZeroIndexDefeatsAntiDowngrade 提升。

**L29（任意撤销任意哈希）**：
1. `PublisherRevocation` 增加 `original_publisher_pubkey`（或 `manifest_hash`）字段，签名覆盖；`VerifyPublisherRevocation` 要求 `revoker == original_publisher` **或** 记录由官方根共签（跨发布者撤销走根签名路径）。
2. 本地索引查找原发布者（节点装有社区索引时）作为第三验证途径。
- **验证**：新增"非原发布者撤销 → 拒绝（除非根共签）"测试。

**L30（CommunityGuard 缺口）**：
1. `Validate` 增加 `IsRevokedCert(e.GetAdmissionCert())` 检查。
2. `Validate` 要求 `manifest.artifact_sha256` 非空且格式合法。
3. 哈希注册表决策：保持全局 first-seen-wins（简单）但文档化"囤积"语义；或改**按发布者**注册（`seenHashes[publisher][hash]`）+ 全局冲突检测（同哈希不同发布者 → 后到者拒绝或标注）。推荐按发布者（防囤积）+ 冲突时拒绝（防混淆）。
- **验证**：新增对应单元测试。

**L31（限速窗口时间戳）**：
1. `Validate` 把 `published_at` 钳制到 `[now-24h, now+5min]`（超出 → 拒绝或钳制+标注；推荐拒绝，攻击者控制字段）。
2. `AcceptLoaded` 增加与 `Add` 相同的修剪循环。
- **验证**：新增"未来 published_at 被拒/钳制"、"重载后窗口修剪"测试。

**L32（陈旧持久化索引致命）**：
1. `OpenOfficialIndexStore` 对持久化状态**只验签名不验新鲜度窗**（新增 `verifyPersisted` 路径）；新鲜度窗仅用于新 gossip 条目。
2. 节点启动：陈旧索引 → 警告日志 + 继续运行（非致命）；`handleOfficialIndex` 响应标注 `stale: true`。
3. 撤销记录时间窗同理：`VerifyPublisherRevocation` 的新鲜度检查仅用于入站 gossip，持久化重载豁免。
- **理由**：可用性缺陷——根密钥停发索引一年不应让节点起不来。签名验证保证真实性，序列/撤销的 additive 语义保证单调性，新鲜度窗只是"防僵尸"的启发——对持久化状态放宽是安全的。
- **验证**：新增"366 天前的持久化索引 → 启动成功+stale 标注"测试。

**L33（恢复流暂存孤儿）**：
1. `CheckAndRecover` 的暂存改用 `stagedBinaryPath(stageDir, seq, hash)` + `writeStagedMetadata`（与 `StartupStage` 统一）。
2. 或反向统一：`LoadStagedUpdate` 兼容两种命名——不推荐（派生逻辑复杂化）。推荐前者（单一路径）。
- **验证**：新增"CheckAndRecover 暂存 → LoadStagedUpdate 可读"测试。

**L34（IPC 运行时加固缺口，当前未接线）**：
1. Unix：以 umask 安全方式创建端点（先 `os.OpenFile` + `chmod` 于 bind 前，或 bind 后立即 chmod 并把窗口文档化）；`os.Remove(endpoint)` 前检查既有路径类型（拒绝目录/符号链接预占，或 `Lstat` 后仅移除常规 socket）。
2. Windows：`user.Current()` 解析失败时 **fail-closed**（返回错误）而非回退 winio 默认 SD（SYSTEM+Administrators）。
3. 令牌：接线层用 `crypto/rand` 生成 ≥128 bit 令牌；经 fd 继承或 0600 文件传递（不经 argv/env）。
- **理由**：当前 dormant（无生产 Serve/Dial 调用方），但 NATIVE_IPC 是官方插件运行时——接线时这些缺口直接上线；先修成本最低。
- **验证**：security_test.go 既有令牌握手测试扩展（符号链接预占、SD 回退、令牌熵）。

**L35（UI 响应器）**：
1. 接线时（ConfigureRuntime 传入非 nil ui）：responder 维护 `requestID → issuing pluginID` 映射，`UIRespond` 拒绝非本插件的 requestID。
2. `ui:mount` 授权从字面 `"*"` 放宽为前缀/段边界匹配（与 M15 的 scope 语法统一）。
3. body 上限显式化（当前仅受 16MiB 宿主读上限约束——文档化或加独立上限）。
- **验证**：接线后新增"插件 A 应答插件 B 请求被拒"测试。

### 3.3 传输/探测（SALP-L18 / L19 / L20 / L21）

**L18（PING2 明文降级）**：`probeChannel` 返回 `(nil, nil)` 改为**可选降级**：`PingDropPeer`/`ServeProbeStream` 增加 `allowStandalone bool` 参数（或 ProbeResult 增加 `Bound bool` 字段）；生产调用方（都经 mux）传 false → 空 binding 直接报错（fail-closed）。当前所有生产路径已带 TLS，此修改零行为变化、只堵未来直接 net.Conn 调用者的坑。
- **验证**：poc/transportaudit TestPing2PlaintextDropsPeerBinding 提升（断言反转：明文+fail-closed → 拒绝）。

**L19（netgrade 降级永不触发）**：
1. `node.go:290` 与 `:729` 的 GradeOptions 注入平台探测：AC 电源（OS  API 或 /sys）、计量链路（OS 提示或文档化"默认非计量"）、实测上行（netgrade 已测 measuredUpBps——把初始值喂给 GradeOptions）。
2. `defaultIPv6SocketProbe` 的死循环修复：种子地址族检查真正分支（IPv4-only 种子 → punchable=false），或删除死代码并文档化"punchable 仅反映 GUA socket 可绑定性"。
- **理由**：角色选举影响"谁背负中继负载"——电池/计费主机被当选 edge_relay 是真实体验问题（不是安全漏洞但属于规格承诺未兑现）。
- **验证**：netgrade_test.go 扩展（注入选项的既有测试模式）。

**L20（0.0.0.0 beacon）**：`lan_udp.go` listenLoop 的 `addr := b.ListenAddr; if addr == ""` 改为 `if addr == "" || unspecifiedHost(addr)`（复用 `lan_dualstack.go` 的 `resolveBeaconEndpoint` 逻辑）。当前 dormant（discovery 包无生产消费者）——接线 discovery 包时生效；一致性测试（§1.5）登记。

**L21（GossipPeers 自报身份）**：`HandleConn` 增加可选参数接收已认证身份（transport.Stream 或 peerID 字符串）；自报 PeerID ≠ 认证身份时以认证身份为准（或拒绝）。`seenMsg` 加上限（随 peer 集修剪）。dormant 同上。

### 3.4 安装器与 CLI（SALP-L4 / L24 / L27）

**L4 + L27（一键安装 TOFU）**：
1. **跨渠道哈希核验**（本期，shell 可实现）：install.sh/ps1 同时取 (a) GitHub release 的 tarball+SHA256SUMS，(b) **签名 fallback 清单**（`official-fallback-v2.json`，含 `artifact_sha256`）。校验 tarball 哈希 == SHA256SUMS 条目 **且** == 签名清单的 artifact_sha256（清单哈希来自根签名载荷——shell 用 sed/grep 提取即可，签名验证可委托给装好的 salp 首次运行）。两渠道同误概率 ≈ 0。
2. **首运行验证**（本期）：`salp install` 后首次启动时，StartupStage/fallback 路径本就用根签名验证更新——确认**首次启动**也走该验证（当前 `configureStartupUpdater` 需要 ≥3 个 UpdateRootPublicKeys；默认配置缺省时更新验证休眠——文档化"一键安装的信任锚是 GitHub 渠道本身"或默认内置 ≥3 更新根公钥）。**推荐后者**：把 3 个更新根公钥内置进发布二进制（与 RootPublicKeys 同机制），使出厂即有更新验证锚。
3. **先运行后验证的窗口**（`salp install`/`salp version` 在验证前执行下载的二进制）：文档化（TOFU 残余）；或把 `salp install` 改为纯文件操作+PATH 注册（不执行版本打印），版本验证推迟到用户首次交互。推荐文档化（改动小）。
4. `tar -xzf`：GNU tar 默认剥前导 `/` 且处理 `..`——现代 tar 安全；文档化"资产来自与二进制同渠道"即可。
- **验证**：install.ps1/sh 增加 `--verify-only` 模式或 CI 冒烟（下载+核验+不安装）。

**L24（argv 令牌）**：agentcli 增加 `--token-file <path>`（或 `--token -` 从 stdin 读取）；帮助文本建议多用户主机用文件/环境变量。当前 `--token` 保留兼容。
- **验证**：CLI 测试。

### 3.5 其余 Low/Info 项（批量）

| 项 | 修补 | 备注 |
|---|---|---|
| L1（fabric IP 确定性） | 文档化"fabric 地址是 peerID 的函数，不提供匿名"；可选：增加 per-boot 随机后缀（改变"稳定地址"语义，需权衡 roster 稳定性） | 推荐文档化 |
| L2（netgrade 副作用） | 结果缓存 + TTL（如 30s）；GUA 字段按 §2.3 移入 token 后 | |
| L3（/api/update 路径泄露） | 随 §2.3 移入 readonly token | |
| L11（ratchet 失步） | `DecryptDM`：skip 预算检查**先于** ratchet step；或 step 失败时回滚状态（推荐前者——改动小） | poc/blind_mailbox_im 已钉住 |
| L12（溢出） | `Quote` 饱和到 MaxInt64（MiB 和乘积双检查）；`Allow` 拒绝负 cost；`Refund` 记录未偿 charge | |
| L13（ack 时间戳） | 随 §1.3-6（XAK2 域 + skew 检查） | |
| L15（seed 熵） | 仓库提供 seed 生成器（crypto/rand 32B）+ `ConfigureOffline` 拒绝全零/重复模式；文档强调熵要求 | |
| L16（Seq 碰撞） | 随 §1.2（建群 Seq=2 起或邀请 Seq 独立） | |
| L17（串行同步） | `SyncOfflineInbox` 并行化（worker 池，如 4 并发；保持 25s 总预算）或按联系人配额时间片 | |
| L22（apply TOCTOU） | `ApplyStagedUpdate` 复制后对 tmp 文件重哈希再 rename（一次额外哈希，成本可忽略） | |
| L23（caller local_seq） | `handleFallbackRecover` 忽略请求体的 local_sequence（始终用 `d.cfg.CoreSequence`），或取 `min(req, cfg)`——推荐忽略（调用方不可信度更高） | |
| L25（审计 GET 缺口） | 决策：记录全部请求（日志量×N）或保持现状+文档。推荐文档（GET 多为只读轮询） | |
| L26（site-wasm 模板） | 示例改 `html.EscapeString` 反射路径；KV 计数改宿主原子 increment（若宿主提供）或文档化竞态 | |
| I10（信封字段） | `PutEnvelope` 限制 ReplicaPeers 长度（如 ≤8）与密文大小（§2.6）；要求非空 sender | |
| I11（chunk 4×） | guard 按实际 chunk 大小记账（fetch 时）或 `Assemble` 加总上限 = MaxChunkTotalBytes | |
| I12（死能力类型） | 接线站点/CAS 时补 `net:listen`/`cas:rw` 等强制；或从 manifest 规范移除未用类型 | |
| I8（MCP 投毒） | 社区工具 description 包裹为数据块（如 `[tool description follows]...[/]`）或社区工具首次调用需用户确认；AGENT_SKILL.md 已文档化 | |

---

## 4. 横切系统修补（与批次并行）

### 4.1 规格-实现一致性回归（防复发机制）

新增 `internal/speccheck/speccheck_test.go`：
1. **Dormant 清单元数据**：`specs/DORMANT.md`（或 YAML）列出每个 dormant 符号、规格出处、当前状态（dormant/wired）、关联报告 ID。
2. **测试断言**：对清单中每个符号，AST 扫描全仓库调用点（排除定义处与 _test.go），与清单状态比对——dormant 符号出现生产调用方 → 失败（提醒更新清单+审查潜伏缺陷修复）；wired 符号调用方消失 → 失败（防"接线回退"）。
3. **规格关键词锚定**：specs/*.md 中每个"MUST/必须/承诺"语句关联符号名（人工维护的锚点表），锚点符号不在清单或状态不符 → 失败。
- **效果**：把本次审计发现的三类漂移（规格漂移、dormant、CI 盲区）变成持续可见的红灯。

### 4.2 CI 固件形状修正

见 §1.1 第 3 步。核心原则：**任何执行 guest 代码的测试必须使用与生产插件同工具链、同指令（`//go:wasmexport`）、同生命周期（空 main + proc_exit）的固件**。

### 4.3 SECURITY.md 更新清单

验收前 SECURITY.md 应补充：
1. "Dormant 机制"小节（§4.1 清单）。
2. 本地 API 单用户假设（§2.3）。
3. 账本每节点独立、无全局结算语义（§1.3）。
4. 计费扣费对象与初始余额策略（§1.4，若接线）。
5. 一键安装的信任锚与 TOFU 残余（§3.4）。
6. WASM 插件作者指南链接（空 main 模式、`//go:wasmexport`、KV 易失性）。
7. 信箱 seed 熵要求（§3.5-L15）。

---

## 5. 建议修复顺序（单线程视角）

1. **第 1 周**：§1.5 横切启动（dormant 清单 + 一致性测试骨架）；§1.1 WASM 四步（H1+H2 一起，同一组文件）；§1.1-CI 固件修正。
2. **第 2 周**：§1.2 群认证止血（H3+M10+L16 一起，同批协议变更 GRPMSG4/GRPINV2）；§1.3 转账去重（H4+L13+L14 一起，XFR2/XAK2 域升级）。
3. **第 3 周**：§1.4 计费决策与接线（M1）；§2.1 撤销执行族（M8/M9/M19/L8——同批，都涉及 gossip 帧版本）。
4. **第 4 周**：§2.5 守卫族（M2/M3/M15/M16/M17/M18——同批，capabilities/corehost/manager 联动）；§2.2 gossip 签名（M5）。
5. **第 5 周**：§2.3 本地 API 收窄（M6/L2/L3）；§2.4 join relay（M7）；§2.6 信箱族（M11/M12/M13）。
6. **第 6 周**：§2.7 drive（M14，含管道 peerID 基础设施）；§2.8 voice（L10）；§3.1-3.4 P2 批量。
7. **验收前**：§7 验证清单全绿 + SECURITY.md 更新（§4.3）。

**依赖提示**：§2.5-M15 的 scope 语法校验应在 M16/M17/M18 之前（守卫语义统一）；§2.6 的信箱修补依赖 §2.1 的 gossip 帧版本升级（同一批帧格式变更）；§1.4 的 CheckQuotas 接线是 §2.7 drive 计费的前置。

---

## 6. 不做/缓做的项（明确决策）

| 项 | 决策 | 理由 |
|---|---|---|
| 跨节点账本结算（全局结算步骤） | 缓做，文档化每节点语义 | 经济设计未定；去重+限速已覆盖主要重放风险 |
| 中继收益路径（relay earns） | 缓做 | 同上；先接线消费侧 |
| MLS 全面接线 | 下一版本主线 | 工程量大；止血层（GRPMSG4+签名+成员检查）已恢复核心信任 |
| 匿名票据/多跳路由 | 不在本期 | SECURITY.md 已列为已知限制 |
| 增量撤销表裁剪 | 不做 | PRIVATE CRL 的 additive 设计有意为之（"V1 cannot safely prune keys"） |
| 本地 API 多用户 UID 隔离 | 可选排期 | 单用户桌面是主场景；文档化+字段裁剪已覆盖主要暴露 |
| egress 策略/IPv6 打洞接线 | 随各子系统接线时处理 | dormant 清单跟踪 |

---

## 7. 验证清单：审计 PoC → 仓库回归测试映射

每项修补的验收标准 = 对应 PoC 提升为仓库测试且**断言按修补语义反转/强化**：

| 修补 | 来源 PoC | 提升后断言 |
|---|---|---|
| H1 超时生效 | poc/omp_wasmfreeze + poc/pluginhost-slice | 300ms deadline 下 DispatchHTTP ≤1s 返回；start 循环 5s 被杀；Close 不冻结 |
| H2 生命周期 | poc/omp_agenttool（三层+矩阵） | Go 工具端到端 invoke 成功；DispatchHTTP 成功 handler 不报错；示例构建产出期望导出 |
| H3 群认证 | poc/blind_mailbox_im/group_offline_test | 非成员/伪造 sender 拒绝；移除成员后发帖拒绝 |
| M10 epoch 劫持 | 同上 | 非 owner 邀请拒绝；转发换钥可检测 |
| H4 转账去重 | poc/ledger-storage-slice | 重放拒绝；跨节点重放在各自节点去重；Version/自转/空 ID 拒绝 |
| L12/L13/L14 | 同上 | 溢出饱和；旧 ack 拒绝；线协议=Verify() 语义 |
| M1 计费接线 | poc/transportaudit TestQuotaHooksDormantOnRelayPaths | 400KiB 桥接后 hook 计数 >0、TotalRelayedBytes >0 |
| M2/M3 守卫 | poc/omp_kvscopecheck + poc/pluginhost-slice | verify_peer 撤销生效；数字 KV grant 可用且限额执行 |
| M15 scope 边界 | poc/pluginhost-slice | 兄弟协议族不互授 |
| M16 disable | 同上 | 禁用后入站拒绝 |
| M17 pull 身份 | 同上 | scoped 信封可拉取；无 RecipientPubKey 泄露 |
| M18 授权持久化 | 同上 | 重启后授权集=最新决策 |
| M5 gossip 签名 | poc/localapi-audit/roster_poc_test | 未签名条目降级/拒绝；回拨缩减 |
| M6 本地 API | poc/localapi-audit/routes_poc_test | 敏感字段需 token；裁剪版无 token 可读 |
| M7 join relay | poc/identityaudit/poc2+poc3 | token 不入明文帧；抢注被拒；错误类别码 |
| M8/M9 撤销 | poc/identityaudit/poc4+poc6 | 撤销执行；stale fail-closed |
| M11/M12/M13 信箱 | poc/blind_mailbox_im | GC 生效；限速生效；幂等语义完整 |
| M14 drive | poc/ledger-storage-slice | 组作用域/内存上限/孤儿 GC/管道 peerID |
| L10 voice | 同上 | 伪造 sender 拒绝 |
| L5/L6/L7 身份 | poc/identityaudit/poc1+poc5 | 空 peer_id 填充；CRL 重置拒绝；恢复 409 |
| L28 防降级 | poc/pluginhost-slice | seq=0 不覆写高 Current |
| L18 PING2 | poc/transportaudit | 明文 fail-closed |
| L20 beacon | 同上 | 0.0.0.0 被源地址替换 |
| L26 模板 | （静态） | 示例路径转义 |

**总验收门**：`./scripts/regression.sh`（或 .ps1）全绿 + 新增 speccheck 全绿 + 上表全部提升测试通过 + SECURITY.md/dormant 清单更新。

---

*报告 II 完。漏洞详情与证据链见《REPORT-1-漏洞清单.md》及 `findings/*.md`；全部 PoC 源码见审计克隆 `salp_audit/poc/`。*
