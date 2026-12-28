# Salp 定向复审报告 IV:变化面交互复审、脚本健壮性与排队清单

- **复审日期**:2026-12-28
- **基线**:v0.0.12-78-g6b90529(仓库 HEAD `6b90529`,PR #183 后)
- **前序报告**:REPORT-1(漏洞清单)、REPORT-2(修补方案)、REPORT-3(跨机测试)同目录;REPORT-2 时代 deferred 队列已全闭(#181 M16／#182 M8-item4／#183 KV-doc)
- **范围**:REPORT-2/#140 时代之后的变化面＋高风险交互(只读复审,本轮无代码改动):
  1. pluginhost 守卫层(M16 #181 EnabledFunc)×撤销门控(M8 #138-140)×KV 配额(M3 #113＋#183 文档)
  2. voice 严格旗标族(#76/#79/#80/#91/#92)边界情形
  3. deploy-fleet/健康脚本(#90-#104/#122/#127/#176-177)健壮性
  4. 账户换根持久化(M8 item 4 #182 NextSeqByRoot)迁移/崩溃边界
  5. 快扫:drive 真机链(#141-151)、gossip v2 帧兼容窗
- **方法**:worktree detached@origin/main 只读 grep/read;每条 finding 附 file:line 证据

## 0. 严重级语义(对齐 REPORT-2 分层)

| 级 | 语义 |
| --- | --- |
| P0 | 验收阻断(功能错误/安全洞) |
| P1 | 本周期必修(规格承诺未兑现) |
| P2 | 加固(健壮性缺口,不阻断但有真实故障路径) |
| P3 | 信息/文档/装饰(记录在案,接线或下轮处理) |

**总计数:P0×0 · P1×0 · P2×1 · P3×10。** 机群当前健康;本轮发现均为加固/文档/接线期潜伏类。

## 1. Findings

### F1(P2)baseline 空 sha 静默失效漂移检测
- **证据**:`scripts/deploy-fleet.sh:101-107`——`win_sha`/`linux_sha` 采集失败(powershell/ssh 瞬态)时为空串,BASELINE 无条件写入;`scripts/health/salp-health.ps1:66-71` 与 `scripts/health/salp-mesh-health.sh:30-35` 的漂移检查均以「baseline sha 非空」为前提(`if ($b.windows_sha -and ...)`/`[ -n "$BSHA" ]`)——空 sha＝漂移检测**静默关闭**,无告警。
- **影响**:一次瞬态采集失败即让此后所有健康轮失去漂移检测,且日志无痕迹。
- **建议单元**:baseline 写入前校验两 sha 非空(空则重试一次,仍空则显式告警行);健康脚本对空 baseline 打 WARN。优先序:高(漂移检测是部署自验的单一真相源)。

### F2(P3)hub-gz 推送先于 baseline 写入且无容错——hub 故障留下 stale baseline
- **证据**:`scripts/deploy-fleet.sh:93-97`(hub-gz 三条 ssh 无 `|| true`,`set -e` 下失败即中止)先于 `:99-108`(baseline 写入)。
- **影响**:hub-gz 瞬态故障时三节点部署已成功但 baseline 未更新→下一健康轮全节点报假 DRIFT。
- **建议单元**:hub 推送包 `|| true`(与 VPS 段一致),或 baseline 写入提前到三节点部署完成后立即执行。

### F3(P3)mesh-health HEAL 不辨认证失败与 overlay 断连
- **证据**:`scripts/health/salp-mesh-health.sh:3-5`(TOK 读自 `/root/salp-vps/agent/admin-token`)、`:20-27`(probe 失败→`CONNECTED=no`→重启)。admin-token 缺失/轮换后 probe 恒 401→每 6h 无谓重启 salp-vps,日志只记 "probe not connected"。
- **建议单元**:probe 响应分类(401/解析失败 vs connected 标志),认证类失败打独立日志行、不触发重启。

### F4(P3)Manager.CASPut 无 Enabled 检查(CAS 路径整体 dormant)
- **证据**:`pkg/pluginhost/manager.go:618-645`(CASPut 查 casStore＋guard.Authorize,不查 rec.Enabled);全仓无生产调用方(`.CASPut(` 零命中);`pkg/pluginhost/wasm/site_hostfuncs.go:15,46` 的 `CASPutBlock` 接口无生产实现。
- **影响**:接线期潜伏——M16「disable 即 stop」的纵深语义未覆盖 CAS 写路径。
- **建议单元**:接线 CAS 时补 Enabled 检查(或现在就补一行＋测试,成本极低)。

### F5(P3)native IPC 运行时绕过 M16 Enabled 门(dormant)
- **证据**:`pkg/pluginhost/manager.go:583-586`(RUNTIME_NATIVE_IPC 分支仅查 official tier,不建 host);`pkg/pluginhost/runtime_ipc.go:86-147`(Serve/Dial/Close 无 per-plugin Enabled/ClosePlugin);`EnablePlugin(false)` 只关 builtin＋wasm(manager.go:758-770);`.IPC()` 在 pkg/node、internal、cmd 零调用方。
- **影响**:同 F4——IPC 接线后 disable 不停 IPC 会话。
- **建议单元**:与 F4 合并为「dormant 子系统接线期潜伏登记」;接线时补 Enabled 门或显式文档化豁免。

### F6(P3)voice epoch 交错重置 per-sender high-water(严格重放模式)
- **证据**:`plugins/voice/service.go:365-372`——`st.epoch != frame.KeyEpoch` 即整体重置 `{epoch, seq}`,转换时不比较新旧。交错投递旧/新 epoch 帧可反复触发「转换」,每帧 seq 原样接受:新 epoch seq=100 之后,旧 epoch seq=1 帧使状态回到 {old,1},再投新 epoch seq=50 也被接受——单调性被绕过。
- **影响**:SALP_VOICE_STRICT_REPLAY=1 下,持有旧 epoch key 的接收方可重注旧 epoch 帧打乱 high-water(帧仍过时间窗＋OpenPayload,影响面＝音频段重复/乱序容忍)。
- **建议单元**:epoch 回退拒绝(仅接受 `frame.KeyEpoch > st.epoch`,否则按 replayed 拒);或文档化「epoch 转换即重置」为设计语义。

### F7(P3)stale 注释:nonce 防御已实现但注释仍称 follow-up
- **证据**:`plugins/voice/service.go:300-302`(“a nonce-based strict replay defense remains a separate follow-up”)vs `:353-380`(nonce 查重＋FIFO 4096 已实现)。
- **建议单元**:注释更新(装饰,随手)。

### F8(P3)Timestamp=0 完全绕过重放时间窗
- **证据**:`plugins/voice/service.go:303-310`(`if frame.Timestamp != 0` 才检查 skew)。默认(非严格)模式下 ts=0 帧无任何重放防御;严格模式下仍有 nonce/seq 门。
- **建议单元**:文档化「ts=0＝宽容未设时戳」语义,或生产端强制填 ts。

### F9(P3)#182 崩溃窗:证书/撤销先持久化、状态后 flush——seq 可复用
- **证据**:`pkg/node/account.go:364-372`(create:saveCertLocked→nextSeq++→saveStateLocked)、`:472-482`(issue)、`:548-561`(revoke:saveRevocationsLocked→saveStateLocked)。两步持久化之间崩溃→cert/revocation 已带 seq N 落盘而状态文件仍旧值→下次启动复用 seq N。
- **影响**:今天无害——Seq 无唯一性消费方(`pkg/identity/account.go:301,423` 仅查 !=0;merge 去重按 (PeerID,Seq),异 PeerID 不冲突)。但 IDA-2「同 Seq 指不同事件」的歧义在单设备崩溃后也可出现。
- **建议单元**:文档化该窗口,或把 saveStateLocked 提前到证书/撤销持久化之前(先写意图再写结果)。

### F10(P3)gossip v1 解析兼容无 sunset 标记
- **证据**:`pkg/node/public_group_sync.go:765,835,967`(接收端同时接受 v1/v2 kind);发送端全部 v2(:483,553,600);机群三节点均 ≥v78。REPORT-2 M8-item3 承诺「保留 v1 解析兼容一个版本」——无机制跟踪该窗口。
- **建议单元**:登记 sunset 条件(如「全机群 ≥ 两个 minor 版本后移除 v1 接收」)或下轮直接移除 v1 接收分支。
- **处置(12-28 第 6 束,#190)**:选 (a) 登记制——sunset 条件写入树内(public_group_sync.go kind 块注释＋group_chat.go 指针),移除 PR 条件＝拒收路径加日志＋同 PR 移除 v1 kind＋登记后 ≥7 天无旧二进制遭遇。理由:拒收路径静默(移除不加日志＝旧二进制遭遇变不可见 roster 损失);v0.0.11 实发相同 v1 kind 字符串(保险丝非死重,C3743 Downloads 先例);「一个版本」承诺原已载于代码注释但无跟踪机制——本登记即该机制。

### F11(P3)装饰:ver_c3743 重复行＋baseline 非原子写
- **证据**:`scripts/deploy-fleet.sh:24-29`(`local out` 声明两次＋同一 ssh 命令重复——补丁残留,功能上是有意重试但首行冗余);`:105`(`printf > baseline.json` 截断写,读者可读到半截 JSON→解析失败→漂移检查静默跳过,与 F1 同族)。
- **建议单元**:删重复行;baseline 写临时文件后 mv(原子)。

## 2. 核查过且干净的子系统(显式清单)

| 子系统/交互 | 结论 | 证据 |
| --- | --- | --- |
| M16 守卫×serveUIRequest | 干净:唯一调用方＝M16 门内的 UIRespond host 入口,无绕过 | manager.go:566(唯一 caller);corehost.go UIRespond checkEnabled |
| M16 守卫×purge 路径 | 干净:pluginHosts 在 stop/disable/remove/RevokeAndPurge/PurgeRevoked 全清除 | manager.go:609-610,662,696,760,787(#181) |
| KV 入口门控×配额记账 | 干净:三 KV 方法均 checkEnabled 先于 checkKV/quota;记账不对称已文档化 | corehost.go KVPut/KVDelete(#183 注释);kv_volatility_test.go |
| M8 撤销合并语义 | 干净:根钥验证＋AccountID 匹配＋(PeerID,Seq) 去重＋per-PeerID 单调替换 | account.go:160-232(#138/#140) |
| #182 legacy 迁移边界 | 干净:per-root 条目仅 v>0 时优先;无条目时 legacy 生效;map 载入拷贝;account-nil 边退化良好 | account.go:100-127;account_nextseq_test.go(三测试) |
| salp-health.ps1 SYSTEM principal | 干净:脚本位置反解 AppData(不信 $env)+调度器优先 HEAL＋Start-Process 回退带 profile 环境修正——已知坑已在代码内处理 | salp-health.ps1:1-10,33-56 |
| voice 已知分界(音频帧 vs gossip 房态) | 分界未变且各自语义自洽;verifyFrameSig 双钥源回退符合 #69 修复;nonce 查重先于 high-water 推进(顺序正确,有注释);FIFO 4096 逐出正确 | service.go:311-318,353-380,406-430 |
| gossip 发送端 | 干净:三发送路径全 v2 | public_group_sync.go:483,553,600 |
| drive 快扫(#141-151 后) | 无新发现:sync_table 三阶在验收期已验;近期变更均在 node 侧(#172-175/#182) | plugins/drive/sync_table.go;git log |
| deploy-fleet 重试环 | 三节点各 attempt 1-2＋本地 HEAL 回退(健康脚本路径)结构完好;瞬态漏部署复跑即齐(#122 语义保持) | deploy-fleet.sh:34-79 |

## 3. 未来轮次排队建议(优先序)

1. **脚本健壮性束**(F1+F2+F11,一次 PR):baseline 非空校验/重试＋原子写；hub 推送容错或顺序调整;ver_c3743 删重复行。——P2 领衔,最高优先。
2. **mesh-health probe 分类**(F3):401/解析失败独立日志,不触发重启。
3. **voice 严格模式束**(F6+F7+F8,一次 PR):epoch 回退拒绝(或文档化)＋stale 注释＋ts=0 语义文档。
4. **dormant 接线期潜伏登记**(F4+F5):CAS/IPC 补 Enabled 门(现在一行成本)或登记为接线检查单。
5. **#182 崩溃窗**(F9):文档化或 save-state-first 重排。
6. **v1 兼容 sunset**(F10):登记条件或移除 v1 接收。

—— worker:salp-code(定向复审轮,12-28 16:20–16:55)
