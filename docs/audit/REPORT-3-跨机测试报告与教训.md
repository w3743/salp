# Salp 跨机测试报告 III:双机实测、问题清单与教训

- **测试日期**:2026-12-21
- **测试角色**:omp 扮演 salp 用户,SSH 控制两端电脑
- **基线**:v0.0.9(仓库 HEAD `511fe54`,与 tag v0.0.9 一致)
- **前序报告**:REPORT-1(漏洞清单,70 项)、REPORT-2(修补方案)同目录

## 0. 测试环境

| 端 | 机器 | 架构 | 身份 | 控制方式 |
| --- | --- | --- | --- | --- |
| A | 本机(WLAN 192.168.5.37) | Windows ARM64 | S3743 | 本地 + o2ctl 受监管进程 |
| B | C3743(WLAN 192.168.5.26,另有 10.126.126.50) | Windows AMD64 | wangj | SSH(BatchMode key) |
| 中继 | relay-us(Vultr 149.248.3.241) | Linux amd64 | root | SSH |

两端各有:easytier-gui(占用 TCP 11010)、Mihomo TUN(fake-IP DNS,全部流量经其转发)、salp 桌面 profile(`%APPDATA%\salp\desktop`)。测试使用独立 profile(card1-a/c/d/e/g/h)与 v0.0.9 官方发布二进制(amd64/arm64,SHA256SUMS 校验通过)。

## 1. 结果总表

| 功能 | 跨机结果 | 证据/备注 |
| --- | --- | --- |
| 加入与身份(设备码→邀请→join) | ✅ | 两套 profile 均成功;LAN 与 VPS 拓扑各一次 |
| 连通探测 probe | ✅(修复环境后) | A↔B `connected:true latency_ms:11-15`(EasyTier P2P 直连);A↔VPS 198ms |
| IM 群聊文本 | ✅ | A→B 送达("cross-machine vps-relay test 180137") |
| IM 群聊图片 | ✅ | A→B,接收端 `image:true`(4x4 PNG) |
| IM 私信 | ⚠️ 未测 | 终端 API 无 DM 路由(ServeTerminal 仅 groups/*),疑为 TUI 专属 |
| 网盘 Drive | ❌ 未闭环 | B 端 `/api/files` 空、download "unknown file";文件表与分片仅本机 |
| 语音 Voice | ⚠️ 部分 | 本地 join/rooms 正常;B 端 rooms 空——房间状态不跨机;音频为 UI 壳 |
| SOCKS5/隧道 | ⚠️ 未测 | 非内置插件(内置仅 im/drive/ledger/voice),需 plugin install |
| 更新与邻居分发 | ❌ | v0.0.8 节点在 mesh 上检查更新,未发现 v0.0.9(见 F4/F10) |
| MCP/CLI | ✅ | `salp mcp` initialize+tools/list 正常;CLI 全链路正常 |
| LAN 发现(/api/network/nearby) | ❌ | 恒返回空候选(见 F1) |
| autolisten 端口共存 | ❌ | Windows 下 11010 双重绑定,不回退 11011(见 F2) |

## 2. 产品问题清单(本轮实测新发现)

| ID | 严重度 | 问题 | 证据 |
| --- | --- | --- | --- |
| F1 | Medium | `/api/network/nearby` 恒空:`serveLANOnboardUDP`/`sendLANOnboardBeacon` 零生产调用方,TUI「发现附近设备」依赖此端点 | 代码走查 + 两端实测 `{"candidates":[],"listen_port":0}` |
| F2 | Medium | autolisten 在 Windows 报告 listen_port=11010,尽管 easytier-gui 已持有该端口:Go/easytier 绑定带 SO_REUSEADDR 不报"地址占用",回退链(11010→11011→11012)不触发;新连接归属不明(B→A 连接呈 TIME_WAIT churn,疑被 GUI 接管) | netstat 双 LISTENING(10488+20104);LAN 计划验收表"端口共存"行预期公告 11011 |
| F3 | Low | `join` 返回 `joined:true` 且 `fabric_ready:true`,而实际 fabric 链路已死;只有 probe 能揭示真相。加入成功≠链路可用,UX 应提示探测 | card1-b/e 实测:join ok + probe false(overlay_or_admission) |
| F4 | High(发行) | v0.0.9 GitHub Release 缺 `official-fallback-v2.json`(v0.0.8 有,sequence=8)→ 旧节点无法经官方索引发现 v0.0.9 | releases API 资产列表对比 |
| F8 | Medium | Drive 跨机未接线:`ProtocolDrive` 常量与 `Serve` 处理器存在,但节点侧无注册/拉取路径;`ReadFile` 纯本机,文件表不跨机同步 | grep ProtocolDrive 零外部引用;B 端 files 空/download 404 |
| F9 | Low | Voice 房间状态仅本机:A join 房间后 B 端 rooms 空;协议帧摄入口为死代码(与审计 L10 一致) | B 端 `/api/desktop/voice/api/rooms` 实测 |
| F10 | Medium | 更新发现断裂(F4 的后果):v0.0.8 节点在 mesh 上 `/api/update/check` 跑完,last_checked 刷新,但 core_sequence 恒 0、无暂存;邻居分发也未送达 | salpH(v0.0.8)实测 |

审计 REPORT-1 的 4 个 High(SALP-H1 WASM 引擎超时失效、H2 Go wasip1 插件生命周期三重故障、H3 群聊发送者可伪造、H4 签名转账无去重)仍待修——见 §4 修复计划。

## 3. 环境阻塞(非产品缺陷,但阻断验收)

| ID | 问题 | 处置 |
| --- | --- | --- |
| E1 | Windows 防火墙对**所有** salp 二进制建了 Inbound **Block** 规则(TCP/UDP Query User 规则,疑似历史上在弹窗点了"取消");easytier-gui 为 Allow。入站连接被静默丢弃 | 需用户在弹窗点"允许"或管理员改规则;**未解决,LAN 双机验收仍受阻** |
| E2 | easytier-gui 两端均占 TCP 11010(Session 0,无法 kill) | 与 F2 叠加;LAN 监听归属不明 |
| E3 | 官方 EasyTier 中继从用户网络不可达:`public.easytier.top` TCP 通但 easytier 握手"conn closed during wait handshake response"(经 Mihomo fake-IP 路径);`public.easytier.cn` easytier 内置 DNS 解析超时(2s) | 绕行:`SALP_PUBLIC_RELAYS=tcp://149.248.3.241:11010`(用户 VPS 上的 salp 节点兼作会合点)→ mesh 建立,A↔B P2P 11ms |
| E4 | VPS ufw INPUT DROP 默认阻断 11010 | 已 `ufw allow 11010/tcp+udp` |
| E5 | B 端 `start /min` 派生进程随机死亡(OpenSSH job 回收),`salp desktop --autostart` 前台运行正常 | 改用受监管 ssh 会话(`ssh -n ... &` job) |
| E6 | 版本错配:B 用户 profile 原为 v0.0.8,A 为 v0.0.9-dbg(后统一换装 v0.0.9 发布版) | 已对齐;跨机群聊广播需两端同版本(v0.0.9) |
| E7 | Mihomo fake-IP DNS(198.18.x)+ TUN 全量接管,与 easytier 内置解析器/连接路径相互作用异常 | 未深究;改用自定义中继后绕开 |

## 4. 修复计划(一漏洞一 helium 会话)

每个问题独立工作树(`git worktree` 自 v0.0.9),独立 `agy -p` 会话(gemini-helium-high),互不共享上下文;omp 负责评审、回归(`pwsh ./scripts/regression.ps1`)与合并。

| 会话 | 对象 | 分支 / 提交 | PR | 状态(2026-12-21) |
| --- | --- | --- | --- | --- |
| H12 | SALP-H1+H2(REPORT-2 §1.1 同组,同域代码拆分会冲突,故合并一会话) | `fix/h12-wasm` / `22ee1c1` | #47 | ✅ 已合并 main(squash) |
| H3 | SALP-H3 | `fix/h3-group-sender` / `00e1e97` | #45 | ✅ 已合并 main(squash) |
| H4 | SALP-H4(+L12/L13/L14) | `fix/h4-transfer-dedup` / `5b21ef8` | #46 | ✅ 已合并 main(squash) |
| F1 | 本轮发现 | `fix/f1-nearby` / `5d5e0e1` | #43 | ✅ 已合并 main(squash;CI 首跑 flaky,重跑转绿) |
| F2 | 本轮发现 | `fix/f2-port-coexist` / `972c183` + 后续 `7f22e17` | #44 | ✅ 已合并 main(squash,CI 双绿)。根因:(1) Linux 真实 bug——exclusive 双族绑定在 V6ONLY=false 下自冲突,空闲端口误报占用;(2) Windows CI「挂起」实为 wazero 冷编译嵌入 WASM 超过测试 5s 期限(本地可复现)。修复:显式族选择(tcp4/tcp6+V6ONLY)+ 零-WASM 快速测试 + 预热;WSL Linux 实测通过 |

修复方式:每会话独立 worktree(自 v0.0.9)+ 独立提示词(缺陷描述 + REPORT 证据路径 + 约束 + 回归门禁);omp 评审 diff 并独立重跑 gofmt/vet/go test 复验。合并顺序建议 F1→F2(lan_onboarding 相邻文件)→H3/H4/H12(域独立)。

F8/F9/F3/F10 为特性级缺口,已开 Issue(#37/#38/#39 及 #36),不与安全修复混做;审计 P0 批次跟踪见 #40。

## 5. 发行与管理规划(omp 职责)

1. **v0.0.9 补发清单**(Issue #36):重新生成并签名 `official-fallback-v2.json`(sequence=9),作为 v0.0.9 release 资产补传或随 v0.0.10 发布;否则所有旧节点的更新发现持续断裂(F4/F10)。**当前阻塞**:生产根私钥位置待确认——CI 变量 `SALP_FALLBACK_ROOT_PUBLIC_KEYS` 的 3 根(swJM…/9mdCl…/o-ixx…,发布二进制内嵌)对应的私钥不在本机 `~/.salp-root-keys-v2`(那是 12-15 生成的另一套,验不过线上 v0.0.8 清单)、不在 relay-us/B、无近期 shell 记录。v0.0.8 清单为今日 15:40 所签,签名者需指认密钥位置。
2. **版本规则**(沿袭 RELEASE_AND_HOSTING「谦虚版本」):双机离线组网、消息/文件持久化、跨路由、72h 稳定四项真机验收通过前,保持 v0.0.x 小步递增。
3. **Issue 化**:F1/F2/F3/F8/F9/F10 各开一个 Issue(复现步骤+证据引用本报告);审计 70 项按 REPORT-2 的 P0/P1/P2 分层排期。
4. **发布检查单**(新增):release 资产必含 SHA256SUMS + official-fallback-v2.json(签名序列递增);发布后在双机环境跑一次更新发现冒烟。
5. **双机验收卡**(ROADMAP 首张卡)状态:手动对照未完成——受阻于 E1/E2;环境处置建议见 §6。

## 6. 教训(持续累积)

1. **先清环境,再信代码**:本轮所有"失败"最终都指向环境(防火墙 Block 规则、GUI 抢端口、代理 TUN 破坏 easytier 握手、VPS ufw)。排查顺序应为:监听归属→防火墙→路由/代理→传输→准入→业务(与 LAN 计划的排查顺序一致)。
2. **joined=true 会说谎**:`fabric_ready`/`joined` 是配置态,不是链路态;`probe` 是唯一诚实信号。产品应在 join 响应中携带链路状态或提示探测(F3)。
3. **"已实现未接线"是系统性模式**:审计发现 16 个 dormant 子系统;本轮实测再次命中(nearby 端点、drive 协议、voice 房间同步)。单元测试全绿≠端到端可用;双机实测是唯一的接线检验。
4. **发布清单是功能的一部分**:缺一个签名清单文件,更新发现整体静默失效(F4→F10)。发布检查单必须机器校验,不能靠人记。
5. **调试工具要随车**:仓库里未提交的 SALPDEBUG 日志与 `cmd/etprobe` 是本轮破局关键(etprobe 直接复现 easytier 握手失败)。建议:etprobe 入仓库、SALPDEBUG 日志合入 main。
6. **一漏洞一会话 + 独立工作树**:防止上下文暴涨与合并冲突;omp 持有评审与回归,修复会话只碰自己的分支。
7. **Windows 特殊性**:(a) SO_REUSEADDR 双重绑定掩盖端口抢占;(b) 防火墙 Query-User 规则一旦点"取消"即永久 Block,需用户显式修正;(c) cmd 的 `set /p` 解析期展开与 URL 中 `&` 需特殊处理;(d) 跨架构测试必须同版本对照。
8. **SSH 控制多机的进程生命周期**:B 端派生进程随机死亡;受监管会话(保持 ssh 连接)比 `start` 派生可靠。自动化验收脚本应使用受监管进程。

## 7. 复现要点

```bash
# A 端节点(受监管)
SALP_PUBLIC_RELAYS="tcp://149.248.3.241:11010" salp desktop --autostart
# B 端(受监管 ssh)
ssh wangj@192.168.5.26 'set "SALP_PUBLIC_RELAYS=tcp://149.248.3.241:11010" && salp desktop --autostart'
# 探测
curl -s -X POST -H "Authorization: Bearer $TA" http://127.0.0.1:8848/api/network/probe
# 群聊
curl -s -X POST -H "Authorization: Bearer $TA" -H "Content-Type: application/json" \
  -d '{"group_id":"public","text":"hello"}' http://127.0.0.1:8848/api/desktop/im/groups/send
```

VPS 侧:`/root/salp-test desktop --autostart --data-dir /root/salp-vps --api-port 18848`,`/api/network/autolisten` → 11010,`/api/network/create {"network_name":"vps-test"}`。