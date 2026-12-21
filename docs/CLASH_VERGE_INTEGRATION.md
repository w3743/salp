# Salp 与 Clash Verge(mihomo)共存与纳入方案

> 2026-12-22 · 对照 v0.0.9+Phase 1 现状 · 证据来自双机实测(REPORT-3 §3 E3/E7)与本机配置取证

## 1. 会不会冲突:会,但冲突面具体且可绕

实测取证(2026-12-22,A=ARM64 本机 / B=AMD64 wangj@192.168.5.26,两端均运行 `verge-mihomo.exe`):

| 冲突面 | 证据 | 影响 | 严重度 |
| --- | --- | --- | --- |
| **fake-IP DNS 劫持** | verge 配置 `enhanced-mode: fake-ip`、`fake-ip-range: 198.18.0.1/16`、nameserver 走代理链(`https://1.1.1.1/dns-query#PROXY`);系统解析器为 198.18.0.2 | `public.easytier.top` → fake-IP `198.18.0.34`(流量进 mihomo TUN 再经上游代理,链路劣化时握手即断,REPORT-3 E3);`public.easytier.cn` → **NXDOMAIN**(easytier 内置解析器直接失败) | High(仅影响域名式 rendezvous) |
| **双 TUN 适配器** | `Get-NetAdapter`:`Mihomo (Meta Tunnel) Up` + `et_4_uewh (easytier) Up` | 默认路由归属不明确;Phase 3 Wintun 加入后需路由/DNS 协调(见 §3.3) | Medium(当前 mesh 未受影响) |
| **端口冲突** | verge 默认 mixed 端口(7890/7897)vs salp 8848/8810/11010–11012/17913/17914/18848 | **无重叠**,实测无冲突 | None |
| **地址段冲突** | fake-IP `198.18.0.0/16` vs 虚拟局域网 `10.199.0.0/24` | 无重叠 | None |

**当前可用配置**(已验证):salp mesh 走 **IP 字面量中继** `SALP_PUBLIC_RELAYS=tcp://149.248.3.241:11010`,绕开 fake-IP/NXDOMAIN 两个坑;双机 TCP/UDP 隧道与群聊均正常(REPORT-3、Phase 1 验收)。

## 2. 共存规则(立即可用,零代码)

1. **salp 中继/对端一律用 IP 字面量**(现状做法)。域名式 rendezvous 在 fake-IP 环境下不可靠。
2. **verge 侧**:`fake-ip-filter` 增加 `easytier.top`、`easytier.cn`(或 `+_easytier.top`),使这些域名解析为真实 IP 而非 fake-IP;或为 salp 中继 IP 段加 DIRECT 规则。
3. **不要**把 salp 虚拟局域网段(未来 `10.199.0.0/24`)写进 mihomo 的代理规则——让它走 salp 自己的 Wintun/路由。
4. 排查顺序沿用 REPORT-3 教训:**监听归属 → 防火墙 → 路由/代理(TUN 双适配器)→ 传输 → 准入 → 业务**。

## 3. 纳入方案(分阶段,含许可证结论)

### 3.1 Stage 1(本文档):共存指引
零代码。上表即结论。

### 3.2 Stage 2(Phase 2 运输层):**可选代理出口**
salp 运输层增加可选配置(如 `relay_proxy` / `SALP_RELAY_PROXY`):当直连 UDP 被 NAT/防火墙阻断时,经 verge 的 mixed 端口(`127.0.0.1:7897`,SOCKS5/HTTP)拨号中继与对端。实现于 `pkg/transport`(easytier 边界内),不改变默认路径。

### 3.3 Stage 3(可选发行资产):**捆绑 mihomo 核心,不捆绑 Verge GUI**
- **mihomo 核心**:MIT 许可,单 Go 二进制,可作 salp 发行包的**可选资产**(遵守 AGENTS.md 源码与制品分离:二进制进 Release assets,不进 Git)。为"无 verge 环境下的代理出口"提供内核。
- **Clash Verge Rev GUI**:GPL-3.0(Tauri 应用)。**不**并入 salp 发行包——许可清洁(独立安装即可)、体积重、且用户通常已在运行它;若需捆绑则作为独立安装器分发,避免许可传染争议。
- **Phase 3 路由协调**:Wintun 适配器加入时,verge 的 TUN 默认路由与 salp 的 `10.199.0.0/24` 具体路由并存(具体路由优先);DNS 上 salp 虚拟段不进入 mihomo 解析链。验收矩阵(设计文档 §7)增加"verge 运行中"的双机复测项。

### 3.4 否决记录
- **把 Verge GUI 编进 salp 主程序**:否决。GUI 与网络内核职责不同;salp 只需要"代理出口"能力,不需要 GUI 的订阅/规则管理界面;GPL-3.0 与 salp 现有许可分层(LICENSE_LAYERS.md)需单独评估,收益不抵成本。
- **让 mihomo 承载 salp mesh 全部流量**:否决。mesh 的 UDP 打洞/中继对延迟敏感,经 mihomo 代理链引入 RTT 与单点(见 E3 握手断裂)。

## 4. 验收挂接

- Phase 2 验收矩阵增加:verge 运行中 + 域名式 rendezvous(预期:经 fake-ip-filter 或代理出口恢复)。
- Phase 3 验收矩阵增加:verge TUN 与 salp Wintun 并存时的路由/DNS 负向断言(虚拟段不被 mihomo 代理、默认路由不被 salp 劫持)。