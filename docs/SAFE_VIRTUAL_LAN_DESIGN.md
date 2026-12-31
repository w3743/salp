# Salp 安全虚拟局域网（Zero-Trust LAN）架构设计

> 设计稿 · **Phase 0 已完成（2026-12-22，见 §9）**，Phase 1 已合入（`#51`，`v0.0.10+`） · 首批验证平台为 Windows（amd64 / arm64） · 总进度见 [FOUNDATION_DELIVERY_PLAN.md](FOUNDATION_DELIVERY_PLAN.md)

本文设计一种在 Salp 上提供**接近真实局域网体验**（Steam 本地网络游戏文件传输、任意局域网游戏自动搜房与低延迟联机）、同时**严格守住 Salp 零信任安全边界**的虚拟局域网架构。

按 [AGENTS.md](../AGENTS.md) 约定：在联网、安全、贡献、插件及自动更新等基础底座完成真实双机闭环前，本文能力不进入“可用”宣称；任何多设备协作子阶段未通过双节点真机验收前，均维持 `未测` 状态。

---

## 1. 背景、目标与体验边界

### 1.1 目标

1. **体验对齐物理局域网**：私网成员获得同网段虚拟 IPv4 地址（固定为 `10.199.0.0/24`），Steam 与现代局域网游戏可直接将其识别为同网段设备，免去逐款游戏手填端口映射。
2. **自动发现与低延迟传输**：自动捕获并定向中继已授权进程（如 `steam.exe`、联机游戏进程）的局域网发现广播，并通过认证加密的 UDP/Datagram 数据面承载 IP 包，规避 TCP-over-TCP 重传抖动。
3. **安全性高于真实物理局域网**：物理家庭局域网默认信任同网段所有设备与端口；本设计要求**默认拒绝入站、强身份认证、源 IP 防伪造、系统高危端口硬封死、主进程零提权、按需限时开启**。

### 1.2 客观边界（诚实说明，不夸大）

| 边界项 | 说明 |
| --- | --- |
| **首次安装需要一次 UAC 授权** | 操作系统内核强制规定创建虚拟网卡与写入网卡地址/路由需要特权；本设计只能做到“安装一次极简特权 Helper，日常主程序零提权”，做不到纯绿色免授权创建真网卡。 |
| **跨公网延迟受 NAT 与中继约束** | 当双方均为对称型 NAT 无法打洞直连（且无可用 IPv6）而回退中继时，延迟与吞吐受限于中继节点带宽与线路；UI 必须诚实显示当前路径（直连 / 中继）与实测延迟。 |
| **极少数老式 L2 / IPX 协议不适用** | 本设计采用纯三层（L3）TUN，仅承载 IPv4（及后续可扩展 IPv6）TCP/UDP；依赖二层以太网帧或 IPX 协议的远古游戏不在支持范围内。 |
| **放行游戏服务端自身漏洞** | 网络层安全无法消除被显式放行应用本身的漏洞；若好友设备被控且你正允许其访问某款游戏的服务端端口，风险仍在会话窗口内，因此坚持“仅授权可信成员 + 限时会话”。 |

---

## 2. 方案对比：为什么不直接开启底层 EasyTier TUN

| 维度 | 当前状态（v0.0.9） | 裸开底层 EasyTier TUN | Salp 零信任虚拟局域网（本设计） |
| --- | --- | --- | --- |
| **实现现状** | 仅进程内用户态 TCP Overlay；[plugins/tunnel](../plugins/tunnel/tunnel.go) 与 [plugins/socks5](../plugins/socks5/socks5.go) 未接入主程序，无系统虚拟网卡 | 在 [adapter.go](../pkg/transport/easytier/adapter.go) 中放开底层虚拟网卡 | **TUN-over-Salp**：底层 EasyTier 保持无 TUN 纯用户态，虚拟网 IP 包全部经 Salp 认证通道承载 |
| **Steam 本地传输 / 自动搜房游戏** | 不支持 | 支持 | 支持（含进程感知广播白名单中继） |
| **成员认证与即时撤销** | 应用层 mTLS 1.3 + `AdmissionCert` + CRL（[SECURITY.md](../SECURITY.md)） | **绕过 Salp 认证层**；若误开在 `salp-public-v1` 则陌生人可直接触达虚拟 IP，即使独立私网也受限于全局 `network_secret` | 100% 复用 Salp mTLS 1.3、`AdmissionCert` 与 CRL 撤销，撤销即断 IP 层 |
| **本机端口暴露面** | 无系统网卡入站 | **整机暴露**：任何成员可扫描本机绑定 `0.0.0.0` 的 `445/SMB`、`135/RPC`、`3389/RDP`、本地服务 | **默认拒绝 + 高危端口硬封死 + 进程感知白名单** |
| **进程权限** | 普通用户 | 整个 `salp` 主进程与插件宿主被迫提权，漏洞爆炸半径扩大至整机 | **特权分离**：仅极简 `salp-tun-helper` 持特权，主进程与插件/WASM 宿主保持普通用户权限 |
| **广播与路由安全** | 无系统网卡广播/路由变更 | Windows 自动向外广播 NetBIOS/LLMNR/mDNS/SSDP；远端可宣告错误路由劫持流量 | 纯 L3 + **写死 `/24` 网段路由**（禁止远端路由宣告与默认网关）+ 丢弃系统噪音广播 |
| **协议性能** | 仅 TCP 流（[transport.go](../pkg/transport/transport.go)） | 底层自带 UDP/P2P 转发 | 新增认证加密 UDP/Datagram 数据面，避免 TCP-over-TCP 熔断 |

结论：绝不能为了省事直接打开底层 EasyTier 的 TUN，否则会破坏 Salp 已建立的认证、隔离与最小权限防线。

---

## 3. 总体架构：特权分离 + 进程感知零信任虚拟局域网

```mermaid
flowchart TD
    subgraph UserSpaceApp["用户态应用（普通进程）"]
        Steam["steam.exe / 联机游戏进程"]
    end

    subgraph KernelNet["操作系统网络栈（加固配置）"]
        TUN["虚拟网卡 10.199.0.x/24<br/>(Public 配置 · 解绑 SMB/NetBIOS)"]
    end

    subgraph PrivHelper["极简特权 Helper: salp-tun-helper（最小权限边界）"]
        Helper["仅负责: 创建 Wintun/TUN · 写死 /24 路由 · 原始 IP 帧收发<br/>(无业务逻辑 · 无插件宿主 · 禁改默认网关)"]
    end

    subgraph SalpMain["Salp 主进程（普通用户权限）"]
        IPBind["源 IP ↔ PeerID 强绑定校验"]
        Filter["默认拒绝状态包过滤器 (Conntrack)<br/>+ 高危端口硬封死黑名单"]
        ProcAware["Windows 进程感知授权引擎<br/>(TCP/UDP 端口表 → 可执行文件路径)"]
        BcastRelay["发现广播白名单中继<br/>(丢弃 OS 噪音 · 仅单播转发授权进程发现包)"]
        CtrlPlane["控制面: StreamMux mTLS 1.3<br/>/salp/official/lan-tun/1.0 (AdmissionCert + CRL)"]
        DataPlane["数据面: 认证加密 UDP/Datagram 通道<br/>(P2P 直连优先 · 显式中继回落)"]
    end

    subgraph PeerSide["远端已授权私网节点"]
        Remote["Peer B（同样经 mTLS / CRL / 防伪造 / 包过滤）"]
    end

    Steam <--> TUN
    TUN <--> Helper
    Helper <-->|"受限 ACL IPC (命名管道 SDDL / Unix Socket)"| Filter
    ProcAware --> Filter
    ProcAware --> BcastRelay
    Filter <--> IPBind
    BcastRelay <--> IPBind
    IPBind <--> DataPlane
    CtrlPlane -.->|"会话建立 · IP 租约 · 密钥协商 · 撤销断连"| DataPlane
    DataPlane <--> Remote
    CtrlPlane <--> Remote
```

### 3.1 关键职责拆分

1. **极简特权 Helper（`salp-tun-helper`）**
   - 仅承担三项原子动作：创建/销毁 TUN 设备（Windows 下为 Wintun）、绑定固定私网段地址 `10.199.0.x/24`、在网卡与 IPC 之间搬运原始 L3 IP 帧。
   - **硬性禁令**：不解析应用协议、不访问外网、不加载任何第三方或 WASM 插件、不读取 Salp 密钥或 IM/Drive 数据、**硬编码拒绝设置 `0.0.0.0/0` 默认网关或非 `10.199.0.0/24` 的子网路由**。
2. **Salp 主进程（普通用户权限）**
   - 所有密码学身份校验、策略裁决、包过滤、进程识别、广播中继和会话生命周期都留在普通用户态执行。
   - 控制面复用现有 `StreamMux`（双向 TLS 1.3 + `AdmissionCert` + CRL），注册专用协议 `/salp/official/lan-tun/1.0`，负责：会话协商、虚拟 IP 租约签发、数据面会话密钥协商/轮换、发现规则同步与即时撤销通知。
   - 数据面采用认证加密 UDP/Datagram 通道搬运 L3 IP 帧（避免 TCP-over-TCP）；仅在 UDP 完全不可达时允许**显式标注**的降级回落，且必须在 UI 标明可能存在抖动。

---

## 4. 安全威胁模型与硬防线对照表

| 编号 | 威胁场景 | 潜在后果 | 强制缓解措施 |
| --- | --- | --- | --- |
| **T1** | 公共网络 `salp-public-v1` 陌生人接入 | 陌生设备扫描或攻击本机虚拟网卡 | 虚拟局域网仅允许绑定显式私网成员关系；拒绝为公共群节点签发或接受 `/salp/official/lan-tun/1.0` 会话，严格校验 `AdmissionCert` 与网络 ID。 |
| **T2** | 已撤销成员滞留访问 | 踢出群成员后仍可在 IP 层联机或探测 | 控制面监听 CRL 更新与成员撤销事件；一旦某 `PeerID` 被撤销，立刻销毁其数据面会话密钥、注销 `IP ↔ PeerID` 映射并丢弃后续全部帧。 |
| **T3** | 源 IP 欺骗（IP Spoofing） | 恶意成员伪装成另一位好友的虚拟 IP 绕过点对点规则 | 入站 IP 帧在进入过滤器前强制校验：`IPv4.SrcIP == authenticatedPeerAssignedIP`；不匹配直接丢弃并计入审计。 |
| **T4** | 本机高危端口与内网横向扫描 | 暴露 SMB/RPC/RDP、Salp 回环管理 API 或扫描家庭路由器 | 1) **永久硬拒绝黑名单**（不可被普通规则覆盖）：TCP/UDP `135`、`137–139`、`445`、`3389`、`5353`、`5355`、`1900`、`5985–5986`，以及 Salp 本机回环管理 API 端口；2) 除黑名单外默认拒绝入站（Default-Deny），仅放行出站 Conntrack 回包与已授权白名单/进程规则；3) 严格拒绝发往非 `10.199.0.0/24` 目标（如家庭内网 `192.168.x.x`、回环 `127.0.0.1`）的转发流量（与 [egress/policy.go](../pkg/transport/egress/policy.go) 一致保持私网隔离）。 |
| **T5** | 特权进程漏洞扩大爆炸半径 | 主程序或插件/WASM 漏洞演变为整机 SYSTEM/root 沦陷 | 特权分离：`salp` 主进程与插件宿主不提权；`salp-tun-helper` 仅暴露极窄 IPC 帧接口并校验调用方身份与 SDDL/UID；按需启停，非会话期不创建虚拟网卡。 |
| **T6** | 远端路由劫持与中间人（MITM） | 恶意节点宣告 `0.0.0.0/0` 或内网段劫持全机流量 | 纯 L3 TUN；Helper 硬编码仅允许配置单一固定网段 `10.199.0.0/24`，完全忽略任何来自对端的路由宣告字段；数据面帧经 AEAD 认证加密并绑定会话密钥与重放窗口。 |
| **T7** | Windows 系统广播泄露与广播风暴 | 向外泄露主机名、共享名、打印机信息或拖垮隧道带宽 | 对 `255.255.255.255`、子网广播及 `224.0.0.0/4` 组播默认全丢弃；仅放行**归属已授权进程**且符合发现白名单的报文（如 Steam 局域网发现 UDP `27036`、游戏局域网搜房广播），并按源节点和端口做限速与去重，转为对当前会话成员的加密单播转发。 |
| **T8** | UDP 放大反射与内存/会话 DoS | 耗尽宿主机端口、内存或打满带宽 | 入站/出站 Conntrack 表设置硬上限、空闲超时与单 Peer 令牌桶限速；广播中继严格禁止放大回环（收到的中继广播不再二次转发）；数据面单帧遵守 MTU 上限，拒绝异常分片洪水。 |
| **T9** | 自动更新/回退被驱动句柄阻塞 | 升级失败无法替换二进制或回退 `.old` 失效（违反 [RELEASE_AND_HOSTING.md](RELEASE_AND_HOSTING.md)） | 自动更新暂存完成后、退出替换前，先有序关闭虚拟局域网会话并通知 `salp-tun-helper` 销毁 TUN 设备释放文件句柄；Helper 与主程序版本协议带兼容检查，升级异常时仍可回退旧版或以无 TUN 模式安全启动。 |

---

## 5. 对接现有仓库的技术细化

### 5.1 传输层扩展与许可证隔离

- **现状锚点**：
  - [pkg/transport/transport.go](../pkg/transport/transport.go) 当前定义了 `OverlayBackend`（仅 `Dial`/`Listen` TCP 流）和 `StreamMux`（仅可靠流）。
  - [pkg/transport/easytier/adapter.go](../pkg/transport/easytier/adapter.go) 是唯一允许导入 `easytier-go` 的包，用于遵守 [LICENSE_LAYERS.md](LICENSE_LAYERS.md) 的 LGPL-3.0 隔离边界。
  - [pkg/transport/ipv6/punch.go](../pkg/transport/ipv6/punch.go) 中已有部分 UDP 打洞辅助代码，但目前未接入生产路径（见 [SECURITY.md](../SECURITY.md)）。
- **扩展策略**：
  1. 在 `pkg/transport` 新增可选接口 `DatagramTransport`（收发带 `PeerID` 标识与大小上限的加密数据报，附带路径类型 `direct`/`relay` 与当前 RTT），避免强迫所有后端立刻实现。
  2. 先在 Phase 0 探针验证 `easytier-go` 是否能在无 TUN 模式下暴露用户态 UDP/Datagram 通道，或评估在 Salp 层基于现有身份密钥与直连探测（如复用/改造 `pkg/transport/ipv6/punch.go` + 显式 UDP 中继）构建独立的 AEAD UDP 数据面；**任何 EasyTier 类型不得泄露到 `pkg/transport/easytier/` 之外**。
  3. 仅在会话建立时通过 `StreamMux` 的 `/salp/official/lan-tun/1.0` 完成控制面握手、AEAD 会话密钥派生（如双向独立密钥 + 递增 nonce 防重放）与虚拟 IP 分配。

### 5.2 虚拟地址空间与状态过滤引擎

- **地址段**：硬编码保留 `10.199.0.0/24`（后续若私网超过 250 台设备再显式演进版本协议，不接受对端动态扩大掩码）。
- **地址绑定**：由私网所有者/协调节点确定性分配或依据 `PeerID` 哈希无冲突协商后经控制面确认，维护不可伪造的 `peerID ↔ virtualIP` 双向映射表；冲突时拒绝上线并报错，禁止静默抢占。
- **过滤引擎（用户态 L3 状态防火墙）**：
  - 报文解析最小化：仅支持 IPv4（TCP/UDP/ICMP Echo 受控），非法长度、异常选项、非预期协议号一律丢弃。
  - 规则优先级（从高到低）：
    1. **源 IP 校验**：入站 `SrcIP != 对端绑定的 virtualIP` → 丢弃。
    2. **系统高危端口与噪音广播硬黑名单** → 丢弃（任何 preset 或用户勾选均不可覆盖，Salp 本机回环管理 API 端口动态加入黑名单）。
    3. **出站 Conntrack**：本机主动发起的 TCP/UDP 会话记录 5 元组与时间戳，仅放行匹配状态的回包；会话表设上限与空闲回收。
    4. **已授权进程/预设规则**：匹配目标端口所属进程（见 5.3）且对端 `PeerID` 处于当前会话授权列表中 → 放行。
    5. **兜底策略**：默认拒绝（Default-Deny）。
- **内置会话预设（减少玩家手工配置）**：
  - **Steam 本地网络游戏文件传输**：放行进程识别为 `steam.exe` 的本地传输端口（如 TCP `27040`、发现 UDP `27036`）并仅限指定好友。
  - **局域网联机游戏会话**：限时会话（默认 4 小时，可手动续期或退出游戏自动关闭），支持从“当前正在监听局域网端口/发送发现广播的进程”中一键勾选放行，例如 Minecraft、泰拉瑞亚或其他局域网联机游戏。
  - **自有设备私网模式**：仅限同一账号下已核验的自有设备之间，仍保留高危端口硬封锁，如需访问远程桌面/文件共享须由用户二次显式确认（不在默认预设内）。

### 5.3 Windows 进程感知授权引擎

- 通过 Windows 系统 API（`GetExtendedTcpTable` / `GetExtendedUdpTable` 搭配 `QueryFullProcessImageNameW`）将本机 TCP/UDP 监听端口及 UDP 广播源端口实时归属到具体 PID 与可执行文件路径（含进程签名信息作为辅助展示）。
- **交互体验**：玩家不需记忆“TCP 27040 / UDP 27036”，而是看到“发现 `steam.exe` 正在请求局域网发现”或“检测到 `<游戏>.exe` 正在监听联机端口，是否允许好友 A 接入本次会话？”。
- **缓存与安全回落**：
  - 对短期活跃的 `(proto, localPort) → (pid, imagePath, startTime)` 做低频缓存，并结合进程创建时间防止 PID 复用误判。
  - 无法归属到具体进程、或路径位于异常临时目录的未知入站请求，一律遵循**默认拒绝**并给出明确提示。

### 5.4 Windows Helper 与虚拟网卡加固

- **驱动选型与合规**：采用成熟的 Windows 用户态 L3 驱动 Wintun；引入前必须核对驱动签名、分发条款并更新 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)，严禁将编译出的驱动二进制或 `.exe` 直接提交进 Git 仓库（遵守 [AGENTS.md](../AGENTS.md) 源码与制品分离）。
- **受限 IPC 通道**：Helper 与 `salp` 主进程通过 Windows Named Pipe 通信，创建管道时显式设置严格 SDDL 安全描述符（仅允许创建该会话的当前用户 SID 与 SYSTEM 访问），并对客户端进程镜像/句柄进行基础校验；若后续性能分析显示管道拷贝成为瓶颈，再演进为受同一 ACL 保护的共享内存环形缓冲。
- **网卡系统级双保险**：
  - 创建虚拟网卡后自动将其 Windows 网络配置文件设置为 **Public（公用网络）**，利用系统防火墙作为第二层防线。
  - 默认禁用/解绑该网卡上的“Microsoft 网络文件和打印机共享（`ms_server`）”、“Microsoft 网络客户端（`ms_msclient`）”以及 NetBIOS over TCP/IP，从系统源头阻断 SMB 与主机名广播泄露。
- **生命周期与更新兼容**：
  - Helper 不常驻开启虚拟网卡；会话结束或 `salp` 主进程异常退出（通过管道断开检测）时，Helper 自动销毁虚拟网卡并清理路由。
  - 对接 `pkg/updater` 的退出替换流程：在执行 `.exe` 替换前先向 Helper 发送停止并等待驱动句柄完全释放；更新检查清单中新增 `salp-tun-helper` 的版本号与签名兼容性校验，确保回退 `.old` 时主程序与 Helper 行为一致或可安全降级禁用虚拟网卡。

---

## 6. 分阶段实施计划

每个阶段单独开特性分支并提交 PR，先通过阶段验收门禁再进入下一阶段。

| 阶段 | 名称 | 核心交付内容 | 权限/依赖变化 | 退出门禁 |
| --- | --- | --- | --- | --- |
| **Phase 0** | 前置基线与技术探针 | 1) 先完成 [ROADMAP.md](ROADMAP.md) 中的基础双机离线/私网基线；2) 验证 `easytier-go` 无 TUN 状态下 UDP/Datagram 能力及 Windows Wintun 调用链与签名要求；3) 核对许可证与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。 | 无代码变更或仅独立探针 | 形成明确的数据面选型结论（复用底层 vs 自建 AEAD UDP）与 Wintun 合规记录。 |
| **Phase 1** | 纯用户态最小闭环（端口映射 + 定向广播） | 把 [plugins/tunnel](../plugins/tunnel/tunnel.go) 接入节点与客户端（本地监听强制 `127.0.0.1`、房主端 `Targets` 白名单、强绑私网 `AdmissionCert` + CRL），并补齐白名单 UDP 端口转发与定向房间发现广播中继。 | **零提权、零驱动** | 两台真机在无虚拟网卡下跑通至少一款 TCP 游戏（如 Minecraft）与一款 UDP 联机游戏，未授权成员被拒绝。**2026-12-22 实现落地（feat/lan-tun-phase1）；数据面双机验收通过（替代游戏服务端）；真 Minecraft 会话未测。** |
| **Phase 2** | 认证加密 UDP/Datagram 数据面 | 在 `pkg/transport` 抽象并实现 `DatagramTransport`（AEAD 加密、防重放窗口、MTU/分片保护、限速、直连/中继状态与 RTT 上报），保持 LGPL-3.0 隔离边界。 | 仅用户态网络层 | 双节点真机测得吞吐、抖动、丢包恢复与 TCP-over-TCP 对比数据，撤销后秒断生效。 |
| **Phase 3** | Windows `salp-tun-helper` + 包过滤 + 进程感知引擎 | 拆出极简 `salp-tun-helper`（Wintun、写死 `10.199.0.0/24`、Public 配置、解绑 SMB/NetBIOS、SDDL 命名管道）；在主进程实现 `PeerID ↔ IP` 校验、高危端口硬封死、Conntrack 与 Windows 进程感知归属。 | 仅 Helper 安装需一次 UAC | 单机与双机回环测试通过所有安全负向断言（伪造源 IP、黑名单端口、异常路由宣告均被拦截）。 |
| **Phase 4** | Steam 与局域网游戏会话闭环 | 接入 `/salp/official/lan-tun/1.0` 控制面与 TUI/CLI 一键开关（Steam 预设 / 游戏限时会话）、显示直连/中继与延迟、异常退出自动毁网卡、对接自动更新停启 Helper 与 `.old` 回滚演练。 | 集成到桌面发行包（源码与制品分离） | **第 7 节双真机验收矩阵全部通过**。 |
| **Phase 5** | 跨平台适配（Linux / macOS） | 实现 Linux（`/dev/net/tun` + `SCM_RIGHTS` 交接 fd 后 Helper 退出）与 macOS（`utun`）Helper，以及对应平台的进程端口归属查询（`procfs`/netlink 与 `libproc`）。 | 平台相关 Helper | 对应平台双真机重复执行第 7 节核心正负向验收矩阵。 |

> **与 [plugins/socks5](../plugins/socks5/socks5.go) 的关系**：本设计聚焦“局域网设备互联与 Steam 本地游戏文件传输”。如需借用对端公网出口下载 Steam 内容，属于独立的高风险出口代理场景，不在本文主线内，仍需继续维持 [egress/policy.go](../pkg/transport/egress/policy.go) 对私网地址的严格封锁。

---

## 7. 双真机端到端验收矩阵（硬门禁）

固定两台真实 Windows 设备（A：AMD64，B：ARM64；随后交换角色复测），另备独立身份 C（未获授权或属于公共群 `salp-public-v1`）。以下各项在完成真实双机取证前状态一律保持 **`未测`**。

### 7.1 正向体验验收

| 用例 | 操作与预期结果 | 状态 |
| --- | --- | --- |
| **Steam 本地网络游戏文件传输** | A、B 加入同一私网并开启“Steam 本地传输”预设；B 安装 A 已有的游戏，Steam 识别到局域网传输来源并完成校验无损下载；界面显示真实路径（直连/中继）与吞吐。 | 数据面双机通过（替代 TCP 服务端 echo，2026-12-22）；Steam 真实传输未测 |
| **自动搜房类 TCP/UDP 局域网游戏** | 开启限时游戏会话并授权对应游戏进程后，B 在游戏内无需手动填 IP 即可自动发现 A 建立的局域网房间，稳定联机并记录 RTT 与丢包率。 | TCP/UDP 数据面双机通过（替代服务端 echo，2026-12-22）；真 Minecraft 会话未测 |
| **主进程普通权限与限时自动销毁** | 验证 `salp` 主进程运行于非管理员令牌；会话到达限时上限或手动关闭后，虚拟网卡与 `10.199.0.0/24` 路由立即移除；模拟强制结束 `salp` 主进程，Helper 也能自动回收网卡。 | 未测 |
| **自动更新停启与回退演练** | 在会话运行或刚刚关闭后触发签名更新替换流程，确认 Helper 正确释放驱动句柄、更新成功且能按 `.old` 回退到旧版继续安全启动。 | 未测 |

### 7.2 负向安全红线验收（任一失败即阻塞发版）

| 用例 | 操作与预期结果 | 状态 |
| --- | --- | --- |
| **陌生人与公共群拒连** | 第三台设备 C（未入私网或仅在 `salp-public-v1`）尝试发起 `/salp/official/lan-tun/1.0` 会话或探测 A 的虚拟 IP，必须 100% 被拒绝。 | 真机通过（2026-12-22：公共节点无 overlay 路径，409 拒绝；准入层 100% 拒绝见单元测试） |
| **CRL 撤销秒断** | 会话进行中，在所有者端撤销设备 B 的成员资格并同步 CRL；验证 B 的控制面与 UDP 数据面立即中断，后续 IP 帧 100% 丢弃。 | 真机通过（2026-12-22：`revoked:true` 后拨号返回 `identity: revoked`；活会话切断见单元测试） |
| **高危端口与管理 API 硬封死** | 已授权好友 B 在会话开启期间主动扫描 A 的虚拟 IP TCP/UDP `135`、`137–139`、`445`、`3389`、`5985–5986` 及 Salp 本机回环管理 API 端口（及试图访问 A 所在物理内网 `192.168.x.x`），必须 100% 被用户态过滤器拦截，且包未进入内核服务。 | 未测 |
| **伪造源 IP 与异常路由丢弃** | 构造测试帧使 B 发送 `SrcIP` 为他人虚拟 IP 的报文，验证 A 侧直接丢弃；构造包含 `0.0.0.0/0` 或非 `10.199.0.0/24` 路由宣告的报文，验证 Helper 完全忽略，本机默认路由不变。 | 未测 |
| **系统噪音广播零泄露** | 在 A、B 虚拟网卡及转发链路上抓包检查，确认 Windows NetBIOS（137–139）、LLMNR（5355）、mDNS（5353）、SSDP（1900）等系统噪音未穿过 Salp 隧道泄露至对端。 | 未测 |
| **IPC 越权访问拦截** | 从另一个非当前会话用户的低权限测试进程尝试连接 `salp-tun-helper` 命名管道，必须被 SDDL ACL 直接拒绝。 | 未测 |
| **未授权进程隔离** | 在 A 上临时启动一个未列入授权列表的普通 TCP/UDP 测试监听程序，验证已授权好友 B 无法直接连入该端口。 | 未测 |

---

## 8. 参考文档

- [仓库协作约定与硬门禁](../AGENTS.md)
- [安全策略](../SECURITY.md)
- [项目状态（v0.0.9）](STATUS.md)
- [执行路线图](ROADMAP.md)
- [许可证分层](LICENSE_LAYERS.md)
- [第三方声明](THIRD_PARTY_NOTICES.md)
- [发布、镜像与回退](RELEASE_AND_HOSTING.md)

## 9. Phase 0 探针结论（2026-12-22）

### 9.1 数据面选型：**复用底层 `Instance.ListenPacket`**（不自建 AEAD UDP）

探针证据（easytier-go `v0.0.0-20261215033417-01905ce1bb82`）：

- `internal/host/host.go:340` `func (instance *Instance) ListenPacket(network, address string) (net.PacketConn, error)`——**无 TUN 模式下的用户态 UDP 数据报通道**，返回标准 `net.PacketConn`，可干净地包装进 `pkg/transport` 的 `DatagramTransport` 接口，EasyTier 类型不泄露出 `pkg/transport/easytier/`（LGPL-3.0 隔离边界保持）。
- easytier 数据面自带逐流传输安全与打洞能力（`P2PPolicy`/`HolePunchingPolicy` 已在公开 API），私网内帧经 network_secret 加密；Salp 控制面（`/salp/official/lan-tun/1.0`）负责会话租约、`PeerID ↔ virtualIP` 绑定与撤销。自建 AEAD UDP 需重做 NAT 穿透/中继/重放窗口，收益仅在于超出 mesh 的端到端加密——**暂不做**，若后续需要跨 mesh 信任再在 Phase 2 叠加 Salp AEAD 层（决策点记录于此）。
- 已知限制（easytier-go `KNOWN_LIMITATIONS.md`，Phase 2 必须处理）：① UDP 重组仅跟踪 16 个不连续段，极端乱序的最大尺寸数据报（65507B ≈ 52 分片）可能丢弃；② 新绑定 `ListenPacket` socket 的首个入站数据报需先有 reciprocal flow 才能收到；③ 端口转发 bind 冲突需在配置层保持 `(protocol, bind address)` 唯一。

### 9.2 Wintun 合规记录

- 许可证：MIT（驱动与 `wintun.dll` 可再分发，无 GPL 传染）；Phase 3 引入时写入 `THIRD_PARTY_NOTICES.md`，**驱动二进制不入库**（遵守 AGENTS.md 源码与制品分离），引入时核对上游发布签名。
- 现状：`THIRD_PARTY_NOTICES.md` 尚无 Wintun 条目（符合预期，Phase 3 才引入）。

### 9.3 基线状态（ROADMAP 双机基线）

- 跨机功能基线已完成（v0.0.9，经 VPS 自定义中继：加入/探测/群聊/图片，REPORT-3）。
- **LAN 直连基线仍阻塞**：两端 Windows 防火墙对 salp 二进制的入站 Block 规则（REPORT-3 E1）+ easytier-gui 占用 11010（E2），待维护者处置。Phase 1 验收不依赖该项（走既有 mesh 路径）。
