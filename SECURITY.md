# 安全策略

## 支持范围

本项目仍处于验收前阶段，尚未完成第三方独立密码学/协议审计与 W8 实机验收。目前仅对 `main` 分支的最新提交提供尽力而为的安全修复；不提供生产环境支持或有约束力的响应时限。

截至 2026-12-15，`2.0.1` 候选包（序号 18）使用隔离测试根签发，只应用于项目负责人自有且可恢复设备的验收。在独立审计与实机验收完成前，请不要在真实敏感数据或真实资产场景中部署。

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

安全审计范围与重点验证性质见 [docs/CRYPTO_AUDIT_SCOPE.md](docs/CRYPTO_AUDIT_SCOPE.md)。

## Overlay 加固版迁移说明（草案）

- 设置 `network_name` 的节点必须先配置 `root_public_keys` 和 `admission_cert_file`。文件为受信根签发的 Salp AdmissionCert JSON，网络名和 Ed25519 公钥须与本机配置及身份匹配。离线签发后再启用 overlay；节点不自动签发或续签。现有 JoinRelay 不作为无证节点的冷启动入口。仅运行本地 CLI/MCP 不需要证书。
- 应用层连接使用双向 TLS 1.3，不回退旧明文协议；通信双方均需升级。知道预期身份时，拨号目标使用 `peerID@address`，否则只验证对端属于当前信任网络。
- `allow_lan` 和自动角色选举的 `allow_edge_relay` 默认为关闭；Bridge 还需在双栈边缘中继配置明确的 `bridge_destinations`。DoH 恢复提示使用 v2 并要求至少两把受信根签名。
- 这些改动并不隐藏底层 IP、全局流量模式或 EasyTier 自身的元数据。独立 UDP 打洞辅助函数未接入生产路径；离线私信保留原信封格式，不声称发件人匿名。站点网关的浏览器防护也不等同于完整匿名环境。
