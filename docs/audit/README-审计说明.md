# Salp 安全审计交付物（w3743/salp @ 4991b83）

审计日期：2026-12-21 · 审计视角：红队/黑客 · 思考等级：最高

## 目录结构

| 文件/目录 | 内容 |
|---|---|
| `REPORT-1-漏洞清单.md` | **报告 I**：70 项发现（4 High / 19 Medium / 35 Low / 12 Info），按用户四个关注点（地址泄露、身份泄露、恶意刷贡献值、插件攻击）+ 其他攻击面组织，每项含位置/攻击者模型/机理/影响/验证/PoC |
| `REPORT-2-修补方案.md` | **报告 II**：分层修补方案（P0 验收前 / P1 验收周期 / P2 加固 / 横切系统修补），每项含具体改动、备选方案与否决理由、迁移注意、验证方式、修复顺序与工作量 |
| `findings/` | 6 个子系统深审的原始记录（identity / transport / mailbox / pluginhost / localapi / ledger-storage），完整证据链 |
| `poc/` | 全部 PoC 源码（40+ 个测试/程序，全部实际执行通过） |

## 如何复现 PoC

PoC 依赖仓库克隆。在 `C:/Users/S3743/AppData/Local/Temp/salp_audit`（w3743/salp @ 4991b83 的克隆）中：

```bash
# 主模块 PoC（8 个包）
go test ./poc/... -timeout 300s

# 独立模块 PoC
cd poc/identityaudit && for p in poc1 poc2 poc3 poc4 poc5 poc6; do go run ./$p; done
cd poc/ledger-storage-slice && go test ./...

# 仓库自身回归（佐证"CI 全绿但真实产物故障"结论）
go test ./pkg/... ./plugins/... ./internal/...
```

注：`poc/identityaudit/go.mod` 的 `replace` 指向克隆仓库；若移动目录需相应调整。
`poc/omp_wasmfreeze/*.wasm` 为 `GOOS=wasip1 GOARCH=wasm go build` 产物（spinmod/startmod）。

## 核心结论（一段话版）

Salp 2.0 的密码学与传输层设计扎实（mTLS 证书派生身份、规范化 JSON 签名、盒密封邀请、全程哈希校验、网关站点隔离均经验证），但存在三类系统性问题：
(1) **大量"已实现未接线"的子系统**——计费（CheckQuotas 零调用方）、WASM 站点栈、证书撤销、设备撤销执行、INV3/INV4 加入等规格承诺的机制在出厂构建中无生产调用方，其潜伏缺陷在接线时即刻上线；
(2) **WASM 插件子系统对真实 Go 插件端到端不可用**——`//export` 在 go1.24+ 零导出、`InvokeJSON` 清除 `_start`、空 main 触发 proc_exit 即时关闭模块、引擎超时（WithCloseOnContextDone 缺失）对纯 guest 循环永不生效且可经 GC STW 冻结整个节点进程——CI 因手工拼装固件而全绿；
(3) **信任边界上"只写不读"与自报身份**——撤销记录无执行路径、gossip/beacon 无签名可投毒、群聊 epoch key 为 bearer token 致发送者可伪造、签名转账无去重可重放。
四个 High：群发送者伪造（H3）、转账重放/多重入账（H4）、WASM 引擎冻结+GC 停摆（H1）、Go wasip1 生命周期三重故障（H2）。