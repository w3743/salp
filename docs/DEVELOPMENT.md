# 开发、部署与验收

## 找到改动入口

| 目录 | 职责 |
| --- | --- |
| [cmd/salp](../cmd/salp/) | 统一命令分发。无参数进入桌面模式 |
| [internal](../internal/) | `appnode` 节点启动，`tui` 终端界面，`agentcli` CLI/MCP，`appctl` 插件与发布工具 |
| [pkg/node](../pkg/node/) | 配置、身份恢复、本地 API、共享网络、私网成员、更新和插件装配 |
| [pkg](../pkg/) | 身份、传输、路由、密封存储、CAS、信箱、插件宿主与更新器 |
| [plugins](../plugins/) | IM、网盘、语音、账本、隧道与 SOCKS5。随节点装配的集合见[内置清单](../pkg/node/builtin_official_plugins.go) |
| [proto](../proto/) · [specs](../specs/) | 协议定义、规格与测试向量 |
| [scripts](../scripts/) · [部署模板](../deploy/) | 构建、安装、回归、Docker 和 systemd |

数据由节点管理，界面通过本机 API 调用。修改网络流程时沿 `cmd/salp → internal/appnode 或 internal/tui → pkg/node → pkg/transport` 查找。修改文件功能时同时检查终端客户端、节点装配和 Drive 服务。

## 本地验证

使用 Go 1.26.0 或更高版本，在仓库根目录运行。以下命令不会安装全局命令。

```sh
go run ./cmd/salp version --json
go run -tags builtin_official_plugins -ldflags "-X github.com/w3743/salp/internal/agentcli.Version=v0.0.6" ./cmd/salp version --json
go test -count=1 -timeout 300s -tags builtin_official_plugins ./pkg/node ./internal/tui
```

第一条默认返回 `dev`。第二条只验证版本注入，期望返回 `v0.0.6`。本地带版本构建的内容取决于工作树，来源仍须记录实际提交。

| 环境 | 提交前回归 | 可选交叉构建 |
| --- | --- | --- |
| Windows | `pwsh ./scripts/regression.ps1` | `pwsh ./scripts/build-cross.ps1` |
| Linux / macOS | `./scripts/regression.sh` | `./scripts/build-cross.sh` |

回归脚本依次运行 `gofmt -l .`、`go vet ./...` 和 `go test -count=1 -timeout 300s ./...`。交叉编译产物位于 `dist/cross/`。构建脚本读取 `SALP_VERSION`，发布工作流会注入完整标签。开发时保持默认值即可。

## 组网验证分级

1. **单元测试**　回归脚本覆盖常规行为。带环境条件的测试可能跳过。
2. **单机真实传输**　先确认本机 TCP 11010 和 11011 可用于受控测试。只在当前命令环境设置 `SALP_TEST_LIVE_ONBOARDING=loopback`，运行 `go test -v -count=1 -timeout 180s ./pkg/node -run '^TestSharedFabricPrivateMembership$'`。检查输出是否确实为 PASS。Linux CI 使用 `lan` 模式。两者都无法替代两台物理设备。
3. **双机**　按[手动对照](PRIVATE_NETWORK_SETUP.md)执行。用真实桌面入口、独立数据目录和各自系统密封机制。额外的协调器或模拟传输结果单列。
4. **长期试用**　按[路线图](ROADMAP.md)复测换址、离线投递、中继中断及重启。注明未测条件。

在 Windows 上可用以下命令检查端口和运行单机测试。若发现占用，先核对进程，保留原有服务。即使选择回环引导，测试仍可能监听所有 IPv4 接口。

```powershell
Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -in 11010,11011 } |
    Select-Object LocalPort,OwningProcess
```

确认端口空闲后，在独立子进程中设置环境变量并运行测试。

```powershell
pwsh -NoProfile -Command {
    $env:SALP_TEST_LIVE_ONBOARDING = "loopback"
    go test -v -count=1 -timeout 180s ./pkg/node -run '^TestSharedFabricPrivateMembership$'
    exit $LASTEXITCODE
}
```

在 Windows 上更换测试实例的 `salp.exe` 时，`Copy-Item` 直接覆写运行中或已被映像映射的旧件存在竞态（「正在使用」类失败）：先用 `Rename-Item` 把旧件移开，再复制新件进入（rename-aside＋copy）。验收轮 harness 教训（issue #205 F8）。

## 部署边界

- `salp desktop --autostart` 仅启动桌面节点。`salp tui --no-autostart` 连接已有节点。`salp serve --config /etc/salp/salpd.json` 运行无界面服务。
- [systemd 模板](../deploy/systemd/salp.service)要求准备 `salp` 用户、可执行文件、配置和可写数据目录。将 `data_dir` 指向 `/var/lib/salp`。每个目录只交给一个进程。
- [Docker 模板](../deploy/docker/Dockerfile)默认构建基础节点，未启用内置插件标签。配置挂载到 `/etc/salp/salpd.json`，数据卷挂载到 `/var/lib/salp` 并在配置中指定。仅使用干净源码构建，管理 API 保持回环访问。
- 本机 CLI/MCP 的凭据范围和迁移见 [Agent 指南](AGENT_SKILL.md)。操作系统自启、软件更新和开机后能否恢复连接要分开验证。

## 机群运维脚本

- [scripts/deploy-fleet.sh](../scripts/deploy-fleet.sh)：tagged 双平台构建＋三节点确定序部署＋幂等 skip（`--force` 覆盖）＋部署后版本验证＋自动写 `baseline.json`＋推送健康/备份脚本到各节点。
- [scripts/health/](../scripts/health/)：Windows 参数化健康 ps1、VPS mesh 探针与周备份、hub-gz 探针与日志备份、Windows 配置备份 ps1——全部仓内化，由 deploy-fleet 推送；健康日志带二进制 sha 与 baseline 自校（DRIFT 行）。
- 面向用户的运维说明见 [README 运维节](../README.md#运维机群操作)。

## 信箱信任语义（SALP-M12 文档化）

- **slot 模型授权＝seed 知识**：知道 slot seed 即拥有该槽位的 put/pull/ack 能力——seed 是唯一授权秘密；弱 seed（低熵）因此是主要风险面（审计 SALP-L15）。
- **盲信箱无 ack**：blind store 依赖过期回收（`DeleteExpired`＋Put/Pull 惰性驱逐）；填充向量由 per-sender 固定窗预算控制（`defaultBlindSenderLimiter`，60 puts/min/sender，`ErrBlindSenderRateLimited`）。
- **EnvelopeID 熵指南**：≥128 bit 随机或 `IDForCiphertext` 派生（recipient＋ciphertext 哈希）；同 ID＋密文＋协议＋收件人＝幂等，TTL 只延不缩。
- **slot RPC 逐 peer 限速**：10 puts/min/peer（`ErrSlotRateLimited`→wire code `rate-limited`）；pull/ack 不限（非填充向量）。
