# 消息、网盘与语音

从 `salp` 进入群组界面，选择会话，再切换消息、网盘或语音。建议先按[私网指南](PRIVATE_NETWORK_SETUP.md)让两台测试机完成认证。开发构建要启用 `builtin_official_plugins`。

| 功能 | 怎么验证 | 如何判断结果 |
| --- | --- | --- |
| 消息 | A、B 互发带编号的不同消息，重启并检查历史 | 以接收方实际可见为准。创建本地群组不会自动同步所有成员 |
| 离线私信 | 配置可达信箱与联系人，B 离线，A 投递后退出，B 上线拉取 | 分开记录中继受理、收件端可见和去重结果。配置要求见[安全策略](../SECURITY.md) |
| 网盘 | A、B 在同一私网且同为某群成员；A 上传 3 MiB 随机文件，B 等后台目录同步（或手动刷新）后下载；双端重启后再下载；再让 A 离线，由持有副本的节点取回；另用群外身份 C 尝试列目录、取块与 put_chunk | 文件表和分片已落盘在节点数据目录（非进程内存）；B 应只看到目录记录，取回后 SHA-256 与原件一致且重启后两次下载一致；A 离线后能从同群的真实副本持有者取回；C 与跨组请求全部被拒 |
| 语音 | 检查两端房间、成员和实际收发音频 | 单独记录加入房间与双向可听结果。当前内置服务的群密钥回调仍待接入 |

## 网盘当前已落地（本分支）

- **持久化**　节点装配的 `configureStores` 为 Drive 调用 `ConfigureStore`，manifest 与分片写入数据目录的 `plugins/drive`。重启加载 manifest 时保留每条记录真实的 `LocalSaved`，从对端同步来的“仅目录可见”记录不会在重启后谎称本机已保存；`FetchFile` 在本机真正取回完整文件后才置位。
- **跨群目录记录与去重**　目录记录和删除墓碑以 `(group_id, file_id)` 为键，`file_id` 仍是文件内容的 SHA-256，底层分片按哈希去重只存一份。同一内容分别上传到不同群时，各自保留名称、归属、副本确认与删除状态；删除或同步其中一个群的记录不会影响另一个群。旧的无群调用碰到同内容属于多个群时返回歧义错误并提示指定 `group_id`，不会随意猜一条；TUI 删除也会携带当前群的 `group_id`。manifest 保存为 v3（逐条记录带 `GroupID`/`FileID`），仍可读取 v1/v2 旧文件并在下次保存时升级。
- **文件表版本与删除**　记录带毫秒级 `UpdatedAt`，合并按最后写入优先（同时间戳时删除墓碑胜出）。删除保留墓碑，并通过文件表同步传播，避免重启或刷新后旧副本“复活”。`FetchFile` 拉取时会再次比对墓碑，过期对端数据不会覆盖本地删除。本机删除与目录合并都会先把包含墓碑和更新后分片引用的 manifest 原子落盘，成功后才回收无引用分片；manifest 写入失败时目录记录、内存分片缓存与群授权完整回滚，原记录、分片文件及重启后的下载保持可用（`TestDeleteRollsBackWhenManifestPersistFails`）。
- **权限与组隔离**　节点装配调用 `driveSvc.SetWireAuthorizer(imSvc.IsGroupMember)`。`list` / `get_chunk` / `put_chunk` / `has_chunks` 线协议都必须携带非空 `group_id`，请求方身份取自负网络连接本身（不信任报文里的 peer_id）；`get_chunk` 额外校验该分片属于该群的文件；空 group、跨组、非成员与已撤销成员一律拒绝。节点侧的 `wireDrivePeerStream` 只把同一群、当前在线的 mux 成员作为候选，不再把全部 mux peers 或公共 roster 当作可取块对象。
- **真实副本**　上传后若配置了副本数且有在线同群成员，`ReplicateFile` 逐个目标、逐块经 `put_chunk` 推送；接收方校验分片 SHA-256、受配额约束地落盘后才应答，并记录该分片属于该群。发送方只有收到确认才写入该目标的 `ConfirmedPeers`。`/api/confirm_replica` 会向声称的持有者实时探测而非直接采信调用方传入的 peer_id；`/api/health?target=N` 的 `live_checked` 健康检查验证持有者可达且分片真实可取，取不到则列为 `stale_peers`。
- **下载与恢复**　`FetchFile` 在本地缺块时按序尝试多个同群在线 peer：某个 peer 超时、断线、返回损坏或 hash 不符的分片就放弃并换下一个；单块取回带短暂重试；整文件重装后校验总 SHA-256，不符不落盘。
- **配额与中继**　节点配置新增 `drive_storage_max_bytes`（默认 4 GiB）与 `drive_chunk_max_bytes`（默认 256 MiB），装配时调用 `SetStorageQuota` / `SetChunkQuota`；并用节点自己的 `Peers` 列表调用 `SetRelays`。
- **终端显示**　网盘选中项分开显示三种状态：`仅目录可见`（catalog only，本机无分片）、`本机已保存`（saved locally）与 `远端已确认 N`（remote xN，已确认持有副本的对端数），不再把目录记录标成内存或本地已存。
- **后台周期目录同步**　节点装配后驱动服务按 `drive_sync_interval_sec`（默认 30 秒，负数关闭）在后台向自己当前所属的每个群拉取并合并文件表（仍是 LWW + 删除墓碑）；撤销成员后该群立刻从待同步列表消失。手动 `/api/refresh` 走同一条合并路径，保留为立即同步入口。
- **流式分块上传下载**　本机 API 新增 `POST /api/upload/stream/init`、`PUT /api/upload/stream/chunk`、`GET /api/upload/stream/status`、`POST /api/upload/stream/complete`、`DELETE /api/upload/stream` 与 `GET /api/download/stream`（经 `/api/desktop/drive/api/...` 暴露）。上传按 1 MiB 分块逐块落盘，每块可带 `X-Chunk-Sha256` 校验，重复块幂等、乱序块返回期望偏移，`status` 返回已接收字节供续传；`complete` 流式复核整文件 SHA-256、配额后沿用原有持久化与副本推送路径，校验失败或取消会清理未提交分片。下载按块写出并支持 `Range`（`206` / `416`），本机缺块时先按需从同群对端取回。TUI 上传/下载已切到该接口：分块校验、瞬时节流重试 3 次、下载中断后用 `Range` 续传、`context` 取消时中止上传会话。旧整文件 Base64 接口保留兼容。

## 仍缺的能力

- **真实双物理机验收**　自动化回环覆盖见下节；用两台真实设备、各自系统密封与桌面入口走完整“公网/局域网配对 → 建群 → 网盘”的实机记录仍待补。
- **传输体验与会话恢复**　TUI 暂无实时进度条；上传会话只保存在节点进程内存（24 小时未活动会在下次新建时清理），节点重启后未完成的上传需要重新发起；旧整文件 Base64 接口仍受 8 MiB 请求体限制，仅保留兼容。

## 给开发者的复测样本

建议使用 3 MiB 随机文件，覆盖默认 1 MiB 分片的 3 个块，同时仍在现有上传请求大小限制内。Windows 可用 `fsutil file createnew sample.bin 3145728` 后再写入随机数据，或直接：

```powershell
$buf = New-Object byte[] 3145728
[System.Security.Cryptography.RandomNumberGenerator]::Fill($buf)
[System.IO.File]::WriteAllBytes("$PWD\sample.bin", $buf)
```

用 `Get-FileHash -Algorithm SHA256 -LiteralPath ./sample.bin`（Windows）、`sha256sum ./sample.bin`（Linux）或 `shasum -a 256 ./sample.bin`（macOS）分别核对两端内容。下载请指定全新文件名，避免覆盖已有文件。记录首次下载、重启后再次下载、原件持有者离线后取回，以及未授权/跨组访问四项结果。

自动化回归入口（在仓库根目录、Go 已在 PATH 时运行）：

```powershell
pwsh ./scripts/drive-acceptance.ps1
```

它用 `builtin_official_plugins` 标签跑网盘验收套件：3 MiB 随机文件跨两个独立数据目录的“上传 → 副本推送 → 目录同步 → 不持有原件的节点取回 → 原件节点离线后从副本取回 → 重启后取回复核”，以及重复投递幂等、瞬时写失败重试、损坏分片拒收、live 健康检查与确认接口、无可用持有者时报错、流式分块上传下载（分块重试、Range 断点续传、取消与校验失败清理、配额拒绝）等用例。脚本使用真实磁盘上的 manifest/分片与真实线协议编解码；节点之间的传输在测试内用内存管道代替，物理双机的实机验收仍需按[私网指南](PRIVATE_NETWORK_SETUP.md)单独记录。

分片能通过网络取回，只证明该分片可读。完整验收还要求另一端能找到正确的文件名、群组、顺序与大小，并且能从终端重新下载。
