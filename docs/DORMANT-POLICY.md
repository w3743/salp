# Dormant subsystem policy

Subsystems without production callers yet ship **armed**: every enforcement
gate, bound and test lands with the dormant code so wiring cannot regress it.
Reviewers must not accept a wiring PR that removes a dormant gate without an
equivalent live-path replacement.

## Currently dormant (enforcement armed)
| Subsystem | Arming | Gate that activates at wiring |
|---|---|---|
| NATIVE_IPC plugin runtime | `pluginhost/runtime_ipc*.go` | endpoint Lstat guard (unix), fail-closed user SD (windows), `GenerateIPCToken`/`WriteIPCTokenFile` (0600, never argv/env), `Manager.GuardIPCHandler` per-connection Enabled gate (SALP-R4-F5) |
| UI responder channel | `pluginhost/manager.go` | `RecordUIRequest` ownership map, M15-scope authorization, `UIResponseBodyMax` (4 MiB) |
| Plugin CAS writes | `Manager.CASPut` + `CASStore` seam | `cas:rw` grant over the content hash, `rec.Enabled` check inside `CASPut` (SALP-R4-F4) |
| Plugin listen surfaces | protocol registration | `net:listen` grant over the protocol id |
| Recovery neighbor seeding | `CheckAndRecover` | verified manifest cached like `StartupStage` |

## Policy points
1. **Arm before wire**: a dormant item from the audit report is closed only
   when its gate, bound and test exist in-tree (this is how L34/L35/I12 were
   closed), not when the first production caller appears.
2. **Wiring preserves gates**: wiring a dormant subsystem must keep every
   gate; deleting one requires a live-path equivalent in the same PR.
3. **Bounds are named constants**: every dormant bound is an exported constant
   (`MaxReplicaPeers`, `MaxAssembleTotalBytes`, `UIResponseBodyMax`, ...) so
   operators can see and tune them without reading enforcement code.
4. **Tests name the item**: dormant gate tests carry the audit item tag
   (SALP-Lxx / Ixx) so coverage audits map one-to-one to the report.
