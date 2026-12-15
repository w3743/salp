# 历史资料与清理记录

2026-12-15 对项目做了一次目录整理。目标不是删除历史证据，而是把当前工作不需要的资料移出主工作区，并保留可恢复入口。

## Git 可恢复的历史

清理前的完整源码、文档和测试状态保存在 Git 标签 **`pre-cleanup-20261215`**（对应提交 `cdd1c25`）。恢复任意历史文件：

```powershell
# 查看某个历史文件
git show pre-cleanup-20261215:architecture/05_delivery/STATUS.md

# 把某个历史目录恢复到当前工作区（会出现在暂存区）
git checkout pre-cleanup-20261215 -- architecture/01_audits

# 查看整个历史目录树
git ls-tree -r --name-only pre-cleanup-20261215 -- architecture
```

已从当前工作区移除、但仍在标签中的内容包括：

- 早期研究宪章与 v3 设计规格：`architecture/00_MASTER_CHARTER_AND_HYPOTHESES.md`、`architecture/02_specs/`
- 审计、红队与仿真：`architecture/01_audits/`、`architecture/03_simulations/`、`architecture/04_redteam/`
- 按波次的旧交付卡与历史验收记录：`architecture/05_delivery/` 下除 `field_rc/` 与 `tools/` 之外的旧文档、截图与结果
- 根目录旧审计摘要：`RED_BLUE_TEAM_AUDIT_REPORT.md`

当前保留的文档入口：

- [README](../README.md)：项目真实状态、验证结果与限制
- [STATUS](STATUS.md)：当前版本、未完成事项与双机预检建议
- [CRYPTO_AUDIT_SCOPE](CRYPTO_AUDIT_SCOPE.md)：外部密码学审计范围
- [scripts](../scripts/)：发布验签（`verify-release.ps1`）与可复现构建（`check-reproducible.ps1`）脚本

## 大体积产物（不在 Git 中）

下列内容此前由 `.gitignore` 排除，已移动到与项目同级的 **`樽海鞘-旧物备份-20261215/`** 目录：

- `归档/`：旧版本快照（约 289 MB）
- `dist/`：历史构建产物、单文件构建结果和 W8 现场彩排候选（约 953 MB）
- `rtk/history.db`：本地运行时历史数据库
- `ui/payload.bin`：旧 UI 加密载荷生成物（当前嵌入流程未使用）
- `w8_q81_screenshots/`：旧 UI 验收截图

这些备份没有提交到 Git。确认不再需要后可以自行删除备份目录；需要重新跑 W8 彩排测试时，再把 `dist/w8-field-rc-rehearsal/candidates` 和必要的历史验收包复制回原路径即可。
