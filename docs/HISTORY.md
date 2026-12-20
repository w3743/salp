# 历史索引

当前版本说明见[项目状态](STATUS.md)。历史文档保留原有技术名词、编号和当时的验证结论，旧命令与路径可能已经失效。

| 历史资料 | 查阅目的 |
| --- | --- |
| [早期架构快照](archive/ARCHITECTURE_2.0_STATUS.md) | 多入口程序、旧插件与模块迁移背景 |
| [密码学标准化计划](archive/CRYPTO_STANDARDIZATION.md) | 早期设计和待审查项目。此文不能代替独立审计报告 |
| [签名静态页面](archive/SIGNED_WEB_APPS.md) | 已退出桌面入口的页面安装流程与打包工具 |

## 从 Git 只读查阅

```sh
git show v0.0.6:README.md
git diff --stat v0.0.5..v0.0.6
git ls-tree -r --name-only cdd1c25 -- architecture
```

旧清理记录曾引用 `pre-cleanup-20261215`，本地可通过提交 `cdd1c25` 查找当时的设计、验收和审计材料。早期资料中提及的本机备份目录为 `樽海鞘-旧物备份-20261215/`，不随仓库分发。历史交付包、运行目录和设备配置均不作为当前源码。
