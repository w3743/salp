# Salp 文档导航

第一次运行请从[项目首页](../README.md)开始。判断某项能力能否使用，先看[版本状态](STATUS.md)。安排下一轮开发，请看[执行路线图](ROADMAP.md)。

| 我要做什么 | 对应文档 |
| --- | --- |
| 让两台机器加入一个私网 | [配置、邀请、探测与撤销](PRIVATE_NETWORK_SETUP.md) |
| 验证聊天和文件 | [协作功能与数据边界](IM_WORKSPACE.md) |
| 接入脚本或智能体 | [CLI、MCP 与最小权限](AGENT_SKILL.md) |
| 定位代码、构建和测试 | [开发与部署](DEVELOPMENT.md) · [贡献指南](../CONTRIBUTING.md) |
| 实施免填网络参数的组网 | [局域网设计与验收表](LAN_ONBOARDING_PLAN.md) |
| 理解传输、插件、站点协议 | [路由策略](ROUTING_POLICY.md) · [协议与测试向量](../specs/) · [插件示例](../examples/salp-echo-wasm/README.md) · [站点示例](../examples/salp-site-wasm/README.md) |
| 管理需求与发布 | [项目管理](PROJECT_MANAGEMENT.md) · [发布、镜像与回退](RELEASE_AND_HOSTING.md) |
| 了解限制与许可 | [安全策略](../SECURITY.md) · [许可证分层](LICENSE_LAYERS.md) · [第三方声明](THIRD_PARTY_NOTICES.md) |
| 查询旧版 | [历史索引](HISTORY.md) |

## 维护约定

首页只保留安装和常用入口。`STATUS.md` 记录当前版本已有能力和验证范围，`ROADMAP.md` 维护阶段顺序与完成条件。任务认领、进度和复测证据集中在 [GitHub Issues](https://github.com/w3743/salp/issues)。历史快照放入 `archive/`，运行数据和制品留在 Git 之外。
