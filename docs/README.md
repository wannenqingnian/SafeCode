# SafeCode 多平台密码管理软件

SafeCode 是一款零知识（Zero-Knowledge）、端到端加密（E2EE）的跨平台密码管理软件。

## 当前开发策略：Android 端优先

根据项目排期，当前优先实现 **Android 客户端（Flutter + Dart）** 的完整本地加密保险库、核心安全模块、密码管理界面、密码生成器、TOTP、安全检测及 SafeInCloud 原生加密备份导入功能；其余平台与服务端（桌面端、iOS、Web、Rust 核心移植、云端同步服务端、浏览器扩展）先沉淀完整的架构设计与实现思路文档，待 Android 端核心闭环验证后按路线图逐步落地。

## 文档索引

- [架构与安全设计（含加密体系、数据库与威胁模型）](./architecture-and-security.md)
- [非 Android 平台与服务端实现思路规划](./other-platforms-plan.md)
- [SafeInCloud 原生加密备份文件导入方案](./safeincloud-import-plan.md)

## 安全声明

本项目严格按照 OWASP ASVS / MASVS 规范进行零知识与端到端加密设计，并配备密码学测试向量与安全单元测试。**在完成独立第三方安全审计前，不宣称已达到生产级安全标准。**
