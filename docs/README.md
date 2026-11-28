# SafeCode 多平台密码管理软件

SafeCode 是一款零知识（Zero-Knowledge）、端到端加密（E2EE）的跨平台密码管理软件。

## 开发策略：跨平台协同推进

本项目基于 **Rust 原生核心（`crates/safecode-core`）+ Flutter 跨平台客户端（`apps/client`）** 推进开发，同步覆盖 Android 与桌面端（Windows / macOS / Linux）的本地加密保险库、核心安全模块、密码管理、生成器、TOTP、安全检测与迁移导入能力，并与自托管同步服务端及浏览器扩展协同落地；iOS 与 Web 端按架构规划逐步接入。

## 文档索引

- [架构与安全设计（含加密体系、数据库与威胁模型）](./architecture-and-security.md)
- [非 Android 平台与服务端实现思路规划](./other-platforms-plan.md)
- [SafeInCloud 原生加密备份文件导入方案](./safeincloud-import-plan.md)

## 安全声明

本项目严格按照 OWASP ASVS / MASVS 规范进行零知识与端到端加密设计，并配备密码学测试向量与安全单元测试。**在完成独立第三方安全审计前，不宣称已达到生产级安全标准。**
