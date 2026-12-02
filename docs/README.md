# SafeCode 多平台密码管理软件

SafeCode 是一款零知识（Zero-Knowledge）、端到端加密（E2EE）的跨平台密码管理软件。

## 开发策略：全平台平等协同推进

本项目取消任何单端优先（如“Android 优先”）的串行策略，基于 **Rust 原生核心（`crates/safecode-core`）+ Flutter 跨平台客户端（`apps/client`）+ 浏览器扩展（`apps/browser-extension`）+ 自托管同步服务端（`apps/server`）** 全面推进，将 **Android、iOS、Windows、macOS、Linux、Web、浏览器扩展与自托管同步服务端** 全部纳入平等的正式交付目标。

## 文档索引

- [架构与安全设计（含加密体系、数据库与威胁模型）](./architecture-and-security.md)
- [全平台与服务端实现规划](./other-platforms-plan.md)
- [SafeInCloud 原生加密备份文件导入方案](./safeincloud-import-plan.md)
- [Rust 测试版与本地验证](./rust-beta.md)

## 安全声明

本项目严格按照 OWASP ASVS / MASVS 规范进行零知识与端到端加密设计，并配备密码学测试向量与安全单元测试。**在完成独立第三方安全审计前，不宣称已达到生产级安全标准。**
