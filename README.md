# SafeCode

SafeCode 是一款**零知识（Zero-Knowledge）、端到端加密（E2EE）的跨平台密码管理软件**，目前以 **Android 客户端**为优先落地端。

## 这个软件是做什么的？

SafeCode 用于在本地加密保管个人敏感数字资产（网站/应用账号密码、银行卡、身份证件、安全笔记、Wi-Fi、SSH 密钥、API Key、软件许可证、数据库凭据、TOTP 双因素验证码与加密附件）。  
所有加解密与密钥派生均在用户设备本地完成，服务器或云盘仅保存端到端密文，不接触明文密码与主密钥。

---

## 功能现状一览

### 已实现功能

#### 1. 核心加密与本地安全存储
- **零知识密钥体系**：`Argon2id` 主密码派生 + `HKDF-SHA256` 分级派生 + `XChaCha20-Poly1305` / `AES-256-GCM` 认证加密，支持 AAD 上下文绑定防密文替换。
- **原生 Rust 加速**：`crates/safecode-core` 提供 `Argon2id` C-ABI（通过 `dart:ffi` 调用，内置 Android arm64 `.so` 与 Windows `.dll`，无原生库时自动回退纯 Dart）。
- **恢复与密钥预留**：支持 256-bit 恢复码（Recovery Key）生成与恢复解锁；初始化时生成 X25519 / Ed25519 身份密钥对；加密引擎已预留 2SKD（Secret Key）接口。
- **本地加密数据库**：SQLite 元数据最小化存储（条目类型、文件夹、标签、收藏、密码历史等全部密文落库）。

#### 2. Android 客户端核心功能（Flutter）
- **身份解锁与设备防护**：主密码、PIN 码、Android Keystore 硬件密钥绑定的指纹/人脸生物识别解锁；支持后台/闲置自动锁定、防截屏（`FLAG_SECURE`）、多次输错自动擦除。
- **保险库与条目管理**：支持多保险库、自定义分类、标签、收藏、回收站、全文检索，内置 **12 种条目类型**、自定义字段与密码历史记录。
- **密码生成与 TOTP**：高强度随机密码/易记短语生成与强度评估；TOTP 动态口令生成、二维码扫描录入及实时倒计时。
- **自动填充与内置浏览器**：支持 Android 系统级 `AutofillService`（识别包名与 Web 域名并跳转解锁填充）与内置 WebView 浏览器一键填表。
- **安全中心**：本地检测弱密码、重复密码、长期未更新密码并给出安全评分；支持基于 HIBP Range API 的 **k-Anonymity 密码泄露检测**。
- **迁移导入与加密备份**：
  - 支持 **SafeInCloud** 原生加密 `.db`（本地直接解密、防压缩炸弹与 XXE）、XML、CSV 导入向导。
  - 支持 Bitwarden、1Password、KeePass、LastPass、主流浏览器 CSV 及通用 JSON/CSV 导入导出。
  - 支持 `.safecode.bak` 本地端到端加密备份及定期自动备份。
- **多端加密同步（客户端）**：支持 WebDAV 及 Google Drive / OneDrive / Dropbox（OAuth PKCE）密文快照同步（含版本冲突三方合并与防回滚校验），以及对接自托管同步服务端。
- **界面与本地化**：浅色/深色模式、多主题色、液态玻璃（Liquid Glass）视觉风格，支持简体中文、繁体中文与英文。

#### 3. 配套模块原型
- **自托管同步服务端原型**（`apps/server`）：Node.js + Docker 实现，提供注册、增量拉取（`pull`）、乐观锁推送（`push` 冲突返回 `409`）与设备列表接口。
- **浏览器扩展原型**（`apps/browser-extension`）：Chrome / Edge Manifest V3，支持本地 Web Crypto（PBKDF2 + AES-256-GCM）加密存储、严格域名防钓鱼匹配、弹窗生成密码与显式点击填充。

---

### 未实现 / 规划中功能

- **全量 Rust 核心下沉与 WASM 编译**：目前 `crates/safecode-core` 仅包含 `Argon2id` FFI；加解密流水线、SQLite 保险库引擎、SafeInCloud 解析器及 `safecode-wasm` 尚未从 Dart 迁入 Rust。
- **其他平台正式适配与发布**：iOS（Face ID / Secure Enclave 与 `ASCredentialProviderViewController` 系统自动填充）、桌面端（Windows Hello / macOS Keychain / Linux Secret Service 与三栏桌面布局）及可选 Web 端尚未完成平台级原生集成。
- **服务端与同步高级安全特性**：
  - 服务端生产化（Rust Axum + PostgreSQL、Token 鉴权中间件、TOTP 2FA、附件分块存储与限速）尚未落地，当前为 Node.js JSON 原型。
  - **Secret Key（2SKD）界面引导流程**与**同步完整性清单（MAC 防选择性丢弃）**尚未在应用层正式启用。
  - **多用户共享保险库**（基于已预留的 X25519 / Ed25519 密钥对）尚未实现。
- **浏览器扩展完整功能**：尚未接入 WebDAV / 云端同步，也未实现网页内 Shadow DOM 悬浮填充按钮与自动保存/改密提示条。
- **Android 自动保存直写与安全审计**：Android `AutofillService` 的系统自动保存回调暂未支持直接弹窗加密入库；且本项目**尚未经过独立第三方安全审计**。

---

## 目录结构

```text
├── apps/
│   ├── client/              # Flutter 客户端（Android 主力实现）
│   ├── server/              # 零知识同步服务端原型（Node.js + Docker）
│   └── browser-extension/   # 浏览器扩展原型（Manifest V3）
├── crates/
│   └── safecode-core/       # Rust 原生加密核心（Argon2id FFI）
└── docs/                    # 架构设计、安全模型与跨平台规划文档
```

## 相关文档

- [文档索引](./docs/README.md)
- [架构设计与威胁模型](./docs/architecture-and-security.md)
- [非 Android 平台与服务端规划](./docs/other-platforms-plan.md)
- [SafeInCloud 原生加密备份导入方案](./docs/safeincloud-import-plan.md)
