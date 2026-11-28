# 全平台与服务端实现规划（修订版 v3）

> v3 调整（2026-11-28）：彻底取消“Android 优先”及单端先后限制，确立 **全平台平等协同研发策略**——**Android / iOS / Windows / macOS / Linux / Web / 浏览器扩展（Chrome / Edge / Firefox）+ 自托管同步服务端** 全部纳入正式目标与发布矩阵；由共享 Rust 核心（`crates/safecode-core`）统一密码学与导入解析，系统级集成（Autofill / Credential Provider / Windows Hello / Touch ID / Secret Service 等）由各平台原生能力直接对接。详见 `architecture-and-security.md`。

> 本文档记录移动端（Android / iOS）、桌面端（Windows / macOS / Linux）、Web、Rust 核心、服务端与浏览器扩展的统一架构与落地规划。

---

## 1. Rust 跨平台核心引擎（`crates/safecode-*`）实现思路

- **目标**：将加密、保险库存储、增量同步状态机、SafeInCloud 解密与通用导入器下沉至 Rust Workspace，实现一份核心代码在 Win/macOS/Linux/Android/iOS/Web/浏览器扩展 100% 行为一致。
- **Crate 划分**：
  - `safecode-crypto`：`argon2`、`hkdf`、`chacha20poly1305`、`aes-gcm`、`zeroize`、`rand_core`。
  - `safecode-vault`：`rusqlite`、内存搜索索引、TOTP (`totp-rs`)、密码生成器。
  - `safecode-importer-sic`：基于 `pbkdf2`、`hmac`、`sha1`、`aes`、`cbc`、`flate2`、`quick-xml` 实现 SafeInCloud `.db`/XML/CSV 本地解密。
  - `safecode-ffi`（`flutter_rust_bridge` v2）与 `safecode-wasm`（`wasm-bindgen`）。
- **替换策略**：Android 端现已通过 `CryptoEngine` 抽象接口解耦，后续只需提供 `RustCryptoEngine` 实现类并通过相同的密码学测试向量验证即可平滑切换。

## 2. 桌面端（Windows / macOS / Linux）实现思路

- **复用方式**：直接复用 `apps/client` Flutter 代码库，新增桌面端自适应三栏布局（左栏 220px 导航 + 中栏 320px 搜索与条目列表 + 右栏详情/编辑面板）。
- **平台安全适配**：
  - Windows：Windows Hello + DPAPI / Credential Manager 托管解锁凭据。
  - macOS：Touch ID + Keychain Services（`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`）。
  - Linux：Secret Service API (`libsecret`)。
- **桌面专属增强**：全局快捷键呼出快速搜索、托盘驻留、系统休眠/锁屏事件监听自动锁定、可选 Native Messaging Host 与浏览器扩展联动解锁。
- **打包发布**：Windows MSIX/InnoSetup、macOS DMG（公证签名）、Linux AppImage/Flatpak。

## 3. iOS / iPadOS 端实现思路

- **复用方式**：复用 `apps/client` Flutter 移动端/平板端自适应布局（iPhone 底部导航栏、iPad 双栏分屏）。
- **原生安全与自动填充**：
  - Face ID / Touch ID + Secure Enclave Keychain。
  - 实现 `ASCredentialProviderViewController`（iOS AutoFill Credential Provider Extension），通过 App Group 共享加密保险库索引（仅存非敏感域名盲索引或按需解锁读取），实现系统级密码与验证码自动填充。

## 4. Web 网页端实现思路

- **复用方式**：Flutter Web + `safecode-wasm`（所有 Argon2id 派生、加解密及 SafeInCloud `.db` 解密均在浏览器 Web Worker 中本地完成，不上传任何明文）。
- **安全约束**：强制 CSP（禁止内联脚本与外部非信任域）、仅将解锁后的密钥保存在内存/Web Worker 中（禁止写入 `localStorage`）、页面刷新或超时自动锁定。

## 5. 云端与私有化服务端（Rust Axum + PostgreSQL + Docker）实现思路

- **核心原则**：服务端零知识，仅处理鉴权、密文同步、冲突检测与设备会话管理。
- **接口设计（REST API + OpenAPI 3.1）**：
  - `POST /api/v1/auth/register` / `login` / `refresh` / `logout`（客户端提交 `AuthKey`，服务端二次 Argon2id 哈希验证；支持 TOTP 2FA 与 IP/账号级滑动窗口限速）。
  - `GET /api/v1/sync/pull?since_revision=N`：按 `(vault_id, revision)` 索引高效返回增量密文。
  - `POST /api/v1/sync/push`：基于 `base_revision` 乐观锁写入；若冲突返回 `409 Conflict` 及服务端最新密文，由客户端本地解密合并。
  - `GET / DELETE /api/v1/devices/{id}`：设备列表与远程会话立即撤销。
  - `PUT / GET /api/v1/attachments/{id}`：密文附件分块上传/下载（支持本地卷与 S3 兼容存储）。
- **私有化部署**：提供 `docker-compose.yml`（`safecode-server` + `postgres:16-alpine` + `caddy` 自动 HTTPS），支持环境变量一键配置，空载内存占用 < 30MB。

## 6. 浏览器扩展（Chrome / Edge / Firefox · Manifest V3）实现思路

- **技术栈**：TypeScript + React 18 + Vite + `safecode-wasm`。
- **架构模块**：
  - `Background Service Worker`：托管 WASM 加密核心、管理锁定计时器与加密同步缓存。
  - `Content Script`：启发式登录/注册/改密表单识别；使用 Shadow DOM 注入隔离的账号选择浮层（防止宿主页面 CSS/JS 干扰或窃取）。
  - **防钓鱼域名校验**：基于 Public Suffix List (`eTLD+1`) 严格匹配来源域名与协议（禁止在 HTTP 页面自动填充 HTTPS 账号，子域名差异明确提示，仅用户显式点击后填充）。
  - **新账号保存与改密提醒**：监听表单提交事件，对比现有条目后弹出保存/更新确认条。
