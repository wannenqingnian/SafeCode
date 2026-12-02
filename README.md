<p align="center">
  <img src="assets/brand/safecode_icon_rounded.png" width="96" height="96" alt="SafeCode Logo" />
</p>

<h1 align="center">SafeCode</h1>

<p align="center">
  零知识（Zero-Knowledge）、端到端加密（E2EE）全平台密码管理软件（Android / iOS / Windows / macOS / Linux / Web / 浏览器扩展 / 自托管服务端）
</p>

<p align="center">
  <a href="https://github.com/wannenqingnian/SafeCode/releases/latest">
    <img src="https://img.shields.io/github/v/release/wannenqingnian/SafeCode?style=flat-square&label=Latest%20Release" alt="Latest Release" />
  </a>
  <a href="https://github.com/wannenqingnian/SafeCode/actions/workflows/release.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/wannenqingnian/SafeCode/release.yml?style=flat-square&label=Release%20Build" alt="Release Build" />
  </a>
</p>

## 测试状态声明

> **重要提示：除 Android 端外，其余平台及组件（Windows / macOS / Linux / iOS / Web / 浏览器扩展 / 自托管同步服务端）均未经过实际测试，请勿在未充分验证前用于生产或存放重要数据。**

## 下载与安装

前往 [GitHub Releases](https://github.com/wannenqingnian/SafeCode/releases/latest) 下载对应平台安装包（附 `SHA256SUMS.txt` 校验）：

- **Android（arm64-v8a）**：`SafeCode-v*-android-arm64.apk`（Release AOT，内置 Rust 原生 `libsafecode_core.so`）
- **Windows（x64 安装版 / 绿色版，未实测）**：`SafeCode-v*-windows-x64-setup.exe`（标准安装向导）与 `SafeCode-v*-windows-x64-portable.zip`（免安装绿色版），均内置 Rust 原生 `safecode_core.dll`
- **Linux（x64 绿色版，未实测）**：`SafeCode-v*-linux-x64.tar.gz`（解压后运行 `./safecode`，内置 Rust 原生 `libsafecode_core.so`）
- **浏览器扩展（Chrome / Edge MV3，未实测）**：`SafeCode-v*-browser-extension-mv3.zip`（解压后在扩展页开启开发者模式加载）

---

## 这个软件是做什么的？

SafeCode 用于在本地加密保管个人敏感数字资产（网站/应用账号密码、银行卡、身份证件、安全笔记、Wi-Fi、SSH 密钥、API Key、软件许可证、数据库凭据、TOTP 双因素验证码与加密附件）。  
所有加解密与密钥派生均在用户设备本地完成，服务器或云盘仅保存端到端密文，不接触明文密码与主密钥。

---

## 功能现状一览

### 已实现功能

#### 1. 核心加密与本地安全存储
- **零知识密钥体系**：`Argon2id` 主密码派生 + `HKDF-SHA256` 分级派生 + `XChaCha20-Poly1305` / `AES-256-GCM` 认证加密，支持 AAD 上下文绑定防密文替换。
- **原生 Rust 核心**：`crates/safecode-core` 已承载主密钥派生、认证加密、v4 SQLite 保险库、备份、导入、同步冲突、TOTP、密码生成、安全审计、KDBX、SafeInCloud、1Password 与 WebAuthn 协议逻辑，通过 `dart:ffi` 调用；Android arm64 `.so`、Windows `.dll` 和 `safecode-wasm` 共用同一核心，无原生库时保留兼容回退。
- **恢复与密钥管理**：支持 256-bit 恢复码（Recovery Key）生成、恢复解锁及**应用内重新生成轮换（旧密钥立即作废）**；初始化时生成 X25519 / Ed25519 身份密钥对；加密引擎已预留 2SKD（Secret Key）接口。
- **本地加密数据库**：SQLite 元数据最小化存储（条目类型、文件夹、标签、收藏、密码历史等全部密文落库）。

#### 2. 全平台客户端核心功能（Flutter）
- **多平台自适应界面**：
  - **桌面端（Windows / macOS / Linux）**：经典三栏工作台（常驻分类标签栏 + 条目列表栏 + 详情工作区）、全局快捷键（`Ctrl+1~4` 切换页面、`Ctrl+L` 立即锁定）、极简登录页。
  - **移动端（Android / iOS）**：底部导航 / 液态玻璃浮动底栏、Android 按需磁盘缓存应用图标（毫秒级加载）、并行冷启动优化。
  - **统一交互体验**：详情页账号、密码、2FA 验证码、网址、备注等**点击文本本身即可直接复制**；支持浅色/深色模式、预设/自定义十六进制（`#RRGGBB` + HSL 滑块）强调色、液态玻璃（`LiquidGlassBackdrop`）动态底色与主题偏好本地持久化，支持简体中文、繁体中文与英文。
- **身份解锁与设备防护**：主密码和 Android Keystore 绑定的强生物识别解锁；支持后台/闲置自动锁定、防截屏（`FLAG_SECURE`）、剪贴板自动清除（可自定义时长或关闭）、多次输错自动擦除。升级后，原应用 PIN 或兼容人脸用户需用主密码进入，再按设备能力启用强生物识别。
- **快捷解锁**：在「设置 → 认证」可启用主密码前四位。启用后重启仍可用，快捷凭据绑定当前设备，不进入保险库备份。前缀连续输错三次后需使用完整主密码重新启用。密码前四位与 Android 强生物识别共用主密码提醒间隔，提醒不会禁用解锁。上次选择的是指纹解锁时，下次打开应用会自动发起验证。
- **Windows 锁定**：Windows Hello 解锁暂时停用。Windows 版「锁定」中可设置跟随电脑锁定、关闭窗口时锁定、切到后台时锁定，以及 0–60 分钟的无操作锁定（0 为从不）。Linux 快捷解锁需要 libsecret 和桌面密钥环服务。
- **保险库与条目管理**：支持多保险库、自定义分类、标签、收藏、归档、最近浏览、回收站（支持左滑展开删除按钮与撤销）、全文检索，内置 **12 种条目类型**、36 种自定义项目图标与配色、自定义字段与密码历史记录。
- **密码生成与 TOTP**：高强度随机密码/易记短语生成与强度评估；TOTP 动态口令生成、二维码扫描录入及实时倒计时。
- **自动填充与内置浏览器**：支持 Android 系统级 `AutofillService`（透明底部抽屉式解锁与匹配弹窗、按 Android 包名或 HTTPS 网站域名匹配，原生应用可手动选择条目）与内置 WebView 浏览器一键填表，支持**单条密码独立控制是否允许自动填充**。
  - 外部网页填充需要 Android 9 或更新版本。请先在 SafeCode「设置 → 自动填充与偏好」授权默认浏览器，填充时校验该浏览器的签名，并匹配条目中保存的 HTTPS 网站域名。Chrome 还需在其「自动填充服务」设置中选择「使用其他服务自动填充」。
- **Android 通行密钥（Android 14+）**：在「设置 → 自动填充与偏好 → 通行密钥」里启用系统提供程序，可在兼容浏览器和通过网站关联验证的原生应用中创建与使用 WebAuthn ES256 通行密钥。新创建的通行密钥可加密保存在保险库条目载荷内并随云同步与加密备份跨设备迁移（兼容早期仅本机硬件 Keystore 条目），本机通过 Android Keystore RSA-OAEP 硬件密钥封装保护，每次创建或登录均需系统生物识别或锁屏验证。在系统选择 SafeCode 后，从目标网站或应用的安全设置发起创建。浏览器来源使用 [公开的浏览器签名白名单](https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json) 中经筛选的发行签名，原生应用通过 [Digital Asset Links](https://developers.google.com/digital-asset-links/reference/rest/v1/assetlinks/check) 验证关联。当前支持同一 RP 域及其子域。
- **安全中心**：本地检测弱密码、重复密码、长期未更新密码并给出安全评分；支持基于 HIBP Range API 的 **k-Anonymity 密码泄露检测**。
- **迁移导入与加密备份**：
  - 支持 **SafeInCloud** 原生加密 `.db`（本地直接解密、防压缩炸弹与 XXE）、XML、CSV 导入向导。
  - 支持 Bitwarden、1Password、KeePass、LastPass、主流浏览器 CSV 及通用 JSON/CSV 双向导出与导入（各格式已对齐）。
  - 手动 `.safecode.bak` 和自动 `.scbak` 备份均包含保险库、文件夹及附件内容，恢复时会新建备份中的保险库。新自动备份可用生成时的主密码在另一台设备恢复，可从「导入、导出与备份」导出。升级后请先用主密码解锁一次。旧备份只能恢复条目，旧自动备份还需要原保险库。
- **多端加密同步（客户端）**：支持 WebDAV 及 Google Drive / OneDrive / Dropbox（OAuth PKCE）密文快照同步（含版本冲突三方合并与防回滚校验）、新设备首次安装引导**仅凭主密码从云端恢复**（`SAFECODE_SYNC_V2`，旧版 `V1` 同步自动无感升级与云端异常覆盖重初始化）以及对接自托管同步服务端。同步连接凭据保存在系统安全存储中。启用同步后修改主密码时，客户端会先更新云端快照加密，再提交本地修改。

#### 3. 配套模块原型
- **自托管同步服务端原型**（`apps/server`）：启动前配置高熵随机 `SAFECODE_ENROLLMENT_KEY`。注册请求中的 `authKey` 必须匹配该密钥，随后同步和设备列表使用注册返回的 Bearer 令牌。设备令牌在注册后 30 天到期，升级前无有效期的旧令牌也须重新注册。管理员可使用注册密钥单独撤销设备，详见 [自托管设备管理](apps/server/README.md)。Compose 默认监听本机地址，需要远程使用时请通过 HTTPS 反向代理提供服务。
- **浏览器扩展原型**（`apps/browser-extension`）：Chrome / Edge Manifest V3，支持本地 Web Crypto（PBKDF2 + AES-256-GCM）加密存储、严格域名防钓鱼匹配、弹窗生成密码与显式点击填充。扩展的密码前缀快捷解锁仅在当前浏览器会话的内存中有效。浏览器重启、扩展重载或前缀输错三次后，需要重新输入完整主密码。

---

## 如何发布新版本

仓库已配置 GitHub Actions 自动发布流水线（[`.github/workflows/release.yml`](./.github/workflows/release.yml)）。推送版本号 Tag 即可自动构建 Android APK、Windows 绿色版 ZIP、Linux 绿色版 tar.gz、浏览器扩展 ZIP 与 `SHA256SUMS.txt` 并创建 GitHub Release：

```bash
git tag v0.1.0
git push origin v0.1.0
```

Android 正式包需要发布密钥。将 `SAFECODE_ANDROID_KEYSTORE_BASE64`、`SAFECODE_ANDROID_STORE_PASSWORD`、`SAFECODE_ANDROID_KEY_ALIAS` 和 `SAFECODE_ANDROID_KEY_PASSWORD` 配置为 GitHub Actions Secrets。若在本地构建，使用 `SAFECODE_ANDROID_KEYSTORE` 指定密钥库的绝对路径。应用内更新会核验 GitHub 提供的 SHA-256 摘要，Android 安装还要求与当前应用签名一致且版本号更高。以前用调试签名分发的安装包需先备份保险库并验证备份，再迁移到正式签名版本。

正式构建会校验密钥库选定条目的公开证书，必须与 v0.1.21 发布包的签名一致。密钥库和口令由发布环境保管。

也可直接在 GitHub 仓库的 **Actions → Release SafeCode → Run workflow** 手动触发发布。

---

### 未来计划（未实现 / 规划中功能）

- **Phase 6 — 协作、限时分享与应急传承（未来计划）**：
  - **多用户端到端公钥体系**：基于账号 X25519 / Ed25519 身份密钥对的公钥目录与指纹核验。
  - **家庭/团队共享保险库**：共享库独立 `sharedVaultKey` 成员公钥封装分发、只读/可编辑权限控制与成员移除密钥轮换。
  - **单条限时零知识分享链接（Send）**：随机对称密钥仅存于 URL `#fragment`（服务端零知识），支持过期时间、最大查看次数、访问口令与随时撤销。
  - **可信联系人应急访问（Emergency Access）**：邀请应急联系人 → 申请访问 → 等待期（如 24 小时 / 7 天）→ 原主人一键拒绝或超时自动下发公钥封装恢复包。
- **其他平台实机验证与签名发布**：iOS / macOS 原生桥接代码已就位，需 macOS + Xcode 环境实机编译签名；Windows / Linux / 浏览器扩展新功能仍需完整真机联调。
- **服务端生产化与安全审计**：
  - 服务端生产化（Rust Axum + PostgreSQL、Token 鉴权中间件、TOTP 2FA、附件分块存储与限速）尚未落地，当前为 Node.js JSON 原型。
  - **Secret Key（2SKD）界面引导流程**与**同步完整性清单（MAC 防选择性丢弃）**尚未在应用层正式启用。
  - 本项目**尚未经过独立第三方安全审计**。

---

## 目录结构

```text
├── apps/
│   ├── client/              # Flutter 跨平台客户端（Android / Windows / Linux / macOS / iOS）
│   ├── server/              # 零知识同步服务端原型（Node.js + Docker）
│   └── browser-extension/   # 浏览器扩展原型（Manifest V3）
├── crates/
│   ├── safecode-core/       # Rust 加密、SQLite、导入、同步与安全核心
│   └── safecode-wasm/       # 浏览器与 Web 共用的 WASM 接口
└── docs/                    # 架构设计、安全模型与跨平台规划文档
```

## 相关文档

- [更新日志](./CHANGELOG.md)
- [文档索引](./docs/README.md)
- [架构设计与威胁模型](./docs/architecture-and-security.md)
- [全平台与服务端实现规划](./docs/other-platforms-plan.md)
- [SafeInCloud 原生加密备份导入方案](./docs/safeincloud-import-plan.md)
