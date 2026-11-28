# SafeCode 架构设计、加密体系与威胁模型（修订版 v2）

> 修订日期：2026-11-28。本版根据架构评审结论更新，取代 v1 中与之冲突的内容。

## 0. 架构评审后的关键决策

| 编号 | 决策 | 状态 |
| :--- | :--- | :--- |
| D1 | **Rust 共享核心**（`crates/safecode-core`）承担全部密码学与导入解析；Flutter 通过 `dart:ffi` 调用，Kotlin/Swift 通过 JNI/C ABI 调用 | 进行中 |
| D2 | **两密钥派生（2SKD）**：主密码 + 可选 128-bit Secret Key。本地阶段默认关闭，第四阶段（云同步）起默认开启 | 接口已预留 |
| D3 | **注册即生成用户非对称密钥对**（X25519 加密 + Ed25519 签名），为后续共享保险库预留 | 已实现于核心 |
| D4 | **同步完整性清单**：每保险库维护以 Vault Key 计算 MAC 的条目清单（id、revision、密文哈希），防选择性丢弃/单条回滚 | 第四阶段实现 |
| D5 | **元数据最小化**：本地与云端明文仅保留 id / revision / 时间戳；条目类型、收藏、文件夹、删除标记移入加密负载或 AAD | 本地已实施 |
| D6 | **系统集成走原生**：Android Autofill、iOS Credential Provider 使用 Kotlin/Swift 直接调用 Rust 核心，不嵌入 Flutter 引擎 | 第五阶段 |
| D7 | **Web 端与浏览器扩展并重**：Web 端作为正式支持平台纳入路线（本地 WASM / Web Worker 加密 + CSP/SRI 加固，并透明披露托管信任边界），浏览器扩展承担网页自动填充主场景 | 全平台正式目标 |
| D8 | **全平台平等协同研发**：取消“Android 优先”策略，Android / iOS / Windows / macOS / Linux / Web / 浏览器扩展 / 自托管同步服务端全部纳入平等的正式目标与发布矩阵 | 已确立 |

## 1. 分层结构

```text
┌─────────────────────────────────────────────────────────────┐
│ Flutter UI（Android / iOS / 桌面）   原生扩展（Autofill 等）     │
├──────────────────────────┬──────────────────────────────────┤
│ Dart 应用层（Riverpod）     │ Kotlin / Swift 系统集成             │
│  VaultService / KeyManager │                                  │
│  VaultDao (SQLite)         │                                  │
├──────────────────────────┴──────────────────────────────────┤
│ CryptoEngine 接口  ── RustCryptoEngine (dart:ffi, 后台 Isolate) │
├─────────────────────────────────────────────────────────────┤
│ Rust safecode-core：Argon2id / HKDF / XChaCha20-Poly1305 /     │
│ AES-256-GCM / X25519 / Ed25519 / 2SKD / SafeInCloud 解析         │
└─────────────────────────────────────────────────────────────┘
```

- 所有耗时密码学运算（尤其 Argon2id）在**后台 Isolate** 中调用 Rust，不阻塞 UI 线程。
- 实测：纯 Dart Argon2id（64 MiB, t=3, p=4）在桌面需 28.7 秒，不可用；改由 Rust 原生实现。

## 2. 密钥层级（含 2SKD）

```text
主密码 ──Argon2id(salt, m=64MiB,t=3,p=4)──▶ K_pw (32B)
Secret Key(可选,16B) ──HKDF(info="safecode-v2-sk", salt=account_id)──▶ K_sk (32B)
                                   未启用时 K_sk = 全 0
K_master = HKDF(ikm = K_pw XOR K_sk, info="safecode-v2-master")
   ├─ HKDF(info="safecode-v2-auth") ─▶ Auth Key（仅用于服务端认证）
   └─ HKDF(info="safecode-v2-mek")  ─▶ MEK
                                        │ XChaCha20-Poly1305 封装
                                        ▼
                                   User Key (32B 随机)
                                   ├─ 封装 Vault Key（每保险库独立）─▶ Item DEK（每条目独立）
                                   └─ 封装 用户私钥（X25519 + Ed25519 种子）
Recovery Key (32B 随机) ──HKDF──▶ REK ── 另封装一份 User Key
```

### 安全要点
1. **KDF 下限强制**：客户端拒绝低于 `m=19 MiB, t=2` 的参数（防恶意服务端降级）。
2. **AAD 绑定**：`safecode:v2:<domain>:<vault_id>:<item_id>`，防密文跨条目/跨保险库替换。
3. **Nonce**：XChaCha20 使用 192-bit OS CSPRNG 随机 Nonce。
4. **Secret Key 威胁收益**：服务器数据库整体泄露后，攻击者无法离线暴力破解主密码（需同时猜 128-bit 随机数）。设备本身被攻破时不提供额外保护。
5. **内存**：Rust 侧使用 `zeroize`；Dart 侧明文无法保证清除（`String` 不可变 + GC 复制），属已知残余风险。

## 3. 本地 SQLite 结构（v2）

| 表 | 明文列 | 加密列 |
| :--- | :--- | :--- |
| `local_meta` | key | value（KDF 参数、封装的 User Key / 私钥 / 恢复封装、公钥） |
| `vaults` | id, created_at, updated_at | encrypted_name, encrypted_vault_key |
| `items` | id, vault_id, revision, created_at, updated_at | encrypted_item_key, encrypted_payload（含类型、收藏、文件夹、删除时间、标签、历史、自定义字段、未识别字段） |
| `sync_outbox` | seq, entity_id, operation, base_revision, queued_at | — |

- 数据库升级通过 `onUpgrade` 版本化迁移；当前尚无发布用户，v1 → v2 直接重建。
- 解锁时单个条目解密失败不会阻止解锁，而是计入"损坏条目"并提示用户。

## 4. 威胁模型（STRIDE 摘要）

| 信任边界 | 威胁 | 缓解 | 残余风险 |
| :--- | :--- | :--- | :--- |
| 设备 / OS | 截屏、剪贴板、后台快照、云备份 | FLAG_SECURE；剪贴板敏感标记 + 定时清除；闲置与后台超时锁定；`allowBackup=false` + `dataExtractionRules` 全排除 | Root/越狱设备内存读取 |
| 本地数据库 | 离线暴力破解、元数据分析 | Argon2id + AEAD；元数据最小化 | 弱主密码（UI 强度引导） |
| 第三方导入文件 | 压缩炸弹、XXE、畸形二进制 | Rust 解析、解压上限、禁 DTD、事务回滚 | 未验证的 SafeInCloud 版本需降级 XML/CSV |
| 网络 / 服务端（第四阶段） | MITM、数据库泄露、恶意服务端篡改/丢弃/回滚 | TLS 1.3；2SKD；同步完整性清单；KDF 下限 | 服务端可见元数据（条目数量、时间） |
| Web 端（可选） | 服务端下发恶意代码直接窃取主密码 | 列为最后可选端；需 SRI/签名分发 | **Web 端无法提供与原生端同等的零知识保证** |

## 5. 生物识别（第五阶段设计）

不采用仅返回布尔值的 `local_auth` 判定。改为 Android Keystore 生成 `setUserAuthenticationRequired(true)` 的 AES 密钥，通过 `BiometricPrompt.CryptoObject` 解封缓存的 User Key；生物特征变更时密钥自动失效。

> 未经独立第三方安全审计，不宣称达到生产级安全标准。
