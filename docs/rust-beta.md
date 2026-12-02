# SafeCode Rust 测试版

Flutter 界面保留。测试版通过 `--dart-define=SAFECODE_RUST_BETA=true` 启用 Rust AEAD、HKDF、SHA-256、Ed25519 签名和验签，以及 Ed25519、X25519 身份公钥派生。原有密文封装和数据库格式继续使用。恢复码格式化与解析由 Rust 完成，Dart 仅保留无原生库环境的纯 Dart 回退。SafeInCloud v1 `.db` 的文件识别、解密、解压、XML/CSV 解析和卡片字段映射在后台交由 Rust 完成。Rust 也处理附件校验、标签和密码历史提取、重复条目匹配及字段合并。完整 KeePass KDBX 3.1/4.x 导入链路在 Rust 中完成；1Password `.1pux` 的 ZIP 解压、JSON 字段映射和附件关联也由 Rust 完成。Dart 为导入结果补齐客户端 ID、日期对象和平台存储。

Rust SQLite 创建 v4 数据库，并在单个事务中将 v2、v3 升级到 v4。升级保留条目和同步队列，移除已停用的 PIN 包装密钥。v1、未知版本和无法识别的未标记数据库保留原数据并给出错误。

Rust 负责保险库条目的封装。条目密钥由 Rust 生成并用保险库密钥包装，条目载荷用条目密钥加密，两者都绑定保险库和条目标识。条目密钥与载荷的 AAD 格式只在 Rust 中定义一处，读取路径和写入路径共用。Dart 继续组装条目信封的 JSON 内容并提供条目的版本和日期。

测试版解锁时通过 Rust SQLite 读取 v4 库中的加密条目。常规条目和附件的读取、写入及删除由 Rust 执行。单保险库批量导入和整份 SafeCode v3 备份恢复以 Rust SQLite 事务提交，失败会回滚。完整恢复中的保险库、文件夹、条目、附件和同步队列共享同一个事务，Dart 继续负责解析备份结构和映射 ID。

同步入站的保险库、文件夹、条目、附件和删除记录写入由 Rust SQLite 执行。删除文件夹会在同一事务中移出所属条目并记录删除，删除保险库会清除对应条目的同步队列。Rust 决定逐条同步的冲突分支、删除记录抑制、版本倒退保护和下一次上传版本，也负责保险库与文件夹的合并决策、默认库重映射和结构变更上传判断。并发冲突时的密码历史去重、排序和条数上限，以及冲突副本的标题后缀、初始版本、收藏标记和删除标记清除，同样由 Rust 计算。Dart 继续生成内容比较结果并负责网络传输。

Rust 负责同步文件夹的拓扑排序，保证父目录先于子目录写入。父目录在待写入批次和本地保险库中都不存在时，该目录被标记为孤立目录并降级挂载到保险库根目录。Dart 保留相同的排序逻辑作为无原生库环境的回退。

测试版串行调度两边的数据库操作。切换到 Rust 时先关闭 sqflite 连接，避免两份 SQLite 库在同一个进程中同时打开保险库文件。

解锁后，Rust 在同一次 SQLite 读事务中读取保险库、文件夹和加密条目。常用本地元数据读写和彻底删除记录的查询也由 Rust 执行。解锁失败计数在单个事务内递增，清空本机数据则在同一个事务内删除对应记录，任何删除失败都会回滚。

保险库初始化、主密码修改和恢复码重置的密钥元数据由 Rust SQLite 在单个事务内提交。提交前核对旧密钥记录，拒绝使用过期状态覆盖已更新的密码或恢复码。该事务限于本地保险库，云端同步由客户端继续协调。

手动创建和同步创建保险库、文件夹共用 Rust SQLite 写入路径。同步删除标记和最近模板也通过 Rust 读写。密码提醒由 Flutter 判断是否到期，由 Rust 在事务内核对旧时间戳后写入，避免同一间隔内的并发请求重复弹出提醒。

WASM 的 `plan_cloud_sync_items` 接受 JSON 元数据。每个候选包含本地状态、远端状态、两端内容快照和彻底删除标志。状态为 `[revision, epochMicroseconds]` 或 `null`。Rust 递归规范化 JSON 键顺序后比较内容，接口无需传入密码或加密密钥。

`plan_cloud_sync_structure` 接受本地和远端两组保险库、文件夹及删除记录。保险库条目为 `[id, isDefault, epochMicroseconds]`，文件夹为 `[id, vaultId]`。计划返回默认库重映射、合并所引用的记录索引和上传标志，名称与条目内容留在调用方。

`plan_cloud_sync_conflicts` 接受每组冲突的密码历史行，每行为 `[passwordId, epochMilliseconds, epochMicroseconds]`，`passwordId` 为 `null` 表示不参与去重。返回按时间倒序排列的选中索引、冲突副本标题后缀、初始版本、收藏标记和删除标记清除。

`plan_cloud_sync_folder_order` 接受 `folders` 数组和 `existingFolderIds` 数组。`folders` 每项为 `{id, parentId}`，`parentId` 为 `null` 表示根目录。返回 `orderedIds` 和 `orphanIds`。

TOTP 校验码由 Rust 生成。Rust 负责 RFC 4648 Base32 解码和 RFC 6238 的 HMAC 动态截断，算法编号 `1` 对应 SHA-1，`2` 对应 SHA-256，`3` 对应 SHA-512，计数器由调用方按周期换算后传入。Dart 继续解析 `otpauth://` URI、换算算法编号和计数器，并在无原生库时回退到纯 Dart 实现。`totp_code` 和 `totp_decode_base32` 同时提供给 WASM。

密码哈希和系统随机数由 Rust 提供。SHA-1 用于安全中心的 k-Anonymity 泄露检测，SHA-256 用于 OAuth 的 PKCE S256 挑战，摘要由 Rust 返回原始字节，十六进制编码留在调用方。PKCE 的校验器和状态值改由 Rust 的加密随机源生成。Dart 在无原生库时回退到 `cryptography` 库和 `Random.secure()`。`safecode_hash_v1` 与 `safecode_random_v1` 提供给原生库，`sha1`、`sha256` 和 `random_bytes` 提供给 WASM。

WASM 目标的随机数来自浏览器的 `crypto.getRandomValues`，其他平台来自系统的加密随机源。

Rust 测试版通过原生核心生成保险库密钥、盐和加密随机数。自动备份的 v1、v2 密钥均使用现有 Rust HKDF 计算，保留各版本的派生参数和文件格式。

快捷解锁使用 Rust HMAC-SHA256 派生前四字符的包装密钥，并继续将加密记录存放在系统安全存储中。既有记录格式和三次错误重试上限保持兼容。WASM 提供相同的 `hmac_sha256` 算法接口。

主题、语言和侧栏等偏好及同步设置迁移标记由 Rust SQLite 读写。同步凭据仍保存在系统安全存储中。旧版云同步 v1 文件的密钥也由 Rust 派生，保留原有盐和用途标签。

手动 `.safecode.bak` 备份的信封校验、Argon2id/HKDF 密钥派生、XChaCha20-Poly1305 加解密和 JSON 组装由 Rust 完成。Rust 复核 KDF 资源参数、盐长度、算法标识、Nonce、认证标签和 256 MiB 输入输出上限；密码错误与文件篡改统一按认证失败处理。Rust 生成的备份可由旧 Dart 路径打开，旧版备份也可由 Rust 打开。原生入口为 `safecode_encrypted_backup_v1`。

v2 自动备份的信封组装和密码派生也由 Rust 完成。恢复时，Rust 根据信封中的 KDF 参数和主密码重新派生备份密钥并验证认证标签；旧 v1 自动备份保留兼容读取。无原生核心时，Flutter 使用原有纯 Dart 回退。

Rust/WA[已脱敏] 备份接口为 `seal_encrypted_backup`、`open_encrypted_backup`、`seal_auto_backup_v2` 和 `open_auto_backup_v2`，浏览器扩展测试覆盖生成、恢复、错误密码和自动备份往返。

桌面配对桥接的通行密钥使用 Rust 生成 P-256 密钥和 ES256 签名。旧版 PKCS#8 私钥可继续使用，签名保持 DER 格式。WebAuthn 注册与断言所需的 RP 哈希、COSE/SPKI 公钥、认证器数据、clientDataJSON、attestationObject、签名和 Base64URL 编码由 Rust 组装；Flutter 负责授权提示、保险库读写与桥接传输。原生入口为 `safecode_webauthn_v1`，WASM 导出 `create_webauthn_credential` 和 `create_webauthn_assertion`。

完整 KeePass 导入在 Rust 中完成。主密码与 XML/十六进制/原始 32 字节密钥文件先组合为 composite key，再由 AES-KDF 或 Argon2id 变换，随后验证主密钥、KDBX 3.1 起始块或 KDBX 4.x 头部 SHA-256/HMAC。AES-256-CBC、ChaCha20、哈希块流、HMAC 块流、GZip、内部头、Salsa20/ChaCha20 保护字段和 XML 映射均由 Rust 处理。原生入口为 `safecode_import_kdbx_v1`，输入总量限制为 256 MiB，解压上限为 64 MiB，单附件上限为 25 MiB。

Rust 测试版的随机密码、可读口令和 PIN 均由 Rust 生成。Flutter 负责传递字符选项和现有词表。密码强度也由 Rust 计算，Flutter 根据分数和反馈标记显示原有等级和提示。WASM 的 `evaluate_password_strength` 接受 UTF-16 码元，返回分数、估计熵和反馈位标记。浏览器扩展通过 WASM 生成密码，沿用原字符集，并使用拒绝采样避免取模偏差。

`safecode-wasm` 提供 AEAD、HKDF、SHA-256、Ed25519、X25519 公钥派生、Argon2id、WebAuthn、KeePass 和 SafeInCloud 接口。`argon2id` 返回 32 字节密钥，资源参数范围与客户端一致。`detect_safeincloud_export` 识别原生数据库、XML、CSV 与未知格式；`parse_safeincloud_export` 返回 XML 树或 CSV 行的 UTF-8 JSON；`map_safeincloud_xml` 和 `map_safeincloud_csv` 返回已映射卡片；`match_safeincloud_cards` 与 `merge_safeincloud_fields` 处理重复项。`import_kdbx_database` 完成完整 KDBX 认证和映射。浏览器扩展已接入本地保险库的 WASM 加密接口。

WASM 的 `seal` 和 `open` 使用 32 字节密钥。算法编号 `1` 使用 XChaCha20-Poly1305 和 24 字节 nonce，算法编号 `2` 使用 AES-256-GCM 和 12 字节 nonce。调用方为每次加密生成新的随机 nonce，`seal` 返回密文与末尾 16 字节的认证标签。

## 本地验证

KDBX 3.1 和 4 的外层文件头及密钥派生参数由 Rust 解析。解析器只检查前 4 MiB，返回字段在原文件中的范围。WASM 同时保留底层 `parse_kdbx_header` 和完整入口 `import_kdbx_database`。

KDBX 3.1 哈希块流、KDBX 4.x HMAC 块流、GZip 解压和 KDBX 4.x 内部头解析同样由 Rust 完成。数据块必须连续编号、通过 SHA-256 或 HMAC-SHA256 认证、以终止块结束，并且终止块后不得有残留数据。内部头拒绝重复或缺失的保护流字段，只接受 Salsa20 与 ChaCha20。Rust 在解压前和解压后执行 64 MiB 上限，单个内部头附件限制为 25 MiB。无原生库时，Dart 回退路径执行相同的边界检查。WASM 继续提供各阶段接口，便于导入工具逐步验证真实文件。

Rust 测试版在后台分块读取更新包并计算 SHA-256。新下载、断点续传和缓存复用共用校验路径。Rust 会复核打开的文件大小，客户端只使用摘要与发布信息匹配的安装包。

1Password `.1pux` 导入不把归档路径落到文件系统。Rust 解析经典 ZIP 中央目录，只接受 Stored 和 Deflate 项，拒绝加密、分卷、ZIP64、符号链接、绝对路径、路径穿越、重复规范化路径和重复 `export.data`；原始包和解压总量均限制为 128 MiB，单个附件限制为 25 MiB。每个读取项都核对本地头、长度和 CRC-32，只处理 `export.data` 与同一归档根下的 `files/`。附件以 Base64 放在一次性 JSON 结果中，Dart 复制后立即清零原生结果缓冲区。WASM 通过 `parse_onepux_archive` 提供相同解析。

浏览器扩展本地保险库使用 Rust/WASM 执行 PBKDF2-SHA256 和 AES-256-GCM。既有 v1 密文格式保持兼容。扩展与桌面的配对使用同一套 Rust X25519、HKDF-SHA256 和 AES-256-GCM，扩展通过 WASM 调用，桌面测试版通过原生库调用。消息格式兼容既有客户端。加载源码版扩展前，在 `apps/browser-extension` 下执行 `npm run build:wasm`，需要 Rust 的 `wasm32-unknown-unknown` 目标及 `wasm-bindgen-cli 0.2.130`。之后执行 `npm test` 可验证保险库和桌面配对协议的兼容性。

桌面桥接的六位一次性配对码和浏览器扩展请求的随机密码同样由 Rust 的加密随机源生成。配对码使用拒绝采样避免数字取模偏差；无原生库环境保留 `Random.secure()` 兼容回退。

```powershell
cargo test --locked --manifest-path crates/safecode-core/Cargo.toml --features vault-sqlite
rustup target add wasm32-unknown-unknown
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path crates/safecode-wasm/Cargo.toml
cargo install wasm-bindgen-cli --version 0.2.130 --locked
wasm-bindgen --target web --out-dir dist/safecode-wasm crates/safecode-wasm/target/wasm32-unknown-unknown/release/safecode_wasm.wasm
```

运行 Flutter 兼容测试前，用 `--features vault-sqlite` 构建本机动态库，将 `SAFECODE_RUST_TEST_LIBRARY` 设为库的绝对路径，并将库所在目录加入系统的动态库搜索路径（Windows 为 `PATH`，Linux 为 `LD_LIBRARY_PATH`）。再从 Flutter 客户端目录运行 `flutter test test/rust_beta_test.dart`。

Android Rust 测试版固定使用 `com.safecode.safecode.rustbeta`，与正式版保有独立数据。使用相同调试签名可以覆盖同包名测试版。Beta 6 的 `com.safecode.safecode.rustbeta6` 数据可通过备份导入。使用 Android NDK 和 `--features vault-sqlite --target aarch64-linux-android` 编译 Rust 核心，将 `SAFECODE_RUST_BETA_JNI_DIR` 指向包含 `arm64-v8a/libsafecode_core.so` 的目录，再从 Flutter 客户端目录执行以下命令。

```powershell
flutter build apk --debug --target-platform android-arm64 --split-per-abi --dart-define=SAFECODE_RUST_BETA=true
```

测试时请使用合成数据或备份副本。
