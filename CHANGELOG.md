# 更新日志（Changelog）

> **重要提示：除 Android 端外，其余平台及组件（Windows / macOS / Linux / iOS / Web / 浏览器扩展 / 自托管同步服务端）均未经过实际测试。**

## [v1.0.5] - 2026-12-16

### 通行密钥
- **条目内添加通行密钥**：在网站登录条目编辑器中新增「通行密钥」区块，可直接为当前站点（从条目网址推导 RP ID）与账号生成新的 WebAuthn/FIDO2 通行密钥（ES256），保存条目后生效并随加密保险库同步。
- **扫码导入通行密钥**：新增「扫码导入」，摄像头扫描或从相册识别二维码；支持 Google Authenticator 迁移二维码（otpauth-migration://）中的 U2F/FIDO 条目，其余二维码内容确认后也可导入。

### 品牌一致性
- **README 图标与软件图标统一**：仓库 README 的展示图标重新生成为与 Android/Windows 应用一致的启动图标。

## [v1.0.4] - 2026-12-09

### Android 自动填充修复
- **多浏览器逐一授权**：设置中的「管理网站填充浏览器」改为列出所有已安装且支持的浏览器（含 Soul、Chrome、Edge、Via、夸克等），不再要求设为系统默认浏览器才能授权填充网站账号。
- **修复普通 App 内嵌 WebView 回填被拦截**：`completeAutofill` 与取消恢复仅对浏览器包名校验浏览器授权，普通应用内嵌 HTTPS WebView 选完凭据后可正常回填。
- **Release 包 R8 规则补全**：新增 `androidx.autofill.**` 与 `androidx.slice.**` 保留规则，防止开启代码混淆后键盘内联自动填充建议失效。
- **区分新版服务名称**：Android 系统自动填充服务标签更新为「SafeCode CL」，并提示旧版 `SafeCode` 的自动填充选择不会自动迁移。

## [v1.0.3] - 2026-12-03

### 编辑体验
- **未保存提醒**：在条目编辑器中返回时，若内容已修改则弹出「保存更改？」对话框，可选择保存、放弃或继续编辑；内容未修改时直接返回。
- **安全笔记标题自动填充**：新建安全笔记时若标题为空，保存前自动取笔记首行（最多 24 个字符）作为标题。

### 安全与数据
- **擦除时清除云同步配置**：执行本地数据擦除后，同时清除已保存的云端同步配置与凭据，避免残留指向已擦除的保险库。
- **笔记段落渲染**：安全笔记在详情页按段落显示，保留换行与行距。

## [v1.0.2] - 2026-12-03

### 备份与恢复
- **完整软件数据备份**：在导入导出页新增「本地备份完整软件数据」，把密码库、云同步配置、全部软件设置与外观偏好合并进同一个 Argon2id + XChaCha20 加密的 `.safecode.bak` 快照；原有备份改名为「本地备份密码库」，仅含保险库、文件夹、条目与附件。
- **完整数据恢复**：恢复流程自动识别密码库备份、完整软件数据备份与自动备份（`.safecode.bak` / `.scbak`）；完整备份在恢复条目后继续还原云同步配置与软件设置。
- **本地备份恢复入口**：首次设置页新增「从本地备份恢复」，按本地备份 → 连接云端的顺序引导。

### 体验优化
- **快捷解锁前缀**：首次设置页支持用快捷解锁前缀解锁。
- **更新提示不再显示**：更新对话框新增「不再显示」按钮，可按版本号屏蔽该版本的自动更新提示，重新开启自动更新检查时清除屏蔽记录。
- **输入优化**：主密码输入框关闭自动纠错与输入建议，避免密码被输入法改写。

## [v0.1.25] - 2026-12-02

### 界面修复
- **英文认证设置**：将快捷解锁选择器移到说明下方，避免窄屏上的英文选项挤占标题空间；启用失败时使用当前界面语言，并说明快捷解锁与生物识别的主密码提醒不会强制重新验证。
- **液态玻璃主题**：保存的玻璃主题在本地偏好读取后立即应用，无需等待云同步配置；首页切换标签时复用保险库页面，并保留底栏的实时模糊、透明度和动效。

### Rust 核心完成度扩展
- **完整 KDBX 导入链路**：KDBX 3.1 与 4.x 的主密码/密钥文件组合、AES-KDF/Argon2id、外层认证、数据块校验、GZip 解压、内部保护流解密和 XML 字段映射统一由 Rust 执行。原生接口 `safecode_import_kdbx_v1` 只返回规范化结果，失败可区分格式、版本、认证、数据块完整性和资源上限。
- **通行密钥协议数据**：WebAuthn 注册的 RP 哈希、凭据 ID、COSE/SPKI 公钥、认证器数据与 attestationObject，以及断言阶段的 clientDataJSON、认证器数据、ES256 签名和 Base64URL 编码由 Rust 组装。Dart 只在无原生库环境保留兼容回退。
- **SafeInCloud 格式识别与同步内容比较**：SafeInCloud 原生数据库、XML、CSV 与未知格式的识别移入 Rust；云同步内容由 Rust 对嵌套 JSON 做键顺序无关的规范化比较，避免 Dart Map 序列化顺序造成误判冲突。
- **备份、主密钥和安全审计**：2SKD 主密钥派生、v3 备份快照组装与引用校验、弱密码/重复密码/过期密码审计均已由 Rust 完成，纯 Dart 路径仅作兼容回退。
- **浏览器扩展与原生包**：浏览器保险库、桌面配对、WebAuthn、密码生成和加密备份统一使用 Rust/WASM；桌面桥接的一次性配对码与扩展密码生成也改用 Rust CSPRNG。Android arm64 与 Windows 随包原生库更新为当前完整核心。扩展版本更新为 `0.3.2`。
- **验证与版本**：Rust 57 项单元测试通过；原生 FFI 与 KDBX 真实样本组成的 32 项兼容测试通过；Flutter 静态分析无问题；WASM `cargo check` 通过。测试版包名继续固定为 `com.safecode.safecode.rustbeta`，版本更新为 `0.1.25+26`。

## [v0.1.24] - 2026-12-02

### Rust 加密备份全链路下沉
- **手动加密备份**：`.safecode.bak` 的严格信封校验、Argon2id/HKDF 密钥派生、认证加解密和 JSON 信封组装迁入 Rust。原生核心限制 256 MiB 输入输出、校验 KDF 安全下限、盐和密文字段，并清楚区分格式错误、弱参数、密码错误与认证标签篡改。
- **自动备份 v2**：自动备份的信封组装和密码派生迁入 Rust；恢复时由 Rust 使用主密码重新派生备份密钥并验证认证标签。旧 v1 自动备份保留兼容读取，无原生核心的环境继续使用纯 Dart 回退。
- **浏览器组件**：新增 `seal_encrypted_backup`、`open_encrypted_backup`、`seal_auto_backup_v2` 和 `open_auto_backup_v2`，并增加自动备份往返、错误密码和严格信封测试。
- **验证与版本**：Rust 40 项单元测试、客户端原生 FFI 21 项、纯 Dart 备份与恢复 12 项、浏览器扩展 16 项通过；Flutter 静态分析无问题。测试版包名继续固定为 `com.safecode.safecode.rustbeta`，版本更新为 `0.1.24+25`。

## [v0.1.23] - 2026-12-02

### Rust 核心扩展
- **保险库与同步核心**：Rust 负责 v4 SQLite 建库和迁移、保险库、文件夹、条目和附件事务、保险库密钥元数据、彻底删除记录以及同步合并与冲突计划。
- **密码学与验证码**：Argon2id、HKDF、认证加密、身份密钥、KDBX 变换、TOTP、密码生成和密码强度接入原生 Rust，同时保留纯 Dart 回退。
- **导入器**：SafeInCloud、KeePass `.kdbx` 和 1Password `.1pux` 的解析、验证、字段映射与附件关联迁入 Rust；压缩包和解压边界在原生层统一校验。
- **通行密钥与浏览器扩展**：P-256、X25519、Ed25519 和 ES256 由 Rust 提供，浏览器组件与桌面桥接继续复用兼容协议。

## [v1.0.1] - 2026-12-03

### 多行字段编辑与展示，Android 原生库打包方式调整
- **多行文本字段**：条目编辑器中的普通文本字段改为多行输入（`TextInputType.multiline`，最少 3 行、不限最大行数），便于填写备注类内容。
- **段落式详情展示**：条目详情页的「备注」以及未加密的普通文本字段改为段落样式渲染，逐行保留换行并增加行距，不再以单行 `ListTile` 副标题形式截断；受保护字段（密码等）保持原有卡片样式。
- **Android 原生库打包**：`build.gradle.kts` 增加 `abiFilters` 限定 arm64，并启用 `jniLibs.useLegacyPackaging`，使 Rust 核心 `libsafecode_core.so` 以解压方式打包，规避部分设备对未压缩原生库的加载限制。

## [v1.0.0] - 2026-12-03

### Rust 原生核心正式发布，包名变更为 `com.cl.safecode`
- **Rust 核心转为默认实现**：此前 Rust 实现仅在 `--dart-define=SAFECODE_RUST_BETA=true` 下启用，自本版本起默认开启。新增 `safecodeRustEnabled` 编译期常量（`bool.fromEnvironment('SAFECODE_RUST_BETA', defaultValue: true)`），统一替换原先分散在 15 个文件、20 处的开关判断。如需回退到纯 Dart 实现，仍可传入 `--dart-define=SAFECODE_RUST_BETA=false`。
- **Android 包名变更**：主包名由 `com.safecode.safecode` 改为 `com.cl.safecode`，Kotlin 源码目录同步迁移至 `com/cl/safecode/`，同步更新自动填充服务、通行密钥服务、凭据提供程序与 Windows/iOS/macOS 侧的标识引用。旧版与新版可同时安装互不影响；因包名不同，保险库数据不互通，需通过导出备份（`.safecode.bak`）手动迁移。
- **原生库随正式版发布**：Android 构建不再限制 Rust 库只能用于 debug，`SAFECODE_RUST_BETA_JNI_DIR` 更名为 `SAFECODE_RUST_JNI_DIR`，移除 `.rustbeta` 应用 ID 后缀与「SafeCode Rust Beta」应用名占位符。Windows 客户端随包更新 `safecode_core.dll`。
- **版本号统一**：修正此前 `pubspec.yaml`、`update_service.dart` 与安装脚本三处版本号不一致的问题，统一为同一版本。

## [v0.1.22] - 2026-12-01

### 界面文案国际化重构、测试拆分与签名指纹校验
- **文案国际化重构**：新增 `core/l10n/ui_translations.dart`，集中存放简体中文原文到英文 / 繁体中文的翻译映射；`AppStrings.translate()` 统一处理占位符替换与回退，设置页、保险库、自动填充、生成器、导入导出等界面文案均接入 `Localizations` 委托，支持运行时切换语言并即时生效。
- **测试套件拆分**：原 `widget_test.dart` 拆分为主测试与 `autofill_widget_test.dart`、`editor_lock_widget_test.dart`、`vault_widget_test.dart` 三个专用文件，公共夹具提取到 `test/support/widget_fixtures.dart`（离线更新服务、内存生成器偏好、测试保险库会话与统一 override 集合）。新增 `isolatedWidgetTest` 辅助函数，在用例结束时先卸载界面再释放 mock，避免用例间互相污染。
- **修复测试挂起**：共享夹具中 `autoSyncConnectivityProvider` 误用 `Stream.empty()`，导致自动同步协程永不结束、后续用例连续超时；已改为 `Stream.value([ConnectivityResult.wifi])`。修复后全部 19 个测试文件、75 条用例一次通过。
- **Android 签名指纹校验**：`build.gradle.kts` 在正式构建时读取密钥库中选定条目的公钥证书，校验其 SHA-256 指纹必须与 `v0.1.21` 发布证书一致，避免误用其它密钥构建出无法覆盖升级的安装包。
- **移除冗余模块**：删除 `core/security/security_analyzer.dart`（功能已被其它模块覆盖，无残留引用）。

## [v0.1.21] - 2026-12-01

### 安全加固：设备令牌过期与撤销、扩展快捷解锁改为会话级
- **自托管服务端设备令牌 30 天到期**：`createSyncServer` 新增 `tokenTtlMs`（30 天）与可注入的 `now`，注册时写入 `expiresAt` 并在响应中返回 `deviceId` / `expiresAt`；无过期时间的旧令牌统一失效，设备须重新注册。
- **管理员单设备撤销**：新增 `DELETE /api/v1/devices/{id}`，请求头 `X-SafeCode-Enrollment-Key` 需匹配注册密钥；管理员可直接列出设备（含 `expiresAt`）。流式上传读取完请求体后再次校验令牌，防止令牌在上传期间过期或被撤销。
- **服务端文档**：新增 `apps/server/README.md`，说明令牌生命周期与设备管理接口。
- **浏览器扩展快捷解锁改为会话内存**：`quick_storage.js` 不再把快捷解锁凭据持久化到 IndexedDB，仅在当前浏览器会话内存中有效；浏览器重启、扩展重载或前缀输错三次后需重新输入完整主密码。扩展版本升至 `0.3.1`。
- **扩展候选菜单跨越锁定状态**：`background.js` / `content.js` 在锁定、配对撤销或条目禁用时关闭已打开的候选菜单，填充时由后台重新校验解锁状态、站点与条目权限。
- **编辑器草稿跨锁定保留（客户端）**：`VaultRepository` 新增 `preserveEditorDraft` / `takeEditorDraft`，锁定前用主密码密钥（AAD `editor-draft:v1`）封装当前编辑草稿，解锁后由 `main.dart` 自动恢复到对应条目；草稿密钥与明文用后即清零。`ItemEditorScreen.route` 新增 `draft` 参数。

### 重大变更：Android 签名密钥更换
- **自 `v0.1.21` 起 APK 使用新的发布证书签名**（`CN=Android Release, OU=Mobile Team, O=My Studio, C=CN`，RSA 4096）。已安装 `v0.1.9`–`v0.1.20` 正式版的设备**无法覆盖升级**，需先在「设置 → 导入、导出与备份」创建加密备份，卸载旧版后安装新版，再从备份恢复。

## [v0.1.20] - 2026-12-01

### 修复：应用内更新安装失败提示含糊
- **安装校验错误码细分**：此前 `installApk` 把「签名不一致 / 包名不同 / 版本不高于当前」合并为同一条 `APK_UNTRUSTED` 提示，用户无法判断真实原因。现将原生侧 `isTrustedApkUpdate` 重构为 `evaluateApkUpdate`，区分 `APK_SIGNATURE_MISMATCH`、`APK_PACKAGE_MISMATCH`、`APK_VERSION_DOWNGRADE`、`APK_SIGNATURE_UNREADABLE`、`APK_UNREADABLE` 五类错误码，并回传已安装 / 待安装版本号。
- **允许同版本重装**：版本比较由「必须严格更高」改为「只拦截降级」，避免重复下载同版本后无法覆盖安装。
- **可读的错误指引**：Dart 侧新增 `ApkInstallException` 与 `describeApkInstallFailure`，签名不一致时明确提示「设备上为调试版或早期版本，请先创建加密备份，卸载旧版后安装新版再恢复」，并以对话框展示而非一闪而过的 SnackBar。新增 `apk_install_error_test.dart` 5 条测试。
- **背景说明**：`v0.1.8` 及更早的 Release APK 使用 Android 调试证书签名，`v0.1.9` 起改用正式发布证书。调试签名无法覆盖升级到正式签名，属 Android 平台限制，需备份后卸载重装。

## [v0.1.19] - 2026-12-01

### 更新下载多线路加速、液态玻璃导航栏与卡片字段自定义
- **国内镜像多线路更新下载**：`UpdateService` 新增 `UpdateDownloadSource` 与 `buildCandidateDownloadSources`，按 `ghfast.top`、`gh-proxy.com`、`ghproxy.net`、`mirror.ghproxy.com` 顺序尝试加速线路并自动回退 GitHub 官方直连；每条线路均强制校验官方 `sha256:` 摘要，校验失败自动删除临时文件并切换下一条线路。下载进度面板新增「当前线路」显示（`activeSourceLabel`）。
- **液态玻璃底部导航栏**：新增 `LiquidGlassNavBar` 与 `LiquidGlassNavDestination`，选中指示器带位置与形变双动画、支持横向拖拽切换标签并带触感反馈，`home_shell.dart` 在液态玻璃主题下改用该导航栏。
- **卡片字段自定义**：`VaultItemPayload` 新增 `fieldLayout`，支持自定义字段标签与显示顺序，详情页按自定义顺序渲染（新增 `Card layout keeps custom labels and order across storage` 测试）。
- **设置页分组图标**：`AppGroupedSection` 新增 `leadingIcon`，「数据与同步」「认证」「锁定」「安全管理」「自动填充与偏好」「外观与语言」「关于与更新」各分组均带前置图标。
- **启动更新检查可测试化**：新增 `updateCheckServiceProvider`，`HomeShell` 启动更新检查改为从该 provider 读取，测试可注入离线实现，避免真实网络请求导致测试挂起。
- **保险库字母索引跳转**：新增字母索引快速定位条目，再次点击「保险库」标签可回到列表顶部（新增对应回归测试）。

## [v0.1.18] - 2026-11-30

### 详情页与编辑页主题切换
- 保险库、卡片详情和编辑卡片共享同一层液态玻璃背景。进入编辑、返回详情或返回保险库时直接切换页面，避免透明页面叠加和转场截图造成的闪烁或延迟。
- 编辑页只按需加载卡片已关联的应用图标。完整的已安装应用列表在打开应用选择器时加载。
- 保险库列表只在条目内容变化时重新计算密码强度和重复使用情况。查看历史更新时复用计算结果，并通过条目索引快速定位最近查看的项目。

## [v0.1.17] - 2026-11-30

### 自动更新与关于
- 「设置 → 关于与更新」新增「自动检查更新」开关，默认关闭。开启后，每次启动应用并首次解锁保险库时检查一次。发现新版会提示用户查看完整更新日志并自行确认下载。
- 「关于 SafeCode」新增可点击的 GitHub 项目地址，应用内版本号同步为 v0.1.17。
- GitHub Release 正文直接展示本版本的完整更新日志。

### 卡片编辑与详情
- 「编辑卡片 → 添加其它条目」新增「自定义」，可以输入字段名称，再填写字段内容。
- 「编辑卡片 → 排序项目」可以拖动调整卡片内的字段顺序。保存后，重新编辑和查看详情时都沿用同一顺序。
- 编辑页与详情页共用字段名称，旧卡片的「用户名」统一显示为「账号」，已有字段值可以正常读取。
- 详情页从进入时就绘制当前主题背景，并避免为页面转场截取旧画面，减少液态玻璃主题在转场后才出现的现象。

## [v0.1.16] - 2026-11-30

### 详情页可读性
- **账号字段间距**：调整保险库详情页中用户名、密码及其他字段的标签与内容间距，并在相邻字段卡片之间补充垂直留白，避免账号信息过于紧凑。

## [v0.1.15] - 2026-11-30

### Android 自动填充稳定性
- **键盘显示模式开关**：自动填充设置新增“在输入法中显示自动填充”，可在键盘内联候选与系统浮动候选之间切换，适配小布等不展示内联芯片的输入法。
- **候选消失后的悬浮入口**：新增可选的 SafeCode 无障碍悬浮入口。登录表单出现后会在当前密码框附近显示“SafeCode 填充”，点击后仅重新切换字段焦点以唤起 Android 标准自动填充，不读取或注入账号密码；首次开启会进入系统无障碍设置授权。
- **应用内嵌网页识别**：普通应用内受信任 HTTPS WebView 登录页可由系统自动填充解析，独立浏览器仍保留默认浏览器签名校验。
- **诊断与异常保护**：自动填充请求增加不包含凭据的诊断日志，解析或响应异常时安全返回空结果，避免服务崩溃。

## [v0.1.14] - 2026-11-30

### 自动填充与保险库交互修复
- **Android 自动填充恢复**：认证弹窗现在携带原始 `AssistStructure` 与客户端状态，按原始字段 ID 重新校验，避免网站刷新、焦点移动或可见性变化后凭据无法写入；保留重复触发时的填充建议，并继续严格校验应用包名与 HTTPS 网站域名。
- **应用与网站保存提示**：密码提交后由系统保存回调询问是否将账号保存到 SafeCode，并明确显示“应用”或“网站”来源；支持后续再次识别并填充保存的密码。
- **Android 14+ 保存页启动修复**：保存密码时通过 `PendingIntent` 后台启动许可（`MODE_BACKGROUND_ACTIVITY_START_ALLOWED`）拉起 SafeCode 保存页面，避免被 Android 14/15 的后台启动限制拦截。
- **全场景生物识别**：选择生物识别解锁后，无论应用启动、手动锁定还是后台自动锁定，锁定页都会自动发起系统身份验证。
- **保险库快速定位**：再次点击已选中的“保险库”可回到列表顶部；列表右侧新增可点击和拖动的 A–Z 字母索引，适配桌面与移动端。
- **可折叠界面**：分类栏、详情栏、设置分组和右侧导航均可折叠，并持久记忆状态；同时增加折叠后的留白，修复全部折叠时过度紧凑的问题。
- **新应用图标**：Android 桌面图标（mdpi–xxxhdpi）与应用内 Logo 统一替换为紫色猫抱密码锁新图标。

## [v0.1.13] - 2026-11-30

### 桌面端与浏览器扩展加密互联、自动填充与导入增强
- **浏览器扩展 0.2.0 与桌面端加密桥接**：新增 `browser_bridge_server.dart` 与 `bridge_client.js`、`autofill_core.js`，扩展通过 `http://127.0.0.1` 与本地 SafeCode 桌面端建立 ECDH 配对通道（含来源校验、重放防护、配对码与撤销），支持在扩展内直接读取保险库条目并填充、自动保存与更新，不再依赖复制粘贴。
- **内联填充菜单与银行卡/身份填充**：扩展 `content.js` 增加内联候选菜单、多字段表单识别与银行卡、身份信息类填充，`popup.html` / `popup.js` 同步更新；扩展测试从 3 项扩充至 7 项。
- **键盘自动输入（Auto-Type）**：新增 `auto_type_service.dart` 与 Windows `windows_hello_autotype.cpp/.h`，可按前台窗口标题、域名与进程名匹配条目，展开 `{USERNAME}{TAB}{PASSWORD}{ENTER}` 式输入序列，并经 Windows Hello 校验后注入。
- **系统保存与更新提示**：新增 Android 自动填充保存链路（`AutofillSaveRequestInfo`、`MainActivity`、`SafeCodeAutofillService`），仅在唯一同域名同账号时自动更新密码。
- **扩展内 WebAuthn 通行密钥**：新增 `webauthn_core.js` 与 `webauthn_inject.js`（经 `manifest.json` 注入页面 Main World），实现 RP ID 校验（仅 HTTPS 同域及子域）、ES256 创建与断言签名验证，配合桌面端桥接可同步通行密钥；`extension.test.mjs` 新增 RP ID 校验与签名往返用例。
- **KeePass `.kdbx` 与 1Password `.1pux` 导入**：新增 `kdbx_importer.dart`（支持 KDBX 4.x、Argon2id、ChaCha20、Keyfile、嵌套分组与内部二进制附件）与 `onepux_importer.dart`，导入向导同步接入。
- **可恢复的更新下载**：新增 `update_download_provider.dart`，支持 HTTP Range 断点续传、已校验缓存复用与下载取消，并在下载期间暂停闲置自动锁定；`UpdateService` 与相关测试同步增强。
- **生成器偏好持久化**：新增 `generator_preferences.dart` 保存生成模式、长度、字符集、词组数与 PIN 长度；存储不可用时回退默认值（2 秒超时）以免界面卡住。
- **自动同步策略设置**：`auto_sync_test.dart` 覆盖自动同步设置保存、旧配置兼容、启动同步与前台/网络状态切换。
- **iOS / macOS 生物识别桥接**：新增 `AppleBiometricBridge.swift`、`MacOSBiometricBridge.swift` 与 iOS `CredentialProviderViewController.swift`，接入系统身份验证与凭据提供程序。

## [v0.1.12] - 2026-11-30

### 通行密钥（Passkey）系统设置诊断与引导优化
- **系统提供程序状态检测**：新增 `PasskeyProviderSettings.kt`、`getPasskeyProviderStatus` 通道方法及 `AndroidManifest.xml` `<queries>` 声明，在「设置 → 自动填充与偏好 → 通行密钥」展示当前设备系统级提供程序实时状态（已启用 / 未启用 / 不支持 / 未识别 / 未知），并在从系统设置返回应用时自动刷新状态。
- **厂商系统设置跳转兜底**：打开系统通行密钥设置时优先跳转 `Settings.ACTION_CREDENTIAL_PROVIDER`；若系统或 Android 14 厂商设置未暴露该页面，则回退打开系统设置主页并提示搜索「通行密钥」或「自动填充」选择 SafeCode。
- **通行密钥设置页容错解耦**：重构 `PasskeySettingsScreen` 状态加载逻辑，使系统提供程序设置卡片与本机密钥列表读取互不阻塞，并新增 `widget_test.dart` 回归测试。

## [v0.1.11] - 2026-11-30

### Android 通行密钥（Passkey）与自动填充改进
- **Android 14+ 系统级通行密钥提供程序**：新增 `SafeCodeCredentialProviderService`、`PasskeyActivity`、`PasskeyStore`、`PasskeyProtocol`、`PasskeyTrust` 与 `PasskeySettingsScreen`，支持在兼容浏览器（基于经筛选的签名白名单 `passkey_privileged_apps.json`）及通过 Digital Asset Links 验证的原生应用中创建与使用 WebAuthn / FIDO2 ES256 通行密钥。
- **通行密钥端到端加密与换机同步**：在 `VaultItemPayload` 中新增 `PasskeyCredential` 模型并在 `VaultSessionNotifier` 中实现 `reconcilePasskeysWithDevice` 双向同步，新建通行密钥加密保存于保险库条目并随云同步与加密备份迁移到新设备（本机另由 Android Keystore RSA-OAEP 硬件密钥封装，每次创建或登录需生物识别/锁屏验证），条目详情页与「设置 → 自动填充与偏好 → 通行密钥」支持查看及删除同步/本机密钥。
- **擦除数据清理联动**：在解锁初始化页及设置页抹除本机数据时联动清理设备通行密钥（`eraseAllLocalData(includeDevicePasskeys: true)`），防止残留本机凭据。
- **自动填充弹窗关闭恢复**：在 `AutofillAuthenticationActivity` 与 `MainActivity` 中新增 `keepAutofillSuggestionOnDismiss`，当用户取消解锁或未选择条目关闭抽屉时刷新空认证数据集回复，避免系统销毁当前填充会话，再次点击输入框仍可重新唤起填充建议。

## [v0.1.10] - 2026-11-30

### 云端同步与自动填充优化
- **自动后台同步协调器（`AutoSyncCoordinator`）**：在 `vault_providers.dart` 与 `home_shell.dart` 接入数据变更防抖自动同步与切回前台定时静默同步机制，可在不打断操作的前提下自动保持多端密文同步。
- **云端附件去重增量同步**：在 `cloud_sync_engine.dart` 与 `vault_repository.dart` 扩展 `CloudAttachmentStorageAdapter` 能力，支持按 SHA-256 分块增量上传/下载加密附件，并新增 `cloud_sync_v2_test.dart` 覆盖同步逻辑。
- **Android 浏览器自动填充兼容性增强**：在 `AutofillBrowserTrust.kt`、`SafeCodeAutofillService.kt` 与 `autofill_service.xml` 中支持 Android 8+ 默认浏览器与主流已知浏览器的 HTTPS 网页自动填充，同时保留按包名撤销/重新授权能力。

## [v0.1.9] - 2026-11-29

### 安全加固与签名校验
- **Android 正式发布签名机制**：`build.gradle.kts` 与 `.github/workflows/release.yml` 强制要求使用正式发布密钥库（`SAFECODE_ANDROID_KEYSTORE` 等环境变量 / Secrets）构建 Release APK。
- **应用内更新 SHA-256 与来源校验**：`UpdateService` 拒绝非官方仓库下载链接与缺少 `sha256:` 摘要的发行资产，流式下载完成后严格核验 SHA-256 摘要，校验失败自动删除临时文件。
- **Android 浏览器签名信任校验**：新增 `AutofillBrowserTrust.kt`，外部网页自动填充要求 Android 9+、先授权默认浏览器并在填充时校验浏览器包签名，仅匹配 HTTPS 网站同源域名。
- **同步凭据安全存储与改密顺序保护**：新增 `sync_config_store.dart` 将同步连接凭据存入系统安全存储；启用同步后修改主密码时先更新云端快照加密再提交本地修改。
- **浏览器扩展防钓鱼收紧**：`domain.js` 与 `manifest.json` 严格限制为 `https://` 同 Origin 匹配并移除明文 HTTP 内容脚本匹配规则，新增 `webNavigation` 来源校验。
- **Windows Hello 暂行停用**：按 [README.md](file:///d:/Software/Android/SafeCode/README.md) 调整，Windows Hello 解锁暂时停用。

## [v0.1.8] - 2026-11-29

### 主题与界面精简
- **删除云端同步「多设备防覆盖保护」说明卡片**：已从 `sync_devices_screen.dart` 移除底部的「多设备防覆盖保护」介绍卡片，页面更简洁。
- **液态玻璃主题支持切换与自定义强调色**：
  - **自定义调色弹窗**：在 `settings_screen.dart` 的「外观与语言」中保留预设强调色圆点，新增调色板自定义按钮（显示当前 `#RRGGBB` 色值），点击可弹出自定义强调色面板，支持色相 / 饱和度 / 亮度滑块实时预览与 `#RRGGBB` 十六进制色值直接输入。
  - **液态玻璃底色联动**：在 `liquid_glass.dart` 中将 `LiquidGlassBackdrop` 的底层环境渐变也改为随 `seedColor` 动态着色（此前仅光晕球联动、底色固定冷蓝紫），开启液态玻璃主题时切换或自定义强调色会立刻呈现对应的玻璃氛围。
  - **本地持久化**：在 `vault_providers.dart` 中补充了 `seedColorArgb` 与 `themeMode` 的本地保存与重启恢复，重启应用后不会丢失自定义颜色。

### Android 自动填充与体验优化
- **底部抽屉式自动填充弹窗**：新增 `AutofillDrawerTheme` 透明主题与透明 `AutofillAuthenticationActivity`，在 `HomeShell` 中以底部滑入抽屉过渡展示 `AutofillPickerScreen`。
- **包名严格匹配与友好标签**：`SafeCodeAutofillService` 获取并展示调用方应用名称标签；`AutofillPickerScreen` 对 Android 应用默认严格按包名匹配，需主动展开「从全部条目中选择」才会显示其他未绑定条目（已在 `widget_test.dart` 新增对应测试）。
- **Android 应用内更新安装与下载取消**：新增 `FileProvider`（`file_paths.xml`）、`REQUEST_INSTALL_PACKAGES` 权限与原生 `installApk` 通道；`UpdateService.downloadAsset` 支持通过 `isCancelled` 取消下载并在 Android 端写入临时 `updates` 目录以便调起系统安装。

## [v0.1.7] - 2026-11-29
- 新增更多浏览器兼容包名、内联自动填充建议与空字段保护，发布 `v0.1.7`。

## [v0.1.6] - 2026-11-29
- 优化网站自动填充匹配逻辑与快捷解锁体验，发布 `v0.1.6`。

## [v0.1.5] - 2026-11-29
- 强化 Android 强生物识别策略、完整 `.safecode.bak` / `.scbak` 备份恢复、浏览器扩展严格 HTTPS 匹配与服务端设备注册/Bearer 令牌鉴权，发布 `v0.1.5`。

## [v0.1.4] - 2026-11-29
- 改进云端同步异常恢复与重初始化、应用内更新下载以及主列表条目左滑删除与撤销，发布 `v0.1.4`。

## [v0.1.3] - 2026-11-29
- 新增首次安装仅凭主密码从云端恢复、`SAFECODE_SYNC_V1` 自动无感升级为 `V2`，发布 `v0.1.3`。

## [v0.1.2] - 2026-11-28
- 对齐多格式导入导出、补充 GitHub Releases 更新检查及非 Android 未测试声明，发布 `v0.1.2`。
