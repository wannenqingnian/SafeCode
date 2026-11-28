# SafeInCloud 原生加密备份文件导入方案

## 1. 开源参考与许可证合规

- 参考项目：`Alezy80/SIC2KeePass`（MIT License；内含 DotNetZip 为 Zlib License）。
- 合规策略：不直接复用 C# 或 DotNetZip 源码，在 Android 端先使用 Dart 纯本地安全实现（后续跨平台阶段同步移植至独立 Rust Crate `safecode-importer-sic`），并在应用“关于页面”与 `THIRD_PARTY_NOTICES.md` 中规范致谢。

## 2. 支持的文件格式与自动识别

- `SafeInCloud.db`、`SafeInCloud(<name>).db` 及用户重命名的 `.db` 文件（通过文件头魔数识别，不依赖文件名）。
- SafeInCloud 导出的 `XML` 文件（备用无损方案）。
- SafeInCloud 导出的 `CSV` 文件（备用兼容方案）。

## 3. 原生 `.db` 文件二进制结构与解密流程（基于公开格式分析）

1. **Header 解析**：
   - 2 字节 Magic Number（已知常见值 `1285` / `0x0505`）。
   - 1 字节 Schema Version（`sver`，如版本 `1`）。
   - 长度前缀字节数组：`salt`（主盐值）、`iv`（外层 AES-CBC 初始化向量）。
2. **外层密钥派生与解密**：
   - 使用用户输入主密码 + `salt` 执行 `PBKDF2-HMAC-SHA1`（历史版本常见 10,000 次迭代，派生 32 字节密钥）。
   - 使用 AES-256-CBC (PKCS#7) 解密外层数据块，提取内层元数据（`salt2`、`iv2`、`skey`、校验块 `check`）。
3. **主密码验证与内层解密**：
   - 校验密码正确性（失败立即返回 `InvalidPassword` 并擦除内存中的密码字节）。
   - 使用内层 `skey` + `iv2` 进行 AES-256-CBC 解密，得到 zlib 压缩流。
4. **流式解压与 XML 解析**：
   - 使用标准 zlib (RFC 1950) 流式解压，**强制设置解压字节上限（默认 256 MiB）防止压缩炸弹**。
   - 使用安全的非 DTD XML 解析器（拒绝 `<!DOCTYPE>` / `<!ENTITY>`，防 XXE 与实体放大攻击）解析 `<database>`、`<card>`、`<field>`、`<label>`、`<file>`、`<image>`、`<notes>`、`<history>`。

> **兼容性红线**：不假设 SafeInCloud 1 与 SafeInCloud 2 所有版本采用相同加密参数。版本路由器仅对经过真实测试样本验证的 `(magic, sver)` 放行；未验证版本必须明确报错并引导用户使用 XML/CSV 导入。

## 4. 无损字段映射与安全保障

- 完整映射：卡片名称、用户名、密码、网址、邮箱、手机号、银行卡、身份证件、安全笔记、自定义字段、自定义模板标记、标签/分类、收藏状态、图标与颜色、Base64 图片/附件、TOTP 密钥与参数、创建/修改时间、密码历史记录。
- **未知字段无损保留**：任何无法映射到标准字段的元素/属性均加密存入 `custom_fields` / `unmapped_metadata`，并在迁移报告中明确展示。
- **安全红线**：
  - 原始 `.db` 文件以只读模式打开，绝不修改。
  - 全程本地内存处理，严禁生成明文临时文件、严禁持久化原主密码、严禁在日志/崩溃报告中打印敏感字段。
  - 导入写入包裹在 SQLite 单事务内，支持中途取消并原子回滚，导入失败绝不破坏现有保险库。
  - 重复检测支持跳过、覆盖、合并、保留两份四种策略。
