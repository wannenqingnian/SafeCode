# 更新日志（Changelog）

> **重要提示：除 Android 端外，其余平台及组件（Windows / macOS / Linux / iOS / Web / 浏览器扩展 / 自托管同步服务端）均未经过实际测试。**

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
