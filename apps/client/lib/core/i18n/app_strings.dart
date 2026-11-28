enum AppLanguage {
  zhCN('zh_CN', '简体中文'),
  zhTW('zh_TW', '繁體中文'),
  enUS('en_US', 'English');

  const AppLanguage(this.code, this.displayName);
  final String code;
  final String displayName;
}

/// 轻量内置国际化字典（支持简体中文、繁体中文、英文实时切换）
class AppStrings {
  const AppStrings(this.lang);
  final AppLanguage lang;

  String get vault => switch (lang) {
        AppLanguage.zhCN => '保险库',
        AppLanguage.zhTW => '保險庫',
        AppLanguage.enUS => 'Vault',
      };
  String get security => switch (lang) {
        AppLanguage.zhCN => '安全中心',
        AppLanguage.zhTW => '安全中心',
        AppLanguage.enUS => 'Security',
      };
  String get generator => switch (lang) {
        AppLanguage.zhCN => '生成器',
        AppLanguage.zhTW => '產生器',
        AppLanguage.enUS => 'Generator',
      };
  String get settings => switch (lang) {
        AppLanguage.zhCN => '设置',
        AppLanguage.zhTW => '設定',
        AppLanguage.enUS => 'Settings',
      };
  String get unlockVault => switch (lang) {
        AppLanguage.zhCN => '解锁保险库',
        AppLanguage.zhTW => '解鎖保險庫',
        AppLanguage.enUS => 'Unlock Vault',
      };
  String get createVault => switch (lang) {
        AppLanguage.zhCN => '创建加密保险库',
        AppLanguage.zhTW => '建立加密保險庫',
        AppLanguage.enUS => 'Create Encrypted Vault',
      };
  String get addItem => switch (lang) {
        AppLanguage.zhCN => '新增条目',
        AppLanguage.zhTW => '新增項目',
        AppLanguage.enUS => 'Add Item',
      };
  String get trash => switch (lang) {
        AppLanguage.zhCN => '回收站',
        AppLanguage.zhTW => '資源回收筒',
        AppLanguage.enUS => 'Trash',
      };
}
