import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:sqflite/sqflite.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import '../crypto/password_generator.dart';
import '../importers/general_importer_exporter.dart';
import '../importers/safeincloud/sic_importer_service.dart';
import '../security/android_security_service.dart';
import '../security/security_center_service.dart';
import '../sync/cloud_sync_engine.dart';
import '../sync/sync_client.dart';
import '../vault/vault_database.dart';
import '../vault/vault_models.dart';
import '../vault/vault_repository.dart';

final cryptoEngineProvider = Provider<CryptoEngine>((ref) => DartCryptoEngine());
final vaultDatabaseProvider = Provider<VaultDatabase>((ref) => VaultDatabase());

final vaultRepositoryProvider = Provider<VaultRepository>((ref) {
  return VaultRepository(
    database: ref.watch(vaultDatabaseProvider),
    crypto: ref.watch(cryptoEngineProvider),
  );
});

final passwordGeneratorProvider =
    Provider<PasswordGenerator>((ref) => PasswordGenerator());

final androidSecurityProvider = Provider<AndroidSecurityService>((ref) {
  final service = AndroidSecurityService();
  ref.onDispose(service.dispose);
  return service;
});

final securityCenterProvider = Provider<SecurityCenterService>((ref) {
  return SecurityCenterService(
    passwordGenerator: ref.watch(passwordGeneratorProvider),
  );
});

final sicImporterProvider = Provider<SicImporterService>((ref) {
  return SicImporterService(ref.watch(vaultRepositoryProvider));
});

final generalImporterExporterProvider = Provider<GeneralImporterExporter>((ref) {
  return GeneralImporterExporter(
    repo: ref.watch(vaultRepositoryProvider),
    crypto: ref.watch(cryptoEngineProvider),
  );
});

final syncClientProvider = Provider<SyncClient>((ref) => SyncClient());

final cloudSyncEngineProvider = Provider<CloudSyncEngine>((ref) {
  return CloudSyncEngine(
    repo: ref.watch(vaultRepositoryProvider),
    cryptoEngine: ref.watch(cryptoEngineProvider),
  );
});

enum VaultAuthStatus { loading, uninitialized, locked, unlocked }

class VaultSessionState {
  const VaultSessionState({
    required this.status,
    this.vaults = const [],
    this.activeVaultId,
    this.folders = const [],
    this.items = const [],
    this.corruptedItemIds = const [],
    this.failedAttempts = 0,
    this.lockoutUntil,
    this.errorMessage,
    this.pendingRecoveryCode,
    this.pendingPostSetupAction,
    this.preferredUnlockMethod = 'password',
    this.biometricAvailable = false,
    this.biometricEnrolled = false,
    this.pinEnrolled = false,
    this.recentlyViewedIds = const [],
  });

  final VaultAuthStatus status;
  final List<VaultSummary> vaults;
  final String? activeVaultId;
  final List<VaultFolder> folders;
  final List<VaultItem> items;
  final List<String> corruptedItemIds;
  final int failedAttempts;
  final DateTime? lockoutUntil;
  final String? errorMessage;
  final String? pendingRecoveryCode;
  final String? pendingPostSetupAction;
  final String preferredUnlockMethod;
  final bool biometricAvailable;
  final bool biometricEnrolled;
  final bool pinEnrolled;
  final List<String> recentlyViewedIds;

  VaultSessionState copyWith({
    VaultAuthStatus? status,
    List<VaultSummary>? vaults,
    String? activeVaultId,
    bool clearActiveVault = false,
    List<VaultFolder>? folders,
    List<VaultItem>? items,
    List<String>? corruptedItemIds,
    int? failedAttempts,
    DateTime? lockoutUntil,
    bool clearLockout = false,
    String? errorMessage,
    bool clearError = false,
    String? pendingRecoveryCode,
    bool clearRecoveryCode = false,
    String? pendingPostSetupAction,
    bool clearPostSetupAction = false,
    String? preferredUnlockMethod,
    bool? biometricAvailable,
    bool? biometricEnrolled,
    bool? pinEnrolled,
    List<String>? recentlyViewedIds,
  }) {
    return VaultSessionState(
      status: status ?? this.status,
      vaults: vaults ?? this.vaults,
      activeVaultId:
          clearActiveVault ? null : (activeVaultId ?? this.activeVaultId),
      folders: folders ?? this.folders,
      items: items ?? this.items,
      corruptedItemIds: corruptedItemIds ?? this.corruptedItemIds,
      failedAttempts: failedAttempts ?? this.failedAttempts,
      lockoutUntil: clearLockout ? null : (lockoutUntil ?? this.lockoutUntil),
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
      pendingRecoveryCode: clearRecoveryCode
          ? null
          : (pendingRecoveryCode ?? this.pendingRecoveryCode),
      pendingPostSetupAction: clearPostSetupAction
          ? null
          : (pendingPostSetupAction ?? this.pendingPostSetupAction),
      preferredUnlockMethod:
          preferredUnlockMethod ?? this.preferredUnlockMethod,
      biometricAvailable: biometricAvailable ?? this.biometricAvailable,
      biometricEnrolled: biometricEnrolled ?? this.biometricEnrolled,
      pinEnrolled: pinEnrolled ?? this.pinEnrolled,
      recentlyViewedIds: recentlyViewedIds ?? this.recentlyViewedIds,
    );
  }
}

class VaultSessionNotifier extends StateNotifier<VaultSessionState> {
  VaultSessionNotifier(
    this._repo,
    this._security, {
    this.idleLockDuration = const Duration(minutes: 5),
    this.backgroundGraceDuration = const Duration(seconds: 30),
  }) : super(const VaultSessionState(status: VaultAuthStatus.loading)) {
    checkStatus();
  }

  final VaultRepository _repo;
  final AndroidSecurityService _security;
  Duration idleLockDuration;
  Duration backgroundGraceDuration;
  bool lockOnExit = false;
  int maxFailedAttemptsBeforeWipe = 0;

  Timer? _idleTimer;
  DateTime? _backgroundedAt;

  Future<void> checkStatus() async {
    final results = await Future.wait<dynamic>([
      _repo.isInitialized(),
      _security.isBiometricAvailable(),
      _security.isBiometricEnrolled(),
      _repo.hasPinUnlock(),
      _repo.getPreferredUnlockMethod(),
      _repo.getRecentlyViewedIds(),
    ]);
    final initialized = results[0] as bool;
    final bioAvail = results[1] as bool;
    final bioEnrolled = results[2] as bool;
    final pinEnrolled = results[3] as bool;
    final preferred = results[4] as String;
    final recentIds = results[5] as List<String>;
    if (!initialized) {
      state = VaultSessionState(
        status: VaultAuthStatus.uninitialized,
        preferredUnlockMethod: preferred,
        biometricAvailable: bioAvail,
        biometricEnrolled: bioEnrolled,
        pinEnrolled: false,
      );
    } else if (_repo.isUnlocked) {
      _syncUnlockedState(
        bioAvail: bioAvail,
        bioEnrolled: bioEnrolled,
        pinEnrolled: pinEnrolled,
        preferredMethod: preferred,
        recentlyViewedIds: recentIds,
      );
      _resetIdleTimer();
    } else {
      state = VaultSessionState(
        status: VaultAuthStatus.locked,
        preferredUnlockMethod: preferred,
        biometricAvailable: bioAvail,
        biometricEnrolled: bioEnrolled,
        pinEnrolled: pinEnrolled,
        recentlyViewedIds: recentIds,
      );
    }
  }

  Future<bool> initializeVault(
    String masterPassword, {
    String? postSetupAction,
  }) async {
    state = state.copyWith(clearError: true);
    try {
      final recoveryCode = await _repo.initializeNewVault(
        masterPassword: masterPassword,
      );
      _syncUnlockedState(
        pendingRecoveryCode: recoveryCode,
        pendingPostSetupAction: postSetupAction,
      );
      _resetIdleTimer();
      return true;
    } on SafeCodeCryptoException catch (e) {
      state = state.copyWith(errorMessage: e.message);
      return false;
    } catch (e) {
      state = state.copyWith(errorMessage: '初始化失败: $e');
      return false;
    }
  }

  void acknowledgeRecoveryCode() {
    state = state.copyWith(clearRecoveryCode: true);
  }

  void clearPostSetupAction() {
    state = state.copyWith(clearPostSetupAction: true);
  }

  Future<void> setPreferredUnlockMethod(String method) async {
    await _repo.setPreferredUnlockMethod(method);
    state = state.copyWith(preferredUnlockMethod: method);
  }

  Future<bool> unlock(String masterPassword) async {
    final now = DateTime.now();
    if (state.lockoutUntil != null && now.isBefore(state.lockoutUntil!)) {
      final secs = state.lockoutUntil!.difference(now).inSeconds + 1;
      state = state.copyWith(errorMessage: '尝试次数过多，请 $secs 秒后重试');
      return false;
    }

    state = state.copyWith(clearError: true);
    try {
      await _repo.unlock(masterPassword);
      await _repo.resetFailedUnlockCount();
      await _repo.setPreferredUnlockMethod('password');
      final recentIds = await _repo.getRecentlyViewedIds();
      _syncUnlockedState(
        failedAttempts: 0,
        preferredMethod: 'password',
        recentlyViewedIds: recentIds,
      );
      _resetIdleTimer();
      return true;
    } on SafeCodeCryptoException catch (e) {
      return _handleFailedUnlock(e.message);
    } catch (e) {
      state = state.copyWith(errorMessage: '解锁异常: $e');
      return false;
    }
  }

  Future<bool> unlockWithPin(String pin) async {
    final now = DateTime.now();
    if (state.lockoutUntil != null && now.isBefore(state.lockoutUntil!)) {
      final secs = state.lockoutUntil!.difference(now).inSeconds + 1;
      state = state.copyWith(errorMessage: '尝试次数过多，请 $secs 秒后重试');
      return false;
    }

    state = state.copyWith(clearError: true);
    try {
      await _repo.unlockWithPin(pin);
      await _repo.resetFailedUnlockCount();
      await _repo.setPreferredUnlockMethod('pin');
      final recentIds = await _repo.getRecentlyViewedIds();
      _syncUnlockedState(
        failedAttempts: 0,
        preferredMethod: 'pin',
        recentlyViewedIds: recentIds,
      );
      _resetIdleTimer();
      return true;
    } on SafeCodeCryptoException catch (e) {
      return _handleFailedUnlock(e.message);
    } catch (e) {
      state = state.copyWith(errorMessage: 'PIN 解锁异常: $e');
      return false;
    }
  }

  Future<bool> _handleFailedUnlock(String message) async {
    final persistedAttempts = await _repo.incrementFailedUnlockCount();
    if (maxFailedAttemptsBeforeWipe > 0 &&
        persistedAttempts >= maxFailedAttemptsBeforeWipe) {
      await eraseAllLocalData();
      state = state.copyWith(
        errorMessage: '连续失败达到 $maxFailedAttemptsBeforeWipe 次，本机保险库数据已自毁抹除',
      );
      return false;
    }
    final attempts = state.failedAttempts + 1;
    DateTime? lockout;
    if (attempts >= 5) {
      lockout = DateTime.now().add(Duration(seconds: 5 * (attempts - 4)));
    }
    final remainingHint = maxFailedAttemptsBeforeWipe > 0
        ? '（还剩 ${maxFailedAttemptsBeforeWipe - persistedAttempts} 次将抹除本地数据）'
        : '';
    state = state.copyWith(
      failedAttempts: attempts,
      lockoutUntil: lockout,
      errorMessage: '$message$remainingHint',
    );
    return false;
  }

  Future<void> enablePinUnlock(String pin) async {
    await _repo.setPinUnlock(pin);
    state = state.copyWith(pinEnrolled: true);
  }

  Future<void> disablePinUnlock() async {
    await _repo.clearPinUnlock();
    if (state.preferredUnlockMethod == 'pin') {
      await _repo.setPreferredUnlockMethod('password');
    }
    state = state.copyWith(
      pinEnrolled: false,
      preferredUnlockMethod: state.preferredUnlockMethod == 'pin'
          ? 'password'
          : state.preferredUnlockMethod,
    );
  }

  Future<void> eraseAllLocalData() async {
    _idleTimer?.cancel();
    _backgroundedAt = null;
    await _security.clearBiometric();
    await _repo.eraseAllLocalData();
    state = VaultSessionState(
      status: VaultAuthStatus.uninitialized,
      biometricAvailable: state.biometricAvailable,
      biometricEnrolled: false,
      pinEnrolled: false,
    );
  }

  Future<bool> unlockWithBiometric() async {
    state = state.copyWith(clearError: true);
    Uint8List? userKey;
    try {
      userKey = await _security.unlockWithBiometric();
      await _repo.unlockWithUserKey(userKey);
      await _repo.setPreferredUnlockMethod('biometric');
      _syncUnlockedState(failedAttempts: 0, preferredMethod: 'biometric');
      _resetIdleTimer();
      return true;
    } catch (e) {
      state = state.copyWith(errorMessage: '生物识别解锁失败: $e');
      return false;
    } finally {
      if (userKey != null) {
        userKey.fillRange(0, userKey.length, 0);
      }
    }
  }

  Future<bool> enableBiometricUnlock({String mode = 'system'}) async {
    final userKey = _repo.exportCurrentUserKeyCopy();
    try {
      await _security.enrollBiometric(userKey, mode: mode);
      state = state.copyWith(biometricEnrolled: true);
      return true;
    } catch (_) {
      return false;
    } finally {
      userKey.fillRange(0, userKey.length, 0);
    }
  }

  Future<void> disableBiometricUnlock() async {
    await _security.clearBiometric();
    state = state.copyWith(biometricEnrolled: false);
  }

  Future<bool> recoverWithRecoveryKey(
    String recoveryCode,
    String newPassword,
  ) async {
    state = state.copyWith(clearError: true);
    try {
      await _repo.recoverWithRecoveryKey(
        recoveryCode: recoveryCode,
        newMasterPassword: newPassword,
      );
      await _security.clearBiometric();
      _syncUnlockedState(failedAttempts: 0, bioEnrolled: false);
      _resetIdleTimer();
      return true;
    } catch (e) {
      state = state.copyWith(errorMessage: '恢复失败: $e');
      return false;
    }
  }

  Future<String> regenerateRecoveryKey({String? currentPassword}) async {
    return _repo.regenerateRecoveryKey(currentPassword: currentPassword);
  }

  void setActiveVault(String? vaultId) {
    state = state.copyWith(
      activeVaultId: vaultId,
      clearActiveVault: vaultId == null,
    );
  }

  void onAppPaused() {
    if (state.status != VaultAuthStatus.unlocked) return;
    if (lockOnExit) {
      lock();
      return;
    }
    _backgroundedAt = DateTime.now();
    _idleTimer?.cancel();
  }

  void onAppResumed() {
    if (state.status != VaultAuthStatus.unlocked) return;
    final pausedAt = _backgroundedAt;
    _backgroundedAt = null;
    if (pausedAt != null &&
        DateTime.now().difference(pausedAt) >= backgroundGraceDuration) {
      lock();
      return;
    }
    _resetIdleTimer();
  }

  void recordUserActivity() {
    if (state.status == VaultAuthStatus.unlocked) {
      _resetIdleTimer();
    }
  }

  void updateIdleLockMinutes(int minutes) {
    idleLockDuration = Duration(minutes: minutes.clamp(1, 60));
    if (state.status == VaultAuthStatus.unlocked) {
      _resetIdleTimer();
    }
  }

  void _resetIdleTimer() {
    _idleTimer?.cancel();
    _idleTimer = Timer(idleLockDuration, lock);
  }

  void lock() {
    _idleTimer?.cancel();
    _backgroundedAt = null;
    _repo.lock();
    if (state.status == VaultAuthStatus.unlocked) {
      state = VaultSessionState(
        status: VaultAuthStatus.locked,
        preferredUnlockMethod: state.preferredUnlockMethod,
        biometricAvailable: state.biometricAvailable,
        biometricEnrolled: state.biometricEnrolled,
        pinEnrolled: state.pinEnrolled,
        recentlyViewedIds: state.recentlyViewedIds,
      );
    }
  }

  void refreshAll() {
    if (!_repo.isUnlocked) return;
    _syncUnlockedState();
  }

  void _syncUnlockedState({
    String? pendingRecoveryCode,
    String? pendingPostSetupAction,
    String? preferredMethod,
    int? failedAttempts,
    bool? bioAvail,
    bool? bioEnrolled,
    bool? pinEnrolled,
    List<String>? recentlyViewedIds,
  }) {
    state = state.copyWith(
      status: VaultAuthStatus.unlocked,
      vaults: _repo.vaults,
      folders: _repo.listFolders(),
      items: _repo.listAllItems(),
      corruptedItemIds: _repo.corruptedItemIds,
      pendingRecoveryCode: pendingRecoveryCode ?? state.pendingRecoveryCode,
      pendingPostSetupAction:
          pendingPostSetupAction ?? state.pendingPostSetupAction,
      preferredUnlockMethod: preferredMethod ?? state.preferredUnlockMethod,
      failedAttempts: failedAttempts ?? state.failedAttempts,
      biometricAvailable: bioAvail ?? state.biometricAvailable,
      biometricEnrolled: bioEnrolled ?? state.biometricEnrolled,
      pinEnrolled: pinEnrolled ?? state.pinEnrolled,
      recentlyViewedIds: recentlyViewedIds ?? state.recentlyViewedIds,
      clearError: true,
    );
  }

  Future<void> recordItemViewed(String itemId) async {
    final updated = await _repo.recordItemViewed(itemId);
    state = state.copyWith(recentlyViewedIds: updated);
  }

  Future<void> toggleArchive(String id) async {
    await _repo.toggleArchive(id);
    refreshAll();
  }

  Future<void> toggleAutofill(String id) async {
    await _repo.toggleAutofill(id);
    refreshAll();
  }

  Future<VaultItem> createItem({
    required VaultItemType type,
    required VaultItemPayload payload,
    String? vaultId,
    bool isFavorite = false,
    String? folderId,
  }) async {
    final created = await _repo.createItem(
      type: type,
      payload: payload,
      vaultId: vaultId ?? state.activeVaultId,
      isFavorite: isFavorite,
      folderId: folderId,
    );
    refreshAll();
    return created;
  }

  Future<VaultItem> updateItem(VaultItem item) async {
    final updated = await _repo.upsertItem(item);
    refreshAll();
    return updated;
  }

  Future<void> toggleFavorite(String id) async {
    await _repo.toggleFavorite(id);
    refreshAll();
  }

  Future<void> softDelete(String id) async {
    await _repo.softDeleteItem(id);
    refreshAll();
  }

  Future<void> restore(String id) async {
    await _repo.restoreItem(id);
    refreshAll();
  }

  Future<void> permanentlyDelete(String id) async {
    await _repo.permanentlyDeleteItem(id);
    refreshAll();
  }

  Future<void> emptyTrash() async {
    await _repo.emptyTrash(vaultId: state.activeVaultId);
    refreshAll();
  }

  @override
  void dispose() {
    _idleTimer?.cancel();
    super.dispose();
  }
}

final vaultSessionProvider =
    StateNotifierProvider<VaultSessionNotifier, VaultSessionState>((ref) {
  return VaultSessionNotifier(
    ref.watch(vaultRepositoryProvider),
    ref.watch(androidSecurityProvider),
  );
});

enum VaultSortMode {
  nameAsc('按名称 A-Z'),
  updatedDesc('按最近修改'),
  createdDesc('按创建时间');

  const VaultSortMode(this.label);
  final String label;

  static VaultSortMode fromName(String? name) => VaultSortMode.values.firstWhere(
        (e) => e.name == name,
        orElse: () => VaultSortMode.updatedDesc,
      );
}

enum AutoBackupFrequency {
  never('永不'),
  daily('每天'),
  weekly('每周');

  const AutoBackupFrequency(this.label);
  final String label;

  static AutoBackupFrequency fromName(String? name) =>
      AutoBackupFrequency.values.firstWhere(
        (e) => e.name == name,
        orElse: () => AutoBackupFrequency.never,
      );
}

class AppThemeState {
  const AppThemeState({
    this.mode = ThemeMode.system,
    this.seedColor = const Color(0xFF2563EB),
    this.liquidGlass = false,
    this.locale = const Locale('zh', 'CN'),
    this.screenSecure = true,
    this.idleLockMinutes = 5,
    this.lockOnExit = false,
    this.maxFailedAttemptsBeforeWipe = 0,
    this.autofillCopyTotp = true,
    this.useBuiltInBrowser = true,
    this.favoritesOnTop = true,
    this.searchByPassword = false,
    this.expiryWarningDays = 30,
    this.sortMode = VaultSortMode.updatedDesc,
    this.autoBackupFrequency = AutoBackupFrequency.never,
    this.lastAutoBackupAt,
    this.autoClearClipboard = true,
    this.clipboardClearSeconds = 30,
    this.syncConfig = const SyncConfig(),
  });

  final ThemeMode mode;
  final Color seedColor;
  final bool liquidGlass;
  final Locale locale;
  final bool screenSecure;
  final int idleLockMinutes;
  final bool lockOnExit;
  final int maxFailedAttemptsBeforeWipe;
  final bool autofillCopyTotp;
  final bool useBuiltInBrowser;
  final bool favoritesOnTop;
  final bool searchByPassword;
  final int expiryWarningDays;
  final VaultSortMode sortMode;
  final AutoBackupFrequency autoBackupFrequency;
  final DateTime? lastAutoBackupAt;
  final bool autoClearClipboard;
  final int clipboardClearSeconds;
  final SyncConfig syncConfig;

  AppThemeState copyWith({
    ThemeMode? mode,
    Color? seedColor,
    bool? liquidGlass,
    Locale? locale,
    bool? screenSecure,
    int? idleLockMinutes,
    bool? lockOnExit,
    int? maxFailedAttemptsBeforeWipe,
    bool? autofillCopyTotp,
    bool? useBuiltInBrowser,
    bool? favoritesOnTop,
    bool? searchByPassword,
    int? expiryWarningDays,
    VaultSortMode? sortMode,
    AutoBackupFrequency? autoBackupFrequency,
    DateTime? lastAutoBackupAt,
    bool? autoClearClipboard,
    int? clipboardClearSeconds,
    SyncConfig? syncConfig,
  }) {
    return AppThemeState(
      mode: mode ?? this.mode,
      seedColor: seedColor ?? this.seedColor,
      liquidGlass: liquidGlass ?? this.liquidGlass,
      locale: locale ?? this.locale,
      screenSecure: screenSecure ?? this.screenSecure,
      idleLockMinutes: idleLockMinutes ?? this.idleLockMinutes,
      lockOnExit: lockOnExit ?? this.lockOnExit,
      maxFailedAttemptsBeforeWipe:
          maxFailedAttemptsBeforeWipe ?? this.maxFailedAttemptsBeforeWipe,
      autofillCopyTotp: autofillCopyTotp ?? this.autofillCopyTotp,
      useBuiltInBrowser: useBuiltInBrowser ?? this.useBuiltInBrowser,
      favoritesOnTop: favoritesOnTop ?? this.favoritesOnTop,
      searchByPassword: searchByPassword ?? this.searchByPassword,
      expiryWarningDays: expiryWarningDays ?? this.expiryWarningDays,
      sortMode: sortMode ?? this.sortMode,
      autoBackupFrequency: autoBackupFrequency ?? this.autoBackupFrequency,
      lastAutoBackupAt: lastAutoBackupAt ?? this.lastAutoBackupAt,
      autoClearClipboard: autoClearClipboard ?? this.autoClearClipboard,
      clipboardClearSeconds:
          clipboardClearSeconds ?? this.clipboardClearSeconds,
      syncConfig: syncConfig ?? this.syncConfig,
    );
  }
}

class AppThemeNotifier extends StateNotifier<AppThemeState> {
  AppThemeNotifier(this._security, this._db) : super(const AppThemeState()) {
    _loadPersistedSettings();
  }

  final AndroidSecurityService _security;
  final VaultDatabase _db;
  static const _syncConfigMetaKey = 'cloud_sync_config_v1';
  static const _prefsMetaKey = 'app_preferences_v1';

  Future<void> _loadPersistedSettings() async {
    try {
      final db = await _db.open();
      final syncRows = await db.query(
        'local_meta',
        where: 'key = ?',
        whereArgs: [_syncConfigMetaKey],
        limit: 1,
      );
      SyncConfig? loadedSync;
      if (syncRows.isNotEmpty) {
        final raw = syncRows.first['value'] as String?;
        if (raw != null && raw.isNotEmpty) {
          loadedSync =
              SyncConfig.fromJson(jsonDecode(raw) as Map<String, dynamic>);
        }
      }
      final prefRows = await db.query(
        'local_meta',
        where: 'key = ?',
        whereArgs: [_prefsMetaKey],
        limit: 1,
      );
      if (prefRows.isNotEmpty) {
        final raw = prefRows.first['value'] as String?;
        if (raw != null && raw.isNotEmpty) {
          final m = jsonDecode(raw) as Map<String, dynamic>;
          state = state.copyWith(
            syncConfig: loadedSync ?? state.syncConfig,
            liquidGlass: m['liquidGlass'] as bool? ?? state.liquidGlass,
            screenSecure: m['screenSecure'] as bool? ?? state.screenSecure,
            idleLockMinutes: m['idleLockMinutes'] as int? ?? state.idleLockMinutes,
            lockOnExit: m['lockOnExit'] as bool? ?? state.lockOnExit,
            maxFailedAttemptsBeforeWipe:
                m['maxFailedAttemptsBeforeWipe'] as int? ??
                    state.maxFailedAttemptsBeforeWipe,
            autofillCopyTotp:
                m['autofillCopyTotp'] as bool? ?? state.autofillCopyTotp,
            useBuiltInBrowser:
                m['useBuiltInBrowser'] as bool? ?? state.useBuiltInBrowser,
            favoritesOnTop: m['favoritesOnTop'] as bool? ?? state.favoritesOnTop,
            searchByPassword:
                m['searchByPassword'] as bool? ?? state.searchByPassword,
            expiryWarningDays:
                m['expiryWarningDays'] as int? ?? state.expiryWarningDays,
            sortMode: VaultSortMode.fromName(m['sortMode'] as String?),
            autoBackupFrequency: AutoBackupFrequency.fromName(
              m['autoBackupFrequency'] as String?,
            ),
            lastAutoBackupAt: m['lastAutoBackupAt'] != null
                ? DateTime.tryParse(m['lastAutoBackupAt'] as String)
                : null,
            autoClearClipboard:
                m['autoClearClipboard'] as bool? ?? state.autoClearClipboard,
            clipboardClearSeconds: m['clipboardClearSeconds'] as int? ??
                state.clipboardClearSeconds,
          );
          _security.autoClearClipboard = state.autoClearClipboard;
          _security.defaultClearAfter =
              Duration(seconds: state.clipboardClearSeconds);
          await _security.setScreenSecure(state.screenSecure);
          return;
        }
      }
      if (loadedSync != null) {
        state = state.copyWith(syncConfig: loadedSync);
      }
    } catch (_) {
      // ignore corrupted/missing config
    }
  }

  Future<void> _savePrefs() async {
    try {
      final db = await _db.open();
      await db.insert(
        'local_meta',
        {
          'key': _prefsMetaKey,
          'value': jsonEncode({
            'liquidGlass': state.liquidGlass,
            'screenSecure': state.screenSecure,
            'idleLockMinutes': state.idleLockMinutes,
            'lockOnExit': state.lockOnExit,
            'maxFailedAttemptsBeforeWipe': state.maxFailedAttemptsBeforeWipe,
            'autofillCopyTotp': state.autofillCopyTotp,
            'useBuiltInBrowser': state.useBuiltInBrowser,
            'favoritesOnTop': state.favoritesOnTop,
            'searchByPassword': state.searchByPassword,
            'expiryWarningDays': state.expiryWarningDays,
            'sortMode': state.sortMode.name,
            'autoBackupFrequency': state.autoBackupFrequency.name,
            'lastAutoBackupAt': state.lastAutoBackupAt?.toUtc().toIso8601String(),
            'autoClearClipboard': state.autoClearClipboard,
            'clipboardClearSeconds': state.clipboardClearSeconds,
          }),
        },
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
    } catch (_) {}
  }

  void setThemeMode(ThemeMode mode) => state = state.copyWith(mode: mode);
  void setSeedColor(Color color) => state = state.copyWith(seedColor: color);
  void setLocale(Locale locale) => state = state.copyWith(locale: locale);

  void setIdleLockMinutes(int minutes) {
    state = state.copyWith(idleLockMinutes: minutes);
    _savePrefs();
  }

  void setLockOnExit(bool v) {
    state = state.copyWith(lockOnExit: v);
    _savePrefs();
  }

  void setMaxFailedAttemptsBeforeWipe(int v) {
    state = state.copyWith(maxFailedAttemptsBeforeWipe: v);
    _savePrefs();
  }

  void setAutofillCopyTotp(bool v) {
    state = state.copyWith(autofillCopyTotp: v);
    _savePrefs();
  }

  void setUseBuiltInBrowser(bool v) {
    state = state.copyWith(useBuiltInBrowser: v);
    _savePrefs();
  }

  void setFavoritesOnTop(bool v) {
    state = state.copyWith(favoritesOnTop: v);
    _savePrefs();
  }

  void setSearchByPassword(bool v) {
    state = state.copyWith(searchByPassword: v);
    _savePrefs();
  }

  void setExpiryWarningDays(int days) {
    state = state.copyWith(expiryWarningDays: days);
    _savePrefs();
  }

  void setSortMode(VaultSortMode mode) {
    state = state.copyWith(sortMode: mode);
    _savePrefs();
  }

  void setAutoBackupFrequency(AutoBackupFrequency freq) {
    state = state.copyWith(autoBackupFrequency: freq);
    _savePrefs();
  }

  void recordAutoBackupCompleted(DateTime at) {
    state = state.copyWith(lastAutoBackupAt: at);
    _savePrefs();
  }

  void setLiquidGlass(bool v) {
    state = state.copyWith(liquidGlass: v);
    _savePrefs();
  }

  void setAutoClearClipboard(bool v) {
    _security.autoClearClipboard = v;
    if (!v) {
      _security.cancelClipboardClearTimer();
    }
    state = state.copyWith(autoClearClipboard: v);
    _savePrefs();
  }

  void setClipboardClearSeconds(int secs) {
    if (secs <= 0) {
      _security.autoClearClipboard = false;
      _security.cancelClipboardClearTimer();
      state = state.copyWith(autoClearClipboard: false);
    } else {
      _security.autoClearClipboard = true;
      _security.defaultClearAfter = Duration(seconds: secs);
      state = state.copyWith(
        autoClearClipboard: true,
        clipboardClearSeconds: secs,
      );
    }
    _savePrefs();
  }

  Future<void> setSyncConfig(SyncConfig config) async {
    state = state.copyWith(syncConfig: config);
    try {
      final db = await _db.open();
      await db.insert(
        'local_meta',
        {'key': _syncConfigMetaKey, 'value': jsonEncode(config.toJson())},
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
    } catch (_) {
      // ignore in memory-only test
    }
  }

  Future<void> setScreenSecure(bool enabled) async {
    await _security.setScreenSecure(enabled);
    state = state.copyWith(screenSecure: enabled);
    _savePrefs();
  }
}

final appThemeProvider =
    StateNotifierProvider<AppThemeNotifier, AppThemeState>((ref) {
  return AppThemeNotifier(
    ref.watch(androidSecurityProvider),
    ref.watch(vaultDatabaseProvider),
  );
});
