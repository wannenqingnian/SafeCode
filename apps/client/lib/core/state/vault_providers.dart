import 'dart:async';
import 'dart:convert';
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../crypto/crypto_engine.dart';
import '../crypto/crypto_models.dart';
import '../crypto/rust_argon2_ffi.dart';
import '../crypto/password_generator.dart';
import '../importers/general_importer_exporter.dart';
import '../importers/safeincloud/sic_importer_service.dart';
import '../security/android_security_service.dart';
import '../security/security_center_service.dart';
import '../security/session_quick_unlock.dart';
import '../sync/cloud_sync_engine.dart';
import '../sync/sync_client.dart';
import '../sync/sync_config_store.dart';
import '../vault/vault_database.dart';
import '../vault/vault_models.dart';
import '../vault/vault_repository.dart';

final cryptoEngineProvider = Provider<CryptoEngine>(
  (ref) => DartCryptoEngine.appDefault(),
);
final vaultDatabaseProvider = Provider<VaultDatabase>(
  (ref) => VaultDatabase(
    useRustItems: safecodeRustEnabled,
  ),
);

final vaultRepositoryProvider = Provider<VaultRepository>((ref) {
  return VaultRepository(
    database: ref.watch(vaultDatabaseProvider),
    crypto: ref.watch(cryptoEngineProvider),
  );
});

final passwordGeneratorProvider = Provider<PasswordGenerator>(
  (ref) => PasswordGenerator(),
);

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

final generalImporterExporterProvider = Provider<GeneralImporterExporter>((
  ref,
) {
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
    List<String>? recentlyViewedIds,
  }) {
    return VaultSessionState(
      status: status ?? this.status,
      vaults: vaults ?? this.vaults,
      activeVaultId: clearActiveVault
          ? null
          : (activeVaultId ?? this.activeVaultId),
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
  static bool get isWindows => !kIsWeb && Platform.isWindows;
  late final _quickUnlock = QuickUnlockStore(_repo.crypto);
  bool _automaticAuthPending = true;
  ClientSecuritySettings _clientSecurity = const ClientSecuritySettings();
  bool _windowsSessionLocked = false;
  int _lockGeneration = 0;

  bool get canUseQuickPrefix =>
      !_windowsSessionLocked &&
      _clientSecurity.passwordPrefix &&
      _quickUnlock.hasPrefix;
  String? get automaticAuthentication {
    if (!_automaticAuthPending ||
        _windowsSessionLocked ||
        state.status != VaultAuthStatus.locked) {
      return null;
    }
    if (state.preferredUnlockMethod == 'biometric' && state.biometricEnrolled) {
      return 'biometric';
    }
    return null;
  }

  void consumeAutomaticAuthentication() => _automaticAuthPending = false;

  Timer? _idleTimer;
  DateTime? _backgroundedAt;

  Future<void> checkStatus() async {
    final (startup, bioAvail, bioEnrolled) = await (
      _repo.readStartupMetadata().then((startup) async {
        if (startup.initialized) {
          await _quickUnlock.load(startup.quickUnlockIdentity);
        }
        return startup;
      }),
      _security.isBiometricAvailable(),
      _security.isBiometricEnrolled(),
    ).wait;
    if (!mounted) return;
    final preferred = startup.preferredMethod;
    final recentIds = startup.recentlyViewedIds;
    if (!startup.initialized) {
      state = VaultSessionState(
        status: VaultAuthStatus.uninitialized,
        preferredUnlockMethod: preferred,
        biometricAvailable: bioAvail,
        biometricEnrolled: bioEnrolled,
      );
    } else if (_repo.isUnlocked) {
      _syncUnlockedState(
        bioAvail: bioAvail,
        bioEnrolled: bioEnrolled,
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
      await _recordFullPassword(masterPassword);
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
    final generation = _lockGeneration;
    try {
      if (_windowsSessionLocked) return false;
      await _repo.unlock(masterPassword);
      await _repo.resetFailedUnlockCount();
      await _repo.setPreferredUnlockMethod('password');
      final recentIds = await _repo.getRecentlyViewedIds();
      if (_unlockWasInterrupted(generation)) return false;
      await _recordFullPassword(masterPassword);
      if (_unlockWasInterrupted(generation)) return false;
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

  Future<void> eraseAllLocalData({bool includeDevicePasskeys = false}) async {
    if (includeDevicePasskeys) await _security.clearDevicePasskeys();
    _lockGeneration++;
    await _clearQuickUnlock();
    _idleTimer?.cancel();
    _backgroundedAt = null;
    await _security.clearBiometric();
    await _repo.eraseAllLocalData();
    try {
      await SyncConfigStore(_repo.database).clear();
    } catch (_) {
      // The vault and its configuration marker have already been erased.
    }
    try {
      await onLocalDataErased?.call();
    } catch (_) {
      // Keep vault reset resilient even if listener cleanup fails.
    }
    state = VaultSessionState(
      status: VaultAuthStatus.uninitialized,
      biometricAvailable: state.biometricAvailable,
      biometricEnrolled: false,
    );
  }

  Future<bool> unlockWithBiometric() async {
    if (!state.biometricEnrolled ||
        state.status != VaultAuthStatus.locked ||
        _windowsSessionLocked) {
      return false;
    }
    final generation = _lockGeneration;
    _automaticAuthPending = false;
    state = state.copyWith(clearError: true);
    Uint8List? userKey;
    try {
      userKey = await _security.unlockWithBiometric();
      if (!mounted ||
          generation != _lockGeneration ||
          _windowsSessionLocked ||
          state.status != VaultAuthStatus.locked) {
        return false;
      }
      await _repo.unlockWithUserKey(userKey);
      if (_unlockWasInterrupted(generation)) return false;
      await _repo.setPreferredUnlockMethod('biometric');
      if (_unlockWasInterrupted(generation)) return false;
      _syncUnlockedState(failedAttempts: 0, preferredMethod: 'biometric');
      _resetIdleTimer();
      return true;
    } catch (e) {
      if (!mounted || generation != _lockGeneration) return false;
      state = state.copyWith(errorMessage: '生物识别解锁失败: $e');
      return false;
    } finally {
      if (userKey != null) {
        userKey.fillRange(0, userKey.length, 0);
      }
    }
  }

  void updateClientSecurity(ClientSecuritySettings settings) {
    _clientSecurity = settings;
    _refreshUnlockOptions();
  }

  Future<void> setQuickUnlockOptions(ClientSecuritySettings settings) async {
    if (settings.passwordPrefix &&
        !_clientSecurity.passwordPrefix &&
        (_repo.sessionMasterPassword?.runes.length ?? 0) < 8) {
      throw StateError('请先用至少八个字符的完整主密码解锁，再启用快捷解锁。');
    }
    if (settings.passwordPrefix != _clientSecurity.passwordPrefix) {
      await _saveQuickUnlock(settings, _repo.sessionMasterPassword);
    }
  }

  Future<void> _recordFullPassword(String password) async {
    _automaticAuthPending = false;
    try {
      await _repo.updatePasswordReminder();
      if (_clientSecurity.passwordPrefix) {
        await _saveQuickUnlock(_clientSecurity, password);
      }
    } catch (_) {
      // Device storage can be unavailable while ordinary password unlock still works.
    }
  }

  Future<void> _saveQuickUnlock(
    ClientSecuritySettings settings,
    String? password,
  ) async {
    await _quickUnlock.load(await _repo.quickUnlockIdentity());
    if (!settings.passwordPrefix) {
      await _quickUnlock.clear();
      return;
    }
    final key = _repo.exportCurrentUserKeyCopy();
    try {
      await _quickUnlock.configure(
        settings: settings,
        userKey: key,
        password: password,
      );
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  Future<void> _clearQuickUnlock() async {
    try {
      await _quickUnlock.clear();
    } catch (_) {
      // An old secure record cannot open a newly initialized vault.
    }
  }

  Future<bool> takePasswordReminder() async {
    if (state.status != VaultAuthStatus.unlocked ||
        !const ['prefix', 'biometric'].contains(state.preferredUnlockMethod)) {
      return false;
    }
    return _repo.updatePasswordReminder(
      dueAfterDays: _clientSecurity.reverifyDays,
    );
  }

  void _refreshUnlockOptions() {
    if (mounted && state.status == VaultAuthStatus.locked) {
      state = state.copyWith();
    }
  }

  void onWindowsSessionChanged(bool locked) {
    _windowsSessionLocked = locked;
    if (locked && _clientSecurity.lockWithWindows) {
      lock();
    } else {
      if (locked) _lockGeneration++;
      _refreshUnlockOptions();
    }
  }

  void onWindowsWindowClosing() {
    _lockGeneration++;
    if (_clientSecurity.lockOnClose) lock();
  }

  void onWindowsWindowActivated() => _refreshUnlockOptions();

  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    required Future<void> Function() rotateCloudPassword,
  }) async {
    await _repo.changeMasterPassword(
      currentPassword: currentPassword,
      newPassword: newPassword,
      rotateCloudPassword: rotateCloudPassword,
    );
    _lockGeneration++;
    await _recordFullPassword(newPassword);
  }

  Future<bool> unlockWithQuickPrefix(String prefix) async {
    if (state.status != VaultAuthStatus.locked || !canUseQuickPrefix) {
      return false;
    }
    _automaticAuthPending = false;
    final generation = _lockGeneration;
    try {
      final key = await _quickUnlock.usePrefix(prefix);
      if (!mounted) {
        if (key != null) key.fillRange(0, key.length, 0);
        return false;
      }
      if (key == null) {
        state = state.copyWith(
          errorMessage: canUseQuickPrefix ? '密码前四位不正确' : '快捷解锁尝试次数过多，请使用完整主密码',
        );
        return false;
      }
      return await _unlockWithQuickKey(key, generation, 'prefix');
    } catch (_) {
      _refreshUnlockOptions();
      if (mounted) state = state.copyWith(errorMessage: '系统安全存储不可用，请使用完整主密码');
      return false;
    }
  }

  bool _unlockWasInterrupted(int generation) {
    if (mounted && generation == _lockGeneration && !_windowsSessionLocked) {
      return false;
    }
    _repo.lock();
    return true;
  }

  Future<bool> _unlockWithQuickKey(
    Uint8List key,
    int generation,
    String method,
  ) async {
    state = state.copyWith(clearError: true);
    try {
      if (!mounted || generation != _lockGeneration || _windowsSessionLocked) {
        return false;
      }
      await _repo.unlockWithUserKey(key);
      if (_unlockWasInterrupted(generation)) return false;
      await _repo.setPreferredUnlockMethod(method);
      if (_unlockWasInterrupted(generation)) return false;
      _syncUnlockedState(preferredMethod: method);
      _resetIdleTimer();
      return true;
    } catch (_) {
      _repo.lock();
      await _clearQuickUnlock();
      if (mounted) state = state.copyWith(errorMessage: '快捷解锁失败，请使用完整主密码');
      return false;
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  Future<bool> enableBiometricUnlock() async {
    final userKey = _repo.exportCurrentUserKeyCopy();
    try {
      await _security.enrollBiometric(userKey);
      await _repo.setPreferredUnlockMethod('biometric');
      state = state.copyWith(
        biometricEnrolled: true,
        preferredUnlockMethod: 'biometric',
      );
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
    String newPassword, {
    required bool rotateCloudPasswordAfterRecovery,
  }) async {
    state = state.copyWith(clearError: true);
    try {
      await _repo.recoverWithRecoveryKey(
        recoveryCode: recoveryCode,
        newMasterPassword: newPassword,
        rotateCloudPasswordAfterRecovery: rotateCloudPasswordAfterRecovery,
      );
      await _security.clearBiometric();
      _lockGeneration++;
      await _recordFullPassword(newPassword);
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

  int _autoLockSuspendCount = 0;

  bool get isAutoLockSuspended => _autoLockSuspendCount > 0;

  /// 在更新下载等长耗时前台任务期间暂缓空闲自动锁定，避免打断下载。
  void suspendAutoLock() {
    _autoLockSuspendCount++;
    _idleTimer?.cancel();
  }

  /// 恢复空闲自动锁定计时。
  void resumeAutoLock() {
    if (_autoLockSuspendCount > 0) {
      _autoLockSuspendCount--;
    }
    if (_autoLockSuspendCount == 0 &&
        state.status == VaultAuthStatus.unlocked) {
      _resetIdleTimer();
    }
  }

  void recordUserActivity() {
    if (state.status == VaultAuthStatus.unlocked) {
      _resetIdleTimer();
    }
  }

  void updateIdleLockMinutes(int minutes) {
    idleLockDuration = Duration(minutes: minutes.clamp(isWindows ? 0 : 1, 60));
    if (state.status == VaultAuthStatus.unlocked) {
      _resetIdleTimer();
    }
  }

  void _resetIdleTimer() {
    _idleTimer?.cancel();
    if (_autoLockSuspendCount > 0) return;
    if (idleLockDuration > Duration.zero) {
      _idleTimer = Timer(idleLockDuration, lock);
    }
  }

  void Function()? preserveOpenEditor;

  void lock() {
    if (state.status == VaultAuthStatus.unlocked) {
      final preserve = preserveOpenEditor;
      preserveOpenEditor = null;
      try {
        preserve?.call();
      } catch (_) {
        // A failed draft capture must never prevent locking the vault.
      }
    }
    _lockGeneration++;
    _idleTimer?.cancel();
    _backgroundedAt = null;
    _repo.lock();
    if (state.status == VaultAuthStatus.unlocked) {
      _automaticAuthPending = true;
      state = VaultSessionState(
        status: VaultAuthStatus.locked,
        preferredUnlockMethod: state.preferredUnlockMethod,
        biometricAvailable: state.biometricAvailable,
        biometricEnrolled: state.biometricEnrolled,
        recentlyViewedIds: state.recentlyViewedIds,
      );
    } else {
      _refreshUnlockOptions();
    }
  }

  void refreshAll() {
    if (!_repo.isUnlocked) return;
    _syncUnlockedState();
  }

  bool _passkeySyncInFlight = false;

  void _syncUnlockedState({
    String? pendingRecoveryCode,
    String? pendingPostSetupAction,
    String? preferredMethod,
    int? failedAttempts,
    bool? bioAvail,
    bool? bioEnrolled,
    List<String>? recentlyViewedIds,
    bool syncPasskeys = true,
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
      recentlyViewedIds: recentlyViewedIds ?? state.recentlyViewedIds,
      clearError: true,
    );
    if (syncPasskeys) {
      Future.microtask(reconcilePasskeysWithDevice);
    }
  }

  /// 双向同步保险库与 Android 系统通行密钥提供程序：
  /// 1. 将本机新创建的通行密钥拉取并加密保存到保险库（随后触发云同步）；
  /// 2. 将保险库中所有有效通行密钥推送到本机系统提供程序（换机恢复后立即可用）。
  Future<int> reconcilePasskeysWithDevice() async {
    if (!_repo.isUnlocked || _passkeySyncInFlight) return 0;
    _passkeySyncInFlight = true;
    try {
      final pending = await _security.peekPendingPasskeys();
      var vaultChanged = false;
      final ackedIds = <String>[];

      if (pending.isNotEmpty) {
        final activeItems = _repo
            .listAllItems()
            .where((i) => !i.isDeleted)
            .toList();
        final existingIds = <String>{
          for (final item in activeItems)
            for (final pk in item.payload.passkeys) pk.credentialId,
        };

        for (final pk in pending) {
          if (existingIds.contains(pk.credentialId)) {
            ackedIds.add(pk.credentialId);
            continue;
          }
          // 优先挂载到同域名且未删除的网站账号条目，否则创建专属条目
          VaultItem? target;
          for (final item in activeItems) {
            if (item.type != VaultItemType.websiteLogin) continue;
            final matchesRp = item.payload.urls.any((raw) {
              final u = raw.trim();
              if (u.isEmpty) return false;
              final uri = Uri.tryParse(u.contains('://') ? u : 'https://$u');
              final host = uri?.host.toLowerCase() ?? '';
              final bare = host.startsWith('www.') ? host.substring(4) : host;
              return host == pk.rpId || bare == pk.rpId;
            });
            if (!matchesRp) continue;
            if (target == null ||
                item.payload.username.toLowerCase() ==
                    pk.username.toLowerCase()) {
              target = item;
            }
          }

          if (target != null) {
            final updated = target.copyWith(
              payload: target.payload.copyWith(
                passkeys: [...target.payload.passkeys, pk],
              ),
            );
            await _repo.upsertItem(updated);
            final idx = activeItems.indexWhere((e) => e.id == updated.id);
            if (idx >= 0) activeItems[idx] = updated;
          } else {
            final created = await _repo.createItem(
              type: VaultItemType.websiteLogin,
              payload: VaultItemPayload(
                title: pk.rpId,
                username: pk.username,
                urls: ['https://${pk.rpId}'],
                passkeys: [pk],
              ),
              vaultId: state.activeVaultId,
            );
            activeItems.add(created);
          }
          existingIds.add(pk.credentialId);
          ackedIds.add(pk.credentialId);
          vaultChanged = true;
        }
        if (ackedIds.isNotEmpty) {
          await _security.ackPendingPasskeys(ackedIds);
        }
      }

      if (vaultChanged && mounted && _repo.isUnlocked) {
        _syncUnlockedState(syncPasskeys: false);
        _notifyMutated();
      }

      final allVaultPasskeys = <PasskeyCredential>[];
      final seen = <String>{};
      for (final item in _repo.listAllItems()) {
        if (item.isDeleted) continue;
        for (final pk in item.payload.passkeys) {
          if (pk.credentialId.isNotEmpty && seen.add(pk.credentialId)) {
            allVaultPasskeys.add(pk);
          }
        }
      }
      return await _security.syncPasskeysFromVault(allVaultPasskeys);
    } finally {
      _passkeySyncInFlight = false;
    }
  }

  /// 从加密保险库和本机系统通行密钥提供程序中同步删除指定通行密钥
  Future<void> deletePasskey(String credentialId) async {
    var changed = false;
    if (_repo.isUnlocked) {
      for (final item in _repo.listAllItems()) {
        if (item.isDeleted) continue;
        final hasMatch = item.payload.passkeys.any(
          (pk) => pk.credentialId == credentialId,
        );
        if (!hasMatch) continue;
        final remaining = item.payload.passkeys
            .where((pk) => pk.credentialId != credentialId)
            .toList();
        await _repo.upsertItem(
          item.copyWith(payload: item.payload.copyWith(passkeys: remaining)),
        );
        changed = true;
      }
    }
    await _security.deleteDevicePasskey(credentialId);
    if (changed && mounted && _repo.isUnlocked) {
      _syncUnlockedState(syncPasskeys: false);
      _notifyMutated();
    }
  }

  Future<void> recordItemViewed(String itemId) async {
    final updated = await _repo.recordItemViewed(itemId);
    state = state.copyWith(recentlyViewedIds: updated);
  }

  VoidCallback? onDataMutated;
  Future<void> Function()? onLocalDataErased;

  void _notifyMutated() {
    onDataMutated?.call();
  }

  Future<void> toggleArchive(String id) async {
    await _repo.toggleArchive(id);
    refreshAll();
    _notifyMutated();
  }

  Future<void> toggleAutofill(String id) async {
    await _repo.toggleAutofill(id);
    refreshAll();
    _notifyMutated();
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
    _notifyMutated();
    return created;
  }

  Future<VaultItem> updateItem(VaultItem item) async {
    final updated = await _repo.upsertItem(item);
    refreshAll();
    _notifyMutated();
    return updated;
  }

  Future<void> toggleFavorite(String id) async {
    await _repo.toggleFavorite(id);
    refreshAll();
    _notifyMutated();
  }

  Future<void> softDelete(String id) async {
    await _repo.softDeleteItem(id);
    refreshAll();
    _notifyMutated();
  }

  Future<void> restore(String id) async {
    await _repo.restoreItem(id);
    refreshAll();
    _notifyMutated();
  }

  Future<void> permanentlyDelete(String id) async {
    await _repo.permanentlyDeleteItem(id);
    refreshAll();
    _notifyMutated();
  }

  Future<void> emptyTrash() async {
    await _repo.emptyTrash(vaultId: state.activeVaultId);
    refreshAll();
    _notifyMutated();
  }

  @override
  void dispose() {
    _idleTimer?.cancel();
    super.dispose();
  }
}

class AutoSyncState {
  const AutoSyncState({
    this.isSyncing = false,
    this.lastAutoSyncedAt,
    this.lastError,
  });

  final bool isSyncing;
  final DateTime? lastAutoSyncedAt;
  final String? lastError;

  AutoSyncState copyWith({
    bool? isSyncing,
    DateTime? lastAutoSyncedAt,
    String? lastError,
    bool clearError = false,
  }) => AutoSyncState(
    isSyncing: isSyncing ?? this.isSyncing,
    lastAutoSyncedAt: lastAutoSyncedAt ?? this.lastAutoSyncedAt,
    lastError: clearError ? null : (lastError ?? this.lastError),
  );
}

final autoSyncConnectivityProvider = StreamProvider<List<ConnectivityResult>>((
  ref,
) async* {
  final connectivity = Connectivity();
  yield await connectivity.checkConnectivity();
  yield* connectivity.onConnectivityChanged;
});

class AutoSyncCoordinator extends StateNotifier<AutoSyncState> {
  AutoSyncCoordinator(this._ref) : super(const AutoSyncState()) {
    _ref.read(appThemeProvider.notifier).settingsLoaded.then((_) {
      if (!mounted) return;
      _settingsReady = true;
      refreshSchedule();
    });
  }

  final Ref _ref;
  Timer? _debounceTimer;
  Timer? _periodicTimer;
  bool _settingsReady = false;
  bool _foreground = false;
  bool _hasBeenForeground = false;
  bool _startupDecided = false;
  bool _startupPending = false;
  bool _resumePending = false;
  bool _running = false;

  SyncConfig get _config => _ref.read(appThemeProvider).syncConfig;

  bool get _unlockedAndActive =>
      _settingsReady &&
      _foreground &&
      _ref.read(vaultSessionProvider).status == VaultAuthStatus.unlocked;

  bool _isConfigured(SyncConfig config) =>
      config.autoSyncEnabled &&
      config.provider != CloudSyncProvider.none &&
      config.isConfigured;

  bool _allowsNetwork(SyncConfig config) {
    if (!config.wifiOnlyAutoSync) return true;
    final network = _ref.read(autoSyncConnectivityProvider).asData?.value;
    return network?.contains(ConnectivityResult.wifi) == true ||
        network?.contains(ConnectivityResult.ethernet) == true;
  }

  void setForeground(bool foreground) {
    if (_foreground == foreground) return;
    _foreground = foreground;
    if (foreground) {
      _resumePending = _hasBeenForeground;
      _hasBeenForeground = true;
      _ref.invalidate(autoSyncConnectivityProvider);
    } else {
      _resumePending = false;
    }
    refreshSchedule();
  }

  void refreshSchedule() {
    if (!_unlockedAndActive) {
      _periodicTimer?.cancel();
      _debounceTimer?.cancel();
      return;
    }
    final cfg = _config;
    final enabled = _isConfigured(cfg);
    if (!_startupDecided) {
      _startupDecided = true;
      _startupPending = enabled && cfg.autoSyncOnStartup;
    }
    if (!enabled || !cfg.autoSyncOnStartup) _startupPending = false;
    if (!enabled || !cfg.autoSyncOnChange) _debounceTimer?.cancel();
    final canSync = enabled && _allowsNetwork(cfg);
    _periodicTimer?.cancel();
    if (!canSync) return;

    if (cfg.autoSyncIntervalMinutes > 0) {
      _periodicTimer = Timer.periodic(
        Duration(minutes: cfg.autoSyncIntervalMinutes),
        (_) => unawaited(runSilentSyncNow()),
      );
    }
    if (_running) {
      _resumePending = false;
      return;
    }
    if (_startupPending) {
      _startupPending = false;
      _resumePending = false;
      unawaited(runSilentSyncNow());
    } else if (_resumePending) {
      _resumePending = false;
      final last = cfg.lastSyncAt;
      if (cfg.autoSyncOnResume &&
          (last == null ||
              DateTime.now().difference(last) >= const Duration(minutes: 3))) {
        unawaited(runSilentSyncNow());
      }
    }
  }

  void scheduleDebouncedSync({Duration delay = const Duration(seconds: 6)}) {
    final cfg = _config;
    if (!_unlockedAndActive || !_isConfigured(cfg) || !cfg.autoSyncOnChange) {
      return;
    }
    _debounceTimer?.cancel();
    _debounceTimer = Timer(delay, () {
      if (_config.autoSyncOnChange) unawaited(runSilentSyncNow());
    });
  }

  Future<void> runSilentSyncNow() async {
    final cfg = _config;
    if (_running ||
        !_unlockedAndActive ||
        !_isConfigured(cfg) ||
        !_allowsNetwork(cfg)) {
      return;
    }

    _running = true;
    _debounceTimer?.cancel();
    state = state.copyWith(isSyncing: true, clearError: true);
    try {
      final engine = _ref.read(cloudSyncEngineProvider);
      final report = await engine.syncNow(cfg);
      if (!mounted) return;
      await _ref.read(appThemeProvider.notifier).recordSyncResult(cfg, report);
      if (!mounted) return;
      _ref.read(vaultSessionProvider.notifier).refreshAll();
      state = state.copyWith(
        isSyncing: false,
        lastAutoSyncedAt: report.syncedAt,
        clearError: true,
      );
    } catch (e) {
      if (mounted) {
        state = state.copyWith(isSyncing: false, lastError: e.toString());
      }
    } finally {
      _running = false;
    }
  }

  @override
  void dispose() {
    _debounceTimer?.cancel();
    _periodicTimer?.cancel();
    super.dispose();
  }
}

final StateNotifierProvider<AutoSyncCoordinator, AutoSyncState>
autoSyncProvider = StateNotifierProvider<AutoSyncCoordinator, AutoSyncState>((
  ref,
) {
  final notifier = AutoSyncCoordinator(ref);
  ref.listen(
    vaultSessionProvider.select((session) => session.status),
    (_, _) => notifier.refreshSchedule(),
  );
  ref.listen(
    appThemeProvider.select((settings) => settings.syncConfig),
    (_, _) => notifier.refreshSchedule(),
  );
  ref.listen(
    autoSyncConnectivityProvider,
    (_, _) => notifier.refreshSchedule(),
  );
  return notifier;
});

final vaultSessionProvider =
    StateNotifierProvider<VaultSessionNotifier, VaultSessionState>((ref) {
      final notifier = VaultSessionNotifier(
        ref.watch(vaultRepositoryProvider),
        ref.watch(androidSecurityProvider),
      );
      notifier.onDataMutated = () {
        ref.read(autoSyncProvider.notifier).scheduleDebouncedSync();
      };
      notifier.onLocalDataErased = () async {
        await ref.read(appThemeProvider.notifier).clearSyncConfig();
      };
      ref.listen(
        appThemeProvider.select((theme) => theme.clientSecurity),
        (_, settings) => notifier.updateClientSecurity(settings),
        fireImmediately: true,
      );
      return notifier;
    });

enum VaultSortMode {
  nameAsc('按名称 A-Z'),
  updatedDesc('按最近修改'),
  createdDesc('按创建时间');

  const VaultSortMode(this.label);
  final String label;

  static VaultSortMode fromName(String? name) =>
      VaultSortMode.values.firstWhere(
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
    this.clientSecurity = const ClientSecuritySettings(),
    this.maxFailedAttemptsBeforeWipe = 0,
    this.autofillCopyTotp = true,
    this.autofillInlineSuggestions = true,
    this.autofillAccessibilityFallback = false,
    this.useBuiltInBrowser = true,
    this.favoritesOnTop = true,
    this.searchByPassword = false,
    this.expiryWarningDays = 30,
    this.sortMode = VaultSortMode.updatedDesc,
    this.autoCheckUpdates = false,
    this.dismissedUpdateVersion,
    this.autoBackupFrequency = AutoBackupFrequency.never,
    this.lastAutoBackupAt,
    this.autoClearClipboard = true,
    this.clipboardClearSeconds = 30,
    this.syncConfig = const SyncConfig(),
    this.collapsedVaultPanels = const {},
  });

  final ThemeMode mode;
  final Color seedColor;
  final bool liquidGlass;
  final Locale locale;
  final bool screenSecure;
  final int idleLockMinutes;
  final bool lockOnExit;
  final ClientSecuritySettings clientSecurity;
  final int maxFailedAttemptsBeforeWipe;
  final bool autofillCopyTotp;
  final bool autofillInlineSuggestions;
  final bool autofillAccessibilityFallback;
  final bool useBuiltInBrowser;
  final bool favoritesOnTop;
  final bool searchByPassword;
  final int expiryWarningDays;
  final VaultSortMode sortMode;
  final bool autoCheckUpdates;
  final String? dismissedUpdateVersion;
  final AutoBackupFrequency autoBackupFrequency;
  final DateTime? lastAutoBackupAt;
  final bool autoClearClipboard;
  final int clipboardClearSeconds;
  final SyncConfig syncConfig;
  final Set<String> collapsedVaultPanels;

  AppThemeState copyWith({
    ThemeMode? mode,
    Color? seedColor,
    bool? liquidGlass,
    Locale? locale,
    bool? screenSecure,
    int? idleLockMinutes,
    bool? lockOnExit,
    ClientSecuritySettings? clientSecurity,
    int? maxFailedAttemptsBeforeWipe,
    bool? autofillCopyTotp,
    bool? autofillInlineSuggestions,
    bool? autofillAccessibilityFallback,
    bool? useBuiltInBrowser,
    bool? favoritesOnTop,
    bool? searchByPassword,
    int? expiryWarningDays,
    VaultSortMode? sortMode,
    bool? autoCheckUpdates,
    String? dismissedUpdateVersion,
    bool clearDismissedUpdateVersion = false,
    AutoBackupFrequency? autoBackupFrequency,
    DateTime? lastAutoBackupAt,
    bool? autoClearClipboard,
    int? clipboardClearSeconds,
    SyncConfig? syncConfig,
    Set<String>? collapsedVaultPanels,
  }) {
    return AppThemeState(
      mode: mode ?? this.mode,
      seedColor: seedColor ?? this.seedColor,
      liquidGlass: liquidGlass ?? this.liquidGlass,
      locale: locale ?? this.locale,
      screenSecure: screenSecure ?? this.screenSecure,
      idleLockMinutes: idleLockMinutes ?? this.idleLockMinutes,
      lockOnExit: lockOnExit ?? this.lockOnExit,
      clientSecurity: clientSecurity ?? this.clientSecurity,
      maxFailedAttemptsBeforeWipe:
          maxFailedAttemptsBeforeWipe ?? this.maxFailedAttemptsBeforeWipe,
      autofillCopyTotp: autofillCopyTotp ?? this.autofillCopyTotp,
      autofillInlineSuggestions:
          autofillInlineSuggestions ?? this.autofillInlineSuggestions,
      autofillAccessibilityFallback:
          autofillAccessibilityFallback ?? this.autofillAccessibilityFallback,
      useBuiltInBrowser: useBuiltInBrowser ?? this.useBuiltInBrowser,
      favoritesOnTop: favoritesOnTop ?? this.favoritesOnTop,
      searchByPassword: searchByPassword ?? this.searchByPassword,
      expiryWarningDays: expiryWarningDays ?? this.expiryWarningDays,
      sortMode: sortMode ?? this.sortMode,
      autoCheckUpdates: autoCheckUpdates ?? this.autoCheckUpdates,
      dismissedUpdateVersion: clearDismissedUpdateVersion
          ? null
          : (dismissedUpdateVersion ?? this.dismissedUpdateVersion),
      autoBackupFrequency: autoBackupFrequency ?? this.autoBackupFrequency,
      lastAutoBackupAt: lastAutoBackupAt ?? this.lastAutoBackupAt,
      autoClearClipboard: autoClearClipboard ?? this.autoClearClipboard,
      clipboardClearSeconds:
          clipboardClearSeconds ?? this.clipboardClearSeconds,
      syncConfig: syncConfig ?? this.syncConfig,
      collapsedVaultPanels: collapsedVaultPanels ?? this.collapsedVaultPanels,
    );
  }
}

class AppThemeNotifier extends StateNotifier<AppThemeState> {
  AppThemeNotifier(this._security, this._db) : super(const AppThemeState()) {
    _settingsLoaded = _loadPersistedSettings();
  }

  final AndroidSecurityService _security;
  final VaultDatabase _db;
  late final Future<void> _settingsLoaded;
  Future<void> _syncWrite = Future.value();
  static const _prefsMetaKey = 'app_preferences_v1';

  Future<void> _loadPersistedSettings() async {
    try {
      final db = await _db.open();
      final raw = (await _db.readMetadata(db, key: _prefsMetaKey))[_prefsMetaKey];
      if (!mounted) return;
      final hasPreferences = raw != null && raw.isNotEmpty;
      if (hasPreferences) {
        final m = jsonDecode(raw) as Map<String, dynamic>;
        final savedModeName = m['themeMode'] as String?;
        final savedMode = ThemeMode.values.firstWhere(
          (e) => e.name == savedModeName,
          orElse: () => state.mode,
        );
        final savedSeedArgb = m['seedColorArgb'] as int?;
        state = state.copyWith(
          collapsedVaultPanels: (m['collapsedVaultPanels'] as List?)
              ?.whereType<String>()
              .toSet(),
          mode: savedMode,
          locale: switch (m['locale']) {
            'en_US' => const Locale('en', 'US'),
            'zh_TW' => const Locale('zh', 'TW'),
            'zh_CN' => const Locale('zh', 'CN'),
            _ => state.locale,
          },
          seedColor: savedSeedArgb != null
              ? Color(savedSeedArgb)
              : state.seedColor,
          liquidGlass: m['liquidGlass'] as bool? ?? state.liquidGlass,
          screenSecure: m['screenSecure'] as bool? ?? state.screenSecure,
          idleLockMinutes:
              m['idleLockMinutes'] as int? ?? state.idleLockMinutes,
          lockOnExit: m['lockOnExit'] as bool? ?? state.lockOnExit,
          clientSecurity: ClientSecuritySettings.fromJson(
            m['clientSecurity'] as Map<String, dynamic>? ?? const {},
          ),
          maxFailedAttemptsBeforeWipe:
              m['maxFailedAttemptsBeforeWipe'] as int? ??
              state.maxFailedAttemptsBeforeWipe,
          autofillCopyTotp:
              m['autofillCopyTotp'] as bool? ?? state.autofillCopyTotp,
          autofillInlineSuggestions:
              m['autofillInlineSuggestions'] as bool? ??
              state.autofillInlineSuggestions,
          autofillAccessibilityFallback:
              m['autofillAccessibilityFallback'] as bool? ??
              state.autofillAccessibilityFallback,
          useBuiltInBrowser:
              m['useBuiltInBrowser'] as bool? ?? state.useBuiltInBrowser,
          favoritesOnTop:
              m['favoritesOnTop'] as bool? ?? state.favoritesOnTop,
          searchByPassword:
              m['searchByPassword'] as bool? ?? state.searchByPassword,
          expiryWarningDays:
              m['expiryWarningDays'] as int? ?? state.expiryWarningDays,
          sortMode: VaultSortMode.fromName(m['sortMode'] as String?),
          autoCheckUpdates: m['autoCheckUpdates'] == true,
          dismissedUpdateVersion: m['dismissedUpdateVersion'] as String?,
          autoBackupFrequency: AutoBackupFrequency.fromName(
            m['autoBackupFrequency'] as String?,
          ),
          lastAutoBackupAt: m['lastAutoBackupAt'] != null
              ? DateTime.tryParse(m['lastAutoBackupAt'] as String)
              : null,
          autoClearClipboard:
              m['autoClearClipboard'] as bool? ?? state.autoClearClipboard,
          clipboardClearSeconds:
              m['clipboardClearSeconds'] as int? ??
              state.clipboardClearSeconds,
        );
        _security.autoClearClipboard = state.autoClearClipboard;
        _security.defaultClearAfter = Duration(
          seconds: state.clipboardClearSeconds,
        );
      }

      // Theme and language can appear while secure sync settings are loading.
      SyncConfig? loadedSync;
      try {
        loadedSync = await SyncConfigStore(_db).load();
      } catch (_) {
        // Leave legacy data in place if migration cannot reach secure storage.
      }
      if (!mounted) return;
      if (loadedSync != null) {
        state = state.copyWith(syncConfig: loadedSync);
      }
      await _security.setAutofillInlineSuggestions(
        state.autofillInlineSuggestions,
      );
      await _security.setAutofillAccessibilityFallback(
        state.autofillAccessibilityFallback,
      );
      if (hasPreferences && mounted) {
        await _security.setScreenSecure(state.screenSecure);
      }
    } catch (_) {
      // ignore corrupted/missing config
    }
  }

  Future<void> _savePrefs() async {
    try {
      final db = await _db.open();
      await _db.writeMetadata(db, _prefsMetaKey, jsonEncode({
        'themeMode': state.mode.name,
        'locale': state.locale.toString(),
        'seedColorArgb': state.seedColor.toARGB32(),
        'liquidGlass': state.liquidGlass,
        'screenSecure': state.screenSecure,
        'idleLockMinutes': state.idleLockMinutes,
        'lockOnExit': state.lockOnExit,
        'clientSecurity': state.clientSecurity.toJson(),
        'maxFailedAttemptsBeforeWipe': state.maxFailedAttemptsBeforeWipe,
        'autofillCopyTotp': state.autofillCopyTotp,
        'autofillInlineSuggestions': state.autofillInlineSuggestions,
        'autofillAccessibilityFallback': state.autofillAccessibilityFallback,
        'useBuiltInBrowser': state.useBuiltInBrowser,
        'favoritesOnTop': state.favoritesOnTop,
        'searchByPassword': state.searchByPassword,
        'expiryWarningDays': state.expiryWarningDays,
        'sortMode': state.sortMode.name,
        'autoCheckUpdates': state.autoCheckUpdates,
        'dismissedUpdateVersion': state.dismissedUpdateVersion,
        'collapsedVaultPanels': state.collapsedVaultPanels.toList(),
        'autoBackupFrequency': state.autoBackupFrequency.name,
        'lastAutoBackupAt': state.lastAutoBackupAt?.toUtc().toIso8601String(),
        'autoClearClipboard': state.autoClearClipboard,
        'clipboardClearSeconds': state.clipboardClearSeconds,
      }));
    } catch (_) {}
  }

  void setThemeMode(ThemeMode mode) {
    state = state.copyWith(mode: mode);
    _savePrefs();
  }

  Future<void> toggleVaultPanel(String panel) async {
    await _settingsLoaded;
    if (!mounted) return;
    final panels = {...state.collapsedVaultPanels};
    if (!panels.remove(panel)) panels.add(panel);
    state = state.copyWith(collapsedVaultPanels: Set.unmodifiable(panels));
    await _savePrefs();
  }

  void setSeedColor(Color color) {
    state = state.copyWith(seedColor: color);
    _savePrefs();
  }

  Future<void> setLocale(Locale locale) async {
    await _settingsLoaded;
    if (!mounted) return;
    state = state.copyWith(locale: locale);
    await _savePrefs();
  }

  void setIdleLockMinutes(int minutes) {
    state = state.copyWith(idleLockMinutes: minutes);
    _savePrefs();
  }

  void setLockOnExit(bool v) {
    state = state.copyWith(lockOnExit: v);
    _savePrefs();
  }

  void setClientSecurity(ClientSecuritySettings settings) {
    state = state.copyWith(clientSecurity: settings);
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

  void setAutofillInlineSuggestions(bool v) {
    state = state.copyWith(autofillInlineSuggestions: v);
    unawaited(_security.setAutofillInlineSuggestions(v));
    _savePrefs();
  }

  void setAutofillAccessibilityFallback(bool v) {
    state = state.copyWith(autofillAccessibilityFallback: v);
    unawaited(_security.setAutofillAccessibilityFallback(v));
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

  void setAutoCheckUpdates(bool enabled) {
    state = state.copyWith(
      autoCheckUpdates: enabled,
      clearDismissedUpdateVersion: enabled,
    );
    _savePrefs();
  }

  void dismissUpdateAlerts(String version) {
    state = state.copyWith(
      autoCheckUpdates: false,
      dismissedUpdateVersion: version,
    );
    _savePrefs();
  }

  /// 导出当前软件设置与云同步配置，用于「完整软件数据本地备份」。
  Future<Map<String, dynamic>> exportAppBackupData() async {
    await _settingsLoaded;
    return {
      'version': 1,
      'preferences': {
        'themeMode': state.mode.name,
        'locale': state.locale.toString(),
        'seedColorArgb': state.seedColor.toARGB32(),
        'liquidGlass': state.liquidGlass,
        'screenSecure': state.screenSecure,
        'idleLockMinutes': state.idleLockMinutes,
        'lockOnExit': state.lockOnExit,
        'clientSecurity': state.clientSecurity.toJson(),
        'maxFailedAttemptsBeforeWipe': state.maxFailedAttemptsBeforeWipe,
        'autofillCopyTotp': state.autofillCopyTotp,
        'autofillInlineSuggestions': state.autofillInlineSuggestions,
        'autofillAccessibilityFallback': state.autofillAccessibilityFallback,
        'useBuiltInBrowser': state.useBuiltInBrowser,
        'favoritesOnTop': state.favoritesOnTop,
        'searchByPassword': state.searchByPassword,
        'expiryWarningDays': state.expiryWarningDays,
        'sortMode': state.sortMode.name,
        'autoCheckUpdates': state.autoCheckUpdates,
        'dismissedUpdateVersion': state.dismissedUpdateVersion,
        'collapsedVaultPanels': state.collapsedVaultPanels.toList(),
        'autoBackupFrequency': state.autoBackupFrequency.name,
        'autoClearClipboard': state.autoClearClipboard,
        'clipboardClearSeconds': state.clipboardClearSeconds,
      },
      'syncConfig': state.syncConfig.toJson(),
    };
  }

  /// 从「完整软件数据本地备份」中恢复软件设置与云同步配置。
  Future<void> importAppBackupData(Map<String, dynamic> appData) async {
    await _settingsLoaded;
    if (!mounted) return;
    final prefs = appData['preferences'];
    if (prefs is Map<String, dynamic>) {
      final modeName = prefs['themeMode'] as String?;
      final mode = ThemeMode.values.firstWhere(
        (e) => e.name == modeName,
        orElse: () => state.mode,
      );
      final rawLocale = prefs['locale'] as String?;
      Locale locale = state.locale;
      if (rawLocale != null && rawLocale.isNotEmpty) {
        final parts = rawLocale.split(RegExp(r'[_-]'));
        locale = parts.length >= 2
            ? Locale(parts[0], parts[1])
            : Locale(parts[0]);
      }
      final seedArgb = prefs['seedColorArgb'] as int?;
      final collapsed = (prefs['collapsedVaultPanels'] as List<dynamic>?)
          ?.whereType<String>()
          .toSet();
      state = state.copyWith(
        mode: mode,
        locale: locale,
        seedColor: seedArgb != null ? Color(seedArgb) : state.seedColor,
        liquidGlass: prefs['liquidGlass'] as bool? ?? state.liquidGlass,
        screenSecure: prefs['screenSecure'] as bool? ?? state.screenSecure,
        idleLockMinutes:
            prefs['idleLockMinutes'] as int? ?? state.idleLockMinutes,
        lockOnExit: prefs['lockOnExit'] as bool? ?? state.lockOnExit,
        clientSecurity: prefs['clientSecurity'] is Map<String, dynamic>
            ? ClientSecuritySettings.fromJson(
                prefs['clientSecurity'] as Map<String, dynamic>,
              )
            : state.clientSecurity,
        maxFailedAttemptsBeforeWipe:
            prefs['maxFailedAttemptsBeforeWipe'] as int? ??
            state.maxFailedAttemptsBeforeWipe,
        autofillCopyTotp:
            prefs['autofillCopyTotp'] as bool? ?? state.autofillCopyTotp,
        autofillInlineSuggestions:
            prefs['autofillInlineSuggestions'] as bool? ??
            state.autofillInlineSuggestions,
        autofillAccessibilityFallback:
            prefs['autofillAccessibilityFallback'] as bool? ??
            state.autofillAccessibilityFallback,
        useBuiltInBrowser:
            prefs['useBuiltInBrowser'] as bool? ?? state.useBuiltInBrowser,
        favoritesOnTop:
            prefs['favoritesOnTop'] as bool? ?? state.favoritesOnTop,
        searchByPassword:
            prefs['searchByPassword'] as bool? ?? state.searchByPassword,
        expiryWarningDays:
            prefs['expiryWarningDays'] as int? ?? state.expiryWarningDays,
        sortMode: prefs['sortMode'] is String
            ? VaultSortMode.fromName(prefs['sortMode'] as String)
            : state.sortMode,
        autoCheckUpdates:
            prefs['autoCheckUpdates'] as bool? ?? state.autoCheckUpdates,
        dismissedUpdateVersion: prefs['dismissedUpdateVersion'] as String?,
        clearDismissedUpdateVersion: prefs['dismissedUpdateVersion'] == null,
        collapsedVaultPanels: collapsed != null
            ? Set.unmodifiable(collapsed)
            : state.collapsedVaultPanels,
        autoBackupFrequency: prefs['autoBackupFrequency'] is String
            ? AutoBackupFrequency.fromName(
                prefs['autoBackupFrequency'] as String,
              )
            : state.autoBackupFrequency,
        autoClearClipboard:
            prefs['autoClearClipboard'] as bool? ?? state.autoClearClipboard,
        clipboardClearSeconds:
            prefs['clipboardClearSeconds'] as int? ??
            state.clipboardClearSeconds,
      );
      _security.autoClearClipboard = state.autoClearClipboard;
      _security.defaultClearAfter = Duration(
        seconds: state.clipboardClearSeconds,
      );
      await _savePrefs();
      await _security.setAutofillInlineSuggestions(
        state.autofillInlineSuggestions,
      );
      await _security.setAutofillAccessibilityFallback(
        state.autofillAccessibilityFallback,
      );
      await _security.setScreenSecure(state.screenSecure);
    }

    final syncRaw = appData['syncConfig'];
    if (syncRaw is Map<String, dynamic>) {
      final restoredSync = SyncConfig.fromJson(syncRaw);
      await setSyncConfig(restoredSync);
    }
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

  Future<void> get settingsLoaded => _settingsLoaded;

  Future<void> setSyncConfig(SyncConfig config) =>
      updateSyncConfig((_) => config);

  Future<void> clearSyncConfig() {
    final clear = _syncWrite.then((_) async {
      await _settingsLoaded;
      try {
        await SyncConfigStore(_db).clear();
      } catch (_) {
        // Ignore storage errors if credentials were already cleared.
      }
      if (mounted) state = state.copyWith(syncConfig: const SyncConfig());
    });
    _syncWrite = clear.catchError((Object _, StackTrace _) {});
    return clear;
  }

  Future<void> recordSyncResult(SyncConfig source, CloudSyncReport report) =>
      updateSyncConfig((config) {
        if (config.provider != source.provider ||
            config.serverUrl != source.serverUrl ||
            config.remotePath != source.remotePath ||
            config.username != source.username ||
            config.accessToken != source.accessToken ||
            config.password != source.password) {
          return config;
        }
        return config.copyWith(
          lastSyncAt: report.syncedAt,
          highestSeenRevision:
              report.newVaultRevision > config.highestSeenRevision
              ? report.newVaultRevision
              : config.highestSeenRevision,
        );
      });

  Future<void> updateSyncConfig(SyncConfig Function(SyncConfig) update) {
    final write = _syncWrite.then((_) async {
      await _settingsLoaded;
      if (!mounted) return;
      final current = state.syncConfig;
      final config = update(current);
      if (identical(config, current)) return;
      await SyncConfigStore(_db).save(config);
      if (mounted) state = state.copyWith(syncConfig: config);
    });
    _syncWrite = write.catchError((Object _, StackTrace _) {});
    return write;
  }

  Future<SyncConfig> loadSyncConfig() async {
    await _settingsLoaded;
    await _syncWrite;
    return await SyncConfigStore(_db).load() ?? const SyncConfig();
  }

  Future<void> setScreenSecure(bool enabled) async {
    await _security.setScreenSecure(enabled);
    state = state.copyWith(screenSecure: enabled);
    _savePrefs();
  }
}

final appThemeProvider = StateNotifierProvider<AppThemeNotifier, AppThemeState>(
  (ref) {
    return AppThemeNotifier(
      ref.watch(androidSecurityProvider),
      ref.watch(vaultDatabaseProvider),
    );
  },
);
