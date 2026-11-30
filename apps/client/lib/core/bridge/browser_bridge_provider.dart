import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../state/vault_providers.dart';
import 'browser_bridge_server.dart';

class BrowserBridgeState {
  const BrowserBridgeState({
    this.isRunning = false,
    this.port = BrowserBridgeServer.defaultPort,
    this.pairingCode,
    this.pairedClients = const [],
    this.errorMessage,
  });

  final bool isRunning;
  final int port;
  final String? pairingCode;
  final List<({String clientId, String clientName, DateTime pairedAt})>
      pairedClients;
  final String? errorMessage;
}

class BrowserBridgeNotifier extends StateNotifier<BrowserBridgeState> {
  BrowserBridgeNotifier(this._ref) : super(const BrowserBridgeState());

  final Ref _ref;
  BrowserBridgeServer? _server;
  BrowserPasskeyAuthorizer? passkeyAuthorizer;

  static bool get isDesktopPlatform =>
      !kIsWeb && (Platform.isWindows || Platform.isMacOS || Platform.isLinux);

  Future<void> start() async {
    if (!isDesktopPlatform) return;
    try {
      _server ??= BrowserBridgeServer(
        repository: _ref.read(vaultRepositoryProvider),
        authorizePasskey: (origin, rpId, username, creating, remaining) async =>
            await passkeyAuthorizer?.call(origin, rpId, username, creating, remaining) ?? false,
        onVaultMutated: () async {
          _ref.read(vaultSessionProvider.notifier).refreshAll();
          _ref.read(autoSyncProvider.notifier).scheduleDebouncedSync();
        },
      );
      final port = await _server!.start();
      _emitState(isRunning: true, port: port);
    } catch (e) {
      state = BrowserBridgeState(
        isRunning: false,
        port: state.port,
        errorMessage: '启动浏览器桥接失败：$e',
      );
    }
  }

  Future<void> stop() async {
    await _server?.stop();
    _emitState(isRunning: false, pairingCode: null);
  }

  Future<String?> generatePairingCode() async {
    if (_server == null || !_server!.isRunning) {
      await start();
    }
    final server = _server;
    if (server == null || !server.isRunning) return null;
    final code = server.generatePairingCode();
    _emitState(isRunning: true, port: server.boundPort, pairingCode: code);
    return code;
  }

  void revokeClient(String clientId) {
    _server?.revokeClient(clientId);
    _emitState();
  }

  void refresh() => _emitState();

  void _emitState({bool? isRunning, int? port, String? pairingCode}) {
    final server = _server;
    state = BrowserBridgeState(
      isRunning: isRunning ?? (server?.isRunning ?? false),
      port: port ?? (server?.boundPort ?? BrowserBridgeServer.defaultPort),
      pairingCode: pairingCode ?? server?.activePairingCode,
      pairedClients: (server?.pairedClients ?? const [])
          .map((c) => (
                clientId: c.clientId,
                clientName: c.clientName,
                pairedAt: c.pairedAt,
              ))
          .toList(),
    );
  }

  @override
  void dispose() {
    _server?.stop();
    super.dispose();
  }
}

final browserBridgeProvider =
    StateNotifierProvider<BrowserBridgeNotifier, BrowserBridgeState>(
  (ref) => BrowserBridgeNotifier(ref),
);
