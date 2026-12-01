import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../state/vault_providers.dart';
import 'update_service.dart';

enum UpdateDownloadStatus {
  idle,
  downloading,
  completed,
  failed,
  cancelled,
}

class UpdateDownloadState {
  const UpdateDownloadState({
    this.status = UpdateDownloadStatus.idle,
    this.asset,
    this.receivedBytes = 0,
    this.totalBytes = 0,
    this.activeSourceLabel,
    this.downloadedFile,
    this.errorMessage,
  });

  final UpdateDownloadStatus status;
  final UpdateAsset? asset;
  final int receivedBytes;
  final int totalBytes;
  final String? activeSourceLabel;
  final File? downloadedFile;
  final String? errorMessage;

  bool get isDownloading => status == UpdateDownloadStatus.downloading;
  bool get isCompleted =>
      status == UpdateDownloadStatus.completed && downloadedFile != null;
  bool get isFailed => status == UpdateDownloadStatus.failed;

  double? get progress =>
      totalBytes > 0 ? (receivedBytes / totalBytes).clamp(0.0, 1.0) : null;

  UpdateDownloadState copyWith({
    UpdateDownloadStatus? status,
    UpdateAsset? asset,
    int? receivedBytes,
    int? totalBytes,
    String? activeSourceLabel,
    File? downloadedFile,
    bool clearDownloadedFile = false,
    String? errorMessage,
    bool clearError = false,
  }) {
    return UpdateDownloadState(
      status: status ?? this.status,
      asset: asset ?? this.asset,
      receivedBytes: receivedBytes ?? this.receivedBytes,
      totalBytes: totalBytes ?? this.totalBytes,
      activeSourceLabel: activeSourceLabel ?? this.activeSourceLabel,
      downloadedFile:
          clearDownloadedFile ? null : (downloadedFile ?? this.downloadedFile),
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

/// 全局应用更新下载控制器。
/// 独立于页面和弹窗生命周期运行，锁屏或切换页面不会打断下载，且自动暂缓空闲锁屏。
class UpdateDownloadNotifier extends StateNotifier<UpdateDownloadState> {
  UpdateDownloadNotifier(this._ref, {UpdateService? service})
      : _service = service ?? UpdateService(),
        super(const UpdateDownloadState());

  final Ref _ref;
  final UpdateService _service;
  int _activeToken = 0;
  bool _cancelRequested = false;

  Future<File?> startDownload(UpdateAsset asset) async {
    if (state.isDownloading && state.asset?.digest == asset.digest) {
      return null;
    }
    final token = ++_activeToken;
    _cancelRequested = false;

    final sessionNotifier = _ref.read(vaultSessionProvider.notifier);
    sessionNotifier.suspendAutoLock();

    state = UpdateDownloadState(
      status: UpdateDownloadStatus.downloading,
      asset: asset,
      receivedBytes: 0,
      totalBytes: asset.sizeBytes,
    );

    var lastReportAt = DateTime.fromMillisecondsSinceEpoch(0);
    try {
      final file = await _service.downloadAsset(
        asset,
        onSourceChanged: (label) {
          if (!mounted || token != _activeToken) return;
          state = state.copyWith(activeSourceLabel: label);
        },
        onProgress: (received, total) {
          if (!mounted || token != _activeToken) return;
          final now = DateTime.now();
          if (received >= total ||
              now.difference(lastReportAt) >= const Duration(milliseconds: 100)) {
            lastReportAt = now;
            state = state.copyWith(
              receivedBytes: received,
              totalBytes: total,
            );
          }
        },
        isCancelled: () => _cancelRequested || token != _activeToken,
      );
      if (!mounted || token != _activeToken) return file;
      state = UpdateDownloadState(
        status: UpdateDownloadStatus.completed,
        asset: asset,
        receivedBytes: asset.sizeBytes,
        totalBytes: asset.sizeBytes,
        downloadedFile: file,
      );
      return file;
    } on UpdateDownloadCancelledException {
      if (mounted && token == _activeToken) {
        state = UpdateDownloadState(
          status: UpdateDownloadStatus.cancelled,
          asset: asset,
        );
      }
      return null;
    } catch (e) {
      if (mounted && token == _activeToken) {
        state = state.copyWith(
          status: UpdateDownloadStatus.failed,
          errorMessage: '$e',
        );
      }
      return null;
    } finally {
      sessionNotifier.resumeAutoLock();
    }
  }

  void cancelDownload() {
    if (!state.isDownloading) return;
    _cancelRequested = true;
  }

  void reset() {
    if (state.isDownloading) return;
    state = const UpdateDownloadState();
  }
}

final updateDownloadProvider =
    StateNotifierProvider<UpdateDownloadNotifier, UpdateDownloadState>(
  (ref) => UpdateDownloadNotifier(ref),
);
