import 'dart:convert';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../../core/l10n/app_strings.dart';

/// 从 otpauth-migration://offline?data=... 迁移二维码提取的通行密钥草稿。
class ImportedPasskeyDraft {
  const ImportedPasskeyDraft({
    required this.username,
    required this.rpId,
    required this.privateKeyPkcs8,
    required this.userHandle,
    required this.credentialId,
    required this.createdAt,
  });

  final String username;
  final String rpId;
  final String privateKeyPkcs8;
  final String userHandle;
  final String credentialId;
  final DateTime createdAt;
}

/// 解析 otpauth-migration 二维码，提取 FIDO/U2F 条目为通行密钥草稿。
/// 返回 null 表示不是有效的迁移二维码。
ImportedPasskeyDraft? parseOtpauthMigration(String raw) {
  final uri = Uri.tryParse(raw.trim());
  if (uri == null || uri.scheme.toLowerCase() != 'otpauth-migration') {
    return null;
  }
  final data = uri.queryParameters['data'];
  if (data == null || data.isEmpty) return null;
  try {
    final bytes = base64.decode(base64.normalize(data));
    var offset = 0;
    Uint8List? secret;
    Uint8List? u2fId;
    String? username;
    while (offset < bytes.length) {
      final tag = bytes[offset++];
      if (offset >= bytes.length) return null;
      final len = bytes[offset++];
      if (offset + len > bytes.length) return null;
      final value = bytes.sublist(offset, offset + len);
      offset += len;
      if (tag != 1) continue; // 只关心 otp_parameters（字段 1）
      var inner = 0;
      while (inner < value.length) {
        final itag = value[inner++];
        if (inner >= value.length) return null;
        final ilen = value[inner++];
        if (inner + ilen > value.length) return null;
        final ivalue = value.sublist(inner, inner + ilen);
        inner += ilen;
        switch (itag) {
          case 2: // name，通常 account@issuer
            if (username == null || username.isEmpty) {
              username = utf8.decode(ivalue, allowMalformed: true);
            }
            break;
          case 4: // U2F 扩展（key handle / 私钥信息）
            if (u2fId == null || u2fId.isEmpty) {
              u2fId = Uint8List.fromList(ivalue);
            }
            break;
          case 1: // secret（TOTP 种子，也用作 userHandle 兜底）
            if (secret == null || secret.isEmpty) {
              secret = Uint8List.fromList(ivalue);
            }
            break;
          default:
            break;
        }
      }
    }
    if (username == null || username.isEmpty) return null;
    // 迁移格式的 U2F 条目不携带 rpId，用账号邮箱域做启发式推导；
    // 用户可在导入确认框中修改。
    var rpId = '';
    if (username.contains('@')) {
      rpId = username.substring(username.indexOf('@') + 1).toLowerCase();
    }
    if (u2fId == null || u2fId.isEmpty) {
      // 没有 U2F 私钥的条目不是通行密钥，仅是普通 TOTP。
      return null;
    }
    return ImportedPasskeyDraft(
      username: username,
      rpId: rpId,
      privateKeyPkcs8: base64Url.encode(u2fId).replaceAll('=', ''),
      userHandle: base64Url.encode(secret ?? u2fId).replaceAll('=', ''),
      credentialId: base64Url.encode(u2fId).replaceAll('=', ''),
      createdAt: DateTime.now().toUtc(),
    );
  } on FormatException {
    return null;
  }
}

String base64UrlNoPad(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// 通用二维码扫描页：返回扫描到的原始文本（相机实时扫码 + 相册图片识别）。
class PasskeyQrScannerScreen extends StatefulWidget {
  const PasskeyQrScannerScreen({super.key});

  @override
  State<PasskeyQrScannerScreen> createState() => _PasskeyQrScannerScreenState();
}

class _PasskeyQrScannerScreenState extends State<PasskeyQrScannerScreen> {
  final MobileScannerController _controller = MobileScannerController(
    formats: const [BarcodeFormat.qrCode],
    detectionSpeed: DetectionSpeed.noDuplicates,
  );

  bool _handled = false;
  bool _torchOn = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _handleRawValue(String? raw) {
    if (_handled || raw == null || raw.trim().isEmpty) return;
    _handled = true;
    Navigator.of(context).pop(raw.trim());
  }

  Future<void> _scanFromGallery() async {
    try {
      final files = await FilePicker.pickFiles(type: FileType.image);
      if (files.isEmpty || !mounted) return;
      final path = files.first.path;
      if (path == null || path.isEmpty) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(ui(context, "无法读取所选图片路径"))));
        return;
      }
      final capture = await _controller.analyzeImage(path);
      if (!mounted) return;
      if (capture == null || capture.barcodes.isEmpty) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(ui(context, "图片中未检测到二维码"))));
        return;
      }
      for (final b in capture.barcodes) {
        final raw = b.rawValue?.trim();
        if (raw != null && raw.isNotEmpty) {
          _handled = true;
          Navigator.of(context).pop(raw);
          return;
        }
      }
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "图片中的二维码不是有效的通行密钥"))),
      );
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "识别图片失败：{0}", [e]))));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black87,
        foregroundColor: Colors.white,
        title: Text(ui(context, "扫描通行密钥二维码")),
        actions: [
          IconButton(
            tooltip: _torchOn ? ui(context, "关闭手电筒") : ui(context, "打开手电筒"),
            icon: Icon(
              _torchOn ? Icons.flash_on_rounded : Icons.flash_off_rounded,
            ),
            onPressed: () async {
              await _controller.toggleTorch();
              if (mounted) setState(() => _torchOn = !_torchOn);
            },
          ),
          IconButton(
            tooltip: ui(context, "切换摄像头"),
            icon: const Icon(Icons.cameraswitch_rounded),
            onPressed: () => _controller.switchCamera(),
          ),
        ],
      ),
      body: Stack(
        fit: StackFit.expand,
        children: [
          MobileScanner(
            controller: _controller,
            onDetect: (capture) {
              for (final barcode in capture.barcodes) {
                if (_handled) break;
                _handleRawValue(barcode.rawValue);
              }
            },
            errorBuilder: (context, error) => Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(
                      Icons.videocam_off_rounded,
                      color: Colors.white70,
                      size: 48,
                    ),
                    const SizedBox(height: 12),
                    Text(
                      ui(context, "无法打开摄像头（请检查相机权限）\n{0}", [
                        error.errorDetails?.message ?? error.errorCode.name,
                      ]),
                      textAlign: TextAlign.center,
                      style: const TextStyle(color: Colors.white),
                    ),
                  ],
                ),
              ),
            ),
          ),
          Center(
            child: Container(
              width: 240,
              height: 240,
              decoration: BoxDecoration(
                border: Border.all(color: theme.colorScheme.primary, width: 3),
                borderRadius: BorderRadius.circular(18),
              ),
            ),
          ),
          Positioned(
            left: 24,
            right: 24,
            bottom: 36,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    color: Colors.black54,
                    borderRadius: BorderRadius.circular(20),
                  ),
                  child: Text(
                    ui(context, "将通行密钥二维码放入框内"),
                    style: const TextStyle(color: Colors.white, fontSize: 13),
                  ),
                ),
                const SizedBox(height: 14),
                FilledButton.tonalIcon(
                  onPressed: _scanFromGallery,
                  icon: const Icon(Icons.photo_library_outlined),
                  label: Text(ui(context, "从相册选择二维码图片")),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
