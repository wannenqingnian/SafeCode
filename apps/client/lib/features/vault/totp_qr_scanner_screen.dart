import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:mobile_scanner/mobile_scanner.dart';

import '../../core/crypto/totp_engine.dart';

/// 2FA (TOTP) 二维码扫描页：支持实时相机扫码、手电筒开关以及从相册图片识别二维码
class TotpQrScannerScreen extends StatefulWidget {
  const TotpQrScannerScreen({super.key});

  @override
  State<TotpQrScannerScreen> createState() => _TotpQrScannerScreenState();
}

class _TotpQrScannerScreenState extends State<TotpQrScannerScreen> {
  final MobileScannerController _controller = MobileScannerController(
    formats: const [BarcodeFormat.qrCode],
    detectionSpeed: DetectionSpeed.noDuplicates,
  );

  bool _handled = false;
  bool _torchOn = false;
  DateTime? _lastInvalidHintAt;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _handleRawValue(String? raw) {
    if (_handled || raw == null || raw.trim().isEmpty) return;
    final trimmed = raw.trim();
    final parsed = TotpConfig.tryParse(trimmed);
    if (parsed != null) {
      _handled = true;
      Navigator.of(context).pop(trimmed);
      return;
    }

    final now = DateTime.now();
    if (_lastInvalidHintAt == null ||
        now.difference(_lastInvalidHintAt!) > const Duration(seconds: 2)) {
      _lastInvalidHintAt = now;
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              ui(context, "未识别到有效的 2FA 二维码（需为 otpauth:// 或 Base32 密钥）"),
            ),
            duration: Duration(seconds: 2),
          ),
        );
      }
    }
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
        if (raw != null && TotpConfig.tryParse(raw) != null) {
          _handled = true;
          Navigator.of(context).pop(raw);
          return;
        }
      }
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "图片中的二维码不是有效的 2FA 密钥"))),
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
        title: Text(ui(context, "扫描 2FA 二维码")),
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
          // 中央扫描框提示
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
          // 底部提示与相册选图按钮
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
                    ui(context, "将网站或应用的双因素验证二维码放入框内"),
                    style: TextStyle(color: Colors.white, fontSize: 13),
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
