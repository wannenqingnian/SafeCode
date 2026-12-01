import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/security/android_security_service.dart';

void main() {
  group('describeApkInstallFailure', () {
    test('签名不一致时提示备份后卸载重装', () {
      final msg = describeApkInstallFailure('APK_SIGNATURE_MISMATCH', 'x');
      expect(msg, contains('签名与当前已安装版本不一致'));
      expect(msg, contains('加密备份'));
      expect(msg, contains('卸载旧版后安装新版'));
    });

    test('降级安装提示版本更低并附带原生信息', () {
      final msg = describeApkInstallFailure(
        'APK_VERSION_DOWNGRADE',
        '已安装 0.1.19，待安装 0.1.18',
      );
      expect(msg, contains('低于当前已安装版本'));
      expect(msg, contains('待安装 0.1.18'));
    });

    test('包名不一致与文件损坏分别给出提示', () {
      expect(
        describeApkInstallFailure('APK_PACKAGE_MISMATCH', null),
        contains('应用标识与当前应用不一致'),
      );
      expect(
        describeApkInstallFailure('APK_UNREADABLE', null),
        contains('文件可能已损坏'),
      );
      expect(
        describeApkInstallFailure('APK_SIGNATURE_UNREADABLE', null),
        contains('无法读取安装包签名'),
      );
    });

    test('未知错误码回退到原生信息', () {
      expect(describeApkInstallFailure('WHATEVER', '原生说明'), '原生说明');
      expect(describeApkInstallFailure('WHATEVER', null), '安装包校验未通过（WHATEVER）');
    });

    test('ApkInstallException toString 返回可读说明', () {
      const e = ApkInstallException('APK_UNREADABLE', '文件损坏');
      expect(e.code, 'APK_UNREADABLE');
      expect(e.toString(), '文件损坏');
    });
  });
}
