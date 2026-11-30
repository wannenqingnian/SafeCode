import Foundation
import LocalAuthentication
import Security
import FlutterMacOS

/// macOS Touch ID 硬件绑定 Keychain 封装（对应 com.safecode.safecode/security 通道）。
final class MacOSBiometricBridge {
  private static let service = "com.safecode.safecode.biometric"
  private static let account = "master_user_key_v1"

  static func register(with messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: "com.safecode.safecode/security",
      binaryMessenger: messenger
    )
    channel.setMethodCallHandler { call, result in
      switch call.method {
      case "isBiometricAvailable":
        let ctx = LAContext()
        var err: NSError?
        result(ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err))

      case "isBiometricEnrolled":
        let query: [String: Any] = [
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: service,
          kSecAttrAccount as String: account,
          kSecReturnAttributes as String: true,
          kSecMatchLimit as String: kSecMatchLimitOne,
          kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail,
          kSecUseDataProtectionKeychain as String: true,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        result(status == errSecSuccess || status == errSecInteractionNotAllowed)

      case "enrollBiometric":
        guard let args = call.arguments as? [String: Any],
              let typed = args["userKey"] as? FlutterStandardTypedData else {
          result(FlutterError(code: "BAD_ARGS", message: "Missing userKey", details: nil))
          return
        }
        SecItemDelete([
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: service,
          kSecAttrAccount as String: account,
          kSecUseDataProtectionKeychain as String: true,
        ] as CFDictionary)
        var cfErr: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
          nil,
          kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          .biometryCurrentSet,
          &cfErr
        ) else {
          result(false)
          return
        }
        let status = SecItemAdd([
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: service,
          kSecAttrAccount as String: account,
          kSecValueData as String: typed.data,
          kSecAttrAccessControl as String: access,
          kSecUseDataProtectionKeychain as String: true,
        ] as CFDictionary, nil)
        result(status == errSecSuccess)

      case "unlockWithBiometric":
        let ctx = LAContext()
        ctx.localizedReason = "使用 Touch ID 解锁 SafeCode 保险库"
        DispatchQueue.global(qos: .userInitiated).async {
          var item: CFTypeRef?
          let status = SecItemCopyMatching([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: ctx,
            kSecUseDataProtectionKeychain as String: true,
          ] as CFDictionary, &item)
          DispatchQueue.main.async {
            if status == errSecSuccess, let data = item as? Data {
              result(FlutterStandardTypedData(bytes: data))
            } else {
              result(FlutterError(code: "BIO_UNLOCK_FAIL", message: "Touch ID status \(status)", details: nil))
            }
          }
        }

      case "clearBiometric":
        SecItemDelete([
          kSecClass as String: kSecClassGenericPassword,
          kSecAttrService as String: service,
          kSecAttrAccount as String: account,
          kSecUseDataProtectionKeychain as String: true,
        ] as CFDictionary)
        result(true)

      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }
}
