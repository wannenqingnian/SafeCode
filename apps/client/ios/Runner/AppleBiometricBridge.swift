import Foundation
import LocalAuthentication
import Security
import Flutter

/// iOS Face ID / Touch ID 硬件绑定 Keychain 封装（对应 com.safecode.safecode/security 通道）。
final class AppleBiometricBridge {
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
        let ok = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
        result(ok)

      case "isBiometricEnrolled":
        result(hasStoredKey())

      case "enrollBiometric":
        guard let args = call.arguments as? [String: Any],
              let typed = args["userKey"] as? FlutterStandardTypedData else {
          result(FlutterError(code: "BAD_ARGS", message: "Missing userKey", details: nil))
          return
        }
        let ok = storeKey(typed.data)
        result(ok)

      case "unlockWithBiometric":
        loadKeyWithBiometrics { data, err in
          if let data = data {
            result(FlutterStandardTypedData(bytes: data))
          } else {
            result(FlutterError(code: "BIO_UNLOCK_FAIL", message: err ?? "Biometric failed", details: nil))
          }
        }

      case "clearBiometric":
        deleteStoredKey()
        result(true)

      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private static func hasStoredKey() -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnAttributes as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
      kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail,
    ]
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  private static func storeKey(_ data: Data) -> Bool {
    deleteStoredKey()
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      .biometryCurrentSet,
      &error
    ) else {
      return false
    }
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecValueData as String: data,
      kSecAttrAccessControl as String: access,
    ]
    return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
  }

  private static func loadKeyWithBiometrics(completion: @escaping (Data?, String?) -> Void) {
    let ctx = LAContext()
    ctx.localizedReason = "使用 Face ID / Touch ID 解锁 SafeCode 保险库"
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecUseAuthenticationContext as String: ctx,
    ]
    DispatchQueue.global(qos: .userInitiated).async {
      var item: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &item)
      DispatchQueue.main.async {
        if status == errSecSuccess, let data = item as? Data {
          completion(data, nil)
        } else {
          completion(nil, "Keychain status \(status)")
        }
      }
    }
  }

  private static func deleteStoredKey() {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    SecItemDelete(query as CFDictionary)
  }
}
