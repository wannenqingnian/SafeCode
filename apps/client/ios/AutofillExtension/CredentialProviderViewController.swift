import AuthenticationServices
import LocalAuthentication

/// iOS 系统级自动填充扩展（ASCredentialProviderViewController）骨架实现。
/// 在 Xcode 中添加 Credential Provider Extension Target、配置 App Group（group.com.safecode.safecode）
/// 与 Keychain Access Group 后即可直接启用系统级密码自动填充。
@available(iOS 12.0, *)
final class SafeCodeCredentialProviderViewController: ASCredentialProviderViewController {
  override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
    // 展示匹配当前域名/应用的凭据列表供用户选择
    super.prepareCredentialList(for: serviceIdentifiers)
  }

  override func provideCredentialWithoutUserInteraction(
    for credentialIdentity: ASPasswordCredentialIdentity
  ) {
    // 为保证零知识安全，默认要求通过 Face ID / Touch ID 交互认证
    let error = NSError(
      domain: ASExtensionErrorDomain,
      code: ASExtensionError.userInteractionRequired.rawValue,
      userInfo: nil
    )
    extensionContext.cancelRequest(withError: error)
  }

  override func prepareInterfaceToProvideCredential(
    for credentialIdentity: ASPasswordCredentialIdentity
  ) {
    let ctx = LAContext()
    ctx.evaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics,
      localizedReason: "验证身份以使用 SafeCode 自动填充"
    ) { [weak self] success, _ in
      DispatchQueue.main.async {
        guard let self = self else { return }
        if !success {
          self.extensionContext.cancelRequest(
            withError: NSError(
              domain: ASExtensionErrorDomain,
              code: ASExtensionError.userCanceled.rawValue
            )
          )
          return
        }
        // 在完整 Xcode Target 中从共享 App Group 加密库解封并回填真实密码
        self.extensionContext.cancelRequest(
          withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.credentialIdentityNotFound.rawValue
          )
        )
      }
    }
  }
}
