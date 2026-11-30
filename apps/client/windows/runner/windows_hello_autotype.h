#ifndef RUNNER_WINDOWS_HELLO_AUTOTYPE_H_
#define RUNNER_WINDOWS_HELLO_AUTOTYPE_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

class WindowsHelloAndAutoType {
 public:
  WindowsHelloAndAutoType(HWND hwnd, flutter::BinaryMessenger* messenger);
  ~WindowsHelloAndAutoType();

  // Returns true if message was handled (WM_HOTKEY).
  bool HandleWindowMessage(UINT message, WPARAM wparam, LPARAM lparam);

 private:
  void HandleSecurityCall(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  void HandleAutoTypeCall(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  HWND hwnd_ = nullptr;
  HWND last_target_hwnd_ = nullptr;
  DWORD last_target_pid_ = 0;
  int32_t auto_type_request_ = 0;
  std::shared_ptr<std::atomic_bool> auto_type_running_ =
      std::make_shared<std::atomic_bool>(false);
  bool hotkey_registered_ = false;

  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>>
      security_channel_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>>
      autotype_channel_;
};

#endif  // RUNNER_WINDOWS_HELLO_AUTOTYPE_H_
