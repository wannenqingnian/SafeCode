#include "flutter_window.h"

#include <optional>

#include <flutter/standard_method_codec.h>
#include <wtsapi32.h>

#include "flutter/generated_plugin_registrant.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());
  windows_security_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(),
          "com.safecode.safecode/windows_security",
          &flutter::StandardMethodCodec::GetInstance());
  hello_and_autotype_ = std::make_unique<WindowsHelloAndAutoType>(
      GetHandle(), flutter_controller_->engine()->messenger());
  if (WTSRegisterSessionNotification(GetHandle(), NOTIFY_FOR_THIS_SESSION)) {
    session_notification_window_ = GetHandle();
  }

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  if (session_notification_window_) {
    WTSUnRegisterSessionNotification(session_notification_window_);
    session_notification_window_ = nullptr;
  }
  if (hello_and_autotype_) {
    hello_and_autotype_.reset();
  }
  if (windows_security_channel_) {
    windows_security_channel_.reset();
  }
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  if (hello_and_autotype_ &&
      hello_and_autotype_->HandleWindowMessage(message, wparam, lparam)) {
    return 0;
  }
  if (message == WM_WTSSESSION_CHANGE && windows_security_channel_ &&
      (wparam == WTS_SESSION_LOCK || wparam == WTS_SESSION_UNLOCK)) {
    session_locked_ = wparam == WTS_SESSION_LOCK;
    windows_security_channel_->InvokeMethod(
        "sessionChanged", std::make_unique<flutter::EncodableValue>(session_locked_));
  }
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      if (flutter_controller_) flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
