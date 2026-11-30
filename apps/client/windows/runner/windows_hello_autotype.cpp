#include "windows_hello_autotype.h"

#include <dpapi.h>
#include <flutter/standard_method_codec.h>
#include <roapi.h>
#include <shlobj.h>
#include <userconsentverifierinterop.h>
#include <windows.foundation.h>
#include <windows.security.credentials.ui.h>
#include <wrl.h>
#include <wrl/wrappers/corewrappers.h>

#include <filesystem>
#include <fstream>
#include <thread>
#include <variant>
#include <vector>

namespace {

constexpr int kAutoTypeHotkeyId = 0x5C01;
constexpr const char* kDpapiEntropy = "SafeCode.WindowsHello.UserKey.v1";

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;
using Microsoft::WRL::Wrappers::HString;
using Microsoft::WRL::Wrappers::HStringReference;
using ABI::Windows::Foundation::AsyncStatus;
using ABI::Windows::Foundation::IAsyncOperation;
using ABI::Windows::Foundation::IAsyncOperationCompletedHandler;
using ABI::Windows::Security::Credentials::UI::IUserConsentVerifierStatics;
using ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult;
using ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_Verified;
using ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability;
using ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability_Available;

std::wstring Utf8ToWide(const std::string& str) {
  if (str.empty()) return {};
  int len = MultiByteToWideChar(CP_UTF8, 0, str.data(),
                                static_cast<int>(str.size()), nullptr, 0);
  std::wstring out(len, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()),
                      out.data(), len);
  return out;
}

std::string WideToUtf8(const std::wstring& str) {
  if (str.empty()) return {};
  int len = WideCharToMultiByte(CP_UTF8, 0, str.data(),
                                static_cast<int>(str.size()), nullptr, 0,
                                nullptr, nullptr);
  std::string out(len, '\0');
  WideCharToMultiByte(CP_UTF8, 0, str.data(), static_cast<int>(str.size()),
                      out.data(), len, nullptr, nullptr);
  return out;
}

std::filesystem::path GetKeyFilePath() {
  PWSTR raw_path = nullptr;
  std::filesystem::path base;
  if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw_path)) &&
      raw_path != nullptr) {
    base = std::filesystem::path(raw_path) / L"SafeCode";
    CoTaskMemFree(raw_path);
  } else {
    base = std::filesystem::temp_directory_path() / L"SafeCode";
  }
  std::error_code ec;
  std::filesystem::create_directories(base, ec);
  return base / L"windows_hello_key.dpapi";
}

bool ProtectAndStoreKey(const std::vector<uint8_t>& plain_key) {
  DATA_BLOB in_blob{};
  in_blob.pbData = const_cast<BYTE*>(plain_key.data());
  in_blob.cbData = static_cast<DWORD>(plain_key.size());

  DATA_BLOB entropy{};
  entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kDpapiEntropy));
  entropy.cbData = static_cast<DWORD>(strlen(kDpapiEntropy));

  DATA_BLOB out_blob{};
  if (!CryptProtectData(&in_blob, L"SafeCodeMasterKey", &entropy, nullptr,
                        nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
    return false;
  }
  auto path = GetKeyFilePath();
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  bool ok = false;
  if (ofs) {
    ofs.write(reinterpret_cast<const char*>(out_blob.pbData), out_blob.cbData);
    ok = ofs.good();
  }
  SecureZeroMemory(out_blob.pbData, out_blob.cbData);
  LocalFree(out_blob.pbData);
  return ok;
}

bool LoadAndUnprotectKey(std::vector<uint8_t>* out_key) {
  auto path = GetKeyFilePath();
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return false;
  std::vector<uint8_t> cipher((std::istreambuf_iterator<char>(ifs)),
                              std::istreambuf_iterator<char>());
  if (cipher.empty()) return false;

  DATA_BLOB in_blob{};
  in_blob.pbData = cipher.data();
  in_blob.cbData = static_cast<DWORD>(cipher.size());

  DATA_BLOB entropy{};
  entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kDpapiEntropy));
  entropy.cbData = static_cast<DWORD>(strlen(kDpapiEntropy));

  DATA_BLOB out_blob{};
  if (!CryptUnprotectData(&in_blob, nullptr, &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
    return false;
  }
  out_key->assign(out_blob.pbData, out_blob.pbData + out_blob.cbData);
  SecureZeroMemory(out_blob.pbData, out_blob.cbData);
  LocalFree(out_blob.pbData);
  return true;
}

void DeleteStoredKey() {
  auto path = GetKeyFilePath();
  std::error_code ec;
  if (std::filesystem::exists(path, ec)) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (ofs) {
      char zeros[64] = {0};
      ofs.write(zeros, sizeof(zeros));
      ofs.flush();
    }
    std::filesystem::remove(path, ec);
  }
}

bool CheckWindowsHelloAvailableSync() {
  RoInitialize(RO_INIT_MULTITHREADED);
  ComPtr<IUserConsentVerifierStatics> statics;
  HRESULT hr = RoGetActivationFactory(
      HStringReference(
          RuntimeClass_Windows_Security_Credentials_UI_UserConsentVerifier)
          .Get(),
      IID_PPV_ARGS(&statics));
  if (FAILED(hr) || !statics) return false;

  ComPtr<IAsyncOperation<UserConsentVerifierAvailability>> op;
  hr = statics->CheckAvailabilityAsync(&op);
  if (FAILED(hr) || !op) return false;

  HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (!evt) return false;
  auto handler = Callback<IAsyncOperationCompletedHandler<
      UserConsentVerifierAvailability>>(
      [evt](IAsyncOperation<UserConsentVerifierAvailability>*, AsyncStatus) {
        SetEvent(evt);
        return S_OK;
      });
  op->put_Completed(handler.Get());
  WaitForSingleObject(evt, 5000);
  CloseHandle(evt);

  UserConsentVerifierAvailability avail{};
  if (FAILED(op->GetResults(&avail))) return false;
  return avail == UserConsentVerifierAvailability_Available;
}

bool RequestWindowsHelloVerificationSync(HWND hwnd, const std::wstring& prompt) {
  RoInitialize(RO_INIT_MULTITHREADED);
  ComPtr<IUserConsentVerifierInterop> interop;
  HRESULT hr = RoGetActivationFactory(
      HStringReference(
          RuntimeClass_Windows_Security_Credentials_UI_UserConsentVerifier)
          .Get(),
      IID_PPV_ARGS(&interop));
  if (FAILED(hr) || !interop) return false;

  HString msg;
  msg.Set(prompt.c_str());
  ComPtr<IAsyncOperation<UserConsentVerificationResult>> op;
  hr = interop->RequestVerificationForWindowAsync(hwnd, msg.Get(),
                                                  IID_PPV_ARGS(&op));
  if (FAILED(hr) || !op) return false;

  HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (!evt) return false;
  auto handler = Callback<IAsyncOperationCompletedHandler<
      UserConsentVerificationResult>>(
      [evt](IAsyncOperation<UserConsentVerificationResult>*, AsyncStatus) {
        SetEvent(evt);
        return S_OK;
      });
  op->put_Completed(handler.Get());
  WaitForSingleObject(evt, 60000);
  CloseHandle(evt);

  UserConsentVerificationResult res{};
  if (FAILED(op->GetResults(&res))) return false;
  return res == UserConsentVerificationResult_Verified;
}

bool SendVirtualKey(WORD vk) {
  INPUT inputs[2]{};
  inputs[0].type = INPUT_KEYBOARD;
  inputs[0].ki.wVk = vk;
  inputs[1].type = INPUT_KEYBOARD;
  inputs[1].ki.wVk = vk;
  inputs[1].ki.dwFlags = KEYEVENTF_KEYUP;
  return SendInput(2, inputs, sizeof(INPUT)) == 2;
}

bool IsAutoTypeTarget(HWND window, DWORD pid) {
  DWORD current_pid = 0;
  GetWindowThreadProcessId(window, &current_pid);
  return current_pid == pid && pid != 0 && GetForegroundWindow() == window;
}

bool SendUnicodeString(HWND window, DWORD pid, const std::wstring& text) {
  for (wchar_t ch : text) {
    if (!IsAutoTypeTarget(window, pid)) return false;
    INPUT inputs[2]{};
    inputs[0].type = INPUT_KEYBOARD;
    inputs[0].ki.wScan = static_cast<WORD>(ch);
    inputs[0].ki.dwFlags = KEYEVENTF_UNICODE;
    inputs[1].type = INPUT_KEYBOARD;
    inputs[1].ki.wScan = static_cast<WORD>(ch);
    inputs[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
    if (SendInput(2, inputs, sizeof(INPUT)) != 2) return false;
    Sleep(4);
  }
  return true;
}

using AutoTypeToken = std::variant<std::wstring, WORD, DWORD>;

bool ExecuteAutoTypeTokens(HWND target, DWORD pid,
                           const std::vector<AutoTypeToken>& tokens) {
  for (const auto& token : tokens) {
    if (!IsAutoTypeTarget(target, pid)) return false;
    if (const auto* key = std::get_if<WORD>(&token)) {
      if (!SendVirtualKey(*key)) return false;
      Sleep(20);
    } else if (const auto* delay = std::get_if<DWORD>(&token)) {
      Sleep(*delay);
    } else if (!SendUnicodeString(target, pid, std::get<std::wstring>(token))) {
      return false;
    }
  }
  return true;
}

}  // namespace

WindowsHelloAndAutoType::WindowsHelloAndAutoType(
    HWND hwnd, flutter::BinaryMessenger* messenger)
    : hwnd_(hwnd) {
  security_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          messenger, "com.safecode.safecode/security",
          &flutter::StandardMethodCodec::GetInstance());
  security_channel_->SetMethodCallHandler(
      [this](const auto& call, auto result) {
        HandleSecurityCall(call, std::move(result));
      });

  autotype_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          messenger, "com.safecode.safecode/autotype",
          &flutter::StandardMethodCodec::GetInstance());
  autotype_channel_->SetMethodCallHandler(
      [this](const auto& call, auto result) {
        HandleAutoTypeCall(call, std::move(result));
      });

  // Register global Auto-Type hotkey: Ctrl + Shift + A
  if (RegisterHotKey(hwnd_, kAutoTypeHotkeyId,
                     MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT, 'A')) {
    hotkey_registered_ = true;
  }
}

WindowsHelloAndAutoType::~WindowsHelloAndAutoType() {
  if (hotkey_registered_ && hwnd_) {
    UnregisterHotKey(hwnd_, kAutoTypeHotkeyId);
  }
}

bool WindowsHelloAndAutoType::HandleWindowMessage(UINT message, WPARAM wparam,
                                                  LPARAM lparam) {
  if (message == WM_HOTKEY && wparam == kAutoTypeHotkeyId && autotype_channel_) {
    if (auto_type_running_->load()) return true;
    HWND fg = GetForegroundWindow();
    DWORD pid = 0;
    if (!fg || fg == hwnd_ || !GetWindowThreadProcessId(fg, &pid) ||
        pid == GetCurrentProcessId()) return true;
    last_target_hwnd_ = fg;
    last_target_pid_ = pid;
    auto_type_request_ = auto_type_request_ == INT32_MAX ? 1 : auto_type_request_ + 1;
    wchar_t title_buf[512] = {0};
    GetWindowTextW(fg, title_buf, 511);
    std::wstring proc_name;
    {
      HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
      if (proc) {
        wchar_t path_buf[MAX_PATH] = {0};
        DWORD size = MAX_PATH;
        if (QueryFullProcessImageNameW(proc, 0, path_buf, &size)) {
          proc_name = std::filesystem::path(path_buf).filename().wstring();
        }
        CloseHandle(proc);
      }
    }
    ShowWindow(hwnd_, SW_RESTORE);
    SetForegroundWindow(hwnd_);

    flutter::EncodableMap args;
    args[flutter::EncodableValue("requestId")] = flutter::EncodableValue(auto_type_request_);
    args[flutter::EncodableValue("windowTitle")] =
        flutter::EncodableValue(WideToUtf8(title_buf));
    args[flutter::EncodableValue("processName")] =
        flutter::EncodableValue(WideToUtf8(proc_name));
    autotype_channel_->InvokeMethod(
        "onHotkeyTriggered", std::make_unique<flutter::EncodableValue>(args));
    return true;
  }
  return false;
}

void WindowsHelloAndAutoType::HandleSecurityCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const auto& method = call.method_name();
  if (method == "isBiometricAvailable") {
    std::thread([res = std::move(result)]() mutable {
      res->Success(flutter::EncodableValue(CheckWindowsHelloAvailableSync()));
    }).detach();
    return;
  }
  if (method == "isBiometricEnrolled") {
    std::error_code ec;
    auto path = GetKeyFilePath();
    bool exists = std::filesystem::exists(path, ec) &&
                  std::filesystem::file_size(path, ec) > 0;
    result->Success(flutter::EncodableValue(exists));
    return;
  }
  if (method == "enrollBiometric") {
    const auto* args = std::get_if<flutter::EncodableMap>(call.arguments());
    if (!args) {
      result->Error("BAD_ARGS", "Missing userKey");
      return;
    }
    auto it = args->find(flutter::EncodableValue("userKey"));
    if (it == args->end() ||
        !std::holds_alternative<std::vector<uint8_t>>(it->second)) {
      result->Error("BAD_ARGS", "Invalid userKey");
      return;
    }
    auto key_bytes = std::get<std::vector<uint8_t>>(it->second);
    HWND hwnd = hwnd_;
    std::thread([hwnd, key = std::move(key_bytes), res = std::move(result)]() mutable {
      bool verified = RequestWindowsHelloVerificationSync(
          hwnd, L"Verify Windows Hello to enable SafeCode quick unlock");
      bool stored = verified && ProtectAndStoreKey(key);
      if (!key.empty()) SecureZeroMemory(key.data(), key.size());
      if (stored) {
        res->Success(flutter::EncodableValue(true));
      } else {
        res->Error("WIN_HELLO_ENROLL_FAIL", "Windows Hello verification failed or cancelled");
      }
    }).detach();
    return;
  }
  if (method == "unlockWithBiometric") {
    HWND hwnd = hwnd_;
    std::thread([hwnd, res = std::move(result)]() mutable {
      bool verified = RequestWindowsHelloVerificationSync(
          hwnd, L"Verify Windows Hello to unlock SafeCode vault");
      if (!verified) {
        res->Error("WIN_HELLO_CANCELLED", "Windows Hello verification cancelled");
        return;
      }
      std::vector<uint8_t> plain_key;
      if (!LoadAndUnprotectKey(&plain_key) || plain_key.size() != 32) {
        res->Error("WIN_HELLO_KEY_FAIL", "Failed to unprotect local Windows Hello key");
        return;
      }
      res->Success(flutter::EncodableValue(plain_key));
      SecureZeroMemory(plain_key.data(), plain_key.size());
    }).detach();
    return;
  }
  if (method == "clearBiometric") {
    DeleteStoredKey();
    result->Success(flutter::EncodableValue(true));
    return;
  }
  result->NotImplemented();
}

void WindowsHelloAndAutoType::HandleAutoTypeCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const auto& method = call.method_name();
  if (method == "isSupported") {
    result->Success(flutter::EncodableValue(hotkey_registered_));
    return;
  }
  if (method == "performAutoType") {
    const auto* args = std::get_if<flutter::EncodableMap>(call.arguments());
    if (!args) {
      result->Error("BAD_ARGS", "Missing tokens");
      return;
    }
    auto it = args->find(flutter::EncodableValue("tokens"));
    if (it == args->end() ||
        !std::holds_alternative<flutter::EncodableList>(it->second)) {
      result->Error("BAD_ARGS", "Invalid tokens");
      return;
    }
    const auto request = args->find(flutter::EncodableValue("requestId"));
    const auto* id = request == args->end() ? nullptr : std::get_if<int32_t>(&request->second);
    if (!id || *id != auto_type_request_ || !last_target_hwnd_ || auto_type_running_->load()) {
      result->Success(flutter::EncodableValue(false));
      return;
    }
    std::vector<AutoTypeToken> tokens;
    for (const auto& item : std::get<flutter::EncodableList>(it->second)) {
      const auto* token = std::get_if<flutter::EncodableMap>(&item);
      if (token && token->size() == 1) {
        const auto& [field, value] = *token->begin();
        const auto* kind = std::get_if<std::string>(&field);
        const auto* text = std::get_if<std::string>(&value);
        const auto* delay = std::get_if<int32_t>(&value);
        if (kind && *kind == "text" && text) {
          tokens.emplace_back(Utf8ToWide(*text));
          continue;
        }
        if (kind && *kind == "key" && text && (*text == "TAB" || *text == "ENTER")) {
          tokens.emplace_back(static_cast<WORD>(*text == "TAB" ? VK_TAB : VK_RETURN));
          continue;
        }
        if (kind && *kind == "delay" && delay && *delay >= 0 && *delay <= 5000) {
          tokens.emplace_back(static_cast<DWORD>(*delay));
          continue;
        }
      }
      result->Error("BAD_ARGS", "Invalid Auto-Type token");
      return;
    }
    HWND target = last_target_hwnd_;
    const DWORD pid = last_target_pid_;
    last_target_hwnd_ = nullptr;
    const HWND foreground = GetForegroundWindow();
    DWORD current_pid = 0;
    if (tokens.empty() || (foreground != hwnd_ && foreground != target) ||
        !GetWindowThreadProcessId(target, &current_pid) || current_pid != pid ||
        (foreground != target && !SetForegroundWindow(target))) {
      result->Success(flutter::EncodableValue(false));
      return;
    }
    auto_type_running_->store(true);
    std::thread([target, pid, running = auto_type_running_, tokens = std::move(tokens), res = std::move(result)]() mutable {
      Sleep(100);
      const bool completed = ExecuteAutoTypeTokens(target, pid, tokens);
      running->store(false);
      res->Success(flutter::EncodableValue(completed));
    }).detach();
    return;
  }
  result->NotImplemented();
}
