#include "windows_hello_key.h"

#include <bcrypt.h>
#include <dpapi.h>
#include <shlobj.h>
#include <webauthn.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>

namespace windows_hello_key {
namespace {
constexpr wchar_t kRpId[] = L"safecode.invalid";
constexpr size_t kSecretLength = 32;
constexpr size_t kMaxCredentialId = 1024;
constexpr size_t kMaxRecord = 16 * 1024;
using Secret = std::array<BYTE, kSecretLength>;
std::mutex record_lock;
uint64_t record_generation = 0;

struct Record {
  Secret salt{};
  std::vector<BYTE> credential_id;
  std::vector<BYTE> sealed;
};

std::filesystem::path KeyPath(bool legacy = false) {
  PWSTR raw = nullptr;
  if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)) || !raw) {
    return {};
  }
  std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> local(raw, CoTaskMemFree);
  return std::filesystem::path(local.get()) / L"SafeCode" /
      (legacy ? L"windows_hello_key.dpapi" : L"windows_hello_key.v2");
}

bool RemoveFile(const std::filesystem::path& path) {
  if (path.empty()) return false;
  return DeleteFileW(path.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND ||
      GetLastError() == ERROR_PATH_NOT_FOUND;
}

bool Generate(Secret* bytes) {
  return BCryptGenRandom(nullptr, bytes->data(), static_cast<ULONG>(bytes->size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

std::string Hex(const Secret& bytes) {
  constexpr char alphabet[] = "0123456789abcdef";
  std::string hex;
  for (const BYTE byte : bytes) {
    hex += alphabet[byte >> 4];
    hex += alphabet[byte & 15];
  }
  return hex;
}

std::string ClientData(const char* type) {
  Secret challenge{};
  if (!Generate(&challenge)) return {};
  return std::string("{\"type\":\"") + type + "\",\"challenge\":\"" + Hex(challenge) +
      "\",\"origin\":\"https://safecode.invalid\",\"crossOrigin\":false}";
}

WEBAUTHN_CLIENT_DATA WebAuthnClientData(std::string& json) {
  return {WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, static_cast<DWORD>(json.size()),
          reinterpret_cast<PBYTE>(json.data()), WEBAUTHN_HASH_ALGORITHM_SHA_256};
}

bool ReadRecord(Record* record) {
  const auto path = KeyPath();
  if (path.empty()) return false;
  std::ifstream stream(path, std::ios::binary | std::ios::ate);
  const auto size = stream.tellg();
  if (size <= static_cast<std::streamoff>(kSecretLength + 2) ||
      size > static_cast<std::streamoff>(kMaxRecord)) return false;
  std::vector<BYTE> bytes(static_cast<size_t>(size));
  stream.seekg(0);
  if (!stream.read(reinterpret_cast<char*>(bytes.data()), size)) return false;
  const size_t id_size = (static_cast<size_t>(bytes[0]) << 8) | bytes[1];
  const size_t id_start = kSecretLength + 2;
  if (id_size == 0 || id_size > kMaxCredentialId || id_start + id_size >= bytes.size()) {
    return false;
  }
  const auto id_end = bytes.begin() + id_start + id_size;
  std::copy_n(bytes.begin() + 2, kSecretLength, record->salt.begin());
  record->credential_id.assign(bytes.begin() + id_start, id_end);
  record->sealed.assign(id_end, bytes.end());
  return true;
}

bool WriteRecord(const Record& record) {
  const auto path = KeyPath();
  if (path.empty()) return false;
  std::error_code error;
  std::filesystem::create_directories(path.parent_path(), error);
  if (error) return false;
  const auto length = record.credential_id.size();
  std::vector<BYTE> bytes{static_cast<BYTE>(length >> 8), static_cast<BYTE>(length & 255)};
  bytes.insert(bytes.end(), record.salt.begin(), record.salt.end());
  bytes.insert(bytes.end(), record.credential_id.begin(), record.credential_id.end());
  bytes.insert(bytes.end(), record.sealed.begin(), record.sealed.end());
  const auto id = Hex(record.salt);
  const auto temporary = path.parent_path() / (std::string("hello-") + id + ".tmp");
  HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return false;
  DWORD written = 0;
  const auto size = static_cast<DWORD>(bytes.size());
  const bool wrote = WriteFile(file, bytes.data(), size, &written, nullptr) && written == size &&
      FlushFileBuffers(file);
  CloseHandle(file);
  if (wrote && MoveFileExW(temporary.c_str(), path.c_str(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
  DeleteFileW(temporary.c_str());
  return false;
}

void DeleteCredential(const Record& record) {
  if (WebAuthNGetApiVersionNumber() >= WEBAUTHN_API_VERSION_4 && !record.credential_id.empty()) {
    WebAuthNDeletePlatformCredential(static_cast<DWORD>(record.credential_id.size()),
                                       record.credential_id.data());
  }
}

bool CreateCredential(HWND owner, Record* record) {
  Secret user{};
  auto json = ClientData("webauthn.create");
  if (json.empty() || !Generate(&user) || !Generate(&record->salt)) return false;
  WEBAUTHN_RP_ENTITY_INFORMATION rp{WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
                                   kRpId, L"SafeCode 本机保险库", nullptr};
  WEBAUTHN_USER_ENTITY_INFORMATION user_info{
      WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION, static_cast<DWORD>(user.size()),
      user.data(), L"SafeCode", nullptr, L"SafeCode 本机保险库"};
  WEBAUTHN_COSE_CREDENTIAL_PARAMETER param{WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
      WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256};
  WEBAUTHN_COSE_CREDENTIAL_PARAMETERS params{1, &param};
  auto client = WebAuthnClientData(json);
  WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS options{};
  options.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6;
  options.dwTimeoutMilliseconds = 60000;
  options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
  options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
  options.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE;
  options.bEnablePrf = TRUE;
  PWEBAUTHN_CREDENTIAL_ATTESTATION result = nullptr;
  const HRESULT status = WebAuthNAuthenticatorMakeCredential(owner, &rp, &user_info,
      &params, &client, &options, &result);
  std::unique_ptr<WEBAUTHN_CREDENTIAL_ATTESTATION,
                  decltype(&WebAuthNFreeCredentialAttestation)> attestation(result, WebAuthNFreeCredentialAttestation);
  if (FAILED(status) || !attestation || !attestation->pbCredentialId ||
      attestation->cbCredentialId == 0 || attestation->cbCredentialId > kMaxCredentialId) return false;
  record->credential_id.assign(attestation->pbCredentialId,
      attestation->pbCredentialId + attestation->cbCredentialId);
  return true;
}

bool ReadPrf(HWND owner, Record& record, Secret* secret) {
  auto json = ClientData("webauthn.get");
  if (!IsWindow(owner) || json.empty()) return false;
  auto client = WebAuthnClientData(json);
  WEBAUTHN_CREDENTIAL credential{WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
      static_cast<DWORD>(record.credential_id.size()), record.credential_id.data(),
      WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY};
  WEBAUTHN_HMAC_SECRET_SALT salt{static_cast<DWORD>(record.salt.size()),
      record.salt.data(), 0, nullptr};
  WEBAUTHN_HMAC_SECRET_SALT_VALUES salts{&salt, 0, nullptr};
  WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options{};
  options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6;
  options.dwTimeoutMilliseconds = 60000;
  options.CredentialList = {1, &credential};
  options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
  options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
  options.pHmacSecretSaltValues = &salts;
  PWEBAUTHN_ASSERTION result = nullptr;
  const auto status = WebAuthNAuthenticatorGetAssertion(owner, kRpId, &client, &options, &result);
  std::unique_ptr<WEBAUTHN_ASSERTION, decltype(&WebAuthNFreeAssertion)> assertion(result, WebAuthNFreeAssertion);
  if (FAILED(status) || !assertion || assertion->dwVersion < WEBAUTHN_ASSERTION_VERSION_3 ||
      !assertion->pbAuthenticatorData || assertion->cbAuthenticatorData < 37 ||
      (assertion->pbAuthenticatorData[32] & 0x05) != 0x05 ||
      assertion->Credential.cbId != credential.cbId || !assertion->Credential.pbId ||
      !std::equal(record.credential_id.begin(), record.credential_id.end(), assertion->Credential.pbId) ||
      !assertion->pHmacSecret || !assertion->pHmacSecret->pbFirst ||
      assertion->pHmacSecret->cbFirst != secret->size()) return false;
  std::copy_n(assertion->pHmacSecret->pbFirst, secret->size(), secret->begin());
  SecureZeroMemory(assertion->pHmacSecret->pbFirst, secret->size());
  return true;
}
}  // namespace

bool RemoveLegacyKey() {
  std::error_code error;
  const auto temporary = std::filesystem::temp_directory_path(error);
  const bool local_removed = RemoveFile(KeyPath(true));
  const bool temp_removed = error || RemoveFile(temporary / L"SafeCode" / L"windows_hello_key.dpapi");
  return local_removed && temp_removed;
}

bool IsAvailable() {
  BOOL available = FALSE;
  return RemoveLegacyKey() && WebAuthNGetApiVersionNumber() >= WEBAUTHN_API_VERSION_6 &&
      SUCCEEDED(WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&available)) && available;
}

bool HasKey() {
  Record record;
  return RemoveLegacyKey() && ReadRecord(&record);
}

bool Enroll(HWND owner, std::vector<uint8_t>& key) {
  if (key.size() != kSecretLength || !IsWindow(owner) || !IsAvailable()) return false;
  uint64_t generation;
  {
    const std::lock_guard lock(record_lock);
    generation = record_generation;
  }
  Record record;
  if (!CreateCredential(owner, &record)) return false;
  Secret prf{};
  if (!ReadPrf(owner, record, &prf)) {
    DeleteCredential(record);
    return false;
  }
  DATA_BLOB input{static_cast<DWORD>(key.size()), key.data()};
  DATA_BLOB entropy{static_cast<DWORD>(prf.size()), prf.data()};
  DATA_BLOB sealed{};
  const BOOL protected_key = CryptProtectData(&input, L"SafeCode Windows Hello v2", &entropy,
      nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &sealed);
  SecureZeroMemory(prf.data(), prf.size());
  if (protected_key) {
    record.sealed.assign(sealed.pbData, sealed.pbData + sealed.cbData);
    LocalFree(sealed.pbData);
  }
  Record old;
  bool wrote = false;
  {
    const std::lock_guard lock(record_lock);
    if (protected_key && record_generation == generation) {
      ReadRecord(&old);
      wrote = WriteRecord(record);
      if (wrote) ++record_generation;
    }
  }
  if (!wrote) {
    DeleteCredential(record);
    return false;
  }
  DeleteCredential(old);
  return true;
}

bool Unlock(HWND owner, std::vector<uint8_t>* key) {
  if (!RemoveLegacyKey()) return false;
  Record record;
  uint64_t generation;
  {
    const std::lock_guard lock(record_lock);
    if (!ReadRecord(&record)) return false;
    generation = record_generation;
  }
  Secret prf{};
  if (!ReadPrf(owner, record, &prf)) return false;
  const std::lock_guard lock(record_lock);
  if (record_generation != generation) {
    SecureZeroMemory(prf.data(), prf.size());
    return false;
  }
  DATA_BLOB input{static_cast<DWORD>(record.sealed.size()), record.sealed.data()};
  DATA_BLOB entropy{static_cast<DWORD>(prf.size()), prf.data()};
  DATA_BLOB plaintext{};
  const BOOL decrypted = CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr,
      CRYPTPROTECT_UI_FORBIDDEN, &plaintext);
  SecureZeroMemory(prf.data(), prf.size());
  if (!decrypted) return false;
  const bool valid = plaintext.cbData == kSecretLength;
  if (valid) key->assign(plaintext.pbData, plaintext.pbData + plaintext.cbData);
  SecureZeroMemory(plaintext.pbData, plaintext.cbData);
  LocalFree(plaintext.pbData);
  return valid;
}

bool Clear() {
  Record record;
  {
    const std::lock_guard lock(record_lock);
    ++record_generation;
    ReadRecord(&record);
    if (!RemoveFile(KeyPath())) return false;
  }
  DeleteCredential(record);
  return RemoveLegacyKey();
}
}  // namespace windows_hello_key
