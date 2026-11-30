#ifndef RUNNER_WINDOWS_HELLO_KEY_H_
#define RUNNER_WINDOWS_HELLO_KEY_H_

#include <windows.h>

#include <cstdint>
#include <vector>

namespace windows_hello_key {
bool IsAvailable();
bool HasKey();
bool Enroll(HWND owner, std::vector<uint8_t>& key);
bool Unlock(HWND owner, std::vector<uint8_t>* key);
bool Clear();
bool RemoveLegacyKey();
}

#endif
