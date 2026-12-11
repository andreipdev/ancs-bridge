// ancs-bridge: secure file primitives for the queue store and the configuration file.
//
//   * CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320) for journal record framing.
//   * DPAPI (user scope, CRYPTPROTECT_UI_FORBIDDEN) with caller-chosen entropy.
//   * Atomic file replacement: write "<path>.tmp", FlushFileBuffers, ReplaceFileW (or MoveFileExW
//     when the target does not exist yet), with recovery of the documented ReplaceFileW failure
//     where the target is gone and the replacement still has its temporary name.
//   * Private directory creation: protected DACL, this user and SYSTEM, full control, inherited
//     by files and subfolders (SDDL D:P(A;OICI;FA;;;<user SID>)(A;OICI;FA;;;SY)).
//
// No Bluetooth, no networking, no logging of text. Every function reports failure through its
// return value and a Win32 error code; nothing throws.
#pragma once
#include "contracts/bt_types.h"
#include <dpapi.h>
#include <sddl.h>
#include <aclapi.h>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace bt::sio {

// DPAPI entropy. The journal value is fixed. The key file uses its own
// value so that a journal payload can never be accepted as a key file and vice versa.
constexpr std::string_view kJournalEntropy = "ancsbridge";
constexpr std::string_view kKeyEntropy = "ancsbridge-hmac-key";

// ---------------------------------------------------------------- CRC-32
inline uint32_t crc32(uint8_t const* p, size_t n) {
    static const auto table = [] {
        struct T { uint32_t v[256]; } t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            t.v[i] = c;
        }
        return t;
    }();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) c = table.v[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}
inline uint32_t crc32(Bytes const& b) { return crc32(b.data(), b.size()); }

// ---------------------------------------------------------------- wiping
inline void wipe(std::string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size());
    s.clear();
}
inline void wipe(std::wstring& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
}
inline void wipe(Bytes& b) {
    if (!b.empty()) SecureZeroMemory(b.data(), b.size());
    b.clear();
}

// ---------------------------------------------------------------- DPAPI
inline std::optional<Bytes> dpapi_protect(uint8_t const* p, size_t n, std::string_view entropy) {
    if (n > 0x7FFFFFFFu) return std::nullopt;
    DATA_BLOB in{static_cast<DWORD>(n), const_cast<BYTE*>(p)};
    DATA_BLOB ent{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(const_cast<char*>(entropy.data()))};
    DATA_BLOB out{};
    if (!CryptProtectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return std::nullopt;
    Bytes r(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return r;
}
inline std::optional<Bytes> dpapi_protect(std::string_view s, std::string_view entropy) {
    return dpapi_protect(reinterpret_cast<uint8_t const*>(s.data()), s.size(), entropy);
}

// Returns the plaintext; the caller wipes it after use. Wrong entropy, another user's blob or any
// modified byte gives nullopt.
inline std::optional<Bytes> dpapi_unprotect(uint8_t const* p, size_t n, std::string_view entropy) {
    if (n == 0 || n > 0x7FFFFFFFu) return std::nullopt;
    DATA_BLOB in{static_cast<DWORD>(n), const_cast<BYTE*>(p)};
    DATA_BLOB ent{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(const_cast<char*>(entropy.data()))};
    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return std::nullopt;
    Bytes r(out.pbData, out.pbData + out.cbData);
    if (out.cbData) SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return r;
}

// ---------------------------------------------------------------- handles and paths
class FileHandle {
public:
    FileHandle() = default;
    explicit FileHandle(HANDLE h) : h_(h) {}
    FileHandle(FileHandle const&) = delete;
    FileHandle& operator=(FileHandle const&) = delete;
    FileHandle(FileHandle&& o) noexcept : h_(o.h_) { o.h_ = INVALID_HANDLE_VALUE; }
    FileHandle& operator=(FileHandle&& o) noexcept {
        if (this != &o) { reset(); h_ = o.h_; o.h_ = INVALID_HANDLE_VALUE; }
        return *this;
    }
    ~FileHandle() { reset(); }
    void reset(HANDLE h = INVALID_HANDLE_VALUE) {
        if (valid()) CloseHandle(h_);
        h_ = h;
    }
    bool valid() const { return h_ != INVALID_HANDLE_VALUE && h_ != nullptr; }
    HANDLE get() const { return h_; }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

inline std::wstring join_path(std::wstring const& dir, std::wstring_view name) {
    std::wstring p = dir;
    if (!p.empty() && p.back() != L'\\' && p.back() != L'/') p += L'\\';
    p.append(name);
    return p;
}

inline bool file_exists(std::wstring const& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool write_all(HANDLE h, uint8_t const* p, size_t n) {
    while (n > 0) {
        DWORD chunk = n > 0x40000000u ? 0x40000000u : static_cast<DWORD>(n);
        DWORD done = 0;
        if (!WriteFile(h, p, chunk, &done, nullptr) || done == 0) return false;
        p += done;
        n -= done;
    }
    return true;
}

inline bool read_all(HANDLE h, uint64_t size, Bytes& out) {
    out.assign(static_cast<size_t>(size), 0);
    size_t got = 0;
    while (got < out.size()) {
        size_t left = out.size() - got;
        DWORD chunk = left > 0x40000000u ? 0x40000000u : static_cast<DWORD>(left);
        DWORD done = 0;
        if (!ReadFile(h, out.data() + got, chunk, &done, nullptr)) return false;
        if (done == 0) break;
        got += done;
    }
    out.resize(got);
    return true;
}

// Reads a whole file. Returns false with err = ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND when it
// does not exist, ERROR_FILE_TOO_LARGE when it is larger than maxBytes.
inline bool read_file(std::wstring const& path, Bytes& out, uint64_t maxBytes, DWORD& err) {
    err = 0;
    FileHandle h(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) { err = GetLastError(); return false; }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h.get(), &sz)) { err = GetLastError(); return false; }
    if (static_cast<uint64_t>(sz.QuadPart) > maxBytes) { err = ERROR_FILE_TOO_LARGE; return false; }
    if (!read_all(h.get(), static_cast<uint64_t>(sz.QuadPart), out)) { err = GetLastError(); return false; }
    return true;
}

// Writes data to "<path>.tmp", flushes it, then swaps it in. Readers see either the old or the new
// file, never a mix. On failure the temporary file is removed and the old file is left in place.
inline bool atomic_write_file(std::wstring const& path, uint8_t const* data, size_t n, DWORD& err) {
    err = 0;
    std::wstring tmp = path + L".tmp";
    {
        FileHandle h(CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!h.valid()) { err = GetLastError(); return false; }
        if (!write_all(h.get(), data, n) || !FlushFileBuffers(h.get())) {
            err = GetLastError();
            h.reset();
            DeleteFileW(tmp.c_str());
            return false;
        }
    }
    BOOL ok;
    if (file_exists(path)) {
        ok = ReplaceFileW(path.c_str(), tmp.c_str(), nullptr, REPLACEFILE_IGNORE_MERGE_ERRORS, nullptr, nullptr);
        if (!ok) {
            err = GetLastError();
            // ERROR_UNABLE_TO_MOVE_REPLACEMENT without a backup name: the target is gone and the
            // (complete, flushed) replacement still has its temporary name. Finish the move.
            if (!file_exists(path) && file_exists(tmp))
                ok = MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        }
    } else {
        ok = MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (!ok) err = GetLastError();
    }
    if (!ok) {
        if (err == 0) err = GetLastError();
        // Keep the temporary file when it is now the only complete copy (target missing); the
        // journal open path recovers it. Otherwise it is garbage.
        if (file_exists(path)) DeleteFileW(tmp.c_str());
        return false;
    }
    err = 0;
    return true;
}
inline bool atomic_write_file(std::wstring const& path, std::string_view data, DWORD& err) {
    return atomic_write_file(path, reinterpret_cast<uint8_t const*>(data.data()), data.size(), err);
}

// ---------------------------------------------------------------- private directory
inline std::optional<std::wstring> current_user_sid() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return std::nullopt;
    FileHandle guard(tok);
    DWORD need = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &need);
    if (need == 0) return std::nullopt;
    std::vector<uint8_t> buf(need);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), need, &need)) return std::nullopt;
    auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(tu->User.Sid, &s)) return std::nullopt;
    std::wstring r(s);
    LocalFree(s);
    return r;
}

inline std::wstring private_dir_sddl(std::wstring const& userSid) {
    return L"D:P(A;OICI;FA;;;" + userSid + L")(A;OICI;FA;;;SY)";
}

// Creates dir (and missing parents, which get default inheritance). The final directory gets the
// protected private DACL. An existing directory is accepted as it is (its DACL is not changed).
inline bool ensure_private_dir(std::wstring const& dir, DWORD& err) {
    err = 0;
    if (dir.empty()) { err = ERROR_INVALID_PARAMETER; return false; }
    DWORD a = GetFileAttributesW(dir.c_str());
    if (a != INVALID_FILE_ATTRIBUTES) {
        if (a & FILE_ATTRIBUTE_DIRECTORY) return true;
        err = ERROR_DIRECTORY;
        return false;
    }
    std::error_code ec;
    std::wstring d = dir;
    while (d.size() > 3 && (d.back() == L'\\' || d.back() == L'/')) d.pop_back();
    std::filesystem::path p(d);
    auto parent = p.parent_path();
    if (!parent.empty() && parent != p && !std::filesystem::exists(parent, ec)) {
        std::filesystem::create_directories(parent, ec);
        if (ec) { err = static_cast<DWORD>(ec.value()); return false; }
    }
    auto sid = current_user_sid();
    if (!sid) { err = GetLastError() ? GetLastError() : ERROR_INVALID_SID; return false; }
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(private_dir_sddl(*sid).c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        err = GetLastError();
        return false;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    BOOL ok = CreateDirectoryW(p.c_str(), &sa);
    DWORD e = ok ? 0 : GetLastError();
    LocalFree(sd);
    if (!ok && e != ERROR_ALREADY_EXISTS) { err = e; return false; }
    return true;
}

// The DACL of a file system object as SDDL ("D:P(...)(...)"), or empty on failure. For tests and
// diagnostics.
inline std::wstring dacl_sddl(std::wstring const& path) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
                              &sd) != ERROR_SUCCESS)
        return {};
    LPWSTR s = nullptr;
    std::wstring r;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, nullptr)) {
        r = s;
        LocalFree(s);
    }
    LocalFree(sd);
    return r;
}

}  // namespace bt::sio
