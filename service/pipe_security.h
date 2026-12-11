// ancsbridged security helpers: user SID, object names, security descriptors for the pipe,
// the single-instance mutex and the data directory, and the client identity checks.
//
//   pipe   : D:P(A;;GA;;;<user SID>)(A;;GA;;;SY)          protected, no inheritance
//   mutex  : same descriptor as the pipe
//   folder : D:P(A;OICI;FA;;;<user SID>)(A;OICI;FA;;;SY)  protected, inherited by children
//
// No Everyone, no ALL APPLICATION PACKAGES: other users and AppContainer processes cannot open
// any of these objects.
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace bt::svc {

// ---------------------------------------------------------------- owned handle
class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(h) {}
    UniqueHandle(UniqueHandle const&) = delete;
    UniqueHandle& operator=(UniqueHandle const&) = delete;
    UniqueHandle(UniqueHandle&& o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    UniqueHandle& operator=(UniqueHandle&& o) noexcept {
        if (this != &o) {
            reset();
            h_ = o.h_;
            o.h_ = nullptr;
        }
        return *this;
    }
    ~UniqueHandle() { reset(); }
    void reset(HANDLE h = nullptr) {
        if (valid()) CloseHandle(h_);
        h_ = h;
    }
    HANDLE release() {
        HANDLE h = h_;
        h_ = nullptr;
        return h;
    }
    HANDLE get() const { return h_; }
    bool valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }

private:
    HANDLE h_ = nullptr;
};

// ---------------------------------------------------------------- SID value
class Sid {
public:
    bool assign(PSID p) {
        bytes_.clear();
        if (!p || !IsValidSid(p)) return false;
        DWORD n = GetLengthSid(p);
        auto const* b = static_cast<uint8_t const*>(p);
        bytes_.assign(b, b + n);
        return true;
    }
    PSID get() const { return bytes_.empty() ? nullptr : static_cast<PSID>(const_cast<uint8_t*>(bytes_.data())); }
    bool empty() const { return bytes_.empty(); }
    bool equals(PSID other) const { return get() && other && IsValidSid(other) && EqualSid(get(), other); }
    bool equals(Sid const& other) const { return equals(other.get()); }
    std::wstring str() const {
        if (empty()) return {};
        LPWSTR s = nullptr;
        if (!ConvertSidToStringSidW(get(), &s)) return {};
        std::wstring out(s);
        LocalFree(s);
        return out;
    }

private:
    std::vector<uint8_t> bytes_;
};

inline bool token_user(HANDLE token, Sid& out) {
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    if (len == 0) return false;
    std::vector<uint8_t> buf(len);
    if (!GetTokenInformation(token, TokenUser, buf.data(), len, &len)) return false;
    return out.assign(reinterpret_cast<TOKEN_USER const*>(buf.data())->User.Sid);
}

inline bool current_user(Sid& out) {
    HANDLE t = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return false;
    UniqueHandle token(t);
    return token_user(token.get(), out);
}

inline bool local_system(Sid& out) {
    uint8_t buf[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof buf;
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, buf, &n)) return false;
    return out.assign(buf);
}

// ---------------------------------------------------------------- names (ipc_contract.h)
// --instance suffix: 1..16 of [A-Za-z0-9].
inline bool valid_instance_suffix(std::wstring_view s) {
    if (s.empty() || s.size() > 16) return false;
    for (wchar_t c : s)
        if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9'))) return false;
    return true;
}

inline std::wstring pipe_name(std::wstring_view sid, std::wstring_view suffix) {
    std::wstring n = L"\\\\.\\pipe\\ancsbridge-";
    n += sid;
    if (!suffix.empty()) {
        n += L'-';
        n += suffix;
    }
    return n;
}

inline std::wstring mutex_name(std::wstring_view sid, std::wstring_view suffix) {
    std::wstring n = L"Local\\ancsbridge-";
    n += sid;
    if (!suffix.empty()) {
        n += L'-';
        n += suffix;
    }
    return n;
}

// ---------------------------------------------------------------- security descriptors
inline std::wstring pipe_sddl(std::wstring_view sid) {
    std::wstring s = L"D:P(A;;GA;;;";
    s += sid;
    s += L")(A;;GA;;;SY)";
    return s;
}

inline std::wstring dir_sddl(std::wstring_view sid) {
    std::wstring s = L"D:P(A;OICI;FA;;;";
    s += sid;
    s += L")(A;OICI;FA;;;SY)";
    return s;
}

class SecurityAttributes {
public:
    SecurityAttributes() = default;
    SecurityAttributes(SecurityAttributes const&) = delete;
    SecurityAttributes& operator=(SecurityAttributes const&) = delete;
    ~SecurityAttributes() {
        if (sd_) LocalFree(sd_);
    }
    bool init(std::wstring const& sddl) {
        if (sd_) {
            LocalFree(sd_);
            sd_ = nullptr;
        }
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd_, nullptr)) {
            sd_ = nullptr;
            return false;
        }
        sa_.nLength = sizeof sa_;
        sa_.lpSecurityDescriptor = sd_;
        sa_.bInheritHandle = FALSE;
        return true;
    }
    SECURITY_ATTRIBUTES* get() { return sd_ ? &sa_ : nullptr; }
    PSECURITY_DESCRIPTOR descriptor() const { return sd_; }

private:
    PSECURITY_DESCRIPTOR sd_ = nullptr;
    SECURITY_ATTRIBUTES sa_{};
};

// ---------------------------------------------------------------- data directory
// Creates `path` (an absolute path) with the protected user + SYSTEM DACL. Missing parent
// folders are created with default (inherited) security. An existing folder gets the same
// protected DACL applied again, so a folder created by hand is locked down at the next start.
// Reparse points (junctions, symbolic links) and files are refused.
inline bool create_protected_dir(std::wstring const& path, Sid const& user, DWORD& err) {
    err = ERROR_SUCCESS;
    if (path.size() < 4 || user.empty()) {
        err = ERROR_INVALID_PARAMETER;
        return false;
    }
    std::wstring dir = path;
    while (dir.size() > 3 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();

    // Parents of a drive-letter path ("C:\a\b\c" -> "C:\a", "C:\a\b").
    if (dir.size() > 3 && dir[1] == L':' && dir[2] == L'\\') {
        for (size_t pos = dir.find(L'\\', 3); pos != std::wstring::npos; pos = dir.find(L'\\', pos + 1)) {
            std::wstring parent = dir.substr(0, pos);
            if (!CreateDirectoryW(parent.c_str(), nullptr)) {
                DWORD e = GetLastError();
                if (e != ERROR_ALREADY_EXISTS) {
                    err = e;
                    return false;
                }
            }
        }
    }

    SecurityAttributes sa;
    if (!sa.init(dir_sddl(user.str()))) {
        err = GetLastError();
        return false;
    }
    if (CreateDirectoryW(dir.c_str(), sa.get())) return true;
    DWORD e = GetLastError();
    if (e != ERROR_ALREADY_EXISTS) {
        err = e;
        return false;
    }
    DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        err = GetLastError();
        return false;
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        err = ERROR_DIRECTORY;
        return false;
    }
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(sa.descriptor(), &present, &dacl, &defaulted) || !present || !dacl) {
        err = ERROR_INVALID_SECURITY_DESCR;
        return false;
    }
    DWORD r = SetNamedSecurityInfoW(const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                    dacl, nullptr);
    if (r != ERROR_SUCCESS) {
        err = r;
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- identity checks
// Server side. Impersonates the connected client (the client must already have written to the
// pipe), reads the token user and reverts at once. If the thread cannot revert, the process
// terminates rather than continue under the client's identity.
inline bool client_is_user(HANDLE pipe, Sid const& user, DWORD& err) {
    err = ERROR_SUCCESS;
    if (!ImpersonateNamedPipeClient(pipe)) {
        err = GetLastError();
        return false;
    }
    HANDLE t = nullptr;
    BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t);
    DWORD openErr = opened ? ERROR_SUCCESS : GetLastError();
    if (!RevertToSelf()) TerminateProcess(GetCurrentProcess(), 1);
    if (!opened) {
        err = openErr;
        return false;
    }
    UniqueHandle token(t);
    Sid client;
    if (!token_user(token.get(), client)) {
        err = GetLastError();
        return false;
    }
    if (!user.equals(client)) {
        err = ERROR_ACCESS_DENIED;
        return false;
    }
    return true;
}

// Client side: the process that created the pipe must run as `user`.
inline bool server_is_user(HANDLE pipe, Sid const& user) {
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &pid)) return false;
    UniqueHandle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc.valid()) return false;
    HANDLE t = nullptr;
    if (!OpenProcessToken(proc.get(), TOKEN_QUERY, &t)) return false;
    UniqueHandle token(t);
    Sid owner;
    return token_user(token.get(), owner) && user.equals(owner);
}

}  // namespace bt::svc
