// ancsbridged content-free logger. Implements exactly bt::ILog.
//
// service.log  one line per event:  <UTC time>,<event code>,<a>,<b>,<c>\r\n
//              e.g. "2026-12-11T15:00:02.123Z,40,8,0,0". Only integers can be passed in, so text
//              (titles, messages, app names, bundle ids, device names, addresses) cannot reach
//              this file by construction: ILog::event takes an enum and three int64_t, and no
//              string type converts implicitly to either (checked by static_assert in the tests).
//              Size cap 1 MB; when the next line would exceed it, service.log becomes
//              service.log.1 (replacing the previous one) and a new file is started.
// audit.log    one line per dismissal attempt:  <UTC time>,<key>,<bundle id>,<outcome>\r\n
//              Every field is restricted to [A-Za-z0-9._-]; any other byte of its UTF-8 form is
//              written as %XX, so a field can never add a separator or a line. Flushed per line.
//
// FileLog is the only code that writes these files. It is thread-safe: the engine thread, the
// pipe threads and transport callbacks may all log.
#pragma once
#include "contracts/runtime_api.h"
#include <cstdio>
#include <mutex>
#include <string>
#include <string_view>

namespace bt::svc {

inline uint64_t system_ticks() {
    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

// "yyyy-MM-ddTHH:mm:ss.fffZ"
inline std::string log_time(uint64_t ticks) {
    FILETIME ft{static_cast<DWORD>(ticks & 0xFFFFFFFFULL), static_cast<DWORD>(ticks >> 32)};
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return "0000-00-00T00:00:00.000Z";
    char b[32];
    sprintf_s(b, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
              st.wMilliseconds);
    return b;
}

// Audit field: [A-Za-z0-9._-] kept, every other byte as %XX, at most maxBytes input bytes.
inline std::string audit_field(std::string_view utf8, size_t maxBytes = 200) {
    static const char* d = "0123456789ABCDEF";
    std::string o;
    if (utf8.empty()) return "-";
    if (utf8.size() > maxBytes) utf8 = utf8.substr(0, maxBytes);
    for (char ch : utf8) {
        auto c = static_cast<unsigned char>(ch);
        bool keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                    c == '_' || c == '-';
        if (keep) {
            o += static_cast<char>(c);
        } else {
            o += '%';
            o += d[c >> 4];
            o += d[c & 15];
        }
    }
    return o;
}

class FileLog final : public ILog {
public:
    static constexpr uint64_t kDefaultCapBytes = 1024ULL * 1024ULL;

    FileLog() = default;
    FileLog(FileLog const&) = delete;
    FileLog& operator=(FileLog const&) = delete;
    ~FileLog() override { close(); }

    static std::wstring log_path(std::wstring const& dir) { return dir + L"\\service.log"; }
    static std::wstring old_log_path(std::wstring const& dir) { return dir + L"\\service.log.1"; }
    static std::wstring audit_path(std::wstring const& dir) { return dir + L"\\audit.log"; }

    // Opens (appends to) service.log and audit.log in dir. mirrorStderr also copies each
    // service.log line to the inherited stderr handle, if there is one (--stderr-log).
    bool open(std::wstring const& dir, uint64_t capBytes = kDefaultCapBytes, bool mirrorStderr = false) {
        std::lock_guard<std::mutex> lk(mu_);
        close_locked();
        dir_ = dir;
        cap_ = capBytes < 256 ? 256 : capBytes;
        if (mirrorStderr) {
            HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
            stderr_ = (h && h != INVALID_HANDLE_VALUE) ? h : nullptr;
        }
        if (!open_log_locked(OPEN_ALWAYS)) return false;
        audit_ = open_append(audit_path(dir_), OPEN_ALWAYS);
        return audit_ != INVALID_HANDLE_VALUE;
    }

    bool is_open() {
        std::lock_guard<std::mutex> lk(mu_);
        return log_ != INVALID_HANDLE_VALUE;
    }

    void event(LogEvent e, int64_t a = 0, int64_t b = 0, int64_t c = 0) override {
        std::string line = format_event(system_ticks(), e, a, b, c);
        std::lock_guard<std::mutex> lk(mu_);
        if (log_ == INVALID_HANDLE_VALUE) return;
        if (size_ > 0 && size_ + line.size() > cap_) rotate_locked();
        if (log_ == INVALID_HANDLE_VALUE) return;
        if (write_all(log_, line)) size_ += line.size();
        if (stderr_) write_all(stderr_, line);
    }

    void audit_dismiss(std::string_view key, std::wstring_view bundleId, std::string_view outcome) override {
        std::string line = format_audit(system_ticks(), key, bundleId, outcome);
        std::lock_guard<std::mutex> lk(mu_);
        if (audit_ == INVALID_HANDLE_VALUE) return;
        if (write_all(audit_, line)) FlushFileBuffers(audit_);
    }

    // True when both files are open and were flushed to disk.
    bool flush() {
        std::lock_guard<std::mutex> lk(mu_);
        if (log_ == INVALID_HANDLE_VALUE || audit_ == INVALID_HANDLE_VALUE) return false;
        bool a = FlushFileBuffers(log_) != FALSE;
        bool b = FlushFileBuffers(audit_) != FALSE;
        return a && b;
    }

    void close() {
        std::lock_guard<std::mutex> lk(mu_);
        close_locked();
    }

    static std::string format_event(uint64_t ticks, LogEvent e, int64_t a, int64_t b, int64_t c) {
        char buf[128];
        sprintf_s(buf, "%s,%u,%lld,%lld,%lld\r\n", log_time(ticks).c_str(), static_cast<unsigned>(e),
                  static_cast<long long>(a), static_cast<long long>(b), static_cast<long long>(c));
        return buf;
    }

    static std::string format_audit(uint64_t ticks, std::string_view key, std::wstring_view bundleId,
                                    std::string_view outcome) {
        std::string line = log_time(ticks);
        line += ',';
        line += audit_field(key, 64);
        line += ',';
        line += audit_field(bridge::utf8(bundleId), 600);
        line += ',';
        line += audit_field(outcome, 64);
        line += "\r\n";
        return line;
    }

private:
    static HANDLE open_append(std::wstring const& path, DWORD disposition) {
        return CreateFileW(path.c_str(), FILE_APPEND_DATA | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, disposition,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    }

    static bool write_all(HANDLE h, std::string const& s) {
        size_t off = 0;
        while (off < s.size()) {
            DWORD n = 0;
            if (!WriteFile(h, s.data() + off, static_cast<DWORD>(s.size() - off), &n, nullptr) || n == 0) return false;
            off += n;
        }
        return true;
    }

    bool open_log_locked(DWORD disposition) {
        log_ = open_append(log_path(dir_), disposition);
        if (log_ == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER sz{};
        size_ = GetFileSizeEx(log_, &sz) ? static_cast<uint64_t>(sz.QuadPart) : 0;
        return true;
    }

    void rotate_locked() {
        CloseHandle(log_);
        log_ = INVALID_HANDLE_VALUE;
        if (MoveFileExW(log_path(dir_).c_str(), old_log_path(dir_).c_str(), MOVEFILE_REPLACE_EXISTING)) {
            open_log_locked(OPEN_ALWAYS);
        } else {
            open_log_locked(CREATE_ALWAYS);  // cannot rotate: start over rather than grow without bound
        }
    }

    void close_locked() {
        if (log_ != INVALID_HANDLE_VALUE) {
            FlushFileBuffers(log_);
            CloseHandle(log_);
            log_ = INVALID_HANDLE_VALUE;
        }
        if (audit_ != INVALID_HANDLE_VALUE) {
            FlushFileBuffers(audit_);
            CloseHandle(audit_);
            audit_ = INVALID_HANDLE_VALUE;
        }
        stderr_ = nullptr;
        size_ = 0;
    }

    std::mutex mu_;
    std::wstring dir_;
    HANDLE log_ = INVALID_HANDLE_VALUE;
    HANDLE audit_ = INVALID_HANDLE_VALUE;
    HANDLE stderr_ = nullptr;
    uint64_t size_ = 0;
    uint64_t cap_ = kDefaultCapBytes;
};

}  // namespace bt::svc
