// ancsbridge named-pipe client and command driver.
// One request per connection: connect within 2 s, verify that the pipe server runs
// as the current user, send one frame, read one frame within 20 s. The CLI opens no files,
// creates no processes and has no configuration.
#pragma once
#include "cli/args.h"
#include <sddl.h>
#include <cstring>
#include <memory>

namespace bt::cli {

// ---------------------------------------------------------------- small Win32 helpers
class Handle {
public:
    Handle() = default;
    explicit Handle(HANDLE h) : h_(h) {}
    Handle(Handle const&) = delete;
    Handle& operator=(Handle const&) = delete;
    Handle(Handle&& o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    Handle& operator=(Handle&& o) noexcept {
        if (this != &o) {
            reset();
            h_ = o.h_;
            o.h_ = nullptr;
        }
        return *this;
    }
    ~Handle() { reset(); }
    void reset(HANDLE h = nullptr) {
        if (valid()) CloseHandle(h_);
        h_ = h;
    }
    HANDLE get() const { return h_; }
    bool valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }

private:
    HANDLE h_ = nullptr;
};

// String SID ("S-1-5-21-...") of the user a token belongs to; empty on failure.
inline std::wstring token_user_sid(HANDLE token) {
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    if (len == 0) return {};
    std::unique_ptr<BYTE[]> buf(new BYTE[len]);
    if (!GetTokenInformation(token, TokenUser, buf.get(), len, &len)) return {};
    auto const* tu = reinterpret_cast<TOKEN_USER const*>(buf.get());
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(tu->User.Sid, &s)) return {};
    std::wstring out(s);
    LocalFree(s);
    return out;
}

inline std::wstring current_user_sid() {
    HANDLE t = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return {};
    Handle token(t);
    return token_user_sid(token.get());
}

inline std::wstring process_user_sid(DWORD pid) {
    Handle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc.valid()) return {};
    HANDLE t = nullptr;
    if (!OpenProcessToken(proc.get(), TOKEN_QUERY, &t)) return {};
    Handle token(t);
    return token_user_sid(token.get());
}

// \\.\pipe\ancsbridge-<SID>[-<instance>]  (ipc_contract.h)
inline std::wstring pipe_name(std::wstring_view sid, std::wstring_view instance) {
    std::wstring n = L"\\\\.\\pipe\\ancsbridge-";
    n += sid;
    if (!instance.empty()) {
        n += L'-';
        n += instance;
    }
    return n;
}

inline uint64_t remaining_ms(uint64_t deadline) {
    uint64_t now = GetTickCount64();
    return now >= deadline ? 0 : deadline - now;
}

// One overlapped read or write bounded by a deadline. Returns ERROR_SUCCESS, ERROR_TIMEOUT or
// the Win32 error of the operation; `done` receives the bytes transferred.
inline DWORD io_until(HANDLE h, bool write, void* buf, DWORD len, DWORD& done, uint64_t deadline) {
    done = 0;
    Handle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!ev.valid()) return GetLastError();
    OVERLAPPED ov{};
    ov.hEvent = ev.get();
    BOOL ok = write ? WriteFile(h, buf, len, nullptr, &ov) : ReadFile(h, buf, len, nullptr, &ov);
    if (!ok) {
        DWORD e = GetLastError();
        if (e != ERROR_IO_PENDING) return e;
        DWORD w = WaitForSingleObject(ev.get(), static_cast<DWORD>(remaining_ms(deadline)));
        if (w != WAIT_OBJECT_0) {
            CancelIoEx(h, &ov);
            if (GetOverlappedResult(h, &ov, &done, TRUE) && done > 0) return ERROR_SUCCESS;
            done = 0;
            return ERROR_TIMEOUT;
        }
    }
    if (!GetOverlappedResult(h, &ov, &done, FALSE)) return GetLastError();
    return ERROR_SUCCESS;
}

inline bool is_eof_error(DWORD e) {
    return e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED || e == ERROR_HANDLE_EOF || e == ERROR_NO_DATA;
}

enum class IoEnd { Complete, Eof, Timeout, Error };

// Reads exactly len bytes unless the peer closes, the deadline passes or an error occurs.
inline IoEnd read_exact(HANDLE h, uint8_t* buf, size_t len, size_t& got, uint64_t deadline, DWORD& err) {
    got = 0;
    err = 0;
    while (got < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - got, 1u << 20));
        DWORD done = 0;
        DWORD e = io_until(h, false, buf + got, chunk, done, deadline);
        if (e == ERROR_TIMEOUT) return IoEnd::Timeout;
        if (e == ERROR_MORE_DATA) e = ERROR_SUCCESS;
        if (e != ERROR_SUCCESS) {
            if (is_eof_error(e)) return IoEnd::Eof;
            err = e;
            return IoEnd::Error;
        }
        if (done == 0) return IoEnd::Eof;
        got += done;
    }
    return IoEnd::Complete;
}

inline IoEnd write_all(HANDLE h, uint8_t const* buf, size_t len, size_t& put, uint64_t deadline, DWORD& err) {
    put = 0;
    err = 0;
    while (put < len) {
        DWORD done = 0;
        DWORD e = io_until(h, true, const_cast<uint8_t*>(buf + put), static_cast<DWORD>(len - put), done, deadline);
        if (e == ERROR_TIMEOUT) return IoEnd::Timeout;
        if (e != ERROR_SUCCESS) {
            err = e;
            return is_eof_error(e) ? IoEnd::Eof : IoEnd::Error;
        }
        if (done == 0) return IoEnd::Error;
        put += done;
    }
    return IoEnd::Complete;
}

// ---------------------------------------------------------------- the call
enum class CallStatus {
    Ok,             // frame received and body valid
    NotRunning,     // pipe does not exist
    Unreachable,    // access denied, wrong owner, closed without an answer, other Win32 error
    Busy,           // no instance free within the connect timeout, or no answer within the call timeout
    Malformed,      // bad frame or bad body
};

struct CallOptions {
    uint32_t connectTimeoutMs = ipc::kConnectTimeoutMs;
    uint32_t callTimeoutMs = ipc::kCallTimeoutMs;
    std::wstring expectedOwnerSid;  // empty = the current user (always, outside tests)
};

struct CallResult {
    CallStatus status = CallStatus::Unreachable;
    int32_t exitCode = 0;
    std::string body;
    bool requestSent = false;  // at least one request byte reached the pipe
    DWORD win32 = 0;
    std::string reason;  // short machine word for the CLI's own error details
};

// The response body must be one line of printable ASCII JSON: starts with '{', ends with '}'.
inline bool valid_body(std::string_view b) {
    if (b.size() < 2 || b.front() != '{' || b.back() != '}') return false;
    for (char c : b) {
        auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u > 0x7E) return false;
    }
    return true;
}

namespace detail {
inline CallResult result(CallStatus s, std::string reason, DWORD win32 = 0, bool sent = false) {
    CallResult r;
    r.status = s;
    r.reason = std::move(reason);
    r.win32 = win32;
    r.requestSent = sent;
    return r;
}
inline uint32_t get_u32le(uint8_t const* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
}  // namespace detail

inline CallResult call_service(std::wstring const& pipe, std::string const& request, CallOptions const& opt = {}) {
    using detail::result;
    if (request.empty() || request.size() > ipc::kMaxRequestBytes) return result(CallStatus::Malformed, "request_size");

    // ---- connect (bounded by the connect timeout)
    const uint64_t connectDeadline = GetTickCount64() + opt.connectTimeoutMs;
    Handle pipeH;
    int notFound = 0;
    for (;;) {
        HANDLE h = CreateFileW(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            pipeH.reset(h);
            break;
        }
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            // A server between two pipe instances also looks like this for a moment.
            if (++notFound > 4 || remaining_ms(connectDeadline) == 0) return result(CallStatus::NotRunning, "no_pipe", e);
            Sleep(25);
            continue;
        }
        if (e == ERROR_PIPE_BUSY) {
            uint64_t rem = remaining_ms(connectDeadline);
            if (rem == 0) return result(CallStatus::Busy, "connect_timeout", e);
            // WaitNamedPipeW(0) would mean "server default", so never pass 0.
            if (!WaitNamedPipeW(pipe.c_str(), static_cast<DWORD>(std::max<uint64_t>(rem, 1)))) {
                DWORD w = GetLastError();
                if (w != ERROR_FILE_NOT_FOUND && remaining_ms(connectDeadline) == 0)
                    return result(CallStatus::Busy, "connect_timeout", w);
                if (w == ERROR_SEM_TIMEOUT) return result(CallStatus::Busy, "connect_timeout", w);
                if (w != ERROR_FILE_NOT_FOUND) Sleep(10);
            }
            continue;
        }
        if (e == ERROR_ACCESS_DENIED) return result(CallStatus::Unreachable, "access_denied", e);
        return result(CallStatus::Unreachable, "connect_failed", e);
    }

    // ---- verify the server: its process must run as the expected user
    ULONG serverPid = 0;
    if (!GetNamedPipeServerProcessId(pipeH.get(), &serverPid))
        return result(CallStatus::Unreachable, "owner_unknown", GetLastError());
    std::wstring expected = opt.expectedOwnerSid.empty() ? current_user_sid() : opt.expectedOwnerSid;
    std::wstring owner = process_user_sid(serverPid);
    if (expected.empty() || owner.empty()) return result(CallStatus::Unreachable, "owner_unknown", GetLastError());
    if (owner != expected) return result(CallStatus::Unreachable, "owner_mismatch");

    // ---- send one request frame
    const uint64_t callDeadline = GetTickCount64() + opt.callTimeoutMs;
    std::string frame(4, '\0');
    const uint32_t n = static_cast<uint32_t>(request.size());
    for (int i = 0; i < 4; ++i) frame[static_cast<size_t>(i)] = static_cast<char>((n >> (8 * i)) & 0xFF);
    frame += request;
    size_t put = 0;
    DWORD err = 0;
    IoEnd w = write_all(pipeH.get(), reinterpret_cast<uint8_t const*>(frame.data()), frame.size(), put, callDeadline, err);
    if (w == IoEnd::Timeout) return result(CallStatus::Busy, "reply_timeout", 0, put > 0);
    if (w != IoEnd::Complete) return result(CallStatus::Unreachable, "closed", err, put > 0);

    // ---- read one response frame: u32 length, i32 exit code, body
    uint8_t hdr[8];
    size_t got = 0;
    IoEnd r = read_exact(pipeH.get(), hdr, sizeof hdr, got, callDeadline, err);
    if (r == IoEnd::Timeout) return result(CallStatus::Busy, "reply_timeout", 0, true);
    if (r == IoEnd::Eof && got == 0) return result(CallStatus::Unreachable, "closed_without_reply", 0, true);
    if (r == IoEnd::Error) return result(CallStatus::Unreachable, "read_failed", err, true);
    if (r != IoEnd::Complete) return result(CallStatus::Malformed, "short_frame", 0, true);

    const uint32_t bodyLen = detail::get_u32le(hdr);
    const int32_t exitCode = static_cast<int32_t>(detail::get_u32le(hdr + 4));
    if (bodyLen == 0 || bodyLen > ipc::kMaxResponseBytes) return result(CallStatus::Malformed, "bad_length", 0, true);
    if (exitCode < kMinExitCode || exitCode > kMaxExitCode) return result(CallStatus::Malformed, "bad_exit_code", 0, true);

    CallResult ok;
    ok.requestSent = true;
    ok.body.resize(bodyLen);
    r = read_exact(pipeH.get(), reinterpret_cast<uint8_t*>(ok.body.data()), bodyLen, got, callDeadline, err);
    if (r == IoEnd::Timeout) return result(CallStatus::Busy, "reply_timeout", 0, true);
    if (r == IoEnd::Error) return result(CallStatus::Unreachable, "read_failed", err, true);
    if (r != IoEnd::Complete) return result(CallStatus::Malformed, "short_frame", 0, true);
    if (!valid_body(ok.body)) return result(CallStatus::Malformed, "bad_body", 0, true);
    ok.status = CallStatus::Ok;
    ok.exitCode = exitCode;
    ok.reason = "ok";
    return ok;
}

// ---------------------------------------------------------------- driver
// Runs one CLI invocation. `line` receives exactly the JSON line to print (without newline);
// the return value is the process exit code. Nothing else is printed by anyone.
inline int run(std::vector<std::wstring> const& args, std::string& line, CallOptions const& opt = {}) {
    Parsed p = parse_args(args);
    if (!p.ok) {
        line = usage_line(p);
        return kExitUsage;
    }
    if (p.kind == Kind::Help) {
        line = help_line();
        return kExitOk;
    }
    if (p.kind == Kind::Version) {
        line = version_line();
        return kExitOk;
    }

    std::string request = request_json(p);
    if (request.size() > ipc::kMaxRequestBytes) {
        bridge::JObj d;
        d.num("requestBytes", static_cast<long long>(request.size())).num("maxBytes", ipc::kMaxRequestBytes);
        line = error_line(p.command, "usage", "arguments too long for one request", d, false);
        return kExitUsage;
    }

    std::wstring sid = current_user_sid();
    if (sid.empty()) {
        bridge::JObj d;
        d.strA("reason", "user_sid").num("win32", static_cast<long long>(GetLastError()));
        line = error_line(p.command, "internal", "could not read the current user's SID; nothing was sent", d, false);
        return kExitInternal;
    }

    CallResult r = call_service(pipe_name(sid, p.instance), request, opt);
    if (r.status == CallStatus::Ok) {
        line = std::move(r.body);
        return r.exitCode;
    }

    // The CLI's own error line. Once a request may have reached the service, a command that can
    // change state reports sideEffects:true because the service may have acted on it.
    const bool mayHaveActed = r.requestSent && !is_read_only(p);
    bridge::JObj d;
    d.strA("reason", r.reason);
    if (r.win32) d.num("win32", static_cast<long long>(r.win32));
    if (r.requestSent) d.boolean("requestSent", true);
    switch (r.status) {
    case CallStatus::NotRunning:
        line = error_line(p.command, "service_not_running", "the ancsbridged service is not running", d, false);
        return kExitService;
    case CallStatus::Busy:
        line = error_line(p.command, "service_busy",
                          r.requestSent ? "the service did not answer in time; run status or read to see the current state"
                                        : "the service did not accept a connection in time",
                          d, mayHaveActed);
        return kExitService;
    case CallStatus::Malformed:
        line = error_line(p.command, "internal", "the service sent a malformed response", d, mayHaveActed);
        return kExitInternal;
    case CallStatus::Unreachable:
    default:
        line = error_line(p.command, "service_unreachable",
                          r.reason == "owner_mismatch" ? "the pipe is not owned by this user; nothing was sent"
                                                       : "the service could not be reached",
                          d, mayHaveActed);
        return kExitService;
    }
}

}  // namespace bt::cli
