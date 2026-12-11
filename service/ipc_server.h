// ancsbridged named-pipe server.
//
// * kMaxPipeInstances instances of one byte-mode pipe, all created at start(): the first with
//   FILE_FLAG_FIRST_PIPE_INSTANCE (a second server on the same name fails), all with
//   PIPE_REJECT_REMOTE_CLIENTS and the protected user + SYSTEM descriptor. One thread per
//   instance, overlapped I/O, so at most four clients are served at once; a fifth waits.
// * Per connection: the request frame (u32 LE length, UTF-8 JSON) must arrive completely within
//   kIdleClientMs of the connect, otherwise the client is dropped without an answer. After the
//   length prefix the client's token user must equal ours (identification-level impersonation),
//   otherwise it is dropped. A length of 0 or above kMaxRequestBytes, a body that is not the
//   request envelope, or a wrong version is answered with a `usage` error line (exit 2).
// * A valid request goes to the handler (the host posts it to the engine thread). The reply
//   callback must be called exactly once, from any thread; if every copy of it is destroyed
//   without a call the client gets an `internal` line. The answer is checked (printable ASCII
//   JSON object, 1..kMaxResponseBytes, exit 0..7; otherwise `internal`), written as one frame
//   (u32 LE length, i32 LE exit code, body), and the server waits for the client to close
//   before it disconnects, so no unread bytes are discarded. One request per connection.
// * begin_shutdown(): every request that arrives from then on gets `service_busy` (exit 3).
//   stop(waitMs): begin_shutdown, wait up to waitMs for in-flight requests to be answered and
//   collected, then cancel all I/O, join the threads and close the pipe.
#pragma once
#include "contracts/engine_api.h"
#include "contracts/ipc_contract.h"
#include "service/pipe_security.h"
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>

namespace bt::svc {

// ---------------------------------------------------------------- log reason codes
// LogEvent::ipc_rejected, a = reason, b = detail (length or Win32 error)
namespace ipc_reject {
constexpr int64_t idle = 1, truncated = 2, identity = 3, frame_size = 4, malformed = 5, busy = 6;
}
// LogEvent::ipc_error, a = where, b = Win32 error or wait result
namespace ipc_err {
constexpr int64_t connect = 1, reply_timeout = 2, write = 3, handler = 4, stopped = 5, bad_response = 6;
}
// LogEvent::ipc_request, a = index of the command in ipc::kCommands (-1 if not listed), b = bytes

// ---------------------------------------------------------------- envelope and error lines
inline std::string error_line(std::string_view command, const char* code, std::wstring_view message) {
    bridge::JObj err;
    err.strA("code", code).str("message", message);
    bridge::JObj o;
    o.boolean("ok", false)
        .strA("schema", bt::kSchema)
        .strA("command", command.empty() ? std::string_view("none") : command)
        .obj("error", err)
        .boolean("sideEffects", false);
    return o.dump();
}

inline int command_index(std::string_view command) {
    int i = 0;
    for (auto const& c : ipc::kCommands) {
        if (command == c.name) return i;
        ++i;
    }
    return -1;
}

inline bool is_name_token(std::wstring_view s, size_t maxLen) {
    if (s.empty() || s.size() > maxLen) return false;
    for (wchar_t c : s)
        if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'-')) return false;
    return true;
}

inline bool valid_utf8(std::string_view s) {
    if (s.empty() || s.size() > 0x7FFFFFFF) return false;
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0) > 0;
}

// Parses {"v":2,"command":"<name>","opts":{"<name>":"<string>",...}}. Exactly these three
// fields; names are 1..32 of [a-z0-9-]; values are strings of at most kMaxOptionValueBytes UTF-8
// bytes. Command names are not checked against the command table: the engine answers unknown
// commands. On failure `why` holds a short ASCII reason and out.command the command if it was
// readable.
inline bool parse_request(std::string_view bytes, Request& out, std::string& why) {
    namespace wdj = winrt::Windows::Data::Json;
    out = Request{};
    why.clear();
    if (bytes.empty() || bytes.size() > ipc::kMaxRequestBytes) {
        why = "request length out of range";
        return false;
    }
    if (bytes.find('\0') != std::string_view::npos || !valid_utf8(bytes)) {
        why = "request is not valid UTF-8 text";
        return false;
    }
    try {
        wdj::JsonObject obj{nullptr};
        if (!wdj::JsonObject::TryParse(winrt::hstring(bridge::from_utf8(bytes)), obj) || !obj) {
            why = "request is not a JSON object";
            return false;
        }
        bool haveV = false, haveCommand = false, haveOpts = false;
        for (auto const& kv : obj) {
            std::wstring key(kv.Key());
            auto v = kv.Value();
            if (key == L"v") {
                if (v.ValueType() != wdj::JsonValueType::Number || v.GetNumber() != static_cast<double>(ipc::kProtocolVersion)) {
                    why = "unsupported protocol version";
                    return false;
                }
                haveV = true;
            } else if (key == L"command") {
                if (v.ValueType() != wdj::JsonValueType::String) {
                    why = "command must be a string";
                    return false;
                }
                std::wstring c(v.GetString());
                if (!is_name_token(c, 32)) {
                    why = "malformed command name";
                    return false;
                }
                out.command = bridge::utf8(c);
                haveCommand = true;
            } else if (key == L"opts") {
                if (v.ValueType() != wdj::JsonValueType::Object) {
                    why = "opts must be an object";
                    return false;
                }
                for (auto const& o : v.GetObject()) {
                    std::wstring name(o.Key());
                    if (!is_name_token(name, 32)) {
                        why = "malformed option name";
                        return false;
                    }
                    auto ov = o.Value();
                    if (ov.ValueType() != wdj::JsonValueType::String) {
                        why = "option values must be strings";
                        return false;
                    }
                    std::string value = bridge::utf8(std::wstring_view(ov.GetString()));
                    if (value.size() > ipc::kMaxOptionValueBytes) {
                        why = "option value too long";
                        return false;
                    }
                    out.opts[bridge::utf8(name)] = std::move(value);
                }
                haveOpts = true;
            } else {
                why = "unknown request field";
                return false;
            }
        }
        if (!haveV) {
            why = "missing protocol version";
            return false;
        }
        if (!haveCommand) {
            why = "missing command";
            return false;
        }
        if (!haveOpts) {
            why = "missing opts";
            return false;
        }
    } catch (...) {
        why = "malformed request";
        return false;
    }
    return true;
}

// The answer must be one line of printable ASCII JSON (an object), 1..kMaxResponseBytes, and the
// exit code one of the documented values 0..7.
inline bool valid_response(Response const& r) {
    if (r.exitCode < 0 || r.exitCode > 7) return false;
    std::string_view b = r.json;
    if (b.size() < 2 || b.size() > ipc::kMaxResponseBytes || b.front() != '{' || b.back() != '}') return false;
    for (char ch : b) {
        auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

// ---------------------------------------------------------------- overlapped pipe I/O
enum class Io { ok, timeout, closed, stopped, error };

inline Io io_error_kind(DWORD e) {
    return (e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED || e == ERROR_NO_DATA || e == ERROR_HANDLE_EOF)
               ? Io::closed
               : Io::error;
}

inline constexpr uint64_t kNoDeadline = UINT64_MAX;

inline DWORD ms_until(uint64_t deadline) {
    if (deadline == kNoDeadline) return INFINITE;
    uint64_t now = GetTickCount64();
    if (now >= deadline) return 0;
    uint64_t d = deadline - now;
    return d >= INFINITE ? INFINITE - 1 : static_cast<DWORD>(d);
}

// Completes one overlapped operation that was just started (`started` = its BOOL result).
// On timeout or stop the operation is cancelled and waited for.
inline Io io_complete(HANDLE h, OVERLAPPED& ov, BOOL started, DWORD& n, DWORD timeoutMs, HANDLE stopEvt) {
    n = 0;
    if (!started) {
        DWORD e = GetLastError();
        if (e != ERROR_IO_PENDING) return io_error_kind(e);
    }
    HANDLE hs[2] = {ov.hEvent, stopEvt};
    DWORD w = WaitForMultipleObjects(stopEvt ? 2u : 1u, hs, FALSE, timeoutMs);
    if (w == WAIT_OBJECT_0) {
        if (GetOverlappedResult(h, &ov, &n, FALSE)) return Io::ok;
        return io_error_kind(GetLastError());
    }
    CancelIoEx(h, &ov);
    DWORD ignored = 0;
    GetOverlappedResult(h, &ov, &ignored, TRUE);
    if (w == WAIT_TIMEOUT) return Io::timeout;
    if (w == WAIT_OBJECT_0 + 1) return Io::stopped;
    return Io::error;
}

inline void reset_overlapped(OVERLAPPED& ov) {
    HANDLE ev = ov.hEvent;
    ov = OVERLAPPED{};
    ov.hEvent = ev;
    ResetEvent(ev);
}

inline Io read_exact(HANDLE h, OVERLAPPED& ov, void* buf, size_t len, uint64_t deadline, HANDLE stopEvt, size_t* got = nullptr) {
    size_t have = 0;
    auto* p = static_cast<uint8_t*>(buf);
    Io r = Io::ok;
    while (have < len) {
        DWORD wait = ms_until(deadline);
        if (wait == 0) {
            r = Io::timeout;
            break;
        }
        reset_overlapped(ov);
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - have, 1u << 20));
        BOOL s = ReadFile(h, p + have, chunk, nullptr, &ov);
        DWORD n = 0;
        r = io_complete(h, ov, s, n, wait, stopEvt);
        if (r != Io::ok) break;
        if (n == 0) {
            r = Io::closed;
            break;
        }
        have += n;
    }
    if (got) *got = have;
    return r;
}

inline Io write_all(HANDLE h, OVERLAPPED& ov, void const* buf, size_t len, uint64_t deadline, HANDLE stopEvt) {
    size_t put = 0;
    auto const* p = static_cast<uint8_t const*>(buf);
    while (put < len) {
        DWORD wait = ms_until(deadline);
        if (wait == 0) return Io::timeout;
        reset_overlapped(ov);
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - put, 1u << 24));
        BOOL s = WriteFile(h, p + put, chunk, nullptr, &ov);
        DWORD n = 0;
        Io r = io_complete(h, ov, s, n, wait, stopEvt);
        if (r != Io::ok) return r;
        if (n == 0) return Io::error;
        put += n;
    }
    return Io::ok;
}

inline void put_u32le(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
inline uint32_t get_u32le(uint8_t const* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

// ---------------------------------------------------------------- server
struct IpcOptions {
    uint32_t instances = ipc::kMaxPipeInstances;
    uint32_t idleClientMs = ipc::kIdleClientMs;       // whole request must arrive within this
    uint32_t replyWaitMs = ipc::kCallTimeoutMs + 5000;  // the client has given up by then
    uint32_t writeTimeoutMs = ipc::kCallTimeoutMs;
    uint32_t lingerMs = 5000;                         // wait for the client to close after the answer
    uint32_t bufferBytes = 65536;
};

class IpcServer {
public:
    using Reply = std::function<void(Response)>;
    using Handler = std::function<void(Request, Reply)>;

    explicit IpcServer(ILog& log, IpcOptions opt = {}) : log_(log), opt_(opt) {
        if (opt_.instances < 1) opt_.instances = 1;
        if (opt_.instances > PIPE_UNLIMITED_INSTANCES - 1) opt_.instances = ipc::kMaxPipeInstances;
    }
    IpcServer(IpcServer const&) = delete;
    IpcServer& operator=(IpcServer const&) = delete;
    ~IpcServer() { stop(0); }

    // Creates every pipe instance and starts serving. Fails (err = Win32 error) if the name is
    // already in use, e.g. ERROR_ACCESS_DENIED from FILE_FLAG_FIRST_PIPE_INSTANCE.
    bool start(std::wstring const& pipeName, Sid const& user, Handler handler, DWORD& err) {
        err = ERROR_SUCCESS;
        if (started_ || !handler || user.empty()) {
            err = ERROR_INVALID_STATE;
            return false;
        }
        SecurityAttributes sa;
        if (!sa.init(pipe_sddl(user.str()))) {
            err = GetLastError();
            return false;
        }
        std::vector<UniqueHandle> pipes;
        for (uint32_t i = 0; i < opt_.instances; ++i) {
            DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (i == 0 ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
            HANDLE h = CreateNamedPipeW(pipeName.c_str(), openMode,
                                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                        opt_.instances, opt_.bufferBytes, opt_.bufferBytes, 0, sa.get());
            if (h == INVALID_HANDLE_VALUE) {
                err = GetLastError();
                return false;
            }
            pipes.emplace_back(h);
        }
        stopEvt_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!stopEvt_.valid()) {
            err = GetLastError();
            return false;
        }
        user_ = user;
        handler_ = std::move(handler);
        pipes_ = std::move(pipes);
        started_ = true;
        for (auto& p : pipes_) {
            HANDLE h = p.get();
            threads_.emplace_back([this, h] { serve(h); });
        }
        return true;
    }

    void begin_shutdown() {
        std::lock_guard<std::mutex> lk(mu_);
        shuttingDown_ = true;
    }

    // Returns true if every in-flight request finished within waitMs.
    bool stop(uint32_t waitMs) {
        if (!started_ || stopped_) return true;
        begin_shutdown();
        bool drained;
        {
            std::unique_lock<std::mutex> lk(mu_);
            drained = cv_.wait_for(lk, std::chrono::milliseconds(waitMs), [&] { return inflight_ == 0; });
        }
        SetEvent(stopEvt_.get());
        for (auto& t : threads_)
            if (t.joinable()) t.join();
        threads_.clear();
        pipes_.clear();
        stopped_ = true;
        return drained;
    }

    uint32_t inflight() const {
        std::lock_guard<std::mutex> lk(mu_);
        return inflight_;
    }

private:
    struct ReplySlot {
        std::mutex mu;
        bool done = false;
        Response resp;
        UniqueHandle ev{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        void set(Response r) {
            std::lock_guard<std::mutex> lk(mu);
            if (done) return;
            done = true;
            resp = std::move(r);
            SetEvent(ev.get());
        }
    };
    struct ReplyGuard {  // answers `internal` if the reply callback is dropped without a call
        std::shared_ptr<ReplySlot> slot;
        std::string command;
        ~ReplyGuard() {
            Response r;
            r.exitCode = 1;
            r.json = error_line(command, "internal", L"the request was not answered");
            slot->set(std::move(r));
        }
    };

    void serve(HANDLE pipe) {
        bool apartment = false;
        try {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            apartment = true;
        } catch (...) {
        }
        UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        OVERLAPPED ov{};
        ov.hEvent = ev.get();
        while (ev.valid() && WaitForSingleObject(stopEvt_.get(), 0) != WAIT_OBJECT_0) {
            reset_overlapped(ov);
            BOOL r = ConnectNamedPipe(pipe, &ov);
            DWORD e = r ? ERROR_SUCCESS : GetLastError();
            bool connected = false;
            if (r || e == ERROR_PIPE_CONNECTED) {
                connected = true;
            } else if (e == ERROR_IO_PENDING) {
                DWORD n = 0;
                Io res = io_complete(pipe, ov, TRUE, n, INFINITE, stopEvt_.get());  // pending: wait for it
                if (res == Io::stopped) break;
                connected = res == Io::ok;
            } else if (e != ERROR_NO_DATA) {
                log_.event(LogEvent::ipc_error, ipc_err::connect, e);
                if (WaitForSingleObject(stopEvt_.get(), 250) == WAIT_OBJECT_0) break;
            }
            if (connected) handle_client(pipe, ov);
            DisconnectNamedPipe(pipe);
        }
        if (apartment) winrt::uninit_apartment();
    }

    void handle_client(HANDLE pipe, OVERLAPPED& ov) {
        const uint64_t deadline = GetTickCount64() + opt_.idleClientMs;
        uint8_t hdr[4];
        size_t got = 0;
        Io r = read_exact(pipe, ov, hdr, sizeof hdr, deadline, stopEvt_.get(), &got);
        if (r != Io::ok) {
            if (r == Io::timeout) log_.event(LogEvent::ipc_rejected, ipc_reject::idle, static_cast<int64_t>(got));
            else if (r != Io::stopped && got > 0) log_.event(LogEvent::ipc_rejected, ipc_reject::truncated, static_cast<int64_t>(got));
            return;
        }
        DWORD idErr = 0;
        if (!client_is_user(pipe, user_, idErr)) {
            log_.event(LogEvent::ipc_rejected, ipc_reject::identity, idErr);
            return;
        }
        const uint32_t n = get_u32le(hdr);
        if (n == 0 || n > ipc::kMaxRequestBytes) {
            log_.event(LogEvent::ipc_rejected, ipc_reject::frame_size, n);
            answer(pipe, ov, 2, error_line("", "usage", L"request frame length out of range"));
            return;
        }
        std::string body(n, '\0');
        r = read_exact(pipe, ov, body.data(), n, deadline, stopEvt_.get(), &got);
        if (r != Io::ok) {
            if (r != Io::stopped)
                log_.event(LogEvent::ipc_rejected, r == Io::timeout ? ipc_reject::idle : ipc_reject::truncated,
                           static_cast<int64_t>(got));
            return;
        }

        bool busy;
        {
            std::lock_guard<std::mutex> lk(mu_);
            busy = shuttingDown_;
            if (!busy) ++inflight_;
        }
        if (busy) {
            log_.event(LogEvent::ipc_rejected, ipc_reject::busy, n);
            answer(pipe, ov, 3, error_line("", "service_busy", L"the service is shutting down"));
            return;
        }
        struct InflightDone {
            IpcServer* s;
            ~InflightDone() {
                std::lock_guard<std::mutex> lk(s->mu_);
                --s->inflight_;
                s->cv_.notify_all();
            }
        } inflightDone{this};

        Request req;
        std::string why;
        if (!parse_request(body, req, why)) {
            log_.event(LogEvent::ipc_rejected, ipc_reject::malformed, n);
            answer(pipe, ov, 2, error_line(req.command, "usage", bridge::widen_ascii("invalid request: " + why)));
            return;
        }
        const std::string command = req.command;
        log_.event(LogEvent::ipc_request, command_index(command), n);

        auto slot = std::make_shared<ReplySlot>();
        try {
            auto guard = std::make_shared<ReplyGuard>();
            guard->slot = slot;
            guard->command = command;
            Reply reply = [guard](Response resp) { guard->slot->set(std::move(resp)); };
            guard.reset();
            handler_(std::move(req), std::move(reply));
        } catch (...) {
            log_.event(LogEvent::ipc_error, ipc_err::handler, current_hresult());
            Response fail;
            fail.exitCode = 1;
            fail.json = error_line(command, "internal", L"the request could not be dispatched");
            slot->set(std::move(fail));
        }

        HANDLE hs[2] = {slot->ev.get(), stopEvt_.get()};
        DWORD w = WaitForMultipleObjects(2, hs, FALSE, opt_.replyWaitMs);
        if (w != WAIT_OBJECT_0) {
            log_.event(LogEvent::ipc_error, w == WAIT_TIMEOUT ? ipc_err::reply_timeout : ipc_err::stopped, w);
            return;
        }
        Response resp;
        {
            std::lock_guard<std::mutex> lk(slot->mu);
            resp = std::move(slot->resp);
        }
        if (!valid_response(resp)) {
            log_.event(LogEvent::ipc_error, ipc_err::bad_response, resp.exitCode, static_cast<int64_t>(resp.json.size()));
            resp.exitCode = 1;
            resp.json = error_line(command, "internal", L"the service produced an invalid response");
        }
        answer(pipe, ov, resp.exitCode, resp.json);
    }

    static int64_t current_hresult() noexcept {
        try {
            throw;
        } catch (winrt::hresult_error const& e) {
            return static_cast<int32_t>(e.code());
        } catch (...) {
            return static_cast<int32_t>(E_UNEXPECTED);
        }
    }

    // Writes one response frame, then waits (bounded) for the client to close its end.
    void answer(HANDLE pipe, OVERLAPPED& ov, int32_t exitCode, std::string const& body) {
        std::string frame(8, '\0');
        put_u32le(reinterpret_cast<uint8_t*>(frame.data()), static_cast<uint32_t>(body.size()));
        put_u32le(reinterpret_cast<uint8_t*>(frame.data()) + 4, static_cast<uint32_t>(exitCode));
        frame += body;
        Io r = write_all(pipe, ov, frame.data(), frame.size(), GetTickCount64() + opt_.writeTimeoutMs, stopEvt_.get());
        if (r != Io::ok) {
            if (r != Io::stopped) log_.event(LogEvent::ipc_error, ipc_err::write, static_cast<int64_t>(r));
            return;
        }
        uint8_t extra[64];
        read_exact(pipe, ov, extra, sizeof extra, GetTickCount64() + opt_.lingerMs, stopEvt_.get());
    }

    ILog& log_;
    IpcOptions opt_;
    Sid user_;
    Handler handler_;
    UniqueHandle stopEvt_;
    std::vector<UniqueHandle> pipes_;
    std::vector<std::thread> threads_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    bool shuttingDown_ = false;
    uint32_t inflight_ = 0;
    bool started_ = false, stopped_ = false;
};

}  // namespace bt::svc
