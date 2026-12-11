// Service offline tests: event loop, pipe security, request envelope, pipe server (with a fake
// engine running on an EventLoop), content-free logger and, with --process <ancsbridged.exe>, the
// real host started with --fake-phone demo1. No Bluetooth, nothing outside build\service\tmp.
//
//   service_test.exe                         unit tests (contracts and service headers only)
//   service_test.exe --process <exe>         also the process tests against a built ancsbridged.exe
//
// Prints one line {"ok":...,"suite":"service","passed":N,"failed":[...]} and exits 0 or 1.
#include "service/event_loop.h"
#include "service/file_log.h"
#include "service/ipc_server.h"
#include "service/pipe_security.h"
#include "core/test_run.h"
#include <atomic>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <regex>
#include <sstream>
#include <type_traits>

using namespace bt;
using namespace bt::svc;
using bridge::TestRun;
namespace wdj = winrt::Windows::Data::Json;

// ---------------------------------------------------------------- compile-time: the log API takes no text
template <class T>
concept EventAcceptsArg = requires(ILog& l, T v) { l.event(LogEvent::read, v); };
template <class T>
concept EventAcceptsAsCode = requires(ILog& l, T v) { l.event(v); };
template <class T>
concept FileLogAcceptsArg = requires(FileLog& l, T v) { l.event(LogEvent::read, v, v, v); };
static_assert(!EventAcceptsArg<const char*>, "ILog::event must not accept const char*");
static_assert(!EventAcceptsArg<const wchar_t*>, "ILog::event must not accept const wchar_t*");
static_assert(!EventAcceptsArg<std::string>, "ILog::event must not accept std::string");
static_assert(!EventAcceptsArg<std::wstring>, "ILog::event must not accept std::wstring");
static_assert(!EventAcceptsArg<std::string_view>, "ILog::event must not accept std::string_view");
static_assert(!EventAcceptsArg<std::wstring_view>, "ILog::event must not accept std::wstring_view");
static_assert(!EventAcceptsAsCode<const char*> && !EventAcceptsAsCode<std::string> && !EventAcceptsAsCode<int>,
              "the event code is an enum, not text or a bare number");
static_assert(!FileLogAcceptsArg<const char*> && !FileLogAcceptsArg<std::string> && !FileLogAcceptsArg<std::wstring_view>,
              "FileLog::event must not accept text");
static_assert(EventAcceptsArg<int64_t> && FileLogAcceptsArg<int64_t>, "integers are accepted");
static_assert(std::is_final_v<FileLog> && std::is_base_of_v<ILog, FileLog>, "FileLog implements exactly ILog");

namespace {

// ---------------------------------------------------------------- helpers
std::wstring exe_dir() {
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    std::wstring p(buf, n);
    return p.substr(0, p.find_last_of(L'\\'));
}

// Deletes a folder tree. Only ever called on folders under build\service\tmp.
void remove_tree(std::wstring const& dir) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            std::wstring full = dir + L"\\" + name;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                remove_tree(full);
            } else {
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(full.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

std::string read_file(std::wstring const& path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

uint64_t file_size(std::wstring const& path) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) return 0;
    return (static_cast<uint64_t>(d.nFileSizeHigh) << 32) | d.nFileSizeLow;
}

bool file_exists(std::wstring const& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

std::vector<std::string> lines_of(std::string const& s) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t e = s.find("\r\n", pos);
        if (e == std::string::npos) {
            out.push_back(s.substr(pos));
            break;
        }
        out.push_back(s.substr(pos, e - pos));
        pos = e + 2;
    }
    return out;
}

bool is_ascii_printable(std::string const& s) {
    for (char ch : s) {
        auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

wdj::JsonObject parse_obj(std::string const& s) {
    wdj::JsonObject o{nullptr};
    if (!wdj::JsonObject::TryParse(winrt::hstring(bridge::from_utf8(s)), o)) return nullptr;
    return o;
}

std::string error_code_of(std::string const& body) {
    auto o = parse_obj(body);
    if (!o || !o.HasKey(L"error")) return {};
    auto e = o.GetNamedObject(L"error");
    return bridge::utf8(std::wstring_view(e.GetNamedString(L"code", L"")));
}

uint64_t ticks_of(int y, int mo, int d, int h, int mi, int s, int ms) {
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(y);
    st.wMonth = static_cast<WORD>(mo);
    st.wDay = static_cast<WORD>(d);
    st.wHour = static_cast<WORD>(h);
    st.wMinute = static_cast<WORD>(mi);
    st.wSecond = static_cast<WORD>(s);
    st.wMilliseconds = static_cast<WORD>(ms);
    FILETIME ft{};
    SystemTimeToFileTime(&st, &ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

// ---------------------------------------------------------------- DACL read-back
struct AceInfo {
    BYTE type = 0, flags = 0;
    ACCESS_MASK mask = 0;
    Sid sid;
};
struct AclInfo {
    bool ok = false, isProtected = false;
    std::vector<AceInfo> aces;
};

AclInfo acl_info(PSECURITY_DESCRIPTOR sd, PACL dacl) {
    AclInfo info;
    if (!sd || !dacl) return info;
    SECURITY_DESCRIPTOR_CONTROL ctl = 0;
    DWORD rev = 0;
    if (!GetSecurityDescriptorControl(sd, &ctl, &rev)) return info;
    info.isProtected = (ctl & SE_DACL_PROTECTED) != 0;
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* p = nullptr;
        if (!GetAce(dacl, i, &p)) return info;
        auto* hdr = static_cast<ACE_HEADER*>(p);
        AceInfo a;
        a.type = hdr->AceType;
        a.flags = hdr->AceFlags;
        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            auto* aa = static_cast<ACCESS_ALLOWED_ACE*>(p);
            a.mask = aa->Mask;
            a.sid.assign(&aa->SidStart);
        }
        info.aces.push_back(std::move(a));
    }
    info.ok = true;
    return info;
}

// Exactly two allow ACEs: the user, then SYSTEM, full access, the given inheritance flags.
bool acl_is_user_and_system(AclInfo const& a, Sid const& user, BYTE expectFlags) {
    Sid system;
    if (!a.ok || !a.isProtected || a.aces.size() != 2 || !local_system(system)) return false;
    auto full = [](ACCESS_MASK m) { return m == FILE_ALL_ACCESS || m == GENERIC_ALL; };
    for (auto const& ace : a.aces)
        if (ace.type != ACCESS_ALLOWED_ACE_TYPE || ace.flags != expectFlags || !full(ace.mask)) return false;
    return a.aces[0].sid.equals(user) && a.aces[1].sid.equals(system);
}

AclInfo dir_acl(std::wstring const& path) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    AclInfo info;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
                              &sd) == ERROR_SUCCESS) {
        info = acl_info(sd, dacl);
        LocalFree(sd);
    }
    return info;
}

// ---------------------------------------------------------------- recording log
struct RecLog final : ILog {
    std::mutex mu;
    std::vector<std::tuple<LogEvent, int64_t, int64_t, int64_t>> events;
    void event(LogEvent e, int64_t a = 0, int64_t b = 0, int64_t c = 0) override {
        std::lock_guard<std::mutex> lk(mu);
        events.emplace_back(e, a, b, c);
    }
    void audit_dismiss(std::string_view, std::wstring_view, std::string_view) override {}
    int count(LogEvent e, int64_t a) {
        std::lock_guard<std::mutex> lk(mu);
        int n = 0;
        for (auto const& ev : events)
            if (std::get<0>(ev) == e && std::get<1>(ev) == a) ++n;
        return n;
    }
};

// ---------------------------------------------------------------- fake engine on an EventLoop
struct FakeEngine {
    EventLoop loop;
    std::atomic<int> calls{0};
    std::vector<IpcServer::Reply> parked;
    size_t barrier = 4;

    FakeEngine() { loop.start(); }
    ~FakeEngine() { loop.stop(5000); }

    void handle(Request req, IpcServer::Reply reply) {
        ++calls;
        loop.post([this, req = std::move(req), reply = std::move(reply)]() mutable { respond(req, std::move(reply)); });
    }

    static std::string echo_body(Request const& req) {
        auto it = req.opts.find("value");
        bridge::JObj o;
        o.boolean("ok", true)
            .strA("command", req.command)
            .num("opts", static_cast<long long>(req.opts.size()))
            .strA("value", it == req.opts.end() ? "" : it->second);
        return o.dump();
    }

    void respond(Request const& req, IpcServer::Reply reply) {
        auto opt = [&](const char* k) -> std::string {
            auto it = req.opts.find(k);
            return it == req.opts.end() ? std::string() : it->second;
        };
        if (req.command == "echo") {
            Response r;
            r.exitCode = std::atoi(opt("exit").c_str());
            r.json = echo_body(req);
            size_t size = static_cast<size_t>(std::strtoull(opt("size").c_str(), nullptr, 10));
            if (size > 10) r.json = "{\"pad\":\"" + std::string(size - 10, 'x') + "\"}";
            reply(std::move(r));
        } else if (req.command == "park") {
            parked.push_back(std::move(reply));
            if (parked.size() >= barrier) {
                auto all = std::move(parked);
                parked.clear();
                for (auto& p : all) p(Response{0, "{\"parked\":true}"});
            }
        } else if (req.command == "drop") {
            // reply destroyed without a call
        } else if (req.command == "slow") {
            loop.after(300, [reply] { reply(Response{0, "{\"slow\":true}"}); });
        } else if (req.command == "bad") {
            reply(Response{0, std::string("{\"x\":\"caf\xc3\xa9\"}")});
        } else {
            reply(Response{2, error_line(req.command, "usage", L"unknown command")});
        }
    }
};

// ---------------------------------------------------------------- test client
std::string frame_of(std::string const& json) {
    std::string f(4, '\0');
    put_u32le(reinterpret_cast<uint8_t*>(f.data()), static_cast<uint32_t>(json.size()));
    return f + json;
}

std::string envelope(std::string const& command, std::vector<std::pair<std::string, std::string>> const& opts = {}) {
    bridge::JObj o;
    for (auto const& [k, v] : opts) o.strA(k.c_str(), v);
    bridge::JObj e;
    e.num("v", 2).strA("command", command).obj("opts", o);
    return e.dump();
}

UniqueHandle connect_pipe(std::wstring const& name, uint32_t waitMs, DWORD& err) {
    const uint64_t deadline = GetTickCount64() + waitMs;
    for (;;) {
        HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            err = 0;
            return UniqueHandle(h);
        }
        err = GetLastError();
        if (GetTickCount64() >= deadline) return {};
        if (err == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 200);
        else if (err == ERROR_FILE_NOT_FOUND) Sleep(50);
        else return {};
    }
}

struct CallResult {
    bool ok = false;
    DWORD err = 0;
    bool serverIsUser = false;
    int32_t exitCode = -1;
    std::string body;
};

CallResult call_raw(std::wstring const& name, std::string const& frame, uint32_t timeoutMs = 25000, uint32_t connectMs = 2000) {
    CallResult r;
    UniqueHandle h = connect_pipe(name, connectMs, r.err);
    if (!h.valid()) return r;
    Sid user;
    current_user(user);
    r.serverIsUser = server_is_user(h.get(), user);
    UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    OVERLAPPED ov{};
    ov.hEvent = ev.get();
    const uint64_t deadline = GetTickCount64() + timeoutMs;
    if (!frame.empty() && write_all(h.get(), ov, frame.data(), frame.size(), deadline, nullptr) != Io::ok) return r;
    uint8_t hdr[8];
    if (read_exact(h.get(), ov, hdr, 8, deadline, nullptr) != Io::ok) return r;
    uint32_t n = get_u32le(hdr);
    r.exitCode = static_cast<int32_t>(get_u32le(hdr + 4));
    r.body.resize(n);
    if (n && read_exact(h.get(), ov, r.body.data(), n, deadline, nullptr) != Io::ok) return r;
    r.ok = true;
    return r;
}

CallResult call(std::wstring const& name, std::string const& command,
                std::vector<std::pair<std::string, std::string>> const& opts = {}) {
    return call_raw(name, frame_of(envelope(command, opts)));
}

std::wstring unique_suffix(const wchar_t* tag) {
    return std::wstring(L"su") + std::to_wstring(GetCurrentProcessId() % 1000000) + tag;
}

// ================================================================ event loop
void test_event_loop(TestRun& t) {
    {
        EventLoop loop;
        std::vector<int> seen;
        for (int i = 0; i < 3; ++i) loop.post([&seen, i] { seen.push_back(i); });  // before start
        loop.start();
        for (int i = 3; i < 1000; ++i) loop.post([&seen, i] { seen.push_back(i); });
        bool synced = loop.run_sync([] {}, 5000);
        bool fifo = seen.size() == 1000;
        for (int i = 0; fifo && i < 1000; ++i) fifo = seen[static_cast<size_t>(i)] == i;
        t.check(synced && fifo, "loop.fifo_order");
        t.check(seen.size() == 1000 && seen[0] == 0 && seen[2] == 2, "loop.posts_before_start_run");
    }
    {
        EventLoop loop;
        loop.start();
        DWORD loopTid = 0;
        loop.run_sync([&] { loopTid = GetCurrentThreadId(); }, 5000);
        std::vector<std::pair<int, int>> seen;
        std::atomic<bool> offThread{false};
        std::vector<std::thread> producers;
        for (int p = 0; p < 4; ++p)
            producers.emplace_back([&, p] {
                for (int i = 0; i < 500; ++i)
                    loop.post([&, p, i] {
                        if (GetCurrentThreadId() != loopTid) offThread = true;
                        seen.emplace_back(p, i);
                    });
            });
        for (auto& th : producers) th.join();
        loop.run_sync([] {}, 5000);
        bool perProducerOrder = seen.size() == 2000;
        int last[4] = {-1, -1, -1, -1};
        for (auto const& [p, i] : seen) {
            if (i != last[p] + 1) perProducerOrder = false;
            last[p] = i;
        }
        t.check(perProducerOrder, "loop.post_from_other_threads");
        t.check(!offThread && loopTid != 0 && loopTid != GetCurrentThreadId(), "loop.tasks_run_on_loop_thread");
    }
    {
        EventLoop loop;
        loop.start();
        std::vector<int> order;
        loop.run_sync([&] {
            loop.after(90, [&] { order.push_back(3); });
            loop.after(30, [&] { order.push_back(1); });
            loop.after(60, [&] { order.push_back(2); });
            loop.after(60, [&] { order.push_back(22); });
        }, 5000);
        Sleep(250);
        loop.run_sync([] {}, 5000);
        t.check(order == std::vector<int>({1, 2, 22, 3}), "timers.fire_in_due_order");
    }
    {
        EventLoop loop;
        loop.start();
        std::atomic<long long> elapsedMs{-1};
        auto t0 = std::chrono::steady_clock::now();
        loop.after(50, [&] {
            elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        });  // from a non-loop thread
        Sleep(200);
        loop.run_sync([] {}, 5000);
        t.check(elapsedMs >= 50 && elapsedMs < 1000, "timers.not_early_and_from_other_thread");
    }
    {
        EventLoop loop;
        loop.start();
        std::atomic<bool> fired{false}, bFired{false};
        uint32_t id = loop.after(40, [&] { fired = true; });
        loop.cancel(id);
        uint32_t b = 0;
        loop.run_sync([&] {
            b = loop.after(80, [&] { bFired = true; });
            loop.after(20, [&] { loop.cancel(b); });
        }, 5000);
        Sleep(200);
        loop.run_sync([] {}, 5000);
        t.check(id != 0 && !fired, "timers.cancel");
        t.check(b != 0 && !bFired, "timers.cancel_from_callback");
        loop.cancel(0);
        loop.cancel(123456);  // unknown ids are ignored
        t.check(loop.pending_timers() == 0, "timers.cancel_unknown_is_noop");
    }
    {
        EventLoop loop;
        loop.start();
        std::vector<uint32_t> ids;
        for (int i = 0; i < 200; ++i) ids.push_back(loop.after(60000, [] {}));
        std::vector<uint32_t> sorted = ids;
        std::sort(sorted.begin(), sorted.end());
        bool unique = std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end() && sorted.front() != 0;
        size_t pending = loop.pending_timers();
        for (auto id : ids) loop.cancel(id);
        t.check(unique && pending == 200 && loop.pending_timers() == 0, "timers.ids_unique_nonzero");
    }
    {
        EventLoop loop;
        loop.start();
        std::atomic<int> n{0};
        std::atomic<bool> timerFired{false};
        loop.post([] { Sleep(150); });
        loop.after(10, [&] { timerFired = true; });
        for (int i = 0; i < 100; ++i) loop.post([&] { ++n; });
        bool joined = loop.stop(5000);
        t.check(joined && n == 100, "loop.shutdown_drains_queue");
        t.check(!timerFired, "loop.shutdown_discards_timers");
        t.check(!loop.post([] {}) && loop.after(10, [] {}) == 0 && loop.stopped(), "loop.post_after_stop_rejected");
        t.check(loop.stop(100), "loop.stop_idempotent");
    }
    {
        std::mutex mu;
        std::vector<int32_t> codes;
        EventLoop loop([&](int32_t hr) {
            std::lock_guard<std::mutex> lk(mu);
            codes.push_back(hr);
        });
        loop.start();
        loop.post([] { throw winrt::hresult_error(E_ACCESSDENIED); });
        loop.after(1, [] { throw std::bad_alloc(); });
        Sleep(50);
        loop.post([] { throw 42; });
        bool alive = loop.run_sync([] {}, 5000);
        std::lock_guard<std::mutex> lk(mu);
        t.check(alive && codes.size() == 3 && codes[0] == static_cast<int32_t>(E_ACCESSDENIED) &&
                    codes[1] == static_cast<int32_t>(E_OUTOFMEMORY) && codes[2] == static_cast<int32_t>(E_UNEXPECTED),
                "loop.exceptions_reported_with_hresult");
    }
    {
        EventLoop loop;
        loop.start();
        UniqueHandle gate(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        HANDLE g = gate.get();
        loop.post([g] { WaitForSingleObject(g, 5000); });
        std::atomic<bool> ran{false};
        bool ok = loop.run_sync([&ran] { ran = true; }, 50);
        SetEvent(g);
        loop.run_sync([] {}, 5000);
        t.check(!ok && !ran, "loop.run_sync_timeout_abandons_task");
    }
    {
        Post p;
        {
            EventLoop loop;
            loop.start();
            p = loop.poster();
            std::atomic<bool> ran{false};
            p([&ran] { ran = true; });
            loop.run_sync([] {}, 5000);
            t.check(ran.load(), "loop.poster_runs_task");
        }
        p([] {});  // the loop is gone: dropped, no crash
        t.check(true, "loop.poster_outlives_loop");
    }
    {
        EventLoop loop;
        uint64_t a = bridge::now_ticks(), b = loop.now_ticks();
        uint64_t diff = a > b ? a - b : b - a;
        t.check(diff < 2 * bridge::kTicksPerSecond, "clock.now_ticks_is_utc_filetime");
    }
}

// ================================================================ security
void test_security(TestRun& t, std::wstring const& tmp) {
    Sid user;
    bool haveUser = current_user(user);
    std::wstring sid = user.str();
    t.check(haveUser && sid.rfind(L"S-1-5-", 0) == 0, "sec.current_user_sid");
    t.check(pipe_name(sid, L"") == L"\\\\.\\pipe\\ancsbridge-" + sid &&
                pipe_name(sid, L"svctest") == L"\\\\.\\pipe\\ancsbridge-" + sid + L"-svctest",
            "names.pipe");
    t.check(mutex_name(sid, L"") == L"Local\\ancsbridge-" + sid &&
                mutex_name(sid, L"e2e") == L"Local\\ancsbridge-" + sid + L"-e2e",
            "names.mutex");
    t.check(valid_instance_suffix(L"a") && valid_instance_suffix(L"svctest") &&
                valid_instance_suffix(L"ABCdef0123456789"),
            "names.suffix_valid");
    t.check(!valid_instance_suffix(L"") && !valid_instance_suffix(L"ABCdef01234567890") &&
                !valid_instance_suffix(L"a-b") && !valid_instance_suffix(L"a b") &&
                !valid_instance_suffix(L"a\\b") && !valid_instance_suffix(std::wstring(1, wchar_t(0x00E9))),
            "names.suffix_invalid");
    t.check(pipe_sddl(sid) == L"D:P(A;;GA;;;" + sid + L")(A;;GA;;;SY)", "sddl.pipe_exact");
    t.check(dir_sddl(sid) == L"D:P(A;OICI;FA;;;" + sid + L")(A;OICI;FA;;;SY)", "sddl.dir_exact");
    {
        SecurityAttributes bad, good;
        t.check(!bad.init(L"D:P(nonsense") && bad.get() == nullptr && good.init(pipe_sddl(sid)) && good.get() != nullptr,
                "sddl.parse");
    }
    {
        std::wstring d = tmp + L"\\dacl_new\\sub";
        remove_tree(tmp + L"\\dacl_new");
        DWORD err = 0;
        bool created = create_protected_dir(d, user, err);
        t.check(created && acl_is_user_and_system(dir_acl(d), user, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE),
                "dir.created_protected_user_system");
        bool again = create_protected_dir(d, user, err);
        t.check(again, "dir.existing_ok");
        std::wstring pre = tmp + L"\\dacl_pre";
        remove_tree(pre);
        CreateDirectoryW(pre.c_str(), nullptr);  // default, inherited security
        bool unprotectedBefore = !dir_acl(pre).isProtected;
        bool fixed = create_protected_dir(pre, user, err) &&
                     acl_is_user_and_system(dir_acl(pre), user, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE);
        t.check(unprotectedBefore && fixed, "dir.existing_gets_protected_dacl");
        std::wstring file = tmp + L"\\dacl_file";
        { std::ofstream(file) << "x"; }
        t.check(!create_protected_dir(file, user, err) && err == ERROR_DIRECTORY, "dir.refuses_file");
        DeleteFileW(file.c_str());
        remove_tree(tmp + L"\\dacl_new");
        remove_tree(pre);
    }
}

// ================================================================ envelope
void test_envelope(TestRun& t) {
    Request r;
    std::string why;
    t.check(parse_request(R"({"v":2,"command":"read","opts":{"max":"200","after-seq":"5"}})", r, why) &&
                r.command == "read" && r.opts.size() == 2 && r.opts["max"] == "200" && r.opts["after-seq"] == "5",
            "env.valid");
    t.check(parse_request(R"({"opts":{},"command":"status","v":2})", r, why) && r.command == "status" && r.opts.empty(),
            "env.valid_any_field_order_empty_opts");
    t.check(parse_request(envelope("config", {{"verb", "set"}, {"name", "mode"}, {"value", "live"}}), r, why) &&
                r.opts["verb"] == "set" && r.opts.size() == 3,
            "env.cli_shape");
    t.check(!parse_request(R"({"v":1,"command":"read","opts":{}})", r, why) &&
                !parse_request(R"({"v":"2","command":"read","opts":{}})", r, why) &&
                !parse_request(R"({"v":2.5,"command":"read","opts":{}})", r, why) &&
                !parse_request(R"({"command":"read","opts":{}})", r, why),
            "env.wrong_or_missing_version");
    bool allRejected = true;
    const char* bad[] = {
        "not json",
        "[1,2]",
        "null",
        R"({"v":2,"opts":{}})",
        R"({"v":2,"command":"read"})",
        R"({"v":2,"command":"read","opts":{"max":200}})",
        R"({"v":2,"command":"read","opts":{"max":{"a":"b"}}})",
        R"({"v":2,"command":"read","opts":[]})",
        R"({"v":2,"command":"Read","opts":{}})",
        R"({"v":2,"command":"","opts":{}})",
        R"({"v":2,"command":"read","opts":{"Max":"1"}})",
        R"({"v":2,"command":"read","opts":{},"extra":1})",
        R"({"v":2,"command":7,"opts":{}})",
    };
    for (auto b : bad) allRejected = allRejected && !parse_request(b, r, why) && !why.empty();
    t.check(allRejected, "env.malformed_rejected");
    {
        const char withNul[] = "{\"v\":2,\0\"command\":\"read\",\"opts\":{}}";
        std::string badUtf8 = "{\"v\":2,\"command\":\"read\",\"opts\":{\"a\":\"\xff\"}}";
        t.check(!parse_request(badUtf8, r, why) && !parse_request(std::string(withNul, sizeof withNul - 1), r, why) &&
                    !parse_request("", r, why),
                "env.invalid_utf8_nul_empty_rejected");
    }
    {
        std::string ok8k = envelope("ack", {{"keys", std::string(ipc::kMaxOptionValueBytes, 'k')}});
        std::string big = envelope("ack", {{"keys", std::string(ipc::kMaxOptionValueBytes + 1, 'k')}});
        t.check(parse_request(ok8k, r, why) && r.opts["keys"].size() == ipc::kMaxOptionValueBytes &&
                    !parse_request(big, r, why),
                "env.option_value_limit");
    }
    t.check(parse_request(std::string("{\"v\":2,\"command\":\"read\",\"opts\":{\"x\":\"caf\xc3\xa9\"}}"), r, why) &&
                r.opts["x"] == "caf\xc3\xa9",
            "env.utf8_value_preserved");
    t.check(!parse_request(R"({"v":2,"command":"read","opts":{"max":5}})", r, why) && r.command == "read",
            "env.command_kept_on_later_error");
    {
        std::string line = error_line("read", "usage", L"bad \"x\"\n");
        auto o = parse_obj(line);
        bool shape = o && !o.GetNamedBoolean(L"ok") && o.GetNamedString(L"schema") == L"ancs-bridge/1" &&
                     o.GetNamedString(L"command") == L"read" &&
                     o.GetNamedObject(L"error").GetNamedString(L"code") == L"usage" &&
                     o.GetNamedObject(L"error").GetNamedString(L"message") == L"bad \"x\"\n" &&
                     !o.GetNamedBoolean(L"sideEffects");
        t.check(shape && is_ascii_printable(line), "env.error_line_shape");
        t.check(parse_obj(error_line("", "service_busy", L"x")).GetNamedString(L"command") == L"none",
                "env.error_line_unknown_command");
    }
    t.check(valid_response(Response{0, "{}"}) && valid_response(Response{7, "{\"a\":1}"}) &&
                !valid_response(Response{8, "{}"}) && !valid_response(Response{-1, "{}"}) &&
                !valid_response(Response{0, ""}) && !valid_response(Response{0, "{\"a\":\"\n\"}"}) &&
                !valid_response(Response{0, "[1]"}) && !valid_response(Response{0, std::string("{\"\xc3\xa9\"}")}),
            "env.response_validation");
    t.check(command_index("status") == 0 && command_index("read") == 1 && command_index("service-stop") == 9 &&
                command_index("echo") == -1,
            "env.command_index");
}

// ================================================================ pipe server
void test_pipe(TestRun& t) {
    Sid user;
    current_user(user);
    const std::wstring sid = user.str();
    const std::wstring name = pipe_name(sid, unique_suffix(L"a"));

    RecLog rlog;
    FakeEngine fe;
    IpcServer srv(rlog);
    DWORD err = 0;
    bool started = srv.start(name, user, [&](Request q, IpcServer::Reply rep) { fe.handle(std::move(q), std::move(rep)); }, err);
    t.check(started, "pipe.start");
    if (!started) return;

    {
        IpcServer second(rlog);
        DWORD e2 = 0;
        bool s2 = second.start(name, user, [](Request, IpcServer::Reply) {}, e2);
        t.check(!s2 && e2 != 0, "pipe.second_server_same_name_fails");
    }
    {
        DWORD e = 0;
        UniqueHandle h = connect_pipe(name, 2000, e);
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        bool read = h.valid() && GetSecurityInfo(h.get(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                                 &dacl, nullptr, &sd) == ERROR_SUCCESS;
        bool exact = read && acl_is_user_and_system(acl_info(sd, dacl), user, 0);
        if (sd) LocalFree(sd);
        t.check(exact, "pipe.security_descriptor_user_and_system_only");
        ULONG pid = 0;
        t.check(h.valid() && GetNamedPipeServerProcessId(h.get(), &pid) && pid == GetCurrentProcessId() &&
                    server_is_user(h.get(), user),
                "pipe.server_identity_check");
    }
    {
        auto r = call(name, "echo", {{"exit", "5"}, {"value", "hello"}});
        Request q;
        q.command = "echo";
        q.opts = {{"exit", "5"}, {"value", "hello"}};
        t.check(r.ok && r.serverIsUser && r.exitCode == 5 && r.body == FakeEngine::echo_body(q), "pipe.roundtrip_exit_and_body");
        int before = rlog.count(LogEvent::ipc_request, -1);
        call(name, "echo");
        t.check(rlog.count(LogEvent::ipc_request, -1) == before + 1, "pipe.request_logged_without_text");
    }
    {
        const size_t big = 3u * 1024u * 1024u;
        auto r = call(name, "echo", {{"exit", "7"}, {"size", std::to_string(big)}});
        bool same = r.ok && r.exitCode == 7 && r.body.size() == big && r.body.rfind("{\"pad\":\"", 0) == 0 &&
                    r.body.compare(big - 2, 2, "\"}") == 0 &&
                    r.body.find_first_not_of('x', 8) == big - 2;
        t.check(same, "pipe.3mb_body_unchanged");
    }
    {
        int calls = fe.calls;
        std::string hdr(4, '\0');
        put_u32le(reinterpret_cast<uint8_t*>(hdr.data()), ipc::kMaxRequestBytes + 1);
        auto r = call_raw(name, hdr);
        t.check(r.ok && r.exitCode == 2 && error_code_of(r.body) == "usage" &&
                    rlog.count(LogEvent::ipc_rejected, ipc_reject::frame_size) >= 1 && fe.calls == calls,
                "pipe.oversize_request_rejected");
        auto z = call_raw(name, std::string(4, '\0'));
        t.check(z.ok && z.exitCode == 2 && error_code_of(z.body) == "usage", "pipe.zero_length_rejected");
    }
    {
        int calls = fe.calls;
        auto r = call_raw(name, frame_of("{\"v\":2,\"command\":\"read\""));
        auto v = call_raw(name, frame_of(R"({"v":3,"command":"read","opts":{}})"));
        t.check(r.ok && r.exitCode == 2 && error_code_of(r.body) == "usage" && v.ok && v.exitCode == 2 &&
                    error_code_of(v.body) == "usage" && fe.calls == calls &&
                    rlog.count(LogEvent::ipc_rejected, ipc_reject::malformed) >= 2,
                "pipe.malformed_and_wrong_version_rejected");
    }
    {
        int calls = fe.calls;
        DWORD e = 0;
        {
            UniqueHandle h = connect_pipe(name, 2000, e);
            UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            OVERLAPPED ov{};
            ov.hEvent = ev.get();
            std::string partial(4, '\0');
            put_u32le(reinterpret_cast<uint8_t*>(partial.data()), 100);
            partial += std::string(10, 'a');
            write_all(h.get(), ov, partial.data(), partial.size(), GetTickCount64() + 2000, nullptr);
            Sleep(100);
        }  // closed mid-frame
        Sleep(200);
        auto after = call(name, "echo");
        t.check(fe.calls == calls + 1 && after.ok && after.exitCode == 0 &&
                    rlog.count(LogEvent::ipc_rejected, ipc_reject::truncated) >= 1,
                "pipe.truncated_frame_dropped");
    }
    {
        auto r = call(name, "drop");
        t.check(r.ok && r.exitCode == 1 && error_code_of(r.body) == "internal", "pipe.dropped_reply_answers_internal");
        auto b = call(name, "bad");
        auto x = call(name, "echo", {{"exit", "9"}});
        t.check(b.ok && b.exitCode == 1 && error_code_of(b.body) == "internal" && x.ok && x.exitCode == 1 &&
                    error_code_of(x.body) == "internal",
                "pipe.invalid_response_replaced");
    }
    {
        fe.barrier = 4;
        std::vector<std::thread> th;
        std::vector<CallResult> res(4);
        for (size_t i = 0; i < 4; ++i) th.emplace_back([&, i] { res[i] = call(name, "park"); });
        for (auto& x : th) x.join();
        bool all = true;
        for (auto const& r : res) all = all && r.ok && r.exitCode == 0 && r.body == "{\"parked\":true}";
        t.check(all, "pipe.four_parallel_clients");
    }
    {
        std::vector<UniqueHandle> held;
        DWORD e = 0;
        for (int i = 0; i < 4; ++i) held.push_back(connect_pipe(name, 2000, e));
        bool fourOpen = true;
        for (auto const& h : held) fourOpen = fourOpen && h.valid();
        HANDLE fifth = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                   FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        DWORD fifthErr = GetLastError();
        if (fifth != INVALID_HANDLE_VALUE) CloseHandle(fifth);
        t.check(fourOpen && fifth == INVALID_HANDLE_VALUE && fifthErr == ERROR_PIPE_BUSY, "pipe.at_most_four_instances");
        held.clear();
        auto r = call(name, "echo");
        t.check(r.ok && r.exitCode == 0, "pipe.instances_recycled");
    }
    {
        DWORD e = 0;
        UniqueHandle h = connect_pipe(name, 2000, e);
        UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        OVERLAPPED ov{};
        ov.hEvent = ev.get();
        auto t0 = GetTickCount64();
        uint8_t b[8];
        Io r = read_exact(h.get(), ov, b, sizeof b, GetTickCount64() + 9000, nullptr);
        auto ms = GetTickCount64() - t0;
        t.check(h.valid() && r == Io::closed && ms >= 4500 && ms < 8000 &&
                    rlog.count(LogEvent::ipc_rejected, ipc_reject::idle) >= 1,
                "pipe.silent_client_dropped_after_5s");
    }

    // ---- shutdown behaviour on separate servers
    {
        const std::wstring n2 = pipe_name(sid, unique_suffix(L"b"));
        IpcServer s2(rlog);
        DWORD e = 0;
        s2.start(n2, user, [&](Request q, IpcServer::Reply rep) { fe.handle(std::move(q), std::move(rep)); }, e);
        CallResult slow;
        std::thread client([&] { slow = call(n2, "slow"); });
        Sleep(80);
        bool drained = s2.stop(5000);
        client.join();
        t.check(drained && slow.ok && slow.exitCode == 0 && slow.body == "{\"slow\":true}", "pipe.stop_finishes_inflight");
        DWORD ce = 0;
        UniqueHandle gone = connect_pipe(n2, 300, ce);
        t.check(!gone.valid() && ce == ERROR_FILE_NOT_FOUND, "pipe.closed_after_stop");
    }
    {
        const std::wstring n3 = pipe_name(sid, unique_suffix(L"c"));
        IpcServer s3(rlog);
        DWORD e = 0;
        s3.start(n3, user, [&](Request q, IpcServer::Reply rep) { fe.handle(std::move(q), std::move(rep)); }, e);
        int calls = fe.calls;
        s3.begin_shutdown();
        auto r = call(n3, "echo");
        t.check(r.ok && r.exitCode == 3 && error_code_of(r.body) == "service_busy" && fe.calls == calls,
                "pipe.request_after_shutdown_busy");
        t.check(s3.stop(1000), "pipe.stop_after_busy");
    }
    srv.stop(5000);
}

// ================================================================ logger
void test_log(TestRun& t, std::wstring const& tmp) {
    const uint64_t ticks = ticks_of(2026, 12, 11, 15, 0, 2, 123);
    t.check(log_time(ticks) == "2026-12-11T15:00:02.123Z", "log.time_format");
    t.check(FileLog::format_event(ticks, LogEvent::link_state, 8, -1, 0) == "2026-12-11T15:00:02.123Z,40,8,-1,0\r\n" &&
                FileLog::format_event(ticks, LogEvent::service_start, INT64_MIN, INT64_MAX, 0) ==
                    "2026-12-11T15:00:02.123Z,1,-9223372036854775808,9223372036854775807,0\r\n",
            "log.event_line_format");
    t.check(FileLog::format_audit(ticks, "k2abcdef0123456789abcd", L"com.example.shop", "removed") ==
                "2026-12-11T15:00:02.123Z,k2abcdef0123456789abcd,com.example.shop,removed\r\n",
            "log.audit_line_format");
    std::wstring evil = L"evil,\r\nname";
    evil += wchar_t(0x00E9);
    t.check(FileLog::format_audit(ticks, "k2,x", evil, "removal_not_verified\n") ==
                "2026-12-11T15:00:02.123Z,k2%2Cx,evil%2C%0D%0Aname%C3%A9,removal_not_verified%0A\r\n" &&
                FileLog::format_audit(ticks, "", L"", "") == "2026-12-11T15:00:02.123Z,-,-,-\r\n",
            "log.audit_fields_escaped");
    t.check(FileLog::kDefaultCapBytes == 1024u * 1024u, "log.default_cap_1mb");

    const std::wstring dir = tmp + L"\\log";
    remove_tree(dir);
    CreateDirectoryW(dir.c_str(), nullptr);
    {
        FileLog unopened;
        unopened.event(LogEvent::read, 1);
        unopened.audit_dismiss("k2", L"x", "y");
        t.check(!file_exists(FileLog::log_path(dir)), "log.unopened_is_noop");
    }
    {
        FileLog log;
        bool opened = log.open(dir);
        log.event(LogEvent::ack, 3, 0, 9);
        log.event(LogEvent::ipc_request, -1, 77);
        log.close();
        auto lines = lines_of(read_file(FileLog::log_path(dir)));
        std::regex re(R"(^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z,110,3,0,9$)");
        std::regex re2(R"(^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z,100,-1,77,0$)");
        t.check(opened && lines.size() == 2 && std::regex_match(lines[0], re) && std::regex_match(lines[1], re2),
                "log.file_lines");
        FileLog again;
        again.open(dir);
        again.event(LogEvent::purge, 1);
        again.close();
        t.check(lines_of(read_file(FileLog::log_path(dir))).size() == 3, "log.appends_across_opens");
    }
    {
        FileLog log;
        log.open(dir);
        log.audit_dismiss("k2aaaaaaaaaaaaaaaaaaaa", L"com.example.shop", "removed");
        // read while still open: the line is already on disk (flushed per line)
        auto content = read_file(FileLog::audit_path(dir));
        auto lines = lines_of(content);
        std::regex re(R"(^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z,k2a{20},com\.example\.shop,removed$)");
        t.check(lines.size() == 1 && std::regex_match(lines[0], re) &&
                    read_file(FileLog::log_path(dir)).find("com.example") == std::string::npos,
                "log.audit_written_and_not_in_service_log");
        t.check(log.flush(), "log.flush_to_disk_succeeds");
    }
    {
        const std::wstring rdir = tmp + L"\\logrot";
        remove_tree(rdir);
        CreateDirectoryW(rdir.c_str(), nullptr);
        FileLog log;
        log.open(rdir, 1000);
        for (int i = 0; i < 100; ++i) log.event(LogEvent::fetch_ok, i);
        log.close();
        uint64_t cur = file_size(FileLog::log_path(rdir)), old = file_size(FileLog::old_log_path(rdir));
        auto curLines = lines_of(read_file(FileLog::log_path(rdir)));
        auto oldLines = lines_of(read_file(FileLog::old_log_path(rdir)));
        bool lastIsNewest = !curLines.empty() && curLines.back().size() > 5 &&
                            curLines.back().substr(curLines.back().size() - 10) == ",63,99,0,0";
        bool continuous = !oldLines.empty() && !curLines.empty();
        if (continuous) {
            // the old file ends exactly one event before the current file starts
            auto num = [](std::string const& l) {
                auto p = l.find(",63,");
                return std::atoi(l.c_str() + p + 4);
            };
            continuous = num(oldLines.back()) + 1 == num(curLines.front());
        }
        t.check(cur > 0 && cur <= 1000 && old > 0 && old <= 1000 && lastIsNewest && continuous, "log.rotation_at_cap");
        bool noThird = !file_exists(rdir + L"\\service.log.2");
        t.check(noThird, "log.single_rotation_file");
        remove_tree(rdir);
    }
    {
        const std::wstring tdir = tmp + L"\\logmt";
        remove_tree(tdir);
        CreateDirectoryW(tdir.c_str(), nullptr);
        FileLog log;
        log.open(tdir);
        std::vector<std::thread> th;
        for (int p = 0; p < 4; ++p)
            th.emplace_back([&log, p] {
                for (int i = 0; i < 500; ++i) log.event(LogEvent::ev_added, p, i, 1234567);
            });
        for (auto& x : th) x.join();
        log.close();
        auto lines = lines_of(read_file(FileLog::log_path(tdir)));
        std::regex re(R"(^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z,60,[0-3],\d+,1234567$)");
        bool all = lines.size() == 2000;
        for (auto const& l : lines) all = all && std::regex_match(l, re);
        t.check(all, "log.thread_safe_lines");
        remove_tree(tdir);
    }
    t.check(true, "log.api_takes_no_text_static_asserts");  // see the static_asserts at the top
    remove_tree(dir);
}

// ================================================================ process (real ancsbridged.exe)
bool spawn(std::wstring const& exe, std::wstring const& args, PROCESS_INFORMATION& pi) {
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof si;
    pi = PROCESS_INFORMATION{};
    return CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi) != FALSE;
}

DWORD exit_code_after(PROCESS_INFORMATION const& pi, DWORD ms, bool& exited) {
    exited = WaitForSingleObject(pi.hProcess, ms) == WAIT_OBJECT_0;
    DWORD code = STILL_ACTIVE;
    GetExitCodeProcess(pi.hProcess, &code);
    return code;
}

bool body_ok_command(CallResult const& r, const wchar_t* command) {
    auto o = parse_obj(r.body);
    return r.ok && r.exitCode == 0 && o && o.GetNamedBoolean(L"ok", false) &&
           o.GetNamedString(L"command", L"") == command && is_ascii_printable(r.body);
}

void test_process(TestRun& t, std::wstring const& exe, std::wstring const& tmp) {
    Sid user;
    current_user(user);
    const std::wstring sid = user.str();
    const std::wstring instance = L"svctest";
    const std::wstring pipe = pipe_name(sid, instance);
    const std::wstring mutex = mutex_name(sid, instance);
    const std::wstring data = tmp + L"\\e2e";

    // a leftover test instance from an earlier run is asked to stop first
    if (UniqueHandle m(OpenMutexW(SYNCHRONIZE, FALSE, mutex.c_str())); m.valid()) {
        call(pipe, "service-stop");
        Sleep(3000);
    }
    remove_tree(data);
    const std::wstring args = L"--fake-phone demo1 --instance " + instance + L" --data-dir \"" + data + L"\"";

    PROCESS_INFORMATION p1{};
    bool started = spawn(exe, args, p1);
    t.check(started, "proc.started");
    if (!started) return;

    CallResult status;
    for (int i = 0; i < 100 && !status.ok; ++i) {
        status = call_raw(pipe, frame_of(envelope("status")), 20000, 200);
        if (!status.ok) Sleep(100);
    }
    t.check(body_ok_command(status, L"status") && status.serverIsUser, "proc.status_through_pipe");
    auto rd = call(pipe, "read", {{"max", "200"}});
    t.check(body_ok_command(rd, L"read"), "proc.read_through_pipe");

    {
        PROCESS_INFORMATION p2{};
        bool s2 = spawn(exe, args, p2);
        bool exited = false;
        DWORD code = s2 ? exit_code_after(p2, 5000, exited) : 99;
        if (s2 && !exited) TerminateProcess(p2.hProcess, 99);
        if (s2) {
            CloseHandle(p2.hThread);
            CloseHandle(p2.hProcess);
        }
        bool firstAlive = WaitForSingleObject(p1.hProcess, 0) == WAIT_TIMEOUT;
        t.check(s2 && exited && code == 0 && firstAlive, "proc.second_instance_exits_0");
    }
    t.check(acl_is_user_and_system(dir_acl(data), user, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE),
            "proc.data_dir_protected");

    auto t0 = GetTickCount64();
    auto stop = call(pipe, "service-stop");
    bool exited = false;
    DWORD code = exit_code_after(p1, 10000, exited);
    auto ms = GetTickCount64() - t0;
    t.check(stop.ok && stop.exitCode == 0, "proc.service_stop_answered");
    t.check(exited && code == 0 && ms <= 10000, "proc.exits_0_within_10s");
    if (!exited) TerminateProcess(p1.hProcess, 99);
    CloseHandle(p1.hThread);
    CloseHandle(p1.hProcess);

    UniqueHandle m(OpenMutexW(SYNCHRONIZE, FALSE, mutex.c_str()));
    DWORD me = GetLastError();
    t.check(!m.valid() && me == ERROR_FILE_NOT_FOUND, "proc.mutex_released");
    DWORD pe = 0;
    UniqueHandle gone = connect_pipe(pipe, 200, pe);
    t.check(!gone.valid() && pe == ERROR_FILE_NOT_FOUND, "proc.pipe_gone");

    auto lines = lines_of(read_file(FileLog::log_path(data)));
    std::regex re(R"(^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z,\d+,-?\d+,-?\d+,-?\d+$)");
    bool allNumeric = !lines.empty(), sawStart = false, sawStop = false, sawSecond = false;
    for (auto const& l : lines) {
        allNumeric = allNumeric && std::regex_match(l, re);
        if (l.find("Z,1,") != std::string::npos) sawStart = true;
        if (l.find("Z,2,0,") != std::string::npos) sawStop = true;
        if (l.find("Z,4,") != std::string::npos) sawSecond = true;
    }
    t.check(allNumeric && sawStart && sawStop && sawSecond, "proc.log_codes_and_numbers_only");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    std::wstring processExe;
    if (argc >= 3 && std::wstring(argv[1]) == L"--process") processExe = argv[2];
    const std::wstring tmp = exe_dir() + L"\\tmp";
    CreateDirectoryW(tmp.c_str(), nullptr);

    TestRun t;
    auto guarded = [&](const char* name, auto&& fn) {
        try {
            fn();
        } catch (...) {
            t.check(false, name);
        }
    };
    guarded("event_loop.exception", [&] { test_event_loop(t); });
    guarded("security.exception", [&] { test_security(t, tmp); });
    guarded("envelope.exception", [&] { test_envelope(t); });
    guarded("pipe.exception", [&] { test_pipe(t); });
    guarded("log.exception", [&] { test_log(t, tmp); });
    if (!processExe.empty()) guarded("process.exception", [&] { test_process(t, processExe, tmp); });

    std::vector<std::string> failed;
    for (auto const& f : t.failures) failed.push_back(bridge::jstrA(f));
    bridge::JObj o;
    o.boolean("ok", t.failures.empty())
        .strA("suite", "service")
        .num("passed", t.passed)
        .raw("failed", bridge::jarray(failed));
    std::string line = o.dump() + "\n";
    fwrite(line.data(), 1, line.size(), stdout);
    fflush(stdout);
    return t.failures.empty() ? 0 : 1;
}
