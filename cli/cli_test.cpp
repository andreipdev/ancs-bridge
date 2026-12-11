// Offline tests for ancsbridge. A fake pipe server runs inside this executable on pipe names
// with a unique "--instance" suffix, so an installed ancsbridged.exe is never contacted. No
// Bluetooth API is used. The process-level tests run build\cli\ancsbridge.exe (next to this exe).
#include "cli/ipc_client.h"
#include "core/test_run.h"
#include <atomic>
#include <fcntl.h>
#include <io.h>
#include <mutex>
#include <thread>

using namespace bt::cli;
using bridge::TestRun;
namespace ipc = bt::ipc;

namespace {

// ---------------------------------------------------------------- helpers
std::vector<std::wstring> A(std::initializer_list<std::wstring> l) { return std::vector<std::wstring>(l); }

std::string req_of(std::initializer_list<std::wstring> l) {
    Parsed p = parse_args(A(l));
    return p.ok ? request_json(p) : std::string("<usage:") + p.error + ">";
}

bool rejects(std::initializer_list<std::wstring> l) {
    Parsed p = parse_args(A(l));
    return !p.ok;
}

bool has(std::string_view s, std::string_view needle) { return s.find(needle) != std::string_view::npos; }

bool ascii_one_line(std::string_view s) {
    for (char c : s) {
        auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u > 0x7E) return false;
    }
    return !s.empty() && s.front() == '{' && s.back() == '}';
}

std::wstring unique_suffix() {
    static int counter = 0;
    wchar_t b[32];
    swprintf_s(b, L"ct%lx%d", static_cast<unsigned long>(GetCurrentProcessId()), ++counter);
    return b;
}

std::string frame_of(int32_t exitCode, std::string const& body) {
    std::string f(8, '\0');
    auto n = static_cast<uint32_t>(body.size());
    auto e = static_cast<uint32_t>(exitCode);
    for (int i = 0; i < 4; ++i) {
        f[static_cast<size_t>(i)] = static_cast<char>((n >> (8 * i)) & 0xFF);
        f[static_cast<size_t>(4 + i)] = static_cast<char>((e >> (8 * i)) & 0xFF);
    }
    return f + body;
}

std::string header_only(uint32_t n, int32_t exitCode) {
    std::string f = frame_of(exitCode, "");
    for (int i = 0; i < 4; ++i) f[static_cast<size_t>(i)] = static_cast<char>((n >> (8 * i)) & 0xFF);
    return f;
}

// ---------------------------------------------------------------- fake pipe server
class FakeServer {
public:
    enum class Mode { Reply, Silent, CloseNoReply, Raw };

    std::wstring suffix = unique_suffix();
    Mode mode = Mode::Reply;
    int32_t exitCode = 0;
    std::string body = "{\"ok\":true}";
    std::string raw;
    std::wstring sddl;  // empty = this user + SYSTEM, as the real service
    DWORD maxInstances = 4;
    std::atomic<int> connections{0};

    ~FakeServer() { finish(); }

    bool start() {
        name_ = pipe_name(current_user_sid(), suffix);
        stop_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        HANDLE h = create_instance(true);
        if (h == INVALID_HANDLE_VALUE) return false;
        th_ = std::thread([this, h] { loop(h); });
        return true;
    }
    void finish() {
        if (stop_.valid()) SetEvent(stop_.get());
        if (th_.joinable()) th_.join();
    }
    std::vector<std::string> requests() {
        std::lock_guard<std::mutex> g(mu_);
        return requests_;
    }
    std::wstring const& name() const { return name_; }

private:
    std::wstring name_;
    Handle stop_;
    std::thread th_;
    std::mutex mu_;
    std::vector<std::string> requests_;

    HANDLE create_instance(bool first) {
        std::wstring sd = sddl.empty() ? L"D:P(A;;GA;;;" + current_user_sid() + L")(A;;GA;;;SY)" : sddl;
        PSECURITY_DESCRIPTOR psd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sd.c_str(), SDDL_REVISION_1, &psd, nullptr))
            return INVALID_HANDLE_VALUE;
        SECURITY_ATTRIBUTES sa{sizeof sa, psd, FALSE};
        HANDLE h = CreateNamedPipeW(name_.c_str(),
                                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
                                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, maxInstances,
                                    65536, 65536, 0, &sa);
        LocalFree(psd);
        return h;
    }
    bool stopped() const { return WaitForSingleObject(stop_.get(), 0) == WAIT_OBJECT_0; }

    // Runs one overlapped operation; false when it failed or the server is stopping.
    bool op(HANDLE h, int kind, void* buf, DWORD len, DWORD& done) {
        done = 0;
        Handle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        OVERLAPPED ov{};
        ov.hEvent = ev.get();
        BOOL ok = kind == 0 ? ConnectNamedPipe(h, &ov) : kind == 1 ? ReadFile(h, buf, len, nullptr, &ov) : WriteFile(h, buf, len, nullptr, &ov);
        if (!ok) {
            DWORD e = GetLastError();
            if (kind == 0 && e == ERROR_PIPE_CONNECTED) return true;
            if (e != ERROR_IO_PENDING) return false;
            HANDLE hs[2] = {ev.get(), stop_.get()};
            if (WaitForMultipleObjects(2, hs, FALSE, INFINITE) != WAIT_OBJECT_0) {
                CancelIoEx(h, &ov);
                GetOverlappedResult(h, &ov, &done, TRUE);
                return false;
            }
        }
        return GetOverlappedResult(h, &ov, &done, FALSE) != 0;
    }
    bool read_n(HANDLE h, std::string& out, size_t n) {
        out.assign(n, '\0');
        size_t got = 0;
        while (got < n) {
            DWORD done = 0;
            if (!op(h, 1, out.data() + got, static_cast<DWORD>(n - got), done) || done == 0) {
                out.resize(got);
                return false;
            }
            got += done;
        }
        return true;
    }
    bool write_all(HANDLE h, std::string const& data) {
        size_t put = 0;
        while (put < data.size()) {
            DWORD done = 0;
            if (!op(h, 2, const_cast<char*>(data.data() + put), static_cast<DWORD>(data.size() - put), done) || done == 0)
                return false;
            put += done;
        }
        return true;
    }
    void serve(HANDLE h) {
        std::string hdr, req;
        bool okHdr = read_n(h, hdr, 4);
        if (okHdr) {
            uint32_t n = detail::get_u32le(reinterpret_cast<uint8_t const*>(hdr.data()));
            if (n <= ipc::kMaxRequestBytes) read_n(h, req, n);
        }
        {
            std::lock_guard<std::mutex> g(mu_);
            requests_.push_back(hdr + req);
        }
        if (!okHdr) return;
        switch (mode) {
        case Mode::Reply:
            if (write_all(h, frame_of(exitCode, body))) FlushFileBuffers(h);
            break;
        case Mode::Raw:
            if (write_all(h, raw)) FlushFileBuffers(h);
            break;
        case Mode::Silent:
            WaitForSingleObject(stop_.get(), INFINITE);
            break;
        case Mode::CloseNoReply:
            break;
        }
    }
    void loop(HANDLE h) {
        for (;;) {
            Handle inst(h);
            DWORD done = 0;
            if (!op(inst.get(), 0, nullptr, 0, done)) return;
            ++connections;
            serve(inst.get());
            DisconnectNamedPipe(inst.get());
            inst.reset();
            if (stopped()) return;
            h = create_instance(false);
            if (h == INVALID_HANDLE_VALUE) return;
        }
    }
};

CallOptions fast() {
    CallOptions o;
    o.connectTimeoutMs = 300;
    o.callTimeoutMs = 400;
    return o;
}

// run() with "--instance <suffix>" prepended
int run_on(FakeServer const& s, std::vector<std::wstring> args, std::string& line, CallOptions const& o = {}) {
    args.insert(args.begin(), {L"--instance", s.suffix});
    return run(args, line, o);
}

// ---------------------------------------------------------------- process runner
struct ProcOut {
    bool started = false;
    DWORD exit = 0xFFFFFFFF;
    std::string out, err;
};

std::wstring exe_path() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf, n);
    return p.substr(0, p.find_last_of(L'\\') + 1) + L"ancsbridge.exe";
}

ProcOut run_exe(std::wstring const& args) {
    ProcOut r;
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE outR = nullptr, outW = nullptr, errR = nullptr, errW = nullptr;
    if (!CreatePipe(&outR, &outW, &sa, 0) || !CreatePipe(&errR, &errW, &sa, 0)) return r;
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0);
    Handle hOutR(outR), hOutW(outW), hErrR(errR), hErrW(errW);
    Handle nul(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr));
    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul.get();
    si.hStdOutput = outW;
    si.hStdError = errW;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe_path() + L"\" " + args;
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return r;
    r.started = true;
    Handle proc(pi.hProcess), thread(pi.hThread);
    hOutW.reset();
    hErrW.reset();
    nul.reset();
    auto drain = [](HANDLE h, std::string* dst) {
        char b[65536];
        DWORD n = 0;
        while (ReadFile(h, b, sizeof b, &n, nullptr) && n > 0) dst->append(b, n);
    };
    std::thread t1(drain, outR, &r.out), t2(drain, errR, &r.err);
    if (WaitForSingleObject(proc.get(), 60000) != WAIT_OBJECT_0) TerminateProcess(proc.get(), 99);
    GetExitCodeProcess(proc.get(), &r.exit);
    t1.join();
    t2.join();
    return r;
}

bool one_line(ProcOut const& p) {
    return p.out.size() >= 2 && p.out.back() == '\n' && p.out.find('\n') == p.out.size() - 1 &&
           ascii_one_line(std::string_view(p.out).substr(0, p.out.size() - 1)) && p.err.empty();
}

// ================================================================ tests
void test_parse_good(TestRun& t) {
    t.check(req_of({L"status"}) == R"({"v":2,"command":"status","opts":{}})", "parse.status");
    t.check(req_of({L"read"}) == R"({"v":2,"command":"read","opts":{}})", "parse.read_default");
    t.check(req_of({L"read", L"--max", L"200", L"--after-seq", L"1041"}) ==
                R"({"v":2,"command":"read","opts":{"max":"200","after-seq":"1041"}})",
            "parse.read_max_after");
    t.check(req_of({L"read", L"--after-seq", L"7", L"--max", L"1"}) ==
                R"({"v":2,"command":"read","opts":{"after-seq":"7","max":"1"}})",
            "parse.read_order_kept");
    t.check(req_of({L"ack", L"--keys", L"k2aa,k2bb"}) == R"({"v":2,"command":"ack","opts":{"keys":"k2aa,k2bb"}})",
            "parse.ack");
    t.check(req_of({L"prepare-dismiss", L"--handle", L"h2-_x"}) ==
                R"({"v":2,"command":"prepare-dismiss","opts":{"handle":"h2-_x"}})",
            "parse.prepare_dismiss");
    t.check(req_of({L"dismiss", L"--handle", L"h2x", L"--confirm", L"c1y", L"--reason", L"promotional"}) ==
                R"({"v":2,"command":"dismiss","opts":{"handle":"h2x","confirm":"c1y","reason":"promotional"}})",
            "parse.dismiss");
    t.check(req_of({L"devices"}) == R"({"v":2,"command":"devices","opts":{}})", "parse.devices");
    t.check(req_of({L"config", L"show"}) == R"({"v":2,"command":"config","opts":{"verb":"show"}})", "parse.config_show");
    t.check(req_of({L"config", L"set", L"--name", L"mode", L"--value", L"live"}) ==
                R"({"v":2,"command":"config","opts":{"verb":"set","name":"mode","value":"live"}})",
            "parse.config_set");
    t.check(req_of({L"config", L"add", L"--list", L"blocked-bundle-ids", L"--value", L"com.example.shop"}) ==
                R"({"v":2,"command":"config","opts":{"verb":"add","list":"blocked-bundle-ids","value":"com.example.shop"}})",
            "parse.config_add");
    t.check(req_of({L"config", L"remove", L"--list", L"allowed-negative-labels", L"--value", L"Clear"}) ==
                R"({"v":2,"command":"config","opts":{"verb":"remove","list":"allowed-negative-labels","value":"Clear"}})",
            "parse.config_remove");
    t.check(req_of({L"config", L"new-marker"}) == R"({"v":2,"command":"config","opts":{"verb":"new-marker"}})",
            "parse.config_new_marker");
    t.check(req_of({L"config", L"select-device", L"--tag", L"d3a91c04be17"}) ==
                R"({"v":2,"command":"config","opts":{"verb":"select-device","tag":"d3a91c04be17"}})",
            "parse.config_select_tag");
    t.check(req_of({L"config", L"select-device", L"--auto"}) ==
                R"({"v":2,"command":"config","opts":{"verb":"select-device","auto":"1"}})",
            "parse.config_select_auto_flag");
    t.check(req_of({L"diag", L"census"}) == R"({"v":2,"command":"diag","opts":{"verb":"census"}})", "parse.diag_census");
    t.check(req_of({L"purge", L"--all"}) == R"({"v":2,"command":"purge","opts":{"all":"1"}})" &&
                req_of({L"purge", L"--acked"}) == R"({"v":2,"command":"purge","opts":{"acked":"1"}})",
            "parse.purge_flags");
    t.check(req_of({L"service-stop"}) == R"({"v":2,"command":"service-stop","opts":{}})", "parse.service_stop");
    {
        Parsed p = parse_args(A({L"--instance", L"e2e", L"status"}));
        t.check(p.ok && p.instance == L"e2e" && request_json(p) == R"({"v":2,"command":"status","opts":{}})",
                "parse.instance_not_sent");
    }
    t.check(req_of({L"config", L"add", L"--list", L"x", L"--value", L"a\"b\\c"}) ==
                R"({"v":2,"command":"config","opts":{"verb":"add","list":"x","value":"a\"b\\c"}})",
            "parse.value_json_escaped");
    t.check(!rejects({L"ack", L"--keys", std::wstring(ipc::kMaxOptionValueBytes, L'k')}), "parse.value_8192_ok");
    {
        Parsed h = parse_args(A({L"help"})), v = parse_args(A({L"version"}));
        t.check(h.ok && h.kind == Kind::Help && v.ok && v.kind == Kind::Version, "parse.help_version_local");
    }
}

void test_parse_bad(TestRun& t) {
    t.check(rejects({}), "bad.empty");
    t.check(rejects({L"frobnicate"}) && parse_args(A({L"frobnicate"})).command == "unknown", "bad.unknown_command");
    t.check(rejects({L"STATUS"}), "bad.command_case");
    t.check(rejects({L"status", L"now"}), "bad.status_positional");
    t.check(rejects({L"status", L"--max", L"5"}), "bad.status_option");
    t.check(rejects({L"read", L"--bogus", L"1"}), "bad.unknown_option");
    t.check(rejects({L"read", L"--max"}), "bad.missing_value");
    t.check(rejects({L"read", L"--max", L"--after-seq", L"3"}), "bad.value_looks_like_option");
    t.check(rejects({L"read", L"--max", L"5", L"--max", L"6"}), "bad.duplicate_option");
    t.check(rejects({L"read", L"--max=5"}), "bad.equals_form");
    t.check(rejects({L"read", L"-max", L"5"}), "bad.single_dash");
    t.check(rejects({L"ack", L"--keys", L""}), "bad.empty_value");
    t.check(rejects({L"ack", L"--keys", L"k\x00e9"}), "bad.non_ascii_value");
    t.check(rejects({L"ack", L"--keys", L"k\tz"}) && rejects({L"ack", L"--keys", L"k\x007fz"}), "bad.control_char_value");
    t.check(rejects({L"ack", L"--keys", std::wstring(ipc::kMaxOptionValueBytes + 1, L'k')}), "bad.value_too_long");
    t.check(rejects({L"config"}), "bad.config_no_verb");
    t.check(rejects({L"config", L"bogus"}), "bad.config_bad_verb");
    t.check(rejects({L"config", L"--name", L"mode"}), "bad.config_option_before_verb");
    t.check(rejects({L"config", L"set", L"extra"}), "bad.config_extra_positional");
    t.check(rejects({L"diag"}) && rejects({L"diag", L"census", L"census"}), "bad.diag");
    t.check(rejects({L"purge", L"--all", L"yes"}), "bad.flag_with_value");
    t.check(rejects({L"--instance"}) && rejects({L"--instance", L"x"}), "bad.instance_missing");
    t.check(rejects({L"--instance", L"abcdefghijklmnopq", L"status"}) && !rejects({L"--instance", L"abcdefghijklmnop", L"status"}),
            "bad.instance_length");
    t.check(rejects({L"--instance", L"a-b", L"status"}) && rejects({L"--instance", L"a\x00e9", L"status"}),
            "bad.instance_charset");
    t.check(rejects({L"--instance", L"x", L"--instance", L"y", L"status"}), "bad.instance_duplicate");
    t.check(rejects({L"status", L"--instance", L"x"}), "bad.instance_after_command");
    t.check(rejects({L"help", L"read"}) && rejects({L"version", L"--max", L"1"}), "bad.help_version_args");
    t.check(rejects({L"--help"}), "bad.unknown_global_option");
    t.check(rejects({L"dismiss", L"--handle", L"h", L"--confirm", L"c", L"--reason", L"promotional", L"--reason", L"x"}),
            "bad.dismiss_duplicate");
    t.check(parse_args(A({})).command == "none" && parse_args(A({L"read", L"--x"})).command == "read",
            "bad.command_field");
    {
        Parsed p = parse_args(A({L"read", L"--bogus", L"1"}));
        t.check(usage_line(p) ==
                    R"({"ok":false,"schema":"ancs-bridge/1","command":"read","error":{"code":"usage","message":"unknown option for read","details":{"argument":"--bogus"}},"sideEffects":false})",
                "bad.usage_line_shape");
    }
    {
        Parsed p = parse_args(A({L"ack", L"--k\x00e9ys", L"1"}));
        t.check(!p.ok && ascii_one_line(usage_line(p)), "bad.usage_line_ascii");
    }
}

void test_local(TestRun& t) {
    FakeServer s;
    bool up = s.start();
    std::string line;
    int c1 = run_on(s, {L"help"}, line);
    bool helpOk = c1 == 0 && ascii_one_line(line) && has(line, R"("ok":true)") && has(line, R"("command":"help")");
    for (auto const& c : ipc::kCommands) helpOk = helpOk && has(line, std::string("\"name\":\"") + c.name + "\"");
    t.check(helpOk && has(line, R"("sideEffects":false)"), "local.help");
    int c2 = run_on(s, {L"version"}, line);
    t.check(c2 == 0 && line == R"({"ok":true,"schema":"ancs-bridge/1","command":"version","version":"0.1.0","protocol":2,"sideEffects":false})",
            "local.version");
    int c3 = run_on(s, {L"read", L"--bogus", L"1"}, line);
    t.check(c3 == kExitUsage && has(line, R"("code":"usage")"), "local.usage_exit_2");
    // all four options are allowed for "config set" by the table; 8192 quotes each escape to 16 KB
    std::wstring q(ipc::kMaxOptionValueBytes, L'"');
    int c4 = run_on(s, {L"config", L"set", L"--name", q, L"--value", q, L"--list", q, L"--tag", q}, line);
    t.check(c4 == kExitUsage && has(line, "arguments too long"), "local.request_too_big");
    Sleep(50);
    t.check(up && s.connections == 0, "local.nothing_sent");
}

void test_ipc(TestRun& t) {
    std::string line;
    {  // envelope bytes and pass-through
        FakeServer s;
        s.exitCode = 0;
        s.body = R"({"ok":true,"schema":"ancs-bridge/1","command":"read","items":[]})";
        bool up = s.start();
        int code = run_on(s, {L"read", L"--max", L"200"}, line);
        s.finish();
        auto reqs = s.requests();
        std::string env = R"({"v":2,"command":"read","opts":{"max":"200"}})";
        std::string expect = std::string(1, static_cast<char>(env.size())) + std::string(3, '\0') + env;
        t.check(up && code == 0 && line == s.body, "ipc.passthrough_ok");
        t.check(reqs.size() == 1 && reqs[0] == expect, "ipc.request_frame_bytes");
    }
    {  // every exit code 1..7 passes through unchanged
        bool all = true;
        for (int e = 1; e <= 7; ++e) {
            FakeServer s;
            s.exitCode = e;
            s.body = "{\"ok\":false,\"error\":{\"code\":\"x" + std::to_string(e) + "\"}}";
            all = all && s.start();
            int code = run_on(s, {L"status"}, line);
            all = all && code == e && line == s.body;
        }
        t.check(all, "ipc.exit_codes_passthrough");
    }
    {  // 3 MB body
        FakeServer s;
        s.exitCode = 0;
        s.body = "{\"pad\":\"" + std::string(3 * 1024 * 1024, 'x') + "\"}";
        bool up = s.start();
        int code = run_on(s, {L"read"}, line);
        t.check(up && code == 0 && line == s.body, "ipc.body_3mb");
    }
    {  // 200 keys
        std::string keys;
        for (int i = 0; i < bt::kMaxAckKeys; ++i) {
            char k[32];
            sprintf_s(k, "k2%020d", i);
            keys += (i ? "," : "") + std::string(k);
        }
        FakeServer s;
        s.body = R"({"ok":true,"command":"ack","acked":200})";
        bool up = s.start();
        int code = run_on(s, {L"ack", L"--keys", bridge::widen_ascii(keys)}, line);
        s.finish();
        auto reqs = s.requests();
        t.check(up && code == 0 && line == s.body && reqs.size() == 1 &&
                    has(reqs[0], R"({"v":2,"command":"ack","opts":{"keys":")" + keys + "\"}}"),
                "ipc.ack_200_keys");
    }
    {  // not running
        std::string l2;
        int code = run({L"--instance", unique_suffix(), L"status"}, l2);
        t.check(code == kExitService &&
                    l2 == R"({"ok":false,"schema":"ancs-bridge/1","command":"status","error":{"code":"service_not_running","message":"the ancsbridged service is not running","details":{"reason":"no_pipe","win32":2}},"sideEffects":false})",
                "ipc.not_running");
    }
    {  // pipe DACL excludes this user
        FakeServer s;
        s.sddl = L"D:P(A;;GA;;;SY)";
        bool up = s.start();
        int code = run_on(s, {L"status"}, line, fast());
        t.check(up && code == kExitService && has(line, R"("code":"service_unreachable")") && has(line, "access_denied"),
                "ipc.access_denied");
    }
    {  // server owner is not the expected user
        FakeServer s;
        bool up = s.start();
        CallOptions o = fast();
        o.expectedOwnerSid = L"S-1-5-18";
        int code = run_on(s, {L"dismiss", L"--handle", L"h", L"--confirm", L"c", L"--reason", L"promotional"}, line, o);
        s.finish();
        auto reqs = s.requests();
        t.check(up && code == kExitService && has(line, R"("code":"service_unreachable")") && has(line, "owner_mismatch") &&
                    has(line, R"("sideEffects":false)"),
                "ipc.owner_mismatch");
        t.check(reqs.size() <= 1 && (reqs.empty() || reqs[0].empty()), "ipc.owner_mismatch_nothing_sent");
    }
    {  // all instances busy: connect timeout
        FakeServer s;
        s.maxInstances = 1;
        s.mode = FakeServer::Mode::Silent;
        bool up = s.start();
        Handle holder(CreateFileW(s.name().c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
        uint64_t t0 = GetTickCount64();
        int code = run_on(s, {L"status"}, line, fast());
        uint64_t ms = GetTickCount64() - t0;
        holder.reset();
        t.check(up && code == kExitService && has(line, R"("code":"service_busy")") && has(line, "connect_timeout") &&
                    !has(line, "requestSent") && ms >= 250 && ms < 3000,
                "ipc.busy_connect_timeout");
    }
    {  // server never answers: reply timeout, mutating command reports possible side effects
        FakeServer s;
        s.mode = FakeServer::Mode::Silent;
        bool up = s.start();
        uint64_t t0 = GetTickCount64();
        int code = run_on(s, {L"ack", L"--keys", L"k2a"}, line, fast());
        uint64_t ms = GetTickCount64() - t0;
        t.check(up && code == kExitService && has(line, R"("code":"service_busy")") && has(line, "reply_timeout") &&
                    has(line, R"("requestSent":true)") && has(line, R"("sideEffects":true)") && ms >= 350 && ms < 5000,
                "ipc.silent_server_timeout");
    }
    {  // silent server, read-only command
        FakeServer s;
        s.mode = FakeServer::Mode::Silent;
        bool up = s.start();
        int code = run_on(s, {L"read"}, line, fast());
        t.check(up && code == kExitService && has(line, R"("sideEffects":false)"), "ipc.silent_server_read_only");
    }
    auto raw_case = [&](std::string raw, const char* reason) {
        FakeServer s;
        s.mode = FakeServer::Mode::Raw;
        s.raw = std::move(raw);
        bool up = s.start();
        std::string l;
        int code = run_on(s, {L"status"}, l, fast());
        return up && code == kExitInternal && has(l, R"("code":"internal")") && has(l, reason) && ascii_one_line(l);
    };
    {
        std::string f = frame_of(0, std::string(100, 'x'));
        t.check(raw_case(f.substr(0, 18), "short_frame"), "ipc.short_body");
    }
    t.check(raw_case(std::string("\x05\x00\x00", 3), "short_frame"), "ipc.short_header");
    t.check(raw_case(header_only(0, 0), "bad_length"), "ipc.zero_length");
    t.check(raw_case(header_only(ipc::kMaxResponseBytes + 1, 0), "bad_length"), "ipc.oversize_length");
    t.check(raw_case(frame_of(9, "{}"), "bad_exit_code") && raw_case(frame_of(-1, "{}"), "bad_exit_code"),
            "ipc.bad_exit_code");
    t.check(raw_case(frame_of(0, "{\"t\":\"\xc3\xa9\"}"), "bad_body"), "ipc.non_ascii_body");
    t.check(raw_case(frame_of(0, "{\"a\":1}\n{\"b\":2}"), "bad_body"), "ipc.multi_line_body");
    t.check(raw_case(frame_of(0, "ok"), "bad_body") && raw_case(frame_of(0, "[1]"), "bad_body"), "ipc.body_not_object");
    {  // closes without answering
        FakeServer s;
        s.mode = FakeServer::Mode::CloseNoReply;
        bool up = s.start();
        int code = run_on(s, {L"status"}, line, fast());
        t.check(up && code == kExitService && has(line, R"("code":"service_unreachable")") && has(line, "closed_without_reply"),
                "ipc.closed_without_reply");
    }
    {  // pipe names
        t.check(pipe_name(L"S-1-5-21-1", L"") == L"\\\\.\\pipe\\ancsbridge-S-1-5-21-1" &&
                    pipe_name(L"S-1-5-21-1", L"e2e") == L"\\\\.\\pipe\\ancsbridge-S-1-5-21-1-e2e",
                "ipc.pipe_name");
        t.check(current_user_sid().rfind(L"S-1-5-", 0) == 0, "ipc.current_user_sid");
    }
    t.check(valid_body("{}") && !valid_body("{") && !valid_body("") && !valid_body("{\t}") && !valid_body(" {}"),
            "ipc.valid_body");
    {  // second server on the same name cannot be created (first-instance flag), so squatting fails
        FakeServer a;
        bool up = a.start();
        FakeServer b;
        b.suffix = a.suffix;
        t.check(up && !b.start(), "ipc.first_instance_exclusive");
    }
}

void test_process(TestRun& t) {
    if (GetFileAttributesW(exe_path().c_str()) == INVALID_FILE_ATTRIBUTES) {
        t.check(false, "proc.exe_missing");
        return;
    }
    {
        FakeServer s;
        s.exitCode = 6;
        s.body = R"({"ok":false,"schema":"ancs-bridge/1","command":"status","error":{"code":"link_not_ready"},"sideEffects":false})";
        bool up = s.start();
        auto p = run_exe(L"--instance " + s.suffix + L" status");
        t.check(up && p.started && p.exit == 6 && p.out == s.body + "\n" && p.err.empty(), "proc.passthrough");
    }
    {
        auto p = run_exe(L"read --bogus 1");
        t.check(p.exit == 2 && one_line(p) && has(p.out, R"("code":"usage")"), "proc.usage");
    }
    {
        auto p = run_exe(L"");
        t.check(p.exit == 2 && one_line(p) && has(p.out, R"("command":"none")"), "proc.no_args");
    }
    {
        auto p = run_exe(L"--instance " + unique_suffix() + L" read --max 5");
        t.check(p.exit == 3 && one_line(p) && has(p.out, R"("code":"service_not_running")"), "proc.not_running");
    }
    {
        auto p = run_exe(L"help");
        t.check(p.exit == 0 && one_line(p) && has(p.out, R"("command":"help")"), "proc.help");
    }
    {
        auto p = run_exe(L"version");
        t.check(p.exit == 0 && one_line(p) && has(p.out, R"("version":"0.1.0")"), "proc.version");
    }
    {
        auto p = run_exe(L"ack --keys k\x00e9\x202e");
        t.check(p.exit == 2 && one_line(p), "proc.non_ascii_arg_ascii_output");
    }
    {
        FakeServer s;
        s.mode = FakeServer::Mode::Raw;
        s.raw = frame_of(0, "{\"t\":\"\xc3\xa9\"}");
        bool up = s.start();
        auto p = run_exe(L"--instance " + s.suffix + L" read");
        t.check(up && p.exit == 1 && one_line(p) && has(p.out, R"("code":"internal")"), "proc.non_ascii_body");
    }
    {
        FakeServer s;
        s.body = "{\"pad\":\"" + std::string(3 * 1024 * 1024, 'y') + "\"}";
        bool up = s.start();
        auto p = run_exe(L"--instance " + s.suffix + L" read --max 200");
        t.check(up && p.exit == 0 && p.out == s.body + "\n" && p.err.empty(), "proc.body_3mb");
    }
}

}  // namespace

int wmain() {
    _setmode(_fileno(stdout), _O_BINARY);
    TestRun t;
    try {
        test_parse_good(t);
        test_parse_bad(t);
        test_local(t);
        test_ipc(t);
        test_process(t);
    } catch (...) {
        t.check(false, "exception");
    }
    std::vector<std::string> failed;
    for (auto const& f : t.failures) failed.push_back(bridge::jstrA(f));
    bridge::JObj o;
    o.boolean("ok", t.failures.empty()).strA("suite", "cli").num("passed", t.passed).raw("failed", bridge::jarray(failed));
    std::string s = o.dump() + "\n";
    fwrite(s.data(), 1, s.size(), stdout);
    fflush(stdout);
    return t.failures.empty() ? 0 : 1;
}
