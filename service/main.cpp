// ancsbridged.exe - ancs-bridge service host.
//
// /SUBSYSTEM:WINDOWS, no visible window, no console, no tray icon. One instance per user (and
// per --instance suffix). Threads:
//   main     hidden top-level window + message loop: service-stop requests, session end, resume
//   engine   bt::svc::EventLoop: every engine, store and transport call runs here
//   pipe x4  bt::svc::IpcServer: frames, identity checks, envelope parsing; posts to the engine
//
// Arguments (all for tests only):
//   --data-dir <path>        data folder (default: <folder above the exe>\data)
//   --fake-phone <scenario>  offline fake iPhone (FakePhone::scenario); no Bluetooth code runs.
//                            Requires --data-dir, so fake items can never enter the real queue.
//   --instance <suffix>      1..16 of [A-Za-z0-9], appended to the mutex and pipe names
//   --stderr-log             also copy service.log lines to an inherited stderr handle
//
// Exit codes: 0 clean stop or second instance, 1 fatal error, 2 bad arguments.
#include "service/event_loop.h"
#include "service/file_log.h"
#include "service/ipc_server.h"
#include "service/pipe_security.h"
#include "ancs/ids.h"
#include "store/config_file.h"
#include "store/queue_store.h"
#include "engine/engine.h"
#include "engine/fake_phone.h"
#include "transport/winrt_transport.h"
#include <shellapi.h>
#include <shlobj.h>
#include <knownfolders.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")  // FOLDERID_Profile

namespace {

using namespace bt;
using namespace bt::svc;

constexpr UINT kMsgShutdown = WM_APP + 1;
constexpr uint32_t kShutdownBudgetMs = 10000;  // total shutdown budget
constexpr uint32_t kIpcDrainMs = 5000;         // finish in-flight requests
constexpr uint32_t kEngineStartMs = 10000;
constexpr const wchar_t* kWindowClass = L"AncsBridgeHostWindow";

// LogEvent::service_fatal, b = where
namespace fatal_where {
constexpr int64_t engine_thread = 1, engine_start = 2, ipc_start = 3, stop_timeout = 4, main_thread = 5, window = 6,
                  fake_phone = 7;
}

struct HostArgs {
    std::wstring dataDir, fakePhone, instance;
    bool stderrLog = false;
};

void stderr_note(bool enabled, std::string_view msg) {
    if (!enabled) return;
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    std::string line = "ancsbridged: ";
    line += msg;
    line += "\r\n";
    DWORD n = 0;
    WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &n, nullptr);
}

bool parse_args(int argc, wchar_t** argv, HostArgs& a, std::string& why) {
    auto take = [&](int& i, std::wstring& dst, const char* name) -> bool {
        if (!dst.empty()) {
            why = std::string("duplicate ") + name;
            return false;
        }
        if (i + 1 >= argc || argv[i + 1][0] == L'\0') {
            why = std::string("missing value for ") + name;
            return false;
        }
        dst = argv[++i];
        return true;
    };
    for (int i = 1; i < argc; ++i) {
        std::wstring s = argv[i];
        if (s == L"--data-dir") {
            if (!take(i, a.dataDir, "--data-dir")) return false;
        } else if (s == L"--fake-phone") {
            if (!take(i, a.fakePhone, "--fake-phone")) return false;
            if (!is_name_token(a.fakePhone, 32)) {
                why = "invalid --fake-phone scenario name";
                return false;
            }
        } else if (s == L"--instance") {
            if (!take(i, a.instance, "--instance")) return false;
            if (!valid_instance_suffix(a.instance)) {
                why = "invalid --instance (1 to 16 letters or digits)";
                return false;
            }
        } else if (s == L"--stderr-log") {
            if (a.stderrLog) {
                why = "duplicate --stderr-log";
                return false;
            }
            a.stderrLog = true;
        } else {
            why = "unknown argument";
            return false;
        }
    }
    if (!a.fakePhone.empty() && a.dataDir.empty()) {
        why = "--fake-phone requires --data-dir";
        return false;
    }
    return true;
}

// <install folder>\data, where the installed service runs as <install folder>\dist\ancsbridged.exe.
std::wstring default_data_dir() {
    std::wstring exe(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
        if (n == 0) return {};
        if (n < exe.size()) { exe.resize(n); break; }
        if (exe.size() >= 32768) return {};
        exe.resize(exe.size() * 2);
    }
    auto slash = exe.find_last_of(L'\\');
    if (slash == std::wstring::npos) return {};
    std::wstring dir = exe.substr(0, slash);
    auto up = dir.find_last_of(L'\\');
    if (up == std::wstring::npos) return {};
    return dir.substr(0, up) + L"\\data";
}

std::wstring full_path(std::wstring const& path) {
    DWORD n = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (n == 0) return {};
    std::wstring out(n, L'\0');
    n = GetFullPathNameW(path.c_str(), n, out.data(), nullptr);
    if (n == 0 || n >= out.size()) return {};
    out.resize(n);
    return out;
}

class Signal {
public:
    void set() {
        std::lock_guard<std::mutex> lk(mu_);
        done_ = true;
        cv_.notify_all();
    }
    bool wait(uint32_t ms) {
        std::unique_lock<std::mutex> lk(mu_);
        return cv_.wait_for(lk, std::chrono::milliseconds(ms), [&] { return done_; });
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool done_ = false;
};

class Host {
public:
    int run(HINSTANCE inst, HostArgs const& args) {
        args_ = args;
        if (!current_user(user_)) {
            stderr_note(args_.stderrLog, "cannot read the user SID");
            return 1;
        }
        const std::wstring sid = user_.str();

        // ---- single instance (Local\ancsbridge-<SID>[-suffix]); a second instance exits 0
        SecurityAttributes msa;
        if (!msa.init(pipe_sddl(sid))) return 1;
        UniqueHandle mutex(CreateMutexW(msa.get(), FALSE, mutex_name(sid, args_.instance).c_str()));
        DWORD mutexErr = GetLastError();
        dir_ = args_.dataDir.empty() ? default_data_dir() : full_path(args_.dataDir);
        if (!mutex.valid() || mutexErr == ERROR_ALREADY_EXISTS) {
            note_second_instance();
            return 0;
        }
        if (dir_.empty()) {
            stderr_note(args_.stderrLog, "cannot resolve the data directory");
            return 1;
        }

        // ---- data directory (protected DACL), log, store, configuration
        DWORD err = 0;
        if (!create_protected_dir(dir_, user_, err)) {
            stderr_note(args_.stderrLog, "cannot create the data directory");
            return 1;
        }
        if (!log_.open(dir_, FileLog::kDefaultCapBytes, args_.stderrLog)) {
            stderr_note(args_.stderrLog, "cannot open service.log");
            return 1;
        }
        const uint64_t startTicks = loop_.now_ticks();
        log_.event(LogEvent::service_start, GetCurrentProcessId(), args_.fakePhone.empty() ? 0 : 1,
                   args_.instance.empty() ? 0 : 1);

        store_ = make_file_store(log_);
        std::string why;
        if (!store_ || !store_->open(dir_, why)) {
            log_.event(LogEvent::store_error, 1);
            return 1;
        }
        if (!load_config(dir_, config_, why)) {
            log_.event(LogEvent::config_error, 1);
            store_->close();
            return 1;
        }
        log_.event(LogEvent::config_loaded, config_.mode == L"live" ? 1 : 0,
                   config_.dismiss == L"enabled" ? 2 : config_.dismiss == L"synthetic-only" ? 1 : 0);

        // ---- hidden top-level window (a message-only window would not get session-end or
        //      power broadcasts)
        if (!create_window(inst)) {
            log_.event(LogEvent::service_fatal, static_cast<int64_t>(GetLastError()), fatal_where::window);
            store_->close();
            return 1;
        }

        // ---- engine thread, transport, engine
        loop_.set_fatal_handler([this](int32_t hr) { fatal(hr, fatal_where::engine_thread); });
        loop_.start();
        Post post = loop_.poster();
        if (!args_.fakePhone.empty()) {
            auto fake = FakePhone::scenario(bridge::utf8(args_.fakePhone), post);
            if (!fake) {
                log_.event(LogEvent::service_fatal, 0, fatal_where::fake_phone);
                stderr_note(args_.stderrLog, "unknown --fake-phone scenario");
                shutdown();
                return 2;
            }
            transport_ = std::move(fake);
        } else {
            IStore* store = store_.get();
            transport_ = make_winrt_transport(post, log_, [store](std::wstring_view deviceId) {
                return ids::device_tag(store->hmac_key(), deviceId);
            });
        }

        EngineDeps deps;
        deps.transport = transport_.get();
        deps.store = store_.get();
        deps.clock = &loop_;
        deps.timers = &loop_;
        deps.log = &log_;
        deps.config = config_;
        deps.saveConfig = [dir = dir_](BtConfig const& c) { return save_config(dir, c); };
        deps.requestShutdown = [hwnd = hwnd_] { PostMessageW(hwnd, kMsgShutdown, 0, 0); };
        deps.processStartTicks = startTicks;
        engine_ = make_engine(deps);

        auto started = std::make_shared<std::pair<bool, std::string>>(false, std::string());
        IEngine* engine = engine_.get();
        engineStartAttempted_ = true;
        if (!loop_.run_sync([engine, started] { started->first = engine->start(started->second); }, kEngineStartMs)) {
            log_.event(LogEvent::service_fatal, 0, fatal_where::engine_start);
            hard_exit(1);
        }
        if (!started->first) {
            log_.event(LogEvent::service_fatal, 1, fatal_where::engine_start);
            shutdown();
            return 1;
        }

        // ---- pipe server
        ipc_ = std::make_unique<IpcServer>(log_);
        if (!ipc_->start(pipe_name(sid, args_.instance), user_,
                         [this](Request req, IpcServer::Reply reply) { dispatch(std::move(req), std::move(reply)); },
                         err)) {
            log_.event(LogEvent::service_fatal, static_cast<int64_t>(err), fatal_where::ipc_start);
            shutdown();
            return 1;
        }

        // ---- run
        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!shutDown_) exitCode_ = shutdown();
        return exitCode_;
    }

private:
    // Second instance: one log line if the folder is already there, then exit 0.
    void note_second_instance() {
        if (dir_.empty()) return;
        DWORD attrs = GetFileAttributesW(dir_.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) return;
        FileLog once;
        if (once.open(dir_)) once.event(LogEvent::second_instance, GetCurrentProcessId());
    }

    bool create_window(HINSTANCE inst) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof wc;
        wc.lpfnWndProc = &Host::wnd_proc;
        wc.hInstance = inst;
        wc.lpszClassName = kWindowClass;
        if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
        hwnd_ = CreateWindowExW(WS_EX_TOOLWINDOW, kWindowClass, L"ancsbridged", WS_POPUP, 0, 0, 0, 0, nullptr, nullptr,
                                inst, this);
        return hwnd_ != nullptr;
    }

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        }
        auto* self = reinterpret_cast<Host*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (self) return self->on_message(hwnd, msg, wp, lp);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    LRESULT on_message(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        switch (msg) {
        case kMsgShutdown:  // "service-stop" from the engine
        case WM_CLOSE:      // e.g. taskkill without /F
            if (!shutDown_) {
                exitCode_ = shutdown();
                PostQuitMessage(exitCode_);
            }
            return 0;
        case WM_QUERYENDSESSION:
            return TRUE;
        case WM_ENDSESSION:
            if (wp && !shutDown_) {  // the session really ends: flush and exit before returning
                exitCode_ = shutdown();
                PostQuitMessage(exitCode_);
            }
            return 0;
        case WM_POWERBROADCAST:
            if (wp == PBT_APMRESUMEAUTOMATIC && !shutDown_ && transport_) {
                ITransport* t = transport_.get();
                log_.event(LogEvent::session_restart, 1);
                loop_.post([t] { t->restart_session(); });
            }
            return TRUE;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
    }

    // Pipe thread -> engine thread. If the engine thread no longer takes work, answer busy.
    void dispatch(Request req, IpcServer::Reply reply) {
        IEngine* engine = engine_.get();
        bool posted = loop_.post([engine, req = std::move(req), reply]() mutable { engine->handle(req, reply); });
        if (!posted) {
            Response r;
            r.exitCode = 3;
            r.json = error_line("", "service_busy", L"the service is shutting down");
            reply(std::move(r));
        }
    }

    // Runs begin(done) on the engine thread and waits for done, at most ms.
    bool await_on_loop(std::function<void(std::function<void()>)> begin, uint32_t ms) {
        auto sig = std::make_shared<Signal>();
        bool posted = loop_.post([begin = std::move(begin), sig] { begin([sig] { sig->set(); }); });
        return posted && sig->wait(ms);
    }

    uint32_t remaining(uint64_t deadline, uint32_t reserveMs, uint32_t minMs = 250) const {
        uint64_t now = GetTickCount64();
        uint64_t left = deadline > now ? deadline - now : 0;
        left = left > reserveMs ? left - reserveMs : 0;
        return static_cast<uint32_t>(left < minMs ? minMs : left);
    }

    // Graceful stop: stop accepting, finish in-flight requests (5 s), engine
    // shutdown, transport stop, close the store, end the engine thread. Budget 10 s.
    int shutdown() {
        if (shutDown_) return exitCode_;
        shutDown_ = true;
        const uint64_t t0 = GetTickCount64();
        const uint64_t deadline = t0 + kShutdownBudgetMs;
        bool clean = true;

        if (ipc_) clean = ipc_->stop(kIpcDrainMs) && clean;
        if (engine_ && engineStartAttempted_) {
            IEngine* e = engine_.get();
            clean = await_on_loop([e](std::function<void()> done) { e->shutdown(std::move(done)); },
                                  remaining(deadline, 2000)) && clean;
        }
        if (transport_ && engineStartAttempted_) {
            ITransport* t = transport_.get();
            clean = await_on_loop([t](std::function<void()> done) { t->stop(std::move(done)); },
                                  remaining(deadline, 1000)) && clean;
        }
        if (store_) {
            IStore* s = store_.get();
            if (!loop_.run_sync([s] { s->close(); }, remaining(deadline, 500, 500))) clean = false;
        }
        if (!loop_.stop(remaining(deadline, 0, 500))) {
            log_.event(LogEvent::service_fatal, 0, fatal_where::stop_timeout);
            hard_exit(1);
        }
        log_.event(LogEvent::service_stop, clean ? 0 : 1, static_cast<int64_t>(GetTickCount64() - t0));
        log_.close();
        return clean ? 0 : 1;
    }

    // Unhandled exception on the engine thread (called there): log, close the store, exit 1 so
    // that Task Scheduler restarts the service.
    void fatal(int32_t hr, int64_t where) {
        log_.event(LogEvent::service_fatal, hr, where);
        if (store_) {
            try {
                store_->close();
            } catch (...) {
            }
        }
        hard_exit(1);
    }

    [[noreturn]] void hard_exit(UINT code) {
        log_.close();
        TerminateProcess(GetCurrentProcess(), code);
        ExitProcess(code);
    }

public:
    // Last resort for an exception on the main thread.
    [[noreturn]] void main_thread_fatal(int32_t hr) {
        log_.event(LogEvent::service_fatal, hr, fatal_where::main_thread);
        hard_exit(1);
    }

private:
    HostArgs args_;
    Sid user_;
    std::wstring dir_;
    FileLog log_;
    std::unique_ptr<IStore> store_;
    BtConfig config_;
    EventLoop loop_;
    std::unique_ptr<ITransport> transport_;
    std::unique_ptr<IEngine> engine_;
    std::unique_ptr<IpcServer> ipc_;
    HWND hwnd_ = nullptr;
    bool engineStartAttempted_ = false;
    bool shutDown_ = false;
    int exitCode_ = 0;
};

}  // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    HostArgs args;
    std::string why;
    bool ok = parse_args(argc, argv, args, why);
    LocalFree(argv);
    if (!ok) {
        stderr_note(args.stderrLog, why);
        return 2;
    }
    // Deliberately never destroyed: after shutdown the process exits, and a late thread-pool
    // callback can then never reach a destroyed object.
    auto* host = new Host();
    try {
        return host->run(inst, args);
    } catch (...) {
        host->main_thread_fatal(bt::svc::current_exception_hresult());
    }
}
