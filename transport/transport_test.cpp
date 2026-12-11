// ancs-bridge: transport tests. Offline only.
//
// HARD RULE: this executable never activates a Bluetooth, Enumeration or Radios class.
// winrt_transport.h is included so the headers compile together and make_winrt_transport
// links, but neither make_winrt_transport nor any wrt:: class is ever called or constructed.
// The controller (the transport sequence) is exercised against FakeBackend.
#include "transport/winrt_transport.h"
#include "core/test_run.h"

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <thread>

using namespace bt;
using namespace bt::transport;

namespace {

// ------------------------------------------------------------------ engine-thread stand-in
struct Loop {
    std::mutex m;
    std::condition_variable cv;
    std::deque<std::function<void()>> q;
    std::atomic<int> posted{0};
    Post post() {
        return [this](std::function<void()> f) {
            {
                std::lock_guard<std::mutex> g(m);
                q.push_back(std::move(f));
            }
            ++posted;
            cv.notify_all();
        };
    }
    bool run_one(int waitMs) {
        std::function<void()> f;
        {
            std::unique_lock<std::mutex> l(m);
            if (q.empty() && waitMs > 0) cv.wait_for(l, std::chrono::milliseconds(waitMs));
            if (q.empty()) return false;
            f = std::move(q.front());
            q.pop_front();
        }
        f();
        return true;
    }
    bool pump_until(std::function<bool()> const& pred, int ms = 4000) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < end) {
            if (pred()) return true;
            run_one(5);
        }
        return pred();
    }
    void pump_for(int ms) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < end) run_one(5);
    }
};

// ------------------------------------------------------------------ recording sink and log
struct Rec : ITransportSink {
    DWORD engineThread = GetCurrentThreadId();
    bool offThread = false;
    std::vector<LinkInfo> links;
    std::vector<std::string> order;
    std::vector<std::pair<char, Bytes>> values;
    struct W { uint32_t token; WriteResult r; uint8_t att; uint32_t hr; };
    std::vector<W> writes;
    struct P { uint32_t token; ProbeResult r; uint32_t hr; };
    std::vector<P> probes;
    std::vector<std::pair<uint32_t, std::vector<DeviceDesc>>> devices;
    void check_thread() {
        if (GetCurrentThreadId() != engineThread) offThread = true;
    }
    void on_link(LinkInfo const& info) override {
        check_thread();
        links.push_back(info);
        order.push_back(std::string("link:") + link_name(info.state));
    }
    void on_source(Bytes const& v) override {
        check_thread();
        values.emplace_back('s', v);
        order.push_back("src");
    }
    void on_data(Bytes const& v) override {
        check_thread();
        values.emplace_back('d', v);
        order.push_back("data");
    }
    void on_write_done(uint32_t token, WriteResult r, uint8_t att, uint32_t hr) override {
        check_thread();
        writes.push_back({token, r, att, hr});
        order.push_back("write:" + std::to_string(token));
    }
    void on_probe_done(uint32_t token, ProbeResult r, uint32_t hr) override {
        check_thread();
        probes.push_back({token, r, hr});
        order.push_back("probe:" + std::to_string(token));
    }
    void on_devices(uint32_t token, std::vector<DeviceDesc> const& d) override {
        check_thread();
        devices.emplace_back(token, d);
    }
    int count_state(Link s) const {
        int n = 0;
        for (auto const& l : links) n += l.state == s;
        return n;
    }
    Link last() const { return links.empty() ? Link::stopped : links.back().state; }
    size_t total() const { return links.size() + values.size() + writes.size() + probes.size() + devices.size(); }
};

struct RecLog : ILog {
    DWORD engineThread = GetCurrentThreadId();
    bool offThread = false;
    struct E { LogEvent e; int64_t a, b, c; };
    std::vector<E> events;
    void event(LogEvent e, int64_t a, int64_t b, int64_t c) override {
        if (GetCurrentThreadId() != engineThread) offThread = true;
        events.push_back({e, a, b, c});
    }
    void audit_dismiss(std::string_view, std::wstring_view, std::string_view) override {}
    bool has(LogEvent e) const {
        for (auto const& x : events)
            if (x.e == e) return true;
        return false;
    }
    E const* find(LogEvent e) const {
        for (auto const& x : events)
            if (x.e == e) return &x;
        return nullptr;
    }
};

std::string narrow(std::wstring_view w) {
    std::string s;
    for (wchar_t c : w) s.push_back(static_cast<char>(c));
    return s;
}
std::string hexs(Bytes const& b) { return bridge::hex(b.data(), b.size()); }

// ------------------------------------------------------------------ fake backend
struct Fake : IBackend {
    std::mutex m;
    struct Call { std::string name; uint64_t at; };
    std::vector<Call> calls;
    std::shared_ptr<EventsGate> gate;
    std::atomic<bool> radioOk{true};
    std::vector<DevEntry> devs;
    std::atomic<bool> enumd{true};
    std::atomic<bool> conn{true};
    std::atomic<bool> stale{false};
    std::atomic<bool> sessClosed{false};
    std::atomic<uint64_t> disc{0};
    std::deque<bool> unchangedQ;
    std::string modes;            // 'c' / 'u' per discover call
    std::wstring lastSkip;
    std::atomic<int> refused{0};  // write_cp calls refused for a stale generation
    std::deque<StepOutcome> openQ, discoverQ, verifyQ;
    std::map<std::string, std::deque<StepOutcome>> cccdQ;
    std::deque<WriteOutcome> writeQ;
    std::deque<ProbeOutcome> probeQ;
    std::atomic<bool> holdWrite{false};
    WakeSignal releaseWrite;
    uint64_t attachedGen = 0;
    LinkFacts f{185, true, true};
    int advert = -1;
    std::function<void()> onNsNotify;
    std::atomic<DWORD> mainThread{0};
    std::atomic<bool> onMainThread{false};

    void rec(std::string s) {
        if (GetCurrentThreadId() == mainThread.load()) onMainThread = true;   // backend work must not run on the engine thread
        std::lock_guard<std::mutex> g(m);
        calls.push_back({std::move(s), now_ms()});
    }
    template <typename T>
    T pop(std::deque<T>& q, T def) {
        std::lock_guard<std::mutex> g(m);
        if (q.empty()) return def;
        T v = q.front();
        q.pop_front();
        return v;
    }
    StepOutcome pop_cccd(std::string const& k) {
        std::lock_guard<std::mutex> g(m);
        auto& q = cccdQ[k];
        if (q.empty()) return StepOutcome{};
        StepOutcome v = q.front();
        q.pop_front();
        return v;
    }
    std::vector<std::string> names() {
        std::lock_guard<std::mutex> g(m);
        std::vector<std::string> v;
        for (auto const& c : calls) v.push_back(c.name);
        return v;
    }
    int count(std::string const& n) {
        int k = 0;
        for (auto const& s : names()) k += s == n;
        return k;
    }
    uint64_t time_of(std::string const& n) {
        std::lock_guard<std::mutex> g(m);
        for (auto const& c : calls)
            if (c.name == n) return c.at;
        return 0;
    }
    uint64_t gen() {
        std::lock_guard<std::mutex> g(m);
        return attachedGen;
    }

    void bind(std::shared_ptr<EventsGate> g) override { gate = std::move(g); }
    Task<RadioOutcome> radio(AbortSignal*) override {
        bool ok = radioOk.load();
        co_return RadioOutcome{ok, ok ? 0 : kHrDeviceNotAvailable};
    }
    void start_watch() override {}
    bool enumerated() override { return enumd.load(); }
    Task<bool> refresh_ancs(bool, std::wstring skipId, AbortSignal*) override {
        {
            std::lock_guard<std::mutex> g(m);
            lastSkip = skipId;
        }
        co_return true;
    }
    std::vector<DevEntry> devices() override {
        std::lock_guard<std::mutex> g(m);
        return devs;
    }
    Task<StepOutcome> open(std::wstring id, AbortSignal*) override {
        rec("open:" + narrow(id));
        StepOutcome o = pop(openQ, StepOutcome{});
        if (o.kind == Outcome::ok && stale.exchange(false)) conn = true;   // fresh objects after a stale period
        co_return o;
    }
    bool connected() override { return conn.load(); }
    bool device_stale() override { return stale.load(); }
    bool session_closed() override { return sessClosed.load(); }
    uint64_t disconnects() override { return disc.load(); }
    LinkFacts facts() override { return f; }
    Task<StepOutcome> discover(bool uncachedFirst, AbortSignal*) override {
        {
            std::lock_guard<std::mutex> g(m);
            modes.push_back(uncachedFirst ? 'u' : 'c');
        }
        rec("discover");
        co_return pop(discoverQ, StepOutcome{});
    }
    Task<bool> ancs_unchanged(AbortSignal*) override {
        rec("unchanged?");
        co_return pop(unchangedQ, false);
    }
    void attach(uint64_t g) override {
        rec("attach");
        std::lock_guard<std::mutex> l(m);
        attachedGen = g;
    }
    Task<StepOutcome> write_cccd(Cccd w, bool n, uint32_t, AbortSignal*) override {
        std::string k = std::string(w == Cccd::ns ? "ns" : "ds") + (n ? "1" : "0");
        rec("cccd:" + k);
        if (k == "ns1" && onNsNotify) onNsNotify();
        co_return pop_cccd(k);
    }
    Task<StepOutcome> verify_ns_cccd(AbortSignal*) override {
        rec("verify");
        co_return pop(verifyQ, StepOutcome{});
    }
    Task<WriteOutcome> write_cp(uint64_t g, Bytes cmd, AbortSignal* abort) override {
        if (g != gen()) {   // same rule as GattLink: the CP is bound to the attached generation
            ++refused;
            co_return WriteOutcome{WriteResult::unreachable, 0, kHrNotConnected, false};
        }
        rec("cp:" + hexs(cmd));
        if (holdWrite.load()) {
            co_await releaseWrite.wait(kInfinite, abort);
            if (abort && abort->aborted()) co_return WriteOutcome{WriteResult::unreachable, 0, kHrAborted, false};
        }
        co_return pop(writeQ, WriteOutcome{WriteResult::ok, 0, 0, false});
    }
    Task<ProbeOutcome> probe(AbortSignal*) override {
        rec("probe");
        co_return pop(probeQ, ProbeOutcome{ProbeResult::subscribed, 0, false});
    }
    void drop_gatt() override { rec("drop"); }
    void close_device() override { rec("close"); }
    void set_advert(bool on) override {
        int v = on ? 1 : 0;
        bool changed;
        {
            std::lock_guard<std::mutex> g(m);
            changed = advert != v;
            advert = v;
        }
        if (changed) rec(on ? "advert:1" : "advert:0");
    }
    void shutdown() override { rec("shutdown"); }

    void push_value(Cccd w, Bytes b, uint64_t g) { gate->value(w, g, std::move(b)); }
    void push_value(Cccd w, Bytes b) { push_value(w, std::move(b), gen()); }
    void wake(uint32_t flags) { gate->wake(flags); }
};

Timing fast_timing() {
    Timing t;
    t.discoveryMs = 200;
    t.opMs = 200;
    t.settleMs = 30;
    t.recheckMs = 60;
    t.enumWaitMs = 100;
    t.stableMs = 100000;
    t.stopCccdMs = 100;
    t.advertRestartMs = 10;
    t.reconnectReopenMs = 100000;
    t.sessionClosedReopenMs = 100000;
    t.backoff = {5, 10, 15, 20, 25};
    return t;
}
std::string tag_of(std::wstring_view id) {
    if (id == L"BluetoothLE#dev-A") return "a1b2c3d4e5f6";
    if (id == L"BluetoothLE#dev-B") return "0b0b0b0b0b0b";
    return "000000000000";
}
DevEntry dev(std::wstring id, int8_t ancs = 1, bool paired = true) {
    DevEntry d;
    d.id = std::move(id);
    d.name = L"Phone";
    d.paired = paired;
    d.connected = true;
    d.ancs = ancs;
    return d;
}

struct Rig {
    Loop loop;
    RecLog log;
    Rec sink;
    Fake* fk = nullptr;
    std::unique_ptr<ITransport> tr;
    explicit Rig(std::function<void(Fake&)> const& setup = {}, Timing t = fast_timing()) {
        auto f = std::make_unique<Fake>();
        fk = f.get();
        f->mainThread = GetCurrentThreadId();
        f->devs = {dev(L"BluetoothLE#dev-A")};
        if (setup) setup(*f);
        tr = make_transport_with_backend(loop.post(), log, [this](std::wstring_view id) {
            if (GetCurrentThreadId() != sink.engineThread) sink.offThread = true;
            return tag_of(id);
        }, std::move(f), t);
    }
    void start(BtConfig c = {}) { tr->start(sink, c); }
    bool until(std::function<bool()> const& p, int ms = 4000) { return loop.pump_until(p, ms); }
    bool until_state(Link s, int n = 1, int ms = 4000) {
        return until([&] { return sink.count_state(s) >= n; }, ms);
    }
    bool stop_now(int ms = 4000) {
        bool done = false;
        tr->stop([&] { done = true; });
        return until([&] { return done; }, ms);
    }
    ~Rig() {
        if (tr) {
            bool done = false;
            tr->stop([&] { done = true; });
            loop.pump_until([&] { return done; }, 4000);
            tr.reset();
        }
        loop.pump_for(20);
    }
};

bool in_order(std::vector<std::string> const& seq, std::vector<std::string> const& want) {
    size_t i = 0;
    for (auto const& s : seq)
        if (i < want.size() && s == want[i]) ++i;
    return i == want.size();
}
std::vector<Link> states(Rec const& r) {
    std::vector<Link> v;
    for (auto const& l : r.links) v.push_back(l.state);
    return v;
}

// ------------------------------------------------------------------ async helpers for plumbing tests
template <typename T>
Detached drive(Task<T> t, std::optional<T>& out, bool& threw, HANDLE ev) {
    try {
        out.emplace(co_await t);
    } catch (...) {
        threw = true;
    }
    SetEvent(ev);
}
template <typename T>
std::optional<T> run_sync(Task<T> t, bool* threwOut = nullptr, DWORD ms = 5000) {
    std::optional<T> out;
    bool threw = false;
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    drive(std::move(t), out, threw, ev);
    WaitForSingleObject(ev, ms);
    CloseHandle(ev);
    if (threwOut) *threwOut = threw;
    return out;
}
winrt::Windows::Foundation::IAsyncOperation<int32_t> delayed_value(uint32_t ms, int32_t v) {
    co_await winrt::resume_after(std::chrono::milliseconds(ms));
    co_return v;
}
winrt::Windows::Foundation::IAsyncOperation<int32_t> failing_op(uint32_t ms, int32_t hr) {
    co_await winrt::resume_after(std::chrono::milliseconds(ms));
    if (hr != 0) throw winrt::hresult_error(hr);
    co_return 0;
}
winrt::Windows::Foundation::IAsyncOperation<int32_t> gated_op(HANDLE ev) {
    co_await winrt::resume_on_signal(ev);
    co_return 1;
}
Task<int> inner_value(int v) { co_return v * 2; }
Task<int> outer_value(int v) {
    int a = co_await inner_value(v);
    co_return a + 1;
}
Task<int> throwing_task() {
    throw std::runtime_error("x");
    co_return 0;
}
Task<int> wait_signal(WakeSignal& s, uint32_t ms, AbortSignal* a) {
    Wake w = co_await s.wait(ms, a);
    co_return static_cast<int>(w);
}
Task<int> sleep_task(uint32_t ms, AbortSignal* a) {
    Wake w = co_await sleep_for(ms, a);
    co_return static_cast<int>(w);
}

}  // namespace

int main() {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    bridge::TestRun t;

    // ================================================================== pure logic
    {   // back-off 1, 2, 5, 15, 30 s, capped
        Timing d;
        bool ok = backoff_ms(d, 0) == 1000 && backoff_ms(d, 1) == 2000 && backoff_ms(d, 2) == 5000 &&
                  backoff_ms(d, 3) == 15000 && backoff_ms(d, 4) == 30000;
        for (uint32_t i = 5; i < 200; ++i) ok = ok && backoff_ms(d, i) == 30000;
        t.check(ok, "logic.backoff_sequence_and_cap");
        Backoff b;
        std::vector<uint32_t> got;
        for (int i = 0; i < 7; ++i) got.push_back(b.next(d));
        bool seq = got == std::vector<uint32_t>{1000, 2000, 5000, 15000, 30000, 30000, 30000};
        b.reset();
        t.check(seq && b.next(d) == 1000, "logic.backoff_tracker_reset");
        Timing dflt;
        t.check(dflt.discoveryMs == 8000 && dflt.opMs == 5000 && dflt.settleMs == 600 && dflt.recheckMs == 30000,
                "logic.timing_defaults");
    }
    {   // HRESULT classification table
        bool ok = classify_hresult(static_cast<int32_t>(0x80004004u)) == HrClass::invalidated &&   // E_ABORT
                  classify_hresult(static_cast<int32_t>(0x80000013u)) == HrClass::invalidated &&   // RO_E_CLOSED
                  classify_hresult(static_cast<int32_t>(0x800704C7u)) == HrClass::invalidated &&   // ERROR_CANCELLED
                  classify_hresult(static_cast<int32_t>(0x80070005u)) == HrClass::access_denied && // E_ACCESSDENIED
                  classify_hresult(static_cast<int32_t>(0x8007048Fu)) == HrClass::unreachable &&   // ERROR_DEVICE_NOT_CONNECTED
                  classify_hresult(static_cast<int32_t>(0x800710DFu)) == HrClass::unreachable &&   // ERROR_DEVICE_NOT_AVAILABLE
                  classify_hresult(static_cast<int32_t>(0x800705B4u)) == HrClass::timeout &&
                  classify_hresult(static_cast<int32_t>(0x800703E3u)) == HrClass::aborted &&
                  classify_hresult(static_cast<int32_t>(0x806500A2u)) == HrClass::att &&
                  classify_hresult(static_cast<int32_t>(0x80004005u)) == HrClass::other &&         // unknown
                  classify_hresult(static_cast<int32_t>(0x80650000u)) == HrClass::other &&
                  classify_hresult(0) == HrClass::ok && classify_hresult(1) == HrClass::ok;
        t.check(ok, "logic.hresult_classification_table");
        t.check(kHrCancelled == static_cast<int32_t>(0x800704C7u) && kHrNotConnected == static_cast<int32_t>(0x8007048Fu) &&
                    kHrTimeout == static_cast<int32_t>(0x800705B4u),
                "logic.hresult_constants");
        t.check(att_code_of(static_cast<int32_t>(0x806500A2u)) == 0xA2 && att_code_of(kHrAbort) == 0 && att_is_access(0x05) &&
                    att_is_access(0x0F) && att_is_access(0x08) && !att_is_access(0xA2),
                "logic.att_helpers");
    }
    {   // status -> WriteResult mapping
        bool ok = write_result_from_status(gattstatus::Success) == WriteResult::ok &&
                  write_result_from_status(gattstatus::ProtocolError) == WriteResult::att_error &&
                  write_result_from_status(gattstatus::Unreachable) == WriteResult::unreachable &&
                  write_result_from_status(gattstatus::AccessDenied) == WriteResult::failed &&
                  write_result_from_status(99) == WriteResult::failed;
        t.check(ok, "logic.write_status_mapping");
        auto a3 = write_outcome(0, gattstatus::ProtocolError, 0xA3);
        auto inv = write_outcome(kHrRoClosed, 0, 0);
        auto ab = write_outcome(kHrAbort, 0, 0);
        auto cn = write_outcome(kHrCancelled, 0, 0);
        auto attx = write_outcome(static_cast<int32_t>(0x806500A2u), 0, 0);
        auto nc = write_outcome(kHrNotConnected, 0, 0);
        auto to = write_outcome(kHrTimeout, 0, 0);
        auto stp = write_outcome(kHrAborted, 0, 0);
        auto fl = write_outcome(kHrFail, 0, 0);
        bool ok2 = a3.r == WriteResult::att_error && a3.att == 0xA3 && a3.hr == static_cast<int32_t>(0x806500A3u) &&
                   inv.r == WriteResult::invalidated && inv.invalidated && ab.invalidated && cn.invalidated &&
                   attx.r == WriteResult::att_error && attx.att == 0xA2 && nc.r == WriteResult::unreachable &&
                   to.r == WriteResult::failed && stp.r == WriteResult::unreachable && fl.r == WriteResult::failed &&
                   !fl.invalidated && write_outcome(0, gattstatus::Success, 0).r == WriteResult::ok;
        t.check(ok2, "logic.write_hresult_mapping");
    }
    {   // probe / CCCD value mapping
        bool ok = probe_outcome(0, gattstatus::Success, Bytes{1, 0}).r == ProbeResult::subscribed &&
                  probe_outcome(0, gattstatus::Success, Bytes{3, 0}).r == ProbeResult::subscribed &&
                  probe_outcome(0, gattstatus::Success, Bytes{0, 0}).r == ProbeResult::cccd_cleared &&
                  probe_outcome(0, gattstatus::Success, Bytes{2, 0}).r == ProbeResult::cccd_cleared &&
                  probe_outcome(0, gattstatus::Success, Bytes{}).r == ProbeResult::failed &&
                  probe_outcome(0, gattstatus::Unreachable, Bytes{}).r == ProbeResult::unreachable &&
                  probe_outcome(0, gattstatus::AccessDenied, Bytes{}).r == ProbeResult::failed &&
                  probe_outcome(kHrTimeout, 0, Bytes{}).r == ProbeResult::unreachable &&
                  probe_outcome(kHrNotConnected, 0, Bytes{}).r == ProbeResult::unreachable &&
                  probe_outcome(kHrFail, 0, Bytes{}).r == ProbeResult::failed;
        auto inv = probe_outcome(kHrAbort, 0, Bytes{});
        t.check(ok && inv.r == ProbeResult::failed && inv.invalidated, "logic.probe_mapping");
        auto v1 = verify_outcome(0, gattstatus::Success, Bytes{1, 0});
        auto v0 = verify_outcome(0, gattstatus::Success, Bytes{0, 0});
        auto vd = verify_outcome(kHrAccessDenied, 0, Bytes{});
        t.check(v1.kind == Outcome::ok && v0.kind == Outcome::error && v0.hr == kHrInvalidState &&
                    vd.kind == Outcome::access_denied && v1.step == Step::cccd_verify,
                "logic.verify_mapping");
    }
    {   // discovery outcomes
        bool ok = lookup_outcome(0, gattstatus::Success, 1) == Outcome::ok &&
                  lookup_outcome(0, gattstatus::Success, 0) == Outcome::missing &&
                  lookup_outcome(0, gattstatus::AccessDenied, 0) == Outcome::access_denied &&
                  lookup_outcome(0, gattstatus::Unreachable, 0) == Outcome::unreachable &&
                  lookup_outcome(0, gattstatus::ProtocolError, 0) == Outcome::error &&
                  lookup_outcome(kHrTimeout, 0, 0) == Outcome::error && lookup_outcome(kHrAborted, 0, 0) == Outcome::aborted &&
                  need_uncached(Outcome::missing) && need_uncached(Outcome::error) && need_uncached(Outcome::unreachable) &&
                  !need_uncached(Outcome::ok) && !need_uncached(Outcome::aborted);
        t.check(ok, "logic.service_lookup_outcome");
        bool ok2 = open_outcome(0, openstatus::Success) == Outcome::ok && open_outcome(0, openstatus::AlreadyOpened) == Outcome::ok &&
                   open_outcome(0, openstatus::AccessDenied) == Outcome::access_denied &&
                   open_outcome(0, openstatus::NotFound) == Outcome::missing &&
                   open_outcome(0, openstatus::SharingViolation) == Outcome::error &&
                   open_outcome(0, openstatus::Unspecified) == Outcome::error &&
                   open_outcome(kHrAccessDenied, 0) == Outcome::access_denied && open_status_hr(openstatus::Success) == 0 &&
                   open_status_hr(openstatus::SharingViolation) == static_cast<int32_t>(0x80070020u);
        t.check(ok2, "logic.open_status_outcome");
        bool ok3 = cccd_write_outcome(0, gattstatus::Success, 0) == Outcome::ok &&
                   cccd_write_outcome(0, gattstatus::ProtocolError, 0x0F) == Outcome::access_denied &&
                   cccd_write_outcome(0, gattstatus::ProtocolError, 0x05) == Outcome::access_denied &&
                   cccd_write_outcome(0, gattstatus::ProtocolError, 0x0E) == Outcome::error &&
                   cccd_write_outcome(0, gattstatus::Unreachable, 0) == Outcome::unreachable &&
                   cccd_write_outcome(0, gattstatus::AccessDenied, 0) == Outcome::access_denied &&
                   cccd_write_outcome(static_cast<int32_t>(0x80650005u), 0, 0) == Outcome::access_denied &&
                   cccd_write_outcome(kHrRoClosed, 0, 0) == Outcome::error &&
                   status_hr(gattstatus::Success, 0) == 0 && status_hr(gattstatus::ProtocolError, 0xA2) == static_cast<int32_t>(0x806500A2u) &&
                   status_hr(gattstatus::Unreachable, 0) == kHrNotConnected;
        t.check(ok3, "logic.cccd_write_outcome");
    }
    {   // candidate selection
        std::vector<DevEntry> none;
        std::vector<DevEntry> one{dev(L"a", 1), dev(L"x", 0), dev(L"u", -1), dev(L"np", 1, false)};
        std::vector<DevEntry> two{dev(L"a", 1), dev(L"b", 1)};
        auto s0 = select_candidate(L"", none);
        auto s1 = select_candidate(L"", one);
        auto s2 = select_candidate(L"", two);
        auto s3 = select_candidate(L"b", two);
        auto s4 = select_candidate(L"zz", two);
        auto s5 = select_candidate(L"x", one);    // configured, bonded, cache without ANCS: selected
        auto s6 = select_candidate(L"np", one);   // configured but no longer paired
        t.check(s0.kind == SelKind::none, "select.none");
        t.check(s1.kind == SelKind::one && s1.index == 0 && s1.candidates == 1, "select.one_ignores_unknown_and_unpaired");
        t.check(s2.kind == SelKind::ambiguous && s2.candidates == 2, "select.several_ambiguous");
        t.check(s3.kind == SelKind::one && s3.index == 1, "select.configured_present");
        t.check(s4.kind == SelKind::none, "select.configured_missing");
        t.check(s5.kind == SelKind::one && s5.index == 1, "select.configured_without_ancs");
        t.check(s6.kind == SelKind::none, "select.configured_unpaired");
    }
    {   // exhaustive state transition table, written out independently of next_link
        using L = Link;
        const L st = L::stopped, ro = L::radio_off, nd = L::no_device, da = L::device_ambiguous, wa = L::waiting,
                di = L::discovering, am = L::ancs_missing, ad = L::access_denied, su = L::subscribed;
        // inputs: RadioOff RadioOn NoCand Ambig Selected Connected Disconn Retry AncsMiss AccDen Subscribed Stop
        const L table[kLinkStates][kLinkInputs] = {
            /* stopped      */ {ro, st, nd, da, wa, st, st, st, st, st, st, st},
            /* radio_off    */ {ro, nd, ro, ro, ro, ro, ro, ro, ro, ro, ro, st},
            /* no_device    */ {ro, nd, nd, da, wa, nd, nd, nd, nd, nd, nd, st},
            /* device_ambig */ {ro, da, nd, da, wa, da, da, da, da, da, da, st},
            /* waiting      */ {ro, wa, nd, da, wa, di, wa, wa, wa, ad, wa, st},
            /* discovering  */ {ro, di, nd, da, wa, di, wa, di, am, ad, su, st},
            /* ancs_missing */ {ro, am, nd, da, wa, am, wa, di, am, am, am, st},
            /* access_denied*/ {ro, ad, nd, da, wa, ad, wa, di, ad, ad, ad, st},
            /* subscribed   */ {ro, su, nd, da, wa, su, wa, di, su, su, su, st},
        };
        int bad = 0;
        for (size_t s = 0; s < kLinkStates; ++s)
            for (size_t i = 0; i < kLinkInputs; ++i)
                if (next_link(static_cast<L>(s), static_cast<LinkInput>(i)) != table[s][i]) {
                    ++bad;
                    std::fprintf(stderr, "transition %s + %zu\n", link_name(static_cast<L>(s)), i);
                }
        t.check(bad == 0, "logic.state_transition_table_exhaustive");
        bool names = std::string(link_name(L::subscribed)) == "subscribed" && std::string(link_name(L::ancs_missing)) == "ancs_missing";
        t.check(names, "logic.link_names");
    }
    {   // publish rule
        LinkInfo a, b;
        a.state = Link::waiting;
        b = a;
        bool ok = should_publish(a, b, false) && !should_publish(a, b, true);
        b.hresult = 5;
        ok = ok && should_publish(a, b, true);
        LinkInfo s1, s2;
        s1.state = s2.state = Link::subscribed;
        s2.hresult = 7;
        s2.mtu = 99;
        ok = ok && !should_publish(s1, s2, true);
        s2.state = Link::discovering;
        ok = ok && should_publish(s1, s2, true);
        LinkInfo d1 = a, d2 = a;
        d2.deviceId = L"x";
        ok = ok && should_publish(d1, d2, true);
        t.check(ok, "logic.publish_rule_no_duplicate_session");
    }
    {   // solicitation payload and UUID constants
        Bytes want{0xD0, 0x00, 0x2D, 0x12, 0x1E, 0x4B, 0x0F, 0xA4, 0x99, 0x4E, 0xCE, 0xB5, 0x31, 0xF4, 0x05, 0x79};
        t.check(solicit_payload() == want && kSolicitAdType == 0x15, "logic.solicitation_payload_bytes");
        t.check(uuid_string(kAncsService) == "7905F431-B5CE-4E99-A40F-4B1E122D00D0" &&
                    uuid_string(kNotificationSource) == "9FBF120D-6301-42D9-8C58-25E699A21DBD" &&
                    uuid_string(kControlPoint) == "69D1D8F3-45E1-49A8-9821-9BBDFDAAD9D9" &&
                    uuid_string(kDataSource) == "22EAC6E9-24D6-4BB5-BE44-B36ACE7C7BFB" &&
                    uuid_string(kCccdDescriptor) == "00002902-0000-1000-8000-00805F9B34FB",
                "logic.uuid_constants_match_spec");
        // to_guid is plain data (no activation)
        winrt::guid g = wrt::to_guid(kAncsService);
        t.check(g == winrt::guid("7905F431-B5CE-4E99-A40F-4B1E122D00D0") && wrt::guid_is(g, kAncsService) &&
                    !wrt::guid_is(g, kDataSource) && uuid_equal(kAncsService, kAncsService) && !uuid_equal(kAncsService, kControlPoint),
                "logic.guid_conversion");
    }
    {   // generation guard
        Generation gen;
        uint64_t g1 = gen.bump();
        bool ok = gen.is_current(g1);
        uint64_t g2 = gen.bump();
        ok = ok && !gen.is_current(g1) && gen.is_current(g2) && gen.current() == g2 && g2 > g1;
        t.check(ok, "logic.generation_guard");
    }
    {   // token registry: exactly once
        TokenRegistry r;
        r.add(TokenKind::write, 1);
        r.add(TokenKind::write, 1);
        r.add(TokenKind::probe, 1);
        bool ok = r.outstanding() == 3 && r.take(TokenKind::write, 1) && r.take(TokenKind::write, 1) &&
                  !r.take(TokenKind::write, 1) && !r.take(TokenKind::write, 2);
        auto all = r.take_all();
        ok = ok && all.size() == 1 && all[0].first == TokenKind::probe && r.outstanding() == 0 && !r.take(TokenKind::probe, 1);
        t.check(ok, "logic.token_registry_exactly_once");
    }
    {   // small helpers
        t.check(tag_to_int("a1b2c3d4e5f6") == 0xa1b2c3d4e5f6LL && tag_to_int("") == 0 && tag_to_int("zz") == 0 &&
                    tag_to_int("a1b2c3d4e5f6ffff") == 0xa1b2c3d4e5f6LL,
                "logic.tag_to_int");
        t.check(advert_wanted(true, true, true, false) && !advert_wanted(false, true, true, false) &&
                    !advert_wanted(true, true, true, true) && !advert_wanted(true, false, true, false) &&
                    !advert_wanted(true, true, false, false),
                "logic.advert_only_when_asked_and_not_connected");
        t.check(radio_usable(true, true, radiostate::On) && radio_usable(true, true, radiostate::Unknown) &&
                    !radio_usable(true, true, radiostate::Off) && !radio_usable(true, true, radiostate::Disabled) &&
                    !radio_usable(false, true, radiostate::On) && !radio_usable(true, false, radiostate::On),
                "logic.radio_usable");
    }

    // ================================================================== async plumbing (no Bluetooth)
    {
        auto r = run_sync(outer_value(20));
        bool threw = false;
        auto e = run_sync(throwing_task(), &threw);
        t.check(r && *r == 41 && !e && threw, "async.task_chain_value_and_exception");
    }
    {
        AbortSignal ab;
        auto r = run_sync(timed_call<int32_t>([] { return delayed_value(10, 42); }, 2000, &ab));
        t.check(r && r->ok() && *r->value == 42 && r->why == Wake::completed, "async.timed_call_completes");
    }
    {
        uint64_t t0 = now_ms();
        auto r = run_sync(timed_call<int32_t>([] { return delayed_value(3000, 1); }, 60, nullptr));
        uint64_t el = now_ms() - t0;
        t.check(r && r->why == Wake::timeout && r->hr == kHrTimeout && !r->value && el >= 40 && el < 1500, "async.timed_call_timeout");
    }
    {
        auto r = run_sync(timed_call<int32_t>([] { return failing_op(5, static_cast<int32_t>(0x80004004u)); }, 2000, nullptr));
        t.check(r && r->hr == kHrAbort && classify_hresult(r->hr) == HrClass::invalidated, "async.timed_call_error_hresult");
    }
    {
        HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        AbortSignal ab;
        std::thread th([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            ab.abort();
        });
        uint64_t t0 = now_ms();
        auto r = run_sync(timed_call<int32_t>([&] { return gated_op(never); }, 5000, &ab));
        uint64_t el = now_ms() - t0;
        th.join();
        SetEvent(never);   // let the cancelled coroutine finish
        t.check(r && r->why == Wake::aborted && r->hr == kHrAborted && el < 2000, "async.timed_call_abort");
        Sleep(20);
        CloseHandle(never);
    }
    {
        auto r = run_sync(timed_call<int32_t>([]() -> winrt::Windows::Foundation::IAsyncOperation<int32_t> {
            throw winrt::hresult_error(static_cast<int32_t>(0x80000013u));
        }, 1000, nullptr));
        t.check(r && r->hr == kHrRoClosed && !r->value, "async.timed_call_make_throws");
    }
    {
        auto op = delayed_value(0, 7);
        Sleep(50);   // completes before it is awaited
        auto r = run_sync(timed_call<int32_t>([&] { return op; }, 1000, nullptr));
        t.check(r && r->ok() && *r->value == 7, "async.timed_call_already_complete");
    }
    {
        WakeSignal s;
        s.notify();
        auto a = run_sync(wait_signal(s, 5000, nullptr));            // pending notify: immediate
        auto b = run_sync(wait_signal(s, 40, nullptr));              // nothing: timeout
        std::thread th([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            s.notify();
        });
        uint64_t t0 = now_ms();
        auto c = run_sync(wait_signal(s, 5000, nullptr));
        uint64_t el = now_ms() - t0;
        th.join();
        t.check(a && *a == static_cast<int>(Wake::completed) && b && *b == static_cast<int>(Wake::timeout) && c &&
                    *c == static_cast<int>(Wake::completed) && el < 2000,
                "async.wake_signal");
    }
    {
        AbortSignal ab;
        auto a = run_sync(sleep_task(20, &ab));
        ab.abort();
        uint64_t t0 = now_ms();
        auto b = run_sync(sleep_task(5000, &ab));
        t.check(a && *a == static_cast<int>(Wake::timeout) && b && *b == static_cast<int>(Wake::completed) && now_ms() - t0 < 1000,
                "async.sleep_and_abort");
        AbortSignal ab2;
        std::thread th([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            ab2.abort();
        });
        auto c = run_sync(sleep_task(5000, &ab2));
        th.join();
        t.check(c && *c == static_cast<int>(Wake::aborted), "async.sleep_aborted_midway");
    }

    // ================================================================== controller with FakeBackend
    {   // happy path: sequence, order, link info
        Rig rg;
        rg.start();
        bool sub = rg.until_state(Link::subscribed);
        auto st = states(rg.sink);
        t.check(sub && st.size() >= 3 && st[0] == Link::waiting && st[1] == Link::discovering && st[2] == Link::subscribed,
                "ctl.states_waiting_discovering_subscribed");
        t.check(in_order(rg.fk->names(), {"open:BluetoothLE#dev-A", "discover", "cccd:ns0", "attach", "cccd:ds1", "cccd:ns1", "verify"}),
                "ctl.subscription_order_none_attach_ds_ns_verify");
        LinkInfo li = sub ? rg.sink.links[2] : LinkInfo{};
        t.check(li.mtu == 185 && li.bonded && li.secureConnections && li.deviceTag == "a1b2c3d4e5f6" &&
                    li.deviceId == L"BluetoothLE#dev-A" && li.hresult == 0,
                "ctl.subscribed_linkinfo");
        auto ds = rg.log.find(LogEvent::device_selected);
        t.check(ds && ds->a == 0xa1b2c3d4e5f6LL && ds->b == 1 && rg.log.has(LogEvent::link_state), "ctl.logs_tag_as_integer");
        t.check(!rg.sink.offThread && !rg.log.offThread && !rg.fk->onMainThread.load(), "ctl.sink_and_log_on_engine_thread_backend_off_it");
    }
    {   // 600 ms rule: first CCCD write waits for the settle time after connect (scaled: 150 ms)
        Timing tm = fast_timing();
        tm.settleMs = 150;
        Rig rg({}, tm);
        rg.start();
        bool sub = rg.until_state(Link::subscribed);
        uint64_t open = rg.fk->time_of("open:BluetoothLE#dev-A"), first = rg.fk->time_of("cccd:ns0");
        t.check(sub && first >= open + 120, "ctl.settle_wait_before_first_cccd_write");   // 16 ms tick resolution
    }
    {   // forceSessionRestart off: no None write
        Rig rg;
        BtConfig c;
        c.forceSessionRestart = false;
        rg.start(c);
        bool sub = rg.until_state(Link::subscribed);
        t.check(sub && rg.fk->count("cccd:ns0") == 0 && in_order(rg.fk->names(), {"discover", "attach", "cccd:ds1", "cccd:ns1", "verify"}),
                "ctl.no_force_restart_no_none_write");
    }
    {   // values arriving during subscription are delivered after on_link(subscribed), in order
        Rig rg([](Fake& f) {
            f.onNsNotify = [&f] {
                f.push_value(Cccd::ns, Bytes{0, 4, 4, 1, 1, 0, 0, 0});
                f.push_value(Cccd::ns, Bytes{0, 4, 4, 1, 2, 0, 0, 0});
            };
        });
        rg.start();
        bool ok = rg.until([&] { return rg.sink.values.size() >= 2; });
        auto& o = rg.sink.order;
        size_t ls = std::find(o.begin(), o.end(), "link:subscribed") - o.begin();
        size_t s1 = std::find(o.begin(), o.end(), "src") - o.begin();
        t.check(ok && ls < s1 && rg.sink.values[0].second[4] == 1 && rg.sink.values[1].second[4] == 2,
                "ctl.preexisting_replay_buffered_until_subscribed");
    }
    {   // NS / DS interleaving preserved; stale generation dropped
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->push_value(Cccd::ns, Bytes{1});
        rg.fk->push_value(Cccd::ds, Bytes{2});
        rg.fk->push_value(Cccd::ns, Bytes{3});
        bool ok = rg.until([&] { return rg.sink.values.size() >= 3; });
        t.check(ok && rg.sink.values[0].first == 's' && rg.sink.values[1].first == 'd' && rg.sink.values[2].first == 's' &&
                    rg.sink.values[2].second == Bytes{3},
                "ctl.values_in_order");
        uint64_t old = rg.fk->gen();
        rg.fk->wake(kFlagServices);
        rg.until_state(Link::subscribed, 2);
        rg.fk->push_value(Cccd::ns, Bytes{9}, old);
        rg.loop.pump_for(50);
        t.check(rg.sink.values.size() == 3 && rg.fk->gen() != old, "ctl.stale_generation_dropped");
    }
    {   // Control Point writes
        Rig rg([](Fake& f) {
            f.writeQ.push_back(WriteOutcome{WriteResult::ok, 0, 0, false});
            f.writeQ.push_back(write_outcome(0, gattstatus::ProtocolError, 0xA2));
        });
        rg.start();
        rg.until_state(Link::subscribed);
        rg.tr->write_control_point(7, Bytes{0x02, 0x2A, 0, 0, 0, 0x01});
        bool w1 = rg.until([&] { return rg.sink.writes.size() >= 1; });
        rg.tr->write_control_point(8, Bytes{0x00, 0x2A, 0, 0, 0, 0x00});
        bool w2 = rg.until([&] { return rg.sink.writes.size() >= 2; });
        rg.loop.pump_for(30);
        t.check(w1 && rg.sink.writes[0].token == 7 && rg.sink.writes[0].r == WriteResult::ok && rg.fk->count("cp:022a00000001") == 1,
                "ctl.write_ok_exactly_once");
        t.check(w2 && rg.sink.writes.size() == 2 && rg.sink.writes[1].r == WriteResult::att_error && rg.sink.writes[1].att == 0xA2 &&
                    rg.sink.writes[1].hr == 0x806500A2u,
                "ctl.write_att_error_passthrough");
    }
    {   // write while not subscribed: immediate unreachable, nothing sent
        Rig rg([](Fake& f) { f.conn = false; });
        rg.start();
        rg.until_state(Link::waiting);
        rg.tr->write_control_point(3, Bytes{0x02, 1, 0, 0, 0, 1});
        rg.tr->probe(4);
        bool ok = rg.until([&] { return rg.sink.writes.size() == 1 && rg.sink.probes.size() == 1; });
        t.check(ok && rg.sink.writes[0].r == WriteResult::unreachable && rg.sink.writes[0].hr == static_cast<uint32_t>(kHrNotConnected) &&
                    rg.sink.probes[0].r == ProbeResult::unreachable && rg.fk->count("cp:020100000001") == 0 && rg.fk->count("probe") == 0,
                "ctl.write_and_probe_when_not_subscribed");
    }
    {   // invalidation HRESULT on a write: reported, then rebuild
        Rig rg([](Fake& f) { f.writeQ.push_back(write_outcome(kHrRoClosed, 0, 0)); });
        rg.start();
        rg.until_state(Link::subscribed);
        rg.tr->write_control_point(11, Bytes{0x02, 5, 0, 0, 0, 1});
        bool ok = rg.until_state(Link::subscribed, 2);
        t.check(ok && rg.sink.writes.size() == 1 && rg.sink.writes[0].r == WriteResult::invalidated && rg.fk->count("drop") >= 1 &&
                    rg.fk->count("discover") >= 2 && rg.log.has(LogEvent::services_changed),
                "ctl.write_invalidated_rebuilds");
    }
    {   // probe results
        Rig rg([](Fake& f) {
            f.probeQ.push_back(ProbeOutcome{ProbeResult::subscribed, 0, false});
            f.probeQ.push_back(ProbeOutcome{ProbeResult::cccd_cleared, 0, false});
        });
        rg.start();
        rg.until_state(Link::subscribed);
        rg.tr->probe(1);
        rg.until([&] { return rg.sink.probes.size() == 1; });
        rg.tr->probe(2);
        bool ok = rg.until([&] { return rg.sink.probes.size() == 2; });
        t.check(ok && rg.sink.probes[0].r == ProbeResult::subscribed && rg.sink.probes[1].token == 2 &&
                    rg.sink.probes[1].r == ProbeResult::cccd_cleared,
                "ctl.probe_results");
    }
    {   // disconnect -> waiting; reconnect -> new session
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->conn = false;
        rg.fk->wake(kFlagConn);
        bool w = rg.until([&] { return rg.sink.last() == Link::waiting; });
        rg.fk->conn = true;
        rg.fk->wake(kFlagConn);
        bool s2 = rg.until_state(Link::subscribed, 2);
        t.check(w && s2 && rg.sink.count_state(Link::discovering) == 2 && rg.fk->count("verify") == 2, "ctl.disconnect_reconnect_new_session");
    }
    {   // GattServicesChanged while subscribed: drop and rediscover
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        int drops = rg.fk->count("drop");
        rg.fk->wake(kFlagServices);
        bool ok = rg.until_state(Link::subscribed, 2);
        auto st = states(rg.sink);
        t.check(ok && rg.fk->count("drop") > drops && st[st.size() - 2] == Link::discovering && rg.log.has(LogEvent::services_changed),
                "ctl.services_changed_rebuilds");
    }
    {   // restart_session
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        rg.tr->restart_session();
        bool ok = rg.until_state(Link::subscribed, 2);
        t.check(ok && rg.log.has(LogEvent::session_restart) && rg.fk->count("cccd:ns0") == 2, "ctl.restart_session_resubscribes");
    }
    {   // ancs_missing, then retry
        Rig rg([](Fake& f) { f.discoverQ.push_back(StepOutcome{Outcome::missing, Step::service_uncached, kHrNotFound, 0}); });
        rg.start();
        bool m = rg.until_state(Link::ancs_missing);
        bool s = rg.until_state(Link::subscribed);
        LinkInfo mi;
        for (auto const& l : rg.sink.links)
            if (l.state == Link::ancs_missing) mi = l;
        t.check(m && s && mi.hresult == static_cast<uint32_t>(kHrNotFound) && rg.fk->count("drop") >= 1, "ctl.ancs_missing_then_retry");
    }
    {   // access_denied from discovery
        Rig rg([](Fake& f) { f.discoverQ.push_back(StepOutcome{Outcome::access_denied, Step::service_open, kHrAccessDenied, 0}); });
        rg.start();
        bool a = rg.until_state(Link::access_denied);
        bool s = rg.until_state(Link::subscribed);
        t.check(a && s, "ctl.access_denied_then_retry");
    }
    {   // access_denied from a CCCD write (insufficient encryption)
        Rig rg([](Fake& f) {
            f.cccdQ["ds1"].push_back(StepOutcome{cccd_write_outcome(0, gattstatus::ProtocolError, 0x0F), Step::cccd_ds_notify,
                                                 status_hr(gattstatus::ProtocolError, 0x0F), 0x0F});
        });
        rg.start();
        bool a = rg.until_state(Link::access_denied);
        bool s = rg.until_state(Link::subscribed);
        t.check(a && s, "ctl.cccd_access_error_reported");
    }
    {   // discovery error: HRESULT published while discovering, back-off, retry
        Rig rg([](Fake& f) { f.discoverQ.push_back(StepOutcome{Outcome::error, Step::service_open, kHrFail, 0}); });
        rg.start();
        bool s = rg.until_state(Link::subscribed);
        bool hrSeen = false;
        for (auto const& l : rg.sink.links) hrSeen = hrSeen || (l.state == Link::discovering && l.hresult == static_cast<uint32_t>(kHrFail));
        auto le = rg.log.find(LogEvent::link_error);
        t.check(s && hrSeen && le && le->a == static_cast<int64_t>(Step::service_open) && rg.fk->count("discover") == 2,
                "ctl.discovery_error_backoff_retry");
    }
    {   // verification read says CCCD not set: retry
        Rig rg([](Fake& f) { f.verifyQ.push_back(verify_outcome(0, gattstatus::Success, Bytes{0, 0})); });
        rg.start();
        bool s = rg.until_state(Link::subscribed);
        t.check(s && rg.fk->count("verify") == 2 && rg.sink.count_state(Link::subscribed) == 1, "ctl.verify_failure_retries");
    }
    {   // open failure: HRESULT on waiting, back-off, success
        Rig rg([](Fake& f) { f.openQ.push_back(StepOutcome{Outcome::error, Step::open_session, kHrFail, 0}); });
        rg.start();
        bool s = rg.until_state(Link::subscribed);
        bool hrSeen = false;
        for (auto const& l : rg.sink.links) hrSeen = hrSeen || (l.state == Link::waiting && l.hresult == static_cast<uint32_t>(kHrFail));
        t.check(s && hrSeen && rg.fk->count("open:BluetoothLE#dev-A") == 2, "ctl.open_failure_retry");
    }
    {   // radio off, then back
        Rig rg([](Fake& f) { f.radioOk = false; });
        rg.start();
        bool r = rg.until_state(Link::radio_off);
        LinkInfo ri = r ? rg.sink.links[0] : LinkInfo{};
        rg.fk->radioOk = true;
        rg.fk->wake(kFlagRadio);
        bool s = rg.until_state(Link::subscribed);
        auto st = states(rg.sink);
        t.check(r && s && ri.hresult == static_cast<uint32_t>(kHrDeviceNotAvailable) && st[0] == Link::radio_off && st[1] == Link::no_device &&
                    st[2] == Link::waiting,
                "ctl.radio_off_then_on");
    }
    {   // radio off while subscribed
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->radioOk = false;
        rg.fk->wake(kFlagRadio);
        bool r = rg.until_state(Link::radio_off);
        rg.fk->radioOk = true;
        rg.fk->wake(kFlagRadio);
        bool s = rg.until_state(Link::subscribed, 2);
        t.check(r && s, "ctl.radio_off_while_subscribed_recovers");
    }
    {   // no device, then a device appears
        Rig rg([](Fake& f) { f.devs.clear(); });
        rg.start();
        bool n = rg.until_state(Link::no_device);
        {
            std::lock_guard<std::mutex> g(rg.fk->m);
            rg.fk->devs = {dev(L"BluetoothLE#dev-A")};
        }
        rg.fk->wake(kFlagDevices);
        bool s = rg.until_state(Link::subscribed);
        t.check(n && s && rg.sink.links[0].deviceId.empty(), "ctl.no_device_then_found");
    }
    {   // two candidates: ambiguous; configured id resolves it
        Rig rg([](Fake& f) { f.devs = {dev(L"BluetoothLE#dev-A"), dev(L"BluetoothLE#dev-B")}; });
        rg.start();
        bool a = rg.until_state(Link::device_ambiguous);
        auto ambp = rg.log.find(LogEvent::device_ambiguous);
        std::optional<RecLog::E> amb;
        if (ambp) amb = *ambp;   // copy: the log vector grows later
        BtConfig c;
        c.deviceId = L"BluetoothLE#dev-B";
        rg.tr->reconfigure(c);
        bool s = rg.until_state(Link::subscribed);
        t.check(a && amb && amb->a == 2 && s && rg.sink.links.back().deviceId == L"BluetoothLE#dev-B" &&
                    rg.sink.links.back().deviceTag == "0b0b0b0b0b0b" && rg.fk->count("open:BluetoothLE#dev-A") == 0,
                "ctl.ambiguous_then_configured");
    }
    {   // device switch by reconfigure
        Rig rg([](Fake& f) { f.devs = {dev(L"BluetoothLE#dev-A"), dev(L"BluetoothLE#dev-B")}; });
        BtConfig c;
        c.deviceId = L"BluetoothLE#dev-A";
        rg.start(c);
        rg.until_state(Link::subscribed);
        c.deviceId = L"BluetoothLE#dev-B";
        rg.tr->reconfigure(c);
        bool s = rg.until_state(Link::subscribed, 2);
        t.check(s && rg.fk->count("close") >= 1 && rg.fk->count("open:BluetoothLE#dev-B") == 1 &&
                    rg.sink.links.back().deviceId == L"BluetoothLE#dev-B",
                "ctl.reconfigure_device_switch");
        // same device re-confirmed: no new session
        size_t n = rg.sink.links.size();
        rg.tr->reconfigure(c);
        rg.loop.pump_for(100);
        t.check(rg.sink.links.size() == n, "ctl.reconfigure_same_device_no_restart");
    }
    {   // stop: both CCCDs None, release, stopped, done once, nothing after
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        size_t before = rg.fk->names().size();
        int doneCount = 0;
        rg.tr->stop([&] { ++doneCount; });
        bool d = rg.until([&] { return doneCount == 1; });
        auto names = rg.fk->names();
        std::vector<std::string> tail(names.begin() + static_cast<ptrdiff_t>(before), names.end());
        t.check(d && in_order(tail, {"cccd:ns0", "cccd:ds0", "drop", "close", "shutdown"}) && rg.sink.last() == Link::stopped,
                "ctl.stop_sequence");
        size_t total = rg.sink.total();
        rg.fk->push_value(Cccd::ns, Bytes{1});
        rg.tr->write_control_point(1, Bytes{2});
        rg.tr->restart_session();
        rg.loop.pump_for(80);
        t.check(doneCount == 1 && rg.sink.total() == total, "ctl.nothing_delivered_after_stop");
        bool again = false;
        rg.tr->stop([&] { again = true; });
        t.check(rg.until([&] { return again; }), "ctl.second_stop_still_completes");
    }
    {   // stop with a write in flight: exactly one completion, before done
        Rig rg([](Fake& f) { f.holdWrite = true; });
        rg.start();
        rg.until_state(Link::subscribed);
        rg.tr->write_control_point(9, Bytes{0x02, 1, 0, 0, 0, 1});
        rg.until([&] { return rg.fk->count("cp:020100000001") == 1; });
        bool done = false;
        rg.tr->stop([&] {
            done = true;
            rg.sink.order.push_back("done");
        });
        bool d = rg.until([&] { return done; });
        rg.loop.pump_for(50);
        auto& o = rg.sink.order;
        size_t wi = std::find(o.begin(), o.end(), "write:9") - o.begin();
        size_t di = std::find(o.begin(), o.end(), "done") - o.begin();
        t.check(d && rg.sink.writes.size() == 1 && rg.sink.writes[0].r == WriteResult::unreachable && wi < di,
                "ctl.stop_mid_write_exactly_once");
    }
    {   // two stop() calls back to back (host + engine): both complete, one unsubscribe, no hang
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        int a = 0, b = 0;
        rg.tr->stop([&] { ++a; });
        rg.tr->stop([&] { ++b; });
        bool d = rg.until([&] { return a == 1 && b == 1; });
        rg.loop.pump_for(50);
        t.check(d && a == 1 && b == 1 && rg.fk->count("cccd:ns0") == 2 /* subscribe + one stop */ && rg.fk->count("shutdown") == 1 &&
                    rg.sink.count_state(Link::stopped) == 1,
                "ctl.double_stop_is_noop");
    }
    {   // resume from sleep while waiting: restart_session reopens device and session
        Rig rg([](Fake& f) { f.conn = false; });
        rg.start();
        rg.until_state(Link::waiting);
        rg.until([&] { return rg.fk->count("open:BluetoothLE#dev-A") == 1; });
        rg.tr->restart_session();
        bool re = rg.until([&] { return rg.fk->count("open:BluetoothLE#dev-A") == 2; });
        rg.fk->conn = true;
        rg.fk->wake(kFlagConn);
        bool s = rg.until_state(Link::subscribed);
        t.check(re && s, "ctl.restart_while_waiting_reopens_device");
    }
    {   // resume from sleep while subscribed: stale GATT objects (RO_E_CLOSED) => reopen device, resubscribe
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        {
            std::lock_guard<std::mutex> g(rg.fk->m);
            rg.fk->discoverQ.push_back(StepOutcome{Outcome::error, Step::service_cached, kHrRoClosed, 0});
        }
        rg.tr->restart_session();
        bool s = rg.until_state(Link::subscribed, 2);
        t.check(s && rg.fk->count("open:BluetoothLE#dev-A") >= 2, "ctl.restart_after_resume_stale_gatt");
    }
    {   // repeated non-invalidation failures also escalate to a device reopen
        Rig rg([](Fake& f) {
            f.discoverQ.push_back(StepOutcome{Outcome::error, Step::service_open, kHrFail, 0});
            f.discoverQ.push_back(StepOutcome{Outcome::error, Step::service_open, kHrFail, 0});
        });
        rg.start();
        bool s = rg.until_state(Link::subscribed);
        t.check(s && rg.fk->count("open:BluetoothLE#dev-A") == 2 && rg.fk->count("discover") == 3, "ctl.failure_streak_reopens_device");
    }
    {   // device object throws (stale after sleep): reopened
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->conn = false;
        rg.fk->stale = true;
        rg.fk->wake(kFlagConn);
        bool s = rg.until_state(Link::subscribed, 2);
        t.check(s && rg.fk->count("open:BluetoothLE#dev-A") == 2 && rg.log.has(LogEvent::link_error), "ctl.stale_device_reopened");
    }
    // ---------------- code-review fixes
    {   // F1: restart_session while subscribed (resume) => fresh device + session, opened before the old is released
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        rg.tr->restart_session();
        bool s = rg.until_state(Link::subscribed, 2);
        std::string modes;
        {
            std::lock_guard<std::mutex> g(rg.fk->m);
            modes = rg.fk->modes;
        }
        t.check(s && rg.fk->count("open:BluetoothLE#dev-A") == 2 && rg.fk->count("close") == 0 && modes == "cu",
                "fix1.restart_while_subscribed_reopens_device_uncached");
    }
    {   // F1: open but never reconnecting => reopen after reconnectReopenMs, without any event
        Timing tm = fast_timing();
        tm.reconnectReopenMs = 80;
        Rig rg([](Fake& f) { f.conn = false; }, tm);
        rg.start();
        bool re = rg.until([&] { return rg.fk->count("open:BluetoothLE#dev-A") >= 2; }, 2000);
        auto e = rg.log.find(LogEvent::session_restart);
        t.check(re && e && e->a == 2 && rg.sink.last() == Link::waiting, "fix1.disconnected_watchdog_reopens");
    }
    {   // F1: GattSession Closed while disconnected => reopen sooner
        Timing tm = fast_timing();
        tm.sessionClosedReopenMs = 40;
        Rig rg([](Fake& f) {
            f.conn = false;
            f.sessClosed = true;
        }, tm);
        rg.start();
        bool re = rg.until([&] { return rg.fk->count("open:BluetoothLE#dev-A") >= 2; }, 2000);
        auto e = rg.log.find(LogEvent::session_restart);
        t.check(re && e && e->a == 3, "fix1.session_closed_reopens");
    }
    {   // F1: a Closed session status while connected and subscribed does not churn
        Timing tm = fast_timing();
        tm.sessionClosedReopenMs = 20;
        Rig rg({}, tm);
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->sessClosed = true;
        rg.fk->wake(kFlagConn);
        rg.loop.pump_for(150);
        t.check(rg.fk->count("open:BluetoothLE#dev-A") == 1 && rg.sink.count_state(Link::subscribed) == 1, "fix1.no_churn_while_connected");
    }
    {   // F2: verification failure => next discovery uncached; success => back to cached
        Rig rg([](Fake& f) { f.verifyQ.push_back(verify_outcome(0, gattstatus::Success, Bytes{0, 0})); });
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->conn = false;
        rg.fk->wake(kFlagConn);
        rg.until([&] { return rg.sink.last() == Link::waiting; });
        rg.fk->conn = true;
        rg.fk->wake(kFlagConn);
        bool s = rg.until_state(Link::subscribed, 2);
        std::string modes;
        {
            std::lock_guard<std::mutex> g(rg.fk->m);
            modes = rg.fk->modes;
        }
        t.check(s && modes == "cuc", "fix2.uncached_after_verify_failure_cached_after_success");
    }
    {   // F2: CCCD write failure and services-changed rebuild both force an uncached discovery
        Rig rg([](Fake& f) { f.cccdQ["ns1"].push_back(StepOutcome{Outcome::error, Step::cccd_ns_notify, kHrFail, 0}); });
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->wake(kFlagServices);   // unchangedQ empty => rebuild
        bool s = rg.until_state(Link::subscribed, 2);
        std::string modes;
        {
            std::lock_guard<std::mutex> g(rg.fk->m);
            modes = rg.fk->modes;
        }
        t.check(s && modes == "cuu", "fix2.uncached_after_cccd_failure_and_services_changed");
    }
    {   // F3: a command queued for session N never goes out on session N+1
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        rg.tr->restart_session();
        // Do not pump: the controller reaches the new session, the engine has not seen it yet.
        uint64_t end = now_ms() + 3000;
        while (rg.fk->count("verify") < 2 && now_ms() < end) Sleep(2);
        Sleep(20);
        rg.tr->write_control_point(21, Bytes{0x02, 0x2A, 0, 0, 0, 0x01});
        bool w = rg.until([&] { return rg.sink.writes.size() == 1; });
        bool s = rg.until_state(Link::subscribed, 2);
        rg.tr->write_control_point(22, Bytes{0x02, 0x2B, 0, 0, 0, 0x01});
        bool w2 = rg.until([&] { return rg.sink.writes.size() == 2; });
        t.check(w && rg.sink.writes[0].token == 21 && rg.sink.writes[0].r == WriteResult::unreachable &&
                    rg.fk->count("cp:022a00000001") == 0 && s && w2 && rg.sink.writes[1].r == WriteResult::ok &&
                    rg.fk->count("cp:022b00000001") == 1,
                "fix3.old_session_command_not_sent_on_new_session");
        // backend-level rule (GattLink does the same): a write with a stale generation is refused
        std::optional<WriteOutcome> wr = run_sync(rg.fk->write_cp(rg.fk->gen() + 100, Bytes{2}, nullptr));
        t.check(wr && wr->r == WriteResult::unreachable && rg.fk->refused.load() == 1, "fix3.backend_refuses_stale_generation");
    }
    {   // F4: GattServicesChanged with ANCS unchanged keeps the session
        Rig rg([](Fake& f) { f.unchangedQ.push_back(true); });
        rg.start();
        rg.until_state(Link::subscribed);
        rg.fk->wake(kFlagServices);
        rg.until([&] { return rg.fk->count("unchanged?") == 1; });
        rg.loop.pump_for(100);
        bool kept = false;
        for (auto const& e : rg.log.events) kept = kept || (e.e == LogEvent::services_changed && e.a == 3);
        t.check(kept && rg.sink.count_state(Link::subscribed) == 1 && rg.fk->count("discover") == 1, "fix4.unrelated_services_change_keeps_session");
        // an invalidation (not a services change) still rebuilds without asking
        rg.fk->writeQ.push_back(write_outcome(kHrRoClosed, 0, 0));
        rg.tr->write_control_point(5, Bytes{2});
        bool s = rg.until_state(Link::subscribed, 2);
        t.check(s && rg.fk->count("unchanged?") == 1, "fix4.invalidation_rebuilds_without_check");
    }
    {   // F5: disconnect that has already reconnected when the loop looks => new session
        Rig rg;
        rg.start();
        rg.until_state(Link::subscribed);
        ++rg.fk->disc;   // conn stays true
        rg.fk->wake(kFlagConn);
        bool s = rg.until_state(Link::subscribed, 2);
        t.check(s && rg.sink.count_state(Link::waiting) == 2 && rg.fk->count("verify") == 2, "fix5.quick_reconnect_new_session");
    }
    {   // F6: devices never probes the open device; its ANCS flag comes from the link state
        Rig rg([](Fake& f) { f.devs = {dev(L"BluetoothLE#dev-A", 0), dev(L"BluetoothLE#dev-B", 0)}; });
        BtConfig c;
        c.deviceId = L"BluetoothLE#dev-A";
        rg.start(c);
        rg.until_state(Link::subscribed);
        rg.tr->list_devices(6);
        bool ok = rg.until([&] { return !rg.sink.devices.empty(); });
        std::wstring skip;
        {
            std::lock_guard<std::mutex> g(rg.fk->m);
            skip = rg.fk->lastSkip;
        }
        auto const& d = rg.sink.devices[0].second;
        t.check(ok && skip == L"BluetoothLE#dev-A" && d.size() == 2 && d[0].hasAncs && !d[1].hasAncs, "fix6.devices_skips_open_device");
    }
    {   // stop before start
        Rig rg;
        bool d = rg.stop_now();
        t.check(d && rg.sink.links.empty() && rg.fk->names().empty(), "ctl.stop_before_start");
    }
    {   // solicitation advert only while not connected, and only when configured
        Rig rg([](Fake& f) { f.conn = false; });
        BtConfig c;
        c.solicitAdvert = true;
        rg.start(c);
        bool on = rg.until([&] { return rg.fk->count("advert:1") == 1; });
        rg.fk->conn = true;
        rg.fk->wake(kFlagConn);
        bool s = rg.until_state(Link::subscribed);
        t.check(on && s && rg.fk->count("advert:0") >= 1 && in_order(rg.fk->names(), {"advert:1", "advert:0", "discover"}),
                "ctl.advert_while_disconnected_only");
        Rig r2([](Fake& f) { f.conn = false; });
        r2.start();
        r2.until_state(Link::waiting);
        r2.loop.pump_for(100);
        t.check(r2.fk->count("advert:1") == 0, "ctl.advert_off_by_default");
    }
    {   // list_devices: tags computed on the engine thread, no addresses needed
        Rig rg([](Fake& f) { f.devs = {dev(L"BluetoothLE#dev-A"), dev(L"BluetoothLE#dev-B", 0)}; });
        BtConfig c;
        c.deviceId = L"BluetoothLE#dev-A";
        rg.start(c);
        rg.tr->list_devices(5);
        bool ok = rg.until([&] { return !rg.sink.devices.empty(); });
        auto const& d = rg.sink.devices[0];
        t.check(ok && d.first == 5 && d.second.size() == 2 && d.second[0].tag == "a1b2c3d4e5f6" && d.second[0].hasAncs &&
                    !d.second[1].hasAncs && d.second[1].paired && !rg.sink.offThread,
                "ctl.list_devices");
    }
    {   // discovery unreachable then disconnected -> waiting
        Rig rg([](Fake& f) { f.discoverQ.push_back(StepOutcome{Outcome::unreachable, Step::service_cached, kHrNotConnected, 0}); });
        rg.start();
        rg.until([&] { return rg.fk->count("discover") >= 1; });
        rg.fk->conn = false;
        rg.fk->wake(kFlagConn);
        bool w = rg.until([&] { return rg.sink.last() == Link::waiting && rg.sink.count_state(Link::waiting) >= 1; });
        rg.fk->conn = true;
        rg.fk->wake(kFlagConn);
        bool s = rg.until_state(Link::subscribed);
        t.check(w && s, "ctl.unreachable_during_discovery");
    }
    {   // host destroys the transport without stop: quiet cleanup, nothing delivered afterwards
        Loop loop;
        RecLog log;
        Rec sink;
        auto f = std::make_unique<Fake>();
        Fake* fk = f.get();
        f->devs = {dev(L"BluetoothLE#dev-A")};
        auto tr = make_transport_with_backend(loop.post(), log, tag_of, std::move(f), fast_timing());
        tr->start(sink, BtConfig{});
        loop.pump_until([&] { return sink.count_state(Link::subscribed) == 1; });
        tr->write_control_point(1, Bytes{2});
        (void)fk;
        tr.reset();
        size_t total = sink.total(), logs = log.events.size();
        int posted = loop.posted.load();
        loop.pump_for(150);
        bool quiet = true;
        {
            std::lock_guard<std::mutex> g(loop.m);
            quiet = loop.q.empty();
        }
        // tasks posted before detach may still run, but they must not reach the sink or the log
        t.check(sink.total() == total && log.events.size() == logs && quiet && loop.posted.load() >= posted, "ctl.detach_without_stop");
    }
    {   // make_winrt_transport links (address only; never called: no Bluetooth at run time)
        auto volatile fp = &bt::make_winrt_transport;
        t.check(fp != nullptr, "build.make_winrt_transport_links");
    }

    // ------------------------------------------------------------------ result line
    std::string failed = "[";
    for (size_t i = 0; i < t.failures.size(); ++i) {
        if (i) failed += ",";
        failed += "\"" + t.failures[i] + "\"";
    }
    failed += "]";
    std::printf("{\"ok\":%s,\"suite\":\"transport\",\"passed\":%d,\"failed\":%s}\n", t.failures.empty() ? "true" : "false", t.passed,
                failed.c_str());
    std::fflush(stdout);
    return t.failures.empty() ? 0 : 1;
}
