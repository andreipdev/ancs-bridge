// ancs-bridge: offline engine tests.
// FakePhone + fake clock and timers + in-memory store. No Bluetooth, no files, no network.
// Prints one JSON line {"ok":...,"suite":"engine","passed":N,"failed":[...]} and exits 0 or 1.
#include "engine/engine.h"
#include "engine/fake_phone.h"
#include "engine/test_doubles.h"
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

using namespace bt;
using namespace bt::testing;
namespace J = winrt::Windows::Data::Json;
using Opts = std::map<std::string, std::string>;

namespace {

struct Run {
    int passed = 0;
    std::vector<std::string> failures;
    void check(bool cond, std::string const& name) {
        if (cond) ++passed;
        else failures.push_back(name);
    }
};
Run R;
#define CHECK(cond, name) R.check((cond), (name))

constexpr uint8_t NEG = evflag::NegativeAction;
constexpr const wchar_t* kMarker = L"NOTIF-TEST-0A1B2C";

uint64_t utc_ticks(int y, int mo, int d, int h, int mi, int s) {
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(y);
    st.wMonth = static_cast<WORD>(mo);
    st.wDay = static_cast<WORD>(d);
    st.wHour = static_cast<WORD>(h);
    st.wMinute = static_cast<WORD>(mi);
    st.wSecond = static_cast<WORD>(s);
    FILETIME ft{};
    SystemTimeToFileTime(&st, &ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

// ---------------------------------------------------------------- JSON helpers
J::JsonObject parse(std::string const& s) {
    J::JsonObject o{nullptr};
    if (!J::JsonObject::TryParse(winrt::to_hstring(s), o)) return nullptr;
    return o;
}
std::string S(J::JsonObject const& o, const wchar_t* k) {
    if (!o || !o.HasKey(k)) return "<missing>";
    auto v = o.GetNamedValue(k);
    if (v.ValueType() != J::JsonValueType::String) return "<not-string>";
    return winrt::to_string(v.GetString());
}
bool B(J::JsonObject const& o, const wchar_t* k) {
    if (!o || !o.HasKey(k) || o.GetNamedValue(k).ValueType() != J::JsonValueType::Boolean) return false;
    return o.GetNamedBoolean(k);
}
double N(J::JsonObject const& o, const wchar_t* k) {
    if (!o || !o.HasKey(k) || o.GetNamedValue(k).ValueType() != J::JsonValueType::Number) return -12345;
    return o.GetNamedNumber(k);
}
bool is_null(J::JsonObject const& o, const wchar_t* k) {
    return o && o.HasKey(k) && o.GetNamedValue(k).ValueType() == J::JsonValueType::Null;
}
J::JsonObject O(J::JsonObject const& o, const wchar_t* k) {
    if (!o || !o.HasKey(k) || o.GetNamedValue(k).ValueType() != J::JsonValueType::Object) return J::JsonObject();
    return o.GetNamedObject(k);
}
J::JsonArray A(J::JsonObject const& o, const wchar_t* k) {
    if (!o || !o.HasKey(k) || o.GetNamedValue(k).ValueType() != J::JsonValueType::Array) return J::JsonArray();
    return o.GetNamedArray(k);
}
std::string err_code(Response const& r) {
    auto o = parse(r.json);
    if (!o || !o.HasKey(L"error")) return "<none>";
    return S(O(o, L"error"), L"code");
}
std::string err_detail(Response const& r, const wchar_t* k) {
    auto o = parse(r.json);
    if (!o || !o.HasKey(L"error")) return "<none>";
    auto e = O(o, L"error");
    if (!e.HasKey(L"details")) return "<none>";
    auto d = O(e, L"details");
    if (!d.HasKey(k)) return "<none>";
    auto v = d.GetNamedValue(k);
    if (v.ValueType() == J::JsonValueType::String) return winrt::to_string(v.GetString());
    if (v.ValueType() == J::JsonValueType::Boolean) return v.GetBoolean() ? "true" : "false";
    return "<other>";
}
bool ascii_line(std::string const& s) {
    if (s.empty() || s.front() != '{' || s.back() != '}') return false;
    for (unsigned char c : s)
        if (c < 0x20 || c > 0x7E) return false;
    return true;
}
bool has_str(J::JsonArray const& a, std::string const& v) {
    for (auto const& x : a)
        if (x.ValueType() == J::JsonValueType::String && winrt::to_string(x.GetString()) == v) return true;
    return false;
}

// ---------------------------------------------------------------- harness
struct H {
    FakeClock clock;
    FakeLoop loop;
    FakeTimers timers{clock};
    RecordingLog log;
    std::shared_ptr<MemStore> store;
    std::unique_ptr<FakePhone> phone;
    std::unique_ptr<IEngine> eng;
    BtConfig cfg;
    std::vector<BtConfig> saved;
    int shutdownRequests = 0;
    bool saveOk = true;

    explicit H(std::function<void(BtConfig&)> tweak = {}, std::shared_ptr<MemStore> shared = nullptr, bool startNow = true) {
        clock.t = utc_ticks(2026, 12, 11, 14, 0, 0);
        store = shared ? shared : std::make_shared<MemStore>();
        cfg.mode = L"live";
        cfg.allowAllApps = true;
        cfg.marker = kMarker;
        cfg.dismiss = L"enabled";
        cfg.iphoneDismissVerified = true;
        if (tweak) tweak(cfg);
        phone = std::make_unique<FakePhone>(loop.poster(), 20);
        phone->set_delay([this](uint32_t ms, std::function<void()> fn) { timers.after(ms, std::move(fn)); });
        phone->set_app_name("com.example.shop", "Example Shop");
        phone->set_app_name("com.example.news", "Example News");
        phone->set_app_name("com.apple.MobileSMS", "Messages");
        if (startNow) boot();
    }
    void boot() {
        EngineDeps d;
        d.transport = phone.get();
        d.store = store.get();
        d.clock = &clock;
        d.timers = &timers;
        d.log = &log;
        d.config = cfg;
        d.saveConfig = [this](BtConfig const& c) {
            if (saveOk) saved.push_back(c);
            return saveOk;
        };
        d.requestShutdown = [this] { ++shutdownRequests; };
        d.processStartTicks = clock.t;
        eng = make_engine(d);
        std::string err;
        bool ok = eng->start(err);
        CHECK(ok, "harness.start");
        loop.pump();
    }
    engine::Engine& E() { return *static_cast<engine::Engine*>(eng.get()); }
    void settle(uint64_t ms = 0) { timers.advance(ms, loop); }
    void connect() {
        phone->connect();
        settle(2000);   // catch-up quiet period
    }
    Response call(std::string const& cmd, Opts opts = {}) {
        Request r;
        r.command = cmd;
        r.opts = std::move(opts);
        auto out = std::make_shared<std::optional<Response>>();
        auto calls = std::make_shared<int>(0);
        eng->handle(r, [out, calls](Response x) {
            *out = std::move(x);
            ++*calls;
        });
        for (int i = 0; i < 800 && !out->has_value(); ++i) {
            loop.pump();
            if (!out->has_value()) timers.advance(50, loop);
        }
        lastCalls = calls;
        if (!out->has_value()) return Response{-1, ""};
        return **out;
    }
    std::shared_ptr<int> lastCalls;

    uint32_t promo(std::string msg = "Up to 50% off until Sunday https://shop.example.com/sale", std::string date = "20261211T095800") {
        uint32_t uid = phone->add("com.example.shop", "Weekend sale", "", std::move(msg), std::move(date), NEG, category::Other);
        settle(10);
        return uid;
    }
    J::JsonObject read(Opts o = {}) { return parse(call("read", std::move(o)).json); }
    J::JsonArray items() {
        auto r = read({{"max", "200"}});
        return r ? A(r, L"items") : J::JsonArray();
    }
    J::JsonObject item_by_key(std::string const& key) {
        for (auto const& v : items()) {
            auto o = v.GetObject();
            if (S(o, L"key") == key) return o;
        }
        return nullptr;
    }
    J::JsonObject last_item() {
        auto a = items();
        if (a.Size() == 0) return nullptr;
        return a.GetAt(a.Size() - 1).GetObject();
    }
    std::string handle_of_last() {
        auto o = last_item();
        if (!o || is_null(o, L"handle")) return "";
        return S(o, L"handle");
    }
    Response prepare(std::string const& handle) { return call("prepare-dismiss", {{"handle", handle}}); }
    Response dismiss(std::string const& handle, std::string const& confirm, std::string reason = "promotional") {
        Opts o{{"handle", handle}, {"reason", reason}};
        if (!confirm.empty()) o["confirm"] = confirm;
        return call("dismiss", std::move(o));
    }
    // prepare + dismiss on the newest item; returns the dismiss response.
    Response prepare_and_dismiss(std::string const& handle) {
        auto p = prepare(handle);
        auto po = parse(p.json);
        if (!po || !B(po, L"ok")) return p;
        return dismiss(handle, S(po, L"confirmToken"));
    }
    size_t count_writes(uint8_t cmd) const {
        size_t n = 0;
        for (auto const& w : phone->writes()) n += !w.empty() && w[0] == cmd;
        return n;
    }
    uint64_t kv(const char* name) const { return store->get_u64(name, 0); }
};

bool read_only_check(H& h);

// A valid handle for the newest stored item (read gives none for a blocked item).
std::string manual_handle(H& h) {
    Item const* st = h.store->by_seq(h.store->stats().lastSeq);
    if (!st) return "";
    ids::Handle2 hd;
    hd.seq = st->seq;
    hd.tag16 = st->contentTag.substr(0, 16);
    hd.bundleTag = ids::bundle_tag(h.store->hmac_key(), st->bundleId);
    hd.issued = bridge::unix_of(h.clock.t);
    return ids::make_handle2(h.store->hmac_key(), hd);
}
bool list_has_exact_w(std::vector<std::wstring> const& v, std::wstring const& x);

void guard(const char* name, void (*fn)()) {
    if (GetEnvironmentVariableA("ENGINE_TEST_TRACE", nullptr, 0)) fprintf(stderr, "%s\n", name);
    try {
        fn();
    } catch (winrt::hresult_error const&) {
        R.failures.push_back(std::string(name) + ".exception");
    } catch (...) {
        R.failures.push_back(std::string(name) + ".exception");
    }
}

// ================================================================ ingest
void t_ingest_basic() {
    H h;
    h.connect();
    CHECK(h.E().catchup_complete(), "session.catchup_complete_on_empty_phone");
    h.promo();
    auto it = h.last_item();
    CHECK(it != nullptr, "ingest.added_becomes_item");
    if (!it) return;
    CHECK(S(it, L"bundleId") == "com.example.shop" && S(it, L"app") == "Example Shop", "ingest.bundle_and_app_name");
    CHECK(S(it, L"title") == "Weekend sale", "ingest.title");
    CHECK(S(it, L"preview") == "Up to 50% off until Sunday [link]", "ingest.link_redacted");
    CHECK(has_str(A(it, L"redactions"), "link"), "ingest.redaction_flag_link");
    auto key = S(it, L"key");
    CHECK(key.size() == 22 && key.rfind("k2", 0) == 0, "ingest.key_format");
    CHECK(S(it, L"live") == "live" && !B(it, L"preExisting") && S(it, L"source") == "ANCS", "ingest.live_not_preexisting");
    CHECK(S(it, L"category") == "Other" && N(it, L"categoryId") == 0, "ingest.category");
    CHECK(B(O(it, L"flags"), L"negativeAction") && !B(O(it, L"flags"), L"silent"), "ingest.flags");
    CHECK(S(it, L"negativeActionLabel") == "Clear", "ingest.negative_label");
    CHECK(S(it, L"notifiedAtLocal") == "2026-12-11T09:58:00", "ingest.notified_local");
    {
        auto d = ancs::parse_phone_date("20261211T095800");
        auto t = ancs::phone_date_to_utc_ticks(*d);
        CHECK(t && S(it, L"notifiedAt") == bridge::iso_utc(*t), "ingest.notified_utc_via_pc_zone");
    }
    CHECK(S(it, L"receivedAt") == "2026-12-11T14:00:02Z", "ingest.received_at");
}

void t_ingest_otp_hidden() {
    H h;
    h.connect();
    h.phone->add("com.example.bank", "Bank", "", "Your verification code is 482913", "20261211T095800", NEG, category::Other);
    h.settle(10);
    auto it = h.last_item();
    CHECK(it && B(it, L"previewHidden") && S(it, L"preview").empty(), "ingest.otp_preview_hidden_empty");
    CHECK(it && has_str(A(it, L"redactions"), "sensitive_content"), "ingest.otp_sensitive_flag");
    CHECK(!h.store->contains(L"482913") && !h.store->contains(L"verification"), "ingest.otp_text_not_stored");
    CHECK(it && B(it, L"canDismiss") && is_null(it, L"dismissBlocked"), "nopolicy.sensitive_item_dismissable");
}

void t_ingest_redaction_kinds() {
    H h;
    h.connect();
    h.phone->add("com.example.news", "Call 555 0100 2233", "", "Mail me at someone@example.com or call +1 415 555 0100", "20261211T095800",
                 NEG, category::News);
    h.settle(10);
    auto it = h.last_item();
    CHECK(it && S(it, L"title") == "Call [number]", "ingest.title_number_redacted");
    CHECK(it && has_str(A(it, L"redactions"), "email") && has_str(A(it, L"redactions"), "number"), "ingest.email_and_number_flags");
    CHECK(!h.store->contains(L"someone@example.com") && !h.store->contains(L"0100"), "ingest.redacted_values_not_stored");
}

void t_ingest_invalid_bundle() {
    H h;
    h.connect();
    h.phone->add("com.bad id!", "T", "", "M", "20261211T095800", NEG, category::Other);
    h.phone->add("", "T", "", "M", "20261211T095800", NEG, category::Other);
    h.settle(10);
    CHECK(h.store->size() == 0 && h.E().dropped_invalid() == 2, "ingest.invalid_bundle_dropped");
}

void t_ingest_blocked() {
    H h([](BtConfig& c) { c.blockedBundleIds = {L"com.example.shop"}; });
    h.connect();
    h.promo();
    CHECK(h.store->size() == 0, "ingest.blocked_not_stored");
    CHECK(h.kv(engine::kv::blockedApps) == 1, "ingest.blocked_counted");
    auto st = parse(h.call("status").json);
    CHECK(st && N(O(st, L"lost"), L"blockedApps") == 1, "ingest.blocked_in_status");
    CHECK(!h.store->contains(L"Weekend"), "ingest.blocked_text_absent");
}

void t_ingest_live_allowlist() {
    H h([](BtConfig& c) {
        c.allowAllApps = false;
        c.allowedBundleIds = {L"com.example.news"};
    });
    h.connect();
    h.promo();
    h.phone->add("com.example.news", "Headline", "", "Story", "20261211T095800", NEG, category::News);
    h.settle(10);
    CHECK(h.store->size() == 1 && h.last_item() && S(h.last_item(), L"bundleId") == "com.example.news", "ingest.live_allowlist");
}

void t_ingest_synthetic() {
    H h([](BtConfig& c) { c.mode = L"synthetic"; });
    h.connect();
    h.promo();
    h.phone->add("com.apple.MobileSMS", "Alex", "", "NOTIF-TEST-0A1B2C lunch?", "20261211T095800", NEG, category::Social);
    h.settle(10);
    CHECK(h.store->size() == 1, "ingest.synthetic_marker_only");
    auto it = h.last_item();
    CHECK(it && B(it, L"synthetic") && S(it, L"preview") == "NOTIF-TEST-0A1B2C lunch?", "ingest.synthetic_flag_marker_kept");
    CHECK(h.E().filtered_synthetic() == 1, "ingest.synthetic_non_marker_counted");
}

void t_ingest_app_name_once() {
    H h;
    h.connect();
    h.promo("one");
    h.promo("two");
    h.promo("three");
    CHECK(h.count_writes(1) == 1, "ingest.app_name_fetched_once_per_session");
    h.phone->disconnect();
    h.settle(10);
    h.connect();
    h.promo("four");
    CHECK(h.count_writes(1) == 2, "ingest.app_name_fetched_again_next_session");
}

void t_ingest_fragmentation() {
    H h;
    h.phone->set_fragment_bytes(1);
    h.connect();
    std::string longMsg(400, 'x');
    h.promo("Great deal " + longMsg);
    auto it = h.last_item();
    CHECK(it && B(it, L"previewTruncated") && S(it, L"preview").size() > 100, "ingest.one_byte_fragments_reassembled");
    h.phone->set_fragment_bytes(20);
    h.promo("again");
    CHECK(h.store->size() == 2, "ingest.fragmentation_20_bytes");
}

void t_ingest_removed_keeps_text() {
    H h;
    h.connect();
    uint32_t uid = h.promo();
    h.phone->remove(uid);
    h.settle(10);
    auto it = h.last_item();
    CHECK(it && S(it, L"live") == "removed" && S(it, L"removedReason") == "cleared_on_phone", "ingest.removed_reason");
    CHECK(it && S(it, L"title") == "Weekend sale" && !is_null(it, L"removedAt"), "ingest.removed_keeps_text");
    CHECK(it && S(it, L"dismissBlocked") == "not_live" && is_null(it, L"handle"), "ingest.removed_not_dismissable");
}

void t_ingest_modified() {
    H h;
    h.connect();
    uint32_t uid = h.promo("Sale 1");
    auto oldKey = S(h.last_item(), L"key");
    h.phone->modify(uid, "Sale 2");
    h.settle(10);
    CHECK(h.store->size() == 2, "ingest.modified_creates_new_item");
    auto n = h.last_item();
    CHECK(n && S(n, L"supersedes") == oldKey && S(n, L"preview") == "Sale 2" && S(n, L"live") == "live", "ingest.modified_supersedes");
    auto o = h.item_by_key(oldKey);
    CHECK(o && S(o, L"removedReason") == "superseded", "ingest.modified_old_superseded");
    // same content again: flags only
    h.phone->modify(uid, "Sale 2");
    h.settle(10);
    CHECK(h.store->size() == 2, "ingest.modified_same_content_no_new_item");
    // removal now applies to the new item
    h.phone->remove(uid);
    h.settle(10);
    CHECK(S(h.last_item(), L"removedReason") == "cleared_on_phone", "ingest.binding_moved_to_new_item");
}

void t_ingest_missed_before_fetch() {
    H h;
    h.connect();
    // a: fetch in flight; b: queued, then removed before its fetch starts
    h.phone->add("com.example.shop", "A", "", "a", "20261211T095800", NEG, category::Other);
    uint32_t b = h.phone->add("com.example.shop", "B", "", "b", "20261211T095801", NEG, category::Other);
    h.phone->remove(b);
    h.settle(10);
    CHECK(h.kv(engine::kv::missedBeforeFetch) == 1 && h.store->size() == 1, "ingest.removed_while_queued_missed");
    // removed on the phone before the fetch reached it: ATT 0xA2
    uint32_t c = h.phone->add("com.example.shop", "C", "", "c", "20261211T095802", NEG, category::Other);
    h.phone->forget(c);
    h.settle(10);
    CHECK(h.kv(engine::kv::missedBeforeFetch) == 2 && h.store->size() == 1, "ingest.gone_at_fetch_missed");
    auto st = parse(h.call("status").json);
    CHECK(st && N(O(st, L"lost"), L"missedBeforeFetch") == 2, "ingest.missed_in_status");
}

// ================================================================ sessions and catch-up
void t_reconnect_rebinds() {
    H h;
    h.phone->set_renumber_on_connect(true);
    h.connect();
    h.promo("a");
    h.promo("b");
    auto before = h.items();
    std::vector<std::string> keys;
    for (auto const& v : before) keys.push_back(S(v.GetObject(), L"key"));
    uint64_t s1 = h.E().session();
    h.phone->disconnect();
    h.settle(10);
    CHECK(S(h.last_item(), L"live") == "unknown", "session.disconnected_live_unknown");
    h.connect();
    CHECK(h.E().session() == s1 + 1, "session.new_session_number");
    auto after = h.items();
    bool same = after.Size() == keys.size();
    for (uint32_t i = 0; same && i < after.Size(); ++i) {
        auto o = after.GetAt(i).GetObject();
        same = S(o, L"key") == keys[i] && S(o, L"live") == "live" && !B(o, L"preExisting");
    }
    CHECK(same && h.store->size() == 2, "session.rebind_by_content_no_duplicates_same_keys");
    CHECK(h.log.count(LogEvent::item_rebound) == 2, "session.rebind_logged");
}

void t_gone_at_reconnect() {
    H h;
    h.connect();
    uint32_t a = h.promo("a");
    h.promo("b");
    h.phone->disconnect();
    h.settle(10);
    h.phone->forget(a);   // cleared while out of range
    h.phone->connect();
    h.settle(200);
    auto first = h.items().GetAt(0).GetObject();
    CHECK(S(first, L"live") == "unknown" && is_null(first, L"removedReason"), "catchup.not_marked_before_complete");
    h.settle(2000);
    first = h.items().GetAt(0).GetObject();
    CHECK(S(first, L"removedReason") == "gone_at_reconnect", "catchup.gone_at_reconnect_after_complete");
    CHECK(S(h.items().GetAt(1).GetObject(), L"live") == "live", "catchup.present_item_still_live");
}

void t_tombstone_blocks_requeue() {
    H h;
    h.connect();
    h.promo("a");
    auto key = S(h.last_item(), L"key");
    auto ack = h.call("ack", {{"keys", key}});
    CHECK(ack.exitCode == 0, "ack.ok");
    h.phone->disconnect();
    h.settle(10);
    h.connect();
    auto r = h.read();
    CHECK(r && N(r, L"count") == 0 && h.store->size() == 1, "catchup.acked_tombstone_not_requeued");
}

void t_identical_ordinals() {
    H h;
    h.connect();
    h.promo("same");
    h.promo("same");
    auto a = h.items();
    CHECK(a.Size() == 2 && S(a.GetAt(0).GetObject(), L"key") != S(a.GetAt(1).GetObject(), L"key"), "ingest.identical_different_keys");
    // and both re-bind after a reconnect
    h.phone->disconnect();
    h.settle(10);
    h.connect();
    auto b = h.items();
    CHECK(b.Size() == 2 && h.store->size() == 2 && S(b.GetAt(0).GetObject(), L"live") == "live" &&
              S(b.GetAt(1).GetObject(), L"live") == "live",
          "catchup.identical_both_rebound");
}

void t_catchup_cap() {
    H h;
    for (int i = 0; i < 205; ++i)
        h.phone->add("com.example.shop", "T" + std::to_string(i), "", "M" + std::to_string(i), "20261211T095800", NEG, category::Other);
    h.phone->connect();
    h.settle(70000);
    CHECK(h.store->size() == 200, "catchup.cap_200");
    CHECK(h.kv(engine::kv::catchupSkipped) == 5, "catchup.skipped_counted");
    CHECK(h.E().catchup_truncated(), "catchup.truncated_flag");
    auto st = parse(h.call("status").json);
    CHECK(st && has_str(A(O(st, L"link"), L"degraded"), "catchup_truncated"), "catchup.truncated_degraded");
    // highest UIDs first: the five skipped are among the lowest UIDs
    bool lowSkipped = true;
    h.store->for_each([&](Item const& it) {
        if (it.uid >= 101 && it.uid <= 105) lowSkipped = false;
    });
    CHECK(lowSkipped, "catchup.highest_uids_first");
    CHECK(h.phone->concurrent_writes() == 0, "queue.no_concurrent_writes_under_load");
}

void t_service_restart_keeps_keys() {
    auto store = std::make_shared<MemStore>();
    std::vector<std::string> keys;
    {
        H h({}, store);
        h.connect();
        h.promo("a");
        h.promo("b");
        for (auto const& v : h.items()) keys.push_back(S(v.GetObject(), L"key"));
        h.eng->shutdown(nullptr);
    }
    H h2({}, store, false);
    h2.phone->add("com.example.shop", "Weekend sale", "", "a", "20261211T095800", NEG, category::Other);
    h2.phone->add("com.example.shop", "Weekend sale", "", "b", "20261211T095800", NEG, category::Other);
    h2.boot();
    h2.connect();
    auto a = h2.items();
    bool same = a.Size() == 2 && keys.size() == 2 && S(a.GetAt(0).GetObject(), L"key") == keys[0] &&
                S(a.GetAt(1).GetObject(), L"key") == keys[1];
    CHECK(same && store->size() == 2, "session.service_restart_keeps_keys");
    CHECK(h2.E().session() == 2, "session.session_number_persisted");
}

void t_preexisting_new_item() {
    H h;
    h.phone->add("com.example.shop", "Old", "", "old", "20261211T080000", NEG, category::Other);
    h.connect();
    auto it = h.last_item();
    CHECK(it && B(it, L"preExisting") && S(it, L"live") == "live", "catchup.preexisting_new_item");
}

// ================================================================ command queue
void t_one_write_in_flight() {
    H h;
    h.phone->set_data_before_write_done(true);
    h.connect();
    for (int i = 0; i < 10; ++i)
        h.phone->add("com.example.shop", "T", "", "burst " + std::to_string(i), "20261211T095800", NEG, category::Other);
    h.settle(100);
    CHECK(h.store->size() == 10, "queue.burst_all_stored_data_first");
    CHECK(h.phone->concurrent_writes() == 0, "queue.strictly_one_write_in_flight");
    CHECK(h.phone->invalid_writes() == 0, "queue.only_wp1_builder_bytes");
}

void t_timeout_retry() {
    H h;
    h.connect();
    h.phone->drop_next_response();
    h.phone->add("com.example.shop", "T", "", "m", "20261211T095800", NEG, category::Other);
    h.settle(100);
    CHECK(h.store->size() == 0, "queue.waiting_for_dropped_response");
    h.settle(5100);
    CHECK(h.store->size() == 1, "queue.retry_after_timeout");
    CHECK(h.E().queue_counters().timeouts == 1 && h.E().queue_counters().dropped == 0, "queue.timeout_counted_once");
    CHECK(h.count_writes(0) == 2, "queue.single_retry_write");
}

void t_three_timeouts_restart() {
    H h;
    h.connect();
    h.phone->drop_responses(3);
    h.phone->add("com.example.shop", "T1", "", "m1", "20261211T095800", NEG, category::Other);
    h.phone->add("com.example.shop", "T2", "", "m2", "20261211T095800", NEG, category::Other);
    h.settle(16000);
    CHECK(h.phone->restarts() == 1, "queue.three_timeouts_restart_session");
    // T1: timeout, retry, timeout -> dropped; T2: third consecutive timeout -> dropped, restart
    CHECK(h.E().queue_counters().dropped == 2 && h.E().queue_counters().timeouts == 3, "queue.dropped_after_retry");
    CHECK(h.log.count(LogEvent::session_restart) == 1, "queue.restart_logged");
}

void t_foreign_and_unsolicited() {
    H h;
    h.connect();
    h.phone->inject_foreign_response(4242);
    h.settle(10);
    CHECK(h.E().queue_counters().unsolicited == 1, "queue.unsolicited_counted");
    h.phone->drop_next_response();
    h.phone->add("com.example.shop", "T", "", "m", "20261211T095800", NEG, category::Other);
    h.settle(10);
    h.phone->inject_foreign_response(4242);
    h.settle(10);
    CHECK(h.E().queue_counters().foreign == 1, "queue.foreign_counted");
    h.settle(5100);
    CHECK(h.store->size() == 1, "queue.survives_foreign_response");
    auto st = parse(h.call("status").json);
    CHECK(st && N(O(O(st, L"link"), L"contention"), L"foreignResponses") == 1 &&
              N(O(O(st, L"link"), L"contention"), L"unsolicitedFragments") == 1,
          "queue.contention_in_status");
}

// ================================================================ probe
void t_probe_idle() {
    H h;
    h.connect();
    h.settle(117000);   // 119 s after the last traffic
    CHECK(h.phone->probes() == 0, "probe.not_before_idle");
    h.settle(2000);
    CHECK(h.phone->probes() == 1, "probe.after_120s_idle");
    h.settle(100000);
    CHECK(h.phone->probes() == 1, "probe.not_continuous");
    h.settle(25000);
    CHECK(h.phone->probes() == 2, "probe.every_120s_while_idle");
    auto st = parse(h.call("status").json);
    CHECK(st && !is_null(O(st, L"link"), L"lastProbeOkAt"), "probe.last_ok_reported");
}

void t_probe_cccd_cleared() {
    H h;
    h.connect();
    uint64_t s = h.E().session();
    h.phone->clear_cccd();
    h.settle(121000);
    h.settle(2000);
    CHECK(h.phone->restarts() == 1 && h.E().cccd_resets() == 1, "probe.cccd_cleared_restart");
    CHECK(h.E().session() == s + 1, "probe.new_session_after_restart");
}

void t_probe_stalled() {
    H h;
    h.connect();
    h.phone->fail_probes(true);
    h.settle(121000);
    CHECK(!h.E().stalled(), "probe.one_failure_not_stalled");
    h.settle(121000);
    CHECK(h.E().stalled() && h.phone->restarts() == 1, "probe.two_failures_stalled_restart");
    auto st = parse(h.call("status").json);
    CHECK(st && B(O(st, L"link"), L"stalled"), "probe.stalled_in_status");
    h.phone->fail_probes(false);
    h.settle(125000);
    CHECK(!h.E().stalled(), "probe.recovery_clears_stalled");
}

// ================================================================ dismissal
void t_dismiss_happy() {
    H h;
    h.connect();
    uint32_t uid = h.promo();
    auto handle = h.handle_of_last();
    CHECK(!handle.empty() && handle.rfind("h2.", 0) == 0, "dismiss.read_gives_handle");
    auto p = h.prepare(handle);
    auto po = parse(p.json);
    CHECK(p.exitCode == 0 && po && S(po, L"confirmToken").rfind("c1.", 0) == 0, "dismiss.prepare_ok");
    CHECK(po && B(O(po, L"revalidated"), L"uidLive") && B(O(po, L"revalidated"), L"sameContent") &&
              B(O(po, L"revalidated"), L"sameApp") && B(O(po, L"revalidated"), L"sameDate"),
          "dismiss.prepare_revalidated");
    CHECK(po && S(O(po, L"alert"), L"title") == "Weekend sale" && !B(po, L"sideEffects"), "dismiss.prepare_alert_no_side_effects");
    CHECK(h.phone->negative_actions() == 0, "dismiss.prepare_changes_nothing");
    auto d = h.dismiss(handle, S(po, L"confirmToken"));
    auto dout = parse(d.json);
    CHECK(d.exitCode == 0 && dout && B(dout, L"iphoneRemoved") && B(dout, L"iphoneActionSent"), "dismiss.happy_removed");
    CHECK(dout && S(dout, L"verifiedBy") == "notification_source_removed" && N(dout, L"dismissalsThisHour") == 1 &&
              N(dout, L"dismissalsToday") == 1 && B(dout, L"sideEffects"),
          "dismiss.response_fields");
    Bytes expect = ancs::build_perform_action(uid, Action::Negative);
    size_t actions = 0;
    for (auto const& w : h.phone->writes())
        if (!w.empty() && w[0] == 2) actions += (w == expect);
    CHECK(actions == 1 && h.count_writes(2) == 1, "dismiss.exactly_one_negative_action");
    CHECK(h.phone->positive_actions() == 0 && h.phone->invalid_writes() == 0, "dismiss.no_positive_no_invalid");
    auto it = h.last_item();
    CHECK(it && S(it, L"removedReason") == "dismissed_by_bridge" && S(it, L"live") == "removed", "dismiss.item_marked");
    CHECK(h.log.audits.size() == 1 && h.log.audits[0].outcome == "removed|reason=promotional" &&
              h.log.audits[0].bundle == L"com.example.shop",
          "dismiss.audit_line");
    // replay after success
    auto again = h.dismiss(handle, S(po, L"confirmToken"));
    CHECK(err_code(again) == "alert_not_found" && again.exitCode == 4, "dismiss.replay_alert_not_found");
    CHECK(h.count_writes(2) == 1, "dismiss.replay_no_second_write");
    CHECK(*h.lastCalls == 1, "api.done_called_exactly_once");
}

Response gate_prepare(std::function<void(BtConfig&)> tweak, std::string app, uint8_t flags, uint8_t cat, std::string msg,
                      std::string label, std::string* readBlocked) {
    H h(std::move(tweak));
    h.connect();
    uint32_t uid = h.phone->add(app, "Title", "", msg, "20261211T095800", flags, cat);
    if (!label.empty()) h.phone->set_negative_label(uid, label);
    h.settle(10);
    auto it = h.last_item();
    if (readBlocked) *readBlocked = it ? (is_null(it, L"dismissBlocked") ? "null" : S(it, L"dismissBlocked")) : "<none>";
    // build a valid handle by hand (read does not give one for a blocked item)
    Item const* st = h.store->by_seq(h.store->stats().lastSeq);
    if (!st) return Response{-1, ""};
    ids::Handle2 hd;
    hd.seq = st->seq;
    hd.tag16 = st->contentTag.substr(0, 16);
    hd.bundleTag = ids::bundle_tag(h.store->hmac_key(), st->bundleId);
    hd.issued = bridge::unix_of(h.clock.t);
    auto r = h.prepare(ids::make_handle2(h.store->hmac_key(), hd));
    CHECK(h.count_writes(2) == 0, "gate.no_action_written");
    return r;
}

void t_gates() {
    std::string blocked;
    auto r = gate_prepare([](BtConfig& c) { c.dismiss = L"disabled"; }, "com.example.shop", NEG, category::Other, "m", "", &blocked);
    CHECK(err_code(r) == "dismiss_disabled" && r.exitCode == 5 && blocked == "dismiss_disabled", "gate.dismiss_disabled");
    r = gate_prepare([](BtConfig& c) { c.dismiss = L"synthetic-only"; }, "com.example.shop", NEG, category::Other, "m", "", &blocked);
    CHECK(err_code(r) == "dismiss_not_permitted" && err_detail(r, L"gate") == "not_synthetic" && blocked == "not_synthetic",
          "gate.not_synthetic");
    r = gate_prepare({}, "com.example.shop", 0, category::Other, "m", "", &blocked);
    CHECK(err_detail(r, L"gate") == "no_negative_action" && blocked == "no_negative_action", "gate.no_negative_action_integrity");
    // No built-in restrictions
    r = gate_prepare([](BtConfig& c) { c.iphoneDismissVerified = false; }, "com.example.shop", NEG, category::Other, "m", "", &blocked);
    CHECK(r.exitCode == 0 && blocked == "null", "nopolicy.verified_flag_never_gates");
    r = gate_prepare({}, "com.example.shop", NEG, category::MissedCall, "m", "Decline", &blocked);
    CHECK(r.exitCode == 0 && blocked == "null", "nopolicy.call_category_dismissable");
    r = gate_prepare({}, "com.apple.MobileSMS", NEG, category::Social, "m", "", &blocked);
    CHECK(r.exitCode == 0 && blocked == "null", "nopolicy.messages_not_protected_by_default");
    r = gate_prepare({}, "com.example.shop", NEG, category::Other, "Your one-time passcode 1234", "", &blocked);
    CHECK(r.exitCode == 0, "nopolicy.sensitive_dismissable");
    r = gate_prepare({}, "com.example.shop", NEG, category::Other, "m", "Delete", &blocked);
    CHECK(r.exitCode == 0 && blocked == "null", "nopolicy.empty_label_list_allows_any_label");
    // optional user restrictions are still honoured
    r = gate_prepare([](BtConfig& c) { c.protectedBundleIds = {L"com.apple.MobileSMS"}; }, "com.apple.MobileSMS", NEG,
                     category::Social, "m", "", &blocked);
    CHECK(err_detail(r, L"gate") == "app_protected" && r.exitCode == 5 && blocked == "app_protected", "gate.configured_app_protected");
    r = gate_prepare([](BtConfig& c) { c.allowedNegativeLabels = {L"Clear"}; }, "com.example.shop", NEG, category::Other, "m",
                     "Delete", &blocked);
    CHECK(err_detail(r, L"gate") == "label_not_allowed" && blocked == "label_not_allowed", "gate.configured_label_list");
    r = gate_prepare([](BtConfig& c) { c.maxDismissPerHour = 0; c.maxDismissPerDay = 0; }, "com.example.shop", NEG,
                     category::Other, "m", "", &blocked);
    CHECK(r.exitCode == 0 && blocked == "null", "nopolicy.zero_rate_means_unlimited");
}

void t_single_step_dismiss() {
    H h;
    h.connect();
    uint32_t uid = h.phone->add("com.apple.mobilephone", "Alex", "", "Missed call", "20261211T095800", NEG, category::MissedCall);
    h.phone->set_negative_label(uid, "Decline");
    h.settle(10);
    auto it = h.last_item();
    CHECK(it && B(it, L"canDismiss") && S(it, L"negativeActionLabel") == "Decline", "nopolicy.call_item_dismissable_label_exposed");
    auto handle = h.handle_of_last();
    auto r = h.call("dismiss", {{"handle", handle}, {"reason", "user asked: clear the missed call"}});
    auto o = parse(r.json);
    CHECK(r.exitCode == 0 && o && B(o, L"iphoneRemoved"), "nopolicy.single_step_dismiss_without_confirm");
    CHECK(h.count_writes(0) >= 2 && h.count_writes(2) == 1, "nopolicy.single_step_still_revalidates");
    CHECK(h.log.audits.size() == 1 && h.log.audits[0].outcome == "removed|reason=user asked: clear the missed call",
          "nopolicy.reason_in_audit");
    std::string longReason(65, 'r');
    CHECK(err_code(h.call("dismiss", {{"handle", handle}, {"reason", longReason}})) == "usage", "nopolicy.reason_over_64_usage");
    // single-step dismiss still revalidates against the phone
    uint32_t u2 = h.promo("x");
    auto h2 = h.handle_of_last();
    h.phone->alter(u2, [](FakePhone::PhoneNotification& n) { n.message = "y"; });
    auto m = h.call("dismiss", {{"handle", h2}});
    CHECK(err_detail(m, L"reason") == "content" && h.count_writes(2) == 1, "nopolicy.single_step_mismatch_refused");
}

void t_handles() {
    H h;
    h.connect();
    h.promo();
    auto handle = h.handle_of_last();
    std::string t = handle;
    t[t.size() / 2] = t[t.size() / 2] == 'A' ? 'B' : 'A';
    auto r = h.prepare(t);
    CHECK(err_code(r) == "handle_invalid" && r.exitCode == 4, "dismiss.tampered_handle");
    CHECK(err_code(h.prepare("h2.garbage")) == "handle_invalid", "dismiss.garbage_handle");
    h.settle(901000);
    r = h.prepare(handle);
    CHECK(err_code(r) == "handle_expired" && r.exitCode == 4, "dismiss.expired_handle");
    CHECK(h.log.audits.empty(), "dismiss.prepare_not_audited");
}

void t_not_live() {
    H h;
    h.connect();
    h.promo();
    auto handle = h.handle_of_last();
    // emulate an item left over from an earlier session (not re-bound, catch-up truncated)
    h.store->mutable_item(h.store->stats().lastSeq)->sessionId = h.E().session() - 1;
    auto r = h.prepare(handle);
    CHECK(err_code(r) == "alert_not_live" && r.exitCode == 4, "dismiss.previous_session_not_live");
    h.store->mutable_item(h.store->stats().lastSeq)->sessionId = h.E().session();
    h.phone->disconnect();
    h.settle(10);
    r = h.prepare(handle);
    CHECK(err_code(r) == "link_not_ready" && r.exitCode == 6 && err_detail(r, L"state") == "waiting", "dismiss.link_not_ready");
}

void t_revalidation_mismatch() {
    {
        H h;
        h.connect();
        uint32_t uid = h.promo();
        auto handle = h.handle_of_last();
        h.phone->alter(uid, [](FakePhone::PhoneNotification& n) { n.message = "Different text now"; });
        auto r = h.prepare(handle);
        CHECK(err_code(r) == "handle_mismatch" && err_detail(r, L"reason") == "content" && r.exitCode == 4, "reval.content_changed");
    }
    {
        H h;
        h.connect();
        uint32_t uid = h.promo();
        auto handle = h.handle_of_last();
        h.phone->alter(uid, [](FakePhone::PhoneNotification& n) { n.bundleId = "com.other.app"; });
        CHECK(err_detail(h.prepare(handle), L"reason") == "original_app", "reval.app_changed");
    }
    {
        H h;
        h.connect();
        uint32_t uid = h.promo();
        auto handle = h.handle_of_last();
        h.phone->alter(uid, [](FakePhone::PhoneNotification& n) { n.date = "20261211T095900"; });
        CHECK(err_detail(h.prepare(handle), L"reason") == "timestamp", "reval.date_changed");
    }
    {
        H h([](BtConfig& c) { c.allowedNegativeLabels = {L"Clear"}; });
        h.connect();
        uint32_t uid = h.promo();
        auto handle = h.handle_of_last();
        h.phone->set_negative_label(uid, "Decline");
        auto r = h.prepare(handle);
        CHECK(err_code(r) == "dismiss_not_permitted" && err_detail(r, L"gate") == "label_not_allowed", "reval.fresh_label_not_allowed");
    }
    {
        H h;
        h.connect();
        uint32_t uid = h.promo();
        auto handle = h.handle_of_last();
        h.phone->forget(uid);
        auto r = h.prepare(handle);
        CHECK(err_code(r) == "alert_not_found", "reval.uid_gone_0xA2");
        CHECK(S(h.last_item(), L"removedReason") == "cleared_on_phone", "reval.uid_gone_marks_removed");
    }
    {
        // content changes between prepare and dismiss: dismiss revalidates again
        H h;
        h.connect();
        uint32_t uid = h.promo();
        auto handle = h.handle_of_last();
        auto po = parse(h.prepare(handle).json);
        h.phone->alter(uid, [](FakePhone::PhoneNotification& n) { n.title = "Changed"; });
        auto r = h.dismiss(handle, S(po, L"confirmToken"));
        CHECK(err_detail(r, L"reason") == "content" && h.count_writes(2) == 0, "reval.dismiss_revalidates_again");
        CHECK(h.log.audits.size() == 1 && h.log.audits[0].outcome == "handle_mismatch|reason=promotional", "reval.audit_on_refusal");
    }
    {
        H h;
        h.connect();
        h.promo();
        auto handle = h.handle_of_last();
        h.phone->drop_responses(2);
        auto r = h.prepare(handle);
        CHECK(err_code(r) == "revalidation_timeout" && r.exitCode == 6, "reval.timeout");
    }
}

void t_action_failures() {
    {
        H h;
        h.connect();
        h.promo();
        h.phone->fail_next_action(WriteResult::att_error, atterr::ActionFailed);
        auto r = h.prepare_and_dismiss(h.handle_of_last());
        CHECK(err_code(r) == "action_failed" && r.exitCode == 6, "action.0xA3_action_failed");
        CHECK(h.count_writes(2) == 1, "action.failed_not_retried");
    }
    {
        H h;
        h.connect();
        h.promo();
        h.phone->fail_next_action(WriteResult::att_error, atterr::InvalidParameter);
        auto r = h.prepare_and_dismiss(h.handle_of_last());
        CHECK(err_code(r) == "alert_not_found" && S(h.last_item(), L"removedReason") == "cleared_on_phone", "action.0xA2_not_found");
    }
    {
        H h;
        h.connect();
        h.promo();
        h.phone->fail_next_action(WriteResult::unreachable, 0);
        auto r = h.prepare_and_dismiss(h.handle_of_last());
        CHECK(err_code(r) == "bluetooth_error" && r.exitCode == 6, "action.write_failure_bluetooth_error");
    }
    {
        H h;
        h.connect();
        h.promo();
        h.phone->set_action_removes(false);
        auto r = h.prepare_and_dismiss(h.handle_of_last());
        CHECK(err_code(r) == "removal_not_verified" && r.exitCode == 7 && err_detail(r, L"iphoneActionSent") == "true",
              "action.no_removed_event_exit7");
        auto o = parse(r.json);
        CHECK(o && B(o, L"sideEffects"), "action.unverified_side_effects");
        h.settle(30000);
        CHECK(h.count_writes(2) == 1, "action.unverified_never_retried");
        CHECK(h.log.audits.size() == 1 && h.log.audits[0].outcome == "removal_not_verified|reason=promotional",
              "action.unverified_audited");
    }
}

void t_confirm_tokens() {
    H h;
    h.connect();
    h.promo("one");
    auto h1 = h.handle_of_last();
    h.promo("two");
    auto h2 = h.handle_of_last();
    auto p1 = parse(h.prepare(h1).json);
    auto r = h.dismiss(h2, S(p1, L"confirmToken"));
    CHECK(err_code(r) == "confirmation_invalid" && r.exitCode == 4, "confirm.other_handle_invalid");
    CHECK(err_code(h.dismiss(h1, "c1.garbage")) == "confirmation_invalid", "confirm.garbage");
    auto p2 = parse(h.prepare(h1).json);
    h.settle(121000);
    r = h.dismiss(h1, S(p2, L"confirmToken"));
    CHECK(err_code(r) == "confirmation_expired" && r.exitCode == 4, "confirm.expired");
    CHECK(h.count_writes(2) == 0, "confirm.no_action_on_refusal");
    CHECK(h.log.audits.size() == 3, "dismiss.audit_every_attempt");
    auto u = h.call("dismiss", {{"handle", h1}, {"confirm", "x"}, {"reason", "because"}});
    CHECK(err_code(u) == "confirmation_invalid", "nopolicy.free_text_reason_given_confirm_still_checked");
}

void t_rate_limits() {
    H h([](BtConfig& c) {
        c.maxDismissPerHour = 2;
        c.maxDismissPerDay = 3;
    });
    h.connect();
    auto one = [&](std::string m) {
        h.promo(m);
        return h.prepare_and_dismiss(h.handle_of_last());
    };
    CHECK(one("a").exitCode == 0 && one("b").exitCode == 0, "rate.two_allowed");
    h.promo("c");
    auto it = h.last_item();
    CHECK(it && S(it, L"dismissBlocked") == "rate_limited", "rate.read_shows_rate_limited");
    auto st = parse(h.call("status").json);
    CHECK(st && N(O(st, L"dismiss"), L"thisHour") == 2 && N(O(st, L"dismiss"), L"today") == 2, "rate.status_counts");
    h.settle(3601000);
    CHECK(one("d").exitCode == 0, "rate.hour_window_rolls");
    h.promo("e");
    CHECK(S(h.last_item(), L"dismissBlocked") == "rate_limited", "rate.day_limit_in_read");
    auto r = h.dismiss(manual_handle(h), "");
    CHECK(err_code(r) == "rate_limited" && r.exitCode == 5 && h.count_writes(2) == 3, "rate.day_limit");
    h.settle(86400000);
    CHECK(one("f").exitCode == 0, "rate.day_window_rolls");
}

void t_rate_persisted() {
    auto store = std::make_shared<MemStore>();
    {
        H h([](BtConfig& c) { c.maxDismissPerHour = 1; }, store);
        h.connect();
        h.promo("a");
        CHECK(h.prepare_and_dismiss(h.handle_of_last()).exitCode == 0, "rate.persist_first");
        h.eng->shutdown(nullptr);
    }
    H h2([](BtConfig& c) { c.maxDismissPerHour = 1; }, store);
    h2.connect();
    h2.promo("b");
    auto it = h2.last_item();
    CHECK(it && S(it, L"dismissBlocked") == "rate_limited", "rate.survives_restart");
}

// ================================================================ API
void t_status_golden() {
    H h;
    h.connect();
    h.promo();
    auto r = h.call("status");
    auto o = parse(r.json);
    CHECK(r.exitCode == 0 && o && B(o, L"ok") && S(o, L"schema") == "ancs-bridge/1" && S(o, L"command") == "status",
          "status.envelope");
    if (!o) return;
    CHECK(S(o, L"version") == "0.1.0" && !B(o, L"sideEffects") && S(o, L"generatedAt") == "2026-12-11T14:00:02Z", "status.version");
    auto svc = O(o, L"service");
    CHECK(B(svc, L"running") && N(svc, L"uptimeSeconds") == 2 && S(svc, L"startedAt") == "2026-12-11T14:00:00Z", "status.service");
    auto l = O(o, L"link");
    CHECK(S(l, L"state") == "ready" && !B(l, L"stalled") && B(l, L"catchupComplete") && N(l, L"session") == 1, "status.link_ready");
    CHECK(N(l, L"mtu") == 23 && B(l, L"bonded") && B(l, L"secureConnections") && S(l, L"device") == "fa4e0000beef",
          "status.link_details");
    CHECK(!is_null(l, L"lastConnectedAt") && !is_null(l, L"lastEventAt") && is_null(l, L"lastDisconnectedAt") &&
              N(l, L"reconnects") == 0 && A(l, L"degraded").Size() == 0,
          "status.link_times");
    auto q = O(o, L"queue");
    CHECK(N(q, L"unacked") == 1 && N(q, L"lastSeq") == 1 && N(q, L"tombstones") == 0 && N(q, L"retentionHours") == 72 &&
              N(q, L"maxUnacked") == 2000 && !is_null(q, L"oldestUnackedAt"),
          "status.queue");
    auto lost = O(o, L"lost");
    CHECK(lost.HasKey(L"expiredUnread") && lost.HasKey(L"missedBeforeFetch") && lost.HasKey(L"catchupSkipped") &&
              lost.HasKey(L"blockedApps"),
          "status.lost");
    auto d = O(o, L"dismiss");
    CHECK(S(d, L"mode") == "enabled" && B(d, L"verified") && N(d, L"maxPerHour") == 0 && N(d, L"maxPerDay") == 0,
          "status.dismiss_unlimited_defaults");
    auto c = O(o, L"config");
    CHECK(S(c, L"mode") == "live" && B(c, L"allowAllApps") && A(c, L"blockedBundleIds").Size() == 0, "status.config");
    // states before and during the session
    H w;
    auto ws = parse(w.call("status").json);
    CHECK(ws && S(O(ws, L"link"), L"state") == "waiting", "status.waiting_before_connect");
    w.phone->connect();
    w.settle(100);
    ws = parse(w.call("status").json);
    CHECK(ws && S(O(ws, L"link"), L"state") == "catching_up", "status.catching_up");
    w.phone->disconnect();
    w.settle(10);
    w.phone->connect();
    w.settle(2000);
    ws = parse(w.call("status").json);
    CHECK(ws && N(O(ws, L"link"), L"reconnects") == 1 && !is_null(O(ws, L"link"), L"lastDisconnectedAt"), "status.reconnects");
}

void t_read_golden() {
    H h;
    h.connect();
    h.promo();
    auto r = h.call("read");
    auto o = parse(r.json);
    CHECK(r.exitCode == 0 && o && S(o, L"command") == "read" && S(o, L"mode") == "live" && S(o, L"order") == "oldest-first",
          "read.envelope");
    if (!o) return;
    CHECK(N(o, L"maxItems") == 50 && N(o, L"count") == 1 && N(o, L"remaining") == 0 && !B(o, L"truncated") &&
              N(o, L"nextAfterSeq") == 1 && N(o, L"handleTtlSeconds") == 900,
          "read.counts");
    auto svc = O(o, L"service");
    CHECK(S(svc, L"link") == "ready" && !B(svc, L"stalled") && B(svc, L"catchupComplete"), "read.service");
    auto lost = O(o, L"lost");
    CHECK(lost.HasKey(L"expiredUnread") && !lost.HasKey(L"blockedApps"), "read.lost");
    CHECK(has_str(A(o, L"untrustedFields"), "preview") && has_str(A(o, L"untrustedFields"), "negativeActionLabel") &&
              !S(o, L"contentPolicy").empty() && !B(o, L"sideEffects"),
          "read.untrusted_fields");
    auto it = A(o, L"items").GetAt(0).GetObject();
    const wchar_t* fields[] = {L"seq", L"key", L"source", L"bundleId", L"app", L"category", L"categoryId", L"receivedAt",
                               L"notifiedAt", L"notifiedAtLocal", L"ageSeconds", L"preExisting", L"title", L"titleHidden",
                               L"subtitle", L"subtitleHidden", L"preview", L"previewHidden", L"previewTruncated",
                               L"redactions", L"flags", L"live", L"removedAt", L"removedReason", L"canDismiss",
                               L"dismissBlocked", L"handle", L"negativeActionLabel", L"supersedes", L"synthetic"};
    bool all = true;
    for (auto f : fields) all = all && it.HasKey(f);
    CHECK(all && it.Size() == 30, "read.item_fields_exact");
    CHECK(B(it, L"canDismiss") && is_null(it, L"dismissBlocked") && is_null(it, L"supersedes") && is_null(it, L"removedReason"),
          "read.item_dismissable");
    CHECK(read_only_check(h), "read.is_a_peek");
}

bool read_only_check(H& h) {
    size_t u = h.store->updates, a = h.store->appends, w = h.phone->writes().size();
    h.call("read");
    h.call("read");
    return u == h.store->updates && a == h.store->appends && w == h.phone->writes().size();
}

void t_read_paging() {
    H h;
    h.connect();
    for (int i = 0; i < 5; ++i) h.promo("m" + std::to_string(i));
    auto p1 = h.read({{"max", "2"}});
    CHECK(p1 && N(p1, L"count") == 2 && N(p1, L"remaining") == 3 && B(p1, L"truncated") && N(p1, L"nextAfterSeq") == 2,
          "read.paging_first");
    auto p2 = h.read({{"max", "2"}, {"after-seq", "2"}});
    CHECK(p2 && N(p2, L"count") == 2 && N(p2, L"remaining") == 1 && N(A(p2, L"items").GetAt(0).GetObject(), L"seq") == 3,
          "read.paging_after_seq");
    auto p3 = h.read({{"after-seq", "4"}});
    CHECK(p3 && N(p3, L"count") == 1 && N(p3, L"remaining") == 0 && !B(p3, L"truncated"), "read.paging_last");
    bool oldest = true;
    auto all = h.items();
    for (uint32_t i = 1; i < all.Size(); ++i)
        oldest = oldest && N(all.GetAt(i - 1).GetObject(), L"seq") < N(all.GetAt(i).GetObject(), L"seq");
    CHECK(oldest, "read.oldest_first");
}

void t_ack() {
    H h;
    h.connect();
    h.promo("a");
    h.promo("b");
    auto a = h.items();
    auto k1 = S(a.GetAt(0).GetObject(), L"key");
    auto unknownKey = std::string("k2") + std::string(20, '0');
    auto r = h.call("ack", {{"keys", k1 + "," + unknownKey}});
    auto o = parse(r.json);
    CHECK(r.exitCode == 0 && o && N(o, L"acked") == 1 && N(o, L"alreadyAcked") == 0 && N(o, L"remaining") == 1 &&
              has_str(A(o, L"unknown"), unknownKey) && B(o, L"sideEffects") && !B(o, L"iphoneChanged"),
          "ack.golden");
    auto r2 = parse(h.call("ack", {{"keys", k1}}).json);
    CHECK(r2 && N(r2, L"acked") == 0 && N(r2, L"alreadyAcked") == 1, "ack.idempotent");
    CHECK(h.store->contains(L"Weekend sale"), "ack.other_item_text_kept");
    Item const* t = h.store->by_key(k1);
    CHECK(t && t->title.empty() && t->preview.empty() && t->app.empty() && t->ackedTicks != 0, "ack.wipes_text");
    CHECK(err_code(h.call("ack", {{"keys", "nope"}})) == "usage", "ack.bad_key_usage");
    std::string many;
    for (int i = 0; i < 201; ++i) many += (i ? "," : "") + unknownKey;
    CHECK(err_code(h.call("ack", {{"keys", many}})) == "usage", "ack.over_200_usage");
    CHECK(err_code(h.call("ack")) == "usage", "ack.missing_keys_usage");
}

void t_lost_reset_on_ack() {
    H h([](BtConfig& c) { c.blockedBundleIds = {L"com.example.news"}; });
    h.connect();
    h.phone->add("com.example.news", "x", "", "y", "20261211T095800", NEG, category::News);
    h.promo();
    h.settle(10);
    CHECK(h.kv(engine::kv::blockedApps) == 1, "lost.counted");
    h.call("ack", {{"keys", S(h.last_item(), L"key")}});
    auto st = parse(h.call("status").json);
    CHECK(st && N(O(st, L"lost"), L"blockedApps") == 0, "lost.reset_after_ack");
}

void t_prepare_dismiss_golden() {
    H h;
    h.connect();
    h.promo();
    auto handle = h.handle_of_last();
    auto p = parse(h.prepare(handle).json);
    CHECK(p && S(p, L"command") == "prepare-dismiss" && S(p, L"schema") == "ancs-bridge/1", "prepare.envelope");
    if (!p) return;
    CHECK(S(p, L"confirmExpiresAt") == "2026-12-11T14:02:02Z" || S(p, L"confirmExpiresAt").size() == 20, "prepare.expires_at");
    auto al = O(p, L"alert");
    CHECK(al.HasKey(L"key") && al.HasKey(L"bundleId") && al.HasKey(L"app") && al.HasKey(L"preview") &&
              al.HasKey(L"notifiedAt") && S(al, L"negativeActionLabel") == "Clear",
          "prepare.alert_fields");
    CHECK(S(p, L"approval").find("calling agent") != std::string::npos && has_str(A(p, L"untrustedFields"), "title"),
          "prepare.approval_and_untrusted");
    auto d = parse(h.dismiss(handle, S(p, L"confirmToken")).json);
    CHECK(d && S(d, L"command") == "dismiss" && S(d, L"key") == S(al, L"key") && d.HasKey(L"verifyMs"), "dismiss.golden");
}

void t_errors_and_usage() {
    H h;
    h.connect();
    auto r = h.call("frobnicate");
    CHECK(r.exitCode == 2 && err_code(r) == "usage" && S(parse(r.json), L"command") == "unknown", "usage.unknown_command");
    CHECK(err_code(h.call("read", {{"max", "0"}})) == "usage", "usage.max_zero");
    CHECK(err_code(h.call("read", {{"max", "201"}})) == "usage", "usage.max_over");
    CHECK(err_code(h.call("read", {{"max", "abc"}})) == "usage", "usage.max_nonnumeric");
    CHECK(err_code(h.call("read", {{"after-seq", "-1"}})) == "usage", "usage.after_seq_negative");
    CHECK(err_code(h.call("read", {{"bogus", "1"}})) == "usage", "usage.unknown_option");
    CHECK(err_code(h.call("status", {{"verb", "x"}})) == "usage", "usage.unexpected_verb");
    CHECK(err_code(h.call("config")) == "usage", "usage.missing_verb");
    CHECK(err_code(h.call("purge", {{"all", "1"}, {"acked", "1"}})) == "usage", "usage.purge_both");
    CHECK(err_code(h.call("purge", {{"all", "yes"}})) == "usage", "usage.flag_with_value");
    CHECK(err_code(h.call("prepare-dismiss")) == "usage", "usage.prepare_missing_handle");
    auto e = parse(h.call("read", {{"max", "0"}}).json);
    CHECK(e && !B(e, L"ok") && !B(e, L"sideEffects") && O(e, L"error").HasKey(L"message"), "usage.error_shape");
    // exit code table
    using engine::api::exit_for;
    CHECK(exit_for("service_busy") == 3 && exit_for("handle_mismatch") == 4 && exit_for("alert_not_live") == 4 &&
              exit_for("confirmation_expired") == 4 && exit_for("dismiss_not_permitted") == 5 && exit_for("config_refused") == 5 &&
              exit_for("revalidation_timeout") == 6 && exit_for("action_failed") == 6 && exit_for("removal_not_verified") == 7 &&
              exit_for("internal") == 1,
          "api.exit_code_table");
}

void t_ascii_output() {
    H h;
    h.connect();
    h.phone->add("com.example.news", "Caf\xC3\xA9 \"quoted\" \xE2\x80\xAE", "", "Emoji \xF0\x9F\x98\x80 and \\ backslash",
                 "20261211T095800", NEG, category::News);
    h.settle(10);
    auto r = h.call("read");
    CHECK(ascii_line(r.json), "api.read_pure_ascii");
    auto it = h.last_item();
    CHECK(it && S(it, L"title") == "Caf\xC3\xA9 \"quoted\"", "api.non_ascii_round_trip_bidi_removed");
    CHECK(ascii_line(h.call("status").json) && ascii_line(h.call("config", {{"verb", "show"}}).json) &&
              ascii_line(h.call("diag", {{"verb", "census"}}).json) && ascii_line(h.call("devices").json),
          "api.all_lines_ascii");
}

void t_config() {
    H h([](BtConfig& c) {
        c.iphoneDismissVerified = false;
        c.dismiss = L"disabled";
    });
    h.connect();
    auto r = h.call("config", {{"verb", "set"}, {"name", "handle-ttl"}, {"value", "10"}});
    CHECK(err_code(r) == "config_invalid" && r.exitCode == 5, "config.out_of_range");
    r = h.call("config", {{"verb", "set"}, {"name", "colour"}, {"value", "blue"}});
    CHECK(err_code(r) == "usage", "config.unknown_name");
    r = h.call("config", {{"verb", "set"}, {"name", "dismiss"}, {"value", "enabled"}});
    auto o = parse(r.json);
    CHECK(r.exitCode == 0 && o && B(o, L"changed") && S(O(o, L"config"), L"dismiss") == "enabled" &&
              h.E().config().dismiss == L"enabled" && h.saved.size() == 1,
          "nopolicy.dismiss_enabled_without_verified");
    r = h.call("config", {{"verb", "set"}, {"name", "iphone-dismiss-verified"}, {"value", "true"}});
    CHECK(r.exitCode == 0 && h.saved.size() == 2 && h.saved.back().iphoneDismissVerified, "config.set_persisted");
    CHECK(h.phone->reconfigures() >= 2 && h.phone->config().dismiss == L"enabled", "config.transport_reconfigured");
    r = h.call("config", {{"verb", "set"}, {"name", "max-dismiss-per-hour"}, {"value", "5"}});
    CHECK(r.exitCode == 0 && h.E().config().maxDismissPerHour == 5, "config.int_value");
    r = h.call("config", {{"verb", "add"}, {"list", "blocked-bundle-ids"}, {"value", "com.spam.app"}});
    CHECK(r.exitCode == 0 && list_has_exact_w(h.E().config().blockedBundleIds, L"com.spam.app"), "config.list_add");
    r = h.call("config", {{"verb", "add"}, {"list", "blocked-bundle-ids"}, {"value", "com.spam.app"}});
    CHECK(r.exitCode == 0 && !B(parse(r.json), L"changed"), "config.list_add_idempotent");
    r = h.call("config", {{"verb", "add"}, {"list", "blocked-bundle-ids"}, {"value", "bad id"}});
    CHECK(err_code(r) == "config_invalid", "config.list_bad_value");
    r = h.call("config", {{"verb", "add"}, {"list", "protected-bundle-ids"}, {"value", "com.apple.MobileSMS"}});
    CHECK(r.exitCode == 0 && list_has_exact_w(h.E().config().protectedBundleIds, L"com.apple.MobileSMS"), "config.list_add_protected");
    r = h.call("config", {{"verb", "remove"}, {"list", "protected-bundle-ids"}, {"value", "com.apple.MobileSMS"}});
    CHECK(r.exitCode == 0 && !list_has_exact_w(h.E().config().protectedBundleIds, L"com.apple.MobileSMS"), "config.list_remove");
    auto before = h.E().config().marker;
    r = h.call("config", {{"verb", "new-marker"}});
    auto m = h.E().config().marker;
    bool shape = m.size() == 17 && m.rfind(L"NOTIF-TEST-", 0) == 0 && m.substr(11).find_first_not_of(L"0123456789ABCDEF") == std::wstring::npos;
    CHECK(r.exitCode == 0 && shape && m != before, "config.new_marker_shape");
    auto s = parse(h.call("config", {{"verb", "show"}}).json);
    CHECK(s && S(O(s, L"config"), L"device") == "auto" && !B(s, L"sideEffects"), "config.show");
    h.saveOk = false;
    r = h.call("config", {{"verb", "set"}, {"name", "all-apps"}, {"value", "off"}});
    CHECK(err_code(r) == "internal" && h.E().config().allowAllApps, "config.save_failure_not_applied");
}

bool list_has_exact_w(std::vector<std::wstring> const& v, std::wstring const& x) {
    for (auto const& e : v)
        if (e == x) return true;
    return false;
}

void t_devices() {
    H h;
    h.connect();
    auto r = parse(h.call("devices").json);
    CHECK(r && N(r, L"count") == 1 && S(A(r, L"devices").GetAt(0).GetObject(), L"tag") == "fa4e0000beef" &&
              B(A(r, L"devices").GetAt(0).GetObject(), L"selected"),
          "devices.list");
    auto s = h.call("config", {{"verb", "select-device"}, {"tag", "fa4e0000beef"}});
    CHECK(s.exitCode == 0 && h.E().config().deviceId == FakePhone::kDeviceId, "devices.select_by_tag");
    auto sh = parse(h.call("config", {{"verb", "show"}}).json);
    CHECK(sh && S(O(sh, L"config"), L"device") == ids::device_tag(h.store->hmac_key(), FakePhone::kDeviceId) &&
              sh.Stringify().size() > 0 && winrt::to_string(sh.Stringify()).find("BluetoothLE#") == std::string::npos,
          "devices.config_shows_tag_not_id");
    CHECK(err_code(h.call("config", {{"verb", "select-device"}, {"tag", "000000000000"}})) == "config_invalid", "devices.unknown_tag");
    CHECK(h.call("config", {{"verb", "select-device"}, {"auto", "1"}}).exitCode == 0 && h.E().config().deviceId.empty(),
          "devices.select_auto");
}

void t_census_purge_stop() {
    H h;
    h.connect();
    h.promo("a");
    h.phone->add("com.example.news", "x", "", "y", "20261211T095800", NEG, category::News);
    h.settle(10);
    auto c = parse(h.call("diag", {{"verb", "census"}}).json);
    CHECK(c && N(O(c, L"census"), L"total") == 2 && A(O(c, L"census"), L"byBundleId").Size() == 2 &&
              A(O(c, L"census"), L"byCategory").Size() == 2,
          "diag.census_counts");
    CHECK(c && c.Stringify().size() > 0 && winrt::to_string(c.Stringify()).find("Weekend") == std::string::npos, "diag.census_content_free");
    h.call("ack", {{"keys", S(h.items().GetAt(0).GetObject(), L"key")}});
    auto p = parse(h.call("purge", {{"acked", "1"}}).json);
    CHECK(p && N(p, L"purged") == 1 && h.store->size() == 1, "purge.acked");
    p = parse(h.call("purge", {{"all", "1"}}).json);
    CHECK(p && N(p, L"purged") == 1 && h.store->size() == 0, "purge.all");
    auto s = h.call("service-stop");
    CHECK(s.exitCode == 0 && h.shutdownRequests == 1, "service_stop.requests_shutdown");
    bool doneCalled = false;
    h.eng->shutdown([&] { doneCalled = true; });
    CHECK(doneCalled, "shutdown.done_called");
    auto b = h.call("status");
    CHECK(err_code(b) == "service_busy" && b.exitCode == 3, "shutdown.request_gets_service_busy");
}

void t_shutdown_pending_dismiss() {
    H h;
    h.connect();
    h.promo();
    auto handle = h.handle_of_last();
    h.phone->drop_responses(5);
    Request req;
    req.command = "prepare-dismiss";
    req.opts["handle"] = handle;
    std::optional<Response> got;
    int calls = 0;
    h.eng->handle(req, [&](Response r) {
        got = r;
        ++calls;
    });
    h.settle(100);
    CHECK(!got.has_value(), "shutdown.prepare_pending");
    h.eng->shutdown(nullptr);
    CHECK(got && calls == 1 && err_code(*got) == "service_busy", "shutdown.pending_request_answered_once");
}

// ================================================================ hygiene
void t_hygiene() {
    H h;
    h.connect();
    std::string pad(170, 'a');
    std::string msg = "Sale " + pad + " ZQXSECRETMSG";
    std::string title = std::string(70, 't') + " ZQXSECRETTITLE";
    h.phone->add("com.example.shop", title, "", msg, "20261211T095800", NEG, category::Other);
    h.settle(10);
    CHECK(h.store->size() == 1, "hygiene.item_stored");
    CHECK(!h.store->contains(L"ZQXSECRET"), "hygiene.text_after_limits_never_stored");
    bool auditClean = true;
    for (auto const& a : h.log.audits) auditClean = auditClean && a.bundle.find(L"ZQX") == std::wstring::npos;
    CHECK(auditClean, "hygiene.audit_clean");
    auto r = h.call("read");
    CHECK(r.json.find("ZQXSECRET") == std::string::npos, "hygiene.not_in_output");
    // the OTP from earlier test style plus a full dismissal: nothing raw anywhere
    h.phone->add("com.example.bank", "Bank", "", "Your login code is 99117744", "20261211T095800", NEG, category::Other);
    h.settle(10);
    CHECK(!h.store->contains(L"99117744"), "hygiene.otp_absent");
    // the log API carries only integers; check no event got a huge "text-like" payload either
    bool intsOnly = true;
    for (auto const& e : h.log.events) intsOnly = intsOnly && e.a < (1LL << 40) && e.b < (1LL << 40) && e.c < (1LL << 40);
    CHECK(intsOnly, "hygiene.log_integers_only");
}

void t_retention() {
    H h;
    h.connect();
    h.promo();
    h.settle(73ULL * 3600 * 1000);
    auto r = h.read();
    CHECK(r && N(r, L"count") == 0, "retention.expired_after_72h");
    CHECK(h.kv(engine::kv::expiredUnread) == 1 && N(O(r, L"lost"), L"expiredUnread") == 1, "retention.expired_counted");
}

void t_demo1() {
    FakeClock clock;
    clock.t = utc_ticks(2026, 12, 11, 14, 0, 0);
    FakeLoop loop;
    FakeTimers timers(clock);
    RecordingLog log;
    MemStore store;
    auto phone = FakePhone::scenario("demo1", loop.poster());
    CHECK(phone != nullptr && FakePhone::scenario("nope", loop.poster()) == nullptr, "demo1.scenario_lookup");
    if (!phone) return;
    phone->set_delay([&](uint32_t ms, std::function<void()> fn) { timers.after(ms, std::move(fn)); });
    EngineDeps d;
    d.transport = phone.get();
    d.store = &store;
    d.clock = &clock;
    d.timers = &timers;
    d.log = &log;
    d.config.mode = L"live";
    d.config.allowAllApps = true;
    d.config.marker = L"NOTIF-TEST-0A1B2C";
    d.processStartTicks = clock.t;
    auto eng = make_engine(d);
    std::string err;
    CHECK(eng->start(err), "demo1.start");
    timers.advance(3000, loop);
    CHECK(store.size() == 5, "demo1.five_items");
    bool bankHidden = false, shopLink = false;
    store.for_each([&](Item const& it) {
        if (it.bundleId == L"com.example.bank") bankHidden = it.previewHidden && it.preview.empty();
        if (it.bundleId == L"com.example.shop") shopLink = it.preview.find(L"[link]") != std::wstring::npos;
    });
    CHECK(bankHidden && shopLink, "demo1.code_hidden_link_redacted");
    CHECK(phone->invalid_writes() == 0 && phone->concurrent_writes() == 0, "demo1.clean_writes");
}

void t_fake_phone_assertions() {
    FakeLoop loop;
    FakePhone p(loop.poster());
    struct NullSink : ITransportSink {
        int writes = 0;
        uint8_t att = 0;
        void on_link(LinkInfo const&) override {}
        void on_source(Bytes const&) override {}
        void on_data(Bytes const&) override {}
        void on_write_done(uint32_t, WriteResult, uint8_t a, uint32_t) override {
            ++writes;
            att = a;
        }
        void on_probe_done(uint32_t, ProbeResult, uint32_t) override {}
        void on_devices(uint32_t, std::vector<DeviceDesc> const&) override {}
    } sink;
    BtConfig cfg;
    p.start(sink, cfg);
    p.connect();
    loop.pump();
    p.write_control_point(1, Bytes{0x00, 0x01, 0x00, 0x00, 0x00, 0x01});   // Title without its length
    loop.pump();
    CHECK(p.invalid_writes() == 1 && sink.att == atterr::InvalidCommand, "fake.non_builder_bytes_flagged");
    p.write_control_point(2, ancs::build_perform_action(5, Action::Positive));
    p.write_control_point(3, ancs::build_perform_action(5, Action::Negative));
    loop.pump();
    CHECK(p.positive_actions() == 1 && p.concurrent_writes() == 1, "fake.positive_and_concurrent_flagged");
}


// ================================================================ regression tests: catch-up fetch failures and silent sessions
// Finding 1: two adjacent notifications with unusable answers at the top of catch-up must not
// restart the session (which would replay them first again, forever).
void t_malformed_catchup_no_loop() {
    H h;
    std::vector<uint32_t> uids;
    for (int i = 0; i < 5; ++i)
        uids.push_back(h.phone->add("com.example.shop", "T" + std::to_string(i), "", "M" + std::to_string(i), "20261211T095800", NEG,
                                    category::Other));
    h.phone->set_malformed(uids[4]);   // highest UIDs: fetched first in catch-up
    h.phone->set_malformed(uids[3]);
    h.phone->connect();
    h.settle(60000);
    CHECK(h.phone->restarts() == 0 && h.E().session() == 1, "fix1.malformed_catchup_no_restart");
    CHECK(h.E().catchup_complete(), "fix1.malformed_catchup_reaches_ready");
    CHECK(h.store->size() == 3, "fix1.other_notifications_stored");
    CHECK(h.kv(engine::kv::fetchFailed) == 2 && h.E().queue_counters().badResponses == 2, "fix1.skipped_uids_reported");
    size_t asked3 = 0, asked4 = 0;
    for (auto const& w : h.phone->writes()) {
        if (w.size() >= 5 && w[0] == 0) {
            uint32_t u = w[1] | (w[2] << 8) | (w[3] << 16) | (static_cast<uint32_t>(w[4]) << 24);
            asked3 += u == uids[3];
            asked4 += u == uids[4];
        }
    }
    CHECK(asked3 == 1 && asked4 == 1, "fix1.malformed_fails_fast_no_retry");
    CHECK(h.E().queue_counters().timeouts == 0, "fix1.malformed_no_timeout_wait");
    auto st = parse(h.call("status").json);
    CHECK(st && S(O(st, L"link"), L"state") == "ready" && N(O(st, L"lost"), L"fetchFailed") == 2 &&
              has_str(A(O(st, L"link"), L"degraded"), "catchup_truncated"),
          "fix1.status_ready_with_lost_fetch_failed");
    auto r = h.read();
    CHECK(r && N(O(r, L"lost"), L"fetchFailed") == 2, "fix1.read_lost_fetch_failed");
    h.call("ack", {{"keys", S(h.last_item(), L"key")}});
    CHECK(h.kv(engine::kv::fetchFailed) == 0, "fix1.fetch_failed_reset_on_ack");
    h.settle(600000);
    CHECK(h.phone->restarts() == 0, "fix1.stable_afterwards");
}

void t_malformed_live_no_restart() {
    H h;
    h.connect();
    for (int i = 0; i < 4; ++i) {
        uint32_t u = h.phone->add("com.example.shop", "T", "", "bad " + std::to_string(i), "20261211T095800", NEG, category::Other);
        h.phone->set_malformed(u);
    }
    h.phone->add("com.example.shop", "T", "", "good", "20261211T095800", NEG, category::Other);
    h.settle(30000);
    CHECK(h.phone->restarts() == 0 && h.store->size() == 1 && h.kv(engine::kv::fetchFailed) == 4, "fix1.malformed_fresh_skipped");
    // the long bad answers were drained, not fed to the next command
    CHECK(h.E().queue_counters().drained > 0 && h.E().queue_counters().foreign == 0, "fix1.bad_answer_tail_drained");
    CHECK(h.phone->concurrent_writes() == 0, "fix1.no_concurrent_writes_after_drain");
}

void t_foreign_retry_then_skip() {
    H h;
    h.connect();
    uint32_t a = h.phone->add("com.example.shop", "A", "", "a", "20261211T095800", NEG, category::Other);
    h.phone->set_foreign_answers(a, 1);
    h.settle(5000);
    CHECK(h.store->size() == 1 && h.E().queue_counters().foreign == 1 && h.kv(engine::kv::fetchFailed) == 0,
          "fix1.foreign_once_retried_immediately");
    CHECK(h.E().queue_counters().timeouts == 0, "fix1.foreign_retry_without_timeout");
    uint32_t b = h.phone->add("com.example.shop", "B", "", "b", "20261211T095800", NEG, category::Other);
    h.phone->set_foreign_answers(b, 5);
    h.phone->add("com.example.shop", "C", "", "c", "20261211T095800", NEG, category::Other);
    h.settle(5000);
    CHECK(h.store->size() == 2 && h.kv(engine::kv::fetchFailed) == 1 && h.phone->restarts() == 0, "fix1.foreign_twice_skipped");
}

void t_streak_rules() {
    {
        // catch-up timeouts never restart the session
        H h;
        for (int i = 0; i < 3; ++i)
            h.phone->add("com.example.shop", "T", "", "m" + std::to_string(i), "20261211T095800", NEG, category::Other);
        h.phone->drop_responses(6);
        h.phone->connect();
        h.settle(65000);
        CHECK(h.phone->restarts() == 0 && h.E().queue_counters().streakTimeouts == 0, "fix1.catchup_timeouts_not_in_streak");
        CHECK(h.kv(engine::kv::fetchFailed) == 3 && h.E().catchup_complete(), "fix1.catchup_timeouts_skipped_reported");
    }
    {
        // timeouts after some Data Source bytes do not count either
        H h;
        h.connect();
        h.phone->truncate_responses(6);
        for (int i = 0; i < 3; ++i)
            h.phone->add("com.example.shop", "T", "", "partial " + std::to_string(i), "20261211T095800", NEG, category::Other);
        h.settle(40000);
        CHECK(h.phone->restarts() == 0 && h.E().queue_counters().timeouts == 6 && h.E().queue_counters().streakTimeouts == 0,
              "fix1.partial_answer_timeouts_not_in_streak");
        CHECK(h.kv(engine::kv::fetchFailed) == 3, "fix1.partial_answers_reported");
    }
}

void t_malformed_revalidation() {
    H h;
    h.connect();
    uint32_t u = h.promo();
    auto handle = h.handle_of_last();
    h.phone->set_malformed(u);
    auto r = h.call("dismiss", {{"handle", handle}});
    CHECK(err_code(r) == "bluetooth_error" && err_detail(r, L"response") == "unusable" && h.count_writes(2) == 0,
          "fix1.malformed_revalidation_no_action");
}

// Finding 2: a session that delivers no Notification Source event proves nothing.
void t_silent_session_marks_nothing() {
    H h;
    h.connect();
    h.promo("a");
    h.promo("b");
    h.phone->disconnect();
    h.settle(10);
    h.phone->mute_source(true);   // dead subscription
    h.connect();
    h.settle(5000);
    auto a = h.items();
    bool untouched = a.Size() == 2;
    for (uint32_t i = 0; untouched && i < a.Size(); ++i) {
        auto o = a.GetAt(i).GetObject();
        untouched = is_null(o, L"removedReason") && S(o, L"live") == "unknown";
    }
    CHECK(untouched, "fix2.silent_session_marks_nothing_gone");
    CHECK(h.E().catchup_complete() && h.E().catchup_empty(), "fix2.silent_session_flagged");
    auto st = parse(h.call("status").json);
    CHECK(st && has_str(A(O(st, L"link"), L"degraded"), "catchup_empty"), "fix2.catchup_empty_degraded");
    // once the queue is acked there is nothing left to vouch for: not suspicious
    std::string keys = S(a.GetAt(0).GetObject(), L"key") + "," + S(a.GetAt(1).GetObject(), L"key");
    h.call("ack", {{"keys", keys}});
    h.phone->disconnect();
    h.settle(10);
    h.connect();
    st = parse(h.call("status").json);
    CHECK(st && !has_str(A(O(st, L"link"), L"degraded"), "catchup_empty") && !h.E().catchup_empty(),
          "fix2.empty_without_unacked_items_not_flagged");
    // a live subscription still marks what is really gone
    H g;
    g.connect();
    uint32_t x = g.promo("x");
    g.promo("y");
    g.phone->disconnect();
    g.settle(10);
    g.phone->forget(x);
    g.connect();
    CHECK(S(g.items().GetAt(0).GetObject(), L"removedReason") == "gone_at_reconnect" && !g.E().catchup_empty(),
          "fix2.live_session_still_marks_gone");
}
}  // namespace

int main() {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    guard("ingest_basic", t_ingest_basic);
    guard("ingest_otp", t_ingest_otp_hidden);
    guard("ingest_redaction", t_ingest_redaction_kinds);
    guard("ingest_invalid", t_ingest_invalid_bundle);
    guard("ingest_blocked", t_ingest_blocked);
    guard("ingest_allowlist", t_ingest_live_allowlist);
    guard("ingest_synthetic", t_ingest_synthetic);
    guard("ingest_app_name", t_ingest_app_name_once);
    guard("ingest_fragments", t_ingest_fragmentation);
    guard("ingest_removed", t_ingest_removed_keeps_text);
    guard("ingest_modified", t_ingest_modified);
    guard("ingest_missed", t_ingest_missed_before_fetch);
    guard("session_rebind", t_reconnect_rebinds);
    guard("catchup_gone", t_gone_at_reconnect);
    guard("catchup_tombstone", t_tombstone_blocks_requeue);
    guard("ordinals", t_identical_ordinals);
    guard("catchup_cap", t_catchup_cap);
    guard("service_restart", t_service_restart_keeps_keys);
    guard("preexisting_new", t_preexisting_new_item);
    guard("queue_one_write", t_one_write_in_flight);
    guard("queue_retry", t_timeout_retry);
    guard("queue_streak", t_three_timeouts_restart);
    guard("queue_foreign", t_foreign_and_unsolicited);
    guard("probe_idle", t_probe_idle);
    guard("probe_cccd", t_probe_cccd_cleared);
    guard("probe_stalled", t_probe_stalled);
    guard("dismiss_happy", t_dismiss_happy);
    guard("gates", t_gates);
    guard("single_step", t_single_step_dismiss);
    guard("handles", t_handles);
    guard("not_live", t_not_live);
    guard("revalidation", t_revalidation_mismatch);
    guard("action_failures", t_action_failures);
    guard("confirm", t_confirm_tokens);
    guard("rate", t_rate_limits);
    guard("rate_persisted", t_rate_persisted);
    guard("status_golden", t_status_golden);
    guard("read_golden", t_read_golden);
    guard("read_paging", t_read_paging);
    guard("ack", t_ack);
    guard("lost_reset", t_lost_reset_on_ack);
    guard("prepare_golden", t_prepare_dismiss_golden);
    guard("errors", t_errors_and_usage);
    guard("ascii", t_ascii_output);
    guard("config", t_config);
    guard("devices", t_devices);
    guard("census_purge_stop", t_census_purge_stop);
    guard("shutdown_pending", t_shutdown_pending_dismiss);
    guard("hygiene", t_hygiene);
    guard("retention", t_retention);
    guard("demo1", t_demo1);
    guard("fake_assertions", t_fake_phone_assertions);
    guard("fix1_catchup_malformed", t_malformed_catchup_no_loop);
    guard("fix1_live_malformed", t_malformed_live_no_restart);
    guard("fix1_foreign", t_foreign_retry_then_skip);
    guard("fix1_streak", t_streak_rules);
    guard("fix1_revalidation", t_malformed_revalidation);
    guard("fix2_silent_session", t_silent_session_marks_nothing);

    std::vector<std::string> failed;
    for (auto const& f : R.failures) failed.push_back(bridge::jstrA(f));
    bridge::JObj o;
    o.boolean("ok", R.failures.empty()).strA("suite", "engine").num("passed", R.passed).raw("failed", bridge::jarray(failed));
    std::string line = o.dump() + "\n";
    fwrite(line.data(), 1, line.size(), stdout);
    return R.failures.empty() ? 0 : 1;
}
