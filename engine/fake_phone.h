// ancs-bridge: FakePhone, an ITransport that behaves like an iPhone's ANCS.
//
// Used by the engine tests (driven step by step with fake time) and by ancsbridged.exe
// --fake-phone <scenario> for the offline end-to-end test. No Bluetooth API is touched.
//
// Behaviour: Notification Source events for Added / Modified / Removed; Get
// Notification Attributes and Get App Attributes answered on Data Source in fragments of
// fragmentBytes (ATT MTU - 3); Perform Notification Action answered with a write result and,
// when set_action_removes(true), a Removed event. On connect every existing notification is
// replayed with the PreExisting flag. Every callback is delivered through Post, never inline,
// exactly like the real transport.
//
// Safety assertions: every Control Point write is decoded with the codec parse_control_point and
// re-encoded with the matching codec builder; anything that is not byte-identical is counted in
// invalid_writes() and refused with ATT 0xA1. A write issued while the previous one is still
// unanswered is counted in concurrent_writes(). Positive actions are counted separately.
//
// Delays (scenario scripts) go through set_delay(); without one, a single helper thread waits
// and then posts to the engine thread (service use only; tests always inject fake timers).
#pragma once
#include "ancs/ancs_codec.h"
#include "ancs/ancs_fixtures.h"
#include "contracts/transport_api.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace bt {

namespace fake_detail {

// One waiting thread for scripted delays when no scheduler is injected.
class DelayThread {
public:
    DelayThread() = default;
    DelayThread(DelayThread const&) = delete;
    DelayThread& operator=(DelayThread const&) = delete;
    ~DelayThread() {
        {
            std::lock_guard<std::mutex> lk(m_);
            stop_ = true;
        }
        cv_.notify_all();
        if (t_.joinable()) t_.join();
    }
    void schedule(uint32_t ms, std::function<void()> fn) {
        std::lock_guard<std::mutex> lk(m_);
        if (stop_) return;
        q_.push(Entry{std::chrono::steady_clock::now() + std::chrono::milliseconds(ms), ++seq_, std::move(fn)});
        if (!t_.joinable()) t_ = std::thread([this] { run(); });
        cv_.notify_all();
    }

private:
    struct Entry {
        std::chrono::steady_clock::time_point due;
        uint64_t seq;
        std::function<void()> fn;
        bool operator>(Entry const& o) const { return due != o.due ? due > o.due : seq > o.seq; }
    };
    void run() {
        std::unique_lock<std::mutex> lk(m_);
        while (!stop_) {
            if (q_.empty()) {
                cv_.wait(lk);
                continue;
            }
            auto due = q_.top().due;
            if (cv_.wait_until(lk, due) == std::cv_status::timeout || std::chrono::steady_clock::now() >= due) {
                while (!q_.empty() && q_.top().due <= std::chrono::steady_clock::now()) {
                    auto fn = q_.top().fn;
                    q_.pop();
                    lk.unlock();
                    if (fn) fn();
                    lk.lock();
                }
            }
        }
    }
    std::mutex m_;
    std::condition_variable cv_;
    std::priority_queue<Entry, std::vector<Entry>, std::greater<Entry>> q_;
    std::thread t_;
    uint64_t seq_ = 0;
    bool stop_ = false;
};

}  // namespace fake_detail

class FakePhone : public ITransport {
public:
    using PhoneNotification = ancs::fixtures::PhoneNotification;
    using Delay = std::function<void(uint32_t ms, std::function<void()> fn)>;

    static constexpr const char* kDeviceTag = "fa4e0000beef";
    static constexpr const wchar_t* kDeviceId = L"BluetoothLE#BluetoothLE00:00:00:00:00:00-fa:4e:00:00:be:ef";

    explicit FakePhone(Post post, size_t fragmentBytes = 20)
        : post_(std::move(post)), frag_(fragmentBytes), alive_(std::make_shared<std::atomic<bool>>(true)) {
        DeviceDesc d;
        d.id = kDeviceId;
        d.name = L"Fake iPhone";
        d.paired = true;
        d.connected = true;
        d.hasAncs = true;
        d.tag = kDeviceTag;
        devices_.push_back(d);
    }
    ~FakePhone() override {
        alive_->store(false);
        delayThread_.reset();
    }
    FakePhone(FakePhone const&) = delete;
    FakePhone& operator=(FakePhone const&) = delete;

    // ---------------------------------------------------------------- the phone's notifications
    uint32_t add(std::string appId, std::string title, std::string subtitle, std::string message, std::string date,
                 uint8_t flags, uint8_t category) {
        PhoneNotification n;
        n.uid = nextUid_++;
        n.bundleId = std::move(appId);
        n.title = std::move(title);
        n.subtitle = std::move(subtitle);
        n.message = std::move(message);
        n.date = std::move(date);
        n.flags = static_cast<uint8_t>(flags & ~evflag::PreExisting);
        n.category = category;
        if (n.flags & evflag::NegativeAction) n.negativeLabel = "Clear";
        if (n.flags & evflag::PositiveAction) n.positiveLabel = "Open";
        uint32_t uid = n.uid;
        notes_[uid] = n;
        if (subscribed_) emit_source(ancs::fixtures::added(n, false));
        return uid;
    }
    void modify(uint32_t uid, std::string message) {
        auto it = notes_.find(uid);
        if (it == notes_.end()) return;
        it->second.message = std::move(message);
        if (subscribed_) emit_source(ancs::fixtures::modified(it->second));
    }
    void remove(uint32_t uid) {
        auto it = notes_.find(uid);
        if (it == notes_.end()) return;
        PhoneNotification n = it->second;
        notes_.erase(it);
        if (subscribed_) emit_source(ancs::fixtures::removed(n));
    }
    void set_app_name(std::string appId, std::string displayName) { appNames_[std::move(appId)] = std::move(displayName); }

    // Silent changes (no event): content edited, or the notification vanishes, behind our back.
    void alter(uint32_t uid, std::function<void(PhoneNotification&)> fn) {
        auto it = notes_.find(uid);
        if (it != notes_.end() && fn) {
            uint32_t keep = it->second.uid;
            fn(it->second);
            it->second.uid = keep;
        }
    }
    void forget(uint32_t uid) { notes_.erase(uid); }
    void set_negative_label(uint32_t uid, std::string label) {
        alter(uid, [&](PhoneNotification& n) { n.negativeLabel = std::move(label); });
    }

    // ---------------------------------------------------------------- link
    void connect() {
        connected_ = true;
        if (!sink_ || stopped_) return;
        if (renumber_) renumber();
        emit_link(Link::discovering);
        subscribe();
    }
    void disconnect() {
        connected_ = false;
        subscribed_ = false;
        if (!sink_ || stopped_) return;
        emit_link(Link::waiting);
    }

    // ---------------------------------------------------------------- fault injection
    void fail_next_write(WriteResult r, uint8_t attError) { failNext_ = std::make_pair(r, attError); }
    // Like fail_next_write, but only for the next Perform Notification Action.
    void fail_next_action(WriteResult r, uint8_t attError) { failAction_ = std::make_pair(r, attError); }
    void drop_next_response() { dropNext_ = true; }
    void drop_responses(int n) { dropCount_ = n; }
    void inject_foreign_response(uint32_t uid) {
        AttrValue v;
        v.id = static_cast<uint8_t>(Attr::AppIdentifier);
        v.utf8 = "com.foreign.app";
        emit_data(ancs::encode_notification_response(uid, {v}));
    }
    void clear_cccd() { cccdCleared_ = true; }
    // Answers for this UID carry a Message longer than requested (the assembler: malformed).
    void set_malformed(uint32_t uid, bool on = true) {
        if (on) malformed_.insert(uid);
        else malformed_.erase(uid);
    }
    // The next n answers for this UID come back under another UID (the assembler: foreign).
    void set_foreign_answers(uint32_t uid, int n) { foreignAnswers_[uid] = n; }
    // The next n Get answers stop after their first fragment (the command times out with data).
    void truncate_responses(int n) { truncateCount_ = n; }
    // A dead subscription: no Notification Source event is delivered while muted.
    void mute_source(bool on) { muted_ = on; }
    void fail_next_probe(ProbeResult r) { failProbe_ = r; }
    void fail_probes(bool on) { failProbes_ = on; }
    void set_action_removes(bool on) { actionRemoves_ = on; }
    void set_renumber_on_connect(bool on) { renumber_ = on; }
    void set_data_before_write_done(bool on) { dataFirst_ = on; }
    void set_fragment_bytes(size_t n) { frag_ = n; }
    void set_devices(std::vector<DeviceDesc> d) { devices_ = std::move(d); }
    void set_delay(Delay d) { delay_ = std::move(d); }
    void send_raw_source(Bytes v) { emit_source(std::move(v)); }
    void send_raw_data(Bytes v) { emit_data(std::move(v)); }

    // ---------------------------------------------------------------- inspection
    std::vector<Bytes> const& writes() const { return writes_; }
    uint32_t invalid_writes() const { return invalidWrites_; }
    uint32_t concurrent_writes() const { return concurrentWrites_; }
    uint32_t positive_actions() const { return positiveActions_; }
    uint32_t negative_actions() const { return negativeActions_; }
    uint32_t restarts() const { return restarts_; }
    uint32_t probes() const { return probes_; }
    uint32_t stops() const { return stops_; }
    uint32_t reconfigures() const { return reconfigures_; }
    bool subscribed() const { return subscribed_; }
    bool has(uint32_t uid) const { return notes_.count(uid) != 0; }
    size_t count() const { return notes_.size(); }
    std::vector<uint32_t> uids() const {
        std::vector<uint32_t> v;
        for (auto const& [u, n] : notes_) v.push_back(u);
        return v;
    }
    BtConfig const& config() const { return cfg_; }

    // ---------------------------------------------------------------- scenarios
    // "demo1": three pre-existing notifications on connect (one carrying the marker
    // NOTIF-TEST-DEMO01, one that looks like a verification code, one promotional with a link),
    // two more added 1 s and 2 s after the session starts; the negative action removes.
    static std::unique_ptr<FakePhone> scenario(std::string_view name, Post post) {
        if (name != "demo1") return nullptr;
        auto p = std::make_unique<FakePhone>(std::move(post), 20);
        p->set_app_name("com.apple.MobileSMS", "Messages");
        p->set_app_name("com.example.bank", "Example Bank");
        p->set_app_name("com.example.shop", "Example Shop");
        p->set_app_name("com.example.news", "Example News");
        uint8_t neg = evflag::NegativeAction;
        p->add("com.apple.MobileSMS", "Demo Sender", "", "NOTIF-TEST-DEMO01 hello from the fake phone", "20261210T091500",
               static_cast<uint8_t>(neg | evflag::PositiveAction), category::Social);
        p->add("com.example.bank", "Example Bank", "", "Your verification code is 482913. Do not share it.",
               "20261210T091600", neg, category::BusinessAndFinance);
        p->add("com.example.shop", "Weekend sale", "", "Up to 50% off until Sunday https://shop.example.com/sale",
               "20261210T091700", neg, category::Other);
        Script s1;
        s1.ms = 1000;
        s1.appId = "com.example.news";
        s1.title = "Headline";
        s1.subtitle = "World";
        s1.message = "Markets were calm today.";
        s1.date = "20261210T092000";
        s1.flags = neg;
        s1.category = category::News;
        Script s2;
        s2.ms = 2000;
        s2.appId = "com.apple.MobileSMS";
        s2.title = "Demo Sender";
        s2.message = "NOTIF-TEST-DEMO01 second message";
        s2.date = "20261210T092100";
        s2.flags = static_cast<uint8_t>(neg | evflag::PositiveAction);
        s2.category = category::Social;
        p->script_.push_back(s1);
        p->script_.push_back(s2);
        p->autoConnect_ = true;
        p->actionRemoves_ = true;
        return p;
    }

    // ---------------------------------------------------------------- ITransport
    void start(ITransportSink& sink, BtConfig const& cfg) override {
        sink_ = &sink;
        cfg_ = cfg;
        stopped_ = false;
        emit_link(Link::waiting);
        if (autoConnect_) connected_ = true;
        if (connected_) connect();
    }
    void reconfigure(BtConfig const& cfg) override {
        cfg_ = cfg;
        ++reconfigures_;
    }
    void restart_session() override {
        ++restarts_;
        subscribed_ = false;
        if (!sink_ || stopped_) return;
        if (!connected_) {
            emit_link(Link::waiting);
            return;
        }
        if (renumber_) renumber();
        emit_link(Link::discovering);
        subscribe();
    }
    void write_control_point(uint32_t token, Bytes const& command) override {
        writes_.push_back(command);
        if (writeInFlight_) ++concurrentWrites_;
        writeInFlight_ = true;
        auto c = ancs::parse_control_point(command);
        if (c.attError != 0 || !canonical(c, command)) {
            ++invalidWrites_;
            reply(token, WriteResult::att_error, c.attError ? c.attError : atterr::InvalidCommand, 0x80650000u | 0xA1);
            return;
        }
        if (c.cmd == Cmd::PerformNotificationAction) {
            if (c.action == Action::Positive) ++positiveActions_;
            else ++negativeActions_;
        }
        if (!subscribed_) {
            reply(token, WriteResult::unreachable, 0, 0x8000000Eu);
            return;
        }
        if (failNext_) {
            auto f = *failNext_;
            failNext_.reset();
            reply(token, f.first, f.second, f.first == WriteResult::att_error ? 0x80650000u | f.second : 0x80004005u);
            return;
        }
        switch (c.cmd) {
        case Cmd::GetNotificationAttributes: {
            auto it = notes_.find(c.uid);
            if (it == notes_.end()) {
                reply(token, WriteResult::att_error, atterr::InvalidParameter, 0x80650000u | atterr::InvalidParameter);
                return;
            }
            auto values = ancs::fixtures::answer(it->second, c.attrs);
            uint32_t answerUid = c.uid;
            if (malformed_.count(c.uid)) {
                for (size_t i = 0; i < values.size() && i < c.attrs.size(); ++i)
                    if (c.attrs[i].id == Attr::Message) values[i].utf8.assign(static_cast<size_t>(c.attrs[i].maxLen) + 40, 'm');
            }
            auto fa = foreignAnswers_.find(c.uid);
            if (fa != foreignAnswers_.end() && fa->second > 0) {
                --fa->second;
                answerUid = c.uid + 7777;
            }
            auto frags = ancs::fragment(ancs::encode_notification_response(answerUid, values), frag_);
            if (truncateCount_ > 0 && frags.size() > 1) {
                --truncateCount_;
                frags.resize(1);
            }
            answer(token, std::move(frags));
            return;
        }
        case Cmd::GetAppAttributes: {
            auto nm = appNames_.find(c.appId);
            answer(token, ancs::fragment(ancs::fixtures::app_response(c.appId, nm == appNames_.end() ? "" : nm->second), frag_));
            return;
        }
        case Cmd::PerformNotificationAction: {
            if (failAction_) {
                auto f = *failAction_;
                failAction_.reset();
                reply(token, f.first, f.second, f.first == WriteResult::att_error ? 0x80650000u | f.second : 0x80004005u);
                return;
            }
            auto it = notes_.find(c.uid);
            if (it == notes_.end()) {
                reply(token, WriteResult::att_error, atterr::InvalidParameter, 0x80650000u | atterr::InvalidParameter);
                return;
            }
            reply(token, WriteResult::ok, 0, 0);
            if (actionRemoves_ && c.action == Action::Negative) remove(c.uid);
            return;
        }
        }
    }
    void probe(uint32_t token) override {
        ++probes_;
        ProbeResult r = ProbeResult::subscribed;
        if (failProbe_) {
            r = *failProbe_;
            failProbe_.reset();
        } else if (failProbes_) {
            r = ProbeResult::failed;
        } else if (!subscribed_) {
            r = ProbeResult::unreachable;
        } else if (cccdCleared_) {
            r = ProbeResult::cccd_cleared;
        }
        uint32_t hr = r == ProbeResult::subscribed ? 0u : 0x80004005u;
        emit([token, r, hr](ITransportSink& s) { s.on_probe_done(token, r, hr); });
    }
    void list_devices(uint32_t token) override {
        auto d = devices_;
        emit([token, d](ITransportSink& s) { s.on_devices(token, d); });
    }
    void stop(std::function<void()> done) override {
        ++stops_;
        bool first = !stopped_;
        subscribed_ = false;
        if (sink_ && first) emit_link(Link::stopped);
        stopped_ = true;
        auto alive = alive_;
        post_([alive, done] {
            if (done) done();
        });
    }

private:
    struct Script {
        uint32_t ms = 0;
        std::string appId, title, subtitle, message, date;
        uint8_t flags = 0, category = 0;
    };

    static bool canonical(ancs::ControlPointCommand const& c, Bytes const& b) {
        switch (c.cmd) {
        case Cmd::GetNotificationAttributes: return ancs::build_get_notification_attributes(c.uid, c.attrs) == b;
        case Cmd::GetAppAttributes: return ancs::build_get_app_attributes(c.appId) == b;
        case Cmd::PerformNotificationAction: return ancs::build_perform_action(c.uid, c.action) == b;
        }
        return false;
    }

    void emit(std::function<void(ITransportSink&)> fn) {
        auto alive = alive_;
        post_([this, alive, fn = std::move(fn)] {
            if (!alive->load() || !sink_) return;
            fn(*sink_);
        });
    }
    void emit_source(Bytes v) {
        if (muted_) return;
        emit([v = std::move(v)](ITransportSink& s) { s.on_source(v); });
    }
    void emit_data(Bytes v) {
        emit([v = std::move(v)](ITransportSink& s) { s.on_data(v); });
    }
    void emit_link(Link state) {
        LinkInfo li;
        li.state = state;
        li.mtu = static_cast<uint16_t>(frag_ + 3);
        li.bonded = true;
        li.secureConnections = true;
        li.deviceTag = kDeviceTag;
        li.deviceId = kDeviceId;
        emit([li](ITransportSink& s) { s.on_link(li); });
    }
    void reply(uint32_t token, WriteResult r, uint8_t att, uint32_t hr) {
        auto alive = alive_;
        post_([this, alive, token, r, att, hr] {
            if (!alive->load()) return;
            writeInFlight_ = false;
            if (sink_) sink_->on_write_done(token, r, att, hr);
        });
    }
    void answer(uint32_t token, std::vector<Bytes> fragments) {
        bool drop = dropNext_ || dropCount_ > 0;
        if (dropNext_) dropNext_ = false;
        else if (dropCount_ > 0) --dropCount_;
        if (!dataFirst_) reply(token, WriteResult::ok, 0, 0);
        if (!drop)
            for (auto& f : fragments) emit_data(std::move(f));
        if (dataFirst_) reply(token, WriteResult::ok, 0, 0);
    }
    void subscribe() {
        subscribed_ = true;
        cccdCleared_ = false;
        emit_link(Link::subscribed);
        for (auto const& [uid, n] : notes_) emit_source(ancs::fixtures::added(n, true));
        if (!scriptStarted_) {
            scriptStarted_ = true;
            for (auto const& s : script_) schedule(s);
        }
    }
    void renumber() {
        std::map<uint32_t, PhoneNotification> fresh;
        for (auto& [uid, n] : notes_) {
            PhoneNotification m = n;
            m.uid = nextUid_++;
            fresh[m.uid] = m;
        }
        notes_.swap(fresh);
    }
    void schedule(Script const& s) {
        auto alive = alive_;
        Post post = post_;
        auto run = [this, alive, s] {
            if (!alive->load()) return;
            add(s.appId, s.title, s.subtitle, s.message, s.date, s.flags, s.category);
        };
        if (delay_) {
            delay_(s.ms, run);
            return;
        }
        if (!delayThread_) delayThread_ = std::make_unique<fake_detail::DelayThread>();
        delayThread_->schedule(s.ms, [post, run] { post(run); });
    }

    Post post_;
    size_t frag_;
    std::shared_ptr<std::atomic<bool>> alive_;
    ITransportSink* sink_ = nullptr;
    BtConfig cfg_;
    std::map<uint32_t, PhoneNotification> notes_;
    std::map<std::string, std::string> appNames_;
    std::vector<DeviceDesc> devices_;
    uint32_t nextUid_ = 100;
    bool connected_ = false, subscribed_ = false, stopped_ = false, autoConnect_ = false, renumber_ = false;
    bool cccdCleared_ = false, actionRemoves_ = true, dataFirst_ = false, dropNext_ = false, failProbes_ = false;
    bool writeInFlight_ = false, scriptStarted_ = false;
    int dropCount_ = 0, truncateCount_ = 0;
    bool muted_ = false;
    std::set<uint32_t> malformed_;
    std::map<uint32_t, int> foreignAnswers_;
    std::optional<std::pair<WriteResult, uint8_t>> failNext_, failAction_;
    std::optional<ProbeResult> failProbe_;
    std::vector<Bytes> writes_;
    uint32_t invalidWrites_ = 0, concurrentWrites_ = 0, positiveActions_ = 0, negativeActions_ = 0;
    uint32_t restarts_ = 0, probes_ = 0, stops_ = 0, reconfigures_ = 0;
    std::vector<Script> script_;
    Delay delay_;
    std::unique_ptr<fake_detail::DelayThread> delayThread_;
};

}  // namespace bt
