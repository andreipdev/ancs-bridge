// ancs-bridge: the engine.
//
// Single-threaded: every public method and every ITransportSink callback runs on the engine
// thread. Time comes only from the injected IClock and ITimers. The engine never touches
// Bluetooth, files or threads itself; it talks to the iPhone only through ITransport, and the
// only bytes it passes to write_control_point come from the three codec builders (via the
// CommandQueue in session.h).
//
// Dismissal has no built-in restrictions (any app, category, label,
// sensitive items too); single-step `dismiss --handle H` is valid, --confirm is checked when
// given, --reason is optional free text recorded only in the audit log. Integrity checks stay:
// handle signature and TTL, fresh revalidation against the phone, the NegativeAction flag,
// verification by the Removed event, audit, one UID per call.
//
// Content hygiene: raw notification text exists only in RawNotif objects (zeroed on release)
// and in the assembler's buffers (zeroed by the codec). The store receives redacted, truncated text;
// the log receives event codes and integers only; the audit log receives key, bundle id and
// outcome.
#pragma once
#include "contracts/engine_api.h"
#include "contracts/ipc_contract.h"
#include "ancs/ancs_codec.h"
#include "ancs/ids.h"
#include "engine/api_json.h"
#include "engine/dismiss.h"
#include "engine/ingest.h"
#include "engine/policy.h"
#include "engine/session.h"
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace bt {
namespace engine {

constexpr uint32_t kRetentionIntervalMs = 15u * 60u * 1000u;
constexpr uint32_t kDeviceListTimeoutMs = 10000;
constexpr uint64_t kNoConnectionDegradeTicks = 3ULL * kHourTicks;
constexpr uint32_t kProbeTimeoutHresult = 0x800705B4;   // HRESULT_FROM_WIN32(ERROR_TIMEOUT)

// Durable key/value names (store type 2 records).
namespace kv {
constexpr const char* session = "engine.session";
constexpr const char* expiredUnread = "lost.expiredUnread";
constexpr const char* missedBeforeFetch = "lost.missedBeforeFetch";
constexpr const char* catchupSkipped = "lost.catchupSkipped";
constexpr const char* blockedApps = "lost.blockedApps";
constexpr const char* fetchFailed = "lost.fetchFailed";
}  // namespace kv

// Numeric reasons in the content-free log.
namespace why {
constexpr int64_t cccd_cleared = 1, probe_failures = 2, command_timeouts = 3;
}

class Engine final : public IEngine {
public:
    explicit Engine(EngineDeps const& d)
        : d_(d), tr_(d.transport), st_(d.store), clock_(d.clock), timers_(d.timers), log_(d.log), cfg_(d.config),
          cq_(*d.timers, *d.log) {}

    ~Engine() override {
        for (uint32_t id : liveTimers_) timers_->cancel(id);
        liveTimers_.clear();
    }
    Engine(Engine const&) = delete;
    Engine& operator=(Engine const&) = delete;

    // ================================================================ IEngine
    bool start(std::string& err) override {
        if (!tr_ || !st_ || !clock_ || !timers_ || !log_) {
            err = "engine dependencies missing";
            return false;
        }
        if (started_) {
            err = "engine already started";
            return false;
        }
        if (st_->hmac_key().size() != 32) {
            err = "store is not open (no hmac key)";
            return false;
        }
        rate_.load(*st_);
        session_ = st_->get_u64(kv::session, 0);
        cq_.bind(tr_);
        cq_.onTimeoutStreak = [this] {
            set_stalled();
            restart_link(why::command_timeouts);
        };
        started_ = true;
        linkSince_ = now();
        run_retention();
        arm_retention();
        tr_->start(*this, cfg_);
        return true;
    }

    void handle(Request const& req, std::function<void(Response)> done) override {
        auto cb = std::make_shared<std::function<void(Response)>>(std::move(done));
        Reply reply = [cb](Response r) {
            if (!*cb) return;
            auto f = std::move(*cb);
            *cb = nullptr;
            f(std::move(r));
        };
        std::string command = known_command(req.command) ? req.command : std::string("unknown");
        try {
            if (shut_ || !started_) {
                reply(api::error_response(command, api::fail("service_busy", "the service is shutting down")));
                return;
            }
            dispatch(req, command, reply);
        } catch (...) {
            reply(api::error_response(command, api::fail("internal", "unexpected internal error")));
        }
    }

    void shutdown(std::function<void()> done) override {
        if (!shut_) {
            shut_ = true;
            cancel(retentionTimer_);
            end_session();
            // Anything still pending (requests that never reached the phone).
            auto ids = op_ids();
            for (uint64_t id : ids) fail_op(id, api::fail("service_busy", "the service is shutting down"));
            auto devs = std::move(devReqs_);
            devReqs_.clear();
            for (auto& [tok, dr] : devs) {
                cancel(dr.timer);
                if (dr.cb) dr.cb(nullptr);
            }
            for (uint32_t id : liveTimers_) timers_->cancel(id);
            liveTimers_.clear();
        }
        if (done) done();
    }

    // ================================================================ ITransportSink
    void on_link(LinkInfo const& info) override {
        if (!started_ || shut_) return;
        uint64_t t = now();
        Link prev = link_.state;
        bool prevConn = link_connected(prev);
        bool wasRestarting = restarting_;
        restarting_ = false;
        link_ = info;
        if (prev != info.state || wasRestarting) linkSince_ = t;
        log_->event(LogEvent::link_state, static_cast<int64_t>(info.state), static_cast<int64_t>(info.hresult), info.mtu);
        if (info.state == Link::device_ambiguous && prev != Link::device_ambiguous) log_->event(LogEvent::device_ambiguous);
        bool conn = link_connected(info.state);
        if (!prevConn && conn) {
            lastConnected_ = t;
            if (everConnected_) ++reconnects_;
            everConnected_ = true;
        }
        if (prevConn && !conn) lastDisconnected_ = t;
        if (info.state == Link::subscribed) begin_session();
        else if (subscribed_) end_session();
    }

    void on_source(Bytes const& value) override {
        if (!started_ || shut_) return;
        uint64_t t = now();
        lastTraffic_ = t;
        lastEvent_ = t;
        clear_stalled();
        auto e = ancs::parse_source_event(value);
        if (!e) {
            ++invalidSourceEvents_;
            log_->event(LogEvent::response_malformed, static_cast<int64_t>(value.size()), 1);
            return;
        }
        if (!subscribed_) return;
        ++sessionEvents_;
        switch (e->event) {
        case EventId::Added: {
            removedDuringFetch_.erase(e->uid);
            log_->event(LogEvent::ev_added, e->uid, e->flags, e->category);
            FetchMeta m{e->uid, e->flags, e->category, (e->flags & evflag::PreExisting) != 0, FetchKind::added};
            if (m.preExisting) enqueue_catchup(m);
            else enqueue_fetch(m, Prio::fresh);
            break;
        }
        case EventId::Modified: {
            removedDuringFetch_.erase(e->uid);
            log_->event(LogEvent::ev_modified, e->uid, e->flags, e->category);
            FetchMeta m{e->uid, e->flags, e->category, false, FetchKind::modified};
            enqueue_fetch(m, Prio::fresh);
            break;
        }
        case EventId::Removed: on_removed(e->uid); break;
        }
    }

    void on_data(Bytes const& fragment) override {
        if (!started_ || shut_) return;
        lastTraffic_ = now();
        cq_.on_data(fragment);
    }

    void on_write_done(uint32_t token, WriteResult r, uint8_t attError, uint32_t hresult) override {
        if (!started_ || shut_) return;
        lastTraffic_ = now();
        cq_.on_write_done(token, r, attError, hresult);
    }

    void on_probe_done(uint32_t token, ProbeResult r, uint32_t hresult) override {
        if (!started_ || shut_) return;
        if (token == 0 || token != probeToken_) return;
        probeToken_ = 0;
        cancel(probeTimeout_);
        if (!subscribed_) return;
        switch (r) {
        case ProbeResult::subscribed:
            lastProbeOk_ = now();
            probeFails_ = 0;
            log_->event(LogEvent::probe_ok);
            clear_stalled();
            arm_probe();
            break;
        case ProbeResult::cccd_cleared:
            ++cccdResets_;
            log_->event(LogEvent::probe_cccd_cleared);
            restart_link(why::cccd_cleared);
            break;
        case ProbeResult::unreachable:
        case ProbeResult::failed:
            ++probeFails_;
            log_->event(LogEvent::probe_failed, static_cast<int64_t>(r), static_cast<int64_t>(hresult), probeFails_);
            if (probeFails_ >= 2) {
                probeFails_ = 0;
                set_stalled();
                restart_link(why::probe_failures);
            } else {
                arm_probe();
            }
            break;
        }
    }

    void on_devices(uint32_t token, std::vector<DeviceDesc> const& devices) override {
        if (!started_ || shut_) return;
        auto it = devReqs_.find(token);
        if (it == devReqs_.end()) return;
        DevReq dr = std::move(it->second);
        devReqs_.erase(it);
        cancel(dr.timer);
        if (dr.cb) dr.cb(&devices);
    }

    // ================================================================ read-only introspection (tests)
    uint64_t session() const { return session_; }
    bool stalled() const { return stalled_; }
    bool catchup_complete() const { return subscribed_ && cu_.complete; }
    bool catchup_truncated() const { return cu_.truncated; }
    bool catchup_empty() const { return cu_.empty; }
    QueueCounters const& queue_counters() const { return cq_.counters; }
    uint64_t cccd_resets() const { return cccdResets_; }
    uint64_t dropped_invalid() const { return droppedInvalid_; }
    uint64_t filtered_synthetic() const { return filteredSynthetic_; }
    BtConfig const& config() const { return cfg_; }
    size_t pending_ops() const { return ops_.size(); }

private:
    using Reply = std::function<void(Response)>;

    struct FetchMeta {
        uint32_t uid = 0;
        uint8_t flags = 0, category = 0;
        bool preExisting = false;
        FetchKind kind = FetchKind::added;
    };
    // A fetched notification that needs its app's display name before it can be stored.
    struct Waiter {
        RawNotif raw;
        std::wstring bundle;
        std::string tag;
        bool synthetic = false;
        std::string supersedes;
    };
    struct Catchup {
        bool active = false, complete = false, truncated = false;
        bool silent = false;   // no Notification Source event at all in this session
        bool empty = false;    // ... while unacked items from earlier sessions were left unconfirmed
        uint64_t lastPre = 0;
        uint32_t accepted = 0, skipped = 0, fetchFailed = 0;
        uint32_t quietTimer = 0, capTimer = 0;
        std::set<uint32_t> pending;   // catch-up UIDs queued, in flight or waiting for an app name
    };
    struct DevReq {
        std::function<void(std::vector<DeviceDesc> const*)> cb;   // nullptr = timed out / shutting down
        uint32_t timer = 0;
    };

    // ---------------------------------------------------------------- time and timers
    uint64_t now() const { return clock_->now_ticks(); }
    int64_t now_unix() const { return bridge::unix_of(now()); }

    uint32_t after(uint32_t ms, std::function<void()> fn) {
        auto holder = std::make_shared<uint32_t>(0);
        uint32_t id = timers_->after(ms, [this, holder, fn = std::move(fn)] {
            liveTimers_.erase(*holder);
            fn();
        });
        *holder = id;
        liveTimers_.insert(id);
        return id;
    }
    void cancel(uint32_t& id) {
        if (id) {
            timers_->cancel(id);
            liveTimers_.erase(id);
        }
        id = 0;
    }

    void arm_retention() {
        retentionTimer_ = after(kRetentionIntervalMs, [this] {
            retentionTimer_ = 0;
            if (shut_) return;
            run_retention();
            arm_retention();
        });
    }
    void run_retention() {
        StoreLimits l;
        l.retentionHours = cfg_.retentionHours;
        l.maxUnacked = cfg_.maxUnacked;
        size_t n = st_->purge(now(), l);
        if (n) bump(kv::expiredUnread, n);
    }

    void bump(const char* name, uint64_t n = 1) { st_->set_u64(name, st_->get_u64(name, 0) + n); }

    // ---------------------------------------------------------------- link and sessions
    std::string state_name() const {
        if (restarting_) return "discovering";
        return link_state_name(link_.state, subscribed_ && cu_.complete);
    }
    bool link_ready() const { return subscribed_ && !restarting_ && cu_.complete; }

    void set_stalled() {
        if (!stalled_) {
            stalled_ = true;
            log_->event(LogEvent::stalled_set);
        }
    }
    void clear_stalled() {
        if (stalled_) {
            stalled_ = false;
            log_->event(LogEvent::stalled_cleared);
        }
    }

    // The engine asks the transport for a new session (CCCD cleared, probes failed, timeouts).
    void restart_link(int64_t reason) {
        log_->event(LogEvent::session_restart, reason, static_cast<int64_t>(session_));
        end_session();
        restarting_ = true;
        linkSince_ = now();
        tr_->restart_session();
    }

    void begin_session() {
        if (subscribed_) end_session();
        uint64_t t = now();
        session_ = st_->get_u64(kv::session, 0) + 1;
        st_->set_u64(kv::session, session_);
        subscribed_ = true;
        restarting_ = false;
        cu_ = Catchup{};
        cu_.active = true;
        cu_.lastPre = t;
        cu_.quietTimer = after(kCatchupQuietMs, [this] {
            cu_.quietTimer = 0;
            catchup_quiet();
        });
        cu_.capTimer = after(kCatchupCapMs, [this] {
            cu_.capTimer = 0;
            complete_catchup(true);
        });
        appNames_.clear();
        appWaiters_.clear();
        removedDuringFetch_.clear();
        recentActions_.clear();
        sessionEvents_ = 0;
        lastTraffic_ = t;
        probeFails_ = 0;
        baseContention_ = contention_total();
        baseDropped_ = cq_.counters.dropped;
        arm_probe();
        log_->event(LogEvent::session_start, static_cast<int64_t>(session_), link_.mtu);
    }

    void end_session() {
        bool was = subscribed_;
        subscribed_ = false;
        cancel(probeTimer_);
        cancel(probeTimeout_);
        probeToken_ = 0;
        cancel(cu_.quietTimer);
        cancel(cu_.capTimer);
        cq_.reset();   // revalidations and actions in the queue fail through their callbacks
        cu_ = Catchup{};
        appWaiters_.clear();   // RawNotif destructors zero the raw text
        appNames_.clear();
        removedDuringFetch_.clear();
        recentActions_.clear();
        // Dismissals waiting for the Removed event can no longer be verified.
        for (uint64_t id : op_ids()) {
            auto it = ops_.find(id);
            if (it == ops_.end()) continue;
            if (it->second.stage == DismissOp::Stage::waiting_removed) {
                bridge::JObj d;
                d.boolean("iphoneActionSent", true);
                fail_op(id, api::fail("removal_not_verified", "the link dropped before the removal was reported", d, true));
            }
        }
        (void)was;
    }

    // ---------------------------------------------------------------- probe (3.4)
    // Idle is measured from the later of the last Bluetooth traffic and the last probe, so an
    // idle link is probed once every 120 s, not continuously.
    uint64_t probe_ref() const {
        uint64_t r = lastTraffic_ > lastProbeSent_ ? lastTraffic_ : lastProbeSent_;
        uint64_t t = now();
        return r > t ? t : r;
    }
    void arm_probe() {
        cancel(probeTimer_);
        if (!subscribed_ || shut_) return;
        uint64_t idle = now() - probe_ref();
        uint64_t need = static_cast<uint64_t>(kProbeIdleMs) * kTicksPerMs;
        uint32_t ms = idle >= need ? 1u : static_cast<uint32_t>((need - idle + kTicksPerMs - 1) / kTicksPerMs);
        probeTimer_ = after(ms, [this] {
            probeTimer_ = 0;
            probe_tick();
        });
    }
    void probe_tick() {
        if (!subscribed_ || shut_ || probeToken_) return;
        uint64_t idle = now() - probe_ref();
        if (idle < static_cast<uint64_t>(kProbeIdleMs) * kTicksPerMs) {
            arm_probe();
            return;
        }
        uint32_t tok = ++probeCounter_;
        if (tok == 0) tok = ++probeCounter_;
        probeToken_ = tok;
        lastProbeSent_ = now();
        probeTimeout_ = after(kCommandTimeoutMs, [this, tok] {
            probeTimeout_ = 0;
            if (probeToken_ == tok) on_probe_done(tok, ProbeResult::failed, kProbeTimeoutHresult);
        });
        tr_->probe(tok);
    }

    // ---------------------------------------------------------------- catch-up (3.5)
    void catchup_quiet() {
        if (!cu_.active) return;
        uint64_t quiet = static_cast<uint64_t>(kCatchupQuietMs) * kTicksPerMs;
        uint64_t since = now() - cu_.lastPre;
        if (since < quiet) {
            uint32_t ms = static_cast<uint32_t>((quiet - since + kTicksPerMs - 1) / kTicksPerMs);
            cu_.quietTimer = after(ms, [this] {
                cu_.quietTimer = 0;
                catchup_quiet();
            });
            return;
        }
        if (cu_.pending.empty()) complete_catchup(false);
    }
    void check_catchup() {
        if (!cu_.active || !cu_.pending.empty() || cu_.quietTimer) return;
        if (now() - cu_.lastPre >= static_cast<uint64_t>(kCatchupQuietMs) * kTicksPerMs) complete_catchup(false);
    }
    void complete_catchup(bool capHit) {
        if (!cu_.active) return;
        cu_.active = false;
        cu_.complete = true;
        cancel(cu_.quietTimer);
        cancel(cu_.capTimer);
        cu_.truncated = (capHit && !cu_.pending.empty()) || cu_.skipped > 0 || cu_.fetchFailed > 0;
        // A session that delivered no Notification Source event at all proves nothing about
        // what is on the iPhone (the subscription may be dead): mark nothing gone, and report
        // it when items from earlier sessions are left unconfirmed.
        cu_.silent = sessionEvents_ == 0;
        if (cu_.silent) cu_.empty = unconfirmed_items() > 0;
        log_->event(LogEvent::catchup_done, cu_.accepted, cu_.skipped, cu_.truncated ? 1 : cu_.empty ? 2 : 0);
        if (!cu_.truncated && !cu_.silent) mark_gone_at_reconnect();
    }
    size_t unconfirmed_items() const {
        size_t n = 0;
        st_->for_each([&](Item const& it) {
            if (it.ackedTicks == 0 && it.removed == Removed::no && it.sessionId != 0 && it.sessionId != session_) ++n;
        });
        return n;
    }
    // Every item that was live in an earlier session and was not re-bound in this one.
    void mark_gone_at_reconnect() {
        std::vector<Item> gone;
        st_->for_each([&](Item const& it) {
            if (it.removed == Removed::no && it.sessionId != 0 && it.sessionId != session_) gone.push_back(it);
        });
        uint64_t t = now();
        for (auto& it : gone) {
            it.removed = Removed::gone_at_reconnect;
            it.removedTicks = t;
            st_->update(it);
        }
    }

    // ---------------------------------------------------------------- ingest (3.5)
    void enqueue_fetch(FetchMeta const& m, Prio p) {
        Command c;
        c.type = Cmd::GetNotificationAttributes;
        c.use = CmdUse::ingest;
        c.prio = p;
        c.uid = m.uid;
        c.req = ancs::standard_request(m.flags);
        c.done = [this, m](CmdOutcome const& o, ancs::ResponseAssembler& a) { on_ingest_fetch(m, o, a); };
        cq_.push(std::move(c));
    }

    void enqueue_catchup(FetchMeta const& m) {
        if (cu_.active) {
            cu_.lastPre = now();
            cancel(cu_.quietTimer);
            cu_.quietTimer = after(kCatchupQuietMs, [this] {
                cu_.quietTimer = 0;
                catchup_quiet();
            });
        }
        if (cu_.pending.count(m.uid)) return;   // the same pre-existing UID twice: one fetch
        if (cu_.accepted >= static_cast<uint32_t>(kMaxCatchupFetch)) {
            auto low = cq_.lowest_queued_catchup();
            if (low && *low < m.uid && cq_.cancel_queued_ingest(*low)) {
                cu_.pending.erase(*low);
            } else {
                ++cu_.skipped;
                bump(kv::catchupSkipped);
                return;
            }
            ++cu_.skipped;
            bump(kv::catchupSkipped);
        } else {
            ++cu_.accepted;
        }
        cu_.pending.insert(m.uid);
        enqueue_fetch(m, Prio::catchup);
    }

    void finish_catchup_uid(FetchMeta const& m) {
        if (m.preExisting && cu_.pending.erase(m.uid)) check_catchup();
    }

    void on_ingest_fetch(FetchMeta const& m, CmdOutcome const& o, ancs::ResponseAssembler& a) {
        if (o.kind == CmdOutcome::Kind::cancelled) return;   // session ended; state is reset
        if (o.kind == CmdOutcome::Kind::ok) {
            RawNotif r;
            r.uid = m.uid;
            r.flags = m.flags;
            r.category = m.category;
            r.preExisting = m.preExisting;
            r.kind = m.kind;
            copy_attrs(a.notification(), r);
            a.wipe_results();
            r.uid = m.uid;
            process_fetched(std::move(r));
            return;
        }
        if (o.kind == CmdOutcome::Kind::att_error && o.att == atterr::InvalidParameter) {
            bump(kv::missedBeforeFetch);   // gone before its text could be fetched
            log_->event(LogEvent::item_missed, m.uid, 2);
        } else {
            // Timed out twice, write failed, or the iPhone's answer was unusable: this UID is
            // skipped for the session and reported, never retried in a loop.
            ++fetchDropped_;
            bump(kv::fetchFailed);
            log_->event(LogEvent::item_missed, m.uid, 3, static_cast<int64_t>(o.kind));
            if (m.preExisting) ++cu_.fetchFailed;
        }
        removedDuringFetch_.erase(m.uid);
        finish_catchup_uid(m);
    }

    void process_fetched(RawNotif r) {
        FetchMeta m{r.uid, r.flags, r.category, r.preExisting, r.kind};
        uint64_t t = now();
        std::wstring bundle = ids::sanitize_bundle_id(r.appId);
        if (bundle.empty()) {
            ++droppedInvalid_;
            log_->event(LogEvent::item_dropped_invalid, r.uid);
            removedDuringFetch_.erase(r.uid);
            finish_catchup_uid(m);
            return;
        }
        bool synthetic = has_marker(r, cfg_.marker);
        Admit admitted = admit(cfg_, bundle, synthetic);
        Bytes const& key = st_->hmac_key();
        std::string tag = raw_content_tag(key, bundle, r);
        std::string supersedes;

        Item const* bound = st_->by_binding(session_, r.uid);
        if (r.kind == FetchKind::modified && bound) {
            if (bound->contentTag == tag) {   // same content: flags only
                Item u = *bound;
                u.flags = r.flags;
                u.category = r.category;
                u.lastSeenTicks = t;
                st_->update(u);
                finish_catchup_uid(m);
                return;
            }
            Item old = *bound;
            supersedes = old.key;
            if (old.removed == Removed::no) {
                old.removed = Removed::superseded;
                old.removedTicks = t;
            }
            old.lastSeenTicks = t;
            st_->update(old);
        }

        if (admitted != Admit::keep) {
            if (admitted == Admit::not_synthetic) {
                ++filteredSynthetic_;
            } else {
                bump(kv::blockedApps);
                log_->event(LogEvent::item_dropped_blocked, r.uid, static_cast<int64_t>(admitted));
            }
            removedDuringFetch_.erase(r.uid);
            finish_catchup_uid(m);
            return;
        }

        if (r.preExisting) {
            if (Item const* match = find_rebind(*st_, tag, session_)) {
                Item u = *match;
                u.sessionId = session_;
                u.uid = r.uid;
                u.lastSeenTicks = t;
                u.flags = r.flags;
                u.category = r.category;
                if (u.removed == Removed::gone_at_reconnect) {
                    u.removed = Removed::no;
                    u.removedTicks = 0;
                }
                if (removedDuringFetch_.erase(r.uid) && u.removed == Removed::no) {
                    u.removed = Removed::cleared_on_phone;
                    u.removedTicks = t;
                }
                st_->update(u);
                log_->event(LogEvent::item_rebound, static_cast<int64_t>(u.seq), r.uid);
                finish_catchup_uid(m);
                return;
            }
        }

        // A new item: it needs the app's display name (fetched once per session).
        std::string b8 = bridge::utf8(bundle);
        auto nm = appNames_.find(b8);
        Waiter w;
        w.bundle = std::move(bundle);
        w.tag = std::move(tag);
        w.synthetic = synthetic;
        w.supersedes = std::move(supersedes);
        w.raw = std::move(r);
        if (nm != appNames_.end()) {
            create_item(w, nm->second);
            finish_catchup_uid(m);
            return;
        }
        auto& list = appWaiters_[b8];
        bool first = list.empty();
        Prio p = w.raw.preExisting ? Prio::catchup : Prio::fresh;
        list.push_back(std::move(w));
        if (first) {
            Command c;
            c.type = Cmd::GetAppAttributes;
            c.use = CmdUse::app_name;
            c.prio = p;
            c.front = true;
            c.appId = b8;
            c.done = [this, b8](CmdOutcome const& o, ancs::ResponseAssembler& a) { on_app_fetch(b8, o, a); };
            cq_.push(std::move(c));
        }
    }

    void on_app_fetch(std::string const& b8, CmdOutcome const& o, ancs::ResponseAssembler& a) {
        if (o.kind == CmdOutcome::Kind::cancelled) return;
        std::wstring name;
        if (o.kind == CmdOutcome::Kind::ok) {
            for (auto const& v : a.app().values)
                if (v.id == 0) name = redact_app_name(v.utf8, cfg_.marker);
            a.wipe_results();
        }
        appNames_[b8] = name;   // cached even when empty: asked once per session
        auto it = appWaiters_.find(b8);
        if (it == appWaiters_.end()) return;
        std::vector<Waiter> ws = std::move(it->second);
        appWaiters_.erase(it);
        for (auto& w : ws) {
            create_item(w, name);
            FetchMeta m{w.raw.uid, w.raw.flags, w.raw.category, w.raw.preExisting, w.raw.kind};
            if (m.preExisting) cu_.pending.erase(m.uid);
        }
        check_catchup();
    }

    void create_item(Waiter& w, std::wstring const& appName) {
        uint64_t t = now();
        Bytes const& key = st_->hmac_key();
        Item it;
        it.contentTag = w.tag;
        it.ordinal = next_ordinal(*st_, key, w.tag);
        it.key = ids::item_key(key, w.tag, it.ordinal);
        it.bundleId = w.bundle;
        if (appName.empty()) {   // no display name from the iPhone: the (sanitised) bundle id
            bool tr = false;
            it.app = bridge::truncate_units(w.bundle, kAppUnits, tr);
        } else {
            it.app = appName;
        }
        it.category = w.raw.category;
        it.flags = w.raw.flags;
        fill_text(it, w.raw, cfg_.marker);
        it.phoneDate = checked_phone_date(w.raw.date);
        it.firstSeenTicks = t;
        it.lastSeenTicks = t;
        it.preExisting = w.raw.preExisting;
        it.synthetic = w.synthetic;
        it.sessionId = session_;
        it.uid = w.raw.uid;
        it.supersedes = w.supersedes;
        if (removedDuringFetch_.erase(w.raw.uid)) {
            it.removed = Removed::cleared_on_phone;
            it.removedTicks = t;
        }
        w.raw.wipe();
        bool pre = it.preExisting;
        uint64_t seq = st_->append(std::move(it));
        if (seq == 0) log_->event(LogEvent::store_error, 1);
        else log_->event(LogEvent::item_stored, static_cast<int64_t>(seq), pre ? 1 : 0);
    }

    void on_removed(uint32_t uid) {
        uint64_t t = now();
        log_->event(LogEvent::ev_removed, uid);
        size_t cancelled = cq_.cancel_queued_ingest(uid);
        if (cancelled) {
            bump(kv::missedBeforeFetch);
            log_->event(LogEvent::item_missed, uid, 1);
            if (cu_.pending.erase(uid)) check_catchup();
        }
        Item const* b = st_->by_binding(session_, uid);
        if (b && b->removed == Removed::no) {
            Item u = *b;
            bool ours = recentActions_.count(uid) != 0;
            u.removed = ours ? Removed::dismissed_by_bridge : Removed::cleared_on_phone;
            u.removedTicks = t;
            u.lastSeenTicks = t;
            if (ours && !u.dismissedTicks) u.dismissedTicks = t;
            st_->update(u);
        } else if (!b && !cancelled) {
            removedDuringFetch_.insert(uid);   // a fetch in flight or waiting for the app name
        }
        // Dismissals of this UID.
        for (uint64_t id : op_ids()) {
            auto it = ops_.find(id);
            if (it == ops_.end()) continue;
            DismissOp& op = it->second;
            if (op.uid != uid || op.session != session_) continue;
            if (op.stage == DismissOp::Stage::acting && !op.removedSeen) {
                op.removedSeen = true;
                op.removedTicks = t;
            } else if (op.stage == DismissOp::Stage::waiting_removed) {
                op.removedSeen = true;
                op.removedTicks = t;
                dismiss_succeeded(id);
            }
        }
    }

    // ---------------------------------------------------------------- requests
    static bool known_command(std::string const& c) {
        for (auto const& s : ipc::kCommands)
            if (c == s.name) return true;
        return false;
    }
    static std::vector<std::string> words(const char* s) {
        std::vector<std::string> out;
        for (auto w : bridge::split(s ? s : "", ' '))
            if (!w.empty()) out.emplace_back(w);
        return out;
    }
    static std::string const* opt(Request const& r, const char* name) {
        auto it = r.opts.find(name);
        return it == r.opts.end() ? nullptr : &it->second;
    }
    static bool printable_ascii(std::string const& s) {
        for (char c : s)
            if (c < 0x20 || c > 0x7E) return false;
        return true;
    }

    // Checks the request against the command table: verbs, option names, flag / value shape.
    static bool validate_shape(Request const& req, std::string& why) {
        ipc::CommandSpec const* spec = nullptr;
        for (auto const& s : ipc::kCommands)
            if (req.command == s.name) spec = &s;
        if (!spec) {
            why = "unknown command";
            return false;
        }
        auto verbs = words(spec->verbs);
        auto options = words(spec->options);
        bool hasVerb = false;
        for (auto const& [k, v] : req.opts) {
            if (k == "verb") {
                bool known = false;
                for (auto const& x : verbs) known = known || x == v;
                if (!known) {
                    why = verbs.empty() ? "this command takes no verb" : "unknown verb";
                    return false;
                }
                hasVerb = true;
                continue;
            }
            bool found = false, takesValue = false;
            for (auto const& o : options) {
                bool tv = !o.empty() && o.back() == '=';
                std::string_view n(o.data(), tv ? o.size() - 1 : o.size());
                if (n == k) {
                    found = true;
                    takesValue = tv;
                }
            }
            if (!found) {
                why = "unknown option";
                return false;
            }
            if (!takesValue && v != "1") {
                why = "option takes no value";
                return false;
            }
            if (takesValue && (v.empty() || v.size() > ipc::kMaxOptionValueBytes || !printable_ascii(v))) {
                why = "option value must be 1 to 8192 printable ASCII characters";
                return false;
            }
        }
        if (!verbs.empty() && !hasVerb) {
            why = "this command needs a verb";
            return false;
        }
        return true;
    }

    static Response usage(std::string const& command, std::string msg) {
        return api::error_response(command, api::fail("usage", std::move(msg)));
    }

    void dispatch(Request const& req, std::string const& command, Reply const& reply) {
        std::string why;
        if (!validate_shape(req, why)) {
            reply(usage(command, why));
            return;
        }
        std::string const& c = req.command;
        if (c == "status") reply(cmd_status());
        else if (c == "read") reply(cmd_read(req));
        else if (c == "ack") reply(cmd_ack(req));
        else if (c == "prepare-dismiss") cmd_dismiss(req, reply, false);
        else if (c == "dismiss") cmd_dismiss(req, reply, true);
        else if (c == "devices") cmd_devices(reply);
        else if (c == "config") cmd_config(req, reply);
        else if (c == "diag") reply(cmd_census());
        else if (c == "purge") reply(cmd_purge(req));
        else if (c == "service-stop") {
            bridge::JObj o = api::base(true, "service-stop");
            o.boolean("stopping", true).boolean("sideEffects", true);
            reply(api::ok_response(o));
            if (d_.requestShutdown) d_.requestShutdown();
        } else {
            reply(usage(command, "unknown command"));
        }
    }

    // ---------------------------------------------------------------- status / read
    uint64_t contention_total() const {
        return cq_.counters.foreign + cq_.counters.malformed + cq_.counters.unsolicited + cccdResets_;
    }

    api::LinkView link_view() const {
        api::LinkView v;
        uint64_t t = now();
        v.state = state_name();
        v.sinceTicks = linkSince_;
        v.stalled = stalled_;
        if (subscribed_ && contention_total() > baseContention_) v.degraded.emplace_back("contention");
        if (subscribed_ && cu_.complete && cu_.truncated) v.degraded.emplace_back("catchup_truncated");
        if (subscribed_ && cu_.complete && cu_.empty) v.degraded.emplace_back("catchup_empty");
        if (subscribed_ && cq_.counters.dropped > baseDropped_) v.degraded.emplace_back("fetch_failures");
        uint64_t ref = lastConnected_ ? lastConnected_ : d_.processStartTicks;
        if (!subscribed_ && ref && t > ref && t - ref > kNoConnectionDegradeTicks) v.degraded.emplace_back("no_connection_3h");
        v.lastConnected = lastConnected_;
        v.lastDisconnected = lastDisconnected_;
        v.lastEvent = lastEvent_;
        v.lastProbeOk = lastProbeOk_;
        v.session = session_;
        v.catchupComplete = subscribed_ && cu_.complete;
        v.mtu = link_.mtu;
        v.bonded = link_.bonded;
        v.secureConnections = link_.secureConnections;
        v.device = link_.deviceTag;
        v.reconnects = reconnects_;
        v.foreignResponses = cq_.counters.foreign + cq_.counters.malformed;
        v.cccdResets = cccdResets_;
        v.unsolicitedFragments = cq_.counters.unsolicited;
        return v;
    }
    api::LostView lost_view() const {
        api::LostView l;
        l.expiredUnread = st_->get_u64(kv::expiredUnread, 0);
        l.missedBeforeFetch = st_->get_u64(kv::missedBeforeFetch, 0);
        l.catchupSkipped = st_->get_u64(kv::catchupSkipped, 0);
        l.blockedApps = st_->get_u64(kv::blockedApps, 0);
        l.fetchFailed = st_->get_u64(kv::fetchFailed, 0);
        return l;
    }

    Response cmd_status() {
        api::StatusView s;
        s.nowTicks = now();
        s.startedTicks = d_.processStartTicks;
        s.link = link_view();
        s.queue = st_->stats();
        s.lost = lost_view();
        s.thisHour = rate_.this_hour(s.nowTicks);
        s.today = rate_.today(s.nowTicks);
        return api::status_response(s, cfg_);
    }

    const char* live_of(Item const& it) const {
        if (it.removed != Removed::no) return "removed";
        if (subscribed_ && !restarting_ && it.sessionId == session_) return "live";
        return "unknown";
    }

    Response cmd_read(Request const& req) {
        uint64_t max = kDefaultReadItems, after = 0;
        if (auto v = opt(req, "max")) {
            if (!bridge::parse_u64(*v, max, kMaxReadItems) || max < 1) return usage("read", "--max must be 1 to 200");
        }
        if (auto v = opt(req, "after-seq")) {
            if (!bridge::parse_u64(*v, after, UINT64_MAX)) return usage("read", "--after-seq must be a non-negative integer");
        }
        uint64_t t = now();
        int64_t tu = bridge::unix_of(t);
        uint32_t hour = rate_.this_hour(t), day = rate_.today(t);
        Bytes const& key = st_->hmac_key();
        auto items = st_->unacked(after, static_cast<size_t>(max));
        std::vector<std::string> out;
        out.reserve(items.size());
        uint64_t next = after;
        for (Item const* it : items) {
            api::ItemView v;
            v.nowTicks = t;
            v.live = live_of(*it);
            Gate g = policy_gate(cfg_, *it, hour, day);
            if (g != Gate::none) {
                v.dismissBlocked = gate_name(g);
            } else if (std::string_view(v.live) != "live" || !link_ready()) {
                v.dismissBlocked = "not_live";
            } else {
                ids::Handle2 h;
                h.seq = it->seq;
                h.tag16 = it->contentTag.substr(0, ids::kTag16Hex);
                h.bundleTag = ids::bundle_tag(key, it->bundleId);
                h.issued = tu;
                v.handle = ids::make_handle2(key, h);
                v.canDismiss = !v.handle.empty();
                if (!v.canDismiss) v.dismissBlocked = "not_live";
            }
            out.push_back(api::item_json(*it, v).dump());
            if (it->seq > next) next = it->seq;
        }
        size_t remaining = st_->unacked(next, SIZE_MAX).size();
        log_->event(LogEvent::read, static_cast<int64_t>(out.size()), static_cast<int64_t>(remaining));
        auto lv = link_view();
        bridge::JObj service;
        service.strA("link", lv.state)
            .boolean("stalled", lv.stalled)
            .raw("lastEventAt", api::iso_or_null(lv.lastEvent))
            .raw("lastConnectedAt", api::iso_or_null(lv.lastConnected))
            .boolean("catchupComplete", lv.catchupComplete);
        bridge::JObj o = api::base(true, "read");
        o.str("mode", cfg_.mode)
            .raw("generatedAt", api::iso_or_null(t))
            .strA("order", "oldest-first")
            .num("maxItems", static_cast<long long>(max))
            .num("count", static_cast<long long>(out.size()))
            .num("remaining", static_cast<long long>(remaining))
            .boolean("truncated", remaining > 0)
            .num("nextAfterSeq", static_cast<long long>(next))
            .num("handleTtlSeconds", cfg_.handleTtlSeconds)
            .obj("service", service)
            .obj("lost", api::lost_json(lost_view(), false))
            .raw("untrustedFields", api::alist({"bundleId", "app", "title", "subtitle", "preview", "negativeActionLabel"}))
            .strA("contentPolicy", api::kContentPolicy)
            .boolean("sideEffects", false)
            .raw("items", bridge::jarray(out));
        return api::ok_response(o);
    }

    static bool valid_item_key(std::string_view k) {
        return k.size() == ids::kItemKeyChars && k.substr(0, 2) == "k2" &&
               k.substr(2).find_first_not_of("0123456789abcdef") == std::string_view::npos;
    }

    Response cmd_ack(Request const& req) {
        auto v = opt(req, "keys");
        if (!v) return usage("ack", "--keys is required");
        std::vector<std::string> keys;
        for (auto k : bridge::split(*v, ',')) {
            if (!valid_item_key(k)) return usage("ack", "--keys takes 1 to 200 comma-separated item keys (k2...)");
            keys.emplace_back(k);
        }
        if (keys.empty() || keys.size() > static_cast<size_t>(kMaxAckKeys))
            return usage("ack", "--keys takes 1 to 200 comma-separated item keys (k2...)");
        size_t already = 0;
        std::vector<std::string> unknown;
        size_t n = st_->ack(keys, now(), already, unknown);
        // The lost counters count since the previous successful ack.
        for (auto name : {kv::expiredUnread, kv::missedBeforeFetch, kv::catchupSkipped, kv::blockedApps, kv::fetchFailed})
            st_->set_u64(name, 0);
        log_->event(LogEvent::ack, static_cast<int64_t>(n), static_cast<int64_t>(already), static_cast<int64_t>(unknown.size()));
        bridge::JObj o = api::base(true, "ack");
        o.num("acked", static_cast<long long>(n))
            .num("alreadyAcked", static_cast<long long>(already))
            .raw("unknown", api::alist(unknown))
            .num("remaining", static_cast<long long>(st_->stats().unacked))
            .boolean("sideEffects", true)
            .boolean("iphoneChanged", false);
        return api::ok_response(o);
    }

    Response cmd_purge(Request const& req) {
        bool all = opt(req, "all") != nullptr, acked = opt(req, "acked") != nullptr;
        if (all == acked) return usage("purge", "purge needs exactly one of --all or --acked");
        size_t n = st_->wipe(acked);
        log_->event(LogEvent::purge, static_cast<int64_t>(n), all ? 2 : 1);
        bridge::JObj o = api::base(true, "purge");
        o.strA("scope", all ? "all" : "acked").num("purged", static_cast<long long>(n)).boolean("sideEffects", n > 0);
        return api::ok_response(o);
    }

    Response cmd_census() {
        std::map<std::wstring, uint64_t> byBundle, byLabel;
        std::map<std::string, uint64_t> byCategory, byFlags, byLive;
        uint64_t total = 0, tombstones = 0;
        st_->for_each([&](Item const& it) {
            ++total;
            if (it.ackedTicks) {
                ++tombstones;
                return;
            }
            ++byBundle[it.bundleId];
            ++byCategory[ancs::category_name(it.category)];
            char f[8];
            sprintf_s(f, "0x%02x", static_cast<unsigned>(it.flags & ~evflag::PreExisting));
            ++byFlags[f];
            ++byLabel[it.negativeLabel];
            ++byLive[live_of(it)];
        });
        auto wcounts = [](std::map<std::wstring, uint64_t> const& m, const char* field) {
            std::vector<std::string> v;
            for (auto const& [k, n] : m) {
                bridge::JObj e;
                e.str(field, k).num("count", static_cast<long long>(n));
                v.push_back(e.dump());
            }
            return bridge::jarray(v);
        };
        auto acounts = [](std::map<std::string, uint64_t> const& m, const char* field) {
            std::vector<std::string> v;
            for (auto const& [k, n] : m) {
                bridge::JObj e;
                e.strA(field, k).num("count", static_cast<long long>(n));
                v.push_back(e.dump());
            }
            return bridge::jarray(v);
        };
        bridge::JObj census;
        census.num("total", static_cast<long long>(total))
            .num("tombstones", static_cast<long long>(tombstones))
            .raw("byBundleId", wcounts(byBundle, "bundleId"))
            .raw("byCategory", acounts(byCategory, "category"))
            .raw("byFlags", acounts(byFlags, "flags"))
            .raw("byNegativeLabel", wcounts(byLabel, "negativeActionLabel"))
            .raw("byLive", acounts(byLive, "live"));
        bridge::JObj o = api::base(true, "diag");
        o.strA("verb", "census")
            .obj("census", census)
            .raw("untrustedFields", api::alist({"bundleId", "negativeActionLabel"}))
            .boolean("sideEffects", false);
        return api::ok_response(o);
    }

    // ---------------------------------------------------------------- devices and configuration
    void request_devices(std::function<void(std::vector<DeviceDesc> const*)> cb) {
        uint32_t tok = ++devToken_;
        if (tok == 0) tok = ++devToken_;
        DevReq dr;
        dr.cb = std::move(cb);
        dr.timer = after(kDeviceListTimeoutMs, [this, tok] {
            auto it = devReqs_.find(tok);
            if (it == devReqs_.end()) return;
            DevReq r = std::move(it->second);
            devReqs_.erase(it);
            if (r.cb) r.cb(nullptr);
        });
        devReqs_[tok] = std::move(dr);
        tr_->list_devices(tok);
    }

    void cmd_devices(Reply const& reply) {
        request_devices([this, reply](std::vector<DeviceDesc> const* list) {
            if (!list) {
                reply(api::error_response("devices", shut_ ? api::fail("service_busy", "the service is shutting down")
                                                           : api::fail("bluetooth_error", "no device list from the transport")));
                return;
            }
            std::vector<std::string> v;
            for (auto const& d : *list) {
                bridge::JObj e;
                e.str("name", d.name)
                    .strA("tag", d.tag)
                    .boolean("paired", d.paired)
                    .boolean("connected", d.connected)
                    .boolean("hasAncs", d.hasAncs)
                    .boolean("selected", !d.tag.empty() && d.tag == link_.deviceTag);
                v.push_back(e.dump());
            }
            bridge::JObj o = api::base(true, "devices");
            o.num("count", static_cast<long long>(list->size()))
                .raw("devices", bridge::jarray(v))
                .raw("untrustedFields", api::alist({"name"}))
                .boolean("sideEffects", false);
            reply(api::ok_response(o));
        });
    }

    std::string config_device_tag() const {
        return cfg_.deviceId.empty() ? std::string() : ids::device_tag(st_->hmac_key(), cfg_.deviceId);
    }

    // Persists and applies a new configuration. False: nothing changed.
    bool commit_config(BtConfig const& n) {
        if (d_.saveConfig && !d_.saveConfig(n)) {
            log_->event(LogEvent::config_error, 2);
            return false;
        }
        bool retention = n.retentionHours != cfg_.retentionHours || n.maxUnacked != cfg_.maxUnacked;
        cfg_ = n;
        log_->event(LogEvent::config_changed, cfg_.mode == L"live" ? 1 : 0,
                    cfg_.dismiss == L"enabled" ? 2 : cfg_.dismiss == L"synthetic-only" ? 1 : 0);
        tr_->reconfigure(cfg_);
        if (retention) run_retention();
        return true;
    }

    Response config_reply(const char* verb, bool changed, bridge::JObj extra = {}) {
        bridge::JObj o = api::base(true, "config");
        o.strA("verb", verb).boolean("changed", changed);
        if (!extra.empty()) o.obj("result", extra);
        o.obj("config", api::config_json(cfg_, config_device_tag())).boolean("sideEffects", changed);
        return api::ok_response(o);
    }

    void cmd_config(Request const& req, Reply const& reply) {
        std::string const& verb = *opt(req, "verb");
        auto name = opt(req, "name");
        auto value = opt(req, "value");
        auto list = opt(req, "list");
        auto tag = opt(req, "tag");
        bool autoSel = opt(req, "auto") != nullptr;
        auto only = [&](std::initializer_list<const char*> allowed) {
            for (auto const& [k, v] : req.opts) {
                if (k == "verb") continue;
                bool ok = false;
                for (auto a : allowed) ok = ok || k == a;
                if (!ok) return false;
            }
            return true;
        };
        auto saveFailed = [&] {
            reply(api::error_response("config", api::fail("internal", "the configuration could not be saved")));
        };
        if (verb == "show") {
            if (!only({})) return reply(usage("config", "config show takes no options"));
            return reply(config_reply("show", false));
        }
        if (verb == "set") {
            if (!only({"name", "value"}) || !name || !value) return reply(usage("config", "config set needs --name and --value"));
            BtConfig n = cfg_;
            ConfigEdit e = config_set(n, *name, *value);
            if (!e.ok) return reply(api::error_response("config", api::fail(e.code, e.message)));
            if (e.changed && !commit_config(n)) return saveFailed();
            return reply(config_reply("set", e.changed));
        }
        if (verb == "add" || verb == "remove") {
            if (!only({"list", "value"}) || !list || !value)
                return reply(usage("config", "config " + verb + " needs --list and --value"));
            BtConfig n = cfg_;
            ConfigEdit e = config_list(n, *list, *value, verb == "add");
            if (!e.ok) return reply(api::error_response("config", api::fail(e.code, e.message)));
            if (e.changed && !commit_config(n)) return saveFailed();
            return reply(config_reply(verb == "add" ? "add" : "remove", e.changed));
        }
        if (verb == "new-marker") {
            if (!only({})) return reply(usage("config", "config new-marker takes no options"));
            BtConfig n = cfg_;
            n.marker = make_marker();
            if (!commit_config(n)) return saveFailed();
            return reply(config_reply("new-marker", true));
        }
        if (verb == "select-device") {
            if (!only({"tag", "auto"}) || (tag != nullptr) == autoSel)
                return reply(usage("config", "config select-device needs exactly one of --tag or --auto"));
            if (autoSel) {
                BtConfig n = cfg_;
                bool changed = !n.deviceId.empty();
                n.deviceId.clear();
                if (changed && !commit_config(n)) return saveFailed();
                return reply(config_reply("select-device", changed));
            }
            std::string want = *tag;
            if (want.size() != ids::kTagHex || want.find_first_not_of("0123456789abcdef") != std::string::npos)
                return reply(usage("config", "--tag is the 12-character device tag shown by 'ancsbridge devices'"));
            request_devices([this, reply, want](std::vector<DeviceDesc> const* devs) {
                if (!devs) {
                    reply(api::error_response("config", shut_ ? api::fail("service_busy", "the service is shutting down")
                                                              : api::fail("bluetooth_error", "no device list from the transport")));
                    return;
                }
                for (auto const& d : *devs) {
                    if (d.tag != want) continue;
                    BtConfig n = cfg_;
                    bool changed = n.deviceId != d.id;
                    n.deviceId = d.id;
                    if (changed && !commit_config(n)) {
                        reply(api::error_response("config", api::fail("internal", "the configuration could not be saved")));
                        return;
                    }
                    reply(config_reply("select-device", changed));
                    return;
                }
                reply(api::error_response("config", api::fail("config_invalid", "no bonded device has that tag")));
            });
            return;
        }
        reply(usage("config", "unknown verb"));
    }

    // ---------------------------------------------------------------- dismissal (3.7)
    std::vector<uint64_t> op_ids() const {
        std::vector<uint64_t> v;
        for (auto const& [id, op] : ops_) v.push_back(id);
        return v;
    }

    // audit.log: one line per dismiss attempt. ILog has no reason field, so the optional
    // --reason text rides in the outcome field as "<outcome>|reason=<text>" (the logger escapes it).
    void audit(std::string const& command, std::string const& key, std::wstring const& bundle, std::string const& outcome,
               std::string const& reason = {}) {
        if (command != "dismiss") return;
        log_->audit_dismiss(key, bundle, reason.empty() ? outcome : outcome + "|reason=" + reason);
    }

    // Early refusal, before any phone traffic.
    void refuse(std::string const& command, std::string const& key, std::wstring const& bundle, api::Failure const& f,
                Reply const& reply, std::string const& reason = {}) {
        log_->event(LogEvent::dismiss_refused, api::exit_for(f.code), command == "dismiss" ? 1 : 0);
        audit(command, key, bundle, f.code, reason);
        reply(api::error_response(command, f));
    }

    void fail_op(uint64_t id, api::Failure f) {
        auto it = ops_.find(id);
        if (it == ops_.end()) return;
        DismissOp op = std::move(it->second);
        ops_.erase(it);
        cancel(op.timer);
        if (shut_ && f.code == "link_not_ready") f = api::fail("service_busy", "the service is shutting down");
        if (f.code == "removal_not_verified") log_->event(LogEvent::dismiss_unverified, static_cast<int64_t>(op.seq), op.uid);
        else if (f.code == "bluetooth_error" || f.code == "action_failed" || f.code == "revalidation_timeout")
            log_->event(LogEvent::dismiss_error, static_cast<int64_t>(op.seq), op.uid, api::exit_for(f.code));
        else log_->event(LogEvent::dismiss_refused, api::exit_for(f.code), op.isDismiss ? 1 : 0, static_cast<int64_t>(op.seq));
        audit(op.command, op.key, op.bundleId, f.code, op.reason);
        if (op.done) op.done(api::error_response(op.command, f));
    }

    api::Failure link_not_ready() const {
        bridge::JObj d;
        d.strA("state", state_name());
        return api::fail("link_not_ready", "the iPhone link is not ready", d);
    }

    static api::Failure gate_failure(Gate g) {
        bridge::JObj d;
        if (g != Gate::dismiss_disabled && g != Gate::rate_limited) d.strA("gate", gate_name(g));
        const char* msg = g == Gate::dismiss_disabled ? "dismissal is disabled by configuration"
                          : g == Gate::rate_limited   ? "dismissal rate limit reached"
                                                      : "this alert may not be dismissed";
        return api::fail(gate_error_code(g), msg, d);
    }

    static api::Failure mismatch(const char* reason) {
        bridge::JObj d;
        d.strA("reason", reason);
        return api::fail("handle_mismatch", "the handle no longer matches this alert", d);
    }

    static constexpr size_t kMaxReasonChars = 64;

    void cmd_dismiss(Request const& req, Reply const& reply, bool isDismiss) {
        std::string command = isDismiss ? "dismiss" : "prepare-dismiss";
        auto handle = opt(req, "handle");
        auto confirm = opt(req, "confirm");   // optional; checked when given
        auto reason = opt(req, "reason");     // optional free text, audit log only
        if (!handle) return reply(usage(command, "--handle is required"));
        if (reason && reason->size() > kMaxReasonChars)
            return reply(usage(command, "--reason is free text of at most 64 printable ASCII characters"));
        std::string rsn = reason ? *reason : std::string();
        uint64_t t = now();
        int64_t tu = bridge::unix_of(t);
        Bytes const& key = st_->hmac_key();

        // 1 handle
        ids::Handle2 h;
        auto hs = ids::parse_handle2(key, *handle, tu, cfg_.handleTtlSeconds, h);
        if (hs == bridge::HandleStatus::malformed || hs == bridge::HandleStatus::bad_signature)
            return refuse(command, "", L"", api::fail("handle_invalid", "the handle is not valid"), reply, rsn);
        if (hs == bridge::HandleStatus::expired)
            return refuse(command, "", L"", api::fail("handle_expired", "the handle has expired; run read again"), reply, rsn);

        // 2 item
        Item const* it = st_->by_seq(h.seq);
        if (!it || it->ackedTicks != 0 || it->removed != Removed::no)
            return refuse(command, it ? it->key : "", it ? it->bundleId : L"",
                          api::fail("alert_not_found", "the alert is no longer on the iPhone"), reply, rsn);
        std::string key0 = it->key;
        std::wstring bundle0 = it->bundleId;
        if (it->contentTag.substr(0, ids::kTag16Hex) != h.tag16) return refuse(command, key0, bundle0, mismatch("content"), reply, rsn);
        if (ids::bundle_tag(key, it->bundleId) != h.bundleTag) return refuse(command, key0, bundle0, mismatch("original_app"), reply, rsn);

        // 3 policy
        Gate g = policy_gate(cfg_, *it, rate_.this_hour(t), rate_.today(t));
        if (g != Gate::none) return refuse(command, key0, bundle0, gate_failure(g), reply, rsn);

        // 4 live in the current session, link ready
        if (!link_ready()) return refuse(command, key0, bundle0, link_not_ready(), reply, rsn);
        if (it->sessionId != session_)
            return refuse(command, key0, bundle0, api::fail("alert_not_live", "the alert is not bound in the current iPhone session"), reply, rsn);

        // 6 (dismiss) confirm token, when one is given, checked before any phone traffic
        if (isDismiss && confirm) {
            auto cs = bridge::check_confirm(key, *confirm, *handle, tu);
            if (cs == bridge::ConfirmStatus::expired)
                return refuse(command, key0, bundle0, api::fail("confirmation_expired", "the confirm token has expired; run prepare-dismiss again"), reply, rsn);
            if (cs != bridge::ConfirmStatus::ok)
                return refuse(command, key0, bundle0, api::fail("confirmation_invalid", "the confirm token is not valid for this handle"), reply, rsn);
        }

        // 5 fresh fetch from the iPhone
        DismissOp op;
        op.id = ++opCounter_;
        op.isDismiss = isDismiss;
        op.command = command;
        op.handle = *handle;
        if (confirm) op.confirm = *confirm;
        if (reason) op.reason = *reason;
        op.seq = it->seq;
        op.key = key0;
        op.bundleId = bundle0;
        op.uid = it->uid;
        op.session = session_;
        op.done = reply;
        uint64_t id = op.id;
        uint32_t uid = op.uid;
        ops_[id] = std::move(op);
        if (!isDismiss) log_->event(LogEvent::dismiss_prepare, static_cast<int64_t>(h.seq), uid);

        Command c;
        c.type = Cmd::GetNotificationAttributes;
        c.use = CmdUse::revalidate;
        c.prio = Prio::dismiss;
        c.uid = uid;
        c.req = ancs::standard_request(evflag::NegativeAction);
        c.done = [this, id](CmdOutcome const& o, ancs::ResponseAssembler& a) { on_revalidated(id, o, a); };
        cq_.push(std::move(c));
    }

    void on_revalidated(uint64_t id, CmdOutcome const& o, ancs::ResponseAssembler& a) {
        auto oi = ops_.find(id);
        if (oi == ops_.end()) return;
        DismissOp& op = oi->second;
        if (o.kind == CmdOutcome::Kind::cancelled || shut_ || op.session != session_ || !subscribed_)
            return fail_op(id, link_not_ready());
        if (o.kind == CmdOutcome::Kind::timeout)
            return fail_op(id, api::fail("revalidation_timeout", "the iPhone did not answer the revalidation in time"));
        if (o.kind == CmdOutcome::Kind::att_error && o.att == atterr::InvalidParameter) {
            mark_removed(op.seq, Removed::cleared_on_phone);
            return fail_op(id, api::fail("alert_not_found", "the alert is no longer on the iPhone"));
        }
        if (o.kind != CmdOutcome::Kind::ok) {
            bridge::JObj d;
            d.num("hresult", static_cast<long long>(o.hresult)).num("att", o.att);
            if (o.kind == CmdOutcome::Kind::bad_response) d.strA("response", "unusable");
            return fail_op(id, api::fail("bluetooth_error", "the revalidation fetch failed", d));
        }
        RawNotif fresh;
        copy_attrs(a.notification(), fresh);
        a.wipe_results();
        Item const* it = st_->by_seq(op.seq);
        if (!it || it->ackedTicks != 0 || it->removed != Removed::no)
            return fail_op(id, api::fail("alert_not_found", "the alert is no longer on the iPhone"));
        if (it->sessionId != op.session || it->uid != op.uid)
            return fail_op(id, api::fail("alert_not_live", "the alert is not bound in the current iPhone session"));
        Bytes const& key = st_->hmac_key();
        op.fresh = compare_fresh(key, cfg_, *it, fresh);
        fresh.wipe();
        switch (op.fresh.result) {
        case Fresh::original_app: return fail_op(id, mismatch("original_app"));
        case Fresh::timestamp: return fail_op(id, mismatch("timestamp"));
        case Fresh::content: return fail_op(id, mismatch("content"));
        case Fresh::label_not_allowed: return fail_op(id, gate_failure(Gate::label_not_allowed));
        case Fresh::ok: break;
        }
        uint64_t t = now();
        // The configuration or the rate may have changed while the phone was asked.
        Gate g = policy_gate(cfg_, *it, rate_.this_hour(t), rate_.today(t));
        if (g != Gate::none) return fail_op(id, gate_failure(g));

        if (!op.isDismiss) {
            int64_t tu = bridge::unix_of(t);
            std::string token = bridge::make_confirm(key, op.handle, tu);
            bridge::JObj alert;
            alert.strA("key", it->key)
                .str("bundleId", it->bundleId)
                .str("app", it->app)
                .str("title", it->title)
                .str("preview", it->preview)
                .raw("notifiedAt", api::notified_at(it->phoneDate))
                .str("negativeActionLabel", it->negativeLabel);
            bridge::JObj rv;
            rv.boolean("uidLive", true)
                .boolean("sameApp", op.fresh.sameApp)
                .boolean("sameDate", op.fresh.sameDate)
                .boolean("sameContent", op.fresh.sameContent);
            bridge::JObj out = api::base(true, "prepare-dismiss");
            out.strA("confirmToken", token)
                .strA("confirmExpiresAt", bridge::iso_unix(tu + bridge::kConfirmTtlSeconds))
                .obj("alert", alert)
                .obj("revalidated", rv)
                .strA("approval", api::kApproval)
                .raw("untrustedFields", api::alist({"bundleId", "app", "title", "preview", "negativeActionLabel"}))
                .boolean("sideEffects", false);
            Reply done = std::move(op.done);
            ops_.erase(oi);
            done(api::ok_response(out));
            return;
        }

        // 7 rate limit, then exactly one Perform Notification Action (negative) for this UID.
        // The slot is reserved now so two dismissals in flight cannot both pass the limit.
        rate_.record(*st_, t);
        op.stage = DismissOp::Stage::acting;
        Command c;
        c.type = Cmd::PerformNotificationAction;
        c.use = CmdUse::action;
        c.prio = Prio::dismiss;
        c.front = true;
        c.uid = op.uid;
        uint32_t uid = op.uid;
        uint64_t seq = op.seq;
        c.onWrite = [this, id, uid, seq] {
            recentActions_[uid] = now();
            auto f = ops_.find(id);
            if (f != ops_.end()) {
                f->second.actionSent = true;
                f->second.sentTicks = now();
            }
            log_->event(LogEvent::dismiss_sent, static_cast<int64_t>(seq), uid);
        };
        c.done = [this, id](CmdOutcome const& r, ancs::ResponseAssembler&) { on_action(id, r); };
        cq_.push(std::move(c));
    }

    void mark_removed(uint64_t seq, Removed why) {
        Item const* it = st_->by_seq(seq);
        if (!it || it->removed != Removed::no) return;
        Item u = *it;
        u.removed = why;
        u.removedTicks = now();
        st_->update(u);
    }

    void on_action(uint64_t id, CmdOutcome const& o) {
        auto oi = ops_.find(id);
        if (oi == ops_.end()) return;
        DismissOp& op = oi->second;
        bridge::JObj sent;
        sent.boolean("iphoneActionSent", true);
        switch (o.kind) {
        case CmdOutcome::Kind::ok:
            op.actionSent = true;
            if (op.removedSeen) return dismiss_succeeded(id);
            op.stage = DismissOp::Stage::waiting_removed;
            op.timer = after(kRemovalWaitMs, [this, id] {
                auto f = ops_.find(id);
                if (f == ops_.end()) return;
                f->second.timer = 0;
                bridge::JObj d;
                d.boolean("iphoneActionSent", true);
                fail_op(id, api::fail("removal_not_verified",
                                      "the action was sent but the iPhone did not report the removal within 5 s; do not retry",
                                      d, true));
            });
            return;
        case CmdOutcome::Kind::cancelled:
            if (o.written) {
                return fail_op(id, api::fail("removal_not_verified", "the link dropped right after the action was sent; do not retry",
                                             sent, true));
            }
            return fail_op(id, link_not_ready());
        case CmdOutcome::Kind::att_error:
            if (o.att == atterr::InvalidParameter) {
                // The UID was gone when the action arrived: whatever removed it, it was not us.
                Item const* it = st_->by_seq(op.seq);
                if (it && it->removed == Removed::dismissed_by_bridge) {
                    Item u = *it;
                    u.removed = Removed::cleared_on_phone;
                    u.dismissedTicks = 0;
                    st_->update(u);
                } else {
                    mark_removed(op.seq, Removed::cleared_on_phone);
                }
                recentActions_.erase(op.uid);
                return fail_op(id, api::fail("alert_not_found", "the alert is no longer on the iPhone"));
            }
            if (o.att == atterr::ActionFailed) {
                bridge::JObj d;
                d.num("att", o.att);
                return fail_op(id, api::fail("action_failed", "the iPhone refused the action", d));
            }
            {
                bridge::JObj d;
                d.num("hresult", static_cast<long long>(o.hresult)).num("att", o.att);
                return fail_op(id, api::fail("bluetooth_error", "the action write failed", d));
            }
        case CmdOutcome::Kind::timeout:
            if (op.removedSeen) return dismiss_succeeded(id);
            {
                bridge::JObj d;
                d.num("hresult", static_cast<long long>(kProbeTimeoutHresult)).num("att", 0).boolean("writeTimedOut", true);
                return fail_op(id, api::fail("bluetooth_error", "the action write was not confirmed; do not retry", d, true));
            }
        case CmdOutcome::Kind::failed:
        case CmdOutcome::Kind::bad_response: {   // (an action gets no Data Source answer)
            bridge::JObj d;
            d.num("hresult", static_cast<long long>(o.hresult)).num("att", o.att);
            return fail_op(id, api::fail("bluetooth_error", "the action write failed", d));
        }
        }
    }

    void dismiss_succeeded(uint64_t id) {
        auto oi = ops_.find(id);
        if (oi == ops_.end()) return;
        DismissOp op = std::move(oi->second);
        ops_.erase(oi);
        cancel(op.timer);
        uint64_t t = now();
        if (Item const* it = st_->by_seq(op.seq)) {
            Item u = *it;
            if (u.removed == Removed::no || u.removed == Removed::cleared_on_phone) {
                u.removed = Removed::dismissed_by_bridge;
                u.removedTicks = op.removedTicks ? op.removedTicks : t;
            }
            if (!u.dismissedTicks) u.dismissedTicks = t;
            st_->update(u);
        }
        uint64_t sent = op.sentTicks ? op.sentTicks : t;
        uint64_t removedAt = op.removedTicks ? op.removedTicks : t;
        int64_t ms = removedAt > sent ? static_cast<int64_t>((removedAt - sent) / kTicksPerMs) : 0;
        log_->event(LogEvent::dismiss_verified, static_cast<int64_t>(op.seq), ms);
        audit(op.command, op.key, op.bundleId, "removed", op.reason);
        bridge::JObj o = api::base(true, "dismiss");
        o.strA("key", op.key)
            .boolean("iphoneActionSent", true)
            .boolean("iphoneRemoved", true)
            .strA("verifiedBy", "notification_source_removed")
            .num("verifyMs", ms)
            .num("dismissalsThisHour", rate_.this_hour(t))
            .num("dismissalsToday", rate_.today(t))
            .boolean("sideEffects", true);
        if (op.done) op.done(api::ok_response(o));
    }

    // ---------------------------------------------------------------- state
    EngineDeps d_;
    ITransport* tr_;
    IStore* st_;
    IClock* clock_;
    ITimers* timers_;
    ILog* log_;
    BtConfig cfg_;
    CommandQueue cq_;
    RateLimiter rate_;
    std::set<uint32_t> liveTimers_;

    bool started_ = false, shut_ = false;
    uint32_t retentionTimer_ = 0;

    LinkInfo link_;
    uint64_t linkSince_ = 0, lastConnected_ = 0, lastDisconnected_ = 0, lastEvent_ = 0, lastProbeOk_ = 0, lastTraffic_ = 0;
    bool everConnected_ = false, restarting_ = false, stalled_ = false, subscribed_ = false;
    uint64_t reconnects_ = 0, session_ = 0, cccdResets_ = 0;
    uint64_t baseContention_ = 0, baseDropped_ = 0;

    uint32_t probeTimer_ = 0, probeTimeout_ = 0, probeToken_ = 0, probeCounter_ = 0;
    uint64_t lastProbeSent_ = 0;
    int probeFails_ = 0;

    Catchup cu_;
    std::map<std::string, std::wstring> appNames_;
    std::map<std::string, std::vector<Waiter>> appWaiters_;
    std::set<uint32_t> removedDuringFetch_;
    std::map<uint32_t, uint64_t> recentActions_;

    uint64_t sessionEvents_ = 0;
    uint64_t droppedInvalid_ = 0, filteredSynthetic_ = 0, fetchDropped_ = 0, invalidSourceEvents_ = 0;

    std::map<uint64_t, DismissOp> ops_;
    uint64_t opCounter_ = 0;
    std::map<uint32_t, DevReq> devReqs_;
    uint32_t devToken_ = 0;
};

}  // namespace engine

inline std::unique_ptr<IEngine> make_engine(EngineDeps const& deps) { return std::make_unique<engine::Engine>(deps); }

}  // namespace bt
