// ancs-bridge: session machinery.
//
// CommandQueue: exactly one Control Point command in flight. A Get command finishes when the
// assembler reports complete, when the write fails, or after 5 s (one retry, then dropped and
// counted). A Perform Notification Action is never retried. A new write is issued only after
// the previous write's completion has been reported (or given up on), because iOS drops
// concurrent Control Point writes. Priority: dismissal revalidation and action, then new
// notifications, then catch-up (highest UID first). Three consecutive timeouts call
// onTimeoutStreak (the engine restarts the session).
//
// Responses are validated by the codec ResponseAssembler against exactly what was asked.
// A malformed response fails the command at once (Kind::bad_response; retrying would get the
// same bytes). A foreign response (another consumer's, in shared mode) gets one immediate
// retry, then fails the same way. Either way the rest of that response is drained (discarded
// until the Data Source has been quiet for 300 ms) before the next command is written, so its
// leftover fragments cannot be mistaken for the next answer. Bad responses never count toward
// the timeout streak, and neither do timeouts of commands that received any Data Source bytes
// or catch-up commands: a notification iOS answers badly is skipped, never a reason to restart
// the session (which would replay the same notification first again).
// Every byte written to the Control Point comes from one of the three codec builders.
#pragma once
#include "ancs/ancs_codec.h"
#include "contracts/transport_api.h"
#include <optional>
#include <tuple>
#include <utility>
#include <vector>

namespace bt::engine {

enum class Prio : uint8_t { dismiss = 0, fresh = 1, catchup = 2 };
enum class CmdUse : uint8_t { ingest, app_name, revalidate, action };

struct CmdOutcome {
    enum class Kind : uint8_t { ok, att_error, failed, timeout, cancelled, bad_response };
    Kind kind = Kind::ok;
    uint8_t att = 0;
    uint32_t hresult = 0;
    WriteResult write = WriteResult::ok;
    bool written = false;   // reached write_control_point at least once
};

struct Command {
    Cmd type = Cmd::GetNotificationAttributes;
    CmdUse use = CmdUse::ingest;
    Prio prio = Prio::fresh;
    bool front = false;                 // ahead of everything else of the same priority
    uint32_t uid = 0;
    std::string appId;                  // GetAppAttributes
    std::vector<AttrRequest> req;       // GetNotificationAttributes
    // Called exactly once (unless the queue is destroyed). For ok Get commands the result is
    // in asm.notification() / asm.app(); it is wiped right after the callback returns.
    std::function<void(CmdOutcome const&, ancs::ResponseAssembler& asm_)> done;
    std::function<void()> onWrite;      // each time the command is written (rate accounting etc.)

    int attempts = 0;
    bool written = false;
    int64_t order = 0;
};

struct QueueCounters {
    uint64_t foreign = 0, malformed = 0, unsolicited = 0, timeouts = 0, dropped = 0, attErrors = 0, writeFailures = 0,
             completed = 0, writes = 0, badResponses = 0, drained = 0, streakTimeouts = 0;
};

constexpr uint32_t kDrainQuietMs = 300;   // Data Source silence that ends a bad response
constexpr int kMaxDrainRearms = 40;       // at most ~12 s of continuous garbage, then go on

class CommandQueue {
public:
    CommandQueue(ITimers& timers, ILog& log) : timers_(timers), log_(log) {}
    CommandQueue(CommandQueue const&) = delete;
    CommandQueue& operator=(CommandQueue const&) = delete;
    ~CommandQueue() { cancel_timers(); }

    void bind(ITransport* t) { transport_ = t; }
    std::function<void()> onTimeoutStreak;

    QueueCounters counters;

    void push(Command c) {
        if (resetting_) return;   // a callback of reset() may not queue new work
        c.order = c.front ? -(++frontCounter_) : ++orderCounter_;
        queue_.push_back(std::move(c));
        pump();
    }

    // Removes queued (not in-flight) ingest fetches for uid. Returns how many were removed.
    size_t cancel_queued_ingest(uint32_t uid) {
        size_t n = 0;
        for (size_t i = 0; i < queue_.size();) {
            if (queue_[i].use == CmdUse::ingest && queue_[i].type == Cmd::GetNotificationAttributes && queue_[i].uid == uid) {
                queue_.erase(queue_.begin() + static_cast<std::ptrdiff_t>(i));
                ++n;
            } else {
                ++i;
            }
        }
        return n;
    }
    bool active_ingest_uid(uint32_t uid) const {
        return busy_ && active_.use == CmdUse::ingest && active_.uid == uid;
    }
    // Lowest UID among queued catch-up fetches (the first to give up when the cap is reached).
    std::optional<uint32_t> lowest_queued_catchup() const {
        std::optional<uint32_t> r;
        for (auto const& c : queue_)
            if (c.prio == Prio::catchup && c.use == CmdUse::ingest && !c.front && (!r || c.uid < *r)) r = c.uid;
        return r;
    }

    bool idle() const { return !busy_ && queue_.empty(); }
    size_t queued() const { return queue_.size(); }
    bool busy() const { return busy_; }

    // Data Source fragment.
    void on_data(Bytes const& fragment) {
        if (draining_) {   // the rest of a bad response
            ++counters.drained;
            arm_drain();
            return;
        }
        if (!busy_ || active_.type == Cmd::PerformNotificationAction) {
            ++counters.unsolicited;
            log_.event(LogEvent::response_unsolicited, static_cast<int64_t>(fragment.size()));
            return;
        }
        bytesSeen_ = true;
        auto st = asm_.feed(fragment);
        switch (st) {
        case ancs::ResponseAssembler::Status::need_more: break;
        case ancs::ResponseAssembler::Status::complete: finish(CmdOutcome::Kind::ok, 0, 0, WriteResult::ok); break;
        case ancs::ResponseAssembler::Status::foreign:
            ++counters.foreign;
            log_.event(LogEvent::response_foreign, active_.uid, active_.attempts);
            bad_response(true);
            break;
        case ancs::ResponseAssembler::Status::malformed:
            ++counters.malformed;
            log_.event(LogEvent::response_malformed, active_.uid, active_.attempts);
            bad_response(false);
            break;
        case ancs::ResponseAssembler::Status::unsolicited:
            ++counters.unsolicited;
            log_.event(LogEvent::response_unsolicited, static_cast<int64_t>(fragment.size()));
            break;
        }
    }

    void on_write_done(uint32_t token, WriteResult r, uint8_t attError, uint32_t hresult) {
        if (token != 0 && token == writeToken_) {
            writeToken_ = 0;
            cancel(guardTimer_);
        }
        if (!busy_ || token != activeToken_) {
            pump();
            return;
        }
        if (r == WriteResult::ok) {
            if (active_.type == Cmd::PerformNotificationAction) finish(CmdOutcome::Kind::ok, 0, 0, r);
            // Get commands complete with the last Data Source fragment.
        } else if (r == WriteResult::att_error) {
            ++counters.attErrors;
            log_.event(LogEvent::fetch_att_error, active_.uid, attError, static_cast<int64_t>(active_.type));
            finish(CmdOutcome::Kind::att_error, attError, hresult, r);
        } else {
            ++counters.writeFailures;
            log_.event(LogEvent::link_error, static_cast<int64_t>(r), static_cast<int64_t>(hresult), active_.uid);
            finish(CmdOutcome::Kind::failed, attError, hresult, r);
        }
        pump();
    }

    // Cancels everything (session end). Every pending callback gets Kind::cancelled.
    void reset() {
        cancel_timers();
        std::vector<Command> all;
        if (busy_) all.push_back(std::move(active_));
        for (auto& c : queue_) all.push_back(std::move(c));
        queue_.clear();
        busy_ = false;
        active_ = Command{};
        activeToken_ = 0;
        writeToken_ = 0;
        consecutiveTimeouts_ = 0;
        draining_ = false;
        drainRearms_ = 0;
        bytesSeen_ = false;
        asm_.reset();
        asm_.wipe_results();
        resetting_ = true;
        for (auto& c : all) {
            if (!c.done) continue;
            CmdOutcome o;
            o.kind = CmdOutcome::Kind::cancelled;
            o.written = c.written;
            c.done(o, asm_);
        }
        resetting_ = false;
    }

private:
    void cancel(uint32_t& id) {
        if (id) timers_.cancel(id);
        id = 0;
    }
    void cancel_timers() {
        cancel(cmdTimer_);
        cancel(guardTimer_);
        cancel(drainTimer_);
    }

    // Discards Data Source bytes until 300 ms of silence, then resumes writing.
    void arm_drain() {
        cancel(drainTimer_);
        if (++drainRearms_ > kMaxDrainRearms) {
            draining_ = false;
            drainRearms_ = 0;
            pump();
            return;
        }
        drainTimer_ = timers_.after(kDrainQuietMs, [this] {
            drainTimer_ = 0;
            draining_ = false;
            drainRearms_ = 0;
            pump();
        });
    }

    // The active Get received a response it cannot use. Foreign: one immediate retry, then
    // fail. Malformed: fail. Never part of the timeout streak.
    void bad_response(bool foreign) {
        cancel(cmdTimer_);
        busy_ = false;
        activeToken_ = 0;
        asm_.reset();
        bytesSeen_ = false;
        draining_ = true;
        drainRearms_ = 0;
        arm_drain();
        Command c = std::move(active_);
        active_ = Command{};
        if (writeToken_ != 0 && !guardTimer_) {   // the write's own completion: 5 s at most
            uint32_t wt = writeToken_;
            guardTimer_ = timers_.after(kCommandTimeoutMs, [this, wt] {
                guardTimer_ = 0;
                if (writeToken_ == wt) {
                    writeToken_ = 0;
                    pump();
                }
            });
        }
        if (foreign && c.attempts < 2) {
            c.front = true;
            c.order = -(++frontCounter_);
            queue_.push_back(std::move(c));
            return;   // dispatched when the drain ends
        }
        ++counters.badResponses;
        CmdOutcome o;
        o.kind = CmdOutcome::Kind::bad_response;
        o.written = c.written;
        if (c.done) c.done(o, asm_);
        asm_.wipe_results();
        pump();
    }

    // Best queued command: priority, then retries / fronts, then (catch-up) highest UID or FIFO.
    size_t pick() const {
        size_t best = 0;
        auto key = [](Command const& c) {
            int64_t k2 = c.front ? 0 : 1;
            int64_t k3 = c.front ? c.order : (c.prio == Prio::catchup ? -static_cast<int64_t>(c.uid) : c.order);
            return std::make_tuple(static_cast<int>(c.prio), k2, k3);
        };
        for (size_t i = 1; i < queue_.size(); ++i)
            if (key(queue_[i]) < key(queue_[best])) best = i;
        return best;
    }

    void pump() {
        while (!busy_ && !draining_ && writeToken_ == 0 && transport_ && !queue_.empty() && !resetting_) {
            size_t i = pick();
            active_ = std::move(queue_[i]);
            queue_.erase(queue_.begin() + static_cast<std::ptrdiff_t>(i));
            Bytes bytes;
            switch (active_.type) {
            case Cmd::GetNotificationAttributes:
                bytes = ancs::build_get_notification_attributes(active_.uid, active_.req);
                asm_.expect_notification(active_.uid, active_.req);
                break;
            case Cmd::GetAppAttributes:
                bytes = ancs::build_get_app_attributes(active_.appId);
                asm_.expect_app(active_.appId);
                break;
            case Cmd::PerformNotificationAction:
                bytes = ancs::build_perform_action(active_.uid, Action::Negative);
                asm_.reset();
                break;
            }
            busy_ = true;
            if (bytes.empty()) {   // cannot be encoded (empty app id): fail without writing
                finish(CmdOutcome::Kind::failed, 0, 0, WriteResult::failed);
                continue;
            }
            ++active_.attempts;
            active_.written = true;
            bytesSeen_ = false;
            uint32_t token = ++tokenCounter_;
            if (tokenCounter_ == 0) token = ++tokenCounter_;
            activeToken_ = token;
            writeToken_ = token;
            ++counters.writes;
            cmdTimer_ = timers_.after(kCommandTimeoutMs, [this, token] { on_timeout(token); });
            if (active_.onWrite) active_.onWrite();
            transport_->write_control_point(token, bytes);
            return;
        }
    }

    void finish(CmdOutcome::Kind kind, uint8_t att, uint32_t hresult, WriteResult w) {
        cancel(cmdTimer_);
        busy_ = false;
        activeToken_ = 0;
        Command c = std::move(active_);
        active_ = Command{};
        if (kind == CmdOutcome::Kind::ok) {
            consecutiveTimeouts_ = 0;
            ++counters.completed;
            if (c.type != Cmd::PerformNotificationAction) log_.event(LogEvent::fetch_ok, c.uid, static_cast<int64_t>(c.type));
        } else {
            asm_.reset();
        }
        // The data arrived before the write's own completion: give the completion 5 s at most.
        if (writeToken_ != 0 && !guardTimer_) {
            uint32_t wt = writeToken_;
            guardTimer_ = timers_.after(kCommandTimeoutMs, [this, wt] {
                guardTimer_ = 0;
                if (writeToken_ == wt) {
                    writeToken_ = 0;
                    pump();
                }
            });
        }
        CmdOutcome o;
        o.kind = kind;
        o.att = att;
        o.hresult = hresult;
        o.write = w;
        o.written = c.written;
        if (c.done) c.done(o, asm_);
        asm_.wipe_results();
        pump();   // the next command, once the previous write's completion is in
    }

    void on_timeout(uint32_t token) {
        cmdTimer_ = 0;
        if (!busy_ || token != activeToken_) return;
        ++counters.timeouts;
        // Only a silent link counts toward a restart: no Data Source bytes at all for this
        // attempt, and not a catch-up command (those are retried once and then skipped).
        bool silent = !bytesSeen_;
        bool counts = silent && active_.prio != Prio::catchup;
        if (counts) {
            ++consecutiveTimeouts_;
            ++counters.streakTimeouts;
        }
        bytesSeen_ = false;
        if (!silent) {   // part of a response arrived: let its tail pass before the next write
            draining_ = true;
            drainRearms_ = 0;
            arm_drain();
        }
        log_.event(LogEvent::fetch_timeout, active_.uid, active_.attempts, counts ? 1 : 0);
        writeToken_ = 0;   // the write is given up on; a late completion is ignored
        cancel(guardTimer_);
        busy_ = false;
        activeToken_ = 0;
        asm_.reset();
        Command c = std::move(active_);
        active_ = Command{};
        bool streak = consecutiveTimeouts_ >= 3;
        if (c.type != Cmd::PerformNotificationAction && c.attempts < 2 && !streak) {
            c.front = true;
            c.order = -(++frontCounter_);
            queue_.push_back(std::move(c));
        } else {
            if (c.type != Cmd::PerformNotificationAction) ++counters.dropped;
            CmdOutcome o;
            o.kind = CmdOutcome::Kind::timeout;
            o.written = c.written;
            if (c.done) c.done(o, asm_);
        }
        if (streak) {
            consecutiveTimeouts_ = 0;
            if (onTimeoutStreak) {
                onTimeoutStreak();
                return;
            }
        }
        pump();
    }

    ITimers& timers_;
    ILog& log_;
    ITransport* transport_ = nullptr;
    ancs::ResponseAssembler asm_;
    std::vector<Command> queue_;
    Command active_;
    bool busy_ = false, resetting_ = false, draining_ = false, bytesSeen_ = false;
    int drainRearms_ = 0;
    uint32_t drainTimer_ = 0;
    uint32_t activeToken_ = 0, writeToken_ = 0, tokenCounter_ = 0;
    uint32_t cmdTimer_ = 0, guardTimer_ = 0;
    int consecutiveTimeouts_ = 0;
    int64_t orderCounter_ = 0, frontCounter_ = 0;
};

// ---------------------------------------------------------------- link state names (5.2)
inline const char* link_state_name(Link s, bool catchupComplete) {
    switch (s) {
    case Link::stopped: return "stopped";
    case Link::radio_off: return "radio_off";
    case Link::no_device: return "no_device";
    case Link::device_ambiguous: return "device_ambiguous";
    case Link::waiting: return "waiting";
    case Link::discovering: return "discovering";
    case Link::ancs_missing: return "ancs_missing";
    case Link::access_denied: return "access_denied";
    case Link::subscribed: return catchupComplete ? "ready" : "catching_up";
    }
    return "stopped";
}
// The phone is connected (the link is up, whatever ANCS does).
inline bool link_connected(Link s) {
    return s == Link::discovering || s == Link::ancs_missing || s == Link::access_denied || s == Link::subscribed;
}

}  // namespace bt::engine
