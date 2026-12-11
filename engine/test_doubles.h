// ancs-bridge: test doubles for the engine tests.
//
//   FakeClock   IClock with settable time
//   FakeLoop    the "engine thread": a FIFO of posted tasks, pumped by the test
//   FakeTimers  ITimers on the fake clock; advance() fires due timers in order, pumping the loop
//   RecordingLog ILog that records events and audit lines
//   MemStore    in-memory IStore with the semantics of the real store (ack wipes text, retention,
//               tombstones, newest-claimant bindings) and a content scanner for hygiene tests
#pragma once
#include "contracts/store_api.h"
#include <deque>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace bt::testing {

struct FakeClock : IClock {
    uint64_t t = 0;
    uint64_t now_ticks() override { return t; }
};

struct FakeLoop {
    std::deque<std::function<void()>> q;
    Post poster() {
        return [this](std::function<void()> fn) { q.push_back(std::move(fn)); };
    }
    size_t pump(size_t limit = 1000000) {
        size_t n = 0;
        while (!q.empty() && n < limit) {
            auto fn = std::move(q.front());
            q.pop_front();
            if (fn) fn();
            ++n;
        }
        return n;
    }
};

struct FakeTimers : ITimers {
    explicit FakeTimers(FakeClock& c) : clock(c) {}
    struct T {
        uint64_t due;
        std::function<void()> fn;
    };
    FakeClock& clock;
    std::map<uint32_t, T> timers;
    uint32_t next = 0;

    uint32_t after(uint32_t ms, std::function<void()> fn) override {
        uint32_t id = ++next;
        timers[id] = T{clock.t + static_cast<uint64_t>(ms) * 10000ULL, std::move(fn)};
        return id;
    }
    void cancel(uint32_t id) override { timers.erase(id); }

    // Moves time forward by ms, firing every timer that falls due (in due order, then id
    // order) and pumping the loop after each one.
    void advance(uint64_t ms, FakeLoop& loop) {
        uint64_t target = clock.t + ms * 10000ULL;
        loop.pump();
        for (;;) {
            auto best = timers.end();
            for (auto it = timers.begin(); it != timers.end(); ++it)
                if (it->second.due <= target && (best == timers.end() || it->second.due < best->second.due)) best = it;
            if (best == timers.end()) break;
            if (best->second.due > clock.t) clock.t = best->second.due;
            auto fn = std::move(best->second.fn);
            timers.erase(best);
            if (fn) fn();
            loop.pump();
        }
        clock.t = target;
        loop.pump();
    }
};

struct RecordingLog : ILog {
    struct Ev {
        LogEvent e;
        int64_t a, b, c;
    };
    struct Audit {
        std::string key;
        std::wstring bundle;
        std::string outcome;
    };
    std::vector<Ev> events;
    std::vector<Audit> audits;
    void event(LogEvent e, int64_t a, int64_t b, int64_t c) override { events.push_back({e, a, b, c}); }
    void audit_dismiss(std::string_view key, std::wstring_view bundleId, std::string_view outcome) override {
        audits.push_back({std::string(key), std::wstring(bundleId), std::string(outcome)});
    }
    size_t count(LogEvent e) const {
        size_t n = 0;
        for (auto const& x : events) n += x.e == e;
        return n;
    }
};

class MemStore : public IStore {
public:
    MemStore() {
        key_.resize(32);
        for (size_t i = 0; i < 32; ++i) key_[i] = static_cast<uint8_t>(0xA5 ^ (i * 7));
    }
    bool failAppend = false;
    size_t appends = 0, updates = 0;

    bool open(std::wstring const&, std::string&) override { return true; }
    Bytes const& hmac_key() const override { return key_; }
    uint64_t append(Item item) override {
        if (failAppend) return 0;
        item.seq = ++lastSeq_;
        uint64_t s = item.seq;
        items_[s] = std::move(item);
        ++appends;
        return s;
    }
    bool update(Item const& item) override {
        auto it = items_.find(item.seq);
        if (it == items_.end()) return false;
        it->second = item;
        ++updates;
        return true;
    }
    Item const* by_seq(uint64_t seq) const override {
        auto it = items_.find(seq);
        return it == items_.end() ? nullptr : &it->second;
    }
    Item const* by_key(std::string_view key) const override {
        for (auto const& [s, it] : items_)
            if (it.key == key) return &it;
        return nullptr;
    }
    Item const* by_binding(uint64_t sessionId, uint32_t uid) const override {
        if (sessionId == 0) return nullptr;
        Item const* r = nullptr;
        for (auto const& [s, it] : items_)
            if (it.sessionId == sessionId && it.uid == uid) r = &it;   // newest claimant
        return r;
    }
    std::vector<Item const*> by_content(std::string_view tag) const override {
        std::vector<Item const*> r;
        for (auto const& [s, it] : items_)
            if (it.contentTag == tag) r.push_back(&it);
        return r;
    }
    std::vector<Item const*> unacked(uint64_t afterSeq, size_t max) const override {
        std::vector<Item const*> r;
        if (max == 0) return r;
        for (auto it = items_.upper_bound(afterSeq); it != items_.end(); ++it) {
            if (it->second.ackedTicks) continue;
            r.push_back(&it->second);
            if (r.size() >= max) break;
        }
        return r;
    }
    void for_each(std::function<void(Item const&)> const& fn) const override {
        for (auto const& [s, it] : items_) fn(it);
    }
    size_t ack(std::vector<std::string> const& keys, uint64_t nowTicks, size_t& alreadyAcked,
               std::vector<std::string>& unknown) override {
        alreadyAcked = 0;
        unknown.clear();
        size_t n = 0;
        for (auto const& k : keys) {
            Item* it = find_key(k);
            if (!it) {
                unknown.push_back(k);
                continue;
            }
            if (it->ackedTicks) {
                ++alreadyAcked;
                continue;
            }
            wipe_text(*it);
            it->ackedTicks = nowTicks ? nowTicks : 1;
            ++n;
        }
        return n;
    }
    size_t purge(uint64_t nowTicks, StoreLimits const& l) override {
        uint64_t ret = static_cast<uint64_t>(l.retentionHours) * 3600ULL * 10000000ULL;
        uint64_t tomb = static_cast<uint64_t>(l.tombstoneDays) * 86400ULL * 10000000ULL;
        size_t expired = 0, live = 0;
        for (auto& [s, it] : items_) {
            if (it.ackedTicks) continue;
            if (nowTicks > ret && it.firstSeenTicks < nowTicks - ret) {
                wipe_text(it);
                it.ackedTicks = nowTicks;
                ++expired;
            } else {
                ++live;
            }
        }
        if (live > static_cast<size_t>(l.maxUnacked)) {
            size_t over = live - static_cast<size_t>(l.maxUnacked);
            for (auto& [s, it] : items_) {
                if (!over) break;
                if (it.ackedTicks) continue;
                wipe_text(it);
                it.ackedTicks = nowTicks;
                ++expired;
                --over;
            }
        }
        for (auto it = items_.begin(); it != items_.end();) {
            uint64_t last = it->second.lastSeenTicks ? it->second.lastSeenTicks : it->second.firstSeenTicks;
            if (it->second.ackedTicks && nowTicks > tomb && last < nowTicks - tomb) it = items_.erase(it);
            else ++it;
        }
        return expired;
    }
    size_t wipe(bool ackedOnly) override {
        size_t n = 0;
        for (auto it = items_.begin(); it != items_.end();) {
            if (!ackedOnly || it->second.ackedTicks) {
                it = items_.erase(it);
                ++n;
            } else {
                ++it;
            }
        }
        return n;
    }
    StoreStats stats() const override {
        StoreStats s;
        s.lastSeq = lastSeq_;
        for (auto const& [q, it] : items_) {
            if (it.ackedTicks) {
                ++s.tombstones;
                continue;
            }
            ++s.unacked;
            if (!s.oldestUnackedTicks || it.firstSeenTicks < s.oldestUnackedTicks) s.oldestUnackedTicks = it.firstSeenTicks;
        }
        return s;
    }
    uint64_t get_u64(std::string_view name, uint64_t def) const override {
        auto it = kv_.find(std::string(name));
        return it == kv_.end() ? def : it->second;
    }
    void set_u64(std::string_view name, uint64_t value) override { kv_[std::string(name)] = value; }
    void close() override {}

    // ---------------------------------------------------------------- test helpers
    size_t size() const { return items_.size(); }
    // True when the needle appears in any stored text or identifier of any item.
    bool contains(std::wstring_view needle) const {
        std::string n8 = bridge::utf8(needle);
        for (auto const& [s, it] : items_) {
            for (auto const* w : {&it.bundleId, &it.app, &it.title, &it.subtitle, &it.preview, &it.negativeLabel})
                if (w->find(needle) != std::wstring::npos) return true;
            for (auto const* a : {&it.key, &it.contentTag, &it.phoneDate, &it.supersedes})
                if (a->find(n8) != std::string::npos) return true;
            for (auto const& r : it.redactions)
                if (r.find(n8) != std::string::npos) return true;
        }
        for (auto const& [k, v] : kv_)
            if (k.find(n8) != std::string::npos) return true;
        return false;
    }
    Item* mutable_item(uint64_t seq) {
        auto it = items_.find(seq);
        return it == items_.end() ? nullptr : &it->second;
    }

private:
    static void wipe_text(Item& it) {
        it.app.clear();
        it.title.clear();
        it.subtitle.clear();
        it.preview.clear();
        it.negativeLabel.clear();
    }
    Item* find_key(std::string const& k) {
        for (auto& [s, it] : items_)
            if (it.key == k) return &it;
        return nullptr;
    }
    Bytes key_;
    std::map<uint64_t, Item> items_;
    std::map<std::string, uint64_t> kv_;
    uint64_t lastSeq_ = 0;
};

}  // namespace bt::testing
