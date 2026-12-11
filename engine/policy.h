// ancs-bridge: policy (storage filters, dismissal gates, configuration).
//
// Pure decisions over the configuration and stored items: which notifications may be stored,
// which items may be dismissed, the persistent dismissal rate limiter, and validated edits of
// the configuration (`config set/add/remove`). No Bluetooth, no files, no clock.
//
// The bridge is a mechanism; which alerts to dismiss is decided by the calling agent under its
// user's instructions. There are no built-in restrictions: any app, any category (calls
// included), any negative label, sensitive items too. What remains:
//   * the dismiss mode (disabled | synthetic-only | enabled); iphoneDismissVerified is
//     informational only and never gates anything;
//   * the integrity requirement that the iPhone offers a negative action (NegativeAction flag);
//   * optional user restrictions, honoured only when configured: protectedBundleIds (non-empty),
//     allowedNegativeLabels (non-empty), maxDismissPerHour / maxDismissPerDay (non-zero).
#pragma once
#include "contracts/store_api.h"
#include <array>
#include <string>
#include <string_view>
#include <vector>

namespace bt::engine {

constexpr uint64_t kTicksPerSecond = bridge::kTicksPerSecond;
constexpr uint64_t kTicksPerMs = 10000ULL;
constexpr uint64_t kHourTicks = 3600ULL * kTicksPerSecond;
constexpr uint64_t kDayTicks = 24ULL * kHourTicks;
constexpr size_t kMaxConfigListEntries = 500;   // same cap as bt/store/config_file.h

// ---------------------------------------------------------------- small helpers
inline bool list_has_ci(std::vector<std::wstring> const& list, std::wstring_view v) {
    auto lv = bridge::lower(v);
    for (auto const& x : list)
        if (bridge::lower(x) == lv) return true;
    return false;
}
inline bool list_has_exact(std::vector<std::wstring> const& list, std::wstring_view v) {
    for (auto const& x : list)
        if (x == v) return true;
    return false;
}
inline bool valid_bundle_id(std::wstring_view s) {
    if (s.empty() || s.size() > kMaxBundleIdChars) return false;
    for (wchar_t c : s)
        if (!(bridge::is_ascii_alnum(c) || c == L'.' || c == L'_' || c == L'-')) return false;
    return true;
}
inline bool valid_label(std::wstring_view l) {
    return !l.empty() && l.size() <= kMaxLabelChars && bridge::normalize(l) == l;
}

// ---------------------------------------------------------------- storage filter (3.5 step 2)
enum class Admit : uint8_t { keep, blocked, not_allowed, not_synthetic };

// Blocked apps are never stored. In synthetic mode only items carrying the marker are stored.
// In live mode an app must be allowed (all-apps on, or listed in allowedBundleIds). Unknown
// modes fail closed.
inline Admit admit(BtConfig const& c, std::wstring_view bundleId, bool synthetic) {
    if (list_has_ci(c.blockedBundleIds, bundleId)) return Admit::blocked;
    if (c.mode == L"synthetic") return synthetic ? Admit::keep : Admit::not_synthetic;
    if (c.mode == L"live") {
        if (c.allowAllApps || list_has_ci(c.allowedBundleIds, bundleId)) return Admit::keep;
        return Admit::not_allowed;
    }
    return Admit::not_synthetic;
}

// ---------------------------------------------------------------- dismissal gates (3.7)
enum class Gate : uint8_t {
    none = 0,
    dismiss_disabled,
    not_synthetic,
    no_negative_action,
    app_protected,
    label_not_allowed,
    rate_limited,
};

inline const char* gate_name(Gate g) {
    switch (g) {
    case Gate::none: return "none";
    case Gate::dismiss_disabled: return "dismiss_disabled";
    case Gate::not_synthetic: return "not_synthetic";
    case Gate::no_negative_action: return "no_negative_action";
    case Gate::app_protected: return "app_protected";
    case Gate::label_not_allowed: return "label_not_allowed";
    case Gate::rate_limited: return "rate_limited";
    }
    return "unknown";
}

// Error code of section 5.4 for a failing gate: dismiss_disabled and rate_limited are codes of
// their own, every other gate is dismiss_not_permitted with details.gate.
inline const char* gate_error_code(Gate g) {
    if (g == Gate::dismiss_disabled) return "dismiss_disabled";
    if (g == Gate::rate_limited) return "rate_limited";
    return "dismiss_not_permitted";
}

// An empty allow-list allows every label; a configured list must contain it.
inline bool label_allowed(BtConfig const& c, std::wstring_view label) {
    return c.allowedNegativeLabels.empty() || list_has_exact(c.allowedNegativeLabels, label);
}

// A limit of 0 means unlimited.
inline bool rate_exceeded(BtConfig const& c, uint32_t thisHour, uint32_t today) {
    return (c.maxDismissPerHour > 0 && thisHour >= static_cast<uint32_t>(c.maxDismissPerHour)) ||
           (c.maxDismissPerDay > 0 && today >= static_cast<uint32_t>(c.maxDismissPerDay));
}

// The first failing gate. thisHour / today are the dismissal actions already sent in the
// rolling hour and day.
inline Gate policy_gate(BtConfig const& c, Item const& it, uint32_t thisHour, uint32_t today) {
    bool enabled = c.dismiss == L"enabled";
    bool synthOnly = c.dismiss == L"synthetic-only";
    if (!enabled && !synthOnly) return Gate::dismiss_disabled;
    if (synthOnly && !it.synthetic) return Gate::not_synthetic;
    if (!(it.flags & evflag::NegativeAction)) return Gate::no_negative_action;   // integrity, not policy
    if (!c.protectedBundleIds.empty() && list_has_ci(c.protectedBundleIds, it.bundleId)) return Gate::app_protected;
    if (!label_allowed(c, it.negativeLabel)) return Gate::label_not_allowed;
    if (rate_exceeded(c, thisHour, today)) return Gate::rate_limited;
    return Gate::none;
}

// ---------------------------------------------------------------- rate limiter
// Remembers when each dismissal action was sent, in a ring of 512 durable slots (key/value
// records of the store), so the hourly and daily limits survive a service restart. A configured
// daily cap is at most 500, so no slot inside the 24-hour window is overwritten while a limit
// applies; without limits the reported counts saturate at 512.
class RateLimiter {
public:
    static constexpr uint32_t kSlots = 512;

    void load(IStore const& s) {
        next_ = static_cast<uint32_t>(s.get_u64("rate.dismiss.next", 0) % kSlots);
        for (uint32_t i = 0; i < kSlots; ++i) ring_[i] = s.get_u64(slot_name(i), 0);
    }
    void record(IStore& s, uint64_t nowTicks) {
        ring_[next_] = nowTicks ? nowTicks : 1;
        s.set_u64(slot_name(next_), ring_[next_]);
        next_ = (next_ + 1) % kSlots;
        s.set_u64("rate.dismiss.next", next_);
    }
    // Entries newer than now - window. Entries in the future (clock moved back) count too.
    uint32_t count(uint64_t nowTicks, uint64_t windowTicks) const {
        uint32_t n = 0;
        for (uint64_t t : ring_) {
            if (t == 0) continue;
            if (t >= nowTicks || nowTicks - t < windowTicks) ++n;
        }
        return n;
    }
    uint32_t this_hour(uint64_t nowTicks) const { return count(nowTicks, kHourTicks); }
    uint32_t today(uint64_t nowTicks) const { return count(nowTicks, kDayTicks); }

private:
    static std::string slot_name(uint32_t i) { return "rate.dismiss." + std::to_string(i); }
    std::array<uint64_t, kSlots> ring_{};
    uint32_t next_ = 0;
};

// ---------------------------------------------------------------- configuration edits (5.3)
struct ConfigEdit {
    bool ok = false;
    const char* code = "usage";   // usage | config_invalid | config_refused
    std::string message;
    bool changed = false;
};

namespace detail {
inline ConfigEdit edit_fail(const char* code, std::string msg) {
    ConfigEdit e;
    e.code = code;
    e.message = std::move(msg);
    return e;
}
inline ConfigEdit edit_ok(bool changed) {
    ConfigEdit e;
    e.ok = true;
    e.code = "";
    e.changed = changed;
    return e;
}
inline bool parse_int(std::string_view s, int lo, int hi, int& out) {
    uint64_t v = 0;
    if (!bridge::parse_u64(s, v, 1000000)) return false;
    if (v < static_cast<uint64_t>(lo) || v > static_cast<uint64_t>(hi)) return false;
    out = static_cast<int>(v);
    return true;
}
inline bool parse_switch(std::string_view s, const char* yes, const char* no, bool& out) {
    if (s == yes) { out = true; return true; }
    if (s == no) { out = false; return true; }
    return false;
}
}  // namespace detail

// A fresh synthetic-test marker: "NOTIF-TEST-" + 6 upper-case hex digits (the shape the
// configuration file accepts).
inline std::wstring make_marker() {
    Bytes r = bridge::random_bytes(3);
    std::string h = bridge::hex(r.data(), r.size());
    for (auto& ch : h) ch = static_cast<char>(ch >= 'a' && ch <= 'f' ? ch - 'a' + 'A' : ch);
    return L"NOTIF-TEST-" + bridge::widen_ascii(h);
}

// `config set --name <n> --value <v>`. Unknown names are usage errors; values out of range are
// config_invalid. (dismiss=enabled no longer needs iphone-dismiss-verified.)
inline ConfigEdit config_set(BtConfig& c, std::string_view name, std::string_view value) {
    using detail::edit_fail;
    BtConfig n = c;
    auto bad = [&](const char* allowed) {
        return edit_fail("config_invalid", "invalid value for " + std::string(name) + "; allowed: " + allowed);
    };
    if (name == "mode") {
        if (value != "synthetic" && value != "live") return bad("synthetic, live");
        n.mode = bridge::widen_ascii(value);
        if (n.mode == L"synthetic" && n.marker.empty()) n.marker = make_marker();
    } else if (name == "dismiss") {
        if (value != "disabled" && value != "synthetic-only" && value != "enabled")
            return bad("disabled, synthetic-only, enabled");
        n.dismiss = bridge::widen_ascii(value);
    } else if (name == "iphone-dismiss-verified") {
        if (!detail::parse_switch(value, "true", "false", n.iphoneDismissVerified)) return bad("true, false");
    } else if (name == "all-apps") {
        if (!detail::parse_switch(value, "on", "off", n.allowAllApps)) return bad("on, off");
    } else if (name == "handle-ttl") {
        if (!detail::parse_int(value, 30, 3600, n.handleTtlSeconds)) return bad("30..3600");
    } else if (name == "retention-hours") {
        if (!detail::parse_int(value, 1, 168, n.retentionHours)) return bad("1..168");
    } else if (name == "max-unacked") {
        if (!detail::parse_int(value, 100, 5000, n.maxUnacked)) return bad("100..5000");
    } else if (name == "max-dismiss-per-hour") {
        if (!detail::parse_int(value, 0, 100, n.maxDismissPerHour)) return bad("0..100 (0 = unlimited)");
    } else if (name == "max-dismiss-per-day") {
        if (!detail::parse_int(value, 0, 500, n.maxDismissPerDay)) return bad("0..500 (0 = unlimited)");
    } else if (name == "solicit-advert") {
        if (!detail::parse_switch(value, "on", "off", n.solicitAdvert)) return bad("on, off");
    } else if (name == "force-session-restart") {
        if (!detail::parse_switch(value, "on", "off", n.forceSessionRestart)) return bad("on, off");
    } else {
        return edit_fail("usage",
                         "unknown configuration name; expected mode, dismiss, iphone-dismiss-verified, all-apps, "
                         "handle-ttl, retention-hours, max-unacked, max-dismiss-per-hour, max-dismiss-per-day, "
                         "solicit-advert, force-session-restart");
    }
    bool changed = n.mode != c.mode || n.marker != c.marker || n.dismiss != c.dismiss ||
                   n.iphoneDismissVerified != c.iphoneDismissVerified || n.allowAllApps != c.allowAllApps ||
                   n.handleTtlSeconds != c.handleTtlSeconds || n.retentionHours != c.retentionHours ||
                   n.maxUnacked != c.maxUnacked || n.maxDismissPerHour != c.maxDismissPerHour ||
                   n.maxDismissPerDay != c.maxDismissPerDay || n.solicitAdvert != c.solicitAdvert ||
                   n.forceSessionRestart != c.forceSessionRestart;
    c = std::move(n);
    return detail::edit_ok(changed);
}

// `config add|remove --list <l> --value <v>`.
inline ConfigEdit config_list(BtConfig& c, std::string_view list, std::string_view value, bool add) {
    using detail::edit_fail;
    std::vector<std::wstring>* target = nullptr;
    bool labels = false;
    if (list == "allowed-bundle-ids") target = &c.allowedBundleIds;
    else if (list == "blocked-bundle-ids") target = &c.blockedBundleIds;
    else if (list == "protected-bundle-ids") target = &c.protectedBundleIds;
    else if (list == "allowed-negative-labels") { target = &c.allowedNegativeLabels; labels = true; }
    else
        return edit_fail("usage",
                         "unknown list; expected allowed-bundle-ids, blocked-bundle-ids, protected-bundle-ids, "
                         "allowed-negative-labels");
    std::wstring v = bridge::widen_ascii(value);
    if (labels ? !valid_label(v) : !valid_bundle_id(v))
        return edit_fail("config_invalid", labels ? "a label is 1 to 24 characters without control or hidden characters"
                                                  : "a bundle id is 1 to 155 of [A-Za-z0-9._-]");
    auto it = std::find(target->begin(), target->end(), v);
    if (add) {
        if (it != target->end()) return detail::edit_ok(false);
        if (target->size() >= kMaxConfigListEntries) return edit_fail("config_invalid", "list is full (500 entries)");
        target->push_back(std::move(v));
        return detail::edit_ok(true);
    }
    if (it == target->end()) return detail::edit_ok(false);
    target->erase(it);
    return detail::edit_ok(true);
}

}  // namespace bt::engine
