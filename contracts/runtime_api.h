#pragma once
#include "contracts/bt_types.h"

namespace bt {

struct IClock {
    virtual uint64_t now_ticks() = 0;                 // 100 ns since 1601-01-01 UTC
    virtual ~IClock() = default;
};
struct ITimers {                                      // callbacks run on the engine thread
    virtual uint32_t after(uint32_t ms, std::function<void()> fn) = 0;
    virtual void cancel(uint32_t id) = 0;
    virtual ~ITimers() = default;
};

// Content-free logging: an event code and up to three integers. No strings, by design.
enum class LogEvent : uint16_t {
    service_start = 1, service_stop, service_fatal, second_instance,
    store_open = 20, store_torn_tail, store_compact, store_purge, store_error,
    config_loaded = 30, config_changed, config_error,
    link_state = 40, link_error, device_selected, device_ambiguous, services_changed, session_start,
    catchup_done, session_restart, advert_state,
    ev_added = 60, ev_modified, ev_removed, fetch_ok, fetch_timeout, fetch_att_error, response_foreign,
    response_malformed, response_unsolicited, item_stored, item_rebound, item_dropped_blocked,
    item_dropped_invalid, item_missed,
    probe_ok = 80, probe_cccd_cleared, probe_failed, stalled_set, stalled_cleared,
    dismiss_prepare = 90, dismiss_sent, dismiss_verified, dismiss_unverified, dismiss_refused, dismiss_error,
    ipc_request = 100, ipc_rejected, ipc_error,
    ack = 110, purge, read
};
struct ILog {
    virtual void event(LogEvent e, int64_t a = 0, int64_t b = 0, int64_t c = 0) = 0;
    // audit.log: one line per dismissal attempt. key is a k2 key, outcome an error code or "removed".
    virtual void audit_dismiss(std::string_view key, std::wstring_view bundleId, std::string_view outcome) = 0;
    virtual ~ILog() = default;
};

}  // namespace bt
