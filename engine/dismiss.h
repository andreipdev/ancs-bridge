// ancs-bridge: dismissal pieces.
//
// The step sequence itself runs in the engine (it needs the command queue, the store and the
// link). This file holds what is pure: the per-request state, and the comparison of a fresh
// fetch from the iPhone with the queued item (step 5: app, date, content, label).
//
//   1 handle signature, format, age          handle_invalid / handle_expired
//   2 item exists, tag and bundle tag match   alert_not_found / handle_mismatch
//   3 mode, NegativeAction, optional user restrictions (none built in)
//                                             dismiss_disabled / dismiss_not_permitted / rate_limited
//   4 bound in the current session, ready     alert_not_live / link_not_ready
//   5 fresh fetch of that UID, compared       alert_not_found / handle_mismatch(reason) / dismiss_not_permitted
//   6 confirm token                           issue (prepare) / check (dismiss, only when given)
//   7 rate limit, one write "02 <uid> 01"     rate_limited / alert_not_found / action_failed / bluetooth_error
//   8 wait 5 s for Removed with that UID      removal_not_verified (never retried)
//   9 mark dismissed, audit line
#pragma once
#include "engine/api_json.h"
#include "engine/ingest.h"

namespace bt::engine {

enum class Fresh : uint8_t { ok, original_app, timestamp, content, label_not_allowed };

struct FreshCheck {
    Fresh result = Fresh::ok;
    bool sameApp = false, sameDate = false, sameContent = false, labelOk = false;
};

// Compares the attributes just fetched from the iPhone with the stored item. The content tag
// is recomputed over the fresh raw text with the same key, so "same content" means byte-equal
// title, subtitle, message (as far as requested), bundle id and date.
inline FreshCheck compare_fresh(Bytes const& key, BtConfig const& cfg, Item const& it, RawNotif const& fresh) {
    FreshCheck f;
    std::wstring bundle = ids::sanitize_bundle_id(fresh.appId);
    f.sameApp = !bundle.empty() && bundle == it.bundleId;
    f.sameDate = checked_phone_date(fresh.date) == it.phoneDate;
    f.sameContent = f.sameApp && raw_content_tag(key, it.bundleId, fresh) == it.contentTag;
    std::wstring label = clean_label(fresh.negLabel);
    f.labelOk = label_allowed(cfg, label);
    secure_wipe(label);
    if (!f.sameApp) f.result = Fresh::original_app;
    else if (!f.sameDate) f.result = Fresh::timestamp;
    else if (!f.sameContent) f.result = Fresh::content;
    else if (!f.labelOk) f.result = Fresh::label_not_allowed;
    return f;
}

inline const char* fresh_reason(Fresh f) {
    switch (f) {
    case Fresh::ok: return "ok";
    case Fresh::original_app: return "original_app";
    case Fresh::timestamp: return "timestamp";
    case Fresh::content: return "content";
    case Fresh::label_not_allowed: return "label_not_allowed";
    }
    return "content";
}

// One prepare-dismiss or dismiss request in progress.
struct DismissOp {
    enum class Stage : uint8_t { revalidating, acting, waiting_removed, finished };
    uint64_t id = 0;
    bool isDismiss = false;
    std::string command;               // "prepare-dismiss" | "dismiss"
    std::string handle, confirm, reason;
    uint64_t seq = 0;
    std::string key;
    std::wstring bundleId;
    uint32_t uid = 0;
    uint64_t session = 0;
    Stage stage = Stage::revalidating;
    FreshCheck fresh;
    bool actionSent = false, removedSeen = false;
    uint64_t sentTicks = 0, removedTicks = 0;
    uint32_t timer = 0;
    std::function<void(Response)> done;
};

}  // namespace bt::engine
