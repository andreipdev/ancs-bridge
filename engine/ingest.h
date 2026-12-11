// ancs-bridge: ingest helpers.
//
// Turns the attributes fetched from the iPhone into a stored item:
//   1. bundle id sanitised ([A-Za-z0-9._-]{1,155}), else dropped
//   2. filters (blocked apps, synthetic marker, live allow-list)      -> policy.h admit()
//   3. content tag over the raw UTF-8 as received                     -> ids::content_tag
//   4. redaction with bridge::redact (title 64, subtitle 64, preview 160, app 40, label 24);
//      a field judged sensitive is stored empty with its ...Hidden flag
//   5. raw strings are zeroed and released (RawNotif owns them and wipes on destruction)
// Raw text exists only in RawNotif and in the temporaries of the functions below; it is never
// logged and never stored.
#pragma once
#include "ancs/ids.h"
#include "ancs/ancs_codec.h"
#include "engine/policy.h"
#include <string>
#include <utility>

namespace bt::engine {

constexpr size_t kTitleUnits = 64, kSubtitleUnits = 64, kPreviewUnits = 160, kAppUnits = 40, kLabelUnits = 24;

inline void secure_wipe(std::string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size());
    s.clear();
    s.shrink_to_fit();
}
inline void secure_wipe(std::wstring& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
    s.shrink_to_fit();
}

// What kind of event a fetch was made for.
enum class FetchKind : uint8_t { added, modified };

// Raw attributes of one notification, exactly as the iPhone sent them. Move-only; zeroed on
// destruction.
struct RawNotif {
    uint32_t uid = 0;
    uint8_t flags = 0, category = 0;
    bool preExisting = false;
    FetchKind kind = FetchKind::added;
    std::string appId, title, subtitle, message, date, negLabel;

    RawNotif() = default;
    RawNotif(RawNotif const&) = delete;
    RawNotif& operator=(RawNotif const&) = delete;
    RawNotif(RawNotif&& o) noexcept { take(o); }
    RawNotif& operator=(RawNotif&& o) noexcept {
        if (this != &o) {
            wipe();
            take(o);
        }
        return *this;
    }
    ~RawNotif() { wipe(); }

    void wipe() {
        secure_wipe(appId);
        secure_wipe(title);
        secure_wipe(subtitle);
        secure_wipe(message);
        secure_wipe(date);
        secure_wipe(negLabel);
    }

private:
    void take(RawNotif& o) {
        uid = o.uid;
        flags = o.flags;
        category = o.category;
        preExisting = o.preExisting;
        kind = o.kind;
        appId = std::move(o.appId);
        title = std::move(o.title);
        subtitle = std::move(o.subtitle);
        message = std::move(o.message);
        date = std::move(o.date);
        negLabel = std::move(o.negLabel);
        o.wipe();
    }
};

// Copies the assembler's result (attribute order is the requested order, but every id is
// matched explicitly).
inline void copy_attrs(NotificationAttrs const& a, RawNotif& r) {
    r.uid = a.uid;
    for (auto const& v : a.values) {
        switch (static_cast<Attr>(v.id)) {
        case Attr::AppIdentifier: r.appId = v.utf8; break;
        case Attr::Title: r.title = v.utf8; break;
        case Attr::Subtitle: r.subtitle = v.utf8; break;
        case Attr::Message: r.message = v.utf8; break;
        case Attr::Date: r.date = v.utf8; break;
        case Attr::NegativeActionLabel: r.negLabel = v.utf8; break;
        default: break;
        }
    }
}

// True when any text field contains the synthetic-test marker (after normalisation).
inline bool has_marker(RawNotif const& r, std::wstring_view marker) {
    if (marker.empty()) return false;
    for (auto const* s : {&r.title, &r.subtitle, &r.message}) {
        std::wstring w = bridge::from_utf8(*s);
        std::wstring n = bridge::normalize(w);
        bool hit = n.find(marker) != std::wstring::npos;
        secure_wipe(w);
        secure_wipe(n);
        if (hit) return true;
    }
    return false;
}

// The raw date is kept only when it has the documented shape; otherwise "".
inline std::string checked_phone_date(std::string const& raw) {
    return ancs::parse_phone_date(raw) ? raw : std::string();
}

inline std::string raw_content_tag(Bytes const& key, std::wstring_view bundleId, RawNotif const& r) {
    return ids::content_tag(key, bundleId, r.date, r.title, r.subtitle, r.message);
}

// One redacted field. kinds are merged into the item's redaction list.
inline std::wstring redact_field(std::string const& raw, std::wstring_view marker, size_t units, bool& hidden,
                                 bool& truncated, std::vector<std::string>& kinds) {
    std::wstring w = bridge::from_utf8(raw);
    bridge::Redacted r = bridge::redact(w, marker, units);
    secure_wipe(w);
    hidden = r.hidden;
    truncated = r.truncated;
    for (auto const& k : r.kinds) bridge::add_kind(kinds, k.c_str());
    if (r.hidden) secure_wipe(r.text);
    return std::move(r.text);
}

// Fills the text fields of an item from the raw attributes (step 4).
inline void fill_text(Item& it, RawNotif const& r, std::wstring_view marker) {
    bool trunc = false;
    it.redactions.clear();
    it.title = redact_field(r.title, marker, kTitleUnits, it.titleHidden, trunc, it.redactions);
    it.subtitle = redact_field(r.subtitle, marker, kSubtitleUnits, it.subtitleHidden, trunc, it.redactions);
    it.preview = redact_field(r.message, marker, kPreviewUnits, it.previewHidden, it.previewTruncated, it.redactions);
    // The label is not a content field: it never hides the item, it is only cleaned.
    bool labelHidden = false;
    std::vector<std::string> ignored;
    it.negativeLabel = redact_field(r.negLabel, marker, kLabelUnits, labelHidden, trunc, ignored);
}

inline std::wstring redact_app_name(std::string const& raw, std::wstring_view marker) {
    bool hidden = false, trunc = false;
    std::vector<std::string> ignored;
    return redact_field(raw, marker, kAppUnits, hidden, trunc, ignored);
}

// The normalised negative label as the iPhone sent it (for the allow-list check at dismissal).
inline std::wstring clean_label(std::string const& raw) {
    std::wstring w = bridge::from_utf8(raw);
    std::wstring n = bridge::normalize(w);
    secure_wipe(w);
    return n;
}

// ---------------------------------------------------------------- matching (3.5)
// PreExisting: the oldest stored item with the same content tag that is not bound in this
// session and was not removed by an explicit Removed event, by our dismissal or by a
// Modified event. Tombstones qualify (that is what keeps acked alerts from being re-queued).
inline Item const* find_rebind(IStore const& store, std::string_view tag, uint64_t session) {
    for (Item const* it : store.by_content(tag)) {
        if (!it || it->sessionId == session) continue;
        if (it->removed != Removed::no && it->removed != Removed::gone_at_reconnect) continue;
        return it;
    }
    return nullptr;
}

// Number of stored items (tombstones included) with the same content tag; skips forward if
// the resulting key is taken (tombstones are deleted after 7 days, so a count can repeat).
inline uint32_t next_ordinal(IStore const& store, Bytes const& key, std::string_view tag) {
    auto n = static_cast<uint32_t>(store.by_content(tag).size());
    while (store.by_key(ids::item_key(key, tag, n)) != nullptr) ++n;
    return n;
}

}  // namespace bt::engine
