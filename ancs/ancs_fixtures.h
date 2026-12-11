// ancs-bridge: phone-side fixtures for tests and the fake phone.
//
// A PhoneNotification describes one notification as it exists on the iPhone. The helpers turn
// it into the exact bytes iOS would send: Notification Source events, and Data Source responses
// that answer a decoded Control Point command (attributes in the requested order, Title /
// Subtitle / Message cut to the requested maximum at a UTF-8 boundary, missing attributes as
// length 0, MessageSize as a decimal string). All values are synthetic; nothing here reads a
// device. Spec vectors from the Apple ANCS specification are included for other packages' tests.
#pragma once
#include "ancs/ancs_codec.h"
#include <string>
#include <string_view>
#include <vector>

namespace bt::ancs::fixtures {

struct PhoneNotification {
    uint32_t uid = 0;
    uint8_t category = category::Other;
    uint8_t flags = 0;                 // EventFlags as iOS would report them (PreExisting is added per event)
    std::string bundleId;              // AppIdentifier
    std::string appName;               // DisplayName (Get App Attributes)
    std::string title, subtitle, message;
    std::string date;                  // "yyyyMMddTHHmmss"
    std::string positiveLabel, negativeLabel;
};

// ---------------------------------------------------------------- Notification Source events
inline Bytes source_event(EventId ev, PhoneNotification const& n, uint8_t extraFlags = 0, uint8_t categoryCount = 1) {
    SourceEvent e;
    e.event = ev;
    e.flags = static_cast<uint8_t>(n.flags | extraFlags);
    e.category = n.category;
    e.categoryCount = categoryCount;
    e.uid = n.uid;
    return encode_source_event(e);
}
inline Bytes added(PhoneNotification const& n, bool preExisting = false, uint8_t categoryCount = 1) {
    return source_event(EventId::Added, n, preExisting ? evflag::PreExisting : uint8_t{0}, categoryCount);
}
inline Bytes modified(PhoneNotification const& n, uint8_t categoryCount = 1) {
    return source_event(EventId::Modified, n, 0, categoryCount);
}
inline Bytes removed(PhoneNotification const& n, uint8_t categoryCount = 0) {
    return source_event(EventId::Removed, n, 0, categoryCount);
}

// ---------------------------------------------------------------- Data Source answers
// Longest prefix of s with at most maxBytes bytes that does not end inside a UTF-8 sequence.
inline std::string truncate_utf8(std::string_view s, size_t maxBytes) {
    if (s.size() <= maxBytes) return std::string(s);
    size_t cut = maxBytes;
    while (cut > 0 && (static_cast<uint8_t>(s[cut]) & 0xC0) == 0x80) --cut;
    return std::string(s.substr(0, cut));
}

// The attribute values iOS would return for a Get Notification Attributes request.
inline std::vector<AttrValue> answer(PhoneNotification const& n, std::vector<AttrRequest> const& req) {
    std::vector<AttrValue> out;
    out.reserve(req.size());
    for (auto const& r : req) {
        AttrValue v;
        v.id = static_cast<uint8_t>(r.id);
        switch (r.id) {
        case Attr::AppIdentifier: v.utf8 = n.bundleId; break;
        case Attr::Title: v.utf8 = truncate_utf8(n.title, r.maxLen); break;
        case Attr::Subtitle: v.utf8 = truncate_utf8(n.subtitle, r.maxLen); break;
        case Attr::Message: v.utf8 = truncate_utf8(n.message, r.maxLen); break;
        case Attr::MessageSize: v.utf8 = std::to_string(n.message.size()); break;
        case Attr::Date: v.utf8 = n.date; break;
        case Attr::PositiveActionLabel:
            if (n.flags & evflag::PositiveAction) v.utf8 = n.positiveLabel;
            break;
        case Attr::NegativeActionLabel:
            if (n.flags & evflag::NegativeAction) v.utf8 = n.negativeLabel;
            break;
        }
        out.push_back(std::move(v));
    }
    return out;
}

inline Bytes notification_response(PhoneNotification const& n, std::vector<AttrRequest> const& req) {
    return encode_notification_response(n.uid, answer(n, req));
}

inline Bytes app_response(std::string_view bundleId, std::string_view displayName) {
    AttrValue v;
    v.id = 0;  // DisplayName
    v.utf8 = std::string(displayName);
    return encode_app_response(bundleId, {v});
}

// Data Source fragments for a decoded Control Point command, as a fake phone would emit them
// with an ATT payload of maxFragmentBytes. Returns no fragments for a command iOS would reject
// or that produces nothing on Data Source (Perform Notification Action), and for a UID / app id
// that does not match n (iOS answers those with ATT 0xA2 and sends nothing).
inline std::vector<Bytes> respond(PhoneNotification const& n, ControlPointCommand const& c, size_t maxFragmentBytes) {
    if (c.attError != 0) return {};
    if (c.cmd == Cmd::GetNotificationAttributes && c.uid == n.uid)
        return fragment(notification_response(n, c.attrs), maxFragmentBytes);
    if (c.cmd == Cmd::GetAppAttributes && c.appId == n.bundleId)
        return fragment(app_response(n.bundleId, n.appName), maxFragmentBytes);
    return {};
}

// ---------------------------------------------------------------- canned notifications
inline PhoneNotification sample_message(uint32_t uid = 42) {
    PhoneNotification n;
    n.uid = uid;
    n.category = category::Social;
    n.flags = evflag::PositiveAction | evflag::NegativeAction;
    n.bundleId = "com.apple.MobileSMS";
    n.appName = "Messages";
    n.title = "Alex";
    n.subtitle = "";
    n.message = "NOTIF-TEST-ABC123 lunch at noon?";
    n.date = "20261210T091530";
    n.positiveLabel = "Reply";
    n.negativeLabel = "Clear";
    return n;
}
inline PhoneNotification sample_news(uint32_t uid = 7) {
    PhoneNotification n;
    n.uid = uid;
    n.category = category::News;
    n.flags = evflag::Silent | evflag::NegativeAction;
    n.bundleId = "com.example.news";
    n.appName = "Example News";
    n.title = "Headline";
    n.subtitle = "World";
    n.message = "A long story about nothing in particular.";
    n.date = "20261209T235959";
    n.negativeLabel = "Clear";
    return n;
}

// ---------------------------------------------------------------- spec vectors
// Get Notification Attributes for UID 0x2A with standard_request(NegativeAction):
// 00 2A000000 00 01 8000 02 8000 03 0002 05 07
inline Bytes spec_get_notification_attributes_uid42() {
    return {0x00, 0x2A, 0x00, 0x00, 0x00, 0x00, 0x01, 0x80, 0x00, 0x02, 0x80, 0x00, 0x03, 0x00, 0x02, 0x05, 0x07};
}
// Perform Notification Action, negative, UID 0x2A: 02 2A000000 01
inline Bytes spec_perform_negative_uid42() { return {0x02, 0x2A, 0x00, 0x00, 0x00, 0x01}; }
// Notification Source: Added, NegativeAction|PreExisting, Social, count 3, UID 0x2A
inline Bytes spec_source_added_uid42() { return {0x00, 0x14, 0x04, 0x03, 0x2A, 0x00, 0x00, 0x00}; }

}  // namespace bt::ancs::fixtures
