// ancs-bridge: ANCS codec (Apple Notification Center Service).
//
// Pure functions and one small state machine. No I/O, no Bluetooth, no logging, no allocation
// of anything but plain buffers. Every byte layout follows the Apple ANCS specification:
//
//   Notification Source (8 bytes): EventID | EventFlags | CategoryID | CategoryCount | UID (u32 LE)
//   Control Point commands       : 00 UID attrs... | 01 appId NUL attrs... | 02 UID ActionID
//                                  (Title, Subtitle, Message carry a u16 LE maximum length;
//                                   every other attribute carries none)
//   Data Source responses        : 00 UID tuples... | 01 appId NUL tuples...
//                                  tuple = id (1) | length (u16 LE) | bytes (not NUL-terminated)
//
// Data Source responses have no length header and no end marker, so the ResponseAssembler is
// told exactly what was asked and checks every byte of the reply against that request.
//
// Raw notification text passes through this file. Buffers that held it are zeroed before they
// are released (SecureZeroMemory); the caller owns the copies it takes from the results.
#pragma once
#include "contracts/bt_types.h"
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bt::ancs {

constexpr size_t kSourceEventBytes = 8;
constexpr size_t kMaxResponseBytes = 4096;          // assembler buffer cap
constexpr uint16_t kMaxUnboundedAttrBytes = 1024;   // cap for attributes requested without a length

// ---------------------------------------------------------------- helpers
namespace detail {

inline void put_u16le(Bytes& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFF));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
inline void put_u32le(Bytes& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}
inline uint16_t get_u16le(uint8_t const* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
inline uint32_t get_u32le(uint8_t const* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
// Title, Subtitle and Message are the only attributes followed by a maximum length.
inline bool attr_takes_length(uint8_t id) {
    return id == static_cast<uint8_t>(Attr::Title) || id == static_cast<uint8_t>(Attr::Subtitle) ||
           id == static_cast<uint8_t>(Attr::Message);
}
inline void wipe(Bytes& b) {
    if (!b.empty()) SecureZeroMemory(b.data(), b.size());
    b.clear();
}
inline void wipe(std::string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size());
    s.clear();
}
inline void wipe(std::vector<AttrValue>& v) {
    for (auto& a : v) wipe(a.utf8);
    v.clear();
}
inline bool valid_app_id(std::string_view appIdUtf8) {
    return !appIdUtf8.empty() && appIdUtf8.find('\0') == std::string_view::npos;
}

}  // namespace detail

// ---------------------------------------------------------------- Notification Source
// Needs at least 8 bytes (longer values are accepted; the extra bytes are ignored) and an
// EventID of 0..2. Every flag bit and every category value is passed through unchanged.
inline std::optional<SourceEvent> parse_source_event(Bytes const& v) {
    if (v.size() < kSourceEventBytes || v[0] > static_cast<uint8_t>(EventId::Removed)) return std::nullopt;
    SourceEvent e;
    e.event = static_cast<EventId>(v[0]);
    e.flags = v[1];
    e.category = v[2];
    e.categoryCount = v[3];
    e.uid = detail::get_u32le(&v[4]);
    return e;
}

// ---------------------------------------------------------------- Control Point builders
// Get Notification Attributes: 00, UID (LE), then each attribute ID; Title, Subtitle and
// Message are followed by their 2-byte LE maximum length, every other ID stands alone
// (a length after them would be read by iOS as two more attribute IDs).
inline Bytes build_get_notification_attributes(uint32_t uid, std::vector<AttrRequest> const& req) {
    Bytes b;
    b.reserve(5 + req.size() * 3);
    b.push_back(static_cast<uint8_t>(Cmd::GetNotificationAttributes));
    detail::put_u32le(b, uid);
    for (auto const& r : req) {
        auto id = static_cast<uint8_t>(r.id);
        b.push_back(id);
        if (detail::attr_takes_length(id)) detail::put_u16le(b, r.maxLen);
    }
    return b;
}

// Get App Attributes for DisplayName (the only app attribute): 01, app id, NUL, 00.
// Returns an empty buffer for an empty app id or one containing NUL (it cannot be encoded).
inline Bytes build_get_app_attributes(std::string_view appIdUtf8) {
    if (!detail::valid_app_id(appIdUtf8)) return {};
    Bytes b;
    b.reserve(appIdUtf8.size() + 3);
    b.push_back(static_cast<uint8_t>(Cmd::GetAppAttributes));
    b.insert(b.end(), appIdUtf8.begin(), appIdUtf8.end());
    b.push_back(0);
    b.push_back(0);  // AppAttributeID DisplayName
    return b;
}

// Perform Notification Action: 02, UID (LE), ActionID (00 positive, 01 negative).
inline Bytes build_perform_action(uint32_t uid, Action a) {
    Bytes b;
    b.reserve(6);
    b.push_back(static_cast<uint8_t>(Cmd::PerformNotificationAction));
    detail::put_u32le(b, uid);
    b.push_back(static_cast<uint8_t>(a));
    return b;
}

// The fetch used on every Added / Modified event and for dismissal revalidation:
// AppIdentifier, Title (128), Subtitle (128), Message (512), Date, and NegativeActionLabel
// only when the event carries the NegativeAction flag.
inline std::vector<AttrRequest> standard_request(uint8_t eventFlags) {
    std::vector<AttrRequest> r{
        {Attr::AppIdentifier, 0},
        {Attr::Title, kReqTitleBytes},
        {Attr::Subtitle, kReqSubtitleBytes},
        {Attr::Message, kReqMessageBytes},
        {Attr::Date, 0},
    };
    if (eventFlags & evflag::NegativeAction) r.push_back({Attr::NegativeActionLabel, 0});
    return r;
}

inline const char* category_name(uint8_t categoryId) {
    static const char* const names[] = {"Other",  "IncomingCall", "MissedCall", "Voicemail",
                                        "Social", "Schedule",     "Email",      "News",
                                        "HealthAndFitness", "BusinessAndFinance", "Location", "Entertainment"};
    return categoryId < sizeof(names) / sizeof(names[0]) ? names[categoryId] : "Reserved";
}

// ---------------------------------------------------------------- Data Source reassembly
// Rules:
//  * The first fragment must start with the expected command byte and, for notifications, the
//    expected UID (for apps: the expected NUL-terminated app id), else `foreign`.
//  * Every tuple's attribute ID must equal the next requested ID, else `malformed`.
//  * A tuple length above the requested maximum (above 1024 for attributes requested without
//    one, including DisplayName) is `malformed`. Bytes after the last requested tuple are
//    `malformed`. The buffer is capped at 4096 bytes (`malformed` beyond).
//  * `feed` with nothing pending returns `unsolicited` and keeps nothing.
//  * After `foreign` or `malformed` the buffer is cleared and the expectation stays pending; the
//    engine's command timeout decides what happens next.
//  * `complete`: the result is available from notification() / app(), nothing is pending.
// Foreign / malformed checks are made as soon as the bytes concerned have arrived, so a stray
// fragment is rejected without waiting for more data.
class ResponseAssembler {
public:
    enum class Status { need_more, complete, foreign, malformed, unsolicited };

    ResponseAssembler() = default;
    ResponseAssembler(ResponseAssembler const&) = delete;   // holds raw text; never duplicated
    ResponseAssembler& operator=(ResponseAssembler const&) = delete;
    ~ResponseAssembler() {
        detail::wipe(buf_);
        wipe_results();
    }

    void expect_notification(uint32_t uid, std::vector<AttrRequest> const& req) {
        detail::wipe(buf_);
        kind_ = Kind::notification;
        uid_ = uid;
        appId_.clear();
        want_.clear();
        want_.reserve(req.size());
        for (auto const& r : req) {
            auto id = static_cast<uint8_t>(r.id);
            want_.push_back({id, detail::attr_takes_length(id) ? r.maxLen : kMaxUnboundedAttrBytes});
        }
    }

    // An empty app id or one containing NUL cannot have been requested: nothing is pending then.
    void expect_app(std::string_view appIdUtf8) {
        detail::wipe(buf_);
        want_.clear();
        appId_.clear();
        uid_ = 0;
        if (!detail::valid_app_id(appIdUtf8)) {
            kind_ = Kind::none;
            return;
        }
        kind_ = Kind::app;
        appId_.assign(appIdUtf8);
        want_.push_back({0, kMaxUnboundedAttrBytes});  // DisplayName
    }

    void reset() {  // nothing pending
        detail::wipe(buf_);
        kind_ = Kind::none;
        want_.clear();
        appId_.clear();
        uid_ = 0;
    }

    bool pending() const { return kind_ != Kind::none; }

    Status feed(Bytes const& fragment) {
        if (kind_ == Kind::none) return Status::unsolicited;
        if (fragment.size() > kMaxResponseBytes - buf_.size()) {
            detail::wipe(buf_);
            return Status::malformed;
        }
        buf_.insert(buf_.end(), fragment.begin(), fragment.end());
        Status s = scan(false);
        if (s == Status::complete) {
            scan(true);  // extract into the result; clears pending and the buffer
        } else if (s == Status::foreign || s == Status::malformed) {
            detail::wipe(buf_);
        }
        return s;
    }

    NotificationAttrs const& notification() const { return notification_; }
    AppAttrs const& app() const { return app_; }

    // Zeroes and releases the text of the last completed results (does not touch what is pending).
    void wipe_results() {
        detail::wipe(notification_.values);
        notification_.uid = 0;
        detail::wipe(app_.values);
        detail::wipe(app_.appId);
    }

private:
    enum class Kind : uint8_t { none, notification, app };
    struct Want {
        uint8_t id;
        uint16_t cap;
    };

    // extract == false: validate only. extract == true: only called after a successful
    // validation; copies the tuples into the result and clears the pending state.
    Status scan(bool extract) {
        size_t const n = buf_.size();
        if (n == 0) return Status::need_more;
        size_t pos = 0;
        if (kind_ == Kind::notification) {
            if (buf_[0] != static_cast<uint8_t>(Cmd::GetNotificationAttributes)) return Status::foreign;
            for (size_t i = 0; i < 4 && 1 + i < n; ++i)
                if (buf_[1 + i] != static_cast<uint8_t>((uid_ >> (8 * i)) & 0xFF)) return Status::foreign;
            if (n < 5) return Status::need_more;
            pos = 5;
        } else {
            if (buf_[0] != static_cast<uint8_t>(Cmd::GetAppAttributes)) return Status::foreign;
            for (size_t i = 0; i <= appId_.size(); ++i) {
                if (1 + i >= n) return Status::need_more;
                auto expect = i < appId_.size() ? static_cast<uint8_t>(appId_[i]) : uint8_t{0};
                if (buf_[1 + i] != expect) return Status::foreign;
            }
            pos = appId_.size() + 2;
        }
        std::vector<AttrValue> values;
        if (extract) values.reserve(want_.size());
        for (auto const& w : want_) {
            if (pos >= n) return Status::need_more;
            if (buf_[pos] != w.id) return Status::malformed;
            if (n - pos < 3) return Status::need_more;
            uint16_t len = detail::get_u16le(&buf_[pos + 1]);
            if (len > w.cap) return Status::malformed;
            if (n - pos - 3 < len) return Status::need_more;
            if (extract) {
                AttrValue v;
                v.id = w.id;
                v.utf8.assign(reinterpret_cast<char const*>(buf_.data() + pos + 3), len);
                values.push_back(std::move(v));
            }
            pos += 3 + static_cast<size_t>(len);
        }
        if (pos != n) return Status::malformed;
        if (extract) {
            if (kind_ == Kind::notification) {
                detail::wipe(notification_.values);
                notification_.uid = uid_;
                notification_.values = std::move(values);
            } else {
                detail::wipe(app_.values);
                detail::wipe(app_.appId);
                app_.appId = appId_;
                app_.values = std::move(values);
            }
            reset();
        }
        return Status::complete;
    }

    Kind kind_ = Kind::none;
    uint32_t uid_ = 0;
    std::string appId_;
    std::vector<Want> want_;
    Bytes buf_;
    NotificationAttrs notification_;
    AppAttrs app_;
};

// ---------------------------------------------------------------- Date attribute
// iOS sends the Date attribute as "yyyyMMddTHHmmss" in the iPhone's local time, without a zone.
struct PhoneDate { int year, month, day, hour, minute, second; };

namespace detail {
inline bool leap_year(int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
inline int days_in_month(int y, int m) {
    static const int d[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return m == 2 && leap_year(y) ? 29 : d[m - 1];
}
inline bool valid_date(PhoneDate const& d) {
    return d.year >= 1601 && d.year <= 9999 && d.month >= 1 && d.month <= 12 && d.day >= 1 &&
           d.day <= days_in_month(d.year, d.month) && d.hour >= 0 && d.hour <= 23 && d.minute >= 0 &&
           d.minute <= 59 && d.second >= 0 && d.second <= 59;
}
}  // namespace detail

// Exactly 15 characters "yyyyMMddTHHmmss", ASCII digits only, calendar-checked (leap years,
// days per month, 00..23 / 00..59 / 00..59, year 1601..9999).
inline std::optional<PhoneDate> parse_phone_date(std::string_view s) {
    if (s.size() != 15 || s[8] != 'T') return std::nullopt;
    auto num = [&](size_t off, size_t len, int& out) {
        int v = 0;
        for (size_t i = 0; i < len; ++i) {
            char c = s[off + i];
            if (c < '0' || c > '9') return false;
            v = v * 10 + (c - '0');
        }
        out = v;
        return true;
    };
    PhoneDate d{};
    if (!num(0, 4, d.year) || !num(4, 2, d.month) || !num(6, 2, d.day) || !num(9, 2, d.hour) ||
        !num(11, 2, d.minute) || !num(13, 2, d.second))
        return std::nullopt;
    if (!detail::valid_date(d)) return std::nullopt;
    return d;
}

// Interprets the date in the PC's current time zone (TzSpecificLocalTimeToSystemTime with the
// active zone, including its DST rules for that year) and returns 100 ns ticks since 1601 UTC.
inline std::optional<uint64_t> phone_date_to_utc_ticks(PhoneDate const& d) {
    if (!detail::valid_date(d)) return std::nullopt;
    SYSTEMTIME local{};
    local.wYear = static_cast<WORD>(d.year);
    local.wMonth = static_cast<WORD>(d.month);
    local.wDay = static_cast<WORD>(d.day);
    local.wHour = static_cast<WORD>(d.hour);
    local.wMinute = static_cast<WORD>(d.minute);
    local.wSecond = static_cast<WORD>(d.second);
    SYSTEMTIME utc{};
    if (!TzSpecificLocalTimeToSystemTime(nullptr, &local, &utc)) return std::nullopt;
    FILETIME ft{};
    if (!SystemTimeToFileTime(&utc, &ft)) return std::nullopt;
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

// ================================================================ phone side (fixtures, fake phone)

// Inverse of parse_phone_date. Empty string for an out-of-range date.
inline std::string format_phone_date(PhoneDate const& d) {
    if (!detail::valid_date(d)) return {};
    char b[24];
    sprintf_s(b, "%04d%02d%02dT%02d%02d%02d", d.year, d.month, d.day, d.hour, d.minute, d.second);
    return b;
}

inline Bytes encode_source_event(SourceEvent const& e) {
    Bytes b;
    b.reserve(kSourceEventBytes);
    b.push_back(static_cast<uint8_t>(e.event));
    b.push_back(e.flags);
    b.push_back(e.category);
    b.push_back(e.categoryCount);
    detail::put_u32le(b, e.uid);
    return b;
}

namespace detail {
inline void put_tuples(Bytes& b, std::vector<AttrValue> const& values) {
    for (auto const& v : values) {
        size_t len = v.utf8.size() > 0xFFFF ? 0xFFFF : v.utf8.size();  // a u16 cannot say more
        b.push_back(v.id);
        put_u16le(b, static_cast<uint16_t>(len));
        b.insert(b.end(), v.utf8.begin(), v.utf8.begin() + static_cast<std::ptrdiff_t>(len));
    }
}
}  // namespace detail

// Get Notification Attributes response as iOS sends it on Data Source (before fragmentation).
inline Bytes encode_notification_response(uint32_t uid, std::vector<AttrValue> const& values) {
    Bytes b;
    b.push_back(static_cast<uint8_t>(Cmd::GetNotificationAttributes));
    detail::put_u32le(b, uid);
    detail::put_tuples(b, values);
    return b;
}

// Get App Attributes response: 01, app id, NUL, tuples.
inline Bytes encode_app_response(std::string_view appIdUtf8, std::vector<AttrValue> const& values) {
    Bytes b;
    b.push_back(static_cast<uint8_t>(Cmd::GetAppAttributes));
    b.insert(b.end(), appIdUtf8.begin(), appIdUtf8.end());
    b.push_back(0);
    detail::put_tuples(b, values);
    return b;
}

// Splits a Data Source response into notifications of at most maxFragmentBytes each (the ATT
// payload size, MTU - 3). maxFragmentBytes == 0 means "do not split". Empty input: no fragments.
inline std::vector<Bytes> fragment(Bytes const& whole, size_t maxFragmentBytes) {
    std::vector<Bytes> out;
    if (whole.empty()) return out;
    size_t step = maxFragmentBytes == 0 ? whole.size() : maxFragmentBytes;
    for (size_t i = 0; i < whole.size(); i += step) {
        size_t end = whole.size() - i < step ? whole.size() : i + step;
        out.emplace_back(whole.begin() + static_cast<std::ptrdiff_t>(i), whole.begin() + static_cast<std::ptrdiff_t>(end));
    }
    return out;
}

// Decodes a Control Point write the way the iPhone would (for the fake phone and for tests).
// attError is 0 for a well-formed command, else the ATT error iOS answers with:
// atterr::UnknownCommand for a command byte above 2, atterr::InvalidCommand for anything
// improperly formatted (truncated, unknown attribute ID, missing length, trailing bytes,
// no attribute requested, action ID above 1).
struct ControlPointCommand {
    uint8_t attError = 0;
    Cmd cmd = Cmd::GetNotificationAttributes;
    uint32_t uid = 0;                    // Get Notification Attributes, Perform Notification Action
    std::vector<AttrRequest> attrs;      // Get Notification Attributes; Get App Attributes (id only)
    std::string appId;                   // Get App Attributes
    Action action = Action::Positive;    // Perform Notification Action
};

inline ControlPointCommand parse_control_point(Bytes const& b) {
    ControlPointCommand c;
    auto fail = [&](uint8_t err) {
        ControlPointCommand e;
        e.attError = err;
        if (!b.empty() && b[0] <= 2) e.cmd = static_cast<Cmd>(b[0]);
        return e;
    };
    if (b.empty()) return fail(atterr::InvalidCommand);
    if (b[0] > static_cast<uint8_t>(Cmd::PerformNotificationAction)) return fail(atterr::UnknownCommand);
    c.cmd = static_cast<Cmd>(b[0]);
    size_t pos = 1;
    if (c.cmd == Cmd::GetNotificationAttributes) {
        if (b.size() < 6) return fail(atterr::InvalidCommand);
        c.uid = detail::get_u32le(&b[1]);
        pos = 5;
        while (pos < b.size()) {
            uint8_t id = b[pos++];
            if (id > static_cast<uint8_t>(Attr::NegativeActionLabel)) return fail(atterr::InvalidCommand);
            AttrRequest r;
            r.id = static_cast<Attr>(id);
            if (detail::attr_takes_length(id)) {
                if (b.size() - pos < 2) return fail(atterr::InvalidCommand);
                r.maxLen = detail::get_u16le(&b[pos]);
                pos += 2;
            }
            c.attrs.push_back(r);
        }
        return c;
    }
    if (c.cmd == Cmd::GetAppAttributes) {
        size_t nul = pos;
        while (nul < b.size() && b[nul] != 0) ++nul;
        if (nul >= b.size() || nul == pos || nul + 1 >= b.size()) return fail(atterr::InvalidCommand);
        c.appId.assign(reinterpret_cast<char const*>(b.data() + pos), nul - pos);
        for (pos = nul + 1; pos < b.size(); ++pos) {
            if (b[pos] != 0) return fail(atterr::InvalidCommand);  // DisplayName is the only app attribute
            c.attrs.push_back({Attr::AppIdentifier, 0});           // id 0 == AppAttributeID DisplayName
        }
        return c;
    }
    // Perform Notification Action
    if (b.size() != 6 || b[5] > static_cast<uint8_t>(Action::Negative)) return fail(atterr::InvalidCommand);
    c.uid = detail::get_u32le(&b[1]);
    c.action = static_cast<Action>(b[5]);
    return c;
}

}  // namespace bt::ancs
