// ancs-bridge: identifiers.
//
//   content tag : first 16 bytes of HMAC-SHA256(key, "c2|" bundleId "|" rawDate "|"
//                 title 0x1F subtitle 0x1F message), 32 lowercase hex. Raw UTF-8 as received.
//   item key    : "k2" + 20 hex of HMAC(key, "k2|" contentTag "|" ordinal)
//   bundle tag  : 12 hex of HMAC(key, "b2|" bundleId)              (case-sensitive, exact id)
//   device tag  : 12 hex of HMAC(key, "d2|" lowercase(deviceId))   (case-insensitive)
//   handle      : "h2." b64url(payload) "." b64url(first 16 bytes of HMAC(key, "h2|" payload))
//                 payload = "2|<seq>|<tag16>|<bundleTag>|<issued unix>"
//
// key is the store's 32-byte hmac.key (must not be empty). Every function is pure apart from
// the WinRT HMAC call in bridge::hmac_sha256.
#pragma once
#include "contracts/bt_types.h"
#include <string>
#include <string_view>

namespace bt::ids {

constexpr size_t kContentTagHex = 32, kItemKeyChars = 22, kTagHex = 12, kTag16Hex = 16;
constexpr size_t kMaxHandleChars = 300;
constexpr int64_t kHandleFutureSkewSeconds = 60;   // a handle issued further ahead is malformed

struct Handle2 {
    uint64_t seq = 0;
    std::string tag16;      // first 16 hex of the item's content tag
    std::string bundleTag;  // bundle_tag() of the item's bundle id
    int64_t issued = 0;     // unix seconds
};

namespace detail {

inline bool is_lower_hex(std::string_view s, size_t n) {
    return s.size() == n && s.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}
inline std::string hmac_hex(Bytes const& key, std::string& msg, size_t bytes) {
    Bytes mac = bridge::hmac_sha256(key, msg);
    if (!msg.empty()) SecureZeroMemory(msg.data(), msg.size());
    return bridge::hex(mac.data(), bytes < mac.size() ? bytes : mac.size());
}
inline std::string handle_payload(Handle2 const& h) {
    return "2|" + std::to_string(h.seq) + "|" + h.tag16 + "|" + h.bundleTag + "|" + std::to_string(h.issued);
}
inline Bytes handle_mac(Bytes const& key, std::string_view payload) {
    Bytes m = bridge::hmac_sha256(key, "h2|" + std::string(payload));
    m.resize(16);
    return m;
}

}  // namespace detail

// [A-Za-z0-9._-]{1,155}; anything else (including non-ASCII) yields an empty string.
inline std::wstring sanitize_bundle_id(std::string_view utf8) {
    if (utf8.empty() || utf8.size() > kMaxBundleIdChars) return {};
    for (char c : utf8) {
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
                  c == '_' || c == '-';
        if (!ok) return {};
    }
    return bridge::widen_ascii(utf8);
}

// The message buffer that held raw text is zeroed after hashing.
inline std::string content_tag(Bytes const& key, std::wstring_view bundleId, std::string_view rawDate,
                               std::string_view titleUtf8, std::string_view subtitleUtf8,
                               std::string_view messageUtf8) {
    std::string bundle = bridge::utf8(bundleId);
    std::string msg;
    msg.reserve(8 + bundle.size() + rawDate.size() + titleUtf8.size() + subtitleUtf8.size() + messageUtf8.size());
    msg += "c2|";
    msg += bundle;
    msg += '|';
    msg += rawDate;
    msg += '|';
    msg += titleUtf8;
    msg += '\x1F';
    msg += subtitleUtf8;
    msg += '\x1F';
    msg += messageUtf8;
    return detail::hmac_hex(key, msg, 16);
}

inline std::string item_key(Bytes const& key, std::string_view contentTag, uint32_t ordinal) {
    std::string msg = "k2|" + std::string(contentTag) + "|" + std::to_string(ordinal);
    return "k2" + detail::hmac_hex(key, msg, 10);
}

inline std::string bundle_tag(Bytes const& key, std::wstring_view bundleId) {
    std::string msg = "b2|" + bridge::utf8(bundleId);
    return detail::hmac_hex(key, msg, 6);
}

inline std::string device_tag(Bytes const& key, std::wstring_view deviceId) {
    std::string msg = "d2|" + bridge::utf8(bridge::lower(deviceId));
    return detail::hmac_hex(key, msg, 6);
}

// ---------------------------------------------------------------- h2 handles
// Returns an empty string when the fields cannot form a valid handle (seq 0, tag16 not 16
// lowercase hex, bundleTag not 12 lowercase hex, issued negative), so that every handle this
// function issues is accepted by parse_handle2.
inline std::string make_handle2(Bytes const& key, Handle2 const& h) {
    if (h.seq == 0 || h.issued < 0 || !detail::is_lower_hex(h.tag16, kTag16Hex) ||
        !detail::is_lower_hex(h.bundleTag, kTagHex))
        return {};
    std::string p = detail::handle_payload(h);
    return "h2." + bridge::b64url(p) + "." + bridge::b64url(detail::handle_mac(key, p));
}

// Order of checks: shape and strict (canonical) base64url -> signature (constant time) ->
// payload fields -> issue time. A handle issued more than 60 s in the future is malformed;
// one older than ttlSeconds is expired (age == ttlSeconds is still valid). out is written only
// for ok and expired.
inline bridge::HandleStatus parse_handle2(Bytes const& key, std::string_view s, int64_t nowUnix, int ttlSeconds,
                                          Handle2& out) {
    using bridge::HandleStatus;
    if (s.size() < 8 || s.size() > kMaxHandleChars || s.substr(0, 3) != "h2.") return HandleStatus::malformed;
    auto rest = s.substr(3);
    auto dot = rest.find('.');
    if (dot == std::string_view::npos) return HandleStatus::malformed;
    auto p = bridge::b64url_decode(rest.substr(0, dot));
    auto m = bridge::b64url_decode(rest.substr(dot + 1));
    if (!p || !m || m->size() != 16) return HandleStatus::malformed;
    std::string payload(p->begin(), p->end());
    if (!bridge::ct_equal(detail::handle_mac(key, payload), *m)) return HandleStatus::bad_signature;
    auto parts = bridge::split(payload, '|');
    if (parts.size() != 5 || parts[0] != "2") return HandleStatus::malformed;
    uint64_t seq = 0, issued = 0;
    if (!bridge::parse_u64(parts[1], seq, UINT64_MAX) || seq == 0 ||
        !bridge::parse_u64(parts[4], issued, 0x7FFFFFFFFFFFULL))
        return HandleStatus::malformed;
    if (!detail::is_lower_hex(parts[2], kTag16Hex) || !detail::is_lower_hex(parts[3], kTagHex))
        return HandleStatus::malformed;
    auto iss = static_cast<int64_t>(issued);
    if (iss > nowUnix + kHandleFutureSkewSeconds) return HandleStatus::malformed;
    out.seq = seq;
    out.tag16 = std::string(parts[2]);
    out.bundleTag = std::string(parts[3]);
    out.issued = iss;
    if (nowUnix - iss > ttlSeconds) return HandleStatus::expired;   // out is filled for diagnostics
    return HandleStatus::ok;
}

}  // namespace bt::ids
