// ancs-bridge: config.json reader / writer for bt::BtConfig.
//
// File: <data dir>\config.json, one line of ASCII JSON (non-ASCII is \u-escaped), written
// atomically (config.json.tmp + ReplaceFileW). Format:
//   {"version":2,"mode":"synthetic","marker":"NOTIF-TEST-0A1B2C","allowAllApps":false,
//    "allowedBundleIds":[],"blockedBundleIds":[],"dismiss":"disabled","iphoneDismissVerified":false,
//    "allowedNegativeLabels":["Clear"],"protectedBundleIds":["com.apple.MobileSMS",...],
//    "maxDismissPerHour":20,"maxDismissPerDay":100,"handleTtlSeconds":900,"retentionHours":72,
//    "maxUnacked":2000,"deviceId":"","solicitAdvert":false,"forceSessionRestart":true}
//
// Parsing uses Windows.Data.Json (as src\cli.cpp does). "version" is required; any other field
// that is absent keeps its default; an unknown field, a wrong type or an out-of-range value makes
// the whole file invalid. An invalid file is reported and never replaced.
#pragma once
#include "contracts/store_api.h"
#include "store/secure_io.h"
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <cmath>

namespace bt {

namespace config_detail {

namespace wdj = winrt::Windows::Data::Json;

constexpr const wchar_t* kConfigName = L"config.json";
constexpr int kConfigVersion = 2;
constexpr uint64_t kMaxConfigBytes = 64 * 1024;
constexpr size_t kMaxListEntries = 500;
constexpr size_t kMaxDeviceIdChars = 512;
struct Range { int lo, hi; };
struct BadValue {};
// Allowed range of each setting.
constexpr Range kHandleTtl{30, 3600}, kRetentionHours{1, 168}, kMaxUnacked{100, 5000}, kPerHour{0, 100}, kPerDay{0, 500};

inline bool valid_bundle_id(std::wstring_view s) {
    if (s.empty() || s.size() > kMaxBundleIdChars) return false;
    for (wchar_t c : s)
        if (!(bridge::is_ascii_alnum(c) || c == L'.' || c == L'_' || c == L'-')) return false;
    return true;
}
inline bool valid_marker(std::wstring_view m) {
    if (m.empty()) return true;
    if (m.size() != 17 || m.substr(0, 11) != L"NOTIF-TEST-") return false;
    for (wchar_t c : m.substr(11))
        if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F'))) return false;
    return true;
}
inline bool valid_label(std::wstring_view l) {
    return !l.empty() && l.size() <= kMaxLabelChars && bridge::normalize(l) == l;
}
inline bool valid_device_id(std::wstring_view d) {
    if (d.size() > kMaxDeviceIdChars) return false;
    for (wchar_t c : d)
        if (c < 0x20 || c > 0x7E) return false;
    return true;
}
template <class Pred>
inline bool valid_list(std::vector<std::wstring> const& v, Pred ok) {
    if (v.size() > kMaxListEntries) return false;
    for (size_t i = 0; i < v.size(); ++i) {
        if (!ok(v[i])) return false;
        for (size_t j = 0; j < i; ++j)
            if (v[j] == v[i]) return false;  // duplicates are a sign of a hand-edit gone wrong
    }
    return true;
}
inline bool in_range(int v, Range r) { return v >= r.lo && v <= r.hi; }

inline std::string list_json(std::vector<std::wstring> const& v) {
    std::vector<std::string> parts;
    parts.reserve(v.size());
    for (auto const& s : v) parts.push_back(bridge::jstr(s));
    return bridge::jarray(parts);
}

// Field name as it may appear in an error message: printable ASCII only, at most 40 characters.
inline std::string safe_field(std::wstring_view k) {
    std::string r;
    for (wchar_t c : k) {
        if (r.size() >= 40) break;
        r.push_back(c >= 0x21 && c <= 0x7E && c != L'"' && c != L'\\' ? static_cast<char>(c) : '?');
    }
    return r;
}

}  // namespace config_detail

// A fresh synthetic-test marker: "NOTIF-TEST-" + 6 upper-case hex digits (same shape as v1).
inline std::wstring make_marker() {
    Bytes r;
    try {
        r = bridge::random_bytes(3);
    } catch (...) {
        r.clear();
    }
    if (r.size() != 3) {  // fall back to the high-resolution counter; uniqueness is all that matters
        LARGE_INTEGER q{};
        QueryPerformanceCounter(&q);
        r = {static_cast<uint8_t>(q.QuadPart), static_cast<uint8_t>(q.QuadPart >> 8), static_cast<uint8_t>(q.QuadPart >> 16)};
    }
    std::string h = bridge::hex(r.data(), r.size());
    for (auto& ch : h) ch = static_cast<char>(toupper(static_cast<unsigned char>(ch)));
    return L"NOTIF-TEST-" + bridge::widen_ascii(h);
}

// Checks every value against the ranges of section 5.3. err names the first bad field.
inline bool validate_config(BtConfig const& c, std::string& err) {
    using namespace config_detail;
    auto bad = [&](const char* field) {
        err = std::string("config_invalid: ") + field;
        return false;
    };
    if (c.mode != L"synthetic" && c.mode != L"live") return bad("mode");
    if (!valid_marker(c.marker) || (c.mode == L"synthetic" && c.marker.empty())) return bad("marker");
    if (!valid_list(c.allowedBundleIds, valid_bundle_id)) return bad("allowedBundleIds");
    if (!valid_list(c.blockedBundleIds, valid_bundle_id)) return bad("blockedBundleIds");
    if (c.dismiss != L"disabled" && c.dismiss != L"synthetic-only" && c.dismiss != L"enabled") return bad("dismiss");
    if (!valid_list(c.allowedNegativeLabels, valid_label)) return bad("allowedNegativeLabels");
    if (!valid_list(c.protectedBundleIds, valid_bundle_id)) return bad("protectedBundleIds");
    if (!in_range(c.maxDismissPerHour, kPerHour)) return bad("maxDismissPerHour");
    if (!in_range(c.maxDismissPerDay, kPerDay)) return bad("maxDismissPerDay");
    if (!in_range(c.handleTtlSeconds, kHandleTtl)) return bad("handleTtlSeconds");
    if (!in_range(c.retentionHours, kRetentionHours)) return bad("retentionHours");
    if (!in_range(c.maxUnacked, kMaxUnacked)) return bad("maxUnacked");
    if (!valid_device_id(c.deviceId)) return bad("deviceId");
    err.clear();
    return true;
}

inline std::string config_to_json(BtConfig const& c) {
    using namespace config_detail;
    bridge::JObj o;
    o.num("version", kConfigVersion)
        .str("mode", c.mode)
        .str("marker", c.marker)
        .boolean("allowAllApps", c.allowAllApps)
        .raw("allowedBundleIds", list_json(c.allowedBundleIds))
        .raw("blockedBundleIds", list_json(c.blockedBundleIds))
        .str("dismiss", c.dismiss)
        .boolean("iphoneDismissVerified", c.iphoneDismissVerified)
        .raw("allowedNegativeLabels", list_json(c.allowedNegativeLabels))
        .raw("protectedBundleIds", list_json(c.protectedBundleIds))
        .num("maxDismissPerHour", c.maxDismissPerHour)
        .num("maxDismissPerDay", c.maxDismissPerDay)
        .num("handleTtlSeconds", c.handleTtlSeconds)
        .num("retentionHours", c.retentionHours)
        .num("maxUnacked", c.maxUnacked)
        .str("deviceId", c.deviceId)
        .boolean("solicitAdvert", c.solicitAdvert)
        .boolean("forceSessionRestart", c.forceSessionRestart);
    return o.dump();
}

// Parses and validates config.json content. On failure out is untouched and err says why.
inline bool parse_config(std::string_view utf8, BtConfig& out, std::string& err) {
    using namespace config_detail;
    if (utf8.size() >= 3 && static_cast<uint8_t>(utf8[0]) == 0xEF && static_cast<uint8_t>(utf8[1]) == 0xBB &&
        static_cast<uint8_t>(utf8[2]) == 0xBF)
        utf8.remove_prefix(3);
    if (utf8.empty()) { err = "config_invalid: empty"; return false; }
    if (utf8.size() > kMaxConfigBytes) { err = "config_invalid: too_large"; return false; }
    int wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (wn <= 0) { err = "config_invalid: encoding"; return false; }
    std::wstring w(static_cast<size_t>(wn), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), w.data(), wn);

    BtConfig c;
    std::string field;
    try {
        wdj::JsonObject o{nullptr};
        if (!wdj::JsonObject::TryParse(winrt::hstring(w), o) || !o) { err = "config_invalid: json"; return false; }
        auto str = [&](wdj::IJsonValue const& v) -> std::wstring {
            if (v.ValueType() != wdj::JsonValueType::String) throw config_detail::BadValue{};
            return std::wstring(std::wstring_view(v.GetString()));
        };
        auto boolean = [&](wdj::IJsonValue const& v) -> bool {
            if (v.ValueType() != wdj::JsonValueType::Boolean) throw config_detail::BadValue{};
            return v.GetBoolean();
        };
        auto integer = [&](wdj::IJsonValue const& v, Range r) -> int {
            if (v.ValueType() != wdj::JsonValueType::Number) throw config_detail::BadValue{};
            double d = v.GetNumber();
            if (!(d >= r.lo && d <= r.hi) || std::floor(d) != d) throw config_detail::BadValue{};
            return static_cast<int>(d);
        };
        auto list = [&](wdj::IJsonValue const& v) -> std::vector<std::wstring> {
            if (v.ValueType() != wdj::JsonValueType::Array) throw config_detail::BadValue{};
            std::vector<std::wstring> r;
            for (auto const& e : v.GetArray()) {
                if (r.size() >= kMaxListEntries) throw config_detail::BadValue{};
                r.push_back(str(e));
            }
            return r;
        };
        bool sawVersion = false;
        for (auto const& kv : o) {
            std::wstring k(std::wstring_view(kv.Key()));
            auto v = kv.Value();
            field = safe_field(k);
            if (k == L"version") {
                integer(v, Range{kConfigVersion, kConfigVersion});
                sawVersion = true;
            } else if (k == L"mode") c.mode = str(v);
            else if (k == L"marker") c.marker = str(v);
            else if (k == L"allowAllApps") c.allowAllApps = boolean(v);
            else if (k == L"allowedBundleIds") c.allowedBundleIds = list(v);
            else if (k == L"blockedBundleIds") c.blockedBundleIds = list(v);
            else if (k == L"dismiss") c.dismiss = str(v);
            else if (k == L"iphoneDismissVerified") c.iphoneDismissVerified = boolean(v);
            else if (k == L"allowedNegativeLabels") c.allowedNegativeLabels = list(v);
            else if (k == L"protectedBundleIds") c.protectedBundleIds = list(v);
            else if (k == L"maxDismissPerHour") c.maxDismissPerHour = integer(v, kPerHour);
            else if (k == L"maxDismissPerDay") c.maxDismissPerDay = integer(v, kPerDay);
            else if (k == L"handleTtlSeconds") c.handleTtlSeconds = integer(v, kHandleTtl);
            else if (k == L"retentionHours") c.retentionHours = integer(v, kRetentionHours);
            else if (k == L"maxUnacked") c.maxUnacked = integer(v, kMaxUnacked);
            else if (k == L"deviceId") c.deviceId = str(v);
            else if (k == L"solicitAdvert") c.solicitAdvert = boolean(v);
            else if (k == L"forceSessionRestart") c.forceSessionRestart = boolean(v);
            else {
                err = "config_invalid: unknown field " + field;
                return false;
            }
        }
        if (!sawVersion) { err = "config_invalid: version"; return false; }
    } catch (...) {
        err = "config_invalid: " + (field.empty() ? std::string("json") : field);
        return false;
    }
    if (!validate_config(c, err)) return false;
    out = std::move(c);
    return true;
}

// Missing file: defaults plus a fresh marker, written back. Invalid file: false, err set, the file
// is left as it is and out is reset to the defaults (without a marker).
inline bool load_config(std::wstring const& dir, BtConfig& out, std::string& err) {
    using namespace config_detail;
    err.clear();
    std::wstring path = sio::join_path(dir, kConfigName);
    Bytes data;
    DWORD e = 0;
    if (!sio::read_file(path, data, kMaxConfigBytes, e)) {
        if (e == ERROR_FILE_NOT_FOUND) {
            BtConfig c;
            c.marker = make_marker();
            if (!save_config(dir, c)) {
                out = BtConfig{};
                err = "config_write_failed";
                return false;
            }
            out = std::move(c);
            return true;
        }
        out = BtConfig{};
        err = e == ERROR_FILE_TOO_LARGE ? "config_invalid: too_large" : "config_unreadable";
        return false;
    }
    BtConfig c;
    if (!parse_config(std::string_view(reinterpret_cast<char const*>(data.data()), data.size()), c, err)) {
        out = BtConfig{};
        return false;
    }
    out = std::move(c);
    return true;
}

// Validates, then replaces config.json atomically. An invalid configuration is never written.
inline bool save_config(std::wstring const& dir, BtConfig const& c) {
    std::string err;
    if (!validate_config(c, err)) return false;
    std::string json = config_to_json(c) + "\n";
    DWORD e = 0;
    return sio::atomic_write_file(sio::join_path(dir, config_detail::kConfigName), json, e);
}

}  // namespace bt
