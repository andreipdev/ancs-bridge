// Shared helpers for ancs-bridge: ASCII-only JSON output, UTF-8 conversion, time, base64url,
// HMAC-SHA256, text normalisation (hidden/bidi/zero-width characters), content redaction and
// confirmation tokens. Pure logic: no Bluetooth, no files, no network.
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Storage.Streams.h>

namespace bridge {

using Bytes = std::vector<uint8_t>;

constexpr uint64_t kTicksPerSecond = 10'000'000ULL;
constexpr uint64_t kUnixEpochTicks = 116444736000000000ULL;
constexpr int kConfirmTtlSeconds = 120;
constexpr wchar_t kMarkerSentinel = 0xE000;  // private-use; stripped from all input by normalize()

// ---------------------------------------------------------------- strings / JSON
inline std::wstring widen_ascii(std::string_view s) {
    std::wstring w;
    w.reserve(s.size());
    for (char c : s) w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    return w;
}

// JSON string literal. Output is pure ASCII: every non-ASCII or control unit is \u-escaped,
// so hidden characters stay visible and console code pages cannot mangle the output.
inline std::string jstr(std::wstring_view s) {
    std::string o;
    o.reserve(s.size() + 2);
    o += '"';
    for (wchar_t c : s) {
        switch (c) {
        case L'"': o += "\\\""; break;
        case L'\\': o += "\\\\"; break;
        case L'\n': o += "\\n"; break;
        case L'\r': o += "\\r"; break;
        case L'\t': o += "\\t"; break;
        default:
            if (c < 0x20 || c > 0x7E) {
                char b[8];
                sprintf_s(b, "\\u%04x", static_cast<unsigned>(c));
                o += b;
            } else {
                o += static_cast<char>(c);
            }
        }
    }
    o += '"';
    return o;
}
inline std::string jstrA(std::string_view s) { return jstr(widen_ascii(s)); }

class JObj {
public:
    JObj& raw(const char* k, std::string v) { f_.emplace_back(k, std::move(v)); return *this; }
    JObj& str(const char* k, std::wstring_view v) { return raw(k, jstr(v)); }
    JObj& strA(const char* k, std::string_view v) { return raw(k, jstrA(v)); }
    JObj& num(const char* k, long long v) { return raw(k, std::to_string(v)); }
    JObj& boolean(const char* k, bool v) { return raw(k, v ? "true" : "false"); }
    JObj& obj(const char* k, const JObj& o) { return raw(k, o.dump()); }
    JObj& null(const char* k) { return raw(k, "null"); }
    bool empty() const { return f_.empty(); }
    std::string dump() const {
        std::string o = "{";
        bool first = true;
        for (auto const& [k, v] : f_) {
            if (!first) o += ',';
            first = false;
            o += '"';
            o += k;
            o += "\":";
            o += v;
        }
        o += '}';
        return o;
    }

private:
    std::vector<std::pair<std::string, std::string>> f_;
};

inline std::string jarray(std::vector<std::string> const& rawItems) {
    std::string o = "[";
    for (size_t i = 0; i < rawItems.size(); ++i) {
        if (i) o += ',';
        o += rawItems[i];
    }
    o += ']';
    return o;
}

inline std::string utf8(std::wstring_view w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n > 0 ? n : 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

inline std::wstring from_utf8(std::string_view s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

inline std::wstring lower(std::wstring_view s) {
    if (s.empty()) return {};
    std::wstring o(s.size(), L'\0');
    int n = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(), static_cast<int>(s.size()), o.data(),
                          static_cast<int>(o.size()), nullptr, nullptr, 0);
    if (n <= 0) {
        o.assign(s);
        for (auto& c : o) c = static_cast<wchar_t>(towlower(c));
        return o;
    }
    o.resize(static_cast<size_t>(n));
    return o;
}

inline std::string hex(uint8_t const* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string o;
    o.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        o += d[p[i] >> 4];
        o += d[p[i] & 15];
    }
    return o;
}

// ---------------------------------------------------------------- time
inline uint64_t ticks_of(winrt::Windows::Foundation::DateTime t) {
    return static_cast<uint64_t>(t.time_since_epoch().count());  // 100 ns since 1601-01-01 UTC
}
inline uint64_t now_ticks() { return ticks_of(winrt::clock::now()); }
inline int64_t unix_of(uint64_t ticks) {
    return static_cast<int64_t>((ticks - kUnixEpochTicks) / kTicksPerSecond);
}
inline std::string iso_utc(uint64_t ticks) {
    FILETIME ft{static_cast<DWORD>(ticks & 0xFFFFFFFFULL), static_cast<DWORD>(ticks >> 32)};
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return "";
    char b[32];
    sprintf_s(b, "%04u-%02u-%02uT%02u:%02u:%02uZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}
inline std::string iso_unix(int64_t unixSeconds) {
    return iso_utc(static_cast<uint64_t>(unixSeconds) * kTicksPerSecond + kUnixEpochTicks);
}

// ---------------------------------------------------------------- base64url / crypto
inline std::string b64url(uint8_t const* p, size_t n) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string o;
    size_t i = 0;
    for (; i + 2 < n; i += 3) {
        uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8) | p[i + 2];
        o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63]; o += T[(v >> 6) & 63]; o += T[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = uint32_t(p[i]) << 16;
        o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63];
    } else if (n - i == 2) {
        uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8);
        o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63]; o += T[(v >> 6) & 63];
    }
    return o;
}
inline std::string b64url(Bytes const& b) { return b64url(b.data(), b.size()); }
inline std::string b64url(std::string_view s) { return b64url(reinterpret_cast<uint8_t const*>(s.data()), s.size()); }

// Strict decoder: rejects any non-canonical encoding so one handle has exactly one spelling.
inline std::optional<Bytes> b64url_decode(std::string_view s) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };
    if (s.empty() || s.size() % 4 == 1) return std::nullopt;
    Bytes out;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : s) {
        int v = val(c);
        if (v < 0) return std::nullopt;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    if (b64url(out) != s) return std::nullopt;
    return out;
}

inline Bytes hmac_sha256(Bytes const& key, std::string_view msg) {
    using namespace winrt::Windows::Security::Cryptography;
    using namespace winrt::Windows::Security::Cryptography::Core;
    auto provider = MacAlgorithmProvider::OpenAlgorithm(MacAlgorithmNames::HmacSha256());
    auto k = provider.CreateKey(CryptographicBuffer::CreateFromByteArray(winrt::array_view<uint8_t const>(key)));
    Bytes data(msg.begin(), msg.end());
    if (data.empty()) data.push_back(0);
    auto sig = CryptographicEngine::Sign(k, CryptographicBuffer::CreateFromByteArray(winrt::array_view<uint8_t const>(data)));
    winrt::com_array<uint8_t> out;
    CryptographicBuffer::CopyToByteArray(sig, out);
    return Bytes(out.begin(), out.end());
}

inline Bytes random_bytes(uint32_t n) {
    using namespace winrt::Windows::Security::Cryptography;
    winrt::com_array<uint8_t> out;
    CryptographicBuffer::CopyToByteArray(CryptographicBuffer::GenerateRandom(n), out);
    return Bytes(out.begin(), out.end());
}

inline bool ct_equal(Bytes const& a, Bytes const& b) {
    if (a.size() != b.size()) return false;
    uint8_t d = 0;
    for (size_t i = 0; i < a.size(); ++i) d |= static_cast<uint8_t>(a[i] ^ b[i]);
    return d == 0;
}

// ---------------------------------------------------------------- text normalisation
inline bool is_dig(wchar_t c) {
    return (c >= L'0' && c <= L'9') || (c >= 0xFF10 && c <= 0xFF19) || (c >= 0x0660 && c <= 0x0669) ||
           (c >= 0x06F0 && c <= 0x06F9) || (c >= 0x0966 && c <= 0x096F);
}
inline bool is_ascii_letter(wchar_t c) { return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z'); }
inline bool is_ascii_alnum(wchar_t c) { return (c >= L'0' && c <= L'9') || is_ascii_letter(c); }
inline bool is_word_char(wchar_t c) {
    return is_dig(c) || is_ascii_letter(c) || (c >= 0xC0 && c < 0x2000 && c != 0xD7 && c != 0xF7);
}

// Invisible / direction-changing characters that can hide or reorder text.
inline bool is_hidden_format(wchar_t c) {
    return c == 0x00AD || c == 0x034F || c == 0x061C || c == 0x115F || c == 0x1160 || c == 0x17B4 || c == 0x17B5 ||
           c == 0x180E || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) ||
           (c >= 0x2060 && c <= 0x206F) || c == 0x3164 || c == 0xFEFF || c == 0xFFA0 || (c >= 0xFFF0 && c <= 0xFFFB) ||
           (c >= 0xE000 && c <= 0xF8FF);
}
inline bool is_space_like(wchar_t c) {
    return c < 0x20 || (c >= 0x7F && c <= 0x9F) || c == L' ' || c == 0x00A0 || (c >= 0x2000 && c <= 0x200A) ||
           c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000 || c == 0x1680 || iswspace(c);
}

// Removes control, bidi, zero-width, private-use and Unicode tag characters (U+E0000..E007F, used
// for invisible "ASCII smuggling"), drops unpaired surrogates and collapses whitespace.
inline std::wstring normalize(std::wstring_view in) {
    std::wstring o;
    o.reserve(in.size());
    bool pendingSpace = false;
    for (size_t i = 0; i < in.size(); ++i) {
        wchar_t c = in[i];
        if (c >= 0xD800 && c <= 0xDBFF) {
            if (i + 1 < in.size() && in[i + 1] >= 0xDC00 && in[i + 1] <= 0xDFFF) {
                wchar_t lo = in[i + 1];
                ++i;
                if (c == 0xDB40) continue;  // plane 14: tag characters and variation selectors supplement
                if (c >= 0xDB80) continue;  // supplementary private-use planes 15-16
                if (pendingSpace) { o += L' '; pendingSpace = false; }
                o += c;
                o += lo;
            }
            continue;  // unpaired high surrogate
        }
        if (c >= 0xDC00 && c <= 0xDFFF) continue;  // unpaired low surrogate
        if (is_hidden_format(c)) continue;
        if (is_space_like(c)) {
            pendingSpace = !o.empty();
            continue;
        }
        if (pendingSpace) { o += L' '; pendingSpace = false; }
        o += c;
    }
    return o;
}

// ---------------------------------------------------------------- redaction
inline bool has_term(std::wstring_view text, std::wstring_view term) {
    size_t pos = 0;
    while ((pos = text.find(term, pos)) != std::wstring_view::npos) {
        bool startOk = pos == 0 || !is_word_char(text[pos - 1]) || !is_word_char(term.front());
        size_t end = pos + term.size();
        bool endOk = !is_word_char(term.back()) || end >= text.size() || !is_word_char(text[end]);
        if (startOk && endOk) return true;
        ++pos;
    }
    return false;
}

// Messages that look like verification codes, credentials or account data are hidden entirely.
inline bool looks_sensitive(std::wstring_view normalizedLower) {
    static const wchar_t* terms[] = {
        L"verification", L"verify", L"verifying", L"one-time", L"one time", L"otp", L"passcode", L"pass code",
        L"security code", L"login code", L"log-in code", L"log in code", L"sign-in code", L"sign in code",
        L"signin code", L"2fa", L"mfa", L"two-factor", L"two factor", L"2-step", L"two-step", L"auth code",
        L"authentication", L"authenticator", L"confirmation code", L"access code", L"recovery code",
        L"backup code", L"reset code", L"your code", L"code is", L"code:", L"pin is", L"pin:", L"your pin",
        L"pin code", L"password", L"do not share", L"don't share", L"don\u2019t share", L"dont share",
        L"never share", L"magic link", L"login link", L"sign-in link", L"cvv", L"cvc", L"card number",
        L"account number", L"routing number", L"social security", L"ssn"};
    for (auto t : terms)
        if (has_term(normalizedLower, t)) return true;
    return false;
}

inline bool token_is_link(std::wstring_view tokLower) {
    if (tokLower.find(L"://") != std::wstring_view::npos) return true;
    size_t b = 0;
    while (b < tokLower.size() && !is_word_char(tokLower[b])) ++b;
    auto t = tokLower.substr(b);
    if (t.rfind(L"www.", 0) == 0) return true;
    size_t slash = t.find(L'/');
    if (slash != std::wstring_view::npos && slash > 3) {
        auto host = t.substr(0, slash);
        bool dot = false;
        for (wchar_t c : host) {
            if (c == L'.') dot = true;
            else if (!(is_ascii_alnum(c) || c == L'-')) return false;
        }
        return dot && host.back() != L'.' && host.front() != L'.';
    }
    return false;
}

inline bool token_is_email(std::wstring_view tok) {
    size_t at = tok.find(L'@');
    if (at == std::wstring_view::npos || at == 0 || !is_word_char(tok[at - 1])) return false;
    size_t dot = tok.find(L'.', at);
    return dot != std::wstring_view::npos && dot > at + 1 && dot + 1 < tok.size() && is_word_char(tok[dot + 1]);
}

inline void add_kind(std::vector<std::string>& kinds, const char* k) {
    if (std::find(kinds.begin(), kinds.end(), k) == kinds.end()) kinds.emplace_back(k);
}

inline std::wstring truncate_units(std::wstring s, size_t maxUnits, bool& truncated) {
    truncated = false;
    if (s.size() <= maxUnits || maxUnits < 2) return s;
    size_t cut = maxUnits - 1;
    if (s[cut - 1] >= 0xD800 && s[cut - 1] <= 0xDBFF) --cut;
    s.resize(cut);
    s += L'\u2026';
    truncated = true;
    return s;
}

struct Redacted {
    std::wstring text;
    std::vector<std::string> kinds;
    bool hidden = false;
    bool truncated = false;
};

// marker: the synthetic-test marker; it is kept verbatim (it is user-authored and harmless).
inline Redacted redact(std::wstring_view raw, std::wstring_view marker, size_t maxUnits) {
    Redacted r;
    std::wstring s = normalize(raw);
    if (looks_sensitive(lower(s))) {
        r.hidden = true;
        r.kinds.emplace_back("sensitive_content");
        return r;
    }
    if (!marker.empty()) {
        std::wstring t;
        size_t pos = 0, hit;
        while ((hit = s.find(marker, pos)) != std::wstring::npos) {
            t.append(s, pos, hit - pos);
            t += kMarkerSentinel;
            pos = hit + marker.size();
        }
        t.append(s, pos, std::wstring::npos);
        s.swap(t);
    }
    // 1) links and e-mail addresses, token by token
    {
        std::wstring t;
        size_t i = 0;
        while (i < s.size()) {
            if (s[i] == L' ') { t += L' '; ++i; continue; }
            size_t j = s.find(L' ', i);
            if (j == std::wstring::npos) j = s.size();
            std::wstring_view tok(s.data() + i, j - i);
            if (token_is_link(lower(tok))) { t += L"[link]"; add_kind(r.kinds, "link"); }
            else if (token_is_email(tok)) { t += L"[email]"; add_kind(r.kinds, "email"); }
            else t.append(tok);
            i = j;
        }
        s.swap(t);
    }
    // 2) mixed letter+digit codes (>= 6 chars, >= 2 digits)
    {
        std::wstring t;
        size_t i = 0;
        while (i < s.size()) {
            if (!is_ascii_alnum(s[i])) { t += s[i++]; continue; }
            size_t j = i;
            int digits = 0, letters = 0;
            while (j < s.size() && is_ascii_alnum(s[j])) {
                if (is_dig(s[j])) ++digits; else ++letters;
                ++j;
            }
            if (j - i >= 6 && digits >= 2 && letters >= 1) { t += L"[code]"; add_kind(r.kinds, "code"); }
            else t.append(s, i, j - i);
            i = j;
        }
        s.swap(t);
    }
    // 3) digit runs with >= 4 digits, allowing single separators (phone numbers, OTPs, card numbers)
    {
        auto isSep = [](wchar_t c) {
            return c == L' ' || c == L'-' || c == L'.' || c == L',' || c == L'(' || c == L')' || c == 0x2010 ||
                   c == 0x2011 || c == 0x2013;
        };
        std::wstring t;
        size_t i = 0;
        while (i < s.size()) {
            bool plusStart = s[i] == L'+' && i + 1 < s.size() && is_dig(s[i + 1]);
            if (!is_dig(s[i]) && !plusStart) { t += s[i++]; continue; }
            size_t j = plusStart ? i + 1 : i, lastDigitEnd = j;
            int digits = 0;
            while (j < s.size()) {
                if (is_dig(s[j])) { ++digits; ++j; lastDigitEnd = j; }
                else if (isSep(s[j]) && j + 1 < s.size() && (is_dig(s[j + 1]) || (isSep(s[j + 1]) && j + 2 < s.size() && is_dig(s[j + 2])))) ++j;
                else break;
            }
            if (digits >= 4) { t += L"[number]"; add_kind(r.kinds, "number"); }
            else t.append(s, i, lastDigitEnd - i);
            i = lastDigitEnd;
        }
        s.swap(t);
    }
    if (!marker.empty()) {
        std::wstring t;
        for (wchar_t c : s) {
            if (c == kMarkerSentinel) t.append(marker);
            else t += c;
        }
        s.swap(t);
    }
    r.text = truncate_units(std::move(s), maxUnits, r.truncated);
    return r;
}

// ---------------------------------------------------------------- confirmation tokens and parsing helpers
inline bool parse_u64(std::string_view s, uint64_t& out, uint64_t maxValue) {
    if (s.empty() || s.size() > 20 || (s.size() > 1 && s[0] == '0')) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (maxValue - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

inline std::vector<std::string_view> split(std::string_view s, char sep) {
    std::vector<std::string_view> parts;
    size_t pos = 0;
    while (true) {
        size_t n = s.find(sep, pos);
        parts.push_back(s.substr(pos, n == std::string_view::npos ? std::string_view::npos : n - pos));
        if (n == std::string_view::npos) break;
        pos = n + 1;
    }
    return parts;
}

enum class HandleStatus { ok, malformed, bad_signature, expired };

inline std::string make_confirm(Bytes const& key, std::string_view handle, int64_t issued) {
    Bytes mac = hmac_sha256(key, "confirm|" + std::string(handle) + "|" + std::to_string(issued));
    mac.resize(12);
    return "c1." + std::to_string(issued) + "." + b64url(mac);
}

enum class ConfirmStatus { ok, malformed, bad_signature, expired };

inline ConfirmStatus check_confirm(Bytes const& key, std::string_view token, std::string_view handle, int64_t nowUnix) {
    if (token.size() < 8 || token.size() > 64 || token.substr(0, 3) != "c1.") return ConfirmStatus::malformed;
    auto rest = token.substr(3);
    auto dot = rest.find('.');
    if (dot == std::string_view::npos) return ConfirmStatus::malformed;
    uint64_t issued = 0;
    if (!parse_u64(rest.substr(0, dot), issued, 0x7FFFFFFFFFFFULL)) return ConfirmStatus::malformed;
    auto m = b64url_decode(rest.substr(dot + 1));
    if (!m || m->size() != 12) return ConfirmStatus::malformed;
    Bytes expect = hmac_sha256(key, "confirm|" + std::string(handle) + "|" + std::to_string(issued));
    expect.resize(12);
    if (!ct_equal(expect, *m)) return ConfirmStatus::bad_signature;
    auto iss = static_cast<int64_t>(issued);
    if (iss > nowUnix + 5 || nowUnix - iss > kConfirmTtlSeconds) return ConfirmStatus::expired;
    return ConfirmStatus::ok;
}

}  // namespace bridge
