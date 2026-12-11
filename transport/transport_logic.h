// ancs-bridge: everything that does not need a Bluetooth object.
//
// Contents
//   1. Constants (ANCS UUIDs, HRESULTs, timings) and pure decision functions
//      (back-off, HRESULT classification, status mapping, candidate selection,
//      Link state transition table, publish rule, solicitation payload).
//   2. Async plumbing (lazy Task<T>, one-shot resumption with timeout and abort,
//      timed await of any WinRT async operation). Uses Win32 thread-pool and
//      Windows.Foundation only; no Bluetooth type appears here.
//   3. IBackend: the seam between the controller and the WinRT Bluetooth code.
//   4. Controller: the transport sequence described in docs/ARCHITECTURE.md, driven against an
//      IBackend. The WinRT backend lives in winrt_transport.h; tests use a fake.
//
// Nothing in this file includes a Windows.Devices.* header.
#pragma once
#include "contracts/transport_api.h"

#include <array>
#include <atomic>
#include <coroutine>
#include <deque>
#include <exception>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace bt::transport {

// =====================================================================================
// 1. Constants and pure logic
// =====================================================================================

struct Uuid128 {
    uint32_t d1;
    uint16_t d2, d3;
    uint8_t d4[8];
};
// Apple ANCS specification.
constexpr Uuid128 kAncsService{0x7905F431, 0xB5CE, 0x4E99, {0xA4, 0x0F, 0x4B, 0x1E, 0x12, 0x2D, 0x00, 0xD0}};
constexpr Uuid128 kNotificationSource{0x9FBF120D, 0x6301, 0x42D9, {0x8C, 0x58, 0x25, 0xE6, 0x99, 0xA2, 0x1D, 0xBD}};
constexpr Uuid128 kControlPoint{0x69D1D8F3, 0x45E1, 0x49A8, {0x98, 0x21, 0x9B, 0xBD, 0xFD, 0xAA, 0xD9, 0xD9}};
constexpr Uuid128 kDataSource{0x22EAC6E9, 0x24D6, 0x4BB5, {0xBE, 0x44, 0xB3, 0x6A, 0xCE, 0x7C, 0x7B, 0xFB}};
// Bluetooth SIG: Client Characteristic Configuration descriptor 0x2902 on the base UUID.
constexpr Uuid128 kCccdDescriptor{0x00002902, 0x0000, 0x1000, {0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB}};

constexpr bool uuid_equal(Uuid128 const& a, Uuid128 const& b) noexcept {
    if (a.d1 != b.d1 || a.d2 != b.d2 || a.d3 != b.d3) return false;
    for (int i = 0; i < 8; ++i)
        if (a.d4[i] != b.d4[i]) return false;
    return true;
}

// Canonical upper-case string, e.g. "7905F431-B5CE-4E99-A40F-4B1E122D00D0".
inline std::string uuid_string(Uuid128 const& u) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", u.d1, u.d2, u.d3, u.d4[0], u.d4[1],
                  u.d4[2], u.d4[3], u.d4[4], u.d4[5], u.d4[6], u.d4[7]);
    return buf;
}

// 128-bit UUID in Bluetooth over-the-air (little-endian) byte order.
inline Bytes uuid_le_bytes(Uuid128 const& u) {
    Bytes be;
    be.reserve(16);
    for (int s = 24; s >= 0; s -= 8) be.push_back(static_cast<uint8_t>(u.d1 >> s));
    be.push_back(static_cast<uint8_t>(u.d2 >> 8));
    be.push_back(static_cast<uint8_t>(u.d2));
    be.push_back(static_cast<uint8_t>(u.d3 >> 8));
    be.push_back(static_cast<uint8_t>(u.d3));
    for (uint8_t b : u.d4) be.push_back(b);
    return Bytes(be.rbegin(), be.rend());
}

// AD type 0x15: "List of 128-bit Service Solicitation UUIDs".
constexpr uint8_t kSolicitAdType = 0x15;
inline Bytes solicit_payload() { return uuid_le_bytes(kAncsService); }

// ---- HRESULTs
constexpr int32_t hr_from_win32(uint32_t e) noexcept {
    return static_cast<int32_t>((e & 0x0000FFFFu) | (7u << 16) | 0x80000000u);
}
constexpr int32_t kHrAbort = static_cast<int32_t>(0x80004004u);          // E_ABORT
constexpr int32_t kHrRoClosed = static_cast<int32_t>(0x80000013u);       // RO_E_CLOSED
constexpr int32_t kHrCancelled = hr_from_win32(1223);                    // ERROR_CANCELLED
constexpr int32_t kHrAccessDenied = static_cast<int32_t>(0x80070005u);   // E_ACCESSDENIED
constexpr int32_t kHrNotConnected = hr_from_win32(1167);                 // ERROR_DEVICE_NOT_CONNECTED
constexpr int32_t kHrDeviceNotAvailable = hr_from_win32(4319);           // ERROR_DEVICE_NOT_AVAILABLE
constexpr int32_t kHrNotFound = hr_from_win32(1168);                     // ERROR_NOT_FOUND
constexpr int32_t kHrNotSupported = hr_from_win32(50);                   // ERROR_NOT_SUPPORTED
constexpr int32_t kHrTimeout = hr_from_win32(1460);                      // ERROR_TIMEOUT (our own timeouts)
constexpr int32_t kHrAborted = hr_from_win32(995);                       // ERROR_OPERATION_ABORTED (our stop)
constexpr int32_t kHrInvalidState = hr_from_win32(5023);                 // ERROR_INVALID_STATE (CCCD not set)
constexpr int32_t kHrFail = static_cast<int32_t>(0x80004005u);           // E_FAIL
constexpr uint32_t kAttHrBase = 0x80650000u;                             // E_BLUETOOTH_ATT_* = base | ATT code

enum class HrClass : uint8_t { ok = 0, invalidated, access_denied, unreachable, att, timeout, aborted, other };

// Transport sequence step 6: E_ABORT, RO_E_CLOSED and ERROR_CANCELLED mean "GATT structure invalidated".
constexpr HrClass classify_hresult(int32_t hr) noexcept {
    if (hr >= 0) return HrClass::ok;
    uint32_t u = static_cast<uint32_t>(hr);
    if (hr == kHrAbort || hr == kHrRoClosed || hr == kHrCancelled) return HrClass::invalidated;
    if (hr == kHrAccessDenied) return HrClass::access_denied;
    if (hr == kHrNotConnected || hr == kHrDeviceNotAvailable) return HrClass::unreachable;
    if (hr == kHrTimeout) return HrClass::timeout;
    if (hr == kHrAborted) return HrClass::aborted;
    if ((u & 0xFFFF0000u) == kAttHrBase && (u & 0xFFFFu) <= 0xFFu && (u & 0xFFu) != 0) return HrClass::att;
    return HrClass::other;
}
constexpr uint8_t att_code_of(int32_t hr) noexcept {
    return classify_hresult(hr) == HrClass::att ? static_cast<uint8_t>(static_cast<uint32_t>(hr) & 0xFFu) : 0;
}
// ATT errors that mean "the bond or the iPhone permission does not allow this".
constexpr bool att_is_access(uint8_t att) noexcept {
    return att == 0x05 /*insufficient authentication*/ || att == 0x08 /*insufficient authorization*/ ||
           att == 0x0C /*insufficient encryption key size*/ || att == 0x0F /*insufficient encryption*/;
}

// Numeric mirrors of the WinRT enums (static_assert'ed against WinRT in gatt_link.h).
namespace gattstatus { constexpr int32_t Success = 0, Unreachable = 1, ProtocolError = 2, AccessDenied = 3; }
namespace openstatus {
constexpr int32_t Unspecified = 0, Success = 1, AlreadyOpened = 2, NotFound = 3, SharingViolation = 4, AccessDenied = 5;
}
namespace radiostate { constexpr int32_t Unknown = 0, On = 1, Off = 2, Disabled = 3; }

// ---- timeouts and pacing
struct Timing {
    uint32_t discoveryMs = 8000;      // service / characteristic / descriptor lookups, open, FromIdAsync
    uint32_t opMs = 5000;             // read / write / CCCD
    uint32_t settleMs = 600;          // after connect, before the first CCCD write (lets iOS finish encryption)
    uint32_t recheckMs = 30000;       // radio_off, no_device, ancs_missing, access_denied, idle re-evaluation
    uint32_t enumWaitMs = 10000;      // first device enumeration
    uint32_t stableMs = 60000;        // a session this old resets the back-off when it ends
    uint32_t stopCccdMs = 2000;       // each CCCD None write during stop (keeps stop inside the host's budget)
    uint32_t advertRestartMs = 2000;  // solicitation publisher restart after Stopped / Aborted
    uint32_t reconnectReopenMs = 150000;   // device open but not connected this long: reopen device + session
    uint32_t sessionClosedReopenMs = 15000; // GattSession reports Closed this long while not connected: reopen
    std::array<uint32_t, 5> backoff{1000, 2000, 5000, 15000, 30000};
};

// Back-off 1, 2, 5, 15, 30 s, capped at 30 s.
inline uint32_t backoff_ms(Timing const& t, uint32_t attempt) noexcept {
    return t.backoff[attempt < t.backoff.size() ? attempt : t.backoff.size() - 1];
}
class Backoff {
public:
    uint32_t next(Timing const& t) noexcept {
        uint32_t ms = backoff_ms(t, attempt_);
        if (attempt_ < 1000) ++attempt_;
        return ms;
    }
    void reset() noexcept { attempt_ = 0; }
    uint32_t attempt() const noexcept { return attempt_; }
private:
    uint32_t attempt_ = 0;
};

// ---- outcomes of backend steps
enum class Outcome : uint8_t { ok = 0, missing, access_denied, unreachable, error, aborted };
enum class Step : uint8_t {
    none = 0, radio, watcher, ancs_check, open_device, open_session, service_cached, service_uncached, service_open,
    characteristics, protection, descriptor, settle, cccd_ns_none, cccd_ds_notify, cccd_ns_notify, cccd_verify,
    write_cp, probe, stop_cccd, advert, buffer, internal
};
struct StepOutcome {
    Outcome kind = Outcome::ok;
    Step step = Step::none;
    int32_t hr = 0;
    uint8_t att = 0;
};
enum class Wake : uint8_t { completed = 0, timeout, aborted };

// HRESULT reported for a non-success GATT status (no exception), so status shows a code.
constexpr int32_t status_hr(int32_t status, uint8_t att) noexcept {
    switch (status) {
    case gattstatus::Success: return 0;
    case gattstatus::Unreachable: return kHrNotConnected;
    case gattstatus::AccessDenied: return kHrAccessDenied;
    case gattstatus::ProtocolError: return static_cast<int32_t>(kAttHrBase | att);
    default: return kHrFail;
    }
}
constexpr int32_t open_status_hr(int32_t openStatus) noexcept {
    switch (openStatus) {
    case openstatus::Success:
    case openstatus::AlreadyOpened: return 0;
    case openstatus::AccessDenied: return kHrAccessDenied;
    case openstatus::NotFound: return kHrNotFound;
    case openstatus::SharingViolation: return hr_from_win32(32);   // ERROR_SHARING_VIOLATION
    default: return kHrFail;
    }
}

// Map an exception / timeout HRESULT to a step outcome.
constexpr Outcome outcome_of_hresult(int32_t hr) noexcept {
    switch (classify_hresult(hr)) {
    case HrClass::ok: return Outcome::ok;
    case HrClass::access_denied: return Outcome::access_denied;
    case HrClass::unreachable: return Outcome::unreachable;
    case HrClass::aborted: return Outcome::aborted;
    case HrClass::att: return att_is_access(att_code_of(hr)) ? Outcome::access_denied : Outcome::error;
    default: return Outcome::error;
    }
}

// Service lookup (GetGattServicesForUuidAsync). hr != 0: the call threw or timed out.
constexpr Outcome lookup_outcome(int32_t hr, int32_t status, uint32_t count) noexcept {
    if (hr != 0) return outcome_of_hresult(hr);
    switch (status) {
    case gattstatus::Success: return count > 0 ? Outcome::ok : Outcome::missing;
    case gattstatus::AccessDenied: return Outcome::access_denied;
    case gattstatus::Unreachable: return Outcome::unreachable;
    default: return Outcome::error;
    }
}
// transport sequence step 3: Cached first, then Uncached. Only a stop skips the second attempt.
constexpr bool need_uncached(Outcome cached) noexcept { return cached != Outcome::ok && cached != Outcome::aborted; }

// GattDeviceService::OpenAsync(SharedReadAndWrite): accept Success and AlreadyOpened.
constexpr Outcome open_outcome(int32_t hr, int32_t openStatus) noexcept {
    if (hr != 0) return outcome_of_hresult(hr);
    switch (openStatus) {
    case openstatus::Success:
    case openstatus::AlreadyOpened: return Outcome::ok;
    case openstatus::AccessDenied: return Outcome::access_denied;
    case openstatus::NotFound: return Outcome::missing;
    default: return Outcome::error;   // Unspecified, SharingViolation (someone opened it exclusively)
    }
}

// CCCD write (WriteClientCharacteristicConfigurationDescriptorWithResultAsync).
constexpr Outcome cccd_write_outcome(int32_t hr, int32_t status, uint8_t att) noexcept {
    if (hr != 0) return outcome_of_hresult(hr);
    switch (status) {
    case gattstatus::Success: return Outcome::ok;
    case gattstatus::Unreachable: return Outcome::unreachable;
    case gattstatus::AccessDenied: return Outcome::access_denied;
    case gattstatus::ProtocolError: return att_is_access(att) ? Outcome::access_denied : Outcome::error;
    default: return Outcome::error;
    }
}

// CCCD value: 2 bytes little-endian; bit 0 = notifications enabled.
constexpr bool cccd_value_valid(size_t size) noexcept { return size >= 1; }
inline ProbeResult classify_cccd(Bytes const& v) noexcept {
    if (!cccd_value_valid(v.size())) return ProbeResult::failed;
    return (v[0] & 0x01) ? ProbeResult::subscribed : ProbeResult::cccd_cleared;
}

// Control Point write result.
struct WriteOutcome {
    WriteResult r = WriteResult::failed;
    uint8_t att = 0;
    int32_t hr = 0;
    bool invalidated = false;   // the GATT objects are stale: the controller rediscovers
};
constexpr WriteResult write_result_from_status(int32_t status) noexcept {
    switch (status) {
    case gattstatus::Success: return WriteResult::ok;
    case gattstatus::ProtocolError: return WriteResult::att_error;
    case gattstatus::Unreachable: return WriteResult::unreachable;
    default: return WriteResult::failed;
    }
}
constexpr WriteResult write_result_from_hresult(int32_t hr) noexcept {
    switch (classify_hresult(hr)) {
    case HrClass::ok: return WriteResult::ok;
    case HrClass::invalidated: return WriteResult::invalidated;
    case HrClass::att: return WriteResult::att_error;
    case HrClass::unreachable:
    case HrClass::aborted: return WriteResult::unreachable;
    default: return WriteResult::failed;
    }
}
inline WriteOutcome write_outcome(int32_t hr, int32_t status, uint8_t att) noexcept {
    WriteOutcome w;
    w.hr = hr;
    if (hr != 0) {
        w.r = write_result_from_hresult(hr);
        w.att = att_code_of(hr);
        w.invalidated = w.r == WriteResult::invalidated;
        return w;
    }
    w.r = write_result_from_status(status);
    w.att = w.r == WriteResult::att_error ? att : 0;
    if (w.r == WriteResult::att_error) w.hr = static_cast<int32_t>(kAttHrBase | att);
    return w;
}

// CCCD probe result.
struct ProbeOutcome {
    ProbeResult r = ProbeResult::failed;
    int32_t hr = 0;
    bool invalidated = false;
};
inline ProbeOutcome probe_outcome(int32_t hr, int32_t status, Bytes const& value) noexcept {
    ProbeOutcome p;
    p.hr = hr;
    if (hr != 0) {
        HrClass c = classify_hresult(hr);
        p.invalidated = c == HrClass::invalidated;
        p.r = (c == HrClass::unreachable || c == HrClass::aborted || c == HrClass::timeout) ? ProbeResult::unreachable
                                                                                         : ProbeResult::failed;
        return p;
    }
    if (status == gattstatus::Success) {
        p.r = classify_cccd(value);
        if (p.r == ProbeResult::failed) p.hr = kHrInvalidState;
        return p;
    }
    p.r = status == gattstatus::Unreachable ? ProbeResult::unreachable : ProbeResult::failed;
    return p;
}
// Subscription verification.
inline StepOutcome verify_outcome(int32_t hr, int32_t status, Bytes const& value) noexcept {
    StepOutcome o{Outcome::ok, Step::cccd_verify, hr, 0};
    if (hr != 0) { o.kind = outcome_of_hresult(hr); return o; }
    if (status != gattstatus::Success) {
        o.kind = status == gattstatus::Unreachable ? Outcome::unreachable
                 : status == gattstatus::AccessDenied ? Outcome::access_denied
                                                      : Outcome::error;
        return o;
    }
    if (classify_cccd(value) != ProbeResult::subscribed) { o.kind = Outcome::error; o.hr = kHrInvalidState; }
    return o;
}

// ---- radio
struct RadioOutcome { bool usable = true; int32_t hr = 0; };
// Adapter missing or without LE: not usable. Radio state Unknown is treated as usable (cannot tell).
constexpr bool radio_usable(bool adapterPresent, bool leSupported, int32_t radioState) noexcept {
    return adapterPresent && leSupported && radioState != radiostate::Off && radioState != radiostate::Disabled;
}

// ---- device selection
struct DevEntry {
    std::wstring id, name;
    bool paired = true, connected = false;
    int8_t ancs = -1;   // -1 unknown, 0 no ANCS in the cached GATT database, 1 ANCS present
};
enum class SelKind : uint8_t { none = 0, one, ambiguous };
struct Selection { SelKind kind = SelKind::none; size_t index = 0; size_t candidates = 0; };
inline Selection select_candidate(std::wstring_view configuredId, std::vector<DevEntry> const& devs) {
    Selection s;
    if (!configuredId.empty()) {
        // The configured device is used when it is still bonded, even if its cache lacks ANCS:
        // discovery then reports ancs_missing, which is the more useful state.
        for (size_t i = 0; i < devs.size(); ++i)
            if (devs[i].paired && devs[i].id == configuredId) { s.kind = SelKind::one; s.index = i; s.candidates = 1; return s; }
        return s;
    }
    for (size_t i = 0; i < devs.size(); ++i) {
        if (!devs[i].paired || devs[i].ancs != 1) continue;
        if (s.candidates == 0) s.index = i;
        ++s.candidates;
    }
    s.kind = s.candidates == 0 ? SelKind::none : s.candidates == 1 ? SelKind::one : SelKind::ambiguous;
    return s;
}

// ---- Link state transition table
enum class LinkInput : uint8_t {
    RadioOff = 0, RadioOn, NoCandidate, Ambiguous, Selected, Connected, Disconnected, Retry, AncsMissing, AccessDenied,
    Subscribed, Stop
};
constexpr size_t kLinkStates = 9, kLinkInputs = 12;
constexpr Link next_link(Link s, LinkInput in) noexcept {
    switch (in) {
    case LinkInput::Stop: return Link::stopped;
    case LinkInput::RadioOff: return Link::radio_off;
    case LinkInput::RadioOn: return s == Link::radio_off ? Link::no_device : s;
    case LinkInput::NoCandidate: return s == Link::radio_off ? s : Link::no_device;
    case LinkInput::Ambiguous: return s == Link::radio_off ? s : Link::device_ambiguous;
    case LinkInput::Selected: return s == Link::radio_off ? s : Link::waiting;
    case LinkInput::Connected: return s == Link::waiting ? Link::discovering : s;
    case LinkInput::Disconnected:
        return (s == Link::discovering || s == Link::ancs_missing || s == Link::access_denied || s == Link::subscribed)
                   ? Link::waiting : s;
    case LinkInput::Retry:
        return (s == Link::discovering || s == Link::ancs_missing || s == Link::access_denied || s == Link::subscribed)
                   ? Link::discovering : s;
    case LinkInput::AncsMissing: return s == Link::discovering ? Link::ancs_missing : s;
    case LinkInput::AccessDenied: return (s == Link::waiting || s == Link::discovering) ? Link::access_denied : s;
    case LinkInput::Subscribed: return s == Link::discovering ? Link::subscribed : s;
    }
    return s;
}
inline const char* link_name(Link s) noexcept {
    switch (s) {
    case Link::stopped: return "stopped";
    case Link::radio_off: return "radio_off";
    case Link::no_device: return "no_device";
    case Link::device_ambiguous: return "device_ambiguous";
    case Link::waiting: return "waiting";
    case Link::discovering: return "discovering";
    case Link::ancs_missing: return "ancs_missing";
    case Link::access_denied: return "access_denied";
    case Link::subscribed: return "subscribed";
    }
    return "unknown";
}

// on_link is sent on every state change. A repeated `subscribed` would mean a new ANCS session,
// so it is never re-sent without leaving the state. Other states are re-sent when the error
// code or the device changes, so status shows the latest HRESULT.
inline bool should_publish(LinkInfo const& prev, LinkInfo const& next, bool publishedBefore) noexcept {
    if (!publishedBefore) return true;
    if (prev.state != next.state) return true;
    if (next.state == Link::subscribed) return false;
    return prev.hresult != next.hresult || prev.deviceId != next.deviceId;
}

// Solicitation only when asked, only while a device is selected and not connected.
constexpr bool advert_wanted(bool configured, bool radioOk, bool deviceOpen, bool connected) noexcept {
    return configured && radioOk && deviceOpen && !connected;
}

// First 12 hex digits of a device tag as an integer, so the content-free log can carry it.
inline int64_t tag_to_int(std::string_view tag) noexcept {
    int64_t v = 0;
    size_t n = 0;
    for (char c : tag) {
        if (n == 12) break;
        int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
        if (d < 0) return 0;
        v = (v << 4) | d;
        ++n;
    }
    return v;
}

// ---- generation guard: callbacks of torn-down GATT objects carry an old generation.
class Generation {
public:
    uint64_t bump() noexcept { return ++g_; }
    uint64_t current() const noexcept { return g_.load(); }
    bool is_current(uint64_t g) const noexcept { return g == g_.load(); }
private:
    std::atomic<uint64_t> g_{0};
};

// ---- exactly-once completion of write / probe tokens
enum class TokenKind : uint8_t { write = 0, probe = 1 };
class TokenRegistry {
public:
    void add(TokenKind k, uint32_t token) {
        std::lock_guard<std::mutex> g(m_);
        ++open_[{k, token}];
    }
    bool take(TokenKind k, uint32_t token) {
        std::lock_guard<std::mutex> g(m_);
        auto it = open_.find({k, token});
        if (it == open_.end()) return false;
        if (--it->second == 0) open_.erase(it);
        return true;
    }
    std::vector<std::pair<TokenKind, uint32_t>> take_all() {
        std::lock_guard<std::mutex> g(m_);
        std::vector<std::pair<TokenKind, uint32_t>> v;
        for (auto const& [k, n] : open_)
            for (uint32_t i = 0; i < n; ++i) v.push_back(k);
        open_.clear();
        return v;
    }
    size_t outstanding() const {
        std::lock_guard<std::mutex> g(m_);
        size_t n = 0;
        for (auto const& kv : open_) n += kv.second;
        return n;
    }
private:
    mutable std::mutex m_;
    std::map<std::pair<TokenKind, uint32_t>, uint32_t> open_;
};

inline uint64_t now_ms() noexcept { return GetTickCount64(); }

// HRESULT of the exception currently being handled. Call only inside a catch block.
inline int32_t current_hr() noexcept {
    try {
        throw;
    } catch (winrt::hresult_error const& e) {
        return static_cast<int32_t>(e.code());
    } catch (std::bad_alloc const&) {
        return static_cast<int32_t>(0x8007000Eu);
    } catch (...) {
        return kHrFail;
    }
}

// =====================================================================================
// 2. Async plumbing
// =====================================================================================

constexpr uint32_t kInfinite = 0xFFFFFFFFu;

// Lazy coroutine task with symmetric transfer. Exceptions propagate to the awaiter.
template <typename T>
class [[nodiscard]] Task {
public:
    struct promise_type {
        std::optional<T> value;
        std::exception_ptr error;
        std::coroutine_handle<> continuation;
        Task get_return_object() noexcept { return Task{std::coroutine_handle<promise_type>::from_promise(*this)}; }
        std::suspend_always initial_suspend() const noexcept { return {}; }
        struct FinalAwaiter {
            bool await_ready() const noexcept { return false; }
            std::coroutine_handle<> await_suspend(std::coroutine_handle<promise_type> h) const noexcept {
                auto c = h.promise().continuation;
                if (c) return c;
                return std::noop_coroutine();
            }
            void await_resume() const noexcept {}
        };
        FinalAwaiter final_suspend() const noexcept { return {}; }
        template <typename U>
        void return_value(U&& v) { value.emplace(std::forward<U>(v)); }
        void unhandled_exception() noexcept { error = std::current_exception(); }
    };
    Task(Task&& o) noexcept : h_(std::exchange(o.h_, {})) {}
    Task(Task const&) = delete;
    Task& operator=(Task const&) = delete;
    Task& operator=(Task&&) = delete;
    ~Task() {
        if (h_) h_.destroy();
    }
    bool await_ready() const noexcept { return false; }
    std::coroutine_handle<> await_suspend(std::coroutine_handle<> c) noexcept {
        h_.promise().continuation = c;
        return h_;
    }
    T await_resume() {
        if (h_.promise().error) std::rethrow_exception(h_.promise().error);
        return std::move(*h_.promise().value);
    }
private:
    explicit Task(std::coroutine_handle<promise_type> h) noexcept : h_(h) {}
    std::coroutine_handle<promise_type> h_;
};

// Fire-and-forget root coroutine. Every root body catches everything itself.
struct Detached {
    struct promise_type {
        Detached get_return_object() const noexcept { return {}; }
        std::suspend_never initial_suspend() const noexcept { return {}; }
        std::suspend_never final_suspend() const noexcept { return {}; }
        void return_void() const noexcept {}
        void unhandled_exception() const noexcept { std::terminate(); }
    };
};

namespace detail {
inline void CALLBACK resume_cb(PTP_CALLBACK_INSTANCE, PVOID ctx) noexcept {
    std::coroutine_handle<>::from_address(ctx).resume();
}
}  // namespace detail

// Continue on a Win32 thread-pool thread (so engine-thread callers return at once).
struct ToPool {
    bool await_ready() const noexcept { return false; }
    bool await_suspend(std::coroutine_handle<> h) const noexcept {
        return TrySubmitThreadpoolCallback(&detail::resume_cb, h.address(), nullptr) != FALSE;
    }
    void await_resume() const noexcept {}
};

// Resumes a suspended coroutine exactly once: on completion, timeout or abort, whichever is
// first. The coroutine always resumes on a fresh thread-pool thread, never inside a
// Bluetooth stack callback.
class OneShot {
public:
    explicit OneShot(std::coroutine_handle<> h) noexcept : h_(h) {}
    OneShot(OneShot const&) = delete;
    OneShot& operator=(OneShot const&) = delete;
    ~OneShot() {
        if (timer_) {
            SetThreadpoolTimer(timer_, nullptr, 0, 0);
            if (timerThread_.load() != GetCurrentThreadId()) WaitForThreadpoolTimerCallbacks(timer_, TRUE);
            CloseThreadpoolTimer(timer_);
        }
    }
    // Must be called at most once, before the OneShot is shared with anything that can fire it.
    void arm(uint32_t ms) noexcept {
        if (ms == kInfinite) return;
        PTP_TIMER t = CreateThreadpoolTimer(&OneShot::on_timer, this, nullptr);
        if (!t) {
            fire(Wake::timeout);
            return;
        }
        timer_ = t;
        LONGLONG rel = -static_cast<LONGLONG>(ms) * 10000;
        FILETIME ft;
        ft.dwLowDateTime = static_cast<DWORD>(static_cast<ULONGLONG>(rel) & 0xFFFFFFFFull);
        ft.dwHighDateTime = static_cast<DWORD>(static_cast<ULONGLONG>(rel) >> 32);
        SetThreadpoolTimer(t, &ft, 0, 0);
    }
    bool fire(Wake w) noexcept {
        bool expected = false;
        if (!fired_.compare_exchange_strong(expected, true)) return false;
        why_.store(w);
        void* addr = h_.address();   // nothing below touches *this: the coroutine may destroy it
        if (!TrySubmitThreadpoolCallback(&detail::resume_cb, addr, nullptr)) std::coroutine_handle<>::from_address(addr).resume();
        return true;
    }
    Wake why() const noexcept { return why_.load(); }
private:
    static void CALLBACK on_timer(PTP_CALLBACK_INSTANCE, PVOID ctx, PTP_TIMER) noexcept {
        auto self = static_cast<OneShot*>(ctx);
        self->timerThread_.store(GetCurrentThreadId());
        self->fire(Wake::timeout);
    }
    std::coroutine_handle<> h_;
    PTP_TIMER timer_ = nullptr;
    std::atomic<bool> fired_{false};
    std::atomic<Wake> why_{Wake::completed};
    std::atomic<DWORD> timerThread_{0};
};

// Permanent abort (set once, at stop). Every timed await subscribed to it resumes at once.
class AbortSignal {
public:
    void subscribe(std::shared_ptr<OneShot> const& s) {
        bool now = false;
        {
            std::lock_guard<std::mutex> g(m_);
            if (aborted_) {
                now = true;
            } else {
                if (subs_.size() > 32)
                    subs_.erase(std::remove_if(subs_.begin(), subs_.end(), [](auto const& w) { return w.expired(); }), subs_.end());
                subs_.push_back(s);
            }
        }
        if (now) s->fire(Wake::aborted);
    }
    void abort() {
        std::vector<std::weak_ptr<OneShot>> v;
        {
            std::lock_guard<std::mutex> g(m_);
            aborted_ = true;
            v.swap(subs_);
        }
        for (auto& w : v)
            if (auto s = w.lock()) s->fire(Wake::aborted);
    }
    bool aborted() const {
        std::lock_guard<std::mutex> g(m_);
        return aborted_;
    }
private:
    mutable std::mutex m_;
    bool aborted_ = false;
    std::vector<std::weak_ptr<OneShot>> subs_;
};

// co_await sleep_for(ms, abort): resumes after ms, or at once on abort.
struct SleepAwaiter {
    uint32_t ms;
    AbortSignal* abort;
    std::shared_ptr<OneShot> st;
    bool await_ready() const noexcept { return ms == 0 || (abort && abort->aborted()); }
    void await_suspend(std::coroutine_handle<> h) {
        auto o = std::make_shared<OneShot>(h);
        st = o;
        AbortSignal* a = abort;
        o->arm(ms);
        if (a) a->subscribe(o);
    }
    Wake await_resume() const noexcept { return st ? st->why() : Wake::completed; }
};
inline SleepAwaiter sleep_for(uint32_t ms, AbortSignal* abort) { return SleepAwaiter{ms, abort, nullptr}; }

// Auto-reset wake-up for the controller loop (single waiter). A notify with no waiter is kept.
class WakeSignal {
public:
    void notify() {
        std::shared_ptr<OneShot> w;
        {
            std::lock_guard<std::mutex> g(m_);
            if (waiter_) w = std::move(waiter_);
            else pending_ = true;
        }
        if (w) w->fire(Wake::completed);
    }
    struct Awaiter {
        WakeSignal& s;
        uint32_t ms;
        AbortSignal* abort;
        std::shared_ptr<OneShot> st;
        bool await_ready() {
            if (abort && abort->aborted()) return true;
            std::lock_guard<std::mutex> g(s.m_);
            if (!s.pending_) return false;
            s.pending_ = false;
            return true;
        }
        bool await_suspend(std::coroutine_handle<> h) {
            auto o = std::make_shared<OneShot>(h);
            WakeSignal& sig = s;
            AbortSignal* a = abort;
            uint32_t t = ms;
            {
                std::lock_guard<std::mutex> g(sig.m_);
                if (sig.pending_) {
                    sig.pending_ = false;
                    return false;   // do not suspend
                }
                st = o;
                sig.waiter_ = o;
            }
            o->arm(t);
            if (a) a->subscribe(o);
            return true;
        }
        Wake await_resume() {
            if (!st) return Wake::completed;
            {
                std::lock_guard<std::mutex> g(s.m_);
                if (s.waiter_ == st) s.waiter_.reset();
            }
            return st->why();
        }
    };
    Awaiter wait(uint32_t ms, AbortSignal* abort) { return Awaiter{*this, ms, abort, nullptr}; }
private:
    std::mutex m_;
    bool pending_ = false;
    std::shared_ptr<OneShot> waiter_;
};

// Await any WinRT IAsyncOperation / IAsyncAction with a timeout and an abort signal,
// without relying on Cancel() being honoured.
template <typename Async>
struct OpAwaiter {
    Async op;
    uint32_t ms;
    AbortSignal* abort;
    std::shared_ptr<OneShot> st;
    bool await_ready() const noexcept {
        try {
            return op.Status() != winrt::Windows::Foundation::AsyncStatus::Started;
        } catch (...) {
            return true;   // GetResults reports the error
        }
    }
    void await_suspend(std::coroutine_handle<> h) {
        auto o = std::make_shared<OneShot>(h);
        st = o;   // nothing below touches *this once a source can fire
        Async local = op;
        AbortSignal* a = abort;
        o->arm(ms);
        if (a) a->subscribe(o);
        try {
            local.Completed([o](auto&&, auto&&) { o->fire(Wake::completed); });
        } catch (...) {
            o->fire(Wake::completed);
        }
    }
    Wake await_resume() const noexcept { return st ? st->why() : Wake::completed; }
};

template <typename R>
struct Timed {
    Wake why = Wake::completed;
    int32_t hr = 0;            // exception HRESULT, kHrTimeout or kHrAborted
    std::optional<R> value;
    bool ok() const noexcept { return hr == 0 && value.has_value(); }
};

// make() creates the async operation (it may throw: that is reported as hr).
template <typename R, typename Make>
Task<Timed<R>> timed_call(Make make, uint32_t ms, AbortSignal* abort) {
    Timed<R> r;
    using Op = decltype(make());
    std::optional<Op> op;
    try {
        op.emplace(make());
    } catch (...) {
        r.hr = current_hr();
    }
    if (!op) co_return r;
    r.why = co_await OpAwaiter<Op>{*op, ms, abort, nullptr};
    if (r.why == Wake::completed) {
        try {
            r.value.emplace(op->GetResults());
        } catch (...) {
            r.hr = current_hr();
        }
    } else {
        try {
            op->Cancel();
        } catch (...) {
        }
        r.hr = r.why == Wake::timeout ? kHrTimeout : kHrAborted;
    }
    co_return r;
}

// =====================================================================================
// 3. Backend seam
// =====================================================================================

enum class Cccd : uint8_t { ns = 0, ds = 1 };   // Notification Source, Data Source

constexpr uint32_t kFlagConn = 1, kFlagServices = 2, kFlagRadio = 4, kFlagDevices = 8, kFlagRestart = 16,
                   kFlagInvalidated = 32, kFlagConfig = 64;

struct IBackendEvents {
    virtual void on_backend_wake(uint32_t flags) = 0;
    virtual void on_backend_value(Cccd which, uint64_t gen, Bytes&& value) = 0;
    virtual void on_backend_log(LogEvent e, int64_t a, int64_t b, int64_t c) = 0;
protected:
    ~IBackendEvents() = default;
};

// Backend event handlers call through this gate; closing it guarantees no further calls.
class EventsGate {
public:
    explicit EventsGate(IBackendEvents* target) noexcept : t_(target) {}
    void close() {
        std::lock_guard<std::mutex> g(m_);
        t_ = nullptr;
    }
    void wake(uint32_t flags) {
        std::lock_guard<std::mutex> g(m_);
        if (t_) t_->on_backend_wake(flags);
    }
    void value(Cccd which, uint64_t gen, Bytes&& v) {
        std::lock_guard<std::mutex> g(m_);
        if (t_) t_->on_backend_value(which, gen, std::move(v));
    }
    void log(LogEvent e, int64_t a = 0, int64_t b = 0, int64_t c = 0) {
        std::lock_guard<std::mutex> g(m_);
        if (t_) t_->on_backend_log(e, a, b, c);
    }
private:
    std::mutex m_;
    IBackendEvents* t_;
};

struct LinkFacts { uint16_t mtu = 0; bool bonded = false, secure = false; };

// Everything that needs a Bluetooth object. Methods other than write_cp / probe are called
// only from the controller loop, one at a time.
struct IBackend {
    virtual ~IBackend() = default;
    virtual void bind(std::shared_ptr<EventsGate> gate) = 0;
    virtual Task<RadioOutcome> radio(AbortSignal* abort) = 0;
    virtual void start_watch() = 0;                                        // idempotent; restarts an aborted watcher
    virtual bool enumerated() = 0;
    // Cached-ANCS check of unknown (or all) devices. skipId (the device the link holds open) is never probed.
    virtual Task<bool> refresh_ancs(bool force, std::wstring skipId, AbortSignal* abort) = 0;
    virtual std::vector<DevEntry> devices() = 0;
    virtual Task<StepOutcome> open(std::wstring id, AbortSignal* abort) = 0;   // device + GattSession(MaintainConnection)
    virtual bool connected() = 0;
    virtual bool device_stale() = 0;                                       // device / session object threw (e.g. after sleep)
    virtual bool session_closed() = 0;                                     // GattSession.SessionStatus == Closed
    virtual uint64_t disconnects() = 0;                                    // Disconnected events seen (monotonic)
    virtual LinkFacts facts() = 0;
    // Service, shared open, chars, protection. uncachedFirst: re-read the database from the iPhone first.
    virtual Task<StepOutcome> discover(bool uncachedFirst, AbortSignal* abort) = 0;
    // After GattServicesChanged: true when the ANCS handles are unchanged and the held objects still work.
    virtual Task<bool> ancs_unchanged(AbortSignal* abort) = 0;
    virtual void attach(uint64_t gen) = 0;                                 // ValueChanged handlers; binds the CP to gen
    virtual Task<StepOutcome> write_cccd(Cccd which, bool notify, uint32_t ms, AbortSignal* abort) = 0;
    virtual Task<StepOutcome> verify_ns_cccd(AbortSignal* abort) = 0;
    // Fails with `unreachable`, sending nothing, unless the Control Point belongs to session generation gen.
    virtual Task<WriteOutcome> write_cp(uint64_t gen, Bytes command, AbortSignal* abort) = 0;
    virtual Task<ProbeOutcome> probe(AbortSignal* abort) = 0;
    virtual void drop_gatt() = 0;                                          // revoke handlers, release service and chars
    virtual void close_device() = 0;                                       // MaintainConnection(false), close session + device
    virtual void set_advert(bool on) = 0;
    virtual void shutdown() = 0;                                           // stop watcher, advert, radio events
};

// =====================================================================================
// 4. Controller
// =====================================================================================

using TagFn = std::function<std::string(std::wstring_view)>;

class Controller final : public IBackendEvents, public std::enable_shared_from_this<Controller> {
public:
    static constexpr size_t kMaxBuffered = 1024;   // NS/DS values that arrive before `subscribed` is published

    Controller(Post post, ILog& log, TagFn tagFn, std::unique_ptr<IBackend> backend, Timing t)
        : post_(std::move(post)), log_(log), tagFn_(std::move(tagFn)), backend_(std::move(backend)), t_(t) {}
    ~Controller() {
        if (gate_) gate_->close();
        try {
            if (backend_) backend_->shutdown();
        } catch (...) {
        }
    }
    void init() {
        gate_ = std::make_shared<EventsGate>(this);
        backend_->bind(gate_);
    }

    // ---- ITransport surface (engine thread; never blocks)
    void start(ITransportSink& sink, BtConfig const& cfg) {
        {
            std::lock_guard<std::mutex> g(m_);
            if (started_ || finished_) return;
            started_ = true;
            cfg_ = cfg;
        }
        sink_ = &sink;
        run(shared_from_this());
    }
    void reconfigure(BtConfig const& cfg) {
        {
            std::lock_guard<std::mutex> g(m_);
            cfg_ = cfg;
        }
        raise(kFlagConfig);
    }
    void restart_session() { raise(kFlagRestart); }
    void write_control_point(uint32_t token, Bytes const& command) {
        tokens_.add(TokenKind::write, token);
        // The session the engine believes in: the generation of the last `subscribed` it has
        // processed. A command built for session N never goes out on session N+1.
        uint64_t g = engineGen_;
        if (g == 0 || state() != Link::subscribed || stopping() || g != current_gen()) {
            complete_write(token, WriteOutcome{WriteResult::unreachable, 0, kHrNotConnected, false});
            return;
        }
        run_write(shared_from_this(), token, command, g);
    }
    void probe(uint32_t token) {
        tokens_.add(TokenKind::probe, token);
        if (state() != Link::subscribed || stopping()) {
            complete_probe(token, ProbeOutcome{ProbeResult::unreachable, kHrNotConnected, false});
            return;
        }
        run_probe(shared_from_this(), token, current_gen());
    }
    void list_devices(uint32_t token) {
        bool ok;
        {
            std::lock_guard<std::mutex> g(m_);
            ok = started_ && !finished_;
        }
        if (!ok) {
            deliver([self = shared_from_this(), token] {
                if (self->sink_) self->sink_->on_devices(token, {});
            });
            return;
        }
        run_list(shared_from_this(), token);
    }
    void stop(std::function<void()> done) {
        enum { now_done, later, already } what = later;
        {
            std::lock_guard<std::mutex> g(m_);
            if (finished_) {
                what = already;
            } else if (!started_) {
                finished_ = true;
                what = now_done;
            } else {
                stopping_ = true;
                if (done) dones_.push_back(std::move(done));
            }
        }
        if (what == already) {
            // Second stop after completion: no unsubscribe, no wait; just confirm.
            if (done && hostAlive_.load()) {
                try {
                    post_(std::move(done));
                } catch (...) {
                }
            }
            return;
        }
        if (what == now_done) {
            std::lock_guard<std::recursive_mutex> g(dm_);
            if (done) deliver_locked(std::move(done));
            open_ = false;
            return;
        }
        abort_.abort();
        wake_.notify();
    }
    // The host destroyed its ITransport: no further sink, log or post calls. Cleans up quietly.
    void detach() {
        {
            std::lock_guard<std::recursive_mutex> g(dm_);
            open_ = false;
            hostAlive_.store(false);
        }
        {
            std::lock_guard<std::mutex> g(m_);
            if (started_ && !finished_) stopping_ = true;
        }
        abort_.abort();
        wake_.notify();
    }

    // ---- IBackendEvents (any thread)
    void on_backend_wake(uint32_t flags) override { raise(flags); }
    void on_backend_value(Cccd which, uint64_t gen, Bytes&& value) override {
        std::lock_guard<std::recursive_mutex> g(dm_);
        if (gen != gen_) return;
        if (!live_) {
            if (buffered_.size() < kMaxBuffered) {
                buffered_.emplace_back(which, std::move(value));
            } else if (!overflowLogged_) {
                overflowLogged_ = true;
                log_locked(LogEvent::link_error, static_cast<int64_t>(Step::buffer), 0, static_cast<int64_t>(kMaxBuffered));
            }
            return;
        }
        deliver_value_locked(which, std::move(value));
    }
    void on_backend_log(LogEvent e, int64_t a, int64_t b, int64_t c) override {
        std::lock_guard<std::recursive_mutex> g(dm_);
        log_locked(e, a, b, c);
    }

    Link state() const noexcept { return static_cast<Link>(state_.load()); }

private:
    // ---------------------------------------------------------------- delivery to the engine thread
    void deliver_locked(std::function<void()> fn) {
        if (!open_) return;
        try {
            post_([self = shared_from_this(), fn = std::move(fn)] {
                if (self->hostAlive_.load()) fn();
            });
        } catch (...) {
        }
    }
    void deliver(std::function<void()> fn) {
        std::lock_guard<std::recursive_mutex> g(dm_);
        deliver_locked(std::move(fn));
    }
    void log_locked(LogEvent e, int64_t a, int64_t b, int64_t c) {
        deliver_locked([self = shared_from_this(), e, a, b, c] { self->log_.event(e, a, b, c); });
    }
    void log(LogEvent e, int64_t a = 0, int64_t b = 0, int64_t c = 0) {
        std::lock_guard<std::recursive_mutex> g(dm_);
        log_locked(e, a, b, c);
    }
    void log_step(StepOutcome const& o) {
        log(LogEvent::link_error, static_cast<int64_t>(o.step), o.hr, o.att);
    }
    void deliver_value_locked(Cccd which, Bytes&& v) {
        deliver_locked([self = shared_from_this(), which, v = std::move(v)] {
            if (!self->sink_) return;
            if (which == Cccd::ns) self->sink_->on_source(v);
            else self->sink_->on_data(v);
        });
    }
    void complete_write(uint32_t token, WriteOutcome const& w) {
        if (!tokens_.take(TokenKind::write, token)) return;
        deliver([self = shared_from_this(), token, w] {
            if (self->sink_) self->sink_->on_write_done(token, w.r, w.att, static_cast<uint32_t>(w.hr));
        });
    }
    void complete_probe(uint32_t token, ProbeOutcome const& p) {
        if (!tokens_.take(TokenKind::probe, token)) return;
        deliver([self = shared_from_this(), token, p] {
            if (self->sink_) self->sink_->on_probe_done(token, p.r, static_cast<uint32_t>(p.hr));
        });
    }

    // ---------------------------------------------------------------- shared state helpers
    bool stopping() {
        std::lock_guard<std::mutex> g(m_);
        return stopping_;
    }
    BtConfig cfg() {
        std::lock_guard<std::mutex> g(m_);
        return cfg_;
    }
    void raise(uint32_t f) {
        {
            std::lock_guard<std::mutex> g(m_);
            flags_ |= f;
        }
        wake_.notify();
    }
    uint32_t take_flags() {
        std::lock_guard<std::mutex> g(m_);
        uint32_t f = flags_;
        flags_ = 0;
        return f;
    }
    void clear_flags(uint32_t f) {
        std::lock_guard<std::mutex> g(m_);
        flags_ &= ~f;
    }
    uint64_t current_gen() {
        std::lock_guard<std::recursive_mutex> g(dm_);
        return gen_;
    }
    uint64_t new_gen() {
        std::lock_guard<std::recursive_mutex> g(dm_);
        ++gen_;
        live_ = false;
        buffered_.clear();
        overflowLogged_ = false;
        return gen_;
    }
    // transport sequence step 6: drop all GATT objects. Callbacks of the old objects are now stale.
    void drop() {
        new_gen();
        backend_->drop_gatt();
    }
    void close_dev() {
        drop();
        backend_->close_device();
        deviceOpen_ = false;
        wasConnected_ = false;
    }
    // Fresh BluetoothLEDevice + GattSession on the next pass (the backend opens the new pair
    // before releasing the old one, so MaintainConnection never lapses), and an uncached
    // discovery. Used after resume (restart_session), a dead reconnect, or repeated failures.
    void schedule_reopen() {
        uncachedNext_ = true;
        if (!deviceOpen_) return;   // the next open is fresh anyway
        reopenPending_ = true;
        Link s = state();
        if (gatt_state(s)) {
            drop();
            if (s != Link::discovering) transition(LinkInput::Retry, 0);
        }
    }
    void set_open_id(std::wstring const& id) {
        openId_ = id;
        std::lock_guard<std::mutex> g(m_);
        openIdShared_ = id;
    }
    bool gatt_state(Link s) const noexcept {
        return s == Link::discovering || s == Link::subscribed || s == Link::ancs_missing || s == Link::access_denied;
    }

    // ---------------------------------------------------------------- link state publication
    void publish(LinkInfo next) {
        std::lock_guard<std::recursive_mutex> g(dm_);
        state_.store(static_cast<uint8_t>(next.state));
        bool pub = should_publish(last_, next, publishedAny_);
        last_ = next;
        if (!pub) return;
        publishedAny_ = true;
        uint64_t sessionGen = next.state == Link::subscribed ? gen_ : 0;
        deliver_locked([self = shared_from_this(), info = next, sessionGen]() mutable {
            self->engineGen_ = sessionGen;   // engine thread
            if (!info.deviceId.empty() && self->tagFn_) info.deviceTag = self->tagFn_(info.deviceId);
            if (self->sink_) self->sink_->on_link(info);
        });
        log_locked(LogEvent::link_state, static_cast<int64_t>(next.state), static_cast<int64_t>(next.hresult), next.mtu);
        if (next.state == Link::subscribed) {
            // Values that arrived between the Notify writes and now belong to this new session:
            // deliver them after on_link(subscribed), in arrival order.
            live_ = true;
            while (!buffered_.empty()) {
                auto [which, v] = std::move(buffered_.front());
                buffered_.pop_front();
                deliver_value_locked(which, std::move(v));
            }
        }
    }
    LinkInfo make_info(Link s, int32_t hr) {
        LinkInfo i;
        i.state = s;
        i.hresult = static_cast<uint32_t>(hr);
        if (s != Link::stopped && s != Link::no_device && s != Link::device_ambiguous) i.deviceId = openId_;
        if (deviceOpen_) {
            LinkFacts f{};
            try {
                f = backend_->facts();
            } catch (...) {
            }
            i.bonded = f.bonded;
            i.secureConnections = f.secure;
            if (s == Link::subscribed) i.mtu = f.mtu;
        }
        return i;
    }
    void transition(LinkInput in, int32_t hr) {
        Link cur;
        {
            std::lock_guard<std::recursive_mutex> g(dm_);
            cur = last_.state;
        }
        publish(make_info(next_link(cur, in), hr));
    }
    void set_hr(int32_t hr) {
        Link cur;
        {
            std::lock_guard<std::recursive_mutex> g(dm_);
            cur = last_.state;
        }
        publish(make_info(cur, hr));
    }
    void set_advert(bool on) {
        try {
            backend_->set_advert(on);
        } catch (...) {
        }
    }

    // ---------------------------------------------------------------- the loop
    static Detached run(std::shared_ptr<Controller> self) {
        co_await ToPool{};
        try {
            co_await self->main_loop();
        } catch (...) {
        }
        bool ok = true;
        try {
            co_await self->finish_stop();
        } catch (...) {
            ok = false;
        }
        if (!ok) self->finish_dones();
    }

    Task<bool> main_loop() {
        while (!stopping()) {
            bool failed = false;
            int32_t hr = 0;
            try {
                co_await iteration();
            } catch (...) {
                failed = true;
                hr = current_hr();
            }
            if (failed && !stopping()) {
                log(LogEvent::link_error, static_cast<int64_t>(Step::internal), hr, 0);
                drop();
                co_await sleep_for(backoff_.next(t_), &abort_);
            }
        }
        co_return true;
    }

    Task<bool> iteration() {
        uint32_t f = take_flags();
        uint64_t now = now_ms();
        BtConfig c = cfg();

        // ---- requests and invalidations
        if (f & kFlagRestart) {
            // Engine stall recovery, or the host after resume from sleep (the contract cannot tell
            // them apart). Device and session objects may be stale after sleep, so always start
            // from a fresh device + session and an uncached discovery.
            Link s = state();
            log(LogEvent::session_restart, 1, static_cast<int64_t>(s), 0);
            if (s == Link::subscribed && now - subscribedAt_ < t_.stableMs) backoffPending_ = true;
            if (s == Link::ancs_missing || s == Link::access_denied) retryAt_ = 0;
            schedule_reopen();
        }
        if ((f & (kFlagServices | kFlagInvalidated)) && state() == Link::subscribed) {
            bool rebuild = true;
            if (!(f & kFlagInvalidated)) {
                // Any GATT database change raises this, also for unrelated Apple services:
                // keep the session when the ANCS handles are unchanged and our objects still work.
                bool same = false;
                try {
                    same = co_await backend_->ancs_unchanged(&abort_);
                } catch (...) {
                    same = false;
                }
                if (stopping()) co_return false;
                rebuild = !same;
                if (same) log(LogEvent::services_changed, 3, static_cast<int64_t>(current_gen()), 0);
            }
            if (rebuild) {
                log(LogEvent::services_changed, (f & kFlagInvalidated) ? 2 : 1, static_cast<int64_t>(current_gen()), 0);
                if (now - subscribedAt_ >= t_.stableMs) backoff_.reset();
                drop();
                transition(LinkInput::Retry, 0);
                backoffPending_ = true;
                uncachedNext_ = true;
            }
        }
        if ((f & kFlagServices) && state() == Link::ancs_missing) retryAt_ = 0;

        // ---- step 7: radio
        RadioOutcome ro = co_await backend_->radio(&abort_);
        if (stopping()) co_return false;
        if (!ro.usable) {
            if (gatt_state(state())) drop();
            set_advert(false);
            transition(LinkInput::RadioOff, ro.hr);
            co_await wake_.wait(t_.recheckMs, &abort_);
            co_return true;
        }
        if (state() == Link::radio_off) transition(LinkInput::RadioOn, 0);

        // ---- step 1: bonded LE devices with ANCS in their cached GATT database
        backend_->start_watch();
        if (!backend_->enumerated() && !enumWaited_) {
            if (enumDeadline_ == 0) enumDeadline_ = now + t_.enumWaitMs;
            if (now < enumDeadline_) {
                co_await wake_.wait(static_cast<uint32_t>(std::min<uint64_t>(enumDeadline_ - now, 250)), &abort_);
                co_return true;
            }
        }
        enumWaited_ = true;
        co_await backend_->refresh_ancs(forceRefresh_, deviceOpen_ ? openId_ : std::wstring(), &abort_);
        forceRefresh_ = false;
        if (stopping()) co_return false;
        std::vector<DevEntry> devs = backend_->devices();
        Selection sel = select_candidate(c.deviceId, devs);
        if (sel.kind != SelKind::one) {
            if (deviceOpen_ || !openId_.empty()) {
                close_dev();
                set_open_id(std::wstring());
            }
            set_advert(false);
            if (sel.kind == SelKind::ambiguous) {
                if (sel.candidates != lastAmbiguous_) {
                    log(LogEvent::device_ambiguous, static_cast<int64_t>(sel.candidates), 0, 0);
                    lastAmbiguous_ = sel.candidates;
                }
                transition(LinkInput::Ambiguous, 0);
            } else {
                lastAmbiguous_ = 0;
                transition(LinkInput::NoCandidate, 0);
            }
            forceRefresh_ = true;   // a device whose cache now has ANCS becomes a candidate
            co_await wake_.wait(t_.recheckMs, &abort_);
            co_return true;
        }
        lastAmbiguous_ = 0;

        // ---- step 2: open the device and a GattSession with MaintainConnection
        std::wstring id = devs[sel.index].id;
        bool changed = id != openId_;
        if (!deviceOpen_ || changed || reopenPending_) {
            // Same device: keep the old objects until the backend has the new pair (no lapse).
            if (changed && (deviceOpen_ || !openId_.empty())) close_dev();
            reopenPending_ = false;
            set_open_id(id);
            if (changed || state() == Link::access_denied || !gatt_state(state())) transition(LinkInput::Selected, 0);
            if (changed) {
                deliver([self = shared_from_this(), id, n = sel.candidates] {
                    std::string tag = self->tagFn_ ? self->tagFn_(id) : std::string();
                    self->log_.event(LogEvent::device_selected, tag_to_int(tag), static_cast<int64_t>(n), 0);
                });
            }
            StepOutcome o = co_await backend_->open(id, &abort_);
            if (stopping()) co_return false;
            if (o.kind != Outcome::ok) {
                log_step(o);
                try {
                    backend_->close_device();
                } catch (...) {
                }
                deviceOpen_ = false;
                if (o.kind == Outcome::access_denied) transition(LinkInput::AccessDenied, o.hr);
                else set_hr(o.hr);
                co_await sleep_for(backoff_.next(t_), &abort_);
                co_return true;
            }
            deviceOpen_ = true;
            wasConnected_ = false;
            disconnectedSince_ = closedSince_ = 0;
            if (state() == Link::access_denied) transition(LinkInput::Selected, 0);
        } else {
            // Device still open, but the state left the device path (radio came back,
            // or a transient no_device): re-enter at `waiting`.
            Link s0 = state();
            if (s0 == Link::stopped || s0 == Link::no_device || s0 == Link::device_ambiguous) transition(LinkInput::Selected, 0);
        }

        // ---- step 2 (cont.): state `waiting` until ConnectionStatus is Connected; step 5
        bool conn = backend_->connected();
        if (backend_->device_stale()) {
            log(LogEvent::link_error, static_cast<int64_t>(Step::open_device), kHrRoClosed, 1);
            if (gatt_state(state())) transition(LinkInput::Disconnected, 0);
            close_dev();
            co_await sleep_for(backoff_.next(t_), &abort_);
            co_return true;   // reopen on the next pass
        }
        set_advert(advert_wanted(c.solicitAdvert, true, deviceOpen_, conn));
        if (!conn) {
            if (gatt_state(state())) {
                drop();
                backoff_.reset();
                backoffPending_ = false;
                transition(LinkInput::Disconnected, 0);
            }
            wasConnected_ = false;
            // Stuck-in-waiting guard (e.g. after sleep or radio off/on the old session may never
            // reconnect): reopen the device and session after a long disconnect, or sooner when
            // the GattSession itself reports Closed.
            uint64_t n = now_ms();
            if (disconnectedSince_ == 0) disconnectedSince_ = n;
            if (backend_->session_closed()) {
                if (closedSince_ == 0) closedSince_ = n;
            } else {
                closedSince_ = 0;
            }
            bool longGone = n - disconnectedSince_ >= t_.reconnectReopenMs;
            bool closedLong = closedSince_ != 0 && n - closedSince_ >= t_.sessionClosedReopenMs;
            if (deviceOpen_ && (longGone || closedLong)) {
                log(LogEvent::session_restart, closedLong ? 3 : 2, static_cast<int64_t>(state()), 0);
                schedule_reopen();
                disconnectedSince_ = closedSince_ = 0;
                co_return true;
            }
            uint64_t wait = t_.recheckMs;
            wait = std::min<uint64_t>(wait, disconnectedSince_ + t_.reconnectReopenMs - n);
            if (closedSince_ != 0) wait = std::min<uint64_t>(wait, closedSince_ + t_.sessionClosedReopenMs - n);
            co_await wake_.wait(static_cast<uint32_t>(std::max<uint64_t>(wait, 1)), &abort_);
            co_return true;
        }
        disconnectedSince_ = closedSince_ = 0;
        if (!wasConnected_) {
            wasConnected_ = true;
            connectedAt_ = now_ms();
        }

        Link s = state();
        if (s == Link::subscribed) {
            if (backend_->disconnects() != subscribedDisc_) {
                // Disconnected and already reconnected before we looked: the ANCS session ended
                // with the link, so start a new one.
                drop();
                backoff_.reset();
                transition(LinkInput::Disconnected, 0);
                wasConnected_ = false;
                co_return true;
            }
            co_await wake_.wait(t_.recheckMs, &abort_);
            co_return true;
        }
        if (s == Link::ancs_missing || s == Link::access_denied) {
            uint64_t n = now_ms();
            if (n < retryAt_) {
                co_await wake_.wait(static_cast<uint32_t>(std::min<uint64_t>(retryAt_ - n, t_.recheckMs)), &abort_);
                co_return true;
            }
            transition(LinkInput::Retry, 0);
        } else if (s == Link::waiting) {
            transition(LinkInput::Connected, 0);
        }
        if (backoffPending_) {
            backoffPending_ = false;
            co_await sleep_for(backoff_.next(t_), &abort_);
            co_return true;   // re-evaluate radio, device and connection after the pause
        }

        // ---- steps 3 and 4
        StepOutcome r = co_await subscribe_once(c.forceSessionRestart);
        if (stopping()) co_return false;
        if (r.kind != Outcome::ok && r.kind != Outcome::aborted) uncachedNext_ = true;   // the cache may be stale
        switch (r.kind) {
        case Outcome::ok:
            failStreak_ = 0;
            uncachedNext_ = false;
            subscribedAt_ = now_ms();
            transition(LinkInput::Subscribed, 0);
            break;
        case Outcome::missing:
            log_step(r);
            drop();
            transition(LinkInput::AncsMissing, r.hr);
            retryAt_ = now_ms() + t_.recheckMs;
            break;
        case Outcome::access_denied:
            log_step(r);
            drop();
            transition(LinkInput::AccessDenied, r.hr);
            retryAt_ = now_ms() + t_.recheckMs;
            break;
        case Outcome::aborted:
            drop();
            co_return false;
        default:
            log_step(r);
            drop();
            set_hr(r.hr != 0 ? r.hr : kHrFail);
            backoffPending_ = true;
            // Stale device or session (e.g. after sleep): an invalidation HRESULT, or a second
            // failure in a row, also reopens the device and the GattSession.
            if (classify_hresult(r.hr) == HrClass::invalidated || ++failStreak_ >= 2) {
                failStreak_ = 0;
                schedule_reopen();
            }
            break;
        }
        co_return true;
    }

    // transport sequence steps 3 and 4, in this exact order.
    Task<StepOutcome> subscribe_once(bool forceSessionRestart) {
        uint64_t gen = new_gen();
        subscribedDisc_ = backend_->disconnects();
        StepOutcome d = co_await backend_->discover(uncachedNext_, &abort_);
        if (d.kind != Outcome::ok) co_return d;
        uint64_t elapsed = now_ms() - connectedAt_;
        if (elapsed < t_.settleMs) co_await sleep_for(static_cast<uint32_t>(t_.settleMs - elapsed), &abort_);
        if (stopping()) co_return StepOutcome{Outcome::aborted, Step::settle, kHrAborted, 0};
        if (forceSessionRestart) {
            StepOutcome r = co_await backend_->write_cccd(Cccd::ns, false, t_.opMs, &abort_);
            if (r.kind != Outcome::ok) co_return r;
        }
        backend_->attach(gen);
        StepOutcome r1 = co_await backend_->write_cccd(Cccd::ds, true, t_.opMs, &abort_);
        if (r1.kind != Outcome::ok) co_return r1;
        StepOutcome r2 = co_await backend_->write_cccd(Cccd::ns, true, t_.opMs, &abort_);
        if (r2.kind != Outcome::ok) co_return r2;
        // A database change reported before this point is covered by the verification read:
        // if it succeeds, the objects we hold are valid. Later changes trigger a rebuild.
        clear_flags(kFlagServices);
        StepOutcome v = co_await backend_->verify_ns_cccd(&abort_);
        co_return v;
    }

    // transport sequence step 8.
    Task<bool> finish_stop() {
        set_advert(false);
        if (deviceOpen_) {
            StepOutcome a = co_await backend_->write_cccd(Cccd::ns, false, t_.stopCccdMs, nullptr);
            if (a.kind != Outcome::ok && a.kind != Outcome::unreachable) log(LogEvent::link_error, static_cast<int64_t>(Step::stop_cccd), a.hr, 0);
            StepOutcome b = co_await backend_->write_cccd(Cccd::ds, false, t_.stopCccdMs, nullptr);
            if (b.kind != Outcome::ok && b.kind != Outcome::unreachable) log(LogEvent::link_error, static_cast<int64_t>(Step::stop_cccd), b.hr, 1);
        }
        drop();
        try {
            backend_->close_device();
        } catch (...) {
        }
        deviceOpen_ = false;
        try {
            backend_->shutdown();
        } catch (...) {
        }
        transition(LinkInput::Stop, 0);
        finish_dones();
        co_return true;
    }
    void finish_dones() {
        // Exactly one completion per token, also for operations still in flight at stop.
        for (auto const& [kind, token] : tokens_.take_all()) {
            if (kind == TokenKind::write) {
                deliver([self = shared_from_this(), token = token] {
                    if (self->sink_) self->sink_->on_write_done(token, WriteResult::unreachable, 0, static_cast<uint32_t>(kHrAborted));
                });
            } else {
                deliver([self = shared_from_this(), token = token] {
                    if (self->sink_) self->sink_->on_probe_done(token, ProbeResult::unreachable, static_cast<uint32_t>(kHrAborted));
                });
            }
        }
        std::vector<std::function<void()>> dones;
        {
            std::lock_guard<std::mutex> g(m_);
            finished_ = true;
            stopping_ = true;
            dones.swap(dones_);
        }
        std::lock_guard<std::recursive_mutex> g(dm_);
        for (auto& d : dones) deliver_locked(std::move(d));
        open_ = false;
    }

    // ---------------------------------------------------------------- concurrent operations
    static Detached run_write(std::shared_ptr<Controller> self, uint32_t token, Bytes command, uint64_t gen) {
        co_await ToPool{};
        WriteOutcome w;
        bool threw = false;
        int32_t hr = 0;
        try {
            if (gen != self->current_gen()) w = WriteOutcome{WriteResult::unreachable, 0, kHrNotConnected, false};
            else w = co_await self->backend_->write_cp(gen, std::move(command), &self->abort_);
        } catch (...) {
            threw = true;
            hr = current_hr();
        }
        if (threw) w = write_outcome(hr, gattstatus::Success, 0);
        if (w.invalidated && gen == self->current_gen()) self->raise(kFlagInvalidated);
        if (w.r != WriteResult::ok && w.r != WriteResult::att_error)
            self->log(LogEvent::link_error, static_cast<int64_t>(Step::write_cp), w.hr, static_cast<int64_t>(w.r));
        self->complete_write(token, w);
    }
    static Detached run_probe(std::shared_ptr<Controller> self, uint32_t token, uint64_t gen) {
        co_await ToPool{};
        ProbeOutcome p;
        bool threw = false;
        int32_t hr = 0;
        try {
            p = co_await self->backend_->probe(&self->abort_);
        } catch (...) {
            threw = true;
            hr = current_hr();
        }
        if (threw) p = probe_outcome(hr, gattstatus::Success, {});
        if (p.invalidated && gen == self->current_gen()) self->raise(kFlagInvalidated);
        self->complete_probe(token, p);
    }
    static Detached run_list(std::shared_ptr<Controller> self, uint32_t token) {
        co_await ToPool{};
        std::vector<DevEntry> devs;
        bool threw = false;
        int32_t hr = 0;
        try {
            self->backend_->start_watch();
            uint64_t deadline = now_ms() + self->t_.enumWaitMs;
            while (!self->backend_->enumerated() && now_ms() < deadline && !self->abort_.aborted())
                co_await sleep_for(50, &self->abort_);
            std::wstring openId;
            {
                std::lock_guard<std::mutex> g(self->m_);
                openId = self->openIdShared_;
            }
            co_await self->backend_->refresh_ancs(true, openId, &self->abort_);
            devs = self->backend_->devices();
            // The device the link holds is not probed (that could disturb the live session):
            // its ANCS flag comes from the link state.
            Link ls = self->state();
            for (auto& d : devs)
                if (!openId.empty() && d.id == openId) {
                    if (ls == Link::subscribed) d.ancs = 1;
                    else if (ls == Link::ancs_missing) d.ancs = 0;
                }
        } catch (...) {
            threw = true;
            hr = current_hr();
        }
        if (threw) self->log(LogEvent::link_error, static_cast<int64_t>(Step::watcher), hr, 0);
        self->deliver([self, token, devs = std::move(devs)] {
            std::vector<DeviceDesc> out;
            out.reserve(devs.size());
            for (auto const& d : devs) {
                DeviceDesc dd;
                dd.id = d.id;
                dd.name = d.name;
                dd.paired = d.paired;
                dd.connected = d.connected;
                dd.hasAncs = d.ancs == 1;
                dd.tag = self->tagFn_ ? self->tagFn_(d.id) : std::string();
                out.push_back(std::move(dd));
            }
            if (self->sink_) self->sink_->on_devices(token, out);
        });
    }

    // ---------------------------------------------------------------- members
    Post post_;
    ILog& log_;
    TagFn tagFn_;
    std::unique_ptr<IBackend> backend_;
    Timing t_;
    std::shared_ptr<EventsGate> gate_;
    ITransportSink* sink_ = nullptr;   // engine thread
    uint64_t engineGen_ = 0;           // engine thread: generation of the last `subscribed` delivered
    std::atomic<bool> hostAlive_{true};

    std::mutex m_;                     // cfg_, flags_, lifecycle
    BtConfig cfg_;
    uint32_t flags_ = 0;
    bool started_ = false, stopping_ = false, finished_ = false;
    std::vector<std::function<void()>> dones_;
    std::wstring openIdShared_;        // copy of openId_ for list_devices

    std::recursive_mutex dm_;          // delivery order, generation, buffered values, last published state
    bool open_ = true;
    uint64_t gen_ = 0;
    bool live_ = false, overflowLogged_ = false, publishedAny_ = false;
    std::deque<std::pair<Cccd, Bytes>> buffered_;
    LinkInfo last_;
    std::atomic<uint8_t> state_{static_cast<uint8_t>(Link::stopped)};

    WakeSignal wake_;
    AbortSignal abort_;
    TokenRegistry tokens_;

    // loop-private (one coroutine)
    Backoff backoff_;
    std::wstring openId_;
    bool deviceOpen_ = false, wasConnected_ = false, backoffPending_ = false, forceRefresh_ = false, enumWaited_ = false;
    uint64_t connectedAt_ = 0, subscribedAt_ = 0, retryAt_ = 0, enumDeadline_ = 0;
    size_t lastAmbiguous_ = 0;
    uint32_t failStreak_ = 0;
    bool reopenPending_ = false, uncachedNext_ = false;
    uint64_t disconnectedSince_ = 0, closedSince_ = 0, subscribedDisc_ = 0;
};

// Owns the controller on behalf of the host. Destroying it detaches the controller.
class TransportHandle final : public ITransport {
public:
    explicit TransportHandle(std::shared_ptr<Controller> c) noexcept : c_(std::move(c)) {}
    ~TransportHandle() override { c_->detach(); }
    void start(ITransportSink& sink, BtConfig const& cfg) override { c_->start(sink, cfg); }
    void reconfigure(BtConfig const& cfg) override { c_->reconfigure(cfg); }
    void restart_session() override { c_->restart_session(); }
    void write_control_point(uint32_t token, Bytes const& command) override { c_->write_control_point(token, command); }
    void probe(uint32_t token) override { c_->probe(token); }
    void list_devices(uint32_t token) override { c_->list_devices(token); }
    void stop(std::function<void()> done) override { c_->stop(std::move(done)); }
private:
    std::shared_ptr<Controller> c_;
};

inline std::unique_ptr<ITransport> make_transport_with_backend(Post post, ILog& log, TagFn tagFn,
                                                               std::unique_ptr<IBackend> backend, Timing t = {}) {
    auto c = std::make_shared<Controller>(std::move(post), log, std::move(tagFn), std::move(backend), t);
    c->init();
    return std::make_unique<TransportHandle>(std::move(c));
}

}  // namespace bt::transport
