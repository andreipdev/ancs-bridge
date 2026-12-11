// ancs-bridge: the GATT link to the selected iPhone.
//
// Transport sequence steps 2-4: BluetoothLEDevice + GattSession(MaintainConnection), ANCS
// service lookup (Cached, then Uncached), shared open, the three characteristics with
// EncryptionRequired, CCCD writes, the uncached CCCD read used for verification and probes,
// and Control Point writes with response. Every awaited call has a timeout.
// Decisions are delegated to the pure functions in transport_logic.h.
#pragma once
#include "transport/transport_logic.h"

#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Bluetooth.GenericAttributeProfile.h>
#include <winrt/Windows.Devices.Enumeration.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Streams.h>

namespace bt::transport::wrt {

namespace wdb = winrt::Windows::Devices::Bluetooth;
namespace gap = winrt::Windows::Devices::Bluetooth::GenericAttributeProfile;
namespace wss = winrt::Windows::Storage::Streams;

static_assert(static_cast<int32_t>(gap::GattCommunicationStatus::Success) == gattstatus::Success);
static_assert(static_cast<int32_t>(gap::GattCommunicationStatus::Unreachable) == gattstatus::Unreachable);
static_assert(static_cast<int32_t>(gap::GattCommunicationStatus::ProtocolError) == gattstatus::ProtocolError);
static_assert(static_cast<int32_t>(gap::GattCommunicationStatus::AccessDenied) == gattstatus::AccessDenied);
static_assert(static_cast<int32_t>(gap::GattOpenStatus::Success) == openstatus::Success);
static_assert(static_cast<int32_t>(gap::GattOpenStatus::AlreadyOpened) == openstatus::AlreadyOpened);
static_assert(static_cast<int32_t>(gap::GattOpenStatus::NotFound) == openstatus::NotFound);
static_assert(static_cast<int32_t>(gap::GattOpenStatus::SharingViolation) == openstatus::SharingViolation);
static_assert(static_cast<int32_t>(gap::GattOpenStatus::AccessDenied) == openstatus::AccessDenied);

inline winrt::guid to_guid(Uuid128 const& u) noexcept {
    return winrt::guid(u.d1, u.d2, u.d3, std::array<uint8_t, 8>{u.d4[0], u.d4[1], u.d4[2], u.d4[3], u.d4[4], u.d4[5], u.d4[6], u.d4[7]});
}
inline bool guid_is(winrt::guid const& g, Uuid128 const& u) noexcept {
    if (g.Data1 != u.d1 || g.Data2 != u.d2 || g.Data3 != u.d3) return false;
    for (int i = 0; i < 8; ++i)
        if (g.Data4[i] != u.d4[i]) return false;
    return true;
}
inline wss::IBuffer to_buffer(Bytes const& b) {
    return winrt::Windows::Security::Cryptography::CryptographicBuffer::CreateFromByteArray(winrt::array_view<uint8_t const>(b));
}
inline Bytes from_buffer(wss::IBuffer const& buf) {
    if (!buf) return {};
    winrt::com_array<uint8_t> a;
    winrt::Windows::Security::Cryptography::CryptographicBuffer::CopyToByteArray(buf, a);
    return Bytes(a.begin(), a.end());
}

class GattLink : public std::enable_shared_from_this<GattLink> {
public:
    explicit GattLink(Timing t) : t_(t) {}
    ~GattLink() { close_device(); }
    GattLink(GattLink const&) = delete;
    GattLink& operator=(GattLink const&) = delete;

    void bind(std::shared_ptr<EventsGate> gate) {
        std::lock_guard<std::mutex> g(m_);
        gate_ = std::move(gate);
    }

    // ---- transport sequence step 2: FromIdAsync, GattSession::FromDeviceIdAsync, MaintainConnection(true)
    // A reopen of the same device creates the new device + session (MaintainConnection on)
    // before the old pair is released, so the link is held throughout.
    Task<StepOutcome> open(std::wstring id, AbortSignal* abort) {
        drop_gatt();
        auto d = co_await timed_call<wdb::BluetoothLEDevice>([&] { return wdb::BluetoothLEDevice::FromIdAsync(id); }, t_.discoveryMs, abort);
        if (d.hr != 0) co_return StepOutcome{outcome_of_hresult(d.hr), Step::open_device, d.hr, 0};
        if (!d.value || !*d.value) co_return StepOutcome{Outcome::error, Step::open_device, kHrNotFound, 0};
        wdb::BluetoothLEDevice dev = *d.value;

        wdb::BluetoothDeviceId bid{nullptr};
        int32_t hr = 0;
        try {
            bid = dev.BluetoothDeviceId();
        } catch (...) {
            hr = current_hr();
        }
        if (hr != 0 || !bid) {
            close_device();
            close_quietly(dev);
            co_return StepOutcome{outcome_of_hresult(hr != 0 ? hr : kHrFail), Step::open_session, hr != 0 ? hr : kHrFail, 0};
        }
        auto s = co_await timed_call<gap::GattSession>([&] { return gap::GattSession::FromDeviceIdAsync(bid); }, t_.discoveryMs, abort);
        if (!s.ok() || !*s.value) {
            close_device();
            close_quietly(dev);
            int32_t e = s.hr != 0 ? s.hr : kHrFail;
            co_return StepOutcome{outcome_of_hresult(e), Step::open_session, e, 0};
        }
        gap::GattSession session = *s.value;

        std::shared_ptr<EventsGate> gate = gate_copy();
        std::shared_ptr<std::atomic<uint64_t>> disc = disconnects_;
        winrt::event_token connTok{}, svcTok{}, sessTok{};
        try {
            connTok = dev.ConnectionStatusChanged([gate, disc](wdb::BluetoothLEDevice const& sender, auto const&) {
                // Counted here, so a disconnect that has already reconnected when the controller
                // looks is still noticed (new ANCS session needed).
                try {
                    if (sender.ConnectionStatus() == wdb::BluetoothConnectionStatus::Disconnected) disc->fetch_add(1);
                } catch (...) {
                    disc->fetch_add(1);
                }
                if (gate) gate->wake(kFlagConn);
            });
            svcTok = dev.GattServicesChanged([gate](auto const&, auto const&) {
                if (gate) gate->wake(kFlagServices);
            });
            sessTok = session.SessionStatusChanged([gate](auto const&, auto const&) {
                if (gate) gate->wake(kFlagConn);
            });
            session.MaintainConnection(true);
        } catch (...) {
            hr = current_hr();
        }
        if (hr != 0) {
            revoke_device(dev, session, connTok, svcTok, sessTok);
            close_session(session);
            close_quietly(dev);
            close_device();
            co_return StepOutcome{outcome_of_hresult(hr), Step::open_session, hr, 0};
        }
        wdb::BluetoothLEDevice oldDev{nullptr};
        gap::GattSession oldSession{nullptr};
        winrt::event_token oldConn{}, oldSvc{}, oldSess{};
        {
            std::lock_guard<std::mutex> g(m_);
            oldDev = dev_;
            oldSession = session_;
            oldConn = connTok_;
            oldSvc = svcTok_;
            oldSess = sessTok_;
            dev_ = dev;
            session_ = session;
            stale_.store(false);
            connTok_ = connTok;
            svcTok_ = svcTok;
            sessTok_ = sessTok;
        }
        release_device(oldDev, oldSession, oldConn, oldSvc, oldSess);
        co_return StepOutcome{};
    }

    bool connected() {
        wdb::BluetoothLEDevice dev{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            dev = dev_;
        }
        if (!dev) return false;
        try {
            return dev.ConnectionStatus() == wdb::BluetoothConnectionStatus::Connected;
        } catch (...) {
            stale_.store(true);
            return false;
        }
    }
    bool device_stale() const noexcept { return stale_.load(); }

    LinkFacts facts() {
        wdb::BluetoothLEDevice dev{nullptr};
        gap::GattSession session{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            dev = dev_;
            session = session_;
        }
        LinkFacts f;
        if (session) {
            try {
                f.mtu = session.MaxPduSize();
            } catch (...) {
            }
        }
        if (dev) {
            try {
                f.bonded = dev.DeviceInformation().Pairing().IsPaired();
            } catch (...) {
            }
            try {
                f.secure = dev.WasSecureConnectionUsedForPairing();
            } catch (...) {
            }
        }
        return f;
    }

    // ---- transport sequence step 3
    // uncachedFirst: after a failure or invalidation the cached database may be stale (the ANCS
    // service has moved between attribute handles on this PC), so read from the iPhone first and
    // fall back to the cache; otherwise Cached first, then Uncached (Uncached can hang on reconnect).
    Task<StepOutcome> discover(bool uncachedFirst, AbortSignal* abort) {
        drop_gatt();
        auto modeOf = [uncachedFirst](int pass) {
            bool uncached = (pass == 0) == uncachedFirst;
            return uncached ? wdb::BluetoothCacheMode::Uncached : wdb::BluetoothCacheMode::Cached;
        };
        wdb::BluetoothLEDevice dev{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            dev = dev_;
        }
        if (!dev) co_return StepOutcome{Outcome::unreachable, Step::service_cached, kHrNotConnected, 0};

        // ANCS service: Cached first (Uncached can hang on iPhone reconnect), then Uncached.
        winrt::guid const ancs = to_guid(kAncsService);
        gap::GattDeviceService svc{nullptr};
        for (int pass = 0; pass < 2; ++pass) {
            wdb::BluetoothCacheMode mode = modeOf(pass);
            Step step = mode == wdb::BluetoothCacheMode::Cached ? Step::service_cached : Step::service_uncached;
            auto r = co_await timed_call<gap::GattDeviceServicesResult>(
                [&] { return dev.GetGattServicesForUuidAsync(ancs, mode); }, t_.discoveryMs, abort);
            int32_t status = -1;
            uint32_t count = 0;
            uint8_t att = 0;
            int32_t hr = r.hr;
            if (hr == 0 && r.value && *r.value) {
                try {
                    status = static_cast<int32_t>(r.value->Status());
                    if (auto pe = r.value->ProtocolError()) att = pe.Value();
                    auto list = r.value->Services();
                    count = list.Size();
                    if (status == gattstatus::Success && count > 0) svc = list.GetAt(0);
                    for (uint32_t i = 1; i < count; ++i) close_quietly(list.GetAt(i));
                } catch (...) {
                    hr = current_hr();
                }
            } else if (hr == 0) {
                hr = kHrFail;
            }
            Outcome k = lookup_outcome(hr, status, count);
            if (k == Outcome::ok && svc) break;
            if (svc) {
                close_quietly(svc);
                svc = nullptr;
            }
            int32_t rep = hr != 0 ? hr : (status == gattstatus::Success ? kHrNotFound : status_hr(status, att));
            if (pass == 1 || !need_uncached(k)) co_return StepOutcome{k, step, rep, att};
            log(LogEvent::link_error, static_cast<int64_t>(step), rep, att);
        }

        // Open shared: never lock Phone Link (or anyone) out.
        auto op = co_await timed_call<gap::GattOpenStatus>(
            [&] { return svc.OpenAsync(gap::GattSharingMode::SharedReadAndWrite); }, t_.discoveryMs, abort);
        int32_t openStatus = op.value ? static_cast<int32_t>(*op.value) : -1;
        Outcome ok = open_outcome(op.hr, openStatus);
        if (ok != Outcome::ok) {
            close_quietly(svc);
            co_return StepOutcome{ok, Step::service_open, op.hr != 0 ? op.hr : open_status_hr(openStatus), 0};
        }

        // The three characteristics (Cached, then Uncached).
        gap::GattCharacteristic ns{nullptr}, cp{nullptr}, ds{nullptr};
        for (int pass = 0; pass < 2; ++pass) {
            wdb::BluetoothCacheMode mode = modeOf(pass);
            auto cr = co_await timed_call<gap::GattCharacteristicsResult>([&] { return svc.GetCharacteristicsAsync(mode); },
                                                                          t_.discoveryMs, abort);
            int32_t status = -1;
            uint8_t att = 0;
            int32_t hr = cr.hr;
            if (hr == 0 && cr.value && *cr.value) {
                try {
                    status = static_cast<int32_t>(cr.value->Status());
                    if (auto pe = cr.value->ProtocolError()) att = pe.Value();
                    if (status == gattstatus::Success) {
                        for (auto const& ch : cr.value->Characteristics()) {
                            winrt::guid u = ch.Uuid();
                            if (guid_is(u, kNotificationSource)) ns = ch;
                            else if (guid_is(u, kControlPoint)) cp = ch;
                            else if (guid_is(u, kDataSource)) ds = ch;
                        }
                    }
                } catch (...) {
                    hr = current_hr();
                }
            } else if (hr == 0) {
                hr = kHrFail;
            }
            if (ns && cp && ds) break;
            Outcome k = hr != 0 ? outcome_of_hresult(hr) : (status == gattstatus::Success ? Outcome::missing : lookup_outcome(0, status, 0));
            int32_t rep = hr != 0 ? hr : (status == gattstatus::Success ? kHrNotFound : status_hr(status, att));
            if (pass == 1 || k == Outcome::aborted) {
                close_quietly(svc);
                co_return StepOutcome{k, Step::characteristics, rep, att};
            }
            log(LogEvent::link_error, static_cast<int64_t>(Step::characteristics), rep, att);
            ns = cp = ds = nullptr;
        }

        // Force an encrypted link for all three.
        int32_t phr = 0;
        try {
            ns.ProtectionLevel(gap::GattProtectionLevel::EncryptionRequired);
            cp.ProtectionLevel(gap::GattProtectionLevel::EncryptionRequired);
            ds.ProtectionLevel(gap::GattProtectionLevel::EncryptionRequired);
        } catch (...) {
            phr = current_hr();
        }
        if (phr != 0) {
            close_quietly(svc);
            co_return StepOutcome{outcome_of_hresult(phr), Step::protection, phr, 0};
        }

        // Notification Source CCCD descriptor (0x2902), used for verification and probes.
        gap::GattDescriptor cccd{nullptr};
        int32_t dhr = 0;
        for (int pass = 0; pass < 2 && !cccd; ++pass) {
            wdb::BluetoothCacheMode mode = modeOf(pass);
            auto dr = co_await timed_call<gap::GattDescriptorsResult>(
                [&] { return ns.GetDescriptorsForUuidAsync(to_guid(kCccdDescriptor), mode); }, t_.discoveryMs, abort);
            dhr = dr.hr;
            if (dhr == kHrAborted) break;
            if (dhr == 0 && dr.value && *dr.value) {
                try {
                    if (dr.value->Status() == gap::GattCommunicationStatus::Success && dr.value->Descriptors().Size() > 0)
                        cccd = dr.value->Descriptors().GetAt(0);
                    else
                        dhr = status_hr(static_cast<int32_t>(dr.value->Status()), 0);
                } catch (...) {
                    dhr = current_hr();
                }
            }
        }
        if (!cccd) {
            close_quietly(svc);
            int32_t e = dhr != 0 ? dhr : kHrNotFound;
            co_return StepOutcome{e == kHrAborted ? Outcome::aborted : Outcome::error, Step::descriptor, e, 0};
        }

        Handles h;
        try {
            h.svc = svc.AttributeHandle();
            h.ns = ns.AttributeHandle();
            h.cp = cp.AttributeHandle();
            h.ds = ds.AttributeHandle();
        } catch (...) {
        }
        {
            std::lock_guard<std::mutex> g(m_);
            svc_ = svc;
            ns_ = ns;
            cp_ = cp;
            ds_ = ds;
            nsCccd_ = cccd;
            handles_ = h;
            cpGen_ = 0;   // bound by attach()
        }
        co_return StepOutcome{};
    }

    // ---- transport sequence step 4: "Attach handlers". Values carry the generation of this attempt.
    void attach(uint64_t gen) {
        std::lock_guard<std::mutex> g(m_);
        if (!ns_ || !ds_) return;
        revoke_values_locked();
        cpGen_ = gen;
        std::shared_ptr<EventsGate> gate = gate_;
        try {
            nsTok_ = ns_.ValueChanged([gate, gen](gap::GattCharacteristic const&, gap::GattValueChangedEventArgs const& a) {
                try {
                    if (gate) gate->value(Cccd::ns, gen, from_buffer(a.CharacteristicValue()));
                } catch (...) {
                }
            });
            nsAttached_ = true;
            dsTok_ = ds_.ValueChanged([gate, gen](gap::GattCharacteristic const&, gap::GattValueChangedEventArgs const& a) {
                try {
                    if (gate) gate->value(Cccd::ds, gen, from_buffer(a.CharacteristicValue()));
                } catch (...) {
                }
            });
            dsAttached_ = true;
        } catch (...) {
            int32_t hr = current_hr();
            if (gate) gate->log(LogEvent::link_error, static_cast<int64_t>(Step::cccd_ds_notify), hr, 0);
        }
    }

    Task<StepOutcome> write_cccd(Cccd which, bool notify, uint32_t ms, AbortSignal* abort) {
        gap::GattCharacteristic ch{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            ch = which == Cccd::ns ? ns_ : ds_;
        }
        Step step = which == Cccd::ns ? (notify ? Step::cccd_ns_notify : Step::cccd_ns_none)
                                      : (notify ? Step::cccd_ds_notify : Step::stop_cccd);
        if (!ch) co_return StepOutcome{Outcome::unreachable, step, kHrNotConnected, 0};
        auto value = notify ? gap::GattClientCharacteristicConfigurationDescriptorValue::Notify
                            : gap::GattClientCharacteristicConfigurationDescriptorValue::None;
        auto r = co_await timed_call<gap::GattWriteResult>(
            [&] { return ch.WriteClientCharacteristicConfigurationDescriptorWithResultAsync(value); }, ms, abort);
        int32_t status = -1;
        uint8_t att = 0;
        int32_t hr = r.hr;
        read_write_result(r, hr, status, att);
        Outcome k = cccd_write_outcome(hr, status, att);
        co_return StepOutcome{k, step, hr != 0 ? hr : status_hr(status, att), att};
    }

    // ---- transport sequence step 4: uncached read of the Notification Source CCCD must be 1
    Task<StepOutcome> verify_ns_cccd(AbortSignal* abort) {
        int32_t hr = 0, status = -1;
        Bytes v;
        co_await read_ns_cccd(abort, hr, status, v);
        StepOutcome o = verify_outcome(hr, status, v);
        if (o.kind != Outcome::ok && o.hr == 0) o.hr = status_hr(status, 0);
        co_return o;
    }

    // ---- Control Point: write with response
    Task<WriteOutcome> write_cp(uint64_t gen, Bytes command, AbortSignal* abort) {
        gap::GattCharacteristic cp{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            if (cpGen_ == gen) cp = cp_;   // a command of an older session never reaches a newer CP
        }
        if (!cp) co_return WriteOutcome{WriteResult::unreachable, 0, kHrNotConnected, false};
        wss::IBuffer buf{nullptr};
        int32_t bhr = 0;
        try {
            buf = to_buffer(command);
        } catch (...) {
            bhr = current_hr();
        }
        if (bhr != 0) co_return write_outcome(bhr, gattstatus::Success, 0);
        auto r = co_await timed_call<gap::GattWriteResult>(
            [&] { return cp.WriteValueWithResultAsync(buf, gap::GattWriteOption::WriteWithResponse); }, t_.opMs, abort);
        int32_t status = -1;
        uint8_t att = 0;
        int32_t hr = r.hr;
        read_write_result(r, hr, status, att);
        WriteOutcome w = write_outcome(hr, status, att);
        if (hr == 0 && w.r != WriteResult::ok && w.hr == 0) w.hr = status_hr(status, att);
        co_return w;
    }

    // ---- liveness probe: uncached CCCD read, 5 s
    Task<ProbeOutcome> probe(AbortSignal* abort) {
        int32_t hr = 0, status = -1;
        Bytes v;
        co_await read_ns_cccd(abort, hr, status, v);
        ProbeOutcome p = probe_outcome(hr, status, v);
        if (hr == 0 && status != gattstatus::Success && p.hr == 0) p.hr = status_hr(status, 0);
        co_return p;
    }

    // ---- transport sequence step 6: drop all GATT objects (revoke first, then release)
    void drop_gatt() {
        gap::GattDeviceService svc{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            revoke_values_locked();
            svc = svc_;
            svc_ = nullptr;
            ns_ = cp_ = ds_ = nullptr;
            nsCccd_ = nullptr;
            handles_ = Handles{};
            cpGen_ = 0;
        }
        if (svc) close_quietly(svc);
    }

    // ---- transport sequence step 8 (device part): MaintainConnection(false), close everything
    void close_device() {
        drop_gatt();
        wdb::BluetoothLEDevice dev{nullptr};
        gap::GattSession session{nullptr};
        winrt::event_token connTok{}, svcTok{}, sessTok{};
        {
            std::lock_guard<std::mutex> g(m_);
            dev = dev_;
            session = session_;
            connTok = connTok_;
            svcTok = svcTok_;
            sessTok = sessTok_;
            dev_ = nullptr;
            session_ = nullptr;
            connTok_ = svcTok_ = sessTok_ = winrt::event_token{};
        }
        release_device(dev, session, connTok, svcTok, sessTok);
    }

    // GattSession.SessionStatus == Closed (or unreadable): a sign of a stale session after sleep.
    bool session_closed() {
        gap::GattSession session{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            session = session_;
        }
        if (!session) return false;
        try {
            return session.SessionStatus() == gap::GattSessionStatus::Closed;
        } catch (...) {
            return true;
        }
    }
    uint64_t disconnects() const noexcept { return disconnects_->load(); }

    // ---- after GattServicesChanged (finding: avoid session churn for unrelated services).
    // True only when a cached lookup shows the ANCS service and its three characteristics at
    // the same attribute handles, and an uncached read of our NS CCCD still says Notify.
    Task<bool> ancs_unchanged(AbortSignal* abort) {
        wdb::BluetoothLEDevice dev{nullptr};
        Handles held;
        bool have = false;
        {
            std::lock_guard<std::mutex> g(m_);
            dev = dev_;
            held = handles_;
            have = svc_ && ns_ && cp_ && ds_ && nsCccd_;
        }
        if (!dev || !have) co_return false;
        winrt::guid const ancs = to_guid(kAncsService);
        auto r = co_await timed_call<gap::GattDeviceServicesResult>(
            [&] { return dev.GetGattServicesForUuidAsync(ancs, wdb::BluetoothCacheMode::Cached); }, t_.discoveryMs, abort);
        gap::GattDeviceService svc{nullptr};
        if (r.ok() && *r.value) {
            try {
                if (r.value->Status() == gap::GattCommunicationStatus::Success && r.value->Services().Size() > 0)
                    svc = r.value->Services().GetAt(0);
            } catch (...) {
            }
        }
        if (!svc) co_return false;
        Handles now;
        try {
            now.svc = svc.AttributeHandle();
        } catch (...) {
            co_return false;
        }
        if (now.svc != held.svc) co_return false;
        // The fresh service object is only read from (never opened, never closed), so the
        // objects of the live session are not touched.
        auto cr = co_await timed_call<gap::GattCharacteristicsResult>(
            [&] { return svc.GetCharacteristicsAsync(wdb::BluetoothCacheMode::Cached); }, t_.discoveryMs, abort);
        if (!cr.ok() || !*cr.value) co_return false;
        try {
            if (cr.value->Status() != gap::GattCommunicationStatus::Success) co_return false;
            for (auto const& ch : cr.value->Characteristics()) {
                winrt::guid u = ch.Uuid();
                if (guid_is(u, kNotificationSource)) now.ns = ch.AttributeHandle();
                else if (guid_is(u, kControlPoint)) now.cp = ch.AttributeHandle();
                else if (guid_is(u, kDataSource)) now.ds = ch.AttributeHandle();
            }
        } catch (...) {
            co_return false;
        }
        if (!(now == held)) co_return false;
        int32_t hr = 0, status = -1;
        Bytes v;
        co_await read_ns_cccd(abort, hr, status, v);
        co_return hr == 0 && status == gattstatus::Success && classify_cccd(v) == ProbeResult::subscribed;
    }

private:
    std::shared_ptr<EventsGate> gate_copy() {
        std::lock_guard<std::mutex> g(m_);
        return gate_;
    }
    void log(LogEvent e, int64_t a, int64_t b, int64_t c) {
        if (auto gate = gate_copy()) gate->log(e, a, b, c);
    }
    template <typename T>
    static void close_quietly(T const& obj) noexcept {
        try {
            if (obj) obj.Close();
        } catch (...) {
        }
    }
    static void close_session(gap::GattSession const& s) noexcept { close_quietly(s); }
    static void revoke_device(wdb::BluetoothLEDevice const& dev, gap::GattSession const& session, winrt::event_token connTok,
                              winrt::event_token svcTok, winrt::event_token sessTok) noexcept {
        try {
            if (dev && connTok.value) dev.ConnectionStatusChanged(connTok);
            if (dev && svcTok.value) dev.GattServicesChanged(svcTok);
            if (session && sessTok.value) session.SessionStatusChanged(sessTok);
        } catch (...) {
        }
    }
    static void release_device(wdb::BluetoothLEDevice const& dev, gap::GattSession const& session, winrt::event_token connTok,
                               winrt::event_token svcTok, winrt::event_token sessTok) noexcept {
        revoke_device(dev, session, connTok, svcTok, sessTok);
        if (session) {
            try {
                session.MaintainConnection(false);
            } catch (...) {
            }
            close_session(session);
        }
        if (dev) close_quietly(dev);
    }
    void revoke_values_locked() noexcept {
        try {
            if (ns_ && nsAttached_) ns_.ValueChanged(nsTok_);
            if (ds_ && dsAttached_) ds_.ValueChanged(dsTok_);
        } catch (...) {
        }
        nsAttached_ = dsAttached_ = false;
        nsTok_ = dsTok_ = winrt::event_token{};
    }
    static void read_write_result(Timed<gap::GattWriteResult> const& r, int32_t& hr, int32_t& status, uint8_t& att) noexcept {
        if (hr != 0) return;
        if (!r.value || !*r.value) {
            hr = kHrFail;
            return;
        }
        try {
            status = static_cast<int32_t>(r.value->Status());
            if (auto pe = r.value->ProtocolError()) att = pe.Value();
        } catch (...) {
            hr = current_hr();
        }
    }
    Task<bool> read_ns_cccd(AbortSignal* abort, int32_t& hr, int32_t& status, Bytes& value) {
        gap::GattDescriptor d{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            d = nsCccd_;
        }
        if (!d) {
            hr = kHrNotConnected;
            co_return false;
        }
        auto r = co_await timed_call<gap::GattReadResult>([&] { return d.ReadValueAsync(wdb::BluetoothCacheMode::Uncached); },
                                                          t_.opMs, abort);
        hr = r.hr;
        if (hr != 0) co_return false;
        if (!r.value || !*r.value) {
            hr = kHrFail;
            co_return false;
        }
        try {
            status = static_cast<int32_t>(r.value->Status());
            if (status == gattstatus::Success) value = from_buffer(r.value->Value());
        } catch (...) {
            hr = current_hr();
        }
        co_return hr == 0;
    }

    Timing t_;
    std::mutex m_;
    std::shared_ptr<EventsGate> gate_;
    wdb::BluetoothLEDevice dev_{nullptr};
    gap::GattSession session_{nullptr};
    winrt::event_token connTok_{}, svcTok_{}, sessTok_{};
    gap::GattDeviceService svc_{nullptr};
    gap::GattCharacteristic ns_{nullptr}, cp_{nullptr}, ds_{nullptr};
    gap::GattDescriptor nsCccd_{nullptr};
    winrt::event_token nsTok_{}, dsTok_{};
    bool nsAttached_ = false, dsAttached_ = false;
    std::atomic<bool> stale_{false};
    struct Handles {
        uint16_t svc = 0, ns = 0, cp = 0, ds = 0;
        bool operator==(Handles const&) const = default;
    };
    Handles handles_;
    uint64_t cpGen_ = 0;
    std::shared_ptr<std::atomic<uint64_t>> disconnects_ = std::make_shared<std::atomic<uint64_t>>(0);
};

}  // namespace bt::transport::wrt
