// ancs-bridge: bonded LE devices.
//
// A DeviceWatcher over BluetoothLEDevice::GetDeviceSelectorFromPairingState(true) with kind
// AssociationEndpoint keeps the list of bonded LE devices. For each device the cached GATT
// database is asked once whether it contains the ANCS service (Cached mode: no connection is
// made). No address leaves this file; the controller reports only keyed tags.
#pragma once
#include "transport/gatt_link.h"

namespace bt::transport::wrt {

namespace wde = winrt::Windows::Devices::Enumeration;

class DeviceFinder : public std::enable_shared_from_this<DeviceFinder> {
public:
    explicit DeviceFinder(Timing t) : t_(t) {}
    ~DeviceFinder() { stop(); }
    DeviceFinder(DeviceFinder const&) = delete;
    DeviceFinder& operator=(DeviceFinder const&) = delete;

    void bind(std::shared_ptr<EventsGate> gate) {
        std::lock_guard<std::mutex> g(m_);
        gate_ = std::move(gate);
    }

    // Idempotent. Re-creates the watcher after it stopped or aborted on its own.
    void start() {
        wde::DeviceWatcher old{nullptr};
        Tokens oldTok;
        {
            std::lock_guard<std::mutex> g(m_);
            if (stopped_) return;
            if (watcher_ && !restart_) return;
            old = watcher_;
            oldTok = tok_;
            watcher_ = nullptr;
            tok_ = Tokens{};
            restart_ = false;
        }
        if (old) stop_watcher(old, oldTok);

        wde::DeviceWatcher w{nullptr};
        Tokens tk;
        int32_t hr = 0;
        try {
            auto props = winrt::single_threaded_vector<winrt::hstring>({winrt::hstring(kPropPaired), winrt::hstring(kPropConnected)});
            w = wde::DeviceInformation::CreateWatcher(wdb::BluetoothLEDevice::GetDeviceSelectorFromPairingState(true), props,
                                                      wde::DeviceInformationKind::AssociationEndpoint);
            std::weak_ptr<DeviceFinder> weak = weak_from_this();
            tk.added = w.Added([weak](wde::DeviceWatcher const&, wde::DeviceInformation const& info) {
                if (auto s = weak.lock()) s->on_added(info);
            });
            tk.updated = w.Updated([weak](wde::DeviceWatcher const&, wde::DeviceInformationUpdate const& u) {
                if (auto s = weak.lock()) s->on_updated(u);
            });
            tk.removed = w.Removed([weak](wde::DeviceWatcher const&, wde::DeviceInformationUpdate const& u) {
                if (auto s = weak.lock()) s->on_removed(u);
            });
            tk.enumerated = w.EnumerationCompleted([weak](wde::DeviceWatcher const&, winrt::Windows::Foundation::IInspectable const&) {
                if (auto s = weak.lock()) s->on_enumerated();
            });
            tk.stopped = w.Stopped([weak](wde::DeviceWatcher const&, winrt::Windows::Foundation::IInspectable const&) {
                if (auto s = weak.lock()) s->on_stopped();
            });
        } catch (...) {
            hr = current_hr();
        }
        if (hr == 0) {
            {
                std::lock_guard<std::mutex> g(m_);
                if (stopped_) {
                    hr = kHrAborted;
                } else {
                    watcher_ = w;
                    tok_ = tk;
                }
            }
            if (hr == 0) {
                try {
                    w.Start();
                } catch (...) {
                    hr = current_hr();
                }
            }
        }
        if (hr != 0) {
            if (w) stop_watcher(w, tk);
            std::shared_ptr<EventsGate> gate;
            {
                std::lock_guard<std::mutex> g(m_);
                if (watcher_ == w) {
                    watcher_ = nullptr;
                    tok_ = Tokens{};
                }
                restart_ = true;
                gate = gate_;
            }
            if (gate && hr != kHrAborted) gate->log(LogEvent::link_error, static_cast<int64_t>(Step::watcher), hr, 0);
        }
    }

    bool enumerated() {
        std::lock_guard<std::mutex> g(m_);
        return enumerated_;
    }

    std::vector<DevEntry> devices() {
        std::lock_guard<std::mutex> g(m_);
        std::vector<DevEntry> v;
        v.reserve(devs_.size());
        for (auto const& kv : devs_) v.push_back(kv.second);
        return v;
    }

    // Ask the cached GATT database of each device with unknown status (or of all, if force).
    // skipId is the device the GATT link holds open: a second BluetoothLEDevice for it, and
    // closing its service objects, could disturb the live ANCS session, so it is never probed.
    Task<bool> refresh_ancs(bool force, std::wstring skipId, AbortSignal* abort) {
        std::vector<std::wstring> ids;
        {
            std::lock_guard<std::mutex> g(m_);
            for (auto const& kv : devs_)
                if (kv.second.paired && (force || kv.second.ancs < 0) && (skipId.empty() || kv.first != skipId))
                    ids.push_back(kv.first);
        }
        for (auto const& id : ids) {
            if (abort && abort->aborted()) break;
            int8_t r = co_await check_one(id, abort);
            if (r < 0) continue;
            std::lock_guard<std::mutex> g(m_);
            auto it = devs_.find(id);
            if (it != devs_.end()) it->second.ancs = r;
        }
        co_return true;
    }

    void stop() {
        wde::DeviceWatcher w{nullptr};
        Tokens tk;
        {
            std::lock_guard<std::mutex> g(m_);
            stopped_ = true;
            w = watcher_;
            tk = tok_;
            watcher_ = nullptr;
            tok_ = Tokens{};
        }
        if (w) stop_watcher(w, tk);
    }

private:
    static constexpr wchar_t kPropPaired[] = L"System.Devices.Aep.IsPaired";
    static constexpr wchar_t kPropConnected[] = L"System.Devices.Aep.IsConnected";

    struct Tokens {
        winrt::event_token added{}, updated{}, removed{}, enumerated{}, stopped{};
    };

    static bool prop_bool(winrt::Windows::Foundation::Collections::IMapView<winrt::hstring, winrt::Windows::Foundation::IInspectable> const& props,
                          wchar_t const* name, bool def, bool* present = nullptr) {
        try {
            if (!props || !props.HasKey(name)) return def;
            auto v = props.Lookup(name);
            if (present) *present = static_cast<bool>(v);
            return v ? winrt::unbox_value_or<bool>(v, def) : def;
        } catch (...) {
            return def;
        }
    }

    void on_added(wde::DeviceInformation const& info) {
        DevEntry e;
        try {
            e.id = std::wstring(info.Id());
            e.name = std::wstring(info.Name());
            auto props = info.Properties();
            e.paired = prop_bool(props, kPropPaired, true);
            e.connected = prop_bool(props, kPropConnected, false);
        } catch (...) {
            return;
        }
        if (e.id.empty()) return;
        std::shared_ptr<EventsGate> gate;
        {
            std::lock_guard<std::mutex> g(m_);
            auto it = devs_.find(e.id);
            if (it != devs_.end()) e.ancs = it->second.ancs;
            devs_[e.id] = e;
            gate = gate_;
        }
        if (gate) gate->wake(kFlagDevices);
    }

    void on_updated(wde::DeviceInformationUpdate const& u) {
        bool notify = false;
        std::shared_ptr<EventsGate> gate;
        try {
            std::wstring id(u.Id());
            auto props = u.Properties();
            bool hasPaired = false, hasConn = false;
            bool paired = prop_bool(props, kPropPaired, true, &hasPaired);
            bool conn = prop_bool(props, kPropConnected, false, &hasConn);
            std::lock_guard<std::mutex> g(m_);
            auto it = devs_.find(id);
            if (it == devs_.end()) return;
            if (hasPaired && paired != it->second.paired) {
                it->second.paired = paired;
                notify = true;
            }
            if (hasConn) {
                // A device that connects may have a fresh GATT cache: ask again if it had no ANCS.
                if (conn && !it->second.connected && it->second.ancs == 0) {
                    it->second.ancs = -1;
                    notify = true;
                }
                it->second.connected = conn;
            }
            gate = gate_;
        } catch (...) {
            return;
        }
        if (notify && gate) gate->wake(kFlagDevices);
    }

    void on_removed(wde::DeviceInformationUpdate const& u) {
        std::shared_ptr<EventsGate> gate;
        try {
            std::wstring id(u.Id());
            std::lock_guard<std::mutex> g(m_);
            devs_.erase(id);
            gate = gate_;
        } catch (...) {
            return;
        }
        if (gate) gate->wake(kFlagDevices);
    }

    void on_enumerated() {
        std::shared_ptr<EventsGate> gate;
        {
            std::lock_guard<std::mutex> g(m_);
            enumerated_ = true;
            gate = gate_;
        }
        if (gate) gate->wake(kFlagDevices);
    }

    void on_stopped() {
        std::shared_ptr<EventsGate> gate;
        {
            std::lock_guard<std::mutex> g(m_);
            if (stopped_) return;
            restart_ = true;   // stopped or aborted on its own: the next start() re-creates it
            gate = gate_;
        }
        if (gate) {
            gate->log(LogEvent::link_error, static_cast<int64_t>(Step::watcher), kHrAborted, 1);
            gate->wake(kFlagDevices);
        }
    }

    static void stop_watcher(wde::DeviceWatcher const& w, Tokens const& tk) noexcept {
        try {
            if (tk.added.value) w.Added(tk.added);
            if (tk.updated.value) w.Updated(tk.updated);
            if (tk.removed.value) w.Removed(tk.removed);
            if (tk.enumerated.value) w.EnumerationCompleted(tk.enumerated);
            if (tk.stopped.value) w.Stopped(tk.stopped);
        } catch (...) {
        }
        try {
            auto st = w.Status();
            if (st == wde::DeviceWatcherStatus::Started || st == wde::DeviceWatcherStatus::EnumerationCompleted) w.Stop();
        } catch (...) {
        }
    }

    // 1: ANCS in the cached database, 0: not there (or device gone), -1: could not tell.
    Task<int8_t> check_one(std::wstring id, AbortSignal* abort) {
        auto d = co_await timed_call<wdb::BluetoothLEDevice>([&] { return wdb::BluetoothLEDevice::FromIdAsync(id); }, t_.discoveryMs, abort);
        if (d.hr != 0) {
            if (d.hr != kHrAborted) log_check(d.hr);
            co_return static_cast<int8_t>(-1);
        }
        if (!d.value || !*d.value) co_return static_cast<int8_t>(0);
        wdb::BluetoothLEDevice dev = *d.value;
        winrt::guid const ancs = to_guid(kAncsService);
        auto r = co_await timed_call<gap::GattDeviceServicesResult>(
            [&] { return dev.GetGattServicesForUuidAsync(ancs, wdb::BluetoothCacheMode::Cached); }, t_.discoveryMs, abort);
        int8_t res = -1;
        int32_t hr = r.hr;
        if (hr == 0 && r.value && *r.value) {
            try {
                auto st = r.value->Status();
                auto list = r.value->Services();
                uint32_t n = list.Size();
                if (st == gap::GattCommunicationStatus::Success) res = n > 0 ? 1 : 0;
                for (auto const& s : list) {
                    try {
                        s.Close();
                    } catch (...) {
                    }
                }
            } catch (...) {
                hr = current_hr();
            }
        }
        if (hr != 0 && hr != kHrAborted) log_check(hr);
        try {
            dev.Close();
        } catch (...) {
        }
        co_return res;
    }
    void log_check(int32_t hr) {
        std::shared_ptr<EventsGate> gate;
        {
            std::lock_guard<std::mutex> g(m_);
            gate = gate_;
        }
        if (gate) gate->log(LogEvent::link_error, static_cast<int64_t>(Step::ancs_check), hr, 0);
    }

    Timing t_;
    std::mutex m_;
    std::shared_ptr<EventsGate> gate_;
    wde::DeviceWatcher watcher_{nullptr};
    Tokens tok_;
    std::map<std::wstring, DevEntry> devs_;
    bool enumerated_ = false, restart_ = false, stopped_ = false;
};

}  // namespace bt::transport::wrt
