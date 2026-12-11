// ancs-bridge: bt::ITransport over WinRT Bluetooth LE.
//
// This is the only package that includes Bluetooth headers. Structure:
//   transport_logic.h  pure decisions, async plumbing, the Controller
//   gatt_link.h        device, GattSession, ANCS service, characteristics, CCCDs, CP writes
//   device_finder.h    DeviceWatcher over bonded LE devices, cached-ANCS check
//   solicit_advert.h   optional 0x15 service-solicitation advertisement (config solicit-advert)
//   winrt_transport.h  radio monitor, WinrtBackend (IBackend over the above), make_winrt_transport
//
// Threading: public ITransport methods run on the engine thread and only set flags or start
// coroutines; all WinRT work runs on thread-pool threads; every sink and log call is posted
// to the engine thread through `post`. Nothing here blocks on `.get()`.
// Constructing the transport touches no WinRT object; Bluetooth is first used in start().
#pragma once
#include "transport/device_finder.h"
#include "transport/gatt_link.h"
#include "transport/solicit_advert.h"
#include "transport/transport_logic.h"

#include <winrt/Windows.Devices.Radios.h>

namespace bt::transport::wrt {

namespace wdr = winrt::Windows::Devices::Radios;

static_assert(static_cast<int32_t>(wdr::RadioState::Unknown) == radiostate::Unknown);
static_assert(static_cast<int32_t>(wdr::RadioState::On) == radiostate::On);
static_assert(static_cast<int32_t>(wdr::RadioState::Off) == radiostate::Off);
static_assert(static_cast<int32_t>(wdr::RadioState::Disabled) == radiostate::Disabled);

// transport sequence step 7: radio off or adapter missing => radio_off; radio events wake the controller.
class RadioMonitor : public std::enable_shared_from_this<RadioMonitor> {
public:
    explicit RadioMonitor(Timing t) : t_(t) {}
    ~RadioMonitor() { shutdown(); }
    RadioMonitor(RadioMonitor const&) = delete;
    RadioMonitor& operator=(RadioMonitor const&) = delete;

    void bind(std::shared_ptr<EventsGate> gate) {
        std::lock_guard<std::mutex> g(m_);
        gate_ = std::move(gate);
    }

    Task<RadioOutcome> query(AbortSignal* abort) {
        wdr::Radio radio{nullptr};
        {
            std::lock_guard<std::mutex> g(m_);
            radio = radio_;
        }
        if (radio) {
            bool good = true;
            int32_t st = radiostate::Unknown;
            try {
                st = static_cast<int32_t>(radio.State());
            } catch (...) {
                good = false;
            }
            if (good) co_return RadioOutcome{radio_usable(true, true, st), 0};
            release();   // stale (adapter removed?): query again below
        }
        auto a = co_await timed_call<wdb::BluetoothAdapter>([] { return wdb::BluetoothAdapter::GetDefaultAsync(); }, t_.opMs, abort);
        if (a.hr == kHrAborted) co_return RadioOutcome{true, 0};
        if (a.hr != 0) co_return RadioOutcome{false, a.hr};
        if (!a.value || !*a.value) co_return RadioOutcome{false, kHrDeviceNotAvailable};
        wdb::BluetoothAdapter adapter = *a.value;
        bool le = true;
        try {
            le = adapter.IsLowEnergySupported();
        } catch (...) {
        }
        if (!le) co_return RadioOutcome{false, kHrNotSupported};

        auto r = co_await timed_call<wdr::Radio>([&] { return adapter.GetRadioAsync(); }, t_.opMs, abort);
        if (!r.ok() || !*r.value) {
            // Radio state unreadable: do not block on it; the GATT calls report what is wrong.
            if (r.hr != kHrAborted) log(LogEvent::link_error, static_cast<int64_t>(Step::radio), r.hr != 0 ? r.hr : kHrFail, 0);
            co_return RadioOutcome{true, 0};
        }
        radio = *r.value;
        winrt::event_token tok{};
        std::shared_ptr<EventsGate> gate;
        {
            std::lock_guard<std::mutex> g(m_);
            gate = gate_;
        }
        try {
            tok = radio.StateChanged([gate](wdr::Radio const&, winrt::Windows::Foundation::IInspectable const&) {
                if (gate) gate->wake(kFlagRadio);
            });
        } catch (...) {
        }
        int32_t st = radiostate::Unknown;
        try {
            st = static_cast<int32_t>(radio.State());
        } catch (...) {
        }
        {
            std::lock_guard<std::mutex> g(m_);
            if (!stopped_) {
                radio_ = radio;
                tok_ = tok;
                radio = nullptr;
            }
        }
        if (radio && tok.value) {   // shut down meanwhile
            try {
                radio.StateChanged(tok);
            } catch (...) {
            }
        }
        co_return RadioOutcome{radio_usable(true, true, st), 0};
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> g(m_);
            stopped_ = true;
        }
        release();
    }

private:
    void release() {
        wdr::Radio radio{nullptr};
        winrt::event_token tok{};
        {
            std::lock_guard<std::mutex> g(m_);
            radio = radio_;
            tok = tok_;
            radio_ = nullptr;
            tok_ = winrt::event_token{};
        }
        if (radio && tok.value) {
            try {
                radio.StateChanged(tok);
            } catch (...) {
            }
        }
    }
    void log(LogEvent e, int64_t a, int64_t b, int64_t c) {
        std::shared_ptr<EventsGate> gate;
        {
            std::lock_guard<std::mutex> g(m_);
            gate = gate_;
        }
        if (gate) gate->log(e, a, b, c);
    }

    Timing t_;
    std::mutex m_;
    std::shared_ptr<EventsGate> gate_;
    wdr::Radio radio_{nullptr};
    winrt::event_token tok_{};
    bool stopped_ = false;
};

// IBackend over WinRT. Constructing it creates no WinRT object.
class WinrtBackend final : public IBackend {
public:
    explicit WinrtBackend(Timing t)
        : radio_(std::make_shared<RadioMonitor>(t)), finder_(std::make_shared<DeviceFinder>(t)),
          link_(std::make_shared<GattLink>(t)), advert_(std::make_shared<SolicitAdvert>(t)) {}
    ~WinrtBackend() override { shutdown(); }

    void bind(std::shared_ptr<EventsGate> gate) override {
        radio_->bind(gate);
        finder_->bind(gate);
        link_->bind(gate);
        advert_->bind(gate);
    }
    Task<RadioOutcome> radio(AbortSignal* abort) override { return radio_->query(abort); }
    void start_watch() override { finder_->start(); }
    bool enumerated() override { return finder_->enumerated(); }
    Task<bool> refresh_ancs(bool force, std::wstring skipId, AbortSignal* abort) override {
        return finder_->refresh_ancs(force, std::move(skipId), abort);
    }
    std::vector<DevEntry> devices() override { return finder_->devices(); }
    Task<StepOutcome> open(std::wstring id, AbortSignal* abort) override { return link_->open(std::move(id), abort); }
    bool connected() override { return link_->connected(); }
    bool device_stale() override { return link_->device_stale(); }
    bool session_closed() override { return link_->session_closed(); }
    uint64_t disconnects() override { return link_->disconnects(); }
    LinkFacts facts() override { return link_->facts(); }
    Task<StepOutcome> discover(bool uncachedFirst, AbortSignal* abort) override { return link_->discover(uncachedFirst, abort); }
    Task<bool> ancs_unchanged(AbortSignal* abort) override { return link_->ancs_unchanged(abort); }
    void attach(uint64_t gen) override { link_->attach(gen); }
    Task<StepOutcome> write_cccd(Cccd which, bool notify, uint32_t ms, AbortSignal* abort) override {
        return link_->write_cccd(which, notify, ms, abort);
    }
    Task<StepOutcome> verify_ns_cccd(AbortSignal* abort) override { return link_->verify_ns_cccd(abort); }
    Task<WriteOutcome> write_cp(uint64_t gen, Bytes command, AbortSignal* abort) override {
        return link_->write_cp(gen, std::move(command), abort);
    }
    Task<ProbeOutcome> probe(AbortSignal* abort) override { return link_->probe(abort); }
    void drop_gatt() override { link_->drop_gatt(); }
    void close_device() override { link_->close_device(); }
    void set_advert(bool on) override { advert_->set(on); }
    void shutdown() override {
        finder_->stop();
        advert_->shutdown();
        radio_->shutdown();
        link_->close_device();
    }

private:
    std::shared_ptr<RadioMonitor> radio_;
    std::shared_ptr<DeviceFinder> finder_;
    std::shared_ptr<GattLink> link_;
    std::shared_ptr<SolicitAdvert> advert_;
};

}  // namespace bt::transport::wrt

namespace bt {

inline std::unique_ptr<ITransport> make_winrt_transport(Post post, ILog& log, std::function<std::string(std::wstring_view)> deviceTag) {
    return transport::make_transport_with_backend(std::move(post), log, std::move(deviceTag),
                                                  std::make_unique<transport::wrt::WinrtBackend>(transport::Timing{}),
                                                  transport::Timing{});
}

}  // namespace bt
