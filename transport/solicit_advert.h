// ancs-bridge: optional ANCS service-solicitation advertisement
//.
//
// BluetoothLEAdvertisementPublisher with one data section, AD type 0x15, payload = the ANCS
// service UUID in little-endian byte order. Off unless config.solicitAdvert is true; the
// controller asks for it only while the selected iPhone is not connected. Restarted 2 s after
// Stopped / Aborted while still wanted. A failure to start is logged and otherwise ignored.
#pragma once
#include "transport/gatt_link.h"

#include <winrt/Windows.Devices.Bluetooth.Advertisement.h>

namespace bt::transport::wrt {

namespace adv = winrt::Windows::Devices::Bluetooth::Advertisement;

static_assert(static_cast<int32_t>(adv::BluetoothLEAdvertisementPublisherStatus::Stopped) == 4);
static_assert(static_cast<int32_t>(adv::BluetoothLEAdvertisementPublisherStatus::Aborted) == 5);

class SolicitAdvert : public std::enable_shared_from_this<SolicitAdvert> {
public:
    explicit SolicitAdvert(Timing t) : t_(t) {}
    ~SolicitAdvert() { shutdown(); }
    SolicitAdvert(SolicitAdvert const&) = delete;
    SolicitAdvert& operator=(SolicitAdvert const&) = delete;

    void bind(std::shared_ptr<EventsGate> gate) {
        std::lock_guard<std::recursive_mutex> g(m_);
        gate_ = std::move(gate);
    }

    void set(bool on) {
        std::lock_guard<std::recursive_mutex> g(m_);
        if (stopped_) on = false;
        if (on == want_) return;
        want_ = on;
        if (on) start_locked();
        else stop_locked();
    }

    void shutdown() {
        std::lock_guard<std::recursive_mutex> g(m_);
        stopped_ = true;
        want_ = false;
        stop_locked();
    }

private:
    void start_locked() {
        stop_locked();
        uint64_t seq = ++seq_;
        int32_t hr = 0;
        try {
            adv::BluetoothLEAdvertisementPublisher pub;
            adv::BluetoothLEAdvertisementDataSection section;
            section.DataType(kSolicitAdType);
            section.Data(to_buffer(solicit_payload()));
            pub.Advertisement().DataSections().Append(section);
            std::weak_ptr<SolicitAdvert> weak = weak_from_this();
            tok_ = pub.StatusChanged([weak, seq](adv::BluetoothLEAdvertisementPublisher const&,
                                                 adv::BluetoothLEAdvertisementPublisherStatusChangedEventArgs const& a) {
                int32_t status = -1, error = 0;
                try {
                    status = static_cast<int32_t>(a.Status());
                    error = static_cast<int32_t>(a.Error());
                } catch (...) {
                }
                if (auto s = weak.lock()) s->on_status(seq, status, error);
            });
            pub_ = pub;
            pub.Start();
        } catch (...) {
            hr = current_hr();
        }
        if (hr != 0) {
            release_locked();
            report(-1, 0, hr);   // logged and ignored
        }
    }
    void stop_locked() {
        if (!pub_) return;
        try {
            auto st = pub_.Status();
            if (st == adv::BluetoothLEAdvertisementPublisherStatus::Started ||
                st == adv::BluetoothLEAdvertisementPublisherStatus::Waiting)
                pub_.Stop();
        } catch (...) {
        }
        release_locked();
    }
    void release_locked() {
        try {
            if (pub_ && tok_.value) pub_.StatusChanged(tok_);
        } catch (...) {
        }
        tok_ = winrt::event_token{};
        pub_ = nullptr;
        ++seq_;   // late events of the released publisher are ignored
    }
    void on_status(uint64_t seq, int32_t status, int32_t error) {
        std::lock_guard<std::recursive_mutex> g(m_);
        if (seq != seq_) return;
        report(status, error, 0);
        bool ended = status == static_cast<int32_t>(adv::BluetoothLEAdvertisementPublisherStatus::Stopped) ||
                     status == static_cast<int32_t>(adv::BluetoothLEAdvertisementPublisherStatus::Aborted);
        if (ended && want_ && !stopped_) restart_later(shared_from_this(), seq);
    }
    static Detached restart_later(std::shared_ptr<SolicitAdvert> self, uint64_t seq) {
        try {
            co_await sleep_for(self->t_.advertRestartMs, nullptr);
            std::lock_guard<std::recursive_mutex> g(self->m_);
            if (self->want_ && !self->stopped_ && self->seq_ == seq) self->start_locked();
        } catch (...) {
        }
    }
    void report(int32_t status, int32_t error, int32_t hr) {
        if (status == lastStatus_ && error == lastError_ && hr == lastHr_) return;   // no log spam on restart loops
        lastStatus_ = status;
        lastError_ = error;
        lastHr_ = hr;
        if (gate_) gate_->log(LogEvent::advert_state, status, error, hr);
    }

    Timing t_;
    std::recursive_mutex m_;
    std::shared_ptr<EventsGate> gate_;
    adv::BluetoothLEAdvertisementPublisher pub_{nullptr};
    winrt::event_token tok_{};
    uint64_t seq_ = 0;
    bool want_ = false, stopped_ = false;
    int32_t lastStatus_ = -2, lastError_ = 0, lastHr_ = 0;
};

}  // namespace bt::transport::wrt
