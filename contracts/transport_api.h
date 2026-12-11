#pragma once
#include "contracts/runtime_api.h"

namespace bt {

enum class Link : uint8_t {
    stopped = 0, radio_off, no_device, device_ambiguous, waiting, discovering, ancs_missing, access_denied, subscribed
};
struct LinkInfo {
    Link state = Link::stopped;
    uint32_t hresult = 0;             // last error for this state, 0 if none
    uint16_t mtu = 0;
    bool bonded = false, secureConnections = false;
    std::string deviceTag;            // keyed hash of the device id; never an address
    std::wstring deviceId;            // WinRT device id of the selected device (for config.deviceId); not logged
};
enum class WriteResult : uint8_t { ok = 0, att_error, unreachable, invalidated, failed };
enum class ProbeResult : uint8_t { subscribed = 0, cccd_cleared, unreachable, failed };
struct DeviceDesc {
    std::wstring id, name;
    bool paired = false, connected = false, hasAncs = false;
    std::string tag;
};

// Every sink method is invoked on the engine thread.
struct ITransportSink {
    virtual void on_link(LinkInfo const& info) = 0;                  // on every state change; subscribed = new ANCS session
    virtual void on_source(Bytes const& value) = 0;                  // one Notification Source value
    virtual void on_data(Bytes const& fragment) = 0;                 // one Data Source value
    virtual void on_write_done(uint32_t token, WriteResult r, uint8_t attError, uint32_t hresult) = 0;
    virtual void on_probe_done(uint32_t token, ProbeResult r, uint32_t hresult) = 0;
    virtual void on_devices(uint32_t token, std::vector<DeviceDesc> const& devices) = 0;
    virtual ~ITransportSink() = default;
};

// Every method is called on the engine thread and returns without blocking.
struct ITransport {
    virtual void start(ITransportSink& sink, BtConfig const& cfg) = 0;   // uses deviceId, solicitAdvert, forceSessionRestart
    virtual void reconfigure(BtConfig const& cfg) = 0;                   // after a config change
    virtual void restart_session() = 0;                                  // tear down GATT objects, rediscover, resubscribe
    virtual void write_control_point(uint32_t token, Bytes const& command) = 0;   // write with response
    virtual void probe(uint32_t token) = 0;                              // uncached read of the Notification Source CCCD
    virtual void list_devices(uint32_t token) = 0;
    virtual void stop(std::function<void()> done) = 0;                   // unsubscribe, release; done on the engine thread
    virtual ~ITransport() = default;
};

std::unique_ptr<ITransport> make_winrt_transport(Post post, ILog& log,
                                                 std::function<std::string(std::wstring_view)> deviceTag);   // bt/transport/winrt_transport.h

}  // namespace bt
