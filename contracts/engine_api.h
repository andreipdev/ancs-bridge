#pragma once
#include "contracts/store_api.h"
#include "contracts/transport_api.h"

namespace bt {

struct Request {
    std::string command;                          // e.g. "read", "prepare-dismiss", "config"
    std::map<std::string, std::string> opts;      // option name without "--" -> value; verb under "verb"
};
struct Response {
    int exitCode = 1;
    std::string json;                             // one line of ASCII JSON, no newline
};

struct EngineDeps {
    ITransport* transport = nullptr;
    IStore* store = nullptr;
    IClock* clock = nullptr;
    ITimers* timers = nullptr;
    ILog* log = nullptr;
    BtConfig config;                                              // loaded by the host
    std::function<bool(BtConfig const&)> saveConfig;              // persists a changed configuration
    std::function<void()> requestShutdown;                        // invoked for "service-stop"
    uint64_t processStartTicks = 0;
};

struct IEngine : ITransportSink {
    virtual bool start(std::string& err) = 0;                                     // calls transport->start
    virtual void handle(Request const& req, std::function<void(Response)> done) = 0;   // done exactly once, engine thread
    virtual void shutdown(std::function<void()> done) = 0;                        // stop sessions; store stays open for the host to close
};

std::unique_ptr<IEngine> make_engine(EngineDeps const& deps);                     // bt/engine/engine.h

}  // namespace bt
