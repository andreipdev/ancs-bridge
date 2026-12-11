#pragma once
#include <cstdint>

// Pipe name: L"\\\\.\\pipe\\ancsbridge-" + string SID of the current user (ConvertSidToStringSidW).
// Mutex name: L"Local\\ancsbridge-" + the same SID.
// With "--instance <suffix>" (tests only; 1..16 of [A-Za-z0-9]) both names get L"-" + suffix appended.
// Pipe security descriptor (SDDL): D:P(A;;GA;;;<user SID>)(A;;GA;;;SY)
// Request frame : u32 LE length N (1..kMaxRequestBytes), N bytes UTF-8 JSON
//                 {"v":2,"command":"<name>","opts":{"<name>":"<value>",...}}
// Response frame: u32 LE length N (1..kMaxResponseBytes), i32 LE exit code, N bytes ASCII JSON (the CLI's output line)
// One request per connection.
namespace bt::ipc {

constexpr uint32_t kProtocolVersion = 2;
constexpr uint32_t kMaxRequestBytes = 65536;
constexpr uint32_t kMaxResponseBytes = 4u * 1024u * 1024u;
constexpr uint32_t kMaxOptionValueBytes = 8192;
constexpr uint32_t kConnectTimeoutMs = 2000, kCallTimeoutMs = 20000, kIdleClientMs = 5000;
constexpr uint32_t kMaxPipeInstances = 4;

// options: space-separated; "name=" takes a value, "name" is a flag (sent as "1"); "verb:" lists allowed verbs.
struct CommandSpec { const char* name; const char* verbs; const char* options; bool agentMayUse; };
inline constexpr CommandSpec kCommands[] = {
    {"status", "", "", true},
    {"read", "", "max= after-seq=", true},
    {"ack", "", "keys=", true},
    {"prepare-dismiss", "", "handle=", true},
    {"dismiss", "", "handle= confirm= reason=", true},
    {"devices", "", "", false},
    {"config", "show set add remove new-marker select-device", "name= value= list= tag= auto", false},
    {"diag", "census", "", false},
    {"purge", "", "all acked", false},
    {"service-stop", "", "", false},
};
// "help" and "version" are answered by the CLI itself.

}  // namespace bt::ipc
