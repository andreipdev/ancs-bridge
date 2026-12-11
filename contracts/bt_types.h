#pragma once
#include "core/bridge_core.h"   // read-only reuse; never edit
#include <functional>
#include <map>
#include <memory>

namespace bt {

using bridge::Bytes;

constexpr const char* kSchema = "ancs-bridge/1";
constexpr const char* kVersion = "0.1.0";

// ---- ANCS wire values (Apple ANCS specification, appendix)
enum class EventId : uint8_t { Added = 0, Modified = 1, Removed = 2 };
namespace evflag {
constexpr uint8_t Silent = 0x01, Important = 0x02, PreExisting = 0x04, PositiveAction = 0x08, NegativeAction = 0x10;
}
enum class Cmd : uint8_t { GetNotificationAttributes = 0, GetAppAttributes = 1, PerformNotificationAction = 2 };
enum class Attr : uint8_t {
    AppIdentifier = 0, Title = 1, Subtitle = 2, Message = 3, MessageSize = 4, Date = 5,
    PositiveActionLabel = 6, NegativeActionLabel = 7
};
enum class Action : uint8_t { Positive = 0, Negative = 1 };
namespace atterr {
constexpr uint8_t UnknownCommand = 0xA0, InvalidCommand = 0xA1, InvalidParameter = 0xA2, ActionFailed = 0xA3;
}
namespace category {
constexpr uint8_t Other = 0, IncomingCall = 1, MissedCall = 2, Voicemail = 3, Social = 4, Schedule = 5, Email = 6,
                  News = 7, HealthAndFitness = 8, BusinessAndFinance = 9, Location = 10, Entertainment = 11;
}
constexpr uint16_t kReqTitleBytes = 128, kReqSubtitleBytes = 128, kReqMessageBytes = 512;

struct SourceEvent {
    EventId event = EventId::Added;
    uint8_t flags = 0, category = 0, categoryCount = 0;
    uint32_t uid = 0;
};
struct AttrRequest { Attr id = Attr::AppIdentifier; uint16_t maxLen = 0; };  // maxLen only for Title/Subtitle/Message
struct AttrValue { uint8_t id = 0; std::string utf8; };                      // bytes exactly as received
struct NotificationAttrs { uint32_t uid = 0; std::vector<AttrValue> values; };
struct AppAttrs { std::string appId; std::vector<AttrValue> values; };

// ---- limits
constexpr size_t kMaxSubtitleChars = 64, kMaxLabelChars = 24, kMaxBundleIdChars = 155;
constexpr int kMaxReadItems = 200, kDefaultReadItems = 50, kMaxAckKeys = 200;
constexpr int kMaxCatchupFetch = 200;
constexpr uint32_t kCommandTimeoutMs = 5000, kRemovalWaitMs = 5000, kProbeIdleMs = 120000;
constexpr uint32_t kCatchupQuietMs = 1500, kCatchupCapMs = 60000;

// ---- configuration (config.json in the data directory)
struct BtConfig {
    std::wstring mode = L"synthetic";                 // synthetic | live
    std::wstring marker;                              // NOTIF-TEST-XXXXXX
    bool allowAllApps = false;
    std::vector<std::wstring> allowedBundleIds;       // used when allowAllApps is false
    std::vector<std::wstring> blockedBundleIds;       // never stored
    // The program is a mechanism; dismiss policy belongs to the calling agent and its user.
    // No built-in restrictions: any app, any category, any label.
    std::wstring dismiss = L"disabled";               // disabled | synthetic-only | enabled (fresh installs start disabled)
    bool iphoneDismissVerified = false;               // informational only; never gates dismissal
    std::vector<std::wstring> allowedNegativeLabels;  // empty = any label (optional user restriction)
    std::vector<std::wstring> protectedBundleIds;     // empty = nothing protected (optional user restriction)
    int maxDismissPerHour = 0, maxDismissPerDay = 0;  // 0 = unlimited (optional user restriction)
    int handleTtlSeconds = 900;                       // 30..3600
    int retentionHours = 72;                          // 1..168
    int maxUnacked = 2000;                            // 100..5000
    std::wstring deviceId;                            // WinRT device id of the chosen iPhone; empty = auto when unique
    bool solicitAdvert = false;
    bool forceSessionRestart = true;
};

using Post = std::function<void(std::function<void()>)>;   // run the task on the engine thread

}  // namespace bt
