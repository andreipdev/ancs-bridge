#pragma once
#include "contracts/runtime_api.h"

namespace bt {

enum class Removed : uint8_t { no = 0, cleared_on_phone = 1, gone_at_reconnect = 2, dismissed_by_bridge = 3, superseded = 4 };

struct Item {
    uint64_t seq = 0;                 // assigned by the store, strictly increasing, never reused
    std::string key;                  // "k2" + 20 hex
    std::string contentTag;           // 32 hex
    uint32_t ordinal = 0;
    std::wstring bundleId;            // sanitized
    std::wstring app;                 // redacted, <= 40 units
    uint8_t category = 0, flags = 0;  // latest EventFlags
    std::wstring title, subtitle, preview;                 // REDACTED and truncated; empty when hidden
    bool titleHidden = false, subtitleHidden = false, previewHidden = false, previewTruncated = false;
    std::vector<std::string> redactions;                   // "number", "code", "link", "email", "sensitive_content"
    std::wstring negativeLabel;       // redacted, <= 24 units
    std::string phoneDate;            // "yyyyMMddTHHmmss" as sent by iOS, or empty
    uint64_t firstSeenTicks = 0, lastSeenTicks = 0;        // PC clock, UTC
    bool preExisting = false, synthetic = false;
    uint64_t sessionId = 0;           // binding; 0 = never bound
    uint32_t uid = 0;
    Removed removed = Removed::no;
    uint64_t removedTicks = 0, dismissedTicks = 0;
    uint64_t ackedTicks = 0;          // != 0 => tombstone: app, title, subtitle, preview, negativeLabel are empty
    std::string supersedes;           // key of the previous revision, or empty
};

struct StoreLimits { int retentionHours = 72; int maxUnacked = 2000; int tombstoneDays = 7; int maxTombstones = 5000; };
struct StoreStats {
    uint64_t lastSeq = 0; size_t unacked = 0, tombstones = 0;
    uint64_t oldestUnackedTicks = 0, fileBytes = 0;
};

struct IStore {
    virtual bool open(std::wstring const& dir, std::string& err) = 0;   // creates dir and files; replays; compacts
    virtual Bytes const& hmac_key() const = 0;                          // 32 bytes
    virtual uint64_t append(Item item) = 0;                             // durable before return; returns seq (0 on failure)
    virtual bool update(Item const& item) = 0;                          // by seq; durable before return
    virtual Item const* by_seq(uint64_t seq) const = 0;                 // pointers valid until the next mutating call
    virtual Item const* by_key(std::string_view key) const = 0;
    virtual Item const* by_binding(uint64_t sessionId, uint32_t uid) const = 0;
    virtual std::vector<Item const*> by_content(std::string_view contentTag) const = 0;   // ascending seq, incl. tombstones
    virtual std::vector<Item const*> unacked(uint64_t afterSeq, size_t max) const = 0;    // ascending seq
    virtual void for_each(std::function<void(Item const&)> const& fn) const = 0;
    // Wipes text of the given keys. Returns the number newly acked; already-acked and unknown keys are reported.
    virtual size_t ack(std::vector<std::string> const& keys, uint64_t nowTicks, size_t& alreadyAcked,
                       std::vector<std::string>& unknown) = 0;
    // Retention. Returns the number of unacked items that expired (turned into tombstones).
    virtual size_t purge(uint64_t nowTicks, StoreLimits const& limits) = 0;
    virtual size_t wipe(bool ackedOnly) = 0;                            // "purge --acked" / "purge --all"
    virtual StoreStats stats() const = 0;
    virtual uint64_t get_u64(std::string_view name, uint64_t def) const = 0;   // durable counters
    virtual void set_u64(std::string_view name, uint64_t value) = 0;
    virtual void close() = 0;
    virtual ~IStore() = default;
};

std::unique_ptr<IStore> make_file_store(ILog& log);                                   // bt/store/queue_store.h
bool load_config(std::wstring const& dir, BtConfig& out, std::string& err);           // bt/store/config_file.h
bool save_config(std::wstring const& dir, BtConfig const& c);

}  // namespace bt
