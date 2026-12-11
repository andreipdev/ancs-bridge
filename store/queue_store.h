// ancs-bridge: bt::IStore implemented as the DPAPI-protected append-only journal.
//
// File layout (all integers little-endian):
//   header  : "CBTQ" u32 version(=1)
//   record  : u32 length N | u8 type | u32 CRC-32 of the N payload bytes | N payload bytes
//   payload : CryptProtectData(UTF-8 JSON, entropy "ancsbridge", CRYPTPROTECT_UI_FORBIDDEN), user scope
//   types   : 1 item snapshot (last one per seq wins)
//             2 key/value: {"name":"<n>","value":"<u64>"} or the store's own seq watermark {"lastSeq":"<u64>"}
//             3 item drop: {"seq":"<u64>"}
// All u64 values are written as decimal strings (JSON numbers are doubles). std::string fields
// (key, contentTag, phoneDate, supersedes, redactions) are stored byte-exactly.
//
// Files in the data directory: queue.journal, queue.journal.tmp (only during compaction),
// hmac.key (DPAPI blob of 32 random bytes). hmac.key stays open for the lifetime of the store
// with share mode read-only; that handle is the single-writer lock, so a second open of the same
// directory fails cleanly with "store_in_use".
//
// Durability: every mutating call appends its records with one WriteFile and FlushFileBuffers
// before it returns. A failed write is rolled back by truncation; if even that fails the store
// refuses further writes (broken) instead of appending after a damaged tail.
// Torn tail (short record, bad length, bad CRC) is cut at the last good record on open and logged
// once. A record with a good CRC that cannot be decrypted or parsed is not a torn tail: open
// fails and the file is left untouched.
// Compaction (queue.journal.tmp + ReplaceFileW) runs at open when there is dead data, when the
// file exceeds 4 MiB with at least 256 KiB dead, when it is more than half dead (and >= 64 KiB),
// and after every ack / purge / wipe, so wiped text does not linger in old snapshots on disk.
// Compaction copies the live records' ciphertext (after re-checking each CRC) instead of
// re-protecting them; only a record that fails the check is re-encoded from memory.
//
// Single-threaded by contract: only the engine thread calls the store.
#pragma once
#include "contracts/store_api.h"
#include "store/secure_io.h"
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#include <cmath>
#include <map>
#include <set>
#include <utility>

namespace bt {

// Codes passed as the first integer of LogEvent::store_error (second integer: Win32 error or 0).
enum class StoreError : int64_t {
    dir_create = 1,
    key_open = 2,
    key_invalid = 3,
    key_created_for_existing_journal = 4,
    journal_open = 5,
    journal_read = 6,
    journal_bad_header = 7,
    journal_unreadable = 8,
    journal_record_invalid = 9,
    write_failed = 10,
    rollback_failed = 11,
    compact_failed = 12,
    protect_failed = 13,
    record_too_large = 14,
    duplicate_key = 15,
    invalid_item = 16,
    invalid_name = 17,
    not_writable = 18,
    in_use = 19,
};

namespace store_detail {

namespace wdj = winrt::Windows::Data::Json;

constexpr uint8_t kMagic[4] = {'C', 'B', 'T', 'Q'};
constexpr uint32_t kJournalVersion = 1;
constexpr size_t kHeaderBytes = 8, kRecordHeaderBytes = 9;
constexpr uint32_t kMaxRecordPayload = 1u << 20;                  // 1 MiB per record
constexpr uint64_t kMaxJournalBytes = 512ull << 20;               // refuse to load anything larger
constexpr uint64_t kMaxKeyFileBytes = 4096;
constexpr uint64_t kCompactAboveBytes = 4ull << 20, kCompactMinDeadAbove = 256ull << 10, kCompactMinFileBytes = 64ull << 10;
constexpr uint8_t kRecItem = 1, kRecKv = 2, kRecDrop = 3;
constexpr uint64_t kTicksPerHour = 3600ull * bridge::kTicksPerSecond, kTicksPerDay = 24ull * kTicksPerHour;
constexpr const wchar_t* kJournalName = L"queue.journal";
constexpr const wchar_t* kKeyName = L"hmac.key";

struct BadRecord {};

inline void put_u32(Bytes& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
inline uint32_t get_u32(uint8_t const* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline Bytes header_bytes() {
    Bytes h(kMagic, kMagic + 4);
    put_u32(h, kJournalVersion);
    return h;
}

// std::string fields are opaque bytes: each byte becomes one UTF-16 unit (0..255) and back.
inline std::string bytes_json(std::string_view s) { return bridge::jstr(bridge::widen_ascii(s)); }
inline std::string u64_json(uint64_t v) { return "\"" + std::to_string(v) + "\""; }

inline std::string item_json(Item const& it) {
    std::vector<std::string> red;
    red.reserve(it.redactions.size());
    for (auto const& r : it.redactions) red.push_back(bytes_json(r));
    bridge::JObj o;
    o.raw("seq", u64_json(it.seq))
        .raw("key", bytes_json(it.key))
        .raw("contentTag", bytes_json(it.contentTag))
        .num("ordinal", static_cast<long long>(it.ordinal))
        .str("bundleId", it.bundleId)
        .str("app", it.app)
        .num("category", it.category)
        .num("flags", it.flags)
        .str("title", it.title)
        .str("subtitle", it.subtitle)
        .str("preview", it.preview)
        .boolean("titleHidden", it.titleHidden)
        .boolean("subtitleHidden", it.subtitleHidden)
        .boolean("previewHidden", it.previewHidden)
        .boolean("previewTruncated", it.previewTruncated)
        .raw("redactions", bridge::jarray(red))
        .str("negativeLabel", it.negativeLabel)
        .raw("phoneDate", bytes_json(it.phoneDate))
        .raw("firstSeen", u64_json(it.firstSeenTicks))
        .raw("lastSeen", u64_json(it.lastSeenTicks))
        .boolean("preExisting", it.preExisting)
        .boolean("synthetic", it.synthetic)
        .raw("sessionId", u64_json(it.sessionId))
        .num("uid", static_cast<long long>(it.uid))
        .num("removed", static_cast<int>(it.removed))
        .raw("removedAt", u64_json(it.removedTicks))
        .raw("dismissedAt", u64_json(it.dismissedTicks))
        .raw("ackedAt", u64_json(it.ackedTicks))
        .raw("supersedes", bytes_json(it.supersedes));
    return o.dump();
}

// Accessors that throw BadRecord (or hresult_error from WinRT) on a missing field or wrong type.
inline std::wstring jw(wdj::JsonObject const& o, wchar_t const* n) { return std::wstring(std::wstring_view(o.GetNamedString(n))); }
inline std::string jbytes(winrt::hstring const& h) {
    std::string r;
    r.reserve(h.size());
    for (wchar_t c : h) {
        if (c > 0xFF) throw BadRecord{};
        r.push_back(static_cast<char>(static_cast<uint8_t>(c)));
    }
    return r;
}
inline std::string jb(wdj::JsonObject const& o, wchar_t const* n) { return jbytes(o.GetNamedString(n)); }
inline uint64_t ju64(wdj::JsonObject const& o, wchar_t const* n) {
    uint64_t v = 0;
    if (!bridge::parse_u64(jb(o, n), v, UINT64_MAX)) throw BadRecord{};
    return v;
}
inline uint64_t jnum(wdj::JsonObject const& o, wchar_t const* n, uint64_t maxValue) {
    double d = o.GetNamedNumber(n);
    if (!(d >= 0.0) || d > static_cast<double>(maxValue) || std::floor(d) != d) throw BadRecord{};
    return static_cast<uint64_t>(d);
}
inline bool jbool(wdj::JsonObject const& o, wchar_t const* n) { return o.GetNamedBoolean(n); }

inline wdj::JsonObject parse_object(std::string_view json) {
    wdj::JsonObject o{nullptr};
    if (!wdj::JsonObject::TryParse(winrt::to_hstring(json), o) || !o) throw BadRecord{};
    return o;
}

inline bool parse_item(std::string_view json, Item& it) {
    try {
        auto o = parse_object(json);
        it = Item{};
        it.seq = ju64(o, L"seq");
        it.key = jb(o, L"key");
        it.contentTag = jb(o, L"contentTag");
        it.ordinal = static_cast<uint32_t>(jnum(o, L"ordinal", UINT32_MAX));
        it.bundleId = jw(o, L"bundleId");
        it.app = jw(o, L"app");
        it.category = static_cast<uint8_t>(jnum(o, L"category", 255));
        it.flags = static_cast<uint8_t>(jnum(o, L"flags", 255));
        it.title = jw(o, L"title");
        it.subtitle = jw(o, L"subtitle");
        it.preview = jw(o, L"preview");
        it.titleHidden = jbool(o, L"titleHidden");
        it.subtitleHidden = jbool(o, L"subtitleHidden");
        it.previewHidden = jbool(o, L"previewHidden");
        it.previewTruncated = jbool(o, L"previewTruncated");
        for (auto const& v : o.GetNamedArray(L"redactions")) it.redactions.push_back(jbytes(v.GetString()));
        it.negativeLabel = jw(o, L"negativeLabel");
        it.phoneDate = jb(o, L"phoneDate");
        it.firstSeenTicks = ju64(o, L"firstSeen");
        it.lastSeenTicks = ju64(o, L"lastSeen");
        it.preExisting = jbool(o, L"preExisting");
        it.synthetic = jbool(o, L"synthetic");
        it.sessionId = ju64(o, L"sessionId");
        it.uid = static_cast<uint32_t>(jnum(o, L"uid", UINT32_MAX));
        it.removed = static_cast<Removed>(jnum(o, L"removed", static_cast<uint64_t>(Removed::superseded)));
        it.removedTicks = ju64(o, L"removedAt");
        it.dismissedTicks = ju64(o, L"dismissedAt");
        it.ackedTicks = ju64(o, L"ackedAt");
        it.supersedes = jb(o, L"supersedes");
        return it.seq != 0;
    } catch (...) {
        return false;
    }
}

inline bool valid_kv_name(std::string_view n) {
    if (n.empty() || n.size() > 64) return false;
    for (char c : n)
        if (c < 0x20 || c > 0x7E) return false;
    return true;
}

// Text that ack and expiry remove. Everything else (seq, key, tag, ordinal, bundle id, flags,
// binding, timestamps, removal state) stays in the tombstone.
inline void wipe_text(Item& it) {
    sio::wipe(it.app);
    sio::wipe(it.title);
    sio::wipe(it.subtitle);
    sio::wipe(it.preview);
    sio::wipe(it.negativeLabel);
}
inline bool has_text(Item const& it) {
    return !it.app.empty() || !it.title.empty() || !it.subtitle.empty() || !it.preview.empty() || !it.negativeLabel.empty();
}
inline void scrub(Item& it) {
    wipe_text(it);
    sio::wipe(it.bundleId);
}

}  // namespace store_detail

class FileStore final : public IStore {
public:
    explicit FileStore(ILog& log) : log_(log) {}
    ~FileStore() override { close(); }
    FileStore(FileStore const&) = delete;
    FileStore& operator=(FileStore const&) = delete;

    // ------------------------------------------------------------ open / close
    bool open(std::wstring const& dir, std::string& err) override {
        using namespace store_detail;
        err.clear();
        if (open_) { err = "already_open"; return false; }
        reset_state();
        DWORD e = 0;
        if (!sio::ensure_private_dir(dir, e)) {
            error(StoreError::dir_create, e);
            err = "dir_create_failed";
            return false;
        }
        dir_ = dir;
        journalPath_ = sio::join_path(dir, kJournalName);
        tmpPath_ = journalPath_ + L".tmp";
        keyPath_ = sio::join_path(dir, kKeyName);

        keyFile_.reset(CreateFileW(keyPath_.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!keyFile_.valid()) {
            e = GetLastError();
            bool inUse = e == ERROR_SHARING_VIOLATION || e == ERROR_LOCK_VIOLATION;
            error(inUse ? StoreError::in_use : StoreError::key_open, e);
            err = inUse ? "store_in_use" : "key_open_failed";
            return fail_open();
        }
        bool keyCreated = false;
        if (!load_or_create_key(keyCreated, err)) return fail_open();

        // A compaction that was interrupted after ReplaceFileW removed the old journal leaves the
        // complete, flushed replacement under the temporary name. Any other leftover is garbage.
        if (!sio::file_exists(journalPath_) && sio::file_exists(tmpPath_))
            MoveFileExW(tmpPath_.c_str(), journalPath_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        else if (sio::file_exists(tmpPath_))
            DeleteFileW(tmpPath_.c_str());

        journal_.reset(CreateFileW(journalPath_.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!journal_.valid()) {
            error(StoreError::journal_open, GetLastError());
            err = "journal_open_failed";
            return fail_open();
        }
        if (!replay(err)) return fail_open();
        open_ = true;
        if (keyCreated && !items_.empty()) error(StoreError::key_created_for_existing_journal, 0);
        if (dead_bytes() > 0) compact();
        auto s = stats();
        log_.event(LogEvent::store_open, static_cast<int64_t>(s.unacked), static_cast<int64_t>(s.tombstones),
                   static_cast<int64_t>(fileBytes_));
        return true;
    }

    void close() override {
        journal_.reset();
        keyFile_.reset();
        for (auto& [seq, slot] : items_) store_detail::scrub(slot.item);
        reset_state();
    }

    Bytes const& hmac_key() const override { return key_; }

    // ------------------------------------------------------------ writes
    uint64_t append(Item item) override {
        using namespace store_detail;
        if (!writable()) { error(StoreError::not_writable, 0); return 0; }
        if (item.key.empty()) { error(StoreError::invalid_item, 0); return 0; }
        if (keyIdx_.count(item.key)) { error(StoreError::duplicate_key, 0); return 0; }
        item.seq = lastSeq_ + 1;
        if (item.ackedTicks != 0) wipe_text(item);
        Bytes buf;
        RecPos rec;
        std::string j = item_json(item);
        if (!encode(kRecItem, j, buf, rec, fileBytes_) || !commit(buf)) return 0;
        lastSeq_ = item.seq;
        uint64_t seq = item.seq;
        place(std::move(item), rec);
        maybe_compact(false);
        return seq;
    }

    bool update(Item const& item) override {
        using namespace store_detail;
        if (!writable()) { error(StoreError::not_writable, 0); return false; }
        auto it = items_.find(item.seq);
        if (it == items_.end() || item.key.empty()) { error(StoreError::invalid_item, 0); return false; }
        auto k = keyIdx_.find(item.key);
        if (k != keyIdx_.end() && k->second != item.seq) { error(StoreError::duplicate_key, 0); return false; }
        Item n = item;
        if (n.ackedTicks != 0) wipe_text(n);
        Bytes buf;
        RecPos rec;
        std::string j = item_json(n);
        if (!encode(kRecItem, j, buf, rec, fileBytes_) || !commit(buf)) return false;
        place(std::move(n), rec);
        maybe_compact(false);
        return true;
    }

    size_t ack(std::vector<std::string> const& keys, uint64_t nowTicks, size_t& alreadyAcked,
               std::vector<std::string>& unknown) override {
        using namespace store_detail;
        alreadyAcked = 0;
        unknown.clear();
        std::vector<Item> changed;
        std::set<std::string, std::less<>> inThisCall;
        for (auto const& key : keys) {
            auto k = keyIdx_.find(key);
            if (k == keyIdx_.end()) { unknown.push_back(key); continue; }
            Item const& cur = items_.at(k->second).item;
            if (cur.ackedTicks != 0 || inThisCall.count(key)) { ++alreadyAcked; continue; }
            inThisCall.insert(key);
            Item t = cur;
            wipe_text(t);
            t.ackedTicks = nowTicks ? nowTicks : 1;
            changed.push_back(std::move(t));
        }
        if (changed.empty()) return 0;
        if (!writable()) { error(StoreError::not_writable, 0); return 0; }
        Bytes buf;
        std::vector<RecPos> recs(changed.size());
        for (size_t i = 0; i < changed.size(); ++i) {
            std::string j = item_json(changed[i]);
            if (!encode(kRecItem, j, buf, recs[i], fileBytes_)) return 0;
        }
        if (!commit(buf)) return 0;
        size_t n = changed.size();
        for (size_t i = 0; i < n; ++i) place(std::move(changed[i]), recs[i]);
        maybe_compact(true);
        return n;
    }

    size_t purge(uint64_t nowTicks, StoreLimits const& limits) override {
        using namespace store_detail;
        if (!writable()) { error(StoreError::not_writable, 0); return 0; }
        uint64_t retention = static_cast<uint64_t>(limits.retentionHours < 1 ? 1 : limits.retentionHours) * kTicksPerHour;
        uint64_t tombLife = static_cast<uint64_t>(limits.tombstoneDays < 0 ? 0 : limits.tombstoneDays) * kTicksPerDay;
        size_t maxUnacked = static_cast<size_t>(limits.maxUnacked < 0 ? 0 : limits.maxUnacked);
        size_t maxTomb = static_cast<size_t>(limits.maxTombstones < 0 ? 0 : limits.maxTombstones);

        // 1. expiry by age, 2. expiry by count (oldest first)
        std::set<uint64_t> expire;
        size_t unackedLeft = 0;
        for (auto const& [seq, slot] : items_) {
            Item const& it = slot.item;
            if (it.ackedTicks != 0) continue;
            if (nowTicks > retention && it.firstSeenTicks < nowTicks - retention) expire.insert(seq);
            else ++unackedLeft;
        }
        if (unackedLeft > maxUnacked) {
            size_t over = unackedLeft - maxUnacked;
            for (auto const& [seq, slot] : items_) {
                if (over == 0) break;
                if (slot.item.ackedTicks != 0 || expire.count(seq)) continue;
                expire.insert(seq);
                --over;
            }
        }
        // 3. tombstones (existing and new) 7 days after they were last seen live, 4. cap
        auto lastLive = [](Item const& it) { return it.lastSeenTicks ? it.lastSeenTicks : it.firstSeenTicks; };
        std::set<uint64_t> drop;
        std::vector<std::pair<uint64_t, uint64_t>> tombs;  // (last seen, seq)
        for (auto const& [seq, slot] : items_) {
            Item const& it = slot.item;
            if (it.ackedTicks == 0 && !expire.count(seq)) continue;
            if (nowTicks > tombLife && lastLive(it) < nowTicks - tombLife) drop.insert(seq);
            else tombs.emplace_back(lastLive(it), seq);
        }
        if (tombs.size() > maxTomb) {
            std::sort(tombs.begin(), tombs.end());
            for (size_t i = 0; i < tombs.size() - maxTomb; ++i) drop.insert(tombs[i].second);
        }
        if (expire.empty() && drop.empty()) return 0;

        bool textGone = false;
        Bytes buf;
        std::vector<std::pair<Item, RecPos>> snaps;
        for (uint64_t seq : expire) {
            if (drop.count(seq)) continue;
            Item t = items_.at(seq).item;
            textGone = textGone || has_text(t);
            wipe_text(t);
            t.ackedTicks = nowTicks ? nowTicks : 1;
            RecPos rec;
            std::string j = item_json(t);
            if (!encode(kRecItem, j, buf, rec, fileBytes_)) return 0;
            snaps.emplace_back(std::move(t), rec);
        }
        for (uint64_t seq : drop) {
            textGone = textGone || has_text(items_.at(seq).item);
            RecPos rec;
            std::string j = "{\"seq\":" + u64_json(seq) + "}";
            if (!encode(kRecDrop, j, buf, rec, fileBytes_)) return 0;
        }
        if (!commit(buf)) return 0;
        for (auto& [t, rec] : snaps) place(std::move(t), rec);
        for (uint64_t seq : drop) erase(seq);
        log_.event(LogEvent::store_purge, static_cast<int64_t>(expire.size()), static_cast<int64_t>(drop.size()), 0);
        maybe_compact(textGone);
        return expire.size();
    }

    size_t wipe(bool ackedOnly) override {
        using namespace store_detail;
        if (!writable()) { error(StoreError::not_writable, 0); return 0; }
        std::vector<uint64_t> drop;
        for (auto const& [seq, slot] : items_) {
            if (ackedOnly && slot.item.ackedTicks == 0) continue;
            drop.push_back(seq);
        }
        if (drop.empty()) return 0;
        Bytes buf;
        for (uint64_t seq : drop) {
            RecPos rec;
            std::string j = "{\"seq\":" + u64_json(seq) + "}";
            if (!encode(kRecDrop, j, buf, rec, fileBytes_)) return 0;
        }
        if (!commit(buf)) return 0;
        for (uint64_t seq : drop) erase(seq);
        log_.event(LogEvent::store_purge, 0, static_cast<int64_t>(drop.size()), ackedOnly ? 1 : 2);
        maybe_compact(true);
        return drop.size();
    }

    void set_u64(std::string_view name, uint64_t value) override {
        using namespace store_detail;
        if (!valid_kv_name(name)) { error(StoreError::invalid_name, 0); return; }
        auto it = kv_.find(name);
        if (it != kv_.end() && it->second.value == value) return;
        if (it == kv_.end()) it = kv_.emplace(std::string(name), Kv{}).first;
        it->second.value = value;  // the running engine sees the value even if the disk write fails
        if (!writable()) { error(StoreError::not_writable, 0); return; }
        Bytes buf;
        RecPos rec;
        std::string j = "{\"name\":" + bridge::jstrA(name) + ",\"value\":" + u64_json(value) + "}";
        if (!encode(kRecKv, j, buf, rec, fileBytes_) || !commit(buf)) return;
        liveBytes_ = liveBytes_ - it->second.rec.len + rec.len;
        it->second.rec = rec;
        maybe_compact(false);
    }

    // ------------------------------------------------------------ reads
    Item const* by_seq(uint64_t seq) const override {
        auto it = items_.find(seq);
        return it == items_.end() ? nullptr : &it->second.item;
    }
    Item const* by_key(std::string_view key) const override {
        auto k = keyIdx_.find(key);
        return k == keyIdx_.end() ? nullptr : by_seq(k->second);
    }
    Item const* by_binding(uint64_t sessionId, uint32_t uid) const override {
        if (sessionId == 0) return nullptr;
        auto b = bindIdx_.find({sessionId, uid});
        if (b == bindIdx_.end() || b->second.empty()) return nullptr;
        return by_seq(*b->second.rbegin());  // newest claimant if several items carry the binding
    }
    std::vector<Item const*> by_content(std::string_view contentTag) const override {
        std::vector<Item const*> r;
        auto c = tagIdx_.find(contentTag);
        if (c == tagIdx_.end()) return r;
        for (uint64_t seq : c->second) r.push_back(by_seq(seq));
        return r;
    }
    std::vector<Item const*> unacked(uint64_t afterSeq, size_t max) const override {
        std::vector<Item const*> r;
        if (max == 0) return r;
        for (auto it = items_.upper_bound(afterSeq); it != items_.end(); ++it) {
            if (it->second.item.ackedTicks != 0) continue;
            r.push_back(&it->second.item);
            if (r.size() >= max) break;
        }
        return r;
    }
    void for_each(std::function<void(Item const&)> const& fn) const override {
        for (auto const& [seq, slot] : items_) fn(slot.item);
    }
    StoreStats stats() const override {
        StoreStats s;
        s.lastSeq = lastSeq_;
        s.fileBytes = fileBytes_;
        for (auto const& [seq, slot] : items_) {
            Item const& it = slot.item;
            if (it.ackedTicks != 0) { ++s.tombstones; continue; }
            ++s.unacked;
            if (s.oldestUnackedTicks == 0 || it.firstSeenTicks < s.oldestUnackedTicks) s.oldestUnackedTicks = it.firstSeenTicks;
        }
        return s;
    }
    uint64_t get_u64(std::string_view name, uint64_t def) const override {
        auto it = kv_.find(name);
        return it == kv_.end() ? def : it->second.value;
    }

    // ------------------------------------------------------------ diagnostics (not in IStore)
    bool is_open() const { return open_; }
    bool broken() const { return broken_; }
    uint64_t file_bytes() const { return fileBytes_; }
    uint64_t dead_bytes() const { return fileBytes_ > liveBytes_ ? fileBytes_ - liveBytes_ : 0; }
    std::wstring const& journal_path() const { return journalPath_; }
    bool compact_now() { return writable() && compact(); }

private:
    struct RecPos {  // where the current record of an item / counter lives in the journal
        uint64_t off = 0, len = 0;
    };
    struct Slot {
        Item item;
        RecPos rec;
    };
    struct Kv {
        uint64_t value = 0;
        RecPos rec;
    };

    ILog& log_;
    bool open_ = false, broken_ = false;
    std::wstring dir_, journalPath_, tmpPath_, keyPath_;
    sio::FileHandle keyFile_, journal_;
    Bytes key_;
    uint64_t lastSeq_ = 0, fileBytes_ = 0, liveBytes_ = 0;
    RecPos watermark_;
    std::map<uint64_t, Slot> items_;
    std::map<std::string, Kv, std::less<>> kv_;
    std::map<std::string, uint64_t, std::less<>> keyIdx_;
    std::map<std::string, std::set<uint64_t>, std::less<>> tagIdx_;
    std::map<std::pair<uint64_t, uint32_t>, std::set<uint64_t>> bindIdx_;

    void error(StoreError e, DWORD win32) { log_.event(LogEvent::store_error, static_cast<int64_t>(e), static_cast<int64_t>(win32)); }
    bool writable() const { return open_ && !broken_ && journal_.valid(); }

    void reset_state() {
        open_ = broken_ = false;
        sio::wipe(key_);
        lastSeq_ = fileBytes_ = liveBytes_ = 0;
        watermark_ = RecPos{};
        items_.clear();
        kv_.clear();
        keyIdx_.clear();
        tagIdx_.clear();
        bindIdx_.clear();
    }
    bool fail_open() {
        journal_.reset();
        keyFile_.reset();
        reset_state();
        return false;
    }

    // ------------------------------------------------------------ indexes
    void index_add(Item const& it) {
        keyIdx_[it.key] = it.seq;
        tagIdx_[it.contentTag].insert(it.seq);
        if (it.sessionId != 0) bindIdx_[{it.sessionId, it.uid}].insert(it.seq);
    }
    void index_remove(Item const& it) {
        auto k = keyIdx_.find(it.key);
        if (k != keyIdx_.end() && k->second == it.seq) keyIdx_.erase(k);
        auto t = tagIdx_.find(it.contentTag);
        if (t != tagIdx_.end()) {
            t->second.erase(it.seq);
            if (t->second.empty()) tagIdx_.erase(t);
        }
        if (it.sessionId != 0) {
            auto b = bindIdx_.find({it.sessionId, it.uid});
            if (b != bindIdx_.end()) {
                b->second.erase(it.seq);
                if (b->second.empty()) bindIdx_.erase(b);
            }
        }
    }
    void place(Item&& it, RecPos rec) {
        auto f = items_.find(it.seq);
        if (f != items_.end()) {
            liveBytes_ -= f->second.rec.len;
            index_remove(f->second.item);
            store_detail::scrub(f->second.item);
            f->second.item = std::move(it);
            f->second.rec = rec;
            index_add(f->second.item);
        } else {
            uint64_t seq = it.seq;
            auto& slot = items_[seq];
            slot.item = std::move(it);
            slot.rec = rec;
            index_add(slot.item);
        }
        liveBytes_ += rec.len;
    }
    void erase(uint64_t seq) {
        auto f = items_.find(seq);
        if (f == items_.end()) return;
        liveBytes_ -= f->second.rec.len;
        index_remove(f->second.item);
        store_detail::scrub(f->second.item);
        items_.erase(f);
    }

    // ------------------------------------------------------------ key file
    bool load_or_create_key(bool& created, std::string& err) {
        using namespace store_detail;
        created = false;
        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(keyFile_.get(), &sz)) {
            error(StoreError::key_open, GetLastError());
            err = "key_open_failed";
            return false;
        }
        if (sz.QuadPart == 0) {  // new, or a creation that never got its content: make a key
            try {
                key_ = bridge::random_bytes(32);
            } catch (...) {
                key_.clear();
            }
            auto blob = key_.size() == 32 ? sio::dpapi_protect(key_.data(), key_.size(), sio::kKeyEntropy) : std::nullopt;
            LARGE_INTEGER zero{};
            if (!blob || !SetFilePointerEx(keyFile_.get(), zero, nullptr, FILE_BEGIN) ||
                !sio::write_all(keyFile_.get(), blob->data(), blob->size()) || !SetEndOfFile(keyFile_.get()) ||
                !FlushFileBuffers(keyFile_.get())) {
                error(StoreError::key_open, GetLastError());
                err = "key_create_failed";
                return false;
            }
            created = true;
            return true;
        }
        Bytes blob;
        if (static_cast<uint64_t>(sz.QuadPart) > kMaxKeyFileBytes || !sio::read_all(keyFile_.get(), static_cast<uint64_t>(sz.QuadPart), blob)) {
            error(StoreError::key_invalid, 0);
            err = "hmac_key_invalid";
            return false;
        }
        auto plain = sio::dpapi_unprotect(blob.data(), blob.size(), sio::kKeyEntropy);
        if (!plain || plain->size() != 32) {
            error(StoreError::key_invalid, plain ? 0 : GetLastError());
            if (plain) sio::wipe(*plain);
            err = "hmac_key_invalid";
            return false;
        }
        key_ = std::move(*plain);
        return true;
    }

    // ------------------------------------------------------------ records
    // Protects json (and wipes it), appends the framed record to out. pos.off assumes out will be
    // written at file offset base.
    bool encode(uint8_t type, std::string& json, Bytes& out, RecPos& pos, uint64_t base) {
        using namespace store_detail;
        auto blob = sio::dpapi_protect(json, sio::kJournalEntropy);
        sio::wipe(json);
        if (!blob) { error(StoreError::protect_failed, GetLastError()); return false; }
        if (blob->size() > kMaxRecordPayload) { error(StoreError::record_too_large, 0); return false; }
        uint32_t len = static_cast<uint32_t>(blob->size());
        pos.off = base + out.size();
        pos.len = kRecordHeaderBytes + len;
        put_u32(out, len);
        out.push_back(type);
        put_u32(out, sio::crc32(*blob));
        out.insert(out.end(), blob->begin(), blob->end());
        return true;
    }

    // Appends buf at the end of the journal and flushes. On failure the file is cut back to its
    // previous length; if that is impossible the store stops writing.
    bool commit(Bytes const& buf) {
        if (buf.empty()) return true;
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(fileBytes_);
        if (SetFilePointerEx(journal_.get(), pos, nullptr, FILE_BEGIN) && sio::write_all(journal_.get(), buf.data(), buf.size()) &&
            FlushFileBuffers(journal_.get())) {
            fileBytes_ += buf.size();
            return true;
        }
        error(StoreError::write_failed, GetLastError());
        if (!SetFilePointerEx(journal_.get(), pos, nullptr, FILE_BEGIN) || !SetEndOfFile(journal_.get()) ||
            !FlushFileBuffers(journal_.get())) {
            error(StoreError::rollback_failed, GetLastError());
            broken_ = true;
        }
        return false;
    }

    bool apply_record(uint8_t type, std::string_view json, RecPos rec) {
        using namespace store_detail;
        if (type == kRecItem) {
            Item it;
            if (!parse_item(json, it)) return false;
            if (it.seq > lastSeq_) lastSeq_ = it.seq;
            place(std::move(it), rec);
            return true;
        }
        try {
            auto o = parse_object(json);
            if (type == kRecKv) {
                if (o.HasKey(L"lastSeq")) {
                    uint64_t v = ju64(o, L"lastSeq");
                    if (v > lastSeq_) lastSeq_ = v;
                    liveBytes_ = liveBytes_ - watermark_.len + rec.len;
                    watermark_ = rec;
                    return true;
                }
                std::string name = jb(o, L"name");
                if (!valid_kv_name(name)) return false;
                uint64_t v = ju64(o, L"value");
                Kv& kv = kv_[name];
                liveBytes_ = liveBytes_ - kv.rec.len + rec.len;
                kv.value = v;
                kv.rec = rec;
                return true;
            }
            if (type == kRecDrop) {
                uint64_t seq = ju64(o, L"seq");
                if (seq == 0) return false;
                if (seq > lastSeq_) lastSeq_ = seq;
                erase(seq);
                return true;
            }
        } catch (...) {
        }
        return false;
    }

    bool replay(std::string& err) {
        using namespace store_detail;
        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(journal_.get(), &sz)) {
            error(StoreError::journal_read, GetLastError());
            err = "journal_read_failed";
            return false;
        }
        if (static_cast<uint64_t>(sz.QuadPart) > kMaxJournalBytes) {
            error(StoreError::journal_read, ERROR_FILE_TOO_LARGE);
            err = "journal_too_large";
            return false;
        }
        Bytes data;
        LARGE_INTEGER zero{};
        if (!SetFilePointerEx(journal_.get(), zero, nullptr, FILE_BEGIN) ||
            !sio::read_all(journal_.get(), static_cast<uint64_t>(sz.QuadPart), data)) {
            error(StoreError::journal_read, GetLastError());
            err = "journal_read_failed";
            return false;
        }
        Bytes const hdr = header_bytes();
        if (data.size() < kHeaderBytes) {
            // Empty, or a creation torn inside the header: start a fresh journal.
            if (!std::equal(data.begin(), data.end(), hdr.begin())) {
                error(StoreError::journal_bad_header, 0);
                err = "journal_bad_header";
                return false;
            }
            if (!SetFilePointerEx(journal_.get(), zero, nullptr, FILE_BEGIN) || !SetEndOfFile(journal_.get()) ||
                !sio::write_all(journal_.get(), hdr.data(), hdr.size()) || !FlushFileBuffers(journal_.get())) {
                error(StoreError::write_failed, GetLastError());
                err = "journal_write_failed";
                return false;
            }
            if (!data.empty()) log_.event(LogEvent::store_torn_tail, 0, static_cast<int64_t>(data.size()));
            fileBytes_ = liveBytes_ = kHeaderBytes;
            return true;
        }
        if (!std::equal(hdr.begin(), hdr.begin() + 4, data.begin())) {
            error(StoreError::journal_bad_header, 0);
            err = "journal_bad_header";
            return false;
        }
        if (get_u32(data.data() + 4) != kJournalVersion) {
            error(StoreError::journal_bad_header, get_u32(data.data() + 4));
            err = "journal_version_unsupported";
            return false;
        }
        liveBytes_ = kHeaderBytes;
        size_t pos = kHeaderBytes, n = data.size();
        while (pos < n) {
            if (n - pos < kRecordHeaderBytes) break;
            uint32_t len = get_u32(data.data() + pos);
            uint8_t type = data[pos + 4];
            uint32_t crc = get_u32(data.data() + pos + 5);
            if (len == 0 || len > kMaxRecordPayload || len > n - pos - kRecordHeaderBytes) break;
            uint8_t const* payload = data.data() + pos + kRecordHeaderBytes;
            if (sio::crc32(payload, len) != crc) break;
            if (type < kRecItem || type > kRecDrop) {
                error(StoreError::journal_record_invalid, static_cast<DWORD>(pos));
                err = "journal_record_invalid";
                return false;
            }
            auto plain = sio::dpapi_unprotect(payload, len, sio::kJournalEntropy);
            if (!plain) {
                error(StoreError::journal_unreadable, GetLastError());
                err = "journal_unreadable";
                return false;
            }
            std::string json(plain->begin(), plain->end());
            sio::wipe(*plain);
            bool ok = apply_record(type, json, RecPos{pos, kRecordHeaderBytes + len});
            sio::wipe(json);
            if (!ok) {
                error(StoreError::journal_record_invalid, static_cast<DWORD>(pos));
                err = "journal_record_invalid";
                return false;
            }
            pos += kRecordHeaderBytes + len;
        }
        if (pos < n) {
            LARGE_INTEGER cut{};
            cut.QuadPart = static_cast<LONGLONG>(pos);
            if (!SetFilePointerEx(journal_.get(), cut, nullptr, FILE_BEGIN) || !SetEndOfFile(journal_.get()) ||
                !FlushFileBuffers(journal_.get())) {
                error(StoreError::write_failed, GetLastError());
                err = "journal_write_failed";
                return false;
            }
            log_.event(LogEvent::store_torn_tail, static_cast<int64_t>(pos), static_cast<int64_t>(n - pos));
        }
        fileBytes_ = pos;
        return true;
    }

    // ------------------------------------------------------------ compaction
    void maybe_compact(bool textRemoved) {
        using namespace store_detail;
        uint64_t dead = dead_bytes();
        if (dead == 0) return;
        if (textRemoved || (fileBytes_ > kCompactAboveBytes && dead >= kCompactMinDeadAbove) ||
            (fileBytes_ >= kCompactMinFileBytes && dead * 2 > fileBytes_))
            compact();
    }

    bool compact() {
        using namespace store_detail;
        // The current journal, to copy live ciphertext from. If it cannot be read every record is
        // re-encoded from memory instead.
        Bytes cur;
        LARGE_INTEGER zero{};
        if (!SetFilePointerEx(journal_.get(), zero, nullptr, FILE_BEGIN) || !sio::read_all(journal_.get(), fileBytes_, cur) ||
            cur.size() != fileBytes_)
            cur.clear();
        Bytes out = header_bytes();
        // Copies the record at rec if it is intact, otherwise encodes it again from json().
        auto carry = [&](RecPos rec, uint8_t type, auto json, RecPos& moved) -> bool {
            if (rec.len >= kRecordHeaderBytes && rec.off + rec.len <= cur.size() && cur[rec.off + 4] == type &&
                get_u32(cur.data() + rec.off) == rec.len - kRecordHeaderBytes &&
                sio::crc32(cur.data() + rec.off + kRecordHeaderBytes, rec.len - kRecordHeaderBytes) ==
                    get_u32(cur.data() + rec.off + 5)) {
                moved = RecPos{out.size(), rec.len};
                out.insert(out.end(), cur.begin() + static_cast<std::ptrdiff_t>(rec.off),
                           cur.begin() + static_cast<std::ptrdiff_t>(rec.off + rec.len));
                return true;
            }
            std::string j = json();
            return encode(type, j, out, moved, 0);
        };
        RecPos wm;
        std::string j = "{\"lastSeq\":" + u64_json(lastSeq_) + "}";
        bool ok = encode(kRecKv, j, out, wm, 0);
        std::vector<RecPos> kvRec, itemRec;
        kvRec.reserve(kv_.size());
        itemRec.reserve(items_.size());
        for (auto const& [name, kv] : kv_) {
            if (!ok) break;
            RecPos m;
            auto const& nm = name;
            uint64_t v = kv.value;
            ok = carry(kv.rec, kRecKv, [&] { return "{\"name\":" + bridge::jstrA(nm) + ",\"value\":" + u64_json(v) + "}"; }, m);
            kvRec.push_back(m);
        }
        for (auto const& [seq, slot] : items_) {
            if (!ok) break;
            RecPos m;
            Item const& it = slot.item;
            ok = carry(slot.rec, kRecItem, [&] { return item_json(it); }, m);
            itemRec.push_back(m);
        }
        if (!ok) {
            error(StoreError::compact_failed, 0);
            return false;
        }
        uint64_t before = fileBytes_;
        journal_.reset();  // ReplaceFileW needs the old journal closed; hmac.key still holds the lock
        DWORD e = 0;
        ok = sio::atomic_write_file(journalPath_, out.data(), out.size(), e);
        journal_.reset(CreateFileW(journalPath_.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!journal_.valid()) {
            error(StoreError::compact_failed, GetLastError());
            broken_ = true;
            return false;
        }
        if (!ok) {
            error(StoreError::compact_failed, e);
            return false;  // old journal unchanged and reopened
        }
        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(journal_.get(), &sz) || static_cast<uint64_t>(sz.QuadPart) != out.size()) {
            error(StoreError::compact_failed, GetLastError());
            broken_ = true;
            return false;
        }
        fileBytes_ = liveBytes_ = out.size();
        watermark_ = wm;
        size_t i = 0;
        for (auto& [name, kv] : kv_) kv.rec = kvRec[i++];
        i = 0;
        for (auto& [seq, slot] : items_) slot.rec = itemRec[i++];
        log_.event(LogEvent::store_compact, static_cast<int64_t>(before), static_cast<int64_t>(fileBytes_));
        return true;
    }
};

inline std::unique_ptr<IStore> make_file_store(ILog& log) { return std::make_unique<FileStore>(log); }

}  // namespace bt
