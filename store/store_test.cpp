// Store offline tests: secure I/O primitives, the journal queue store and config.json.
// Every file is created under build\store\tmp\ (next to this executable). No Bluetooth.
#include "store/queue_store.h"
#include "store/config_file.h"
#include "core/test_run.h"
#include <array>
#include <filesystem>

using namespace bt;
namespace fs = std::filesystem;

namespace {

// ---------------------------------------------------------------- fixtures
struct RecLog final : ILog {
    std::map<LogEvent, int> counts;
    std::vector<int64_t> errors;  // StoreError codes
    void event(LogEvent e, int64_t a, int64_t, int64_t) override {
        ++counts[e];
        if (e == LogEvent::store_error) errors.push_back(a);
    }
    void audit_dismiss(std::string_view, std::wstring_view, std::string_view) override {}
    int n(LogEvent e) const {
        auto it = counts.find(e);
        return it == counts.end() ? 0 : it->second;
    }
};

std::wstring g_root;  // ...\build\store\tmp

std::wstring fresh(std::wstring const& name) {
    std::wstring p = g_root + L"\\" + name;
    std::error_code ec;
    fs::remove_all(p, ec);
    return p;
}

Bytes read_bytes(std::wstring const& path) {
    Bytes b;
    DWORD e = 0;
    if (!sio::read_file(path, b, 1ull << 30, e)) b.clear();
    return b;
}
bool write_bytes(std::wstring const& path, Bytes const& b) {
    sio::FileHandle h(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    return h.valid() && sio::write_all(h.get(), b.data(), b.size());
}
bool contains(Bytes const& hay, Bytes const& needle) {
    if (needle.empty() || hay.size() < needle.size()) return false;
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}
Bytes utf8_bytes(std::wstring_view w) {
    std::string s = bridge::utf8(w);
    return Bytes(s.begin(), s.end());
}
Bytes utf16_bytes(std::wstring_view w) {
    auto p = reinterpret_cast<uint8_t const*>(w.data());
    return Bytes(p, p + w.size() * sizeof(wchar_t));
}

constexpr uint64_t kBase = 134100000000000000ULL;  // a fixed "now" in 2025, 100 ns ticks
constexpr uint64_t kSec = bridge::kTicksPerSecond, kHour = 3600 * kSec, kDay = 24 * kHour;

std::string key_of(int i) {
    char b[32];
    sprintf_s(b, "k2%020d", i);
    return b;
}
std::string tag_of(int g) {
    char b[40];
    sprintf_s(b, "%032x", g);
    return b;
}
std::wstring num4(int i) {
    wchar_t b[16];
    swprintf_s(b, L"%04d", i);
    return b;
}

Item sample(int i) {
    Item it;
    it.key = key_of(i);
    it.contentTag = tag_of(i % 3);
    it.ordinal = static_cast<uint32_t>(i);
    it.bundleId = L"com.example.app" + std::to_wstring(i % 4);
    it.app = L"Caf\u00e9 ZQX-APP-" + num4(i);
    it.category = static_cast<uint8_t>(i % 12);
    it.flags = static_cast<uint8_t>(evflag::NegativeAction | (i % 2 ? evflag::PreExisting : 0));
    it.title = L"ZQX-TITLE-" + num4(i) + L" \u00fcber \U0001F600";
    it.subtitle = L"ZQX-SUBTITLE-" + num4(i) + L" \u4e2d\u6587";
    it.preview = L"ZQX-PREVIEW-" + num4(i) + L" up to [number]% off \"quoted\" back\\slash\u2026";
    it.titleHidden = i % 5 == 1;
    it.subtitleHidden = i % 5 == 2;
    it.previewHidden = i % 5 == 3;
    it.previewTruncated = i % 2 == 0;
    it.redactions = {"number", "link"};
    it.negativeLabel = L"ZQX-LABEL-" + num4(i);
    it.phoneDate = "20261211T145839";
    it.firstSeenTicks = kBase + static_cast<uint64_t>(i) * 10 * kSec;
    it.lastSeenTicks = it.firstSeenTicks + 5 * kSec;
    it.preExisting = i % 2 == 1;
    it.synthetic = i % 3 == 0;
    it.sessionId = 7;
    it.uid = 1000u + static_cast<uint32_t>(i);
    it.removed = i % 4 == 0 ? Removed::cleared_on_phone : Removed::no;
    it.removedTicks = it.removed == Removed::no ? 0 : it.firstSeenTicks + 60 * kSec;
    it.dismissedTicks = i % 7 == 0 ? it.firstSeenTicks + 61 * kSec : 0;
    it.supersedes = i > 1 ? key_of(i - 1) : "";
    return it;
}

bool same(Item const& a, Item const& b) {
    return a.seq == b.seq && a.key == b.key && a.contentTag == b.contentTag && a.ordinal == b.ordinal && a.bundleId == b.bundleId &&
           a.app == b.app && a.category == b.category && a.flags == b.flags && a.title == b.title && a.subtitle == b.subtitle &&
           a.preview == b.preview && a.titleHidden == b.titleHidden && a.subtitleHidden == b.subtitleHidden &&
           a.previewHidden == b.previewHidden && a.previewTruncated == b.previewTruncated && a.redactions == b.redactions &&
           a.negativeLabel == b.negativeLabel && a.phoneDate == b.phoneDate && a.firstSeenTicks == b.firstSeenTicks &&
           a.lastSeenTicks == b.lastSeenTicks && a.preExisting == b.preExisting && a.synthetic == b.synthetic &&
           a.sessionId == b.sessionId && a.uid == b.uid && a.removed == b.removed && a.removedTicks == b.removedTicks &&
           a.dismissedTicks == b.dismissedTicks && a.ackedTicks == b.ackedTicks && a.supersedes == b.supersedes;
}

std::vector<Item> snapshot(IStore const& s) {
    std::vector<Item> v;
    s.for_each([&](Item const& it) { v.push_back(it); });
    return v;
}
bool same_all(std::vector<Item> const& a, std::vector<Item> const& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (!same(a[i], b[i])) return false;
    return true;
}

struct Rec { size_t off, total; uint8_t type; };
std::vector<Rec> records(Bytes const& j) {
    std::vector<Rec> r;
    size_t pos = 8;
    while (pos + 9 <= j.size()) {
        uint32_t len = store_detail::get_u32(j.data() + pos);
        if (pos + 9 + len > j.size()) break;
        r.push_back({pos, 9 + static_cast<size_t>(len), j[pos + 4]});
        pos += 9 + len;
    }
    return r;
}
// Decrypts every record of a journal file (the test knows the entropy) and returns the JSON texts.
std::vector<std::string> plaintexts(Bytes const& j) {
    std::vector<std::string> out;
    for (auto const& r : records(j)) {
        auto p = sio::dpapi_unprotect(j.data() + r.off + 9, r.total - 9, sio::kJournalEntropy);
        out.push_back(p ? std::string(p->begin(), p->end()) : std::string("<undecryptable>"));
    }
    return out;
}
bool any_contains(std::vector<std::string> const& texts, std::string_view needle) {
    for (auto const& t : texts)
        if (t.find(needle) != std::string::npos) return true;
    return false;
}
Bytes make_record(uint8_t type, Bytes const& payload) {
    Bytes r;
    store_detail::put_u32(r, static_cast<uint32_t>(payload.size()));
    r.push_back(type);
    store_detail::put_u32(r, sio::crc32(payload));
    r.insert(r.end(), payload.begin(), payload.end());
    return r;
}
std::vector<std::wstring> dir_names(std::wstring const& dir) {
    std::vector<std::wstring> v;
    std::error_code ec;
    for (auto const& e : fs::directory_iterator(dir, ec)) v.push_back(e.path().filename().wstring());
    std::sort(v.begin(), v.end());
    return v;
}
std::wstring journal(std::wstring const& dir) { return dir + L"\\queue.journal"; }

// ---------------------------------------------------------------- secure_io
void test_secure_io(bridge::TestRun& t) {
    const char* v = "123456789";
    t.check(sio::crc32(reinterpret_cast<uint8_t const*>(v), 9) == 0xCBF43926u, "crc32.check_value");
    t.check(sio::crc32(nullptr, 0) == 0u, "crc32.empty");

    std::string secret = "ZQX-DPAPI-SECRET payload";
    auto blob = sio::dpapi_protect(secret, sio::kJournalEntropy);
    auto back = blob ? sio::dpapi_unprotect(blob->data(), blob->size(), sio::kJournalEntropy) : std::nullopt;
    t.check(blob && back && std::string(back->begin(), back->end()) == secret, "dpapi.roundtrip");
    t.check(blob && !contains(*blob, Bytes(secret.begin(), secret.end())), "dpapi.no_plaintext");
    t.check(blob && !sio::dpapi_unprotect(blob->data(), blob->size(), "other-entropy") &&
                !sio::dpapi_unprotect(blob->data(), blob->size(), sio::kKeyEntropy),
            "dpapi.other_entropy_rejected");
    bool tamperRejected = false;
    if (blob) {
        Bytes x = *blob;
        x[x.size() / 2] ^= 0x40;
        tamperRejected = !sio::dpapi_unprotect(x.data(), x.size(), sio::kJournalEntropy);
    }
    t.check(tamperRejected, "dpapi.tamper_rejected");

    std::wstring dir = fresh(L"sio");
    DWORD e = 0;
    t.check(sio::ensure_private_dir(dir + L"\\inner", e) && fs::is_directory(dir + L"\\inner"), "dir.create_with_parents");
    auto sid = sio::current_user_sid();
    std::wstring sd = sio::dacl_sddl(dir + L"\\inner");
    size_t aces = static_cast<size_t>(std::count(sd.begin(), sd.end(), L'('));
    t.check(sid && sd.rfind(L"D:P", 0) == 0 && aces == 2 && sd.find(*sid) != std::wstring::npos &&
                sd.find(L";;;SY)") != std::wstring::npos && sd.find(L"OICI") != std::wstring::npos,
            "dir.protected_dacl_user_and_system_only");
    t.check(sio::ensure_private_dir(dir + L"\\inner", e), "dir.existing_ok");
    write_bytes(dir + L"\\afile", Bytes{1});
    t.check(!sio::ensure_private_dir(dir + L"\\afile", e) && e == ERROR_DIRECTORY, "dir.rejects_file");

    std::wstring f = dir + L"\\inner\\atomic.txt";
    bool w1 = sio::atomic_write_file(f, "first", e);
    bool w2 = sio::atomic_write_file(f, "second!", e);
    Bytes got = read_bytes(f);
    t.check(w1 && w2 && std::string(got.begin(), got.end()) == "second!" && !sio::file_exists(f + L".tmp"), "atomic.replace");
    t.check(!sio::atomic_write_file(dir + L"\\missing-dir\\x.txt", "x", e) && e != 0, "atomic.fails_cleanly");
}

// ---------------------------------------------------------------- store: open, round trip, seq
void test_open_and_roundtrip(bridge::TestRun& t) {
    std::wstring dir = fresh(L"roundtrip");
    RecLog log;
    std::string err;
    std::vector<Item> written;
    Bytes key;
    {
        auto s = make_file_store(log);
        bool ok = s->open(dir, err);
        t.check(ok && err.empty() && fs::is_directory(dir) && sio::file_exists(journal(dir)) &&
                    sio::file_exists(dir + L"\\hmac.key") && s->hmac_key().size() == 32 && log.n(LogEvent::store_open) == 1,
                "open.empty_dir_creates_files_and_key");
        Bytes j = read_bytes(journal(dir));
        t.check(j.size() == 8 && j[0] == 'C' && j[1] == 'B' && j[2] == 'T' && j[3] == 'Q' && store_detail::get_u32(j.data() + 4) == 1,
                "open.header");
        std::string err2;
        t.check(!s->open(dir, err2) && err2 == "already_open", "open.twice_on_same_object");
        key = s->hmac_key();
        bool seqOk = true;
        for (int i = 1; i <= 12; ++i) {
            Item it = sample(i);
            uint64_t seq = s->append(it);
            seqOk = seqOk && seq == static_cast<uint64_t>(i);
            it.seq = seq;
            written.push_back(it);
        }
        t.check(seqOk, "append.seq_strictly_increasing");
        t.check(same_all(snapshot(*s), written), "append.in_memory_identical");
        t.check(s->stats().fileBytes == read_bytes(journal(dir)).size(), "stats.file_bytes_matches_disk");
        s->close();
    }
    {
        RecLog log2;
        auto s = make_file_store(log2);
        t.check(s->open(dir, err), "reopen.ok");
        t.check(same_all(snapshot(*s), written), "reopen.identical_items_all_fields_non_ascii");
        t.check(s->hmac_key() == key, "key.stable_across_reopen");
        uint64_t seq = s->append(sample(13));
        t.check(seq == 13 && s->stats().lastSeq == 13, "seq.increasing_across_reopen");
        t.check(log2.n(LogEvent::store_torn_tail) == 0 && log2.n(LogEvent::store_error) == 0, "reopen.clean_no_errors");
    }
    // hmac.key on disk is a DPAPI blob, not the key.
    Bytes kf = read_bytes(dir + L"\\hmac.key");
    auto plain = sio::dpapi_unprotect(kf.data(), kf.size(), sio::kKeyEntropy);
    t.check(kf.size() > 32 && !contains(kf, key) && plain && *plain == key &&
                !sio::dpapi_unprotect(kf.data(), kf.size(), sio::kJournalEntropy),
            "key.file_is_protected_not_raw");

    // Edge-case strings survive a round trip byte-exactly.
    {
        std::wstring d2 = fresh(L"oddtext");
        RecLog l;
        Item odd = sample(1);
        odd.title = std::wstring(L"nul\0inside", 10) + L"\u2028\u202e\U0001F4A9" + std::wstring(1, static_cast<wchar_t>(0xD800)) + L"x";
        odd.app = L"";
        odd.key = std::string("k2\xff\x01", 4) + "\"\\";
        odd.phoneDate = "";
        odd.redactions.clear();
        odd.ordinal = UINT32_MAX;
        odd.uid = UINT32_MAX;
        odd.sessionId = UINT64_MAX;
        odd.lastSeenTicks = UINT64_MAX;
        odd.category = 255;
        odd.flags = 255;
        odd.removed = Removed::superseded;
        uint64_t seq = 0;
        {
            auto s = make_file_store(l);
            s->open(d2, err);
            seq = s->append(odd);
        }
        odd.seq = seq;
        auto s = make_file_store(l);
        bool ok = s->open(d2, err);
        Item const* got = ok ? s->by_seq(seq) : nullptr;
        t.check(seq == 1 && got && same(*got, odd), "roundtrip.edge_values");
    }
}

// ---------------------------------------------------------------- store: lookups and paging
void test_lookups(bridge::TestRun& t) {
    std::wstring dir = fresh(L"lookups");
    RecLog log;
    std::string err;
    auto s = std::make_unique<FileStore>(log);
    s->open(dir, err);
    for (int i = 1; i <= 10; ++i) s->append(sample(i));

    t.check(s->by_key(key_of(4)) && s->by_key(key_of(4))->seq == 4 && !s->by_key("k2nope"), "by_key");
    t.check(s->by_seq(10) && !s->by_seq(11) && !s->by_seq(0), "by_seq");

    auto c = s->by_content(tag_of(1));  // items 1, 4, 7, 10
    bool order = c.size() == 4 && c[0]->seq == 1 && c[1]->seq == 4 && c[2]->seq == 7 && c[3]->seq == 10;
    t.check(order && s->by_content(tag_of(99)).empty(), "by_content.ascending");

    t.check(s->by_binding(7, 1003) && s->by_binding(7, 1003)->seq == 3 && !s->by_binding(8, 1003), "by_binding.found");
    Item moved = *s->by_seq(3);
    moved.sessionId = 8;
    moved.uid = 5;
    t.check(s->update(moved) && !s->by_binding(7, 1003) && s->by_binding(8, 5) && s->by_binding(8, 5)->seq == 3,
            "by_binding.moves_with_update");
    Item unbound = sample(20);
    unbound.sessionId = 0;
    unbound.uid = 0;
    uint64_t useq = s->append(unbound);
    t.check(useq == 11 && !s->by_binding(0, 0), "by_binding.session_zero_never_indexed");
    Item twin = sample(21);
    twin.sessionId = 8;
    twin.uid = 5;
    uint64_t tseq = s->append(twin);
    t.check(s->by_binding(8, 5) && s->by_binding(8, 5)->seq == tseq, "by_binding.newest_claimant");

    size_t already = 0;
    std::vector<std::string> unknown;
    s->ack({key_of(3), key_of(6)}, kBase, already, unknown);
    auto p1 = s->unacked(0, 4);
    auto p2 = s->unacked(p1.empty() ? 0 : p1.back()->seq, 4);
    auto p3 = s->unacked(10, 50);
    bool paging = p1.size() == 4 && p1[0]->seq == 1 && p1[1]->seq == 2 && p1[2]->seq == 4 && p1[3]->seq == 5 &&
                  p2.size() == 4 && p2[0]->seq == 7 && p2[3]->seq == 10 && p3.size() == 2 && p3[0]->seq == 11 &&
                  s->unacked(0, 0).empty() && s->unacked(1000, 10).empty();
    t.check(paging, "unacked.paging_order_and_skips_tombstones");

    // for_each visits in ascending seq order
    uint64_t prev = 0;
    bool asc = true;
    s->for_each([&](Item const& it) { asc = asc && it.seq > prev; prev = it.seq; });
    t.check(asc && prev == tseq, "for_each.ascending");

    // update semantics
    Item u = *s->by_seq(2);
    u.title = L"ZQX-UPDATED-TITLE";
    u.flags = 0;
    t.check(s->update(u) && s->by_seq(2)->title == L"ZQX-UPDATED-TITLE" && s->by_seq(2)->flags == 0, "update.replaces");
    Item ghost = sample(1);
    ghost.seq = 999;
    t.check(!s->update(ghost), "update.unknown_seq_rejected");
    Item clash = *s->by_seq(2);
    clash.key = key_of(5);
    t.check(!s->update(clash) && s->by_key(key_of(2)) && s->by_key(key_of(2))->seq == 2, "update.key_collision_rejected");
    t.check(s->append(sample(5)) == 0 && s->append(Item{}) == 0, "append.duplicate_or_empty_key_rejected");
    s->close();
    auto r = std::make_unique<FileStore>(log);
    r->open(dir, err);
    t.check(r->by_seq(2) && r->by_seq(2)->title == L"ZQX-UPDATED-TITLE" && r->by_binding(8, 5) && r->by_binding(8, 5)->seq == tseq,
            "update.survives_reopen");

    StoreStats st = r->stats();
    t.check(st.lastSeq == tseq && st.unacked == 10 && st.tombstones == 2 && st.oldestUnackedTicks == sample(1).firstSeenTicks,
            "stats.counts");
}

// ---------------------------------------------------------------- store: ack
void test_ack(bridge::TestRun& t) {
    std::wstring dir = fresh(L"ack");
    RecLog log;
    std::string err;
    std::vector<Item> orig;
    {
        auto s = make_file_store(log);
        s->open(dir, err);
        for (int i = 1; i <= 5; ++i) {
            Item it = sample(i);
            it.seq = s->append(it);
            orig.push_back(it);
        }
        size_t already = 99;
        std::vector<std::string> unknown{"stale"};
        size_t n = s->ack({key_of(1), key_of(2), "k2unknown"}, kBase + 100, already, unknown);
        t.check(n == 2 && already == 0 && unknown.size() == 1 && unknown[0] == "k2unknown", "ack.counts_and_unknown");
        Item const* a = s->by_key(key_of(1));
        bool wiped = a && a->ackedTicks == kBase + 100 && a->app.empty() && a->title.empty() && a->subtitle.empty() &&
                     a->preview.empty() && a->negativeLabel.empty();
        t.check(wiped, "ack.wipes_text");
        Item const& o = orig[0];
        bool kept = a && a->key == o.key && a->contentTag == o.contentTag && a->ordinal == o.ordinal && a->sessionId == o.sessionId &&
                    a->uid == o.uid && a->firstSeenTicks == o.firstSeenTicks && a->lastSeenTicks == o.lastSeenTicks &&
                    a->bundleId == o.bundleId && a->removed == o.removed && a->phoneDate == o.phoneDate;
        t.check(kept, "ack.tombstone_keeps_identity_binding_timestamps");
        n = s->ack({key_of(1), key_of(2)}, kBase + 200, already, unknown);
        t.check(n == 0 && already == 2 && unknown.empty() && s->by_key(key_of(1))->ackedTicks == kBase + 100, "ack.idempotent");
        n = s->ack({key_of(3), key_of(3)}, kBase + 300, already, unknown);
        t.check(n == 1 && already == 1, "ack.duplicate_key_in_one_call");
        n = s->ack({key_of(4)}, 0, already, unknown);
        t.check(n == 1 && s->by_key(key_of(4))->ackedTicks != 0, "ack.zero_time_still_tombstone");
        Item back = *s->by_key(key_of(1));
        back.title = L"ZQX-RESURRECTED";
        t.check(s->update(back) && s->by_key(key_of(1))->title.empty(), "ack.update_cannot_restore_text");
        t.check(s->unacked(0, 50).size() == 1 && s->unacked(0, 50)[0]->seq == 5, "ack.removed_from_unacked");
    }
    // Text of acked items is gone from every record of the journal, not only from the newest one.
    auto texts = plaintexts(read_bytes(journal(dir)));
    bool decrypts = !texts.empty() && !any_contains(texts, "<undecryptable>");
    t.check(decrypts && !any_contains(texts, "ZQX-TITLE-0001") && !any_contains(texts, "ZQX-PREVIEW-0002") &&
                !any_contains(texts, "ZQX-LABEL-0003") && !any_contains(texts, "ZQX-APP-0004") && any_contains(texts, "ZQX-TITLE-0005"),
            "ack.text_gone_from_all_journal_records");
    RecLog l2;
    auto s = make_file_store(l2);
    s->open(dir, err);
    Item const* a = s->by_key(key_of(2));
    t.check(a && a->ackedTicks == kBase + 100 && a->title.empty() && s->unacked(0, 50).size() == 1 &&
                s->by_key(key_of(5))->title == orig[4].title,
            "ack.survives_reopen");
}

// ---------------------------------------------------------------- store: retention
void test_purge(bridge::TestRun& t) {
    std::string err;
    {
        std::wstring dir = fresh(L"purge_age");
        RecLog log;
        auto s = make_file_store(log);
        s->open(dir, err);
        uint64_t now = kBase + 100 * kHour;
        Item old = sample(1), young = sample(2);
        old.firstSeenTicks = now - 73 * kHour;
        young.firstSeenTicks = now - 71 * kHour;
        s->append(old);
        s->append(young);
        StoreLimits lim;
        size_t n = s->purge(now, lim);
        Item const* o = s->by_seq(1);
        t.check(n == 1 && o && o->ackedTicks == now && o->title.empty() && s->by_seq(2)->ackedTicks == 0, "purge.by_age");
        t.check(s->stats().unacked == 1 && s->stats().tombstones == 1 && log.n(LogEvent::store_purge) == 1, "purge.stats_and_log");
        uint64_t size = s->stats().fileBytes;
        t.check(s->purge(now, lim) == 0 && s->stats().fileBytes == size, "purge.nothing_to_do_writes_nothing");
        auto texts = plaintexts(read_bytes(journal(dir)));
        t.check(!any_contains(texts, "ZQX-TITLE-0001") && any_contains(texts, "ZQX-TITLE-0002"), "purge.expired_text_gone_from_disk");
    }
    {
        std::wstring dir = fresh(L"purge_count");
        RecLog log;
        auto s = make_file_store(log);
        s->open(dir, err);
        for (int i = 1; i <= 10; ++i) s->append(sample(i));
        StoreLimits lim;
        lim.maxUnacked = 7;
        size_t n = s->purge(kBase + kHour, lim);
        auto u = s->unacked(0, 50);
        t.check(n == 3 && u.size() == 7 && u[0]->seq == 4 && s->by_seq(1)->ackedTicks != 0 && s->by_seq(3)->ackedTicks != 0,
                "purge.by_count_oldest_first");
    }
    {
        std::wstring dir = fresh(L"purge_tomb");
        RecLog log;
        uint64_t now = kBase + 30 * kDay;
        {
            auto s = make_file_store(log);
            s->open(dir, err);
            for (int i = 1; i <= 4; ++i) {
                Item it = sample(i);
                it.firstSeenTicks = now - 9 * kDay;
                it.lastSeenTicks = i <= 2 ? now - 8 * kDay : now - 6 * kDay + static_cast<uint64_t>(i) * kSec;
                it.ackedTicks = now - 6 * kDay;
                s->append(it);
            }
            Item live = sample(5);
            live.firstSeenTicks = now - kHour;
            s->append(live);
            StoreLimits lim;
            size_t n = s->purge(now, lim);
            t.check(n == 0 && !s->by_seq(1) && !s->by_seq(2) && s->by_seq(3) && s->by_seq(4) && s->by_seq(5),
                    "purge.tombstone_expiry_7_days");
            lim.maxTombstones = 1;
            s->purge(now, lim);
            t.check(!s->by_seq(3) && s->by_seq(4) && s->by_seq(5) && s->stats().tombstones == 1, "purge.tombstone_cap_oldest_first");
        }
        RecLog l2;
        auto s = make_file_store(l2);
        s->open(dir, err);
        t.check(!s->by_seq(1) && !s->by_seq(3) && s->by_seq(4) && s->stats().lastSeq == 5 && s->append(sample(9)) == 6,
                "purge.survives_reopen_seq_not_reused");
    }
}

void test_wipe_and_kv(bridge::TestRun& t) {
    std::wstring dir = fresh(L"wipe");
    RecLog log;
    std::string err;
    {
        auto s = make_file_store(log);
        s->open(dir, err);
        for (int i = 1; i <= 5; ++i) s->append(sample(i));
        size_t a = 0;
        std::vector<std::string> u;
        s->ack({key_of(1), key_of(2)}, kBase, a, u);
        t.check(s->wipe(true) == 2 && s->stats().unacked == 3 && s->stats().tombstones == 0 && !s->by_key(key_of(1)),
                "wipe.acked_only");
        t.check(s->get_u64("sessionId", 42) == 42, "kv.default");
        s->set_u64("sessionId", 7);
        s->set_u64("sessionId", 8);
        s->set_u64("lost.expiredUnread", UINT64_MAX);
        s->set_u64("", 5);
        s->set_u64("bad\x01name", 5);
        t.check(s->get_u64("sessionId", 0) == 8 && s->get_u64("lost.expiredUnread", 0) == UINT64_MAX && s->get_u64("", 3) == 3,
                "kv.set_get_and_name_validation");
        t.check(s->wipe(false) == 3 && s->stats().unacked == 0 && s->unacked(0, 10).empty() && s->stats().lastSeq == 5, "wipe.all");
    }
    {
        RecLog l2;
        auto s = std::make_unique<FileStore>(l2);
        s->open(dir, err);
        t.check(s->stats().unacked == 0 && s->stats().tombstones == 0 && s->get_u64("sessionId", 0) == 8 &&
                    s->get_u64("lost.expiredUnread", 0) == UINT64_MAX,
                "wipe.and_kv_survive_reopen");
        t.check(s->append(sample(1)) == 6, "seq.never_reused_after_wipe_and_compaction");
        auto texts = plaintexts(read_bytes(journal(dir)));
        t.check(!any_contains(texts, "ZQX-TITLE-0003") && !any_contains(texts, "ZQX-TITLE-0005"), "wipe.text_gone_from_disk");
        s->set_u64("counter", 1);
        t.check(s->compact_now(), "kv.compact_now");
    }
    RecLog l3;
    auto s = make_file_store(l3);
    s->open(dir, err);
    t.check(s->get_u64("counter", 0) == 1 && s->get_u64("sessionId", 0) == 8 && s->by_seq(6), "kv.survives_compaction");
}

// ---------------------------------------------------------------- store: crash recovery
void test_torn_tail(bridge::TestRun& t) {
    std::wstring dir = fresh(L"torn");
    std::string err;
    std::vector<Item> items;
    {
        RecLog log;
        auto s = make_file_store(log);
        s->open(dir, err);
        for (int i = 1; i <= 5; ++i) {
            Item it = sample(i);
            it.seq = s->append(it);
            items.push_back(it);
        }
    }
    Bytes orig = read_bytes(journal(dir));
    auto recs = records(orig);
    t.check(recs.size() == 5 && recs.back().off + recs.back().total == orig.size(), "torn.fixture_has_5_records");
    if (recs.size() != 5) return;

    // Truncation at many offsets inside and between records.
    bool allOk = true, logsOk = true, appendOk = true;
    for (size_t k = 1; k < 5; ++k) {
        size_t total = recs[k].total;
        for (size_t delta : {size_t(0), size_t(1), size_t(4), size_t(8), size_t(9), size_t(10), total / 2, total - 1}) {
            Bytes cut(orig.begin(), orig.begin() + static_cast<std::ptrdiff_t>(recs[k].off + delta));
            write_bytes(journal(dir), cut);
            RecLog log;
            auto s = make_file_store(log);
            bool ok = s->open(dir, err);
            auto got = snapshot(*s);
            std::vector<Item> expect(items.begin(), items.begin() + static_cast<std::ptrdiff_t>(k));
            allOk = allOk && ok && same_all(got, expect) && read_bytes(journal(dir)).size() == recs[k].off;
            logsOk = logsOk && log.n(LogEvent::store_torn_tail) == (delta == 0 ? 0 : 1);
            if (delta == 1) {  // after recovery the journal is fully usable
                uint64_t seq = s->append(sample(50));
                s->close();
                RecLog l2;
                auto r = make_file_store(l2);
                appendOk = appendOk && r->open(dir, err) && seq == k + 1 && r->by_seq(seq) && snapshot(*r).size() == k + 1 &&
                           l2.n(LogEvent::store_torn_tail) == 0;
            }
        }
    }
    t.check(allOk, "torn.truncate_keeps_earlier_records");
    t.check(logsOk, "torn.logged_exactly_once");
    t.check(appendOk, "torn.append_after_recovery");

    // A flipped byte in the payload, the length or the CRC of record 3 cuts the tail there.
    bool flipOk = true;
    for (size_t where : {recs[2].off + 9 + 17, recs[2].off + 1, recs[2].off + 6, recs[2].off + recs[2].total - 1}) {
        Bytes x = orig;
        x[where] ^= 0x5A;
        write_bytes(journal(dir), x);
        RecLog log;
        auto s = make_file_store(log);
        bool ok = s->open(dir, err);
        std::vector<Item> expect(items.begin(), items.begin() + 2);
        flipOk = flipOk && ok && same_all(snapshot(*s), expect) && log.n(LogEvent::store_torn_tail) == 1;
    }
    t.check(flipOk, "torn.flipped_byte_cuts_at_last_good_record");

    // Torn inside the header of a brand-new journal, and an empty journal.
    write_bytes(journal(dir), Bytes{'C', 'B', 'T'});
    {
        RecLog log;
        auto s = make_file_store(log);
        t.check(s->open(dir, err) && snapshot(*s).empty() && log.n(LogEvent::store_torn_tail) == 1 &&
                    read_bytes(journal(dir)).size() == 8,
                "torn.inside_header");
    }
    write_bytes(journal(dir), Bytes{});
    {
        RecLog log;
        auto s = make_file_store(log);
        t.check(s->open(dir, err) && log.n(LogEvent::store_torn_tail) == 0 && read_bytes(journal(dir)).size() == 8, "open.empty_journal_file");
    }
}

void test_rejections(bridge::TestRun& t) {
    std::wstring dir = fresh(L"reject");
    std::string err;
    {
        RecLog log;
        auto s = make_file_store(log);
        s->open(dir, err);
        s->append(sample(1));
        s->append(sample(2));
    }
    Bytes base = read_bytes(journal(dir));
    auto attempt = [&](Bytes const& file, std::string const& expectErr, const char* name) {
        write_bytes(journal(dir), file);
        RecLog log;
        auto s = make_file_store(log);
        std::string e;
        bool ok = s->open(dir, e);
        t.check(!ok && e == expectErr && read_bytes(journal(dir)) == file && log.n(LogEvent::store_error) >= 1, name);
    };
    {
        std::string json = "{\"seq\":\"9\"}";
        auto foreign = sio::dpapi_protect(json, "some-other-entropy");
        Bytes f = base;
        Bytes r = make_record(3, *foreign);
        f.insert(f.end(), r.begin(), r.end());
        attempt(f, "journal_unreadable", "reject.record_under_other_entropy");
    }
    {
        auto blob = sio::dpapi_protect(std::string_view("this is not json"), sio::kJournalEntropy);
        Bytes f = base;
        Bytes r = make_record(1, *blob);
        f.insert(f.end(), r.begin(), r.end());
        attempt(f, "journal_record_invalid", "reject.record_not_json");
    }
    {
        auto blob = sio::dpapi_protect(std::string_view("{\"seq\":\"9\"}"), sio::kJournalEntropy);
        Bytes f = base;
        Bytes r = make_record(7, *blob);
        f.insert(f.end(), r.begin(), r.end());
        attempt(f, "journal_record_invalid", "reject.unknown_record_type");
    }
    attempt(Bytes{'N', 'O', 'P', 'E', 1, 0, 0, 0, 9, 9}, "journal_bad_header", "reject.foreign_file");
    {
        Bytes f = base;
        f[4] = 2;
        attempt(f, "journal_version_unsupported", "reject.future_version");
    }
    write_bytes(journal(dir), base);
    // A key file that does not decrypt to 32 bytes stops the open; nothing is overwritten.
    Bytes keyOrig = read_bytes(dir + L"\\hmac.key");
    auto other = sio::dpapi_protect(std::string_view("short"), sio::kKeyEntropy);
    write_bytes(dir + L"\\hmac.key", *other);
    {
        RecLog log;
        auto s = make_file_store(log);
        std::string e;
        t.check(!s->open(dir, e) && e == "hmac_key_invalid" && read_bytes(dir + L"\\hmac.key") == *other &&
                    read_bytes(journal(dir)) == base,
                "reject.invalid_key_file");
    }
    write_bytes(dir + L"\\hmac.key", keyOrig);
    {
        RecLog log;
        auto s = make_file_store(log);
        t.check(s->open(dir, err) && snapshot(*s).size() == 2, "reject.recovers_after_fix");
    }
}

void test_locking_and_files(bridge::TestRun& t) {
    std::wstring parent = fresh(L"scope");
    std::wstring dir = parent + L"\\data";
    std::string err;
    RecLog l1, l2;
    auto a = make_file_store(l1);
    auto b = make_file_store(l2);
    bool aOk = a->open(dir, err);
    std::string e2;
    bool bOk = b->open(dir, e2);
    t.check(aOk && !bOk && e2 == "store_in_use", "lock.second_open_fails_cleanly");
    t.check(a->append(sample(1)) == 1 && a->by_seq(1), "lock.first_store_unaffected");
    a->close();
    t.check(a->append(sample(2)) == 0, "closed.append_refused");
    t.check(b->open(dir, err) && b->by_seq(1), "lock.released_on_close");

    // Exercise every write path, then check the store wrote nothing outside its directory.
    for (int i = 2; i <= 40; ++i) b->append(sample(i));
    size_t al = 0;
    std::vector<std::string> u;
    b->ack({key_of(2), key_of(3)}, kBase, al, u);
    StoreLimits lim;
    lim.maxUnacked = 30;
    b->purge(kBase + kHour, lim);
    b->set_u64("x", 1);
    b->wipe(true);
    b->close();
    auto top = dir_names(parent);
    auto inner = dir_names(dir);
    t.check(top.size() == 1 && top[0] == L"data" && inner.size() == 2 && inner[0] == L"hmac.key" && inner[1] == L"queue.journal",
            "files.only_inside_data_dir_no_tmp_left");
    std::wstring sd = sio::dacl_sddl(dir);
    t.check(sd.rfind(L"D:P", 0) == 0 && std::count(sd.begin(), sd.end(), L'(') == 2, "files.data_dir_private_dacl");

    // Stale temporary file is removed; a lone complete temporary journal is recovered.
    write_bytes(dir + L"\\queue.journal.tmp", Bytes{1, 2, 3});
    {
        RecLog l;
        auto s = make_file_store(l);
        t.check(s->open(dir, err) && !sio::file_exists(dir + L"\\queue.journal.tmp"), "open.stale_tmp_removed");
    }
    Bytes j = read_bytes(journal(dir));
    DeleteFileW(journal(dir).c_str());
    write_bytes(dir + L"\\queue.journal.tmp", j);
    {
        RecLog l;
        auto s = make_file_store(l);
        t.check(s->open(dir, err) && sio::file_exists(journal(dir)) && !sio::file_exists(dir + L"\\queue.journal.tmp") &&
                    s->stats().lastSeq == 40,
                "open.recovers_interrupted_compaction");
    }
}

void test_compaction_and_scan(bridge::TestRun& t) {
    std::wstring dir = fresh(L"compact");
    std::string err;
    RecLog log;
    std::vector<Item> before;
    {
        auto s = std::make_unique<FileStore>(log);
        s->open(dir, err);
        for (int i = 1; i <= 20; ++i) s->append(sample(i));
        for (int r = 0; r < 300; ++r) {
            Item it = *s->by_seq(static_cast<uint64_t>(1 + r % 20));
            it.flags = static_cast<uint8_t>(r);
            it.lastSeenTicks += 1;
            s->update(it);
        }
        t.check(log.n(LogEvent::store_compact) >= 1 && s->stats().fileBytes < 128 * 1024, "compact.automatic_when_half_dead");
        for (int r = 0; r < 40; ++r) {
            Item it = *s->by_seq(5);
            it.uid = static_cast<uint32_t>(r);
            s->update(it);
        }
        uint64_t big = s->stats().fileBytes;
        before = snapshot(*s);
        t.check(s->dead_bytes() > 0 && s->compact_now() && s->stats().fileBytes < big && s->dead_bytes() == 0 &&
                    s->stats().fileBytes == read_bytes(journal(dir)).size(),
                "compact.shrinks_file");
        t.check(same_all(snapshot(*s), before), "compact.keeps_content_in_memory");
    }
    {
        RecLog l2;
        auto s = make_file_store(l2);
        s->open(dir, err);
        t.check(same_all(snapshot(*s), before) && l2.n(LogEvent::store_compact) == 0, "compact.keeps_content_on_disk");
    }
    // No test string appears in clear in any file of the data directory, in UTF-8 or UTF-16.
    bool clean = true;
    for (auto const& name : dir_names(dir)) {
        Bytes f = read_bytes(dir + L"\\" + name);
        for (int i = 1; i <= 20; ++i) {
            Item it = sample(i);
            for (std::wstring const* w : {&it.title, &it.subtitle, &it.preview, &it.app, &it.negativeLabel}) {
                std::wstring prefix = w->substr(0, w->find(L' '));
                clean = clean && !contains(f, utf8_bytes(*w)) && !contains(f, utf16_bytes(*w)) && !contains(f, utf8_bytes(prefix)) &&
                        !contains(f, utf16_bytes(prefix));
            }
            clean = clean && !contains(f, utf8_bytes(it.bundleId)) && !contains(f, utf16_bytes(it.bundleId));
        }
        clean = clean && !contains(f, utf8_bytes(L"ZQX-")) && !contains(f, utf16_bytes(L"ZQX-"));
    }
    t.check(clean, "scan.no_test_strings_in_clear");
}

void test_perf(bridge::TestRun& t) {
    std::wstring dir = fresh(L"perf");
    std::string err;
    RecLog log;
    ULONGLONG t0 = GetTickCount64();
    bool ok = true;
    std::vector<std::string> keys;
    {
        auto s = make_file_store(log);
        s->open(dir, err);
        for (int i = 1; i <= 5000; ++i) {
            Item it = sample(i);
            ok = ok && s->append(std::move(it)) == static_cast<uint64_t>(i);
            if (i <= 4000) keys.push_back(key_of(i));
        }
    }
    ULONGLONG t1 = GetTickCount64();
    RecLog l2;
    auto s = make_file_store(l2);
    ok = ok && s->open(dir, err) && s->stats().unacked == 5000;
    ULONGLONG t2 = GetTickCount64();
    size_t total = 0, a = 0;
    std::vector<std::string> u;
    for (size_t i = 0; i < keys.size(); i += static_cast<size_t>(kMaxAckKeys)) {
        std::vector<std::string> batch(keys.begin() + static_cast<std::ptrdiff_t>(i),
                                       keys.begin() + static_cast<std::ptrdiff_t>(std::min(keys.size(), i + static_cast<size_t>(kMaxAckKeys))));
        total += s->ack(batch, kBase, a, u);
    }
    ULONGLONG t3 = GetTickCount64();
    ok = ok && total == 4000 && s->stats().unacked == 1000;
    t.check(ok, "perf.5000_appends_reopen_ack_correct");
    t.check(t1 - t0 < 120000 && t2 - t1 < 30000 && t3 - t2 < 120000, "perf.5000_appends_reasonable_time");
    char b[160];
    sprintf_s(b, "append5000_ms=%llu reopen_ms=%llu ack4000_ms=%llu file_bytes=%llu\n", t1 - t0, t2 - t1, t3 - t2,
              static_cast<unsigned long long>(s->stats().fileBytes));
    std::string line(b);
    DWORD e = 0;
    sio::atomic_write_file(g_root + L"\\perf.txt", line, e);
}

// ---------------------------------------------------------------- config
std::string replace_once(std::string s, std::string const& from, std::string const& to) {
    auto p = s.find(from);
    if (p != std::string::npos) s.replace(p, from.size(), to);
    return s;
}

void test_config(bridge::TestRun& t) {
    std::wstring dir = fresh(L"config");
    DWORD e = 0;
    sio::ensure_private_dir(dir, e);
    std::wstring path = dir + L"\\config.json";
    std::string err;

    BtConfig c;
    bool ok = load_config(dir, c, err);
    BtConfig def;
    t.check(ok && err.empty() && sio::file_exists(path) && c.mode == L"synthetic" && c.dismiss == L"disabled" && !c.allowAllApps &&
                c.handleTtlSeconds == 900 && c.retentionHours == 72 && c.maxUnacked == 2000 && c.protectedBundleIds == def.protectedBundleIds &&
                c.allowedNegativeLabels == def.allowedNegativeLabels && config_detail::valid_marker(c.marker) && !c.marker.empty(),
            "config.missing_gives_defaults_and_marker");
    BtConfig c2;
    t.check(load_config(dir, c2, err) && c2.marker == c.marker, "config.written_back_marker_stable");
    t.check(make_marker() != make_marker() && make_marker().size() == 17, "config.marker_format_and_fresh");

    BtConfig x;
    x.mode = L"live";
    x.marker = L"NOTIF-TEST-0A1B2C";
    x.allowAllApps = true;
    x.allowedBundleIds = {L"com.example.shop", L"net.foo_bar-baz"};
    x.blockedBundleIds = {L"com.secret.app"};
    x.dismiss = L"enabled";
    x.iphoneDismissVerified = true;
    x.allowedNegativeLabels = {L"Clear", L"L\u00f6schen"};
    x.protectedBundleIds = {L"com.apple.MobileSMS"};
    x.maxDismissPerHour = 0;
    x.maxDismissPerDay = 500;
    x.handleTtlSeconds = 3600;
    x.retentionHours = 168;
    x.maxUnacked = 100;
    x.deviceId = L"BluetoothLE#BluetoothLEaa:bb:cc:dd:ee:ff-11:22:33:44:55:66";
    x.solicitAdvert = true;
    x.forceSessionRestart = false;
    BtConfig y;
    bool saved = save_config(dir, x);
    bool loaded = load_config(dir, y, err);
    bool eq = y.mode == x.mode && y.marker == x.marker && y.allowAllApps == x.allowAllApps && y.allowedBundleIds == x.allowedBundleIds &&
              y.blockedBundleIds == x.blockedBundleIds && y.dismiss == x.dismiss && y.iphoneDismissVerified == x.iphoneDismissVerified &&
              y.allowedNegativeLabels == x.allowedNegativeLabels && y.protectedBundleIds == x.protectedBundleIds &&
              y.maxDismissPerHour == x.maxDismissPerHour && y.maxDismissPerDay == x.maxDismissPerDay &&
              y.handleTtlSeconds == x.handleTtlSeconds && y.retentionHours == x.retentionHours && y.maxUnacked == x.maxUnacked &&
              y.deviceId == x.deviceId && y.solicitAdvert == x.solicitAdvert && y.forceSessionRestart == x.forceSessionRestart;
    t.check(saved && loaded && eq, "config.roundtrip_all_fields");
    Bytes raw = read_bytes(path);
    bool ascii = !raw.empty() && raw.back() == '\n' && std::count(raw.begin(), raw.end(), '\n') == 1 &&
                 std::all_of(raw.begin(), raw.end(), [](uint8_t ch) { return ch == '\n' || (ch >= 0x20 && ch < 0x7F); });
    t.check(ascii && !sio::file_exists(path + L".tmp"), "config.ascii_single_line_no_tmp");

    // Out-of-range and malformed values, each on its own.
    std::string base = config_to_json(x);
    struct Case { const char* from; const char* to; };
    const Case cases[] = {
        {"\"handleTtlSeconds\":3600", "\"handleTtlSeconds\":29"},
        {"\"handleTtlSeconds\":3600", "\"handleTtlSeconds\":3601"},
        {"\"handleTtlSeconds\":3600", "\"handleTtlSeconds\":900.5"},
        {"\"handleTtlSeconds\":3600", "\"handleTtlSeconds\":\"900\""},
        {"\"retentionHours\":168", "\"retentionHours\":0"},
        {"\"retentionHours\":168", "\"retentionHours\":169"},
        {"\"maxUnacked\":100", "\"maxUnacked\":99"},
        {"\"maxUnacked\":100", "\"maxUnacked\":5001"},
        {"\"maxDismissPerHour\":0", "\"maxDismissPerHour\":-1"},
        {"\"maxDismissPerHour\":0", "\"maxDismissPerHour\":101"},
        {"\"maxDismissPerDay\":500", "\"maxDismissPerDay\":501"},
        {"\"mode\":\"live\"", "\"mode\":\"Live\""},
        {"\"dismiss\":\"enabled\"", "\"dismiss\":\"allowlisted\""},
        {"\"marker\":\"NOTIF-TEST-0A1B2C\"", "\"marker\":\"NOTIF-TEST-0a1b2c\""},
        {"\"marker\":\"NOTIF-TEST-0A1B2C\"", "\"marker\":\"NOTIF-TEST-0A1B2C3\""},
        {"\"allowAllApps\":true", "\"allowAllApps\":1"},
        {"\"solicitAdvert\":true", "\"solicitAdvert\":\"on\""},
        {"\"com.example.shop\"", "\"com example.shop\""},
        {"\"com.example.shop\"", "\"net.foo_bar-baz\""},
        {"\"com.secret.app\"", "\"\""},
        {"\"blockedBundleIds\":[", "\"blockedBundleIds\":[1,"},
        {"\"Clear\"", "\"Clear-Clear-Clear-Clear-Clear\""},
        {"\"Clear\"", "\" Clear\""},
        {"\"deviceId\":\"", "\"deviceId\":\"\\u00e9"},
        {"\"version\":2", "\"version\":1"},
        {"\"version\":2,", ""},
        {"\"forceSessionRestart\":false", "\"forceSessionRestart\":false,\"extra\":1"},
        {"\"protectedBundleIds\":[", "\"protectedBundleIds\":{\"a\":["},
    };
    bool allRejected = true;
    std::string firstAccepted;
    for (auto const& cs : cases) {
        std::string bad = replace_once(base, cs.from, cs.to);
        BtConfig out = x;
        std::string e2;
        bool r = parse_config(bad, out, e2);
        if (bad == base || r || e2.rfind("config_invalid", 0) != 0) {
            allRejected = false;
            if (firstAccepted.empty()) firstAccepted = cs.to;
        }
    }
    std::string caseName = allRejected ? "config.each_bad_value_rejected" : "config.each_bad_value_rejected:" + firstAccepted;
    t.check(allRejected, caseName.c_str());
    {
        BtConfig s1 = x;
        s1.mode = L"synthetic";
        s1.marker.clear();
        std::string e2;
        t.check(!validate_config(s1, e2) && e2 == "config_invalid: marker", "config.synthetic_needs_marker");
        BtConfig s2 = x;
        s2.marker.clear();
        t.check(validate_config(s2, e2), "config.live_without_marker_ok");
    }
    {
        std::string e2;
        BtConfig out;
        t.check(!parse_config(std::string("{\"version\":2,\"mode\":\"syn\xff\"}"), out, e2) && e2 == "config_invalid: encoding",
                "config.invalid_utf8_rejected");
        t.check(!parse_config("", out, e2) && !parse_config("[]", out, e2) && !parse_config("{\"version\":2", out, e2),
                "config.empty_or_not_object_rejected");
        std::string bom = "\xEF\xBB\xBF" + base;
        t.check(parse_config(bom, out, e2) && out.deviceId == x.deviceId, "config.bom_accepted");
        BtConfig partial;
        t.check(parse_config("{\"version\":2,\"marker\":\"NOTIF-TEST-ABCDEF\"}", partial, e2) && partial.marker == L"NOTIF-TEST-ABCDEF" &&
                    partial.maxUnacked == 2000 && partial.dismiss == L"disabled",
                "config.absent_fields_default");
        t.check(!parse_config("{\"version\":2,\"marker\":\"NOTIF-TEST-ABCDEF\",\"nonsense\":true}", partial, e2) &&
                    e2 == "config_invalid: unknown field nonsense",
                "config.unknown_field_named_in_error");
    }

    // Corrupted file: reported, not replaced.
    std::string garbage = "{\"version\":2,\"mode\":\"live\",";
    write_bytes(path, Bytes(garbage.begin(), garbage.end()));
    BtConfig z;
    z.mode = L"live";
    bool r = load_config(dir, z, err);
    Bytes after = read_bytes(path);
    t.check(!r && err.rfind("config_invalid", 0) == 0 && std::string(after.begin(), after.end()) == garbage && z.mode == L"synthetic" &&
                z.marker.empty(),
            "config.corrupted_reported_not_replaced");

    // save_config refuses an invalid configuration and leaves the file alone.
    BtConfig inv = x;
    inv.retentionHours = 0;
    t.check(!save_config(dir, inv) && read_bytes(path) == after && !sio::file_exists(path + L".tmp"), "config.save_refuses_invalid");
    t.check(!save_config(dir + L"\\no-such-dir", x), "config.save_missing_dir_fails");
    BtConfig m;
    t.check(!load_config(dir + L"\\no-such-dir", m, err) && !err.empty(), "config.load_missing_dir_fails");
}

}  // namespace

int wmain() {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    wchar_t exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring p(exe, n);
    g_root = p.substr(0, p.find_last_of(L'\\')) + L"\\tmp";
    std::error_code ec;
    fs::create_directories(g_root, ec);

    bridge::TestRun t;
    auto guarded = [&](const char* name, void (*fn)(bridge::TestRun&)) {
        try {
            fn(t);
        } catch (...) {
            t.check(false, name);
        }
    };
    guarded("secure_io.exception", test_secure_io);
    guarded("roundtrip.exception", test_open_and_roundtrip);
    guarded("lookups.exception", test_lookups);
    guarded("ack.exception", test_ack);
    guarded("purge.exception", test_purge);
    guarded("wipe.exception", test_wipe_and_kv);
    guarded("torn.exception", test_torn_tail);
    guarded("reject.exception", test_rejections);
    guarded("locking.exception", test_locking_and_files);
    guarded("compact.exception", test_compaction_and_scan);
    guarded("perf.exception", test_perf);
    guarded("config.exception", test_config);

    std::vector<std::string> failed;
    for (auto const& f : t.failures) failed.push_back(bridge::jstrA(f));
    bridge::JObj o;
    o.boolean("ok", t.failures.empty()).strA("suite", "store").num("passed", t.passed).raw("failed", bridge::jarray(failed));
    printf("%s\n", o.dump().c_str());
    return t.failures.empty() ? 0 : 1;
}
