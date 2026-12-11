// ancs-bridge: offline unit tests (ANCS codec, identifiers, fixtures).
// No Bluetooth, no files, no network. Prints one JSON line and exits 0 (all passed) or 1.
#include "ancs/ancs_codec.h"
#include "ancs/ancs_fixtures.h"
#include "ancs/ids.h"
#include <cstdio>
#include <string>
#include <vector>

using namespace bt;
using namespace bt::ancs;
using Status = ResponseAssembler::Status;

namespace {

struct Run {
    int passed = 0;
    std::vector<std::string> failures;
    void check(bool cond, const char* name) {
        if (cond) ++passed;
        else failures.emplace_back(name);
    }
};

Bytes concat(std::vector<Bytes> const& parts) {
    Bytes o;
    for (auto const& p : parts) o.insert(o.end(), p.begin(), p.end());
    return o;
}
Bytes slice(Bytes const& b, size_t from, size_t to) {
    return Bytes(b.begin() + static_cast<std::ptrdiff_t>(from), b.begin() + static_cast<std::ptrdiff_t>(to));
}
AttrValue av(Attr id, std::string s) {
    AttrValue v;
    v.id = static_cast<uint8_t>(id);
    v.utf8 = std::move(s);
    return v;
}
bool same_values(std::vector<AttrValue> const& a, std::vector<AttrValue> const& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (a[i].id != b[i].id || a[i].utf8 != b[i].utf8) return false;
    return true;
}
bool same_req(std::vector<AttrRequest> const& a, std::vector<AttrRequest> const& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (a[i].id != b[i].id || a[i].maxLen != b[i].maxLen) return false;
    return true;
}
bool is_lower_hex(std::string const& s) { return s.find_first_not_of("0123456789abcdef") == std::string::npos; }

// A multi-attribute response with a zero-length subtitle and multi-byte UTF-8 in title and message.
// Title: "Zo\xC3\xAB \xF0\x9F\x98\x80" (e-diaeresis, then a 4-byte emoji); message contains a 3-byte euro sign.
std::vector<AttrValue> rich_values() {
    return {av(Attr::AppIdentifier, "com.example.chat"),
            av(Attr::Title, std::string("Zo\xC3\xAB \xF0\x9F\x98\x80")),
            av(Attr::Subtitle, ""),
            av(Attr::Message, std::string("Price: 5 \xE2\x82\xAC") + " today"),
            av(Attr::Date, "20261210T081500"),
            av(Attr::NegativeActionLabel, "Clear")};
}

// Feeds pieces of `whole` cut at the given offsets; true if only the last feed completes and
// the result equals `expect`.
bool feed_cuts(uint32_t uid, std::vector<AttrRequest> const& req, Bytes const& whole, std::vector<size_t> cuts,
               std::vector<AttrValue> const& expect) {
    ResponseAssembler a;
    a.expect_notification(uid, req);
    cuts.push_back(whole.size());
    size_t from = 0;
    for (size_t i = 0; i < cuts.size(); ++i) {
        Status s = a.feed(slice(whole, from, cuts[i]));
        from = cuts[i];
        bool last = i + 1 == cuts.size();
        if (last != (s == Status::complete)) return false;
        if (!last && s != Status::need_more) return false;
    }
    return a.notification().uid == uid && same_values(a.notification().values, expect) && !a.pending();
}

char b64char(int v) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return T[v & 63];
}
int b64val(char c) {
    std::string_view T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return static_cast<int>(T.find(c));
}

}  // namespace

int main() {
    winrt::init_apartment();
    Run t;
    using bridge::HandleStatus;

    // ================================================================ builders
    t.check(build_get_notification_attributes(0x2A, standard_request(evflag::NegativeAction)) ==
                fixtures::spec_get_notification_attributes_uid42(),
            "build.gna.spec_vector");
    {
        Bytes b = build_get_notification_attributes(0x2A, standard_request(0));
        Bytes want = fixtures::spec_get_notification_attributes_uid42();
        want.pop_back();  // no NegativeActionLabel without the flag
        t.check(b == want, "build.gna.without_negative_action");
    }
    {
        std::vector<AttrRequest> req{{Attr::AppIdentifier, 99}, {Attr::MessageSize, 99}, {Attr::Date, 99},
                                     {Attr::PositiveActionLabel, 99}, {Attr::NegativeActionLabel, 99}};
        t.check(build_get_notification_attributes(1, req) == Bytes{0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x05, 0x06, 0x07},
                "build.gna.no_length_for_unbounded_attrs");
    }
    t.check(build_get_notification_attributes(0x12345678, {{Attr::Message, 0x0102}}) ==
                Bytes{0x00, 0x78, 0x56, 0x34, 0x12, 0x03, 0x02, 0x01},
            "build.gna.uid_and_length_little_endian");
    {
        Bytes want{0x01};
        std::string id = "com.apple.MobileSMS";
        want.insert(want.end(), id.begin(), id.end());
        want.push_back(0x00);
        want.push_back(0x00);
        t.check(build_get_app_attributes(id) == want, "build.gaa.bytes");
        t.check(build_get_app_attributes("").empty() && build_get_app_attributes(std::string_view("a\0b", 3)).empty(),
                "build.gaa.rejects_empty_and_nul");
    }
    t.check(build_perform_action(0x2A, Action::Negative) == fixtures::spec_perform_negative_uid42() &&
                build_perform_action(0xA1B2C3D4, Action::Positive) == Bytes{0x02, 0xD4, 0xC3, 0xB2, 0xA1, 0x00},
            "build.perform_action");
    {
        auto r = standard_request(0xFF & ~evflag::NegativeAction);
        auto rn = standard_request(evflag::NegativeAction);
        bool ok = r.size() == 5 && rn.size() == 6 && r[0].id == Attr::AppIdentifier && r[1].id == Attr::Title &&
                  r[1].maxLen == 128 && r[2].id == Attr::Subtitle && r[2].maxLen == 128 && r[3].id == Attr::Message &&
                  r[3].maxLen == 512 && r[4].id == Attr::Date && rn[5].id == Attr::NegativeActionLabel &&
                  r[0].maxLen == 0 && r[4].maxLen == 0 && rn[5].maxLen == 0;
        t.check(ok, "build.standard_request");
    }
    {
        const char* names[] = {"Other", "IncomingCall", "MissedCall", "Voicemail", "Social", "Schedule",
                               "Email", "News", "HealthAndFitness", "BusinessAndFinance", "Location", "Entertainment"};
        bool ok = true;
        for (uint8_t i = 0; i < 12; ++i) ok = ok && std::string(category_name(i)) == names[i];
        ok = ok && std::string(category_name(12)) == "Reserved" && std::string(category_name(255)) == "Reserved";
        t.check(ok, "category.names");
    }

    // ================================================================ Notification Source
    {
        auto e = parse_source_event(fixtures::spec_source_added_uid42());
        t.check(e && e->event == EventId::Added && e->flags == 0x14 && e->category == category::Social &&
                    e->categoryCount == 3 && e->uid == 0x2A,
                "source.parse_fields");
    }
    {
        bool ok = true;
        for (uint8_t ev = 0; ev <= 2; ++ev) {
            auto e = parse_source_event(Bytes{ev, 0, 0, 0, 1, 0, 0, 0});
            ok = ok && e && static_cast<uint8_t>(e->event) == ev;
        }
        t.check(ok, "source.all_event_ids");
    }
    {
        bool ok = true;
        uint8_t bits[] = {evflag::Silent, evflag::Important, evflag::PreExisting, evflag::PositiveAction,
                          evflag::NegativeAction, 0x20, 0x40, 0x80, 0xFF, 0x00};
        for (uint8_t f : bits) {
            auto e = parse_source_event(Bytes{1, f, 9, 1, 0xFF, 0xFF, 0xFF, 0xFF});
            ok = ok && e && e->flags == f && e->uid == 0xFFFFFFFFu && e->category == 9;
        }
        t.check(ok, "source.every_flag_bit");
    }
    {
        bool ok = true;
        Bytes v = fixtures::spec_source_added_uid42();
        for (size_t n = 0; n < 8; ++n) ok = ok && !parse_source_event(slice(v, 0, n));
        t.check(ok, "source.short_input_rejected");
    }
    t.check(!parse_source_event(Bytes{3, 0, 0, 0, 1, 0, 0, 0}) && !parse_source_event(Bytes{0xFF, 0, 0, 0, 1, 0, 0, 0}),
            "source.reserved_event_id_rejected");
    {
        auto e = parse_source_event(Bytes{2, 0, 6, 0, 5, 0, 0, 0, 0xEE});
        t.check(e && e->event == EventId::Removed && e->uid == 5, "source.longer_value_accepted");
    }
    {
        bool ok = true;
        for (uint32_t i = 0; i < 300; ++i) {
            SourceEvent e;
            e.event = static_cast<EventId>(i % 3);
            e.flags = static_cast<uint8_t>(i * 7);
            e.category = static_cast<uint8_t>(i % 14);
            e.categoryCount = static_cast<uint8_t>(i);
            e.uid = i * 2654435761u;
            Bytes b = encode_source_event(e);
            auto p = parse_source_event(b);
            ok = ok && b.size() == 8 && p && p->event == e.event && p->flags == e.flags && p->category == e.category &&
                 p->categoryCount == e.categoryCount && p->uid == e.uid;
        }
        t.check(ok, "roundtrip.source_event");
    }

    // ================================================================ assembler
    auto req = standard_request(evflag::NegativeAction);
    auto rich = rich_values();
    Bytes richResp = encode_notification_response(77, rich);

    t.check(feed_cuts(77, req, richResp, {}, rich), "asm.single_fragment");
    {
        bool ok = true;
        for (size_t cut = 1; cut < richResp.size(); ++cut) ok = ok && feed_cuts(77, req, richResp, {cut}, rich);
        t.check(ok, "asm.split_at_every_boundary");
    }
    {
        bool ok = true;
        for (size_t c1 = 1; c1 < richResp.size() && ok; ++c1)
            for (size_t c2 = c1 + 1; c2 < richResp.size() && ok; ++c2) ok = feed_cuts(77, req, richResp, {c1, c2}, rich);
        t.check(ok, "asm.split_three_ways_everywhere");
    }
    {
        std::vector<size_t> cuts;
        for (size_t i = 1; i < richResp.size(); ++i) cuts.push_back(i);
        t.check(feed_cuts(77, req, richResp, cuts, rich), "asm.byte_by_byte");
    }
    {
        std::vector<AttrValue> empty{av(Attr::AppIdentifier, ""), av(Attr::Title, ""), av(Attr::Subtitle, ""),
                                     av(Attr::Message, ""), av(Attr::Date, "")};
        Bytes r = encode_notification_response(3, empty);
        t.check(r.size() == 5 + 5 * 3 && feed_cuts(3, standard_request(0), r, {}, empty) &&
                    feed_cuts(3, standard_request(0), r, {6, 9, 12}, empty),
                "asm.zero_length_attributes");
    }
    {
        // Cut inside the 4-byte emoji of the title and inside the 3-byte euro sign of the message.
        size_t titleStart = 5 + 3 + rich[0].utf8.size() + 3;
        size_t emojiMid = titleStart + 6;  // "Zo" + 2-byte e-diaeresis + space = 5 bytes, emoji starts at +5
        size_t msgStart = titleStart + rich[1].utf8.size() + 3 + 0 + 3;
        size_t euroMid = msgStart + 10;    // "Price: 5 " is 9 bytes; euro sign starts at +9
        bool cutsInside = (static_cast<uint8_t>(richResp[emojiMid]) & 0xC0) == 0x80 &&
                          (static_cast<uint8_t>(richResp[euroMid]) & 0xC0) == 0x80;
        ResponseAssembler a;
        a.expect_notification(77, req);
        bool ok = cutsInside && a.feed(slice(richResp, 0, emojiMid)) == Status::need_more &&
                  a.feed(slice(richResp, emojiMid, euroMid)) == Status::need_more &&
                  a.feed(slice(richResp, euroMid, richResp.size())) == Status::complete;
        ok = ok && a.notification().values.size() == 6 && a.notification().values[1].utf8 == rich[1].utf8 &&
             a.notification().values[3].utf8 == rich[3].utf8 &&
             bridge::from_utf8(a.notification().values[1].utf8) == std::wstring(L"Zo\x00EB \xD83D\xDE00");
        t.check(ok, "asm.utf8_split_across_fragments");
    }
    {
        ResponseAssembler a;
        a.expect_notification(78, req);
        t.check(a.feed(richResp) == Status::foreign && a.pending(), "asm.foreign_uid");
        a.expect_notification(0x0000004D | 0x01000000, req);  // differs only in the last UID byte
        t.check(a.feed(slice(richResp, 0, 4)) == Status::need_more && a.feed(slice(richResp, 4, 6)) == Status::foreign,
                "asm.foreign_uid_detected_on_last_byte");
        a.expect_notification(0x0000014D, req);  // second UID byte differs; only 3 bytes arrived
        t.check(a.feed(slice(richResp, 0, 3)) == Status::foreign, "asm.foreign_uid_early");
    }
    {
        ResponseAssembler a;
        a.expect_notification(77, req);
        Bytes bad = richResp;
        bad[0] = 0x01;
        Status s1 = a.feed(bad);
        a.expect_app("com.example.chat");
        Status s2 = a.feed(richResp);  // a notification response while an app response is expected
        t.check(s1 == Status::foreign && s2 == Status::foreign, "asm.wrong_command_byte");
    }
    {
        std::vector<AttrValue> swapped = rich;
        std::swap(swapped[1], swapped[2]);  // Subtitle before Title
        ResponseAssembler a;
        a.expect_notification(77, req);
        Status s = a.feed(encode_notification_response(77, swapped));
        t.check(s == Status::malformed && a.pending(), "asm.attribute_out_of_order");
        a.expect_notification(77, req);
        Bytes r = encode_notification_response(77, swapped);
        size_t secondTuple = 5 + 3 + rich[0].utf8.size();
        t.check(a.feed(slice(r, 0, secondTuple + 1)) == Status::malformed, "asm.out_of_order_detected_early");
    }
    {
        std::vector<AttrValue> v = rich;
        v[1].utf8.assign(129, 'x');
        ResponseAssembler a;
        a.expect_notification(77, req);
        Status over = a.feed(encode_notification_response(77, v));
        v[1].utf8.assign(128, 'x');
        Status at = a.feed(encode_notification_response(77, v));
        t.check(over == Status::malformed && at == Status::complete && a.notification().values[1].utf8.size() == 128,
                "asm.length_above_requested_max");
    }
    {
        std::vector<AttrValue> v = rich;
        v[4].utf8.assign(1025, '1');  // Date was requested without a length: cap 1024
        ResponseAssembler a;
        a.expect_notification(77, req);
        Status over = a.feed(encode_notification_response(77, v));
        v[4].utf8.assign(1024, '1');
        Status at = a.feed(encode_notification_response(77, v));
        t.check(over == Status::malformed && at == Status::complete, "asm.unbounded_attribute_cap_1024");
    }
    {
        ResponseAssembler a;
        bool ok = a.feed(richResp) == Status::unsolicited && !a.pending();
        a.expect_notification(77, req);
        a.reset();
        ok = ok && a.feed(richResp) == Status::unsolicited;
        t.check(ok, "asm.unsolicited");
    }
    {
        ResponseAssembler a;
        a.expect_notification(77, req);
        bool ok = a.feed(richResp) == Status::complete && a.feed(richResp) == Status::unsolicited;
        Bytes second = encode_notification_response(90, {av(Attr::Date, "20260101T000000")});
        a.expect_notification(90, {{Attr::Date, 0}});
        ok = ok && a.feed(slice(second, 0, 4)) == Status::need_more && a.feed(slice(second, 4, second.size())) == Status::complete &&
             a.notification().uid == 90 && a.notification().values.size() == 1 &&
             a.notification().values[0].utf8 == "20260101T000000";
        t.check(ok, "asm.reuse_after_completion");
    }
    {
        // A stray fragment, then the real response: foreign clears the buffer and keeps waiting.
        ResponseAssembler a;
        a.expect_notification(77, req);
        bool ok = a.feed(slice(richResp, 20, 40)) == Status::foreign && a.pending() &&
                  a.feed(slice(richResp, 0, 30)) == Status::need_more &&
                  a.feed(slice(richResp, 30, richResp.size())) == Status::complete;
        t.check(ok, "asm.pending_kept_after_foreign");
    }
    {
        ResponseAssembler a;
        a.expect_notification(77, req);
        Bytes bad = richResp;
        bad[5] = 0x03;  // first tuple claims to be Message
        bool ok = a.feed(bad) == Status::malformed && a.pending() && a.feed(richResp) == Status::complete;
        t.check(ok, "asm.pending_kept_after_malformed");
    }
    {
        ResponseAssembler a;
        a.expect_notification(77, req);
        Bytes trailing = richResp;
        trailing.push_back(0x00);
        t.check(a.feed(trailing) == Status::malformed && a.pending(), "asm.trailing_bytes_malformed");
    }
    {
        // Requested caps allow more than 4096 bytes in total; the buffer cap still applies.
        std::vector<AttrRequest> big{{Attr::Title, 3000}, {Attr::Message, 3000}};
        std::vector<AttrValue> v{av(Attr::Title, std::string(2000, 'a')), av(Attr::Message, std::string(2500, 'b'))};
        Bytes r = encode_notification_response(5, v);
        ResponseAssembler a;
        a.expect_notification(5, big);
        Status last = Status::need_more;
        for (auto const& f : fragment(r, 500)) {
            last = a.feed(f);
            if (last != Status::need_more) break;
        }
        std::vector<AttrValue> fits{av(Attr::Title, std::string(2000, 'a')), av(Attr::Message, std::string(2000, 'b'))};
        Bytes r2 = encode_notification_response(5, fits);  // 5 + 3 + 2000 + 3 + 2000 = 4011 bytes
        t.check(last == Status::malformed && a.pending() && a.feed(r2) == Status::complete, "asm.buffer_cap_4096");
    }
    {
        ResponseAssembler a;
        a.expect_notification(77, req);
        t.check(a.feed(Bytes{}) == Status::need_more && a.feed(richResp) == Status::complete, "asm.empty_fragment");
    }
    {
        ResponseAssembler a;
        a.expect_notification(8, {});
        t.check(a.feed(Bytes{0, 8, 0, 0, 0}) == Status::complete && a.notification().values.empty(),
                "asm.empty_request_completes_on_header");
    }
    {
        Bytes app = fixtures::app_response("com.apple.MobileSMS", "Messages");
        bool ok = app.size() == 1 + 19 + 1 + 3 + 8 && app[20] == 0x00;
        bool all = true;
        for (size_t cut = 0; cut <= app.size(); ++cut) {
            ResponseAssembler a;
            a.expect_app("com.apple.MobileSMS");
            Status s1 = cut ? a.feed(slice(app, 0, cut)) : Status::need_more;
            Status s2 = cut < app.size() ? a.feed(slice(app, cut, app.size())) : s1;
            bool good = (cut == app.size() || s1 == Status::need_more) && s2 == Status::complete &&
                        a.app().appId == "com.apple.MobileSMS" && a.app().values.size() == 1 &&
                        a.app().values[0].id == 0 && a.app().values[0].utf8 == "Messages";
            all = all && good;
        }
        t.check(ok && all, "asm.app_response_nul_terminated_id");
    }
    {
        ResponseAssembler a;
        a.expect_app("com.apple.MobileSMS");
        bool ok = a.feed(fixtures::app_response("com.apple.MobileSMSX", "X")) == Status::foreign &&
                  a.feed(fixtures::app_response("com.apple.Mobile", "X")) == Status::foreign &&
                  a.feed(fixtures::app_response("com.apple.mobilesms", "X")) == Status::foreign && a.pending();
        t.check(ok, "asm.app_foreign_id");
    }
    {
        ResponseAssembler a;
        a.expect_app("");
        bool ok = !a.pending() && a.feed(fixtures::app_response("", "X")) == Status::unsolicited;
        a.expect_app(std::string_view("a\0b", 3));
        ok = ok && !a.pending();
        t.check(ok, "asm.app_invalid_expectation_not_pending");
    }
    {
        ResponseAssembler a;
        a.expect_app("com.example.news");
        AttrValue name = av(Attr::AppIdentifier, std::string(1025, 'n'));
        t.check(a.feed(encode_app_response("com.example.news", {name})) == Status::malformed &&
                    a.feed(encode_app_response("com.example.news", {av(Attr::Title, "x")})) == Status::malformed,
                "asm.app_display_name_checks");
    }
    {
        ResponseAssembler a;
        a.expect_notification(77, req);
        a.feed(richResp);
        a.expect_app("com.example.chat");
        a.feed(fixtures::app_response("com.example.chat", "Chat"));
        bool had = !a.notification().values.empty() && !a.app().values.empty();
        a.wipe_results();
        t.check(had && a.notification().values.empty() && a.app().values.empty() && a.app().appId.empty() &&
                    a.notification().uid == 0,
                "asm.wipe_results");
    }

    // ================================================================ dates
    {
        auto d = parse_phone_date("20261210T091530");
        t.check(d && d->year == 2026 && d->month == 12 && d->day == 10 && d->hour == 9 && d->minute == 15 &&
                    d->second == 30,
                "date.valid");
    }
    t.check(!parse_phone_date("") && !parse_phone_date("20261210T09153") && !parse_phone_date("20261210T0915300") &&
                !parse_phone_date("20261210091530"),
            "date.wrong_length");
    t.check(!parse_phone_date("20261310T091530") && !parse_phone_date("20260010T091530"), "date.month_out_of_range");
    t.check(!parse_phone_date("2026121xT091530") && !parse_phone_date("20261210 091530") &&
                !parse_phone_date("+0261210T091530") && !parse_phone_date("20261210t091530") &&
                !parse_phone_date("2026-1210T09153"),
            "date.non_digits");
    t.check(parse_phone_date("20240229T000000") && !parse_phone_date("20250229T000000") &&
                parse_phone_date("20000229T000000") && !parse_phone_date("21000229T000000") &&
                !parse_phone_date("20260431T000000") && !parse_phone_date("20260100T000000") &&
                parse_phone_date("20261231T235959"),
            "date.day_range");
    t.check(!parse_phone_date("20261210T240000") && !parse_phone_date("20261210T236000") &&
                !parse_phone_date("20261210T235960") && !parse_phone_date("16001231T235959"),
            "date.time_and_year_range");
    {
        // Converting the phone's local time to UTC and back through the same zone gives the input,
        // and the offset is a plausible zone offset (at most 14 h).
        bool ok = true;
        const char* samples[] = {"20260115T120000", "20260715T120000", "20261210T091530", "19991231T235959"};
        for (auto sv : samples) {
            auto d = parse_phone_date(sv);
            auto ticks = d ? phone_date_to_utc_ticks(*d) : std::nullopt;
            if (!ticks) { ok = false; break; }
            FILETIME ft{static_cast<DWORD>(*ticks & 0xFFFFFFFFULL), static_cast<DWORD>(*ticks >> 32)};
            SYSTEMTIME utc{}, local{};
            ok = ok && FileTimeToSystemTime(&ft, &utc) && SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local);
            ok = ok && local.wYear == d->year && local.wMonth == d->month && local.wDay == d->day &&
                 local.wHour == d->hour && local.wMinute == d->minute && local.wSecond == d->second;
            SYSTEMTIME naive{};
            naive.wYear = static_cast<WORD>(d->year); naive.wMonth = static_cast<WORD>(d->month);
            naive.wDay = static_cast<WORD>(d->day); naive.wHour = static_cast<WORD>(d->hour);
            naive.wMinute = static_cast<WORD>(d->minute); naive.wSecond = static_cast<WORD>(d->second);
            FILETIME nf{};
            ok = ok && SystemTimeToFileTime(&naive, &nf);
            uint64_t n = (static_cast<uint64_t>(nf.dwHighDateTime) << 32) | nf.dwLowDateTime;
            uint64_t diff = n > *ticks ? n - *ticks : *ticks - n;
            ok = ok && diff <= 14ULL * 3600ULL * bridge::kTicksPerSecond;
        }
        t.check(ok, "date.to_utc_ticks_local_zone");
        t.check(!phone_date_to_utc_ticks(PhoneDate{2026, 2, 30, 0, 0, 0}) &&
                    !phone_date_to_utc_ticks(PhoneDate{2026, 1, 1, 25, 0, 0}),
                "date.to_utc_rejects_invalid_struct");
    }
    {
        bool ok = true;
        const char* samples[] = {"20261210T091530", "16010101T000000", "99991231T235959", "20240229T120000"};
        for (auto sv : samples) {
            auto d = parse_phone_date(sv);
            ok = ok && d && format_phone_date(*d) == sv;
        }
        ok = ok && format_phone_date(PhoneDate{2026, 13, 1, 0, 0, 0}).empty();
        t.check(ok, "roundtrip.phone_date");
    }

    // ================================================================ encoder / parser round trips
    {
        bool ok = true;
        for (uint32_t uid : {0u, 1u, 0x2Au, 0x80000000u, 0xFFFFFFFFu}) {
            for (uint8_t flags : {uint8_t{0}, evflag::NegativeAction}) {
                auto r = standard_request(flags);
                auto c = parse_control_point(build_get_notification_attributes(uid, r));
                ok = ok && c.attError == 0 && c.cmd == Cmd::GetNotificationAttributes && c.uid == uid && same_req(c.attrs, r);
            }
            auto p = parse_control_point(build_perform_action(uid, Action::Negative));
            ok = ok && p.attError == 0 && p.cmd == Cmd::PerformNotificationAction && p.uid == uid && p.action == Action::Negative;
        }
        auto g = parse_control_point(build_get_app_attributes("com.example.news"));
        ok = ok && g.attError == 0 && g.cmd == Cmd::GetAppAttributes && g.appId == "com.example.news" && g.attrs.size() == 1;
        t.check(ok, "roundtrip.control_point");
    }
    {
        bool ok = parse_control_point(Bytes{}).attError == atterr::InvalidCommand &&
                  parse_control_point(Bytes{0x03, 1, 0, 0, 0}).attError == atterr::UnknownCommand &&
                  parse_control_point(Bytes{0x00, 1, 0, 0}).attError == atterr::InvalidCommand &&           // short UID
                  parse_control_point(Bytes{0x00, 1, 0, 0, 0}).attError == atterr::InvalidCommand &&        // no attrs
                  parse_control_point(Bytes{0x00, 1, 0, 0, 0, 0x08}).attError == atterr::InvalidCommand &&  // bad id
                  parse_control_point(Bytes{0x00, 1, 0, 0, 0, 0x01, 0x80}).attError == atterr::InvalidCommand &&  // half length
                  parse_control_point(Bytes{0x01, 'a', 'b'}).attError == atterr::InvalidCommand &&          // no NUL
                  parse_control_point(Bytes{0x01, 0x00, 0x00}).attError == atterr::InvalidCommand &&        // empty id
                  parse_control_point(Bytes{0x01, 'a', 0x00}).attError == atterr::InvalidCommand &&         // no attr
                  parse_control_point(Bytes{0x01, 'a', 0x00, 0x01}).attError == atterr::InvalidCommand &&   // not DisplayName
                  parse_control_point(Bytes{0x02, 1, 0, 0, 0, 0x02}).attError == atterr::InvalidCommand &&  // action id
                  parse_control_point(Bytes{0x02, 1, 0, 0, 0, 0x01, 0x00}).attError == atterr::InvalidCommand;
        t.check(ok, "roundtrip.control_point_errors");
    }
    {
        bool ok = true;
        for (size_t max : {size_t{1}, size_t{2}, size_t{7}, size_t{20}, size_t{182}, size_t{512}}) {
            auto parts = fragment(richResp, max);
            ok = ok && concat(parts) == richResp && parts.size() == (richResp.size() + max - 1) / max;
            for (auto const& p : parts) ok = ok && !p.empty() && p.size() <= max;
        }
        ok = ok && fragment(richResp, 0).size() == 1 && fragment(Bytes{}, 20).empty();
        t.check(ok, "roundtrip.fragment");
    }
    {
        // Every attribute with assorted content, fragmented at a typical ATT payload size.
        bool ok = true;
        for (int round = 0; round < 40; ++round) {
            std::vector<AttrValue> v;
            std::vector<AttrRequest> rq;
            for (uint8_t id = 0; id <= 7; ++id) {
                std::string s;
                for (int k = 0; k < (round * 13 + id * 7) % 120; ++k) s.push_back(static_cast<char>(1 + ((k * 31 + id + round) % 254)));
                v.push_back(av(static_cast<Attr>(id), s));
                rq.push_back({static_cast<Attr>(id), 128});
            }
            uint32_t uid = static_cast<uint32_t>(round) * 0x01010101u;
            ResponseAssembler a;
            a.expect_notification(uid, rq);
            Status s = Status::need_more;
            for (auto const& f : fragment(encode_notification_response(uid, v), 20)) s = a.feed(f);
            ok = ok && s == Status::complete && same_values(a.notification().values, v);
        }
        t.check(ok, "roundtrip.notification_response");
    }
    {
        ResponseAssembler a;
        bool ok = true;
        for (std::string id : {std::string("a"), std::string("com.example.news"), std::string(155, 'z')}) {
            a.expect_app(id);
            Status s = Status::need_more;
            for (auto const& f : fragment(encode_app_response(id, {av(Attr::AppIdentifier, "Name " + id)}), 17)) s = a.feed(f);
            ok = ok && s == Status::complete && a.app().appId == id && a.app().values[0].utf8 == "Name " + id;
        }
        t.check(ok, "roundtrip.app_response");
    }

    // ================================================================ fixtures (fake phone flow)
    {
        auto n = fixtures::sample_message(42);
        n.title = std::string(126, 'T') + "\xC3\xA9" + "\xC3\xA9";  // 130 bytes; 128 would cut inside the 2nd e-acute
        auto ev = parse_source_event(fixtures::added(n, true));
        bool ok = ev && ev->event == EventId::Added && (ev->flags & evflag::PreExisting) && ev->uid == 42;
        uint32_t evUid = ev ? ev->uid : 0;
        uint8_t evFlags = ev ? ev->flags : uint8_t{0};
        auto cmd = parse_control_point(build_get_notification_attributes(evUid, standard_request(evFlags)));
        ResponseAssembler a;
        a.expect_notification(evUid, standard_request(evFlags));
        Status s = Status::need_more;
        for (auto const& f : fixtures::respond(n, cmd, 20)) s = a.feed(f);
        auto const& vals = a.notification().values;
        ok = ok && s == Status::complete && vals.size() == 6 && vals[0].utf8 == "com.apple.MobileSMS" &&
             vals[1].utf8.size() == 128 && vals[1].utf8 == std::string(126, 'T') + "\xC3\xA9" &&
             vals[3].utf8 == n.message && vals[4].utf8 == n.date && vals[5].utf8 == "Clear";
        auto appCmd = parse_control_point(build_get_app_attributes(vals[0].utf8));
        a.expect_app(vals[0].utf8);
        for (auto const& f : fixtures::respond(n, appCmd, 20)) s = a.feed(f);
        ok = ok && s == Status::complete && a.app().values[0].utf8 == "Messages";
        ok = ok && fixtures::respond(n, parse_control_point(build_perform_action(42, Action::Negative)), 20).empty() &&
             fixtures::respond(n, parse_control_point(build_get_notification_attributes(43, standard_request(0))), 20).empty();
        auto rm = parse_source_event(fixtures::removed(n));
        ok = ok && rm && rm->event == EventId::Removed && rm->uid == 42;
        t.check(ok, "fixtures.fake_phone_flow");
    }
    {
        auto n = fixtures::sample_news();
        auto vals = fixtures::answer(n, {{Attr::PositiveActionLabel, 0}, {Attr::MessageSize, 0}, {Attr::Subtitle, 3}});
        t.check(vals.size() == 3 && vals[0].utf8.empty() && vals[1].utf8 == std::to_string(n.message.size()) &&
                    vals[2].utf8 == "Wor" && fixtures::truncate_utf8("\xE2\x82\xAC", 2).empty(),
                "fixtures.answer_rules");
    }

    // ================================================================ identifiers
    Bytes key(32), key2(32);
    for (size_t i = 0; i < 32; ++i) {
        key[i] = static_cast<uint8_t>(i * 7 + 1);
        key2[i] = static_cast<uint8_t>(i * 11 + 3);
    }
    {
        auto a = ids::content_tag(key, L"com.example.chat", "20261210T081500", "Alex", "", "Hello");
        auto b = ids::content_tag(key, L"com.example.chat", "20261210T081500", "Alex", "", "Hello");
        t.check(a == b && a.size() == 32 && is_lower_hex(a), "ids.content_tag_stable_format");
        bool distinct = a != ids::content_tag(key2, L"com.example.chat", "20261210T081500", "Alex", "", "Hello") &&
                        a != ids::content_tag(key, L"com.example.chats", "20261210T081500", "Alex", "", "Hello") &&
                        a != ids::content_tag(key, L"com.example.chat", "20261210T081501", "Alex", "", "Hello") &&
                        a != ids::content_tag(key, L"com.example.chat", "20261210T081500", "Alex.", "", "Hello") &&
                        a != ids::content_tag(key, L"com.example.chat", "20261210T081500", "Alex", " ", "Hello") &&
                        a != ids::content_tag(key, L"com.example.chat", "20261210T081500", "Alex", "", "Hello!") &&
                        ids::content_tag(key, L"b", "d", "ab", "", "m") != ids::content_tag(key, L"b", "d", "a", "b", "m") &&
                        ids::content_tag(key, L"b", "d", "", "", "") != ids::content_tag(key, L"b", "", "d", "", "");
        t.check(distinct, "ids.content_tag_distinct_on_each_input");
        // Known-answer check: the tag equals HMAC over the exact documented message.
        Bytes mac = bridge::hmac_sha256(key, std::string("c2|com.example.chat|20261210T081500|Alex\x1F\x1FHello"));
        t.check(a == bridge::hex(mac.data(), 16), "ids.content_tag_message_layout");
    }
    {
        std::string tag = ids::content_tag(key, L"com.example.chat", "20261210T081500", "Alex", "", "Hello");
        auto k = ids::item_key(key, tag, 0);
        bool ok = k.size() == 22 && k.rfind("k2", 0) == 0 && is_lower_hex(k.substr(2)) && k == ids::item_key(key, tag, 0) &&
                  k != ids::item_key(key, tag, 1) && k != ids::item_key(key2, tag, 0) &&
                  k != ids::item_key(key, std::string(32, '0'), 0);
        Bytes mac = bridge::hmac_sha256(key, "k2|" + tag + "|0");
        t.check(ok && k == "k2" + bridge::hex(mac.data(), 10), "ids.item_key");
    }
    {
        auto b = ids::bundle_tag(key, L"com.apple.MobileSMS");
        auto d = ids::device_tag(key, L"BluetoothLE#BluetoothLE00:11:22:33:44:55-aa:bb:cc:dd:ee:ff");
        bool ok = b.size() == 12 && is_lower_hex(b) && b == ids::bundle_tag(key, L"com.apple.MobileSMS") &&
                  b != ids::bundle_tag(key, L"com.apple.mobilesms") && b != ids::bundle_tag(key2, L"com.apple.MobileSMS") &&
                  d.size() == 12 && is_lower_hex(d) &&
                  d == ids::device_tag(key, L"bluetoothle#bluetoothle00:11:22:33:44:55-AA:BB:CC:DD:EE:FF") &&
                  d != ids::device_tag(key, L"BluetoothLE#BluetoothLE00:11:22:33:44:55-aa:bb:cc:dd:ee:fe") &&
                  d != b;
        t.check(ok, "ids.bundle_and_device_tags");
    }
    t.check(ids::sanitize_bundle_id("com.apple.MobileSMS") == L"com.apple.MobileSMS" &&
                ids::sanitize_bundle_id("a") == L"a" && ids::sanitize_bundle_id("A-b_c.9") == L"A-b_c.9" &&
                ids::sanitize_bundle_id(std::string(155, 'x')) == std::wstring(155, L'x'),
            "ids.sanitize_accepts");
    t.check(ids::sanitize_bundle_id("").empty() && ids::sanitize_bundle_id(std::string(156, 'x')).empty() &&
                ids::sanitize_bundle_id("com.apple Mail").empty() && ids::sanitize_bundle_id("com/apple").empty() &&
                ids::sanitize_bundle_id("com|apple").empty() && ids::sanitize_bundle_id("caf\xC3\xA9").empty() &&
                ids::sanitize_bundle_id(std::string_view("a\0b", 3)).empty() && ids::sanitize_bundle_id("a\nb").empty() &&
                ids::sanitize_bundle_id("com.apple+x").empty(),
            "ids.sanitize_rejects");

    // ---- h2 handles
    std::string tag = ids::content_tag(key, L"com.apple.MobileSMS", "20261210T091530", "Alex", "", "Hi");
    ids::Handle2 h;
    h.seq = 12345;
    h.tag16 = tag.substr(0, 16);
    h.bundleTag = ids::bundle_tag(key, L"com.apple.MobileSMS");
    h.issued = 1800000000;
    std::string hs = ids::make_handle2(key, h);
    {
        ids::Handle2 out;
        auto st = ids::parse_handle2(key, hs, h.issued + 10, 900, out);
        auto dots = std::count(hs.begin(), hs.end(), '.');
        t.check(st == HandleStatus::ok && out.seq == h.seq && out.tag16 == h.tag16 && out.bundleTag == h.bundleTag &&
                    out.issued == h.issued && hs.rfind("h2.", 0) == 0 && dots == 2 && hs.size() < ids::kMaxHandleChars,
                "handle.roundtrip_and_format");
        auto first = hs.find('.', 3);
        auto payload = bridge::b64url_decode(std::string_view(hs).substr(3, first - 3));
        t.check(payload && std::string(payload->begin(), payload->end()) ==
                               "2|12345|" + h.tag16 + "|" + h.bundleTag + "|1800000000" &&
                    hs.size() - first - 1 == 22,
                "handle.payload_layout");
    }
    {
        ids::Handle2 out;
        bool ok = true;
        // Flip every character of the handle body in turn: never accepted.
        for (size_t i = 3; i < hs.size(); ++i) {
            if (hs[i] == '.') continue;
            std::string bad = hs;
            bad[i] = bad[i] == 'A' ? 'B' : 'A';
            auto st = ids::parse_handle2(key, bad, h.issued + 10, 900, out);
            ok = ok && st != HandleStatus::ok;
        }
        t.check(ok, "handle.tampered_rejected");
    }
    {
        ids::Handle2 out;
        t.check(ids::parse_handle2(key2, hs, h.issued + 10, 900, out) == HandleStatus::bad_signature, "handle.wrong_key");
    }
    {
        ids::Handle2 out;
        bool ok = ids::parse_handle2(key, hs, h.issued + 900, 900, out) == HandleStatus::ok &&
                  ids::parse_handle2(key, hs, h.issued + 901, 900, out) == HandleStatus::expired && out.seq == h.seq &&
                  ids::parse_handle2(key, hs, h.issued + 31, 30, out) == HandleStatus::expired;
        t.check(ok, "handle.expired");
    }
    {
        ids::Handle2 out;
        bool ok = ids::parse_handle2(key, hs, h.issued - 60, 900, out) == HandleStatus::ok &&
                  ids::parse_handle2(key, hs, h.issued - 61, 900, out) == HandleStatus::malformed;
        t.check(ok, "handle.issued_in_future");
    }
    {
        // Change the unused low bits of the last base64 character of the MAC: same bytes,
        // non-canonical spelling. Same for the payload segment when it has padding bits.
        ids::Handle2 out;
        std::string bad = hs;
        char& last = bad.back();
        last = b64char(b64val(last) ^ 1);
        bool ok = bad != hs && ids::parse_handle2(key, bad, h.issued + 10, 900, out) == HandleStatus::malformed;
        ok = ok && ids::parse_handle2(key, hs + "=", h.issued + 10, 900, out) == HandleStatus::malformed;
        std::string plus = hs;
        plus[5] = '+';
        ok = ok && ids::parse_handle2(key, plus, h.issued + 10, 900, out) == HandleStatus::malformed;
        t.check(ok, "handle.non_canonical_base64");
    }
    {
        ids::Handle2 out;
        std::string h1 = "h1" + hs.substr(2);
        bool ok = ids::parse_handle2(key, "", 0, 900, out) == HandleStatus::malformed &&
                  ids::parse_handle2(key, h1, h.issued, 900, out) == HandleStatus::malformed &&
                  ids::parse_handle2(key, "h2.abc", h.issued, 900, out) == HandleStatus::malformed &&
                  ids::parse_handle2(key, hs + ".AAAA", h.issued, 900, out) == HandleStatus::malformed &&
                  ids::parse_handle2(key, "h2." + std::string(400, 'A') + ".AAAAAAAAAAAAAAAAAAAAAA", h.issued, 900, out) ==
                      HandleStatus::malformed &&
                  ids::parse_handle2(key, " " + hs, h.issued, 900, out) == HandleStatus::malformed;
        t.check(ok, "handle.bad_shape");
    }
    {
        // Correctly signed payloads with invalid fields are still malformed.
        auto forge = [&](std::string const& p) {
            return "h2." + bridge::b64url(p) + "." + bridge::b64url(ids::detail::handle_mac(key, p));
        };
        std::string t16 = h.tag16, bt = h.bundleTag;
        const std::string bads[] = {
            "3|1|" + t16 + "|" + bt + "|1800000000",
            "2|0|" + t16 + "|" + bt + "|1800000000",
            "2|01|" + t16 + "|" + bt + "|1800000000",
            "2|1|" + t16.substr(1) + "|" + bt + "|1800000000",
            "2|1|" + std::string(16, 'A') + "|" + bt + "|1800000000",
            "2|1|" + t16 + "|" + bt + "0|1800000000",
            "2|1|" + t16 + "|" + bt + "|-5",
            "2|1|" + t16 + "|" + bt + "|1800000000|x",
            "2|1|" + t16 + "|" + bt,
        };
        ids::Handle2 out;
        bool ok = ids::parse_handle2(key, forge("2|1|" + t16 + "|" + bt + "|1800000000"), h.issued, 900, out) == HandleStatus::ok;
        for (auto const& p : bads) ok = ok && ids::parse_handle2(key, forge(p), h.issued, 900, out) == HandleStatus::malformed;
        t.check(ok, "handle.signed_but_invalid_payload");
    }
    {
        ids::Handle2 bad = h;
        bad.seq = 0;
        bool ok = ids::make_handle2(key, bad).empty();
        bad = h; bad.tag16 = "ABCDEF0123456789";
        ok = ok && ids::make_handle2(key, bad).empty();
        bad = h; bad.bundleTag = "abc";
        ok = ok && ids::make_handle2(key, bad).empty();
        bad = h; bad.issued = -1;
        ok = ok && ids::make_handle2(key, bad).empty();
        ok = ok && ids::make_handle2(key, h) == hs && ids::make_handle2(key2, h) != hs;
        t.check(ok, "handle.make_rejects_invalid_fields");
    }

    // ================================================================ result
    std::vector<std::string> failed;
    for (auto const& f : t.failures) failed.push_back(bridge::jstrA(f));
    bridge::JObj o;
    o.boolean("ok", t.failures.empty()).strA("suite", "ancs").num("passed", t.passed).raw("failed", bridge::jarray(failed));
    std::printf("%s\n", o.dump().c_str());
    return t.failures.empty() ? 0 : 1;
}
