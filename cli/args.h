// ancsbridge argument parsing, request envelope and the CLI's own JSON lines.
// Grammar: ancsbridge [--instance <suffix>] <command> [<verb>] [--name value | --flag]...
// The command table is bt::ipc::kCommands. Everything here is pure: no I/O, no Windows calls
// beyond what bridge_core.h's JSON writer needs.
#pragma once
#include "contracts/bt_types.h"
#include "contracts/ipc_contract.h"
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bt::cli {

// Exit codes.
enum Exit : int {
    kExitOk = 0,
    kExitInternal = 1,
    kExitUsage = 2,
    kExitService = 3,
    kExitRejected = 4,
    kExitPolicy = 5,
    kExitBluetooth = 6,
    kExitNotVerified = 7,
};
constexpr int kMinExitCode = 0, kMaxExitCode = 7;
constexpr size_t kMaxInstanceChars = 16;
constexpr size_t kMaxEchoChars = 64;  // user input echoed in an error message is cut to this length

// ---------------------------------------------------------------- command table helpers
inline std::vector<std::string> split_words(const char* s) {
    std::vector<std::string> out;
    std::string cur;
    for (const char* p = s; p && *p; ++p) {
        if (*p == ' ') {
            if (!cur.empty()) out.push_back(std::move(cur));
            cur.clear();
        } else {
            cur += *p;
        }
    }
    if (!cur.empty()) out.push_back(std::move(cur));
    return out;
}

struct OptionSpec {
    std::string name;
    bool takesValue = false;
};

inline std::vector<OptionSpec> options_of(ipc::CommandSpec const& c) {
    std::vector<OptionSpec> out;
    for (auto& w : split_words(c.options)) {
        OptionSpec o;
        if (!w.empty() && w.back() == '=') {
            o.takesValue = true;
            w.pop_back();
        }
        o.name = std::move(w);
        out.push_back(std::move(o));
    }
    return out;
}

inline ipc::CommandSpec const* find_command(std::string_view name) {
    for (auto const& c : ipc::kCommands)
        if (name == c.name) return &c;
    return nullptr;
}

// ---------------------------------------------------------------- text helpers
inline bool is_printable_ascii(wchar_t c) { return c >= 0x20 && c <= 0x7E; }

inline bool to_printable_ascii(std::wstring_view w, std::string& out) {
    out.clear();
    out.reserve(w.size());
    for (wchar_t c : w) {
        if (!is_printable_ascii(c)) return false;
        out += static_cast<char>(c);
    }
    return true;
}

// For echoing user input in an error message: printable ASCII kept, anything else becomes '?',
// cut to kMaxEchoChars. The JSON writer escapes the rest.
inline std::string echo(std::wstring_view w) {
    std::string o;
    for (wchar_t c : w) {
        if (o.size() >= kMaxEchoChars) {
            o += "...";
            break;
        }
        o += is_printable_ascii(c) ? static_cast<char>(c) : '?';
    }
    return o;
}

inline bool valid_instance(std::wstring_view s) {
    if (s.empty() || s.size() > kMaxInstanceChars) return false;
    for (wchar_t c : s)
        if (!bridge::is_ascii_alnum(c)) return false;
    return true;
}

inline bool starts_with_dashes(std::wstring_view s) { return s.size() >= 2 && s[0] == L'-' && s[1] == L'-'; }

// ---------------------------------------------------------------- parsing
enum class Kind { Remote, Help, Version };

struct Parsed {
    bool ok = false;
    Kind kind = Kind::Remote;
    std::string command = "none";  // value of the "command" field in any line the CLI prints itself
    std::string verb;
    std::vector<std::pair<std::string, std::string>> opts;  // in argument order, verb not included
    std::wstring instance;                                  // empty = installed service
    std::string error;                                      // usage message when !ok
    std::string errorOption;                                // offending option or argument, if any
};

namespace detail {
inline Parsed fail(Parsed p, std::string message, std::string option = {}) {
    p.ok = false;
    p.error = std::move(message);
    p.errorOption = std::move(option);
    return p;
}
}  // namespace detail

// args: the command line without argv[0].
inline Parsed parse_args(std::vector<std::wstring> const& args) {
    Parsed p;
    size_t i = 0;
    const size_t n = args.size();

    // global option, before the command only
    while (i < n && starts_with_dashes(args[i])) {
        if (args[i] != L"--instance") return detail::fail(p, "unknown option before the command", echo(args[i]));
        if (!p.instance.empty()) return detail::fail(p, "duplicate option", "--instance");
        if (i + 1 >= n || starts_with_dashes(args[i + 1]))
            return detail::fail(p, "missing value for option", "--instance");
        if (!valid_instance(args[i + 1]))
            return detail::fail(p, "--instance must be 1 to 16 ASCII letters or digits", "--instance");
        p.instance = args[i + 1];
        i += 2;
    }
    if (i >= n) return detail::fail(p, "missing command; run 'ancsbridge help'");

    std::string cmd;
    if (!to_printable_ascii(args[i], cmd) || cmd.empty() || cmd[0] == '-') {
        p.command = "unknown";
        return detail::fail(p, "unknown command; run 'ancsbridge help'", echo(args[i]));
    }
    ++i;

    if (cmd == "help" || cmd == "version") {
        p.command = cmd;
        p.kind = cmd == "help" ? Kind::Help : Kind::Version;
        if (i < n) return detail::fail(p, cmd + " takes no arguments", echo(args[i]));
        p.ok = true;
        return p;
    }

    auto const* spec = find_command(cmd);
    if (!spec) {
        p.command = "unknown";
        return detail::fail(p, "unknown command; run 'ancsbridge help'", echo(args[i - 1]));
    }
    p.command = spec->name;

    auto verbs = split_words(spec->verbs);
    if (!verbs.empty()) {
        std::string list;
        for (auto const& v : verbs) list += (list.empty() ? "" : "|") + v;
        if (i >= n || starts_with_dashes(args[i]))
            return detail::fail(p, p.command + " needs a verb: " + list);
        std::string verb;
        bool known = false;
        if (to_printable_ascii(args[i], verb))
            for (auto const& v : verbs) known = known || v == verb;
        if (!known) return detail::fail(p, "unknown verb for " + p.command + "; expected " + list, echo(args[i]));
        p.verb = verb;
        ++i;
    }

    auto specs = options_of(*spec);
    while (i < n) {
        std::wstring const& a = args[i];
        if (!starts_with_dashes(a)) return detail::fail(p, "unexpected argument", echo(a));
        std::string name;
        OptionSpec const* os = nullptr;
        if (to_printable_ascii(std::wstring_view(a).substr(2), name))
            for (auto const& s : specs)
                if (s.name == name) os = &s;
        if (!os) {
            if (a == L"--instance") return detail::fail(p, "--instance must come before the command", "--instance");
            return detail::fail(p, "unknown option for " + p.command, echo(a));
        }
        for (auto const& [k, v] : p.opts)
            if (k == name) return detail::fail(p, "duplicate option", "--" + name);
        if (!os->takesValue) {
            p.opts.emplace_back(name, "1");
            ++i;
            continue;
        }
        if (i + 1 >= n || starts_with_dashes(args[i + 1])) return detail::fail(p, "missing value for option", "--" + name);
        std::wstring const& vw = args[i + 1];
        if (vw.empty()) return detail::fail(p, "empty value for option", "--" + name);
        if (vw.size() > ipc::kMaxOptionValueBytes) return detail::fail(p, "value longer than 8192 characters", "--" + name);
        std::string value;
        if (!to_printable_ascii(vw, value))
            return detail::fail(p, "value must be printable ASCII (no control or non-ASCII characters)", "--" + name);
        p.opts.emplace_back(name, std::move(value));
        i += 2;
    }
    p.ok = true;
    return p;
}

// ---------------------------------------------------------------- request envelope
// {"v":2,"command":"<name>","opts":{"verb":"<verb>","<name>":"<value>",...}}  (ASCII, so UTF-8 as is)
inline std::string request_json(Parsed const& p) {
    bridge::JObj opts;
    if (!p.verb.empty()) opts.strA("verb", p.verb);
    for (auto const& [k, v] : p.opts) opts.strA(k.c_str(), v);
    bridge::JObj o;
    o.num("v", ipc::kProtocolVersion).strA("command", p.command).obj("opts", opts);
    return o.dump();
}

// True when the command cannot change anything (used for sideEffects on the CLI's own error
// lines once a request may already have reached the service).
inline bool is_read_only(Parsed const& p) {
    if (p.kind != Kind::Remote) return true;
    std::string_view c = p.command;
    if (c == "status" || c == "read" || c == "prepare-dismiss" || c == "devices" || c == "diag") return true;
    if (c == "config") return p.verb == "show";
    return false;
}

// ---------------------------------------------------------------- the CLI's own lines
inline bridge::JObj base(bool ok, std::string_view command) {
    bridge::JObj o;
    o.boolean("ok", ok).strA("schema", bt::kSchema).strA("command", command);
    return o;
}

inline std::string error_line(std::string_view command, const char* code, std::string_view message,
                              bridge::JObj const& details = {}, bool sideEffects = false) {
    bridge::JObj err;
    err.strA("code", code).strA("message", message);
    if (!details.empty()) err.obj("details", details);
    bridge::JObj o = base(false, command);
    o.obj("error", err).boolean("sideEffects", sideEffects);
    return o.dump();
}

inline std::string usage_line(Parsed const& p) {
    bridge::JObj d;
    if (!p.errorOption.empty()) d.strA("argument", p.errorOption);
    return error_line(p.command, "usage", p.error, d, false);
}

inline std::string help_line() {
    std::vector<std::string> cmds;
    auto describe = [](std::string_view name, std::vector<std::string> const& verbs, std::vector<OptionSpec> const& opts,
                       bool agentMayUse) {
        std::vector<std::string> v, o;
        for (auto const& x : verbs) v.push_back(bridge::jstrA(x));
        for (auto const& x : opts) o.push_back(bridge::jstrA("--" + x.name + (x.takesValue ? " <value>" : "")));
        bridge::JObj c;
        c.strA("name", name).raw("verbs", bridge::jarray(v)).raw("options", bridge::jarray(o)).boolean("agentMayUse", agentMayUse);
        return c.dump();
    };
    for (auto const& c : ipc::kCommands) cmds.push_back(describe(c.name, split_words(c.verbs), options_of(c), c.agentMayUse));
    cmds.push_back(describe("help", {}, {}, true));
    cmds.push_back(describe("version", {}, {}, true));
    bridge::JObj o = base(true, "help");
    o.strA("version", bt::kVersion)
        .strA("usage", "ancsbridge [--instance <suffix>] <command> [<verb>] [--option value | --flag]...")
        .raw("commands", bridge::jarray(cmds))
        .boolean("sideEffects", false);
    return o.dump();
}

inline std::string version_line() {
    bridge::JObj o = base(true, "version");
    o.strA("version", bt::kVersion).num("protocol", ipc::kProtocolVersion).boolean("sideEffects", false);
    return o.dump();
}

}  // namespace bt::cli
