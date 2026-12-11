// ancsbridge.exe - thin command-line client for the ancs-bridge service.
// Parses arguments, sends one request over the named pipe, prints exactly one ASCII JSON line on
// stdout and exits with the service's exit code. Nothing is ever written to stderr. It reads and
// writes no files, creates no processes, has no configuration and never starts the service.
#include "cli/ipc_client.h"
#include <fcntl.h>
#include <io.h>

int wmain(int argc, wchar_t** argv) {
    _setmode(_fileno(stdout), _O_BINARY);
    std::string line;
    int code = bt::cli::kExitInternal;
    try {
        std::vector<std::wstring> args;
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        code = bt::cli::run(args, line);
    } catch (...) {
        line = bt::cli::error_line("none", "internal", "unexpected internal error in ancsbridge");
        code = bt::cli::kExitInternal;
    }
    line += '\n';
    fwrite(line.data(), 1, line.size(), stdout);
    fflush(stdout);
    return code;
}
