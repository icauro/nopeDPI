#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture.h"
#include "console.h"
#include "dns_fix.h"
#include "log.h"
#include "sites.h"

static BOOL WINAPI stop_on_ctrl_c(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) {
        return FALSE;
    }
    return stop_capture();
}

static int run(Options options)
{
    HANDLE instance = claim_capture();
    if (!instance) {
        return 1;
    }
    if (!SetConsoleCtrlHandler(stop_on_ctrl_c, TRUE)) {
        log_message(LOG_ERROR, "Cannot install Ctrl+C handler (Windows error %lu).",
                    GetLastError());
        CloseHandle(instance);
        return 1;
    }
    const int result = capture_packets(options, "Press Ctrl+C to stop.");
    SetConsoleCtrlHandler(stop_on_ctrl_c, FALSE);
    CloseHandle(instance);
    return result;
}

static bool parse_ttl(const char *text, uint8_t *ttl)
{
    char *end;
    const unsigned long value = strtoul(text, &end, 10);
    if (end == text || *end || value < 1 || value > 64) {
        return false;
    }
    *ttl = (uint8_t)value;
    return true;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--fix-dns") == 0) {
        return use_dns(PROVIDER_QUAD9) ? 0 : 1;
    }
    if (argc == 2 && strncmp(argv[1], "--fix-dns=", 10) == 0) {
        for (int provider = 0; provider < PROVIDER_COUNT; ++provider) {
            if (_stricmp(argv[1] + 10, provider_name((DnsProvider)provider)) == 0) {
                return use_dns((DnsProvider)provider) ? 0 : 1;
            }
        }
        fputs("Use --fix-dns=quad9 or --fix-dns=cloudflare.\n", stderr);
        return 2;
    }
    if (argc == 2 && strcmp(argv[1], "--restore-dns") == 0) {
        return restore_dns() ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        puts("Usage: nopeDPI-console [run] [--method=NAME] [--ttl=N] [--no-udp-decoys]\n"
             "                       [--allow-quic]\n"
             "       nopeDPI-console --fix-dns[=quad9|cloudflare] | --restore-dns\n"
             "       nopeDPI-console --help\n"
             "  --method=NAME    use one method for every site instead of learning:\n"
             "                   split, ttl, fake, disorder, or record\n"
             "  --ttl=N          send TTL decoys that expire after N hops instead of\n"
             "                   measuring the hop count to each server\n"
             "  --no-udp-decoys  do not send junk before voice and WebRTC calls\n"
             "  --allow-quic     keep QUIC (HTTP/3 over UDP 443) instead of blocking it\n"
             "  --fix-dns        switch connected adapters to Quad9 DNS over HTTPS,\n"
             "                   which nopeDPI offers when DNS answers look faked;\n"
             "                   add =cloudflare for Cloudflare DNS over HTTPS\n"
             "  --restore-dns    go back to the DNS servers the network assigns");
        return 0;
    }
    Options options = {.block_quic = true, .udp_decoys = true};
    for (int i = 1; i < argc; ++i) {
        if (i == 1 && strcmp(argv[i], "run") == 0) {
            continue;
        }
        if (strcmp(argv[i], "--allow-quic") == 0) {
            options.block_quic = false;
        } else if (strcmp(argv[i], "--no-udp-decoys") == 0) {
            options.udp_decoys = false;
        } else if (strncmp(argv[i], "--method=", 9) == 0 &&
                   parse_method(argv[i] + 9, &options.method)) {
            options.fixed = true;
        } else if (strncmp(argv[i], "--ttl=", 6) != 0 ||
                   !parse_ttl(argv[i] + 6, &options.fixed_ttl)) {
            fputs("Use nopeDPI-console --help for usage.\n", stderr);
            return 2;
        }
    }
    load_site_lists();
    offer_dns_fix(ask_console);
    const int result = run(options);
    if (argc == 1) {
        pause_if_own_console();
    }
    return result;
}
