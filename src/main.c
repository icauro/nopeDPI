#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "console.h"
#include "divert.h"
#include "filter.h"
#include "owner.h"
#include "packet.h"
#include "replies.h"

typedef struct {
    bool all_hosts;  // Split every TLS hostname, not only Discord domains.
    bool block_quic; // Drop outbound UDP 443 so browsers fall back to TCP.
} Options;

static HANDLE divert;
static SRWLOCK divert_lock = SRWLOCK_INIT;
static volatile LONG draining;

static BOOL WINAPI stop_capture(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) {
        return FALSE;
    }
    AcquireSRWLockShared(&divert_lock);
    BOOL stopped = FALSE;
    if (divert != INVALID_HANDLE_VALUE) {
        stopped = WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_RECV);
        if (stopped) {
            InterlockedExchange(&draining, 1);
        }
    }
    ReleaseSRWLockShared(&divert_lock);
    return stopped;
}

static bool send_packet(HANDLE handle, uint8_t *packet, size_t size, WINDIVERT_ADDRESS address)
{
    return WinDivertHelperCalcChecksums(packet, (UINT)size, &address, 0) &&
           WinDivertSend(handle, packet, (UINT)size, NULL, &address);
}

static void log_handshake(const Owner *owner, bool ready, const PacketSplit *split,
                          bool sent_split)
{
    // IPv6 addresses go in brackets so the port stays readable.
    printf("%s (PID %" PRIu32 ") -> %s%s%s:443%s%s [%s]\n",
           owner->exe[0] ? owner->exe : "unknown process", owner->pid,
           owner->ipv6 ? "[" : "", owner->destination[0] ? owner->destination : "unknown",
           owner->ipv6 ? "]" : "",
           ready ? " " : "", ready ? split->hostname : "",
           sent_split ? "split" : "forwarded unchanged");
    fflush(stdout);
}

static int capture_packets(Options options)
{
    HANDLE quic = INVALID_HANDLE_VALUE;
    if (options.block_quic) {
        quic = open_divert(quic_filter, WINDIVERT_FLAG_DROP, "QUIC blocking");
        if (quic == INVALID_HANDLE_VALUE) {
            return 1;
        }
    }
    if (start_reply_capture()) {
        if (quic != INVALID_HANDLE_VALUE) {
            WinDivertClose(quic);
        }
        return 1;
    }
    divert = open_divert(outbound_filter, 0, "outbound capture");
    if (divert == INVALID_HANDLE_VALUE || !SetConsoleCtrlHandler(stop_capture, TRUE)) {
        if (divert != INVALID_HANDLE_VALUE) {
            fprintf(stderr, "Cannot install Ctrl+C handler (Windows error %lu).\n",
                    GetLastError());
            WinDivertClose(divert);
        }
        stop_reply_capture();
        if (quic != INVALID_HANDLE_VALUE) {
            WinDivertClose(quic);
        }
        return 1;
    }

    printf("Splitting TLS handshakes for %s%s. Press Ctrl+C to stop.\n",
           options.all_hosts ? "every hostname" : "Discord hostnames and Discord.exe",
           options.block_quic ? " and blocking QUIC" : "");
    fflush(stdout);
    uint8_t packet[PACKET_MAX];
    PacketSplit split = {0};
    unsigned long long split_count = 0;
    int result = 0;

    for (;;) {
        WINDIVERT_ADDRESS address;
        UINT size;
        if (!WinDivertRecv(divert, packet, sizeof packet, &size, &address)) {
            const DWORD error = GetLastError();
            if (error != ERROR_NO_DATA) {
                fprintf(stderr, "WinDivertRecv failed (Windows error %lu).\n", error);
                result = 1;
            }
            break;
        }

        Owner owner = {0};
        bool ready = false;
        if (!InterlockedCompareExchange(&draining, 0, 0)) {
            owner = find_owner(packet, size);
            ready = split_hello(packet, size, options.all_hosts || owner.discord, &split);
        }
        if (ready || owner.discord) {
            watch_reply(packet, size);
        }
        const bool sent_split = ready &&
            send_packet(divert, split.first, split.first_size, address) &&
            send_packet(divert, split.second, split.second_size, address);
        if (sent_split) {
            ++split_count;
        }
        // Also recover with the original if either split send fails. TCP
        // tolerates the duplicate prefix if the first segment was sent.
        if (!sent_split && !send_packet(divert, packet, size, address)) {
            fprintf(stderr, "Forwarding a packet failed (Windows error %lu).\n", GetLastError());
            result = 1;
            InterlockedExchange(&draining, 1);
            if (!WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_RECV)) {
                break;
            }
            continue;
        }
        if (ready || owner.discord) {
            log_handshake(&owner, ready, &split, sent_split);
        }
    }

    SetConsoleCtrlHandler(stop_capture, FALSE);
    AcquireSRWLockExclusive(&divert_lock);
    WinDivertClose(divert);
    divert = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&divert_lock);
    printf("TLS handshakes split: %llu\n", split_count);
    if (stop_reply_capture()) {
        result = 1;
    }
    if (quic != INVALID_HANDLE_VALUE) {
        WinDivertClose(quic);
    }
    return result;
}

static int run(Options options)
{
    HANDLE instance = CreateMutexW(NULL, FALSE, L"Local\\nopeDPI.PacketCapture");
    const DWORD error = GetLastError();
    if (!instance) {
        fprintf(stderr, "Checking for another nopeDPI instance failed (Windows error %lu).\n",
                error);
        return 1;
    }
    if (error == ERROR_ALREADY_EXISTS) {
        CloseHandle(instance);
        fputs("nopeDPI is already running in this Windows session.\n", stderr);
        return 1;
    }

    const int result = capture_packets(options);
    CloseHandle(instance);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        puts("Usage: nopeDPI [run] [--all] [--allow-quic]\n"
             "       nopeDPI --help\n"
             "  --all          split every TLS hostname, not only Discord\n"
             "  --allow-quic   keep QUIC (HTTP/3 over UDP 443) instead of blocking it");
        return 0;
    }
    Options options = {false, true};
    for (int i = 1; i < argc; ++i) {
        if (i == 1 && strcmp(argv[i], "run") == 0) {
            continue;
        }
        if (strcmp(argv[i], "--all") == 0) {
            options.all_hosts = true;
        } else if (strcmp(argv[i], "--allow-quic") == 0) {
            options.block_quic = false;
        } else {
            fputs("Use nopeDPI --help for usage.\n", stderr);
            return 2;
        }
    }
    const int result = run(options);
    if (argc == 1) {
        pause_if_own_console();
    }
    return result;
}
