#include <windows.h>
#include <windivert.h>

#include <stdio.h>
#include <inttypes.h>
#include <string.h>

#include "discord_process.h"
#include "filter.h"
#include "packet.h"
#include "replies.h"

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

static BOOL send_packet(HANDLE handle, uint8_t *packet, size_t size, WINDIVERT_ADDRESS address)
{
    return WinDivertHelperCalcChecksums(packet, (UINT)size, &address, 0) &&
           WinDivertSend(handle, packet, (UINT)size, NULL, &address);
}

static int capture_packets(void)
{
    if (start_reply_capture()) {
        return 1;
    }
    divert = WinDivertOpen(outbound_filter, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (divert == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        fprintf(stderr, "WinDivertOpen failed (Windows error %lu).\n", error);
        if (error == ERROR_ACCESS_DENIED) {
            fputs("Run from an elevated terminal.\n", stderr);
        }
        stop_reply_capture();
        return 1;
    }
    if (!SetConsoleCtrlHandler(stop_capture, TRUE)) {
        fprintf(stderr, "Cannot install Ctrl+C handler (Windows error %lu).\n", GetLastError());
        WinDivertClose(divert);
        stop_reply_capture();
        return 1;
    }

    puts("Filtering outbound Discord handshakes and observing inbound replies. Press Ctrl+C to stop.");
    fflush(stdout);
    uint8_t packet[IPV4_PACKET_MAX];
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

        char destination[16] = {0};
        uint32_t owner = 0;
        bool ready = false;
        if (!InterlockedCompareExchange(&draining, 0, 0)) {
            owner = find_discord_owner(packet, size, destination);
            ready = split_discord_hello(packet, size, owner != 0, &split);
        }
        if (ready || owner) {
            watch_discord_reply(packet, size);
        }
        const BOOL sent_split = ready &&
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
        if (owner) {
            printf("Discord.exe (PID %" PRIu32 ") -> %s:443%s%s [%s]\n",
                   owner, destination[0] ? destination : "unknown",
                   ready ? " " : "", ready ? split.hostname : "",
                   sent_split ? "split" : "forwarded unchanged");
            fflush(stdout);
        }
    }

    SetConsoleCtrlHandler(stop_capture, FALSE);
    AcquireSRWLockExclusive(&divert_lock);
    WinDivertClose(divert);
    divert = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&divert_lock);
    printf("Discord handshakes split: %llu\n", split_count);
    if (stop_reply_capture()) {
        result = 1;
    }
    return result;
}

static int run(void)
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

    const int result = capture_packets();
    CloseHandle(instance);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        const int result = run();
        DWORD attached_process;
        DWORD input_mode;
        if (GetConsoleProcessList(&attached_process, 1) == 1 &&
            GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &input_mode)) {
            fflush(stdout);
            fputs("Press Enter to close.\n", stderr);
            (void)getchar();
        }
        return result;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        puts("Usage: nopeDPI [run]\n       nopeDPI --check-filter\n       nopeDPI --help");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--check-filter") == 0) {
        const char *error = NULL;
        if (!WinDivertHelperCompileFilter(outbound_filter, WINDIVERT_LAYER_NETWORK,
                                          NULL, 0, &error, NULL) ||
            !WinDivertHelperCompileFilter(inbound_filter, WINDIVERT_LAYER_NETWORK,
                                          NULL, 0, &error, NULL)) {
            fprintf(stderr, "Invalid WinDivert filter: %s\n", error ? error : "unknown error");
            return 1;
        }
        puts("WinDivert filters compiled successfully.");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "run") == 0) {
        return run();
    }

    fputs("Use nopeDPI --help for usage.\n", stderr);
    return 2;
}
