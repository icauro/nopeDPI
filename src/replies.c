#include <stdio.h>

#include "divert.h"
#include "filter.h"
#include "packet.h"
#include "replies.h"

enum { MAX_WATCHES = 256, WATCH_TIME_MS = 30000 };

typedef struct {
    Flow connection;
    ULONGLONG expires;
    bool saw_hello;
    bool saw_reset;
} Watch;

static HANDLE receiver;
static HANDLE worker;
static SRWLOCK watches_lock = SRWLOCK_INIT;
static Watch watches[MAX_WATCHES];
static unsigned long long server_hellos;
static unsigned long long resets;

void watch_reply(const PacketInfo *info)
{
    const Flow connection = packet_flow(info, true);

    AcquireSRWLockExclusive(&watches_lock);
    const ULONGLONG now = GetTickCount64();
    Watch *oldest = &watches[0];
    for (size_t i = 0; i < MAX_WATCHES; ++i) {
        Watch *watch = &watches[i];
        if (watch->expires > now && same_flow(&watch->connection, &connection)) {
            watch->expires = now + WATCH_TIME_MS;
            ReleaseSRWLockExclusive(&watches_lock);
            return;
        }
        if (watch->expires < oldest->expires) {
            oldest = watch;
        }
    }
    *oldest = (Watch){connection, now + WATCH_TIME_MS, false, false};
    ReleaseSRWLockExclusive(&watches_lock);
}

static DWORD WINAPI receive_replies(void *context)
{
    const HANDLE handle = context;
    uint8_t packet[PACKET_MAX];
    UINT size;
    while (WinDivertRecv(handle, packet, sizeof packet, &size, NULL)) {
        PacketInfo info;
        if (!parse_packet(packet, size, &info) || info.udp) {
            continue;
        }
        const Flow connection = packet_flow(&info, false);
        const bool reset = info.reset;

        AcquireSRWLockExclusive(&watches_lock);
        const ULONGLONG now = GetTickCount64();
        for (size_t i = 0; i < MAX_WATCHES; ++i) {
            Watch *watch = &watches[i];
            if (watch->expires <= now || !same_flow(&watch->connection, &connection)) {
                continue;
            }
            if (reset && !watch->saw_reset) {
                ++resets;
                watch->saw_reset = true;
            } else if (!reset && !watch->saw_hello) {
                ++server_hellos;
                watch->saw_hello = true;
            }
            break;
        }
        ReleaseSRWLockExclusive(&watches_lock);
    }
    return GetLastError();
}

int start_reply_capture(void)
{
    // Clone replies for observation. The original packets go to Windows.
    receiver = open_divert(inbound_filter, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
                           "inbound capture");
    if (receiver == INVALID_HANDLE_VALUE) {
        return 1;
    }
    worker = CreateThread(NULL, 0, receive_replies, receiver, 0, NULL);
    if (!worker) {
        fprintf(stderr, "Creating inbound capture thread failed (Windows error %lu).\n",
                GetLastError());
        WinDivertClose(receiver);
        return 1;
    }
    return 0;
}

int stop_reply_capture(void)
{
    const BOOL shutdown = WinDivertShutdown(receiver, WINDIVERT_SHUTDOWN_RECV);
    if (!shutdown) {
        fprintf(stderr, "Stopping inbound capture failed (Windows error %lu).\n", GetLastError());
        WinDivertClose(receiver);
    }
    WaitForSingleObject(worker, INFINITE);
    DWORD error = ERROR_GEN_FAILURE;
    GetExitCodeThread(worker, &error);
    CloseHandle(worker);
    if (shutdown) {
        WinDivertClose(receiver);
    }

    printf("Tracked connections with inbound TLS ServerHello: %llu\n"
           "Tracked connections with inbound TCP reset: %llu\n", server_hellos, resets);
    if (shutdown && error != ERROR_NO_DATA) {
        fprintf(stderr, "Inbound capture ended early (Windows error %lu).\n", error);
        return 1;
    }
    return shutdown ? 0 : 1;
}
