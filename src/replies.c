#include <windows.h>
#include <windivert.h>

#include <stdio.h>

#include "filter.h"
#include "packet.h"
#include "replies.h"

enum { MAX_WATCHES = 256, WATCH_TIME_MS = 30000 };

typedef struct {
    uint32_t client_ip;
    uint32_t server_ip;
    uint16_t client_port;
    uint16_t server_port;
} Connection;

typedef struct {
    Connection connection;
    ULONGLONG expires;
    BOOL saw_hello;
    BOOL saw_reset;
} Watch;

static HANDLE receiver;
static HANDLE worker;
static SRWLOCK watches_lock = SRWLOCK_INIT;
static Watch watches[MAX_WATCHES];
static unsigned long long server_hellos;
static unsigned long long resets;

static BOOL same_connection(Connection a, Connection b)
{
    return a.client_ip == b.client_ip && a.server_ip == b.server_ip &&
           a.client_port == b.client_port && a.server_port == b.server_port;
}

void watch_discord_reply(const uint8_t *packet, size_t size)
{
    PWINDIVERT_IPHDR ip;
    PWINDIVERT_TCPHDR tcp;
    if (!WinDivertHelperParsePacket(packet, (UINT)size, &ip, NULL, NULL, NULL,
                                   NULL, &tcp, NULL, NULL, NULL, NULL, NULL) ||
        !ip || !tcp) {
        return;
    }
    const Connection connection = {ip->SrcAddr, ip->DstAddr, tcp->SrcPort, tcp->DstPort};

    AcquireSRWLockExclusive(&watches_lock);
    const ULONGLONG now = GetTickCount64();
    Watch *oldest = &watches[0];
    for (size_t i = 0; i < MAX_WATCHES; ++i) {
        Watch *watch = &watches[i];
        if (watch->expires > now && same_connection(watch->connection, connection)) {
            watch->expires = now + WATCH_TIME_MS;
            ReleaseSRWLockExclusive(&watches_lock);
            return;
        }
        if (watch->expires < oldest->expires) {
            oldest = watch;
        }
    }
    *oldest = (Watch){connection, now + WATCH_TIME_MS, FALSE, FALSE};
    ReleaseSRWLockExclusive(&watches_lock);
}

static DWORD WINAPI receive_replies(void *context)
{
    const HANDLE handle = context;
    uint8_t packet[IPV4_PACKET_MAX];
    UINT size;
    while (WinDivertRecv(handle, packet, sizeof packet, &size, NULL)) {
        PWINDIVERT_IPHDR ip;
        PWINDIVERT_TCPHDR tcp;
        if (!WinDivertHelperParsePacket(packet, size, &ip, NULL, NULL, NULL,
                                       NULL, &tcp, NULL, NULL, NULL, NULL, NULL) ||
            !ip || !tcp) {
            continue;
        }
        const Connection connection = {ip->DstAddr, ip->SrcAddr, tcp->DstPort, tcp->SrcPort};

        AcquireSRWLockExclusive(&watches_lock);
        const ULONGLONG now = GetTickCount64();
        for (size_t i = 0; i < MAX_WATCHES; ++i) {
            Watch *watch = &watches[i];
            if (watch->expires <= now || !same_connection(watch->connection, connection)) {
                continue;
            }
            if (tcp->Rst && !watch->saw_reset) {
                ++resets;
                watch->saw_reset = TRUE;
            } else if (!tcp->Rst && !watch->saw_hello) {
                ++server_hellos;
                watch->saw_hello = TRUE;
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
    receiver = WinDivertOpen(inbound_filter, WINDIVERT_LAYER_NETWORK, 0,
                             WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
    if (receiver == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        fprintf(stderr, "Opening inbound capture failed (Windows error %lu).\n", error);
        if (error == ERROR_ACCESS_DENIED) {
            fputs("Run from an elevated terminal.\n", stderr);
        }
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
