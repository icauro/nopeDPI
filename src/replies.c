#include <stdio.h>
#include <string.h>

#include "divert.h"
#include "filter.h"
#include "packet.h"
#include "replies.h"

enum { MAX_WATCHES = 256, WATCH_TIME_MS = 30000 };

typedef struct {
    bool ipv6;
    uint32_t client_ip[4];
    uint32_t server_ip[4];
    uint16_t client_port;
    uint16_t server_port;
} Connection;

typedef struct {
    Connection connection;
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

static bool same_connection(const Connection *a, const Connection *b)
{
    return a->ipv6 == b->ipv6 &&
           memcmp(a->client_ip, b->client_ip, sizeof a->client_ip) == 0 &&
           memcmp(a->server_ip, b->server_ip, sizeof a->server_ip) == 0 &&
           a->client_port == b->client_port && a->server_port == b->server_port;
}

// Reads a connection from the client's side, whichever way the packet went.
static bool read_connection(const uint8_t *packet, size_t size, bool outbound,
                            Connection *connection, bool *reset)
{
    TcpPacket tcp;
    if (!parse_tcp(packet, size, &tcp)) {
        return false;
    }
    const uint32_t *client = outbound ? tcp.source : tcp.destination;
    const uint32_t *server = outbound ? tcp.destination : tcp.source;
    *connection = (Connection){0};
    connection->ipv6 = tcp.ipv6;
    memcpy(connection->client_ip, client, sizeof connection->client_ip);
    memcpy(connection->server_ip, server, sizeof connection->server_ip);
    connection->client_port = outbound ? tcp.source_port : tcp.destination_port;
    connection->server_port = outbound ? tcp.destination_port : tcp.source_port;
    *reset = tcp.reset;
    return true;
}

void watch_reply(const uint8_t *packet, size_t size)
{
    Connection connection;
    bool reset;
    if (!read_connection(packet, size, true, &connection, &reset)) {
        return;
    }

    AcquireSRWLockExclusive(&watches_lock);
    const ULONGLONG now = GetTickCount64();
    Watch *oldest = &watches[0];
    for (size_t i = 0; i < MAX_WATCHES; ++i) {
        Watch *watch = &watches[i];
        if (watch->expires > now && same_connection(&watch->connection, &connection)) {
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
        Connection connection;
        bool reset;
        if (!read_connection(packet, size, false, &connection, &reset)) {
            continue;
        }

        AcquireSRWLockExclusive(&watches_lock);
        const ULONGLONG now = GetTickCount64();
        for (size_t i = 0; i < MAX_WATCHES; ++i) {
            Watch *watch = &watches[i];
            if (watch->expires <= now || !same_connection(&watch->connection, &connection)) {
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
