#include "replies.h"

#include <stdio.h>
#include <string.h>

#include "filter.h"
#include "packet.h"

enum {
    MAX_WATCHES = 256,
    WATCH_TIME_MS = 30000,
    ANSWER_TIME_MS = 4000, // A ServerHello later than this counts as blocked.
    MAX_ROUTES = 512,
    ROUTE_TIME_MS = 600000
};

typedef struct {
    Flow connection;
    ULONGLONG sent;
    ULONGLONG expires;
    Method method;
    bool answered; // A ServerHello arrived.
    bool blocked;  // Already reported.
    char hostname[254];
} Watch;

// The TTL of the last SYN-ACK from one server address.
typedef struct {
    bool ipv6;
    uint32_t address[4];
    uint8_t reply_ttl;
    ULONGLONG expires;
} Route;

static HANDLE receiver;
static HANDLE worker;
static SRWLOCK lock = SRWLOCK_INIT;
static Watch watches[MAX_WATCHES];
static Route routes[MAX_ROUTES];
static unsigned long long server_hellos;
static unsigned long long blocked;

void watch_handshake(const PacketInfo *info, const char *hostname, Method method)
{
    const Flow connection = packet_flow(info, true);

    AcquireSRWLockExclusive(&lock);
    const ULONGLONG now = GetTickCount64();
    Watch *slot = &watches[0];
    for (size_t i = 0; i < MAX_WATCHES; ++i) {
        Watch *watch = &watches[i];
        if (watch->expires > now && same_flow(&watch->connection, &connection)) {
            slot = NULL; // A retransmission keeps the first send time.
            break;
        }
        if (watch->expires < slot->expires) {
            slot = watch;
        }
    }
    if (slot) {
        *slot = (Watch){connection, now, now + WATCH_TIME_MS, method, false, false, ""};
        strcpy(slot->hostname, hostname);
    }
    ReleaseSRWLockExclusive(&lock);
}

static void report_blocked(const Watch *watch, const char *reason)
{
    Method next;
    switch (escalate_site(watch->hostname, watch->method, &next)) {
    case SITE_ESCALATED:
        printf("%s: %s with %s. Using %s for this site from now on.\n", watch->hostname,
               reason, method_name(watch->method), method_name(next));
        break;
    case SITE_EXHAUSTED:
        printf("%s: %s with every method. The network may block its address, or\n"
               "  DNS may send it to a block page.\n",
               watch->hostname, reason);
        break;
    case SITE_UNCHANGED:
        return;
    }
    fflush(stdout);
}

void report_timeouts(void)
{
    Watch late[8];
    size_t count = 0;
    AcquireSRWLockExclusive(&lock);
    const ULONGLONG now = GetTickCount64();
    for (size_t i = 0; i < MAX_WATCHES && count < sizeof late / sizeof late[0]; ++i) {
        Watch *watch = &watches[i];
        if (watch->expires > now && !watch->answered && !watch->blocked &&
            now - watch->sent > ANSWER_TIME_MS) {
            watch->blocked = true;
            ++blocked;
            late[count++] = *watch;
        }
    }
    ReleaseSRWLockExclusive(&lock);
    for (size_t i = 0; i < count; ++i) {
        report_blocked(&late[i], "no answer");
    }
}

uint8_t decoy_ttl(const PacketInfo *info)
{
    uint8_t ttl = 0;
    AcquireSRWLockShared(&lock);
    const ULONGLONG now = GetTickCount64();
    for (size_t i = 0; i < MAX_ROUTES; ++i) {
        const Route *route = &routes[i];
        if (route->expires > now && route->ipv6 == info->ipv6 &&
            memcmp(route->address, info->destination, sizeof route->address) == 0) {
            ttl = ttl_short_of_server(route->reply_ttl);
            break;
        }
    }
    ReleaseSRWLockShared(&lock);
    return ttl;
}

// Call with the lock held.
static void record_route(const PacketInfo *reply, ULONGLONG now)
{
    Route *slot = &routes[0];
    for (size_t i = 0; i < MAX_ROUTES; ++i) {
        Route *route = &routes[i];
        if (route->ipv6 == reply->ipv6 &&
            memcmp(route->address, reply->source, sizeof route->address) == 0) {
            slot = route;
            break;
        }
        if (route->expires < slot->expires) {
            slot = route;
        }
    }
    *slot = (Route){reply->ipv6, {0}, reply->ttl, now + ROUTE_TIME_MS};
    memcpy(slot->address, reply->source, sizeof slot->address);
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
        Watch reset_watch;
        bool reset_blocked = false;

        AcquireSRWLockExclusive(&lock);
        const ULONGLONG now = GetTickCount64();
        if (info.syn) {
            record_route(&info, now);
        }
        for (size_t i = 0; i < MAX_WATCHES && !info.syn; ++i) {
            Watch *watch = &watches[i];
            if (watch->expires <= now || !same_flow(&watch->connection, &connection)) {
                continue;
            }
            if (!info.reset && !watch->answered) {
                watch->answered = true;
                ++server_hellos;
            } else if (info.reset && !watch->answered && !watch->blocked) {
                watch->blocked = true;
                ++blocked;
                reset_watch = *watch;
                reset_blocked = true;
            }
            break;
        }
        ReleaseSRWLockExclusive(&lock);
        if (reset_blocked) {
            report_blocked(&reset_watch, "reset");
        }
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

    printf("Handshakes answered with a TLS ServerHello: %llu\n"
           "Handshakes blocked by a reset or no answer: %llu\n", server_hellos, blocked);
    if (shutdown && error != ERROR_NO_DATA) {
        fprintf(stderr, "Inbound capture ended early (Windows error %lu).\n", error);
        return 1;
    }
    return shutdown ? 0 : 1;
}
