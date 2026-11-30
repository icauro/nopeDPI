#include "replies.h"

#include <string.h>

#include "dns_fix.h"
#include "filter.h"
#include "log.h"
#include "packet.h"
#include "stats.h"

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
    LONGLONG sent_precise; // QueryPerformanceCounter, for the answer time.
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

static LONGLONG precise_now(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return now.QuadPart;
}

static unsigned elapsed_ms(LONGLONG since)
{
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency);
    const LONGLONG ticks = precise_now() - since;
    return ticks > 0 ? (unsigned)(ticks * 1000 / frequency.QuadPart) : 0;
}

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
        *slot = (Watch){connection, now, precise_now(), now + WATCH_TIME_MS, method,
                        false, false, ""};
        strcpy(slot->hostname, hostname);
    }
    ReleaseSRWLockExclusive(&lock);
}

static void report_blocked(const Watch *watch, const char *reason)
{
    count_block(watch->hostname, watch->method);
    Method next;
    switch (escalate_site(watch->hostname, watch->method, &next)) {
    case SITE_COUNTED:
        log_message(LOG_INFO, "%s: %s with %s. Keeping it unless the next try fails too.",
                    watch->hostname, reason, method_name(watch->method));
        break;
    case SITE_ESCALATED:
        log_message(LOG_NOTICE, "%s: %s with %s again. Using %s for this site from now on.",
                    watch->hostname, reason, method_name(watch->method), method_name(next));
        break;
    case SITE_EXHAUSTED:
        log_message(LOG_NOTICE,
                    "%s: %s with every method. Starting over with %s and checking its DNS.",
                    watch->hostname, reason, method_name(next));
        check_site_dns(watch->hostname);
        break;
    case SITE_RESTARTED:
        log_message(LOG_NOTICE, "%s: %s with every method again. Starting over with %s.",
                    watch->hostname, reason, method_name(next));
        break;
    case SITE_UNCHANGED:
        break;
    }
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
        bool answered = false;
        unsigned answer_ms = 0;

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
                // A late answer after a timeout still shows the method works.
                reset_watch = *watch;
                answered = true;
                answer_ms = elapsed_ms(watch->sent_precise);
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
        } else if (answered) {
            site_answered(reset_watch.hostname, reset_watch.method);
            // A late answer is already counted as blocked.
            if (!reset_watch.blocked) {
                count_answer(reset_watch.hostname, reset_watch.method, answer_ms);
            }
        }
    }
    return GetLastError();
}

void count_replies(unsigned long long *answered, unsigned long long *failed)
{
    AcquireSRWLockShared(&lock);
    *answered = server_hellos;
    *failed = blocked;
    ReleaseSRWLockShared(&lock);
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
        log_message(LOG_ERROR, "Creating inbound capture thread failed (Windows error %lu).",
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
        log_message(LOG_ERROR, "Stopping inbound capture failed (Windows error %lu).",
                    GetLastError());
        WinDivertClose(receiver);
    }
    WaitForSingleObject(worker, INFINITE);
    DWORD error = ERROR_GEN_FAILURE;
    GetExitCodeThread(worker, &error);
    CloseHandle(worker);
    if (shutdown) {
        WinDivertClose(receiver);
    }

    unsigned long long answered;
    unsigned long long failed;
    count_replies(&answered, &failed);
    log_message(LOG_INFO,
                "Handshakes answered with a TLS ServerHello: %llu\n"
                "Handshakes blocked by a reset or no answer: %llu",
                answered, failed);
    if (shutdown && error != ERROR_NO_DATA) {
        log_message(LOG_ERROR, "Inbound capture ended early (Windows error %lu).", error);
        return 1;
    }
    return shutdown ? 0 : 1;
}
