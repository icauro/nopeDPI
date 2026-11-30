#include "records.h"

#include <stdio.h>
#include <stdlib.h>

#include "log.h"

enum {
    MAX_RECORD_FLOWS = 64,
    IDLE_TIME_MS = 600000, // Browsers close idle connections well before this.
    CLOSE_TIME_MS = 5000,  // Last ACKs after both sides sent FIN.
    STOP_TIME_MS = 2000
};

typedef struct {
    bool used;
    Flow flow;
    RecordSplit record;
    HANDLE handle;
} RecordFlow;

static SRWLOCK lock = SRWLOCK_INIT;
static RecordFlow flows[MAX_RECORD_FLOWS];
static volatile LONG active;

bool find_record_flow(const PacketInfo *info, RecordSplit *record)
{
    if (!InterlockedCompareExchange(&active, 0, 0)) {
        return false;
    }
    const Flow flow = packet_flow(info, true);
    bool found = false;
    AcquireSRWLockShared(&lock);
    for (size_t i = 0; i < MAX_RECORD_FLOWS && !found; ++i) {
        if (flows[i].used && same_flow(&flows[i].flow, &flow)) {
            *record = flows[i].record;
            found = true;
        }
    }
    ReleaseSRWLockShared(&lock);
    return found;
}

static bool send_rewritten(HANDLE handle, uint8_t *packet, size_t size,
                           const WINDIVERT_ADDRESS *address, const RecordSplit *record,
                           PacketSplit *out)
{
    if (!address->Outbound) {
        shift_inbound(packet, size, record);
        return send_packet(handle, packet, size, address, false);
    }
    const size_t count = shift_outbound(packet, size, record, out);
    if (!count) {
        return send_packet(handle, packet, size, address, false);
    }
    return send_packet(handle, out->first, out->first_size, address, false) &&
           (count == 1 || send_packet(handle, out->second, out->second_size, address, false));
}

static DWORD WINAPI relay_flow(void *context)
{
    RecordFlow *entry = context;
    const HANDLE handle = entry->handle;
    const RecordSplit record = entry->record;
    uint8_t *packet = malloc(PACKET_MAX);
    PacketSplit *out = malloc(sizeof *out);
    OVERLAPPED overlapped = {0};
    if (packet && out) {
        overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    }
    ULONGLONG last = GetTickCount64();
    ULONGLONG close_at = 0;
    bool fin_out = false;
    bool fin_in = false;
    bool shut = false;
    while (overlapped.hEvent) {
        WINDIVERT_ADDRESS address;
        UINT address_size = sizeof address;
        UINT size = 0;
        ResetEvent(overlapped.hEvent);
        if (!WinDivertRecvEx(handle, packet, PACKET_MAX, &size, 0, &address, &address_size,
                             &overlapped)) {
            if (GetLastError() != ERROR_IO_PENDING) {
                break;
            }
            while (WaitForSingleObject(overlapped.hEvent, 1000) == WAIT_TIMEOUT) {
                const ULONGLONG now = GetTickCount64();
                if (!shut && (now - last > IDLE_TIME_MS || (close_at && now > close_at))) {
                    shut = WinDivertShutdown(handle, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
            DWORD received;
            if (!GetOverlappedResult(handle, &overlapped, &received, TRUE)) {
                break;
            }
            size = received;
        }
        last = GetTickCount64();
        PacketInfo info;
        const bool parsed = parse_packet(packet, size, &info);
        if (!send_rewritten(handle, packet, size, &address, &record, out)) {
            log_message(LOG_ERROR,
                        "Rewriting a two-record connection failed (Windows error %lu).",
                        GetLastError());
        }
        if (parsed) {
            fin_out |= info.fin && address.Outbound;
            fin_in |= info.fin && !address.Outbound;
            if (info.reset) {
                break;
            }
            if (fin_out && fin_in && !close_at) {
                close_at = last + CLOSE_TIME_MS;
            }
        }
    }

    AcquireSRWLockExclusive(&lock);
    entry->used = false;
    ReleaseSRWLockExclusive(&lock);
    WinDivertClose(handle);
    if (overlapped.hEvent) {
        CloseHandle(overlapped.hEvent);
    }
    free(packet);
    free(out);
    InterlockedDecrement(&active);
    return 0;
}

bool record_flow_filter(const Flow *flow, char *filter, size_t filter_size)
{
    char local[46];
    char remote[46];
    format_address(flow->ipv6, flow->local_ip, local);
    format_address(flow->ipv6, flow->remote_ip, remote);
    const char *ip = flow->ipv6 ? "ipv6" : "ip";
    const unsigned local_port = WinDivertHelperNtohs(flow->local_port);
    const unsigned remote_port = WinDivertHelperNtohs(flow->remote_port);
    const int length = snprintf(
        filter, filter_size,
        "!impostor and tcp and ((outbound and %s.SrcAddr == %s and %s.DstAddr == %s and "
        "tcp.SrcPort == %u and tcp.DstPort == %u and tcp.PayloadLength == 0) or "
        "(inbound and %s.SrcAddr == %s and %s.DstAddr == %s and tcp.SrcPort == %u and "
        "tcp.DstPort == %u))",
        ip, local, ip, remote, local_port, remote_port, ip, remote, ip, local, remote_port,
        local_port);
    return length > 0 && (size_t)length < filter_size;
}

bool start_record_flow(const PacketInfo *info, const RecordSplit *record)
{
    const Flow flow = packet_flow(info, true);
    char filter[512];
    if (!record_flow_filter(&flow, filter, sizeof filter)) {
        return false;
    }
    bool started = false;
    AcquireSRWLockExclusive(&lock);
    RecordFlow *entry = NULL;
    for (size_t i = 0; i < MAX_RECORD_FLOWS && !entry; ++i) {
        if (!flows[i].used) {
            entry = &flows[i];
        }
    }
    if (entry) {
        entry->handle = open_divert(filter, 0, "two-record connection capture");
        if (entry->handle != INVALID_HANDLE_VALUE) {
            entry->used = true;
            entry->flow = flow;
            entry->record = *record;
            InterlockedIncrement(&active);
            const HANDLE thread = CreateThread(NULL, 0, relay_flow, entry, 0, NULL);
            if (thread) {
                CloseHandle(thread);
                started = true;
            } else {
                entry->used = false;
                InterlockedDecrement(&active);
                WinDivertClose(entry->handle);
            }
        }
    }
    ReleaseSRWLockExclusive(&lock);
    return started;
}

void stop_record_flows(void)
{
    AcquireSRWLockShared(&lock);
    for (size_t i = 0; i < MAX_RECORD_FLOWS; ++i) {
        if (flows[i].used) {
            WinDivertShutdown(flows[i].handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
    ReleaseSRWLockShared(&lock);
    const ULONGLONG deadline = GetTickCount64() + STOP_TIME_MS;
    while (InterlockedCompareExchange(&active, 0, 0) && GetTickCount64() < deadline) {
        Sleep(10);
    }
}
