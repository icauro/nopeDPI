#include "flows.h"

#include <string.h>

#include "hostname.h"

enum {
    MAX_HELLOS = 16,
    HELLO_TIME_MS = 3000,
    MAX_UDP_FLOWS = 256,
    UDP_FLOW_TIME_MS = 60000
};

typedef struct {
    Flow flow;
    ULONGLONG expires;
    Owner owner;
    bool any_host;
    uint32_t next_sequence;
    size_t size;
    uint8_t bytes[TLS_RECORD_MAX];
} PendingHello;

typedef struct {
    Flow flow;
    ULONGLONG expires;
} SeenFlow;

static PendingHello hellos[MAX_HELLOS];
static SeenFlow udp_flows[MAX_UDP_FLOWS];

void track_hello(const PacketInfo *info, const Owner *owner, bool any_host)
{
    if (info->payload_size > TLS_RECORD_MAX) {
        return;
    }
    PendingHello *hello = &hellos[0];
    for (size_t i = 1; i < MAX_HELLOS; ++i) {
        if (hellos[i].expires < hello->expires) {
            hello = &hellos[i];
        }
    }
    hello->flow = packet_flow(info, true);
    hello->expires = GetTickCount64() + HELLO_TIME_MS;
    hello->owner = *owner;
    hello->any_host = any_host;
    hello->next_sequence = info->sequence + (uint32_t)info->payload_size;
    hello->size = info->payload_size;
    memcpy(hello->bytes, info->payload, info->payload_size);
}

bool continue_hello(const uint8_t *packet, size_t size, const PacketInfo *info,
                    PacketSplit *split, HelloContinuation *result)
{
    if (info->udp || !info->payload_size) {
        return false;
    }
    const ULONGLONG now = GetTickCount64();
    const Flow flow = packet_flow(info, true);
    PendingHello *hello = NULL;
    for (size_t i = 0; i < MAX_HELLOS && !hello; ++i) {
        if (hellos[i].expires > now && same_flow(&hellos[i].flow, &flow)) {
            hello = &hellos[i];
        }
    }
    if (!hello) {
        return false;
    }

    *result = (HelloContinuation){.owner = hello->owner};
    const int32_t gap = (int32_t)(info->sequence - hello->next_sequence);
    if (gap < 0) {
        return true; // A retransmission goes out unchanged.
    }
    if (gap > 0 || info->payload_size > sizeof hello->bytes - hello->size) {
        hello->expires = 0;
        return true;
    }
    const size_t start = hello->size;
    memcpy(hello->bytes + start, info->payload, info->payload_size);
    hello->size += info->payload_size;
    hello->next_sequence += (uint32_t)info->payload_size;

    size_t offset;
    size_t length;
    const HelloStatus status = find_hello_name(hello->bytes, hello->size, &offset, &length);
    if (status == HELLO_INCOMPLETE) {
        return true;
    }
    hello->expires = 0;
    const char *name = (const char *)hello->bytes + offset;
    if (status != HELLO_FOUND || (!hello->any_host && !is_discord_domain(name, length))) {
        return true;
    }
    result->found = true;
    memcpy(split->hostname, name, length);
    split->hostname[length] = '\0';
    // A hostname that already crosses the packet boundary stays as it is.
    const size_t cut = offset + length / 2;
    result->split = cut > start &&
                    split_segment(packet, size, (size_t)(info->payload - packet) + cut - start,
                                  split);
    return true;
}

bool first_udp_packet(const PacketInfo *info)
{
    const Flow flow = packet_flow(info, true);
    const ULONGLONG now = GetTickCount64();
    SeenFlow *oldest = &udp_flows[0];
    for (size_t i = 0; i < MAX_UDP_FLOWS; ++i) {
        SeenFlow *seen = &udp_flows[i];
        if (seen->expires > now && same_flow(&seen->flow, &flow)) {
            seen->expires = now + UDP_FLOW_TIME_MS;
            return false;
        }
        if (seen->expires < oldest->expires) {
            oldest = seen;
        }
    }
    *oldest = (SeenFlow){flow, now + UDP_FLOW_TIME_MS};
    return true;
}
