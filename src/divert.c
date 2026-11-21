#include "divert.h"

#include <stdio.h>
#include <string.h>

bool parse_packet(const uint8_t *packet, size_t size, PacketInfo *result)
{
    PWINDIVERT_IPHDR ip;
    PWINDIVERT_IPV6HDR ipv6;
    PWINDIVERT_TCPHDR tcp;
    PWINDIVERT_UDPHDR udp;
    void *payload;
    UINT payload_size;
    if (!WinDivertHelperParsePacket(packet, (UINT)size, &ip, &ipv6, NULL, NULL, NULL,
                                    &tcp, &udp, &payload, &payload_size, NULL, NULL) ||
        (!tcp && !udp) || (!ip && !ipv6)) {
        return false;
    }

    *result = (PacketInfo){0};
    result->ipv6 = ipv6 != NULL;
    if (ipv6) {
        memcpy(result->source, ipv6->SrcAddr, sizeof result->source);
        memcpy(result->destination, ipv6->DstAddr, sizeof result->destination);
    } else {
        result->source[0] = ip->SrcAddr;
        result->destination[0] = ip->DstAddr;
    }
    result->ttl = ipv6 ? ipv6->HopLimit : ip->TTL;
    if (tcp) {
        result->source_port = tcp->SrcPort;
        result->destination_port = tcp->DstPort;
        result->reset = tcp->Rst;
        result->syn = tcp->Syn;
        result->fin = tcp->Fin;
        result->sequence = WinDivertHelperNtohl(tcp->SeqNum);
    } else {
        result->udp = true;
        result->source_port = udp->SrcPort;
        result->destination_port = udp->DstPort;
    }
    result->payload = payload;
    result->payload_size = payload ? payload_size : 0;
    return true;
}

Flow packet_flow(const PacketInfo *info, bool outbound)
{
    Flow flow = {.ipv6 = info->ipv6, .udp = info->udp};
    memcpy(flow.local_ip, outbound ? info->source : info->destination, sizeof flow.local_ip);
    memcpy(flow.remote_ip, outbound ? info->destination : info->source, sizeof flow.remote_ip);
    flow.local_port = outbound ? info->source_port : info->destination_port;
    flow.remote_port = outbound ? info->destination_port : info->source_port;
    return flow;
}

bool same_flow(const Flow *a, const Flow *b)
{
    return a->ipv6 == b->ipv6 && a->udp == b->udp &&
           memcmp(a->local_ip, b->local_ip, sizeof a->local_ip) == 0 &&
           memcmp(a->remote_ip, b->remote_ip, sizeof a->remote_ip) == 0 &&
           a->local_port == b->local_port && a->remote_port == b->remote_port;
}

bool send_packet(HANDLE handle, uint8_t *packet, size_t size,
                 const WINDIVERT_ADDRESS *address, bool bad_checksum)
{
    WINDIVERT_ADDRESS copy = *address;
    if (!WinDivertHelperCalcChecksums(packet, (UINT)size, &copy, 0)) {
        return false;
    }
    PWINDIVERT_TCPHDR tcp;
    if (bad_checksum &&
        WinDivertHelperParsePacket(packet, (UINT)size, NULL, NULL, NULL, NULL, NULL, &tcp,
                                   NULL, NULL, NULL, NULL, NULL) &&
        tcp) {
        tcp->Checksum ^= 0xffff;
    }
    return WinDivertSend(handle, packet, (UINT)size, NULL, &copy);
}

void format_address(bool ipv6, const uint32_t address[4], char text[46])
{
    BOOL formatted;
    if (ipv6) {
        UINT host_order[4];
        WinDivertHelperNtohIPv6Address(address, host_order);
        formatted = WinDivertHelperFormatIPv6Address(host_order, text, 46);
    } else {
        formatted = WinDivertHelperFormatIPv4Address(WinDivertHelperNtohl(address[0]),
                                                     text, 46);
    }
    if (!formatted) {
        memcpy(text, "unknown", sizeof "unknown");
    }
}

HANDLE open_divert(const char *filter, UINT64 flags, const char *name)
{
    const HANDLE handle = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, flags);
    if (handle == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        fprintf(stderr, "Opening %s failed (Windows error %lu).\n", name, error);
        if (error == ERROR_ACCESS_DENIED) {
            fputs("Run from an elevated terminal.\n", stderr);
        }
    }
    return handle;
}
