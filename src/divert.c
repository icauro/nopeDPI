#include "divert.h"

#include <stdio.h>
#include <string.h>

bool parse_tcp(const uint8_t *packet, size_t size, TcpPacket *result)
{
    PWINDIVERT_IPHDR ip;
    PWINDIVERT_IPV6HDR ipv6;
    PWINDIVERT_TCPHDR tcp;
    if (!WinDivertHelperParsePacket(packet, (UINT)size, &ip, &ipv6, NULL, NULL, NULL,
                                    &tcp, NULL, NULL, NULL, NULL, NULL) ||
        !tcp || (!ip && !ipv6)) {
        return false;
    }

    *result = (TcpPacket){0};
    result->ipv6 = ipv6 != NULL;
    if (ipv6) {
        memcpy(result->source, ipv6->SrcAddr, sizeof result->source);
        memcpy(result->destination, ipv6->DstAddr, sizeof result->destination);
    } else {
        result->source[0] = ip->SrcAddr;
        result->destination[0] = ip->DstAddr;
    }
    result->source_port = tcp->SrcPort;
    result->destination_port = tcp->DstPort;
    result->reset = tcp->Rst;
    return true;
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
