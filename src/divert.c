#include "divert.h"

#include <stdio.h>

bool parse_tcp(const uint8_t *packet, size_t size, PWINDIVERT_IPHDR *ip,
               PWINDIVERT_TCPHDR *tcp)
{
    return WinDivertHelperParsePacket(packet, (UINT)size, ip, NULL, NULL, NULL, NULL,
                                      tcp, NULL, NULL, NULL, NULL, NULL) &&
           *ip && *tcp;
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
