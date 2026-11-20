#ifndef NOPEDPI_DIVERT_H
#define NOPEDPI_DIVERT_H

#include <windows.h>
#include <windivert.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Finds the IPv4 and TCP headers. Fails for any other kind of packet.
bool parse_tcp(const uint8_t *packet, size_t size, PWINDIVERT_IPHDR *ip,
               PWINDIVERT_TCPHDR *tcp);
// Opens a network-layer handle and reports failures with the given name.
HANDLE open_divert(const char *filter, UINT64 flags, const char *name);

#endif
