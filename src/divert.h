#ifndef NOPEDPI_DIVERT_H
#define NOPEDPI_DIVERT_H

#include <windows.h>
#include <windivert.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool ipv6;
    // Addresses and ports in network byte order. IPv4 uses only word 0.
    uint32_t source[4];
    uint32_t destination[4];
    uint16_t source_port;
    uint16_t destination_port;
    bool reset;
} TcpPacket;

// Reads the addresses and ports of an IPv4 or IPv6 TCP packet.
bool parse_tcp(const uint8_t *packet, size_t size, TcpPacket *tcp);
// Formats an address from a TcpPacket. 46 bytes fit any IPv6 address.
void format_address(bool ipv6, const uint32_t address[4], char text[46]);
// Opens a network-layer handle and reports failures with the given name.
HANDLE open_divert(const char *filter, UINT64 flags, const char *name);

#endif
