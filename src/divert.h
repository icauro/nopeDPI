#ifndef NOPEDPI_DIVERT_H
#define NOPEDPI_DIVERT_H

#include <windows.h>
#include <windivert.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool ipv6;
    bool udp; // Otherwise TCP.
    // Addresses and ports in network byte order. IPv4 uses only word 0.
    uint32_t source[4];
    uint32_t destination[4];
    uint16_t source_port;
    uint16_t destination_port;
    bool reset;
    bool syn;
    bool fin;
    uint8_t ttl;       // IPv4 TTL or IPv6 hop limit as received.
    uint32_t sequence; // TCP sequence number in host byte order.
    const uint8_t *payload;
    size_t payload_size;
} PacketInfo;

// One connection, seen from the local side whichever way a packet went.
typedef struct {
    bool ipv6;
    bool udp;
    uint32_t local_ip[4];
    uint32_t remote_ip[4];
    uint16_t local_port;
    uint16_t remote_port;
} Flow;

// Reads an IPv4 or IPv6 TCP or UDP packet.
bool parse_packet(const uint8_t *packet, size_t size, PacketInfo *info);
Flow packet_flow(const PacketInfo *info, bool outbound);
bool same_flow(const Flow *a, const Flow *b);
// Formats an address from a PacketInfo. 46 bytes fit any IPv6 address.
void format_address(bool ipv6, const uint32_t address[4], char text[46]);
// Opens a network-layer handle and reports failures with the given name.
HANDLE open_divert(const char *filter, UINT64 flags, const char *name);
// Fills in checksums and sends. A bad checksum makes the receiver drop it.
bool send_packet(HANDLE handle, uint8_t *packet, size_t size,
                 const WINDIVERT_ADDRESS *address, bool bad_checksum);

#endif
