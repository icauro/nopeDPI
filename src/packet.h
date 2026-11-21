#ifndef NOPEDPI_PACKET_H
#define NOPEDPI_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The largest packet WinDivert delivers, for IPv4 and IPv6.
#define PACKET_MAX 65535
#define TLS_RECORD_MAX (5 + 16384)

typedef struct {
    uint8_t first[PACKET_MAX];
    uint8_t second[PACKET_MAX];
    size_t first_size;
    size_t second_size;
    char hostname[254];
} PacketSplit;

typedef enum {
    HELLO_INVALID,    // Not a TLS ClientHello with a valid SNI hostname.
    HELLO_INCOMPLETE, // The hostname may still follow in later packets.
    HELLO_FOUND
} HelloStatus;

// How a decoy ClientHello is kept from reaching the server.
typedef enum {
    DECOY_OFF,
    DECOY_BADSEQ, // Sequence and acknowledgement numbers outside the window.
    DECOY_BADSUM, // Wrong TCP checksum, set when sending.
    DECOY_TTL     // Expires after a few hops, before the server.
} DecoyMode;

typedef struct {
    DecoyMode mode;
    uint8_t ttl; // For DECOY_TTL.
} Decoy;

// Finds the SNI hostname in the TLS stream bytes that start a ClientHello.
// The bytes may end before the ClientHello does.
HelloStatus find_hello_name(const uint8_t *stream, size_t size, size_t *offset,
                            size_t *length);
// Returns the offset of the TCP payload in an outbound HTTPS packet, or zero.
// Handles IPv4 without options or fragments and IPv6 without extension headers.
size_t https_payload_offset(const uint8_t *packet, size_t size);
// Splits an outbound HTTPS packet at a packet offset inside its payload.
bool split_segment(const uint8_t *packet, size_t size, size_t cut, PacketSplit *split);
// Splits a ClientHello packet in the middle of its SNI hostname. The rest
// of the ClientHello may follow in later packets. Without any_host, only
// Discord hostnames qualify. Returns false for traffic outside this scope.
bool split_hello(const uint8_t *packet, size_t size, bool any_host, PacketSplit *split);
// Writes a fake ClientHello for an unblocked site, with the headers of an
// outbound HTTPS packet. Returns its size, or zero.
size_t make_decoy(const uint8_t *packet, size_t size, Decoy decoy, uint8_t *output);
// Writes a UDP datagram with the headers of the given one and a zeroed
// payload. Returns its size, or zero.
size_t make_udp_decoy(const uint8_t *packet, size_t size, uint8_t *output);
// Returns the size of the two records written to output, or zero.
size_t split_tls_record(const uint8_t *record, size_t size, const char *hostname,
                        uint8_t *output, size_t capacity);

#endif
