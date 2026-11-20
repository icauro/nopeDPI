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

// Splits a ClientHello packet in the middle of its SNI hostname. The rest
// of the ClientHello may follow in later packets. Without any_host, only
// Discord hostnames qualify. Returns false for traffic outside this scope.
bool split_hello(const uint8_t *packet, size_t size, bool any_host, PacketSplit *split);
// Returns the size of the two records written to output, or zero.
size_t split_tls_record(const uint8_t *record, size_t size, const char *hostname,
                        uint8_t *output, size_t capacity);

#endif
