#ifndef NOPEDPI_PACKET_H
#define NOPEDPI_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IPV4_PACKET_MAX 65535
#define TLS_RECORD_MAX (5 + 16384)

typedef struct {
    uint8_t first[IPV4_PACKET_MAX];
    uint8_t second[IPV4_PACKET_MAX];
    size_t first_size;
    size_t second_size;
    char hostname[254];
} PacketSplit;

// Returns false for traffic outside the scope of the split strategy.
bool split_discord_hello(const uint8_t *packet, size_t size, bool discord_owned,
                         PacketSplit *split);
// Returns the size of the two records written to output, or zero.
size_t split_tls_record(const uint8_t *record, size_t size, const char *hostname,
                        uint8_t *output, size_t capacity);

#endif
