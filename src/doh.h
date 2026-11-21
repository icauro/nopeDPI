#ifndef NOPEDPI_DOH_H
#define NOPEDPI_DOH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool ipv6;
    uint32_t address[4]; // Network order; IPv4 uses the first word.
} IpAddress;

enum { DNS_TYPE_IPV4 = 1, DNS_TYPE_IPV6 = 28 };

// Writes a recursive DNS query for one IN question of the given type.
// Returns its size, or 0 for an invalid hostname.
size_t make_dns_query(const char *hostname, unsigned type, uint8_t query[272]);
// Reads the addresses of the query's type from a DNS response to it.
// Returns how many were stored.
size_t parse_dns_answer(const uint8_t *message, size_t size, const uint8_t *query,
                        size_t query_size, IpAddress *addresses, size_t capacity);
// Resolves IPv4 and IPv6 addresses through Quad9 DNS over HTTPS, which a
// network cannot fake. Returns how many were stored, or 0 on any failure.
size_t doh_resolve(const char *hostname, IpAddress *addresses, size_t capacity);

#endif
