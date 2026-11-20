#ifndef NOPEDPI_DISCORD_DNS_H
#define NOPEDPI_DISCORD_DNS_H

#include <stddef.h>
#include <stdint.h>

// Returns public IPv4 addresses in network byte order.
size_t resolve_discord_ipv4(const char *hostname, uint32_t *addresses, size_t capacity);

#endif
