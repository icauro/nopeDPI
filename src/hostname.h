#ifndef NOPEDPI_HOSTNAME_H
#define NOPEDPI_HOSTNAME_H

#include <stdbool.h>
#include <stddef.h>

// Checks DNS hostname syntax. The name does not need a terminating NUL.
bool is_valid_hostname(const char *name, size_t size);
// Checks a network-order IPv4 (4 bytes) or IPv6 (16 bytes) address against
// Cloudflare's published ranges.
bool is_cloudflare_address(bool ipv6, const void *address);

#endif
