#ifndef NOPEDPI_HOSTNAME_H
#define NOPEDPI_HOSTNAME_H

#include <stdbool.h>
#include <stddef.h>

// Checks DNS hostname syntax. The name does not need a terminating NUL.
bool is_valid_hostname(const char *name, size_t size);
// Checks whether the name is a Discord domain or one of its subdomains.
bool is_discord_domain(const char *name, size_t size);
// Both checks for a NUL-terminated hostname.
bool is_discord_hostname(const char *hostname);
// Checks whether a Discord HTTPS hostname should resolve to Cloudflare, which
// serves every Discord site except the voice servers under discord.media.
bool expects_cloudflare(const char *hostname);
// Checks a network-order IPv4 (4 bytes) or IPv6 (16 bytes) address against
// Cloudflare's published ranges.
bool is_cloudflare_address(bool ipv6, const void *address);

#endif
