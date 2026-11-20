#ifndef NOPEDPI_DISCORD_PROCESS_H
#define NOPEDPI_DISCORD_PROCESS_H

#include <stddef.h>
#include <stdint.h>

// Returns the owning Discord.exe PID or zero. An IPv4 address fits in 16 bytes.
uint32_t find_discord_owner(const uint8_t *packet, size_t size, char destination[16]);

#endif
