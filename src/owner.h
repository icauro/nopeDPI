#ifndef NOPEDPI_OWNER_H
#define NOPEDPI_OWNER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t pid;
    bool discord;          // The installed stable desktop Discord.exe.
    char exe[64];          // Executable file name, or empty when unknown.
    char destination[16];  // Remote IPv4 address, or empty when unknown.
} Owner;

// Looks up the process that owns an outbound IPv4 TCP packet.
Owner find_owner(const uint8_t *packet, size_t size);

#endif
