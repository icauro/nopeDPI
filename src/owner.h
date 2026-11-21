#ifndef NOPEDPI_OWNER_H
#define NOPEDPI_OWNER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "divert.h"

typedef struct {
    uint32_t pid;
    bool discord;          // The installed stable desktop Discord.exe.
    char exe[64];          // Executable file name, or empty when unknown.
    bool ipv6;
    char destination[46];  // Remote address, or empty when the packet is not TCP.
} Owner;

// Looks up the process that owns an outbound IPv4 or IPv6 TCP packet.
Owner find_owner(const PacketInfo *info);

#endif
