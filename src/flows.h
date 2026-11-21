#ifndef NOPEDPI_FLOWS_H
#define NOPEDPI_FLOWS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "divert.h"
#include "owner.h"
#include "packet.h"

// Per-connection state for the capture loop. Not thread-safe.

typedef struct {
    Owner owner;
    bool found; // The hostname arrived and is in split->hostname.
    bool split; // The packet is in split, cut inside the hostname.
    // The packet that starts the ClientHello, valid until the next call.
    // Decoys copy its headers. send_first means it is still held back and
    // must go out before this packet.
    uint8_t *first;
    size_t first_size;
    const WINDIVERT_ADDRESS *first_address;
    bool send_first;
} HelloContinuation;

// Holds back an outbound ClientHello packet whose hostname is in a later
// packet, so decoys can still go out ahead of it. Returns false when the
// packet is too large to hold, and the caller sends it.
bool track_hello(const uint8_t *packet, size_t size, const PacketInfo *info,
                 const Owner *owner, const WINDIVERT_ADDRESS *address);
// Feeds a later outbound packet. Returns false when it does not continue a
// tracked ClientHello.
bool continue_hello(const uint8_t *packet, size_t size, const PacketInfo *info,
                    PacketSplit *split, HelloContinuation *result);
// Returns true for the first outbound packet of a UDP flow in a minute.
bool first_udp_packet(const PacketInfo *info);

#endif
