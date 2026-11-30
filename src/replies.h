#ifndef NOPEDPI_REPLIES_H
#define NOPEDPI_REPLIES_H

#include <stdint.h>

#include "divert.h"
#include "sites.h"

// Watches replies from HTTPS servers on a background thread: SYN-ACKs give
// the hop count to each server, and a reset or a missing ServerHello marks a
// handshake as blocked, which moves its site to the next method.

int start_reply_capture(void);
// Watches an outbound ClientHello sent with the given method.
void watch_handshake(const PacketInfo *info, const char *hostname, Method method);
// Reports watched handshakes that got no ServerHello in time.
void report_timeouts(void);
// Returns a decoy TTL that expires before the packet's destination, or zero
// when the hop count is unknown or too small.
uint8_t decoy_ttl(const PacketInfo *info);
// Counts the watched handshakes answered with a ServerHello and those found
// blocked, since the program started.
void count_replies(unsigned long long *answered, unsigned long long *failed);
int stop_reply_capture(void);

#endif
