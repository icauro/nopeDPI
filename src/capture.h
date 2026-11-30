#ifndef NOPEDPI_CAPTURE_H
#define NOPEDPI_CAPTURE_H

#include <windows.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sites.h"

// The packet capture loop that the console and tray programs share.

typedef struct {
    bool block_quic;   // Drop outbound UDP 443 so browsers fall back to TCP.
    bool udp_decoys;   // Send junk datagrams before UDP sessions such as calls.
    uint8_t fixed_ttl; // Decoy TTL for every server, or 0 to use the hop count.
    bool fixed;        // Use one method for every site.
    Method method;
} Options;

// Loads presets.txt and learned.txt from the program's folder. Returns the
// number of sites known.
size_t load_site_lists(void);
// Claims the right to capture in this Windows session, which one copy has
// at a time. Returns the handle to close when done, or NULL after reporting
// that it is taken or the check failed.
HANDLE claim_capture(void);
// Captures and forwards packets until stop_capture or a failure. The stop
// hint ends the startup message. Returns 0 after a clean stop. Run one
// capture at a time.
int capture_packets(Options options, const char *stop_hint);
// Asks the capture to stop from any thread, including one that has not
// opened its handle yet. Returns true when an open capture was told to stop.
bool stop_capture(void);
// Counts the ClientHellos split since the program started.
unsigned long long split_handshakes(void);

#endif
