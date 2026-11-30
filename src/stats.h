#ifndef NOPEDPI_STATS_H
#define NOPEDPI_STATS_H

#include <stdbool.h>
#include <stddef.h>

#include "sites.h"

// Counts handshakes per method and per site since the program started: how
// many went out, how many the server answered or a censor blocked, how long
// answers took, and how much more nopeDPI sent than the program did.

// The most sites counted at once. The site seen least recently makes room.
#define STATS_SITE_LIMIT 512

typedef struct {
    unsigned long long handshakes;
    unsigned long long answered;
    unsigned long long blocked;
    unsigned long long extra_bytes;   // Sent beyond the program's own packets.
    unsigned long long extra_packets;
    unsigned typical_ms; // Median of the latest answer times, 0 without any.
} MethodStats;

typedef struct {
    char name[254]; // The listed site that covers the hostname, or its key.
    Method method;  // The method of the latest handshake.
    unsigned long long handshakes;
    unsigned long long answered;
    unsigned long long blocked;
    unsigned typical_ms;
} SiteStats;

// Counts a ClientHello sent with the method, and what it cost on the wire.
void count_handshake(const char *hostname, Method method, long long extra_bytes,
                     long long extra_packets);
// Counts a ServerHello that came the given time after the ClientHello.
void count_answer(const char *hostname, Method method, unsigned milliseconds);
// Counts a handshake that a reset or a timeout ended.
void count_block(const char *hostname, Method method);

void describe_methods(MethodStats stats[METHOD_COUNT]);
// Copies up to capacity sites' counts. Returns how many were copied.
size_t describe_site_stats(SiteStats *stats, size_t capacity);
// Counts changes, so a list can tell when to reload.
unsigned long stats_changes(void);
// Forgets every count.
void clear_stats(void);

#endif
