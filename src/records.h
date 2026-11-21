#ifndef NOPEDPI_RECORDS_H
#define NOPEDPI_RECORDS_H

#include <stdbool.h>
#include <stddef.h>

#include "divert.h"
#include "packet.h"

// Connections whose ClientHello went out as two TLS records. Each one gets
// its own WinDivert handle and thread, which rewrite the server's
// acknowledgements and the outbound packets without payload until the
// connection closes. The capture loop rewrites the outbound packets with
// payload.

// Starts rewriting the connection of an outbound packet. Returns false when
// no handle or thread is available.
bool start_record_flow(const PacketInfo *info, const RecordSplit *record);
// Finds the record split for the connection of an outbound packet.
bool find_record_flow(const PacketInfo *info, RecordSplit *record);
// Writes the filter for a connection's outbound packets without payload,
// which the capture loop does not see, and every packet from its server.
bool record_flow_filter(const Flow *flow, char *filter, size_t filter_size);
// Stops every connection's rewriting.
void stop_record_flows(void);

#endif
