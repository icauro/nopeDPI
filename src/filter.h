#ifndef NOPEDPI_FILTER_H
#define NOPEDPI_FILTER_H

// The TCP filters match both IPv4 and IPv6.
static const char outbound_filter[] =
    "outbound and !loopback and !impostor and tcp.DstPort == 443 "
    "and tcp.Payload[0] == 22 and tcp.Payload[5] == 1";

static const char inbound_filter[] =
    "inbound and !loopback and !impostor and tcp.SrcPort == 443 "
    "and (tcp.Rst or (tcp.Payload[0] == 22 and tcp.Payload[5] == 2))";

// QUIC (HTTP/3) carries the hostname over UDP, where the TCP split cannot
// reach it. Dropping it makes browsers fall back to TLS over TCP.
static const char quic_filter[] = "outbound and !loopback and !impostor and udp.DstPort == 443";

#endif
