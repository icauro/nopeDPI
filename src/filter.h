#ifndef NOPEDPI_FILTER_H
#define NOPEDPI_FILTER_H

// All filters match both IPv4 and IPv6.
#define OUTBOUND "outbound and !loopback and !impostor and "
// ClientHellos and the packets after them, which may carry the hostname.
#define HTTPS "(tcp.DstPort == 443 and tcp.PayloadLength > 0)"
// The IP discovery request that starts a Discord voice connection.
#define DISCORD_VOICE \
    "(udp.PayloadLength == 74 and udp.Payload16[0] == 1 and udp.Payload16[1] == 70)"
// STUN, which starts WebRTC calls in browsers and other apps.
#define STUN "(udp.PayloadLength >= 20 and udp.Payload32[1] == 0x2112A442)"

static const char https_filter[] = OUTBOUND HTTPS;
static const char all_voice_filter[] =
    OUTBOUND "(" HTTPS " or " DISCORD_VOICE " or " STUN ")";

// Replies to HTTPS connections: SYN-ACKs for the hop count, then resets and
// ServerHellos to tell blocked handshakes from working ones.
static const char inbound_filter[] =
    "inbound and !loopback and !impostor and tcp.SrcPort == 443 and "
    "((tcp.Syn and tcp.Ack) or tcp.Rst or (tcp.Payload[0] == 22 and tcp.Payload[5] == 2))";

// QUIC (HTTP/3) carries the hostname over UDP, where the TCP split cannot
// reach it. Dropping it makes browsers fall back to TLS over TCP.
static const char quic_filter[] = OUTBOUND "udp.DstPort == 443";

#undef OUTBOUND
#undef HTTPS
#undef DISCORD_VOICE
#undef STUN

#endif
