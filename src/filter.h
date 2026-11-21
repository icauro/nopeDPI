#ifndef NOPEDPI_FILTER_H
#define NOPEDPI_FILTER_H

// All filters match both IPv4 and IPv6.
#define OUTBOUND "outbound and !loopback and !impostor and "
// ClientHellos and the packets after them, which may carry the hostname.
#define HTTPS "(tcp.DstPort == 443 and tcp.PayloadLength > 0)"
// Packets that start a UDP session, which censors classify by its first
// packets. None of them carry a hostname, so they match any app:
// STUN, which starts WebRTC calls in browsers and other apps.
#define STUN "(udp.PayloadLength >= 20 and udp.Payload32[1] == 0x2112A442)"
// A DTLS ClientHello, which sets up WebRTC media encryption.
#define DTLS_HELLO     "(udp.PayloadLength > 25 and udp.Payload[0] == 22 and udp.Payload[1] == 0xfe and "     "udp.Payload[13] == 1)"
// An IP discovery request, which starts voice connections that skip STUN.
#define IP_DISCOVERY     "(udp.PayloadLength == 74 and udp.Payload16[0] == 1 and udp.Payload16[1] == 70)"

static const char https_filter[] = OUTBOUND HTTPS;
static const char session_filter[] =
    OUTBOUND "(" HTTPS " or " STUN " or " DTLS_HELLO " or " IP_DISCOVERY ")";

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
#undef STUN
#undef DTLS_HELLO
#undef IP_DISCOVERY

#endif
