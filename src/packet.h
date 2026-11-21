#ifndef NOPEDPI_PACKET_H
#define NOPEDPI_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The largest packet WinDivert delivers, for IPv4 and IPv6.
#define PACKET_MAX 65535
#define TLS_RECORD_MAX (5 + 16384)

typedef struct {
    uint8_t first[PACKET_MAX];
    uint8_t second[PACKET_MAX];
    size_t first_size;
    size_t second_size;
    char hostname[254];
} PacketSplit;

typedef enum {
    HELLO_INVALID,    // Not a TLS ClientHello with a valid SNI hostname.
    HELLO_INCOMPLETE, // The hostname may still follow in later packets.
    HELLO_FOUND
} HelloStatus;

// How a decoy ClientHello is kept from reaching the server.
typedef enum {
    DECOY_OFF,
    DECOY_BADSEQ, // Sequence and acknowledgement numbers outside the window.
    DECOY_BADSUM, // Wrong TCP checksum, set when sending.
    DECOY_TTL     // Expires after a few hops, before the server.
} DecoyMode;

typedef struct {
    DecoyMode mode;
    uint8_t ttl; // For DECOY_TTL.
} Decoy;

enum { RECORD_HEADER_SIZE = 5 };

// A connection whose ClientHello goes out as two TLS records. The second
// record header takes five bytes of sequence space at cut, so outbound
// sequence numbers from cut on move up by five, and acknowledgements from
// the server move back down.
typedef struct {
    uint32_t start;                     // Sequence number of the record header.
    uint32_t cut;                       // Where the second record starts.
    uint8_t first_length[2];            // The first record's length field.
    uint8_t header[RECORD_HEADER_SIZE]; // The second record's header.
} RecordSplit;

// Finds the SNI hostname in the TLS stream bytes that start a ClientHello.
// The bytes may end before the ClientHello does.
HelloStatus find_hello_name(const uint8_t *stream, size_t size, size_t *offset,
                            size_t *length);
// Returns the offset of the TCP payload in an outbound HTTPS packet, or zero.
// Handles IPv4 without options or fragments and IPv6 without extension headers.
size_t https_payload_offset(const uint8_t *packet, size_t size);
// Splits an outbound HTTPS packet at a packet offset inside its payload.
bool split_segment(const uint8_t *packet, size_t size, size_t cut, PacketSplit *split);
// Splits a ClientHello packet in the middle of its SNI hostname. The rest
// of the ClientHello may follow in later packets. Returns false when the
// packet has no complete hostname to split.
bool split_hello(const uint8_t *packet, size_t size, PacketSplit *split);
// Plans two TLS records for a ClientHello record whose header starts at
// sequence number start, with the second record from sequence number cut.
// Returns false unless cut is inside the record.
bool plan_record_split(uint32_t start, const uint8_t header[RECORD_HEADER_SIZE], uint32_t cut,
                       RecordSplit *record);
// Rewrites an outbound TCP packet of a record-split connection into out:
// one packet, or two when it carries the bytes at cut. Returns how many, or
// zero for a packet it cannot read.
size_t shift_outbound(const uint8_t *packet, size_t size, const RecordSplit *record,
                      PacketSplit *out);
// Moves the acknowledgement and SACK edges of an inbound TCP packet of a
// record-split connection back to the sequence numbers the sender knows.
// Returns false for a packet it cannot read.
bool shift_inbound(uint8_t *packet, size_t size, const RecordSplit *record);
// Writes a fake ClientHello for an unblocked site, with the headers of an
// outbound HTTPS packet. Returns its size, or zero.
size_t make_decoy(const uint8_t *packet, size_t size, Decoy decoy, uint8_t *output);
// Returns a decoy TTL that dies one router short of a server whose reply
// arrived with this TTL, or zero when the server is too close.
uint8_t ttl_short_of_server(uint8_t reply_ttl);
// Writes a UDP datagram with the headers of the given one and a zeroed
// payload. Returns its size, or zero.
size_t make_udp_decoy(const uint8_t *packet, size_t size, uint8_t *output);

#endif
