#include "packet.h"

#include <string.h>

#include "bytes.h"
#include "hostname.h"

typedef struct {
    const uint8_t *bytes;
    size_t size;
} Slice;

static const uint8_t *take(Slice *slice, size_t size)
{
    if (size > slice->size) {
        return NULL;
    }
    const uint8_t *bytes = slice->bytes;
    slice->bytes += size;
    slice->size -= size;
    return bytes;
}

static bool take_vector(Slice *slice, unsigned length_bytes, Slice *vector)
{
    const uint8_t *length = take(slice, length_bytes);
    if (!length) {
        return false;
    }
    vector->size = length_bytes == 1 ? length[0] : read_u16(length);
    vector->bytes = take(slice, vector->size);
    return vector->bytes != NULL;
}

static Slice server_name(Slice extension)
{
    Slice names;
    if (!take_vector(&extension, 2, &names) || extension.size) {
        return (Slice){0};
    }

    // TLS uses name type zero for a DNS hostname.
    const uint8_t *type = take(&names, 1);
    Slice name;
    if (!type || *type != 0 || !take_vector(&names, 2, &name) || names.size ||
        !is_valid_hostname((const char *)name.bytes, name.size)) {
        return (Slice){0};
    }
    return name;
}

// Takes up to size bytes. A shorter prefix is accepted only when truncated is
// non-null, and then marks the rest as missing from this packet.
static bool take_prefix(Slice *slice, size_t size, Slice *prefix, bool *truncated)
{
    if (size > slice->size) {
        if (!truncated) {
            return false;
        }
        *truncated = true;
        size = slice->size;
    }
    *prefix = (Slice){take(slice, size), size};
    return true;
}

HelloStatus find_hello_name(const uint8_t *stream, size_t size, size_t *offset,
                            size_t *length)
{
    Slice payload = {stream, size};
    const uint8_t *record_header = take(&payload, 5);
    if (!record_header || record_header[0] != 22 || record_header[1] != 3) {
        return HELLO_INVALID;
    }

    // Large post-quantum ClientHellos from current browsers span several
    // packets, so the record, ClientHello and extensions may be cut short.
    bool truncated = false;
    Slice record;
    take_prefix(&payload, read_u16(record_header + 3), &record, &truncated);
    const uint8_t *handshake = take(&record, 4);
    if (!handshake) {
        return truncated ? HELLO_INCOMPLETE : HELLO_INVALID;
    }
    const size_t hello_size = (size_t)handshake[1] << 16 | read_u16(handshake + 2);
    Slice hello;
    if (handshake[0] != 1 ||
        !take_prefix(&record, hello_size, &hello, truncated ? &truncated : NULL)) {
        return HELLO_INVALID;
    }

    Slice ignored;
    const uint8_t *extensions_size;
    if (!take(&hello, 34) ||                // Version and random
        !take_vector(&hello, 1, &ignored) || // Session ID
        !take_vector(&hello, 2, &ignored) || // Cipher suites
        !take_vector(&hello, 1, &ignored) || // Compression methods
        !(extensions_size = take(&hello, 2))) {
        return truncated ? HELLO_INCOMPLETE : HELLO_INVALID;
    }
    Slice extensions;
    if (!take_prefix(&hello, read_u16(extensions_size), &extensions,
                     truncated ? &truncated : NULL) ||
        hello.size) {
        return HELLO_INVALID;
    }

    while (extensions.size) {
        const uint8_t *kind = take(&extensions, 2);
        Slice extension;
        if (!kind || !take_vector(&extensions, 2, &extension)) {
            return truncated ? HELLO_INCOMPLETE : HELLO_INVALID;
        }
        if (read_u16(kind) == 0) {
            const Slice name = server_name(extension);
            if (!name.bytes) {
                return HELLO_INVALID;
            }
            *offset = (size_t)(name.bytes - stream);
            *length = name.size;
            return HELLO_FOUND;
        }
    }
    return truncated ? HELLO_INCOMPLETE : HELLO_INVALID;
}

size_t split_tls_record(const uint8_t *record, size_t size, const char *hostname,
                        uint8_t *output, size_t capacity)
{
    size_t offset;
    size_t length;
    if (size < 5 || size > TLS_RECORD_MAX || read_u16(record + 3) != size - 5 ||
        capacity < size + 5 || !is_discord_hostname(hostname) ||
        find_hello_name(record, size, &offset, &length) != HELLO_FOUND ||
        length != strlen(hostname) ||
        _strnicmp((const char *)record + offset, hostname, length) != 0) {
        return 0;
    }
    const size_t boundary = offset + length / 2;
    memcpy(output, record, boundary);
    write_u16(output + 3, boundary - 5);
    memcpy(output + boundary, record, 3);
    write_u16(output + boundary + 3, size - boundary);
    memcpy(output + boundary + 5, record + boundary, size - boundary);
    return size + 5;
}

enum {
    IPV4_HEADER_SIZE = 20,
    IPV6_HEADER_SIZE = 40,
    TCP_HEADER_MIN = 20,
    UDP_HEADER_SIZE = 8,
    TCP_ACK = 0x10,
    TCP_PSH = 0x08
};

// Returns the IP header size for IPv4 without options or fragments and IPv6
// with the protocol directly after the fixed header, or zero.
static size_t ip_header_size(const uint8_t *packet, size_t size, uint8_t protocol)
{
    if (size > PACKET_MAX) {
        return 0;
    }
    if (size >= IPV4_HEADER_SIZE && packet[0] == 0x45 && read_u16(packet + 2) == size &&
        (read_u16(packet + 6) & 0x3fff) == 0 && packet[9] == protocol) {
        return IPV4_HEADER_SIZE;
    }
    if (size >= IPV6_HEADER_SIZE && packet[0] >> 4 == 6 &&
        read_u16(packet + 4) == size - IPV6_HEADER_SIZE && packet[6] == protocol) {
        return IPV6_HEADER_SIZE;
    }
    return 0;
}

// IPv4 stores the whole packet size; IPv6 stores the size after its header.
static void set_ip_size(uint8_t *packet, size_t ip_size, size_t size)
{
    if (ip_size == IPV4_HEADER_SIZE) {
        write_u16(packet + 2, size);
    } else {
        write_u16(packet + 4, size - ip_size);
    }
}

size_t https_payload_offset(const uint8_t *packet, size_t size)
{
    const size_t ip_size = ip_header_size(packet, size, 6);
    if (!ip_size || size < ip_size + TCP_HEADER_MIN) {
        return 0;
    }
    const uint8_t *tcp = packet + ip_size;
    const size_t header_size = ip_size + (size_t)(tcp[12] >> 4) * 4;
    if (header_size < ip_size + TCP_HEADER_MIN || header_size >= size ||
        read_u16(tcp + 2) != 443 || (tcp[13] & (uint8_t)~TCP_PSH) != TCP_ACK) {
        return 0;
    }
    return header_size;
}

bool split_segment(const uint8_t *packet, size_t size, size_t cut, PacketSplit *split)
{
    const size_t header_size = https_payload_offset(packet, size);
    if (!header_size || cut <= header_size || cut >= size) {
        return false;
    }
    const size_t ip_size = packet[0] >> 4 == 4 ? IPV4_HEADER_SIZE : IPV6_HEADER_SIZE;
    split->first_size = cut;
    split->second_size = header_size + size - cut;
    memcpy(split->first, packet, cut);
    memcpy(split->second, packet, header_size);
    memcpy(split->second + header_size, packet + cut, size - cut);
    set_ip_size(split->first, ip_size, split->first_size);
    set_ip_size(split->second, ip_size, split->second_size);
    split->first[ip_size + 13] &= (uint8_t)~TCP_PSH;
    const uint32_t sequence = read_u32(packet + ip_size + 4);
    write_u32(split->second + ip_size + 4, sequence + (uint32_t)(cut - header_size));
    return true;
}

bool split_hello(const uint8_t *packet, size_t size, bool any_host, PacketSplit *split)
{
    const size_t header_size = https_payload_offset(packet, size);
    size_t offset;
    size_t length;
    if (!header_size ||
        find_hello_name(packet + header_size, size - header_size, &offset, &length) !=
            HELLO_FOUND) {
        return false;
    }
    const uint8_t *name = packet + header_size + offset;
    if ((!any_host && !is_discord_domain((const char *)name, length)) ||
        !split_segment(packet, size, header_size + offset + length / 2, split)) {
        return false;
    }
    memcpy(split->hostname, name, length);
    split->hostname[length] = '\0';
    return true;
}

// Writes a small TLS 1.3 ClientHello record for a widely reachable site.
static size_t write_fake_hello(uint8_t *output)
{
    static const char host[] = "www.microsoft.com";
    static const uint8_t suites_and_compression[] = {0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0};
    // supported_versions (TLS 1.3) and supported_groups (x25519).
    static const uint8_t other_extensions[] = {0, 0x2b, 0, 3, 2, 3, 4,
                                               0, 0x0a, 0, 4, 0, 2, 0, 0x1d};
    const size_t host_size = sizeof host - 1;
    uint8_t *cursor = output + 9; // Record and handshake headers come last.
    *cursor++ = 3;
    *cursor++ = 3;
    memset(cursor, 0x5a, 32); // Random
    cursor += 32;
    *cursor++ = 32;
    memset(cursor, 0xa5, 32); // Session ID
    cursor += 32;
    memcpy(cursor, suites_and_compression, sizeof suites_and_compression);
    cursor += sizeof suites_and_compression;

    uint8_t *extensions = cursor;
    cursor += 2;
    write_u16(cursor, 0);
    write_u16(cursor + 2, host_size + 5);
    write_u16(cursor + 4, host_size + 3);
    cursor[6] = 0;
    write_u16(cursor + 7, host_size);
    memcpy(cursor + 9, host, host_size);
    cursor += 9 + host_size;
    memcpy(cursor, other_extensions, sizeof other_extensions);
    cursor += sizeof other_extensions;
    write_u16(extensions, (size_t)(cursor - extensions) - 2);

    const size_t size = (size_t)(cursor - output);
    output[0] = 22;
    output[1] = 3;
    output[2] = 1;
    write_u16(output + 3, size - 5);
    output[5] = 1;
    output[6] = 0;
    write_u16(output + 7, size - 9);
    return size;
}

size_t make_decoy(const uint8_t *packet, size_t size, Decoy decoy, uint8_t *output)
{
    const size_t header_size = https_payload_offset(packet, size);
    if (!header_size || decoy.mode == DECOY_OFF) {
        return 0;
    }
    const size_t ip_size = packet[0] >> 4 == 4 ? IPV4_HEADER_SIZE : IPV6_HEADER_SIZE;
    memcpy(output, packet, header_size);
    const size_t decoy_size = header_size + write_fake_hello(output + header_size);
    set_ip_size(output, ip_size, decoy_size);
    uint8_t *tcp = output + ip_size;
    if (decoy.mode == DECOY_BADSEQ) {
        write_u32(tcp + 4, read_u32(tcp + 4) - 10000);
        write_u32(tcp + 8, read_u32(tcp + 8) - 66000);
    } else if (decoy.mode == DECOY_TTL) {
        output[ip_size == IPV4_HEADER_SIZE ? 8 : 7] = decoy.ttl;
    }
    return decoy_size;
}

size_t make_udp_decoy(const uint8_t *packet, size_t size, uint8_t *output)
{
    enum { DECOY_PAYLOAD_SIZE = 64 };
    const size_t ip_size = ip_header_size(packet, size, 17);
    if (!ip_size || size < ip_size + UDP_HEADER_SIZE) {
        return 0;
    }
    const size_t decoy_size = ip_size + UDP_HEADER_SIZE + DECOY_PAYLOAD_SIZE;
    memcpy(output, packet, ip_size + UDP_HEADER_SIZE);
    memset(output + ip_size + UDP_HEADER_SIZE, 0, DECOY_PAYLOAD_SIZE);
    set_ip_size(output, ip_size, decoy_size);
    write_u16(output + ip_size + 4, UDP_HEADER_SIZE + DECOY_PAYLOAD_SIZE);
    return decoy_size;
}

