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

// Finds the SNI hostname in a TLS ClientHello record. With allow_partial,
// the record may continue in later TCP segments, as large post-quantum
// ClientHellos from current browsers do, as long as the hostname is here.
static Slice hello_name(Slice payload, bool allow_partial)
{
    const uint8_t *record_header = take(&payload, 5);
    if (!record_header || record_header[0] != 22 || record_header[1] != 3) {
        return (Slice){0};
    }

    bool truncated = false;
    Slice record;
    if (!take_prefix(&payload, read_u16(record_header + 3), &record,
                     allow_partial ? &truncated : NULL)) {
        return (Slice){0};
    }

    const uint8_t *handshake = take(&record, 4);
    if (!handshake || handshake[0] != 1) {
        return (Slice){0};
    }

    const size_t hello_size = (size_t)handshake[1] << 16 | read_u16(handshake + 2);
    Slice hello;
    if (!take_prefix(&record, hello_size, &hello, truncated ? &truncated : NULL) ||
        !take(&hello, 34)) {
        return (Slice){0};
    }

    Slice ignored;
    Slice extensions;
    const uint8_t *extensions_size;
    if (!take_vector(&hello, 1, &ignored) || // Session ID
        !take_vector(&hello, 2, &ignored) || // Cipher suites
        !take_vector(&hello, 1, &ignored) || // Compression methods
        !(extensions_size = take(&hello, 2)) ||
        !take_prefix(&hello, read_u16(extensions_size), &extensions,
                     truncated ? &truncated : NULL) ||
        hello.size) {
        return (Slice){0};
    }

    // An extension cut off by the end of the packet ends the search.
    while (extensions.size) {
        const uint8_t *kind = take(&extensions, 2);
        Slice extension;
        if (!kind || !take_vector(&extensions, 2, &extension)) {
            return (Slice){0};
        }
        if (read_u16(kind) == 0) {
            return server_name(extension);
        }
    }
    return (Slice){0};
}

size_t split_tls_record(const uint8_t *record, size_t size, const char *hostname,
                        uint8_t *output, size_t capacity)
{
    if (size < 5 || size > TLS_RECORD_MAX || read_u16(record + 3) != size - 5 ||
        capacity < size + 5 || !is_discord_hostname(hostname)) {
        return 0;
    }
    const Slice name = hello_name((Slice){record, size}, false);
    if (name.size != strlen(hostname) ||
        _strnicmp((const char *)name.bytes, hostname, name.size) != 0) {
        return 0;
    }
    const size_t boundary = (size_t)(name.bytes - record) + name.size / 2;
    memcpy(output, record, boundary);
    write_u16(output + 3, boundary - 5);
    memcpy(output + boundary, record, 3);
    write_u16(output + boundary + 3, size - boundary);
    memcpy(output + boundary + 5, record + boundary, size - boundary);
    return size + 5;
}

bool split_hello(const uint8_t *packet, size_t size, bool any_host, PacketSplit *split)
{
    enum {
        IPV4_HEADER_SIZE = 20,
        IPV6_HEADER_SIZE = 40,
        TCP_HEADER_MIN = 20,
        TCP_ACK = 0x10,
        TCP_PSH = 0x08
    };
    // Handle IPv4 without options or fragmentation, with DF set, and IPv6
    // with TCP directly after the fixed header (no extension headers).
    size_t ip_size;
    if (size >= IPV4_HEADER_SIZE + TCP_HEADER_MIN && packet[0] == 0x45 &&
        read_u16(packet + 2) == size && read_u16(packet + 6) == 0x4000 && packet[9] == 6) {
        ip_size = IPV4_HEADER_SIZE;
    } else if (size >= IPV6_HEADER_SIZE + TCP_HEADER_MIN && packet[0] >> 4 == 6 &&
               read_u16(packet + 4) == size - IPV6_HEADER_SIZE && packet[6] == 6) {
        ip_size = IPV6_HEADER_SIZE;
    } else {
        return false;
    }
    if (size > PACKET_MAX) {
        return false;
    }

    const uint8_t *tcp = packet + ip_size;
    const size_t tcp_size = (size_t)(tcp[12] >> 4) * 4;
    const size_t header_size = ip_size + tcp_size;
    if (tcp_size < TCP_HEADER_MIN || header_size >= size ||
        read_u16(tcp + 2) != 443 ||
        (tcp[13] & (uint8_t)~TCP_PSH) != TCP_ACK) {
        return false;
    }

    const Slice name = hello_name((Slice){packet + header_size, size - header_size}, true);
    if (!name.bytes ||
        (!any_host && !is_discord_domain((const char *)name.bytes, name.size))) {
        return false;
    }

    memcpy(split->hostname, name.bytes, name.size);
    split->hostname[name.size] = '\0';
    const uint8_t *boundary = name.bytes + name.size / 2;
    split->first_size = (size_t)(boundary - packet);
    split->second_size = header_size + size - split->first_size;
    memcpy(split->first, packet, split->first_size);
    memcpy(split->second, packet, header_size);
    memcpy(split->second + header_size, boundary, size - split->first_size);

    // IPv4 stores the whole packet size; IPv6 stores the size after its header.
    if (ip_size == IPV4_HEADER_SIZE) {
        write_u16(split->first + 2, split->first_size);
        write_u16(split->second + 2, split->second_size);
    } else {
        write_u16(split->first + 4, split->first_size - ip_size);
        write_u16(split->second + 4, split->second_size - ip_size);
    }
    split->first[ip_size + 13] &= (uint8_t)~TCP_PSH;

    const uint8_t *sequence = tcp + 4;
    const uint32_t original = (uint32_t)read_u16(sequence) << 16 | read_u16(sequence + 2);
    const uint32_t next = original + (uint32_t)(split->first_size - header_size);
    uint8_t *second_sequence = split->second + ip_size + 4;
    write_u16(second_sequence, next >> 16);
    write_u16(second_sequence + 2, next);
    return true;
}
