#include "packet.h"

#include <string.h>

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

static unsigned read_u16(const uint8_t *bytes)
{
    return (unsigned)bytes[0] << 8 | bytes[1];
}

static void write_u16(uint8_t *bytes, size_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

static int take_vector(Slice *slice, unsigned length_bytes, Slice *vector)
{
    const uint8_t *length = take(slice, length_bytes);
    if (!length) {
        return 0;
    }
    vector->size = length_bytes == 1 ? length[0] : read_u16(length);
    vector->bytes = take(slice, vector->size);
    return vector->bytes != NULL;
}

static uint8_t ascii_lower(uint8_t byte)
{
    return byte >= 'A' && byte <= 'Z' ? (uint8_t)(byte + ('a' - 'A')) : byte;
}

static bool same_name(Slice name, const char *hostname, size_t length)
{
    if (name.size != length) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        if (ascii_lower(name.bytes[i]) != ascii_lower((uint8_t)hostname[i])) {
            return false;
        }
    }
    return true;
}

static bool discord_name(Slice name)
{
    static const char *const domains[] = {
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
        "discord.media"
    };

    for (size_t i = 0; i < sizeof domains / sizeof domains[0]; ++i) {
        const size_t length = strlen(domains[i]);
        if (name.size < length) {
            continue;
        }
        const size_t start = name.size - length;
        if (start && name.bytes[start - 1] != '.') {
            continue;
        }

        const Slice suffix = {name.bytes + start, length};
        if (same_name(suffix, domains[i], length)) {
            return true;
        }
    }
    return false;
}

bool is_discord_hostname(const char *hostname)
{
    size_t label_size = 0;
    const size_t size = strlen(hostname);
    if (!size || size > 253) {
        return false;
    }
    for (size_t i = 0; i < size; ++i) {
        const uint8_t byte = ascii_lower((uint8_t)hostname[i]);
        if (byte == '.') {
            if (!label_size || hostname[i - 1] == '-') {
                return false;
            }
            label_size = 0;
        } else if ((byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') ||
                   (byte == '-' && label_size)) {
            if (++label_size > 63) {
                return false;
            }
        } else {
            return false;
        }
    }
    return label_size && hostname[size - 1] != '-' &&
           discord_name((Slice){(const uint8_t *)hostname, size});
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
    if (!type || *type != 0 || !take_vector(&names, 2, &name) ||
        names.size || name.size < 2 || name.size > 253) {
        return (Slice){0};
    }
    for (size_t i = 0; i < name.size; ++i) {
        const uint8_t byte = name.bytes[i];
        if (!((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
              (byte >= '0' && byte <= '9') || byte == '.' || byte == '-')) {
            return (Slice){0};
        }
    }
    return name;
}

static Slice hello_name(Slice payload)
{
    const uint8_t *record_header = take(&payload, 5);
    if (!record_header || record_header[0] != 22 || record_header[1] != 3) {
        return (Slice){0};
    }

    const size_t record_size = read_u16(record_header + 3);
    Slice record = {take(&payload, record_size), record_size};
    if (!record.bytes) {
        return (Slice){0};
    }

    const uint8_t *handshake = take(&record, 4);
    if (!handshake || handshake[0] != 1) {
        return (Slice){0};
    }

    const size_t hello_size = (size_t)handshake[1] << 16 | read_u16(handshake + 2);
    Slice hello = {take(&record, hello_size), hello_size};
    if (!hello.bytes || !take(&hello, 34)) {
        return (Slice){0};
    }

    Slice ignored;
    Slice extensions;
    if (!take_vector(&hello, 1, &ignored) || // Session ID
        !take_vector(&hello, 2, &ignored) || // Cipher suites
        !take_vector(&hello, 1, &ignored) || // Compression methods
        !take_vector(&hello, 2, &extensions) || hello.size) {
        return (Slice){0};
    }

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
    const Slice name = hello_name((Slice){record, size});
    if (!same_name(name, hostname, strlen(hostname))) {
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

int split_discord_hello(const uint8_t *packet, size_t size, bool discord_owned,
                        PacketSplit *split)
{
    enum {
        IPV4_HEADER_SIZE = 20,
        TCP_HEADER_MIN = 20,
        TCP_ACK = 0x10,
        TCP_PSH = 0x08
    };
    // Handle only IPv4 without options or fragmentation, with DF set.
    if (size < IPV4_HEADER_SIZE + TCP_HEADER_MIN || size > IPV4_PACKET_MAX ||
        packet[0] != 0x45 || read_u16(packet + 2) != size ||
        read_u16(packet + 6) != 0x4000 || packet[9] != 6) {
        return 0;
    }

    const uint8_t *tcp = packet + IPV4_HEADER_SIZE;
    const size_t tcp_size = (size_t)(tcp[12] >> 4) * 4;
    const size_t header_size = IPV4_HEADER_SIZE + tcp_size;
    if (tcp_size < TCP_HEADER_MIN || header_size >= size ||
        read_u16(tcp + 2) != 443 ||
        (tcp[13] & (uint8_t)~TCP_PSH) != TCP_ACK) {
        return 0;
    }

    Slice payload = {packet + header_size, size - header_size};
    const Slice name = hello_name(payload);
    if (!name.bytes || (!discord_owned && !discord_name(name))) {
        return 0;
    }

    memcpy(split->hostname, name.bytes, name.size);
    split->hostname[name.size] = '\0';
    const uint8_t *boundary = name.bytes + name.size / 2;
    split->first_size = (size_t)(boundary - packet);
    split->second_size = header_size + size - split->first_size;
    memcpy(split->first, packet, split->first_size);
    memcpy(split->second, packet, header_size);
    memcpy(split->second + header_size, boundary, size - split->first_size);

    write_u16(split->first + 2, split->first_size);
    write_u16(split->second + 2, split->second_size);
    split->first[IPV4_HEADER_SIZE + 13] &= (uint8_t)~TCP_PSH;

    const uint8_t *sequence = tcp + 4;
    const uint32_t original = (uint32_t)read_u16(sequence) << 16 | read_u16(sequence + 2);
    const uint32_t next = original + (uint32_t)(split->first_size - header_size);
    uint8_t *second_sequence = split->second + IPV4_HEADER_SIZE + 4;
    write_u16(second_sequence, next >> 16);
    write_u16(second_sequence + 2, next);
    return 1;
}
