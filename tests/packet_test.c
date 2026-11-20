#include <windows.h>
#include <windivert.h>

#include "filter.h"
#include "packet.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Failed at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

enum { HEADER_SIZE = 40 };

static void set_u16(uint8_t *bytes, size_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

static size_t get_u16(const uint8_t *bytes)
{
    return (size_t)bytes[0] * 256 + bytes[1];
}

static size_t make_hello(uint8_t *packet, const char *hostname)
{
    // A minimal IPv4 TCP packet carrying a TLS ClientHello with SNI.
    const size_t length = strlen(hostname);
    const size_t size = HEADER_SIZE + 61 + length;
    uint8_t *tls = packet + HEADER_SIZE;
    memset(packet, 0, size);
    packet[0] = 0x45;
    set_u16(packet + 2, size);
    packet[6] = 0x40;
    packet[9] = 6;
    set_u16(packet + 22, 443);
    memset(packet + 24, 0xff, 4); // Verify wraparound on the second segment.
    packet[32] = 0x50;
    packet[33] = 0x18;

    tls[0] = 22;
    tls[1] = 3;
    tls[2] = 1;
    set_u16(tls + 3, size - HEADER_SIZE - 5);
    tls[5] = 1;
    set_u16(tls + 7, size - HEADER_SIZE - 9);
    tls[9] = 3;
    tls[10] = 3;
    set_u16(tls + 44, 2);
    tls[46] = 0x13;
    tls[47] = 0x01;
    tls[48] = 1;
    set_u16(tls + 50, length + 9);
    set_u16(tls + 54, length + 5);
    set_u16(tls + 56, length + 3);
    set_u16(tls + 59, length);
    memcpy(tls + 61, hostname, length);
    return size;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--check-filter") == 0) {
        const char *error = NULL;
        if (!WinDivertHelperCompileFilter(outbound_filter, WINDIVERT_LAYER_NETWORK,
                                          NULL, 0, &error, NULL) ||
            !WinDivertHelperCompileFilter(inbound_filter, WINDIVERT_LAYER_NETWORK,
                                          NULL, 0, &error, NULL)) {
            fprintf(stderr, "Invalid WinDivert filter: %s\n", error ? error : "unknown error");
            return 1;
        }

        WINDIVERT_ADDRESS address = {0};
        address.Layer = WINDIVERT_LAYER_NETWORK;
        address.Event = WINDIVERT_EVENT_NETWORK_PACKET;
        uint8_t packet[256];
        UINT reply_size = (UINT)make_hello(packet, "discord.com");
        set_u16(packet + 20, 443);
        set_u16(packet + 22, 50000);
        packet[HEADER_SIZE + 5] = 2; // ServerHello marker.
        CHECK(WinDivertHelperEvalFilter(inbound_filter, packet, reply_size, &address));
        CHECK(!WinDivertHelperEvalFilter(outbound_filter, packet, reply_size, &address));
        address.Outbound = 1;
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, reply_size, &address));
        address.Outbound = 0;
        packet[HEADER_SIZE] = 23; // TLS application data.
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, reply_size, &address));

        packet[33] = 0x14; // RST + ACK, without payload.
        set_u16(packet + 2, HEADER_SIZE);
        CHECK(WinDivertHelperEvalFilter(inbound_filter, packet, HEADER_SIZE, &address));
        set_u16(packet + 20, 80);
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, HEADER_SIZE, &address));
        return 0;
    }

    uint8_t packet[256];
    PacketSplit split;
    const char *host = "gateway.Discord.GG";
    size_t size = make_hello(packet, host);
    CHECK(split_discord_hello(packet, size, false, &split));
    CHECK(strcmp(split.hostname, host) == 0);
    CHECK(split.first_size == HEADER_SIZE + 61 + strlen(host) / 2);
    CHECK(split.first_size + split.second_size == size + HEADER_SIZE);
    CHECK(get_u16(split.first + 2) == split.first_size);
    CHECK(get_u16(split.second + 2) == split.second_size);
    CHECK(split.first[33] == 0x10 && split.second[33] == 0x18);
    CHECK(memcmp(split.first + 24, packet + 24, 4) == 0);
    CHECK(get_u16(split.second + 24) == 0);
    CHECK(get_u16(split.second + 26) == split.first_size - HEADER_SIZE - 1);
    CHECK(memcmp(split.first + HEADER_SIZE, packet + HEADER_SIZE,
                 split.first_size - HEADER_SIZE) == 0);
    CHECK(memcmp(split.second + HEADER_SIZE, packet + split.first_size,
                 split.second_size - HEADER_SIZE) == 0);

    for (size_t cut = HEADER_SIZE; cut < size; ++cut) {
        set_u16(packet + 2, cut);
        CHECK(!split_discord_hello(packet, cut, false, &split));
    }

    size = make_hello(packet, "notdiscord.gg");
    CHECK(!split_discord_hello(packet, size, false, &split));
    size = make_hello(packet, "discord.gg.example.org");
    CHECK(!split_discord_hello(packet, size, false, &split));
    CHECK(split_discord_hello(packet, size, true, &split));
    CHECK(strcmp(split.hostname, "discord.gg.example.org") == 0);
    packet[HEADER_SIZE + 61] = '\n';
    CHECK(!split_discord_hello(packet, size, true, &split));
    size = make_hello(packet, "discord.com");
    CHECK(split_discord_hello(packet, size, false, &split));
    const uint8_t *record = packet + HEADER_SIZE;
    const size_t record_size = size - HEADER_SIZE;
    uint8_t records[256];
    CHECK(split_tls_record(record, record_size, "DISCORD.COM", records, sizeof records) ==
          record_size + 5);
    const size_t first_payload = get_u16(records + 3);
    const size_t second_header = first_payload + 5;
    CHECK(first_payload == 56 + strlen("discord.com") / 2);
    CHECK(memcmp(record, records + second_header, 3) == 0);
    CHECK(get_u16(records + second_header + 3) == record_size - second_header);
    CHECK(memcmp(record + 5, records + 5, first_payload) == 0);
    CHECK(memcmp(record + second_header, records + second_header + 5,
                 record_size - second_header) == 0);
    CHECK(!split_tls_record(record, record_size, "other.discord.com", records, sizeof records));
    CHECK(!split_tls_record(record, record_size, "discord.com", records, record_size));
    CHECK(!split_tls_record(record, record_size - 1, "discord.com", records, sizeof records));
    CHECK(!is_discord_hostname("discord.com.example.org"));
    CHECK(!is_discord_hostname("a..discord.com"));
    CHECK(!is_discord_hostname("127.0.0.1"));
    CHECK(is_discord_hostname("updates.Discord.com"));
    packet[6] = 0;
    CHECK(!split_discord_hello(packet, size, false, &split));
    packet[6] = 0x40;
    set_u16(packet + HEADER_SIZE + 59, 1000);
    CHECK(!split_discord_hello(packet, size, false, &split));
    return 0;
}
