#include <windows.h>
#include <windivert.h>

#include "bytes.h"
#include "divert.h"
#include "doh.h"
#include "filter.h"
#include "flows.h"
#include "hostname.h"
#include "packet.h"
#include "records.h"
#include "sites.h"
#include "stats.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Failed at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

enum { HEADER_SIZE = 40 };

// A minimal IPv4 TCP packet carrying a TLS ClientHello with SNI. A nonzero
// padding adds a padding extension of that many bytes before the SNI.
static size_t make_padded_hello(uint8_t *packet, const char *hostname, size_t padding)
{
    const size_t length = strlen(hostname);
    const size_t extra = padding ? 4 + padding : 0;
    const size_t size = HEADER_SIZE + 61 + extra + length;
    uint8_t *tls = packet + HEADER_SIZE;
    memset(packet, 0, size);
    packet[0] = 0x45;
    write_u16(packet + 2, size);
    packet[6] = 0x40;
    packet[9] = 6;
    write_u16(packet + 22, 443);
    memset(packet + 24, 0xff, 4); // Verify wraparound on the second segment.
    packet[32] = 0x50;
    packet[33] = 0x18;

    tls[0] = 22;
    tls[1] = 3;
    tls[2] = 1;
    write_u16(tls + 3, size - HEADER_SIZE - 5);
    tls[5] = 1;
    write_u16(tls + 7, size - HEADER_SIZE - 9);
    tls[9] = 3;
    tls[10] = 3;
    write_u16(tls + 44, 2);
    tls[46] = 0x13;
    tls[47] = 0x01;
    tls[48] = 1;
    write_u16(tls + 50, extra + length + 9);
    if (padding) {
        write_u16(tls + 52, 21);
        write_u16(tls + 54, padding);
    }
    write_u16(tls + 54 + extra, length + 5);
    write_u16(tls + 56 + extra, length + 3);
    write_u16(tls + 59 + extra, length);
    memcpy(tls + 61 + extra, hostname, length);
    return size;
}

static size_t make_hello(uint8_t *packet, const char *hostname)
{
    return make_padded_hello(packet, hostname, 0);
}

// Rewrites an IPv4 packet as IPv6 (2001:db8::1 -> 2001:db8::2) with the same
// upper-layer bytes. Returns the new size.
static size_t to_ipv6(uint8_t *packet, size_t size)
{
    uint8_t ipv6[2048] = {0x60};
    const uint8_t protocol = packet[9];
    write_u16(ipv6 + 4, size - 20);
    ipv6[6] = protocol;
    ipv6[7] = 64;
    ipv6[8] = 0x20, ipv6[9] = 0x01, ipv6[10] = 0x0d, ipv6[11] = 0xb8, ipv6[23] = 1;
    ipv6[24] = 0x20, ipv6[25] = 0x01, ipv6[26] = 0x0d, ipv6[27] = 0xb8, ipv6[39] = 2;
    memcpy(ipv6 + 40, packet + 20, size - 20);
    memcpy(packet, ipv6, size + 20);
    return size + 20;
}

// Joins the payloads of two segments that follow each other.
static size_t join_payloads(const PacketSplit *segments, uint8_t *stream)
{
    PacketInfo first;
    PacketInfo second;
    if (!parse_packet(segments->first, segments->first_size, &first) ||
        !parse_packet(segments->second, segments->second_size, &second) ||
        second.sequence != first.sequence + (uint32_t)first.payload_size) {
        return 0;
    }
    memcpy(stream, first.payload, first.payload_size);
    memcpy(stream + first.payload_size, second.payload, second.payload_size);
    return first.payload_size + second.payload_size;
}

static int test_records(void)
{
    uint8_t packet[2048];
    PacketSplit split;
    PacketSplit out;
    RecordSplit record;
    const char *host = "media.example.net";
    const size_t size = make_hello(packet, host);
    const size_t payload_size = size - HEADER_SIZE;
    const uint32_t start = read_u32(packet + 24); // Wraps around past cut.
    CHECK(split_hello(packet, size, &split));
    const uint32_t cut = read_u32(split.second + 24);
    CHECK(!plan_record_split(start, packet + HEADER_SIZE, start + 5, &record));
    CHECK(!plan_record_split(start, packet + HEADER_SIZE, start + (uint32_t)payload_size,
                             &record));
    CHECK(plan_record_split(start, packet + HEADER_SIZE, cut, &record));

    // The ClientHello becomes two records, with the handshake bytes intact
    // and the second packet no larger than the original.
    CHECK(shift_outbound(packet, size, &record, &out) == 2);
    CHECK(out.second_size <= size && read_u32(out.second + 24) == cut);
    CHECK(out.first[33] == 0x10 && out.second[33] == 0x18);
    uint8_t stream[2048];
    CHECK(join_payloads(&out, stream) == payload_size + 5);
    const size_t first_length = read_u16(stream + 3);
    CHECK(first_length == cut - start - 5);
    const uint8_t *second_header = stream + 5 + first_length;
    CHECK(second_header[0] == 22 && second_header[1] == 3 && second_header[2] == 1);
    CHECK(first_length + read_u16(second_header + 3) == payload_size - 5);
    CHECK(memcmp(stream + 5, packet + HEADER_SIZE + 5, first_length) == 0);
    CHECK(memcmp(second_header + 5, packet + HEADER_SIZE + 5 + first_length,
                 payload_size - 5 - first_length) == 0);
    // The censor's view of the first record ends inside the hostname.
    size_t offset;
    size_t length;
    CHECK(find_hello_name(stream, 5 + first_length, &offset, &length) != HELLO_FOUND);

    // A retransmission that starts just before cut puts the new header at
    // the end of its first packet instead.
    uint8_t late[2048];
    const size_t late_offset = HEADER_SIZE + (cut - start) - 2;
    const size_t late_size = HEADER_SIZE + size - late_offset;
    memcpy(late, packet, HEADER_SIZE);
    memcpy(late + HEADER_SIZE, packet + late_offset, size - late_offset);
    write_u16(late + 2, late_size);
    write_u32(late + 24, cut - 2);
    CHECK(shift_outbound(late, late_size, &record, &out) == 2);
    CHECK(out.first_size == HEADER_SIZE + 2 + 5 && out.second_size <= late_size);
    CHECK(memcmp(out.first + HEADER_SIZE + 2, record.header, 5) == 0);
    CHECK(read_u32(out.second + 24) == cut + 5);
    CHECK(memcmp(out.second + HEADER_SIZE, late + HEADER_SIZE + 2, late_size - HEADER_SIZE - 2) ==
          0);

    // Later data and bare ACKs move up by the five header bytes; packets
    // before cut keep their numbers but get the first record's length.
    write_u32(late + 24, cut + 100);
    CHECK(shift_outbound(late, late_size, &record, &out) == 1);
    CHECK(read_u32(out.first + 24) == cut + 105 && out.first_size == late_size);
    write_u16(late + 2, HEADER_SIZE);
    write_u32(late + 24, cut);
    CHECK(shift_outbound(late, HEADER_SIZE, &record, &out) == 1);
    CHECK(read_u32(out.first + 24) == cut + 5);
    write_u16(packet + 2, HEADER_SIZE + 10);
    CHECK(shift_outbound(packet, HEADER_SIZE + 10, &record, &out) == 1);
    CHECK(read_u32(out.first + 24) == start && read_u16(out.first + HEADER_SIZE + 3) ==
                                                   first_length);
    write_u16(packet + 2, size);

    // Server acknowledgements and SACK blocks move back.
    uint8_t reply[HEADER_SIZE + 12] = {0x45};
    write_u16(reply + 2, sizeof reply);
    reply[9] = 6;
    reply[32] = 0x80; // 32-byte TCP header with options.
    reply[33] = 0x10;
    const uint8_t sack[12] = {1, 1, 5, 10};
    memcpy(reply + HEADER_SIZE, sack, sizeof sack);
    write_u32(reply + 28, cut + 50);
    write_u32(reply + HEADER_SIZE + 4, cut - 7);
    write_u32(reply + HEADER_SIZE + 8, cut + 3);
    CHECK(shift_inbound(reply, sizeof reply, &record));
    CHECK(read_u32(reply + 28) == cut + 45);
    CHECK(read_u32(reply + HEADER_SIZE + 4) == cut - 7);
    CHECK(read_u32(reply + HEADER_SIZE + 8) == cut);

    // Each connection gets a filter WinDivert accepts.
    PacketInfo info;
    CHECK(parse_packet(packet, size, &info));
    Flow flow = packet_flow(&info, true);
    char filter[512];
    CHECK(record_flow_filter(&flow, filter, sizeof filter));
    CHECK(WinDivertHelperCompileFilter(filter, WINDIVERT_LAYER_NETWORK, NULL, 0, NULL, NULL));
    WINDIVERT_ADDRESS address = {0};
    address.Layer = WINDIVERT_LAYER_NETWORK;
    address.Outbound = 1;
    CHECK(!WinDivertHelperEvalFilter(filter, packet, (UINT)size, &address));
    write_u16(packet + 2, HEADER_SIZE);
    CHECK(WinDivertHelperEvalFilter(filter, packet, HEADER_SIZE, &address));
    const size_t size6 = to_ipv6(packet, make_hello(packet, host));
    CHECK(parse_packet(packet, size6, &info));
    flow = packet_flow(&info, true);
    CHECK(record_flow_filter(&flow, filter, sizeof filter));
    CHECK(WinDivertHelperCompileFilter(filter, WINDIVERT_LAYER_NETWORK, NULL, 0, NULL, NULL));
    return 0;
}

static int test_dns(void)
{
    uint8_t query[272];
    CHECK(!make_dns_query("bad name", DNS_TYPE_IPV4, query));
    const size_t query_size = make_dns_query("www.example.com", DNS_TYPE_IPV4, query);
    CHECK(query_size == 12 + 17 + 4 && query[12] == 3 && memcmp(query + 13, "www", 3) == 0);
    CHECK(read_u16(query + query_size - 4) == DNS_TYPE_IPV4);

    // A response: a CNAME, then two A records, one with a compressed name.
    uint8_t response[512];
    memcpy(response, query, query_size);
    response[2] = 0x81;
    response[3] = 0x80;
    write_u16(response + 6, 3);
    size_t size = query_size;
    static const uint8_t cname[] = {0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4,
                                    1,    'e', 0xc0, 16};
    memcpy(response + size, cname, sizeof cname);
    size += sizeof cname;
    for (uint8_t i = 1; i <= 2; ++i) {
        const uint8_t record[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, i};
        memcpy(response + size, record, sizeof record);
        size += sizeof record;
    }
    IpAddress addresses[4];
    CHECK(parse_dns_answer(response, size, query, query_size, addresses, 4) == 2);
    const uint8_t *first = (const uint8_t *)addresses[0].address;
    CHECK(!addresses[0].ipv6 && first[0] == 93 && first[3] == 1);
    CHECK(parse_dns_answer(response, size, query, query_size, addresses, 1) == 1);
    CHECK(parse_dns_answer(response, size - 1, query, query_size, addresses, 4) == 1);
    response[3] = 0x83; // NXDOMAIN.
    CHECK(!parse_dns_answer(response, size, query, query_size, addresses, 4));
    response[3] = 0x80;
    response[13] = 'x'; // Another question.
    CHECK(!parse_dns_answer(response, size, query, query_size, addresses, 4));
    return 0;
}

static int test_sites(void)
{
    char key[254];
    site_key("cdn.Example.com", key);
    CHECK(strcmp(key, "example.com") == 0);
    site_key("www.example.co.uk", key);
    CHECK(strcmp(key, "example.co.uk") == 0);
    site_key("a.b.com.tr", key);
    CHECK(strcmp(key, "b.com.tr") == 0);
    site_key("localhost", key);
    CHECK(strcmp(key, "localhost") == 0);
    site_key("media.discordapp.net", key);
    CHECK(strcmp(key, "discordapp.net") == 0);

    Method method;
    CHECK(parse_method("TTL", &method) && method == METHOD_TTL);
    CHECK(!parse_method("fast", &method));

    wchar_t folder[MAX_PATH];
    wchar_t presets[MAX_PATH];
    wchar_t learned[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH - 40, folder));
    swprintf(presets, MAX_PATH, L"%lsnopedpi_presets_%lu.txt", folder, GetCurrentProcessId());
    swprintf(learned, MAX_PATH, L"%lsnopedpi_learned_%lu.txt", folder, GetCurrentProcessId());
    FILE *file = _wfopen(presets, L"w");
    CHECK(file);
    fputs("# comment\nexample.com ttl\nslow.example.com disorder # deep\nbad name\n"
          "other.org nonsense\n",
          file);
    fclose(file);
    _wremove(learned);

    CHECK(load_sites(presets, learned) == 2);
    CHECK(site_method("example.com") == METHOD_TTL);
    CHECK(site_method("www.EXAMPLE.com") == METHOD_TTL);
    CHECK(site_method("a.slow.example.com") == METHOD_DISORDER);
    CHECK(site_method("notexample.com") == METHOD_SPLIT);
    CHECK(site_method("other.org") == METHOD_SPLIT);

    // A site blocked twice in a row moves on once per method, and is saved.
    Method next;
    CHECK(escalate_site("cdn.new.net", METHOD_SPLIT, &next) == SITE_COUNTED);
    CHECK(site_method("new.net") == METHOD_SPLIT);
    CHECK(escalate_site("cdn.new.net", METHOD_SPLIT, &next) == SITE_ESCALATED);
    CHECK(next == METHOD_TTL && site_method("new.net") == METHOD_TTL);
    CHECK(escalate_site("www.new.net", METHOD_SPLIT, &next) == SITE_UNCHANGED);
    CHECK(escalate_site("www.example.com", METHOD_TTL, &next) == SITE_COUNTED);
    CHECK(escalate_site("www.example.com", METHOD_TTL, &next) == SITE_ESCALATED);
    CHECK(next == METHOD_FAKE);

    // An answer in between clears the count, but only for the current method.
    CHECK(escalate_site("example.com", METHOD_FAKE, &next) == SITE_COUNTED);
    site_answered("www.example.com", METHOD_FAKE);
    CHECK(escalate_site("example.com", METHOD_FAKE, &next) == SITE_COUNTED);
    site_answered("www.example.com", METHOD_TTL);
    CHECK(escalate_site("example.com", METHOD_FAKE, &next) == SITE_ESCALATED);
    CHECK(site_method("example.com") == METHOD_DISORDER);
    CHECK(set_site_method("example.com", METHOD_FAKE));

    // After the strongest method, the site starts over with a split.
    CHECK(escalate_site("slow.example.com", METHOD_DISORDER, &next) == SITE_COUNTED);
    CHECK(escalate_site("slow.example.com", METHOD_DISORDER, &next) == SITE_ESCALATED);
    CHECK(next == METHOD_RECORD && site_method("slow.example.com") == METHOD_RECORD);
    CHECK(escalate_site("slow.example.com", METHOD_RECORD, &next) == SITE_COUNTED);
    CHECK(escalate_site("slow.example.com", METHOD_RECORD, &next) == SITE_EXHAUSTED);
    CHECK(next == METHOD_SPLIT && site_method("slow.example.com") == METHOD_SPLIT);
    CHECK(escalate_site("slow.example.com", METHOD_RECORD, &next) == SITE_UNCHANGED);
    for (int method = METHOD_SPLIT; method < METHOD_RECORD; ++method) {
        CHECK(escalate_site("slow.example.com", (Method)method, &next) == SITE_COUNTED);
        CHECK(escalate_site("slow.example.com", (Method)method, &next) == SITE_ESCALATED);
    }
    CHECK(escalate_site("slow.example.com", METHOD_RECORD, &next) == SITE_COUNTED);
    CHECK(escalate_site("slow.example.com", METHOD_RECORD, &next) == SITE_RESTARTED);
    CHECK(set_site_method("slow.example.com", METHOD_RECORD));

    // The learned file wins over the presets after a reload.
    CHECK(load_sites(presets, learned) == 3);
    CHECK(site_method("new.net") == METHOD_TTL);
    CHECK(site_method("example.com") == METHOD_FAKE);
    char names[4][254];
    CHECK(list_sites(names, 4) == 3 && strcmp(names[2], "new.net") == 0);

    fix_method(METHOD_DISORDER);
    CHECK(site_method("new.net") == METHOD_DISORDER);
    CHECK(escalate_site("new.net", METHOD_DISORDER, &next) == SITE_UNCHANGED);
    _wremove(presets);
    _wremove(learned);
    return 0;
}

static const SiteStats *find_stats(const SiteStats *stats, size_t count, const char *name)
{
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(stats[i].name, name) == 0) {
            return &stats[i];
        }
    }
    return NULL;
}

static int test_stats(void)
{
    // Counts go to the listed site that covers the hostname, or to its key.
    load_sites(L"", L"");
    learn_methods();
    CHECK(set_site_method("deep.example.com", METHOD_TTL));
    clear_stats();
    count_handshake("a.deep.example.com", METHOD_TTL, 600, 1);
    count_handshake("b.deep.example.com", METHOD_TTL, 700, 2);
    count_handshake("cdn.other.net", METHOD_SPLIT, 40, 1);
    count_answer("a.deep.example.com", METHOD_TTL, 30);
    count_answer("b.deep.example.com", METHOD_TTL, 90);
    count_block("www.other.net", METHOD_SPLIT);
    count_answer("never.seen.org", METHOD_SPLIT, 10); // Counts for the method only.

    MethodStats methods[METHOD_COUNT];
    describe_methods(methods);
    CHECK(methods[METHOD_TTL].handshakes == 2 && methods[METHOD_TTL].answered == 2);
    CHECK(methods[METHOD_TTL].extra_bytes == 1300 && methods[METHOD_TTL].extra_packets == 3);
    CHECK(methods[METHOD_TTL].typical_ms == 90); // The upper middle of two.
    CHECK(methods[METHOD_SPLIT].blocked == 1 && methods[METHOD_SPLIT].answered == 1);
    CHECK(methods[METHOD_FAKE].handshakes == 0 && methods[METHOD_FAKE].typical_ms == 0);

    SiteStats sites[8];
    const size_t count = describe_site_stats(sites, 8);
    CHECK(count == 2);
    const SiteStats *deep = find_stats(sites, count, "deep.example.com");
    CHECK(deep && deep->handshakes == 2 && deep->answered == 2 && deep->blocked == 0);
    CHECK(deep->method == METHOD_TTL);
    const SiteStats *other = find_stats(sites, count, "other.net");
    CHECK(other && other->handshakes == 1 && other->blocked == 1 && other->answered == 0);

    // The median follows the latest answers.
    for (int i = 0; i < 40; ++i) {
        count_answer("deep.example.com", METHOD_TTL, 200);
    }
    describe_methods(methods);
    CHECK(methods[METHOD_TTL].typical_ms == 200);

    clear_stats();
    CHECK(describe_site_stats(sites, 8) == 0);
    describe_methods(methods);
    CHECK(methods[METHOD_TTL].handshakes == 0);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--check-filter") == 0) {
        const char *const filters[] = {https_filter, session_filter,
                                       inbound_filter, quic_filter};
        for (size_t i = 0; i < sizeof filters / sizeof filters[0]; ++i) {
            const char *error = NULL;
            if (!WinDivertHelperCompileFilter(filters[i], WINDIVERT_LAYER_NETWORK, NULL, 0,
                                              &error, NULL)) {
                fprintf(stderr, "Invalid WinDivert filter %zu: %s\n", i,
                        error ? error : "unknown error");
                return 1;
            }
        }

        WINDIVERT_ADDRESS address = {0};
        address.Layer = WINDIVERT_LAYER_NETWORK;
        address.Event = WINDIVERT_EVENT_NETWORK_PACKET;
        uint8_t packet[2048];
        UINT reply_size = (UINT)make_hello(packet, "discord.com");
        write_u16(packet + 20, 443);
        write_u16(packet + 22, 50000);
        packet[HEADER_SIZE + 5] = 2; // ServerHello marker.
        CHECK(WinDivertHelperEvalFilter(inbound_filter, packet, reply_size, &address));
        CHECK(!WinDivertHelperEvalFilter(https_filter, packet, reply_size, &address));
        address.Outbound = 1;
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, reply_size, &address));
        address.Outbound = 0;
        packet[HEADER_SIZE] = 23; // TLS application data.
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, reply_size, &address));

        packet[33] = 0x14; // RST + ACK, without payload.
        write_u16(packet + 2, HEADER_SIZE);
        CHECK(WinDivertHelperEvalFilter(inbound_filter, packet, HEADER_SIZE, &address));
        packet[33] = 0x12; // SYN-ACK: its TTL gives the hop count.
        CHECK(WinDivertHelperEvalFilter(inbound_filter, packet, HEADER_SIZE, &address));
        packet[33] = 0x10; // A bare ACK.
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, HEADER_SIZE, &address));
        packet[33] = 0x14;
        write_u16(packet + 20, 80);
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, HEADER_SIZE, &address));

        // QUIC: outbound UDP to port 443 only.
        uint8_t datagram[28] = {0x45};
        write_u16(datagram + 2, sizeof datagram);
        datagram[8] = 64;
        datagram[9] = 17;
        datagram[12] = 192;
        datagram[16] = 1;
        write_u16(datagram + 22, 443);
        write_u16(datagram + 24, 8);
        address.Outbound = 1;
        CHECK(WinDivertHelperEvalFilter(quic_filter, datagram, sizeof datagram, &address));
        write_u16(datagram + 22, 53);
        CHECK(!WinDivertHelperEvalFilter(quic_filter, datagram, sizeof datagram, &address));
        write_u16(datagram + 22, 443);
        address.Outbound = 0;
        CHECK(!WinDivertHelperEvalFilter(quic_filter, datagram, sizeof datagram, &address));

        // HTTPS: every outbound packet with payload, including ClientHello
        // continuations, but not bare ACKs.
        address.Outbound = 1;
        UINT hello_size = (UINT)make_hello(packet, "example.org");
        CHECK(WinDivertHelperEvalFilter(https_filter, packet, hello_size, &address));
        packet[HEADER_SIZE] = 0x42;
        CHECK(WinDivertHelperEvalFilter(https_filter, packet, hello_size, &address));
        write_u16(packet + 2, HEADER_SIZE);
        CHECK(!WinDivertHelperEvalFilter(https_filter, packet, HEADER_SIZE, &address));

        // UDP sessions: an IP discovery request, STUN, and DTLS.
        uint8_t call[20 + 8 + 74] = {0x45};
        write_u16(call + 2, sizeof call);
        call[8] = 64;
        call[9] = 17;
        write_u16(call + 22, 50007);
        write_u16(call + 24, 8 + 74);
        write_u16(call + 28, 1);
        write_u16(call + 30, 70);
        CHECK(WinDivertHelperEvalFilter(session_filter, call, sizeof call, &address));
        CHECK(!WinDivertHelperEvalFilter(https_filter, call, sizeof call, &address));
        write_u16(call + 30, 71);
        CHECK(!WinDivertHelperEvalFilter(session_filter, call, sizeof call, &address));
        const uint8_t cookie[] = {0x21, 0x12, 0xa4, 0x42};
        memcpy(call + 32, cookie, sizeof cookie);
        CHECK(WinDivertHelperEvalFilter(session_filter, call, sizeof call, &address));
        // A DTLS ClientHello, but not other DTLS handshake messages.
        memset(call + 28, 0, 74);
        CHECK(!WinDivertHelperEvalFilter(session_filter, call, sizeof call, &address));
        call[28] = 22;
        call[29] = 0xfe;
        call[28 + 13] = 1;
        CHECK(WinDivertHelperEvalFilter(session_filter, call, sizeof call, &address));
        call[28 + 13] = 2;
        CHECK(!WinDivertHelperEvalFilter(session_filter, call, sizeof call, &address));
        call[28 + 13] = 1;
        address.Outbound = 0;
        CHECK(!WinDivertHelperEvalFilter(session_filter, call, sizeof call, &address));

        // IPv6: the same filters match.
        address.IPv6 = 1;
        address.Outbound = 1;
        hello_size = (UINT)to_ipv6(packet, make_hello(packet, "discord.com"));
        CHECK(WinDivertHelperEvalFilter(https_filter, packet, hello_size, &address));
        CHECK(!WinDivertHelperEvalFilter(inbound_filter, packet, hello_size, &address));
        uint8_t datagram6[48];
        memcpy(packet, datagram, sizeof datagram);
        CHECK(to_ipv6(packet, sizeof datagram) == sizeof datagram6);
        memcpy(datagram6, packet, sizeof datagram6);
        CHECK(WinDivertHelperEvalFilter(quic_filter, datagram6, sizeof datagram6, &address));
        address.Outbound = 0;
        CHECK(!WinDivertHelperEvalFilter(quic_filter, datagram6, sizeof datagram6, &address));
        return 0;
    }

    uint8_t packet[2048];
    PacketSplit split;
    const char *host = "gateway.Discord.GG";
    size_t size = make_hello(packet, host);
    CHECK(split_hello(packet, size, &split));
    CHECK(strcmp(split.hostname, host) == 0);
    CHECK(split.first_size == HEADER_SIZE + 61 + strlen(host) / 2);
    CHECK(split.first_size + split.second_size == size + HEADER_SIZE);
    CHECK(read_u16(split.first + 2) == split.first_size);
    CHECK(read_u16(split.second + 2) == split.second_size);
    CHECK(split.first[33] == 0x10 && split.second[33] == 0x18);
    CHECK(memcmp(split.first + 24, packet + 24, 4) == 0);
    CHECK(read_u16(split.second + 24) == 0);
    CHECK(read_u16(split.second + 26) == split.first_size - HEADER_SIZE - 1);
    CHECK(memcmp(split.first + HEADER_SIZE, packet + HEADER_SIZE,
                 split.first_size - HEADER_SIZE) == 0);
    CHECK(memcmp(split.second + HEADER_SIZE, packet + split.first_size,
                 split.second_size - HEADER_SIZE) == 0);

    // IPv6: a 40-byte header, payload length at offset 4, no extension headers.
    const size_t size4 = size;
    size = to_ipv6(packet, size);
    CHECK(split_hello(packet, size, &split));
    CHECK(strcmp(split.hostname, host) == 0);
    CHECK(split.first_size + split.second_size == size + HEADER_SIZE + 20);
    CHECK(read_u16(split.first + 4) == split.first_size - 40);
    CHECK(read_u16(split.second + 4) == split.second_size - 40);
    CHECK(split.first[53] == 0x10 && split.second[53] == 0x18);
    CHECK(memcmp(split.first + 44, packet + 44, 4) == 0);
    CHECK(read_u16(split.second + 46) == split.first_size - HEADER_SIZE - 20 - 1);
    PacketInfo tcp;
    CHECK(parse_packet(packet, size, &tcp) && tcp.ipv6 && !tcp.udp &&
          tcp.destination_port == WinDivertHelperHtons(443));
    char text[46];
    format_address(true, tcp.destination, text);
    CHECK(strcmp(text, "2001:db8::2") == 0);
    packet[6] = 0; // Hop-by-hop extension header: not handled.
    CHECK(!split_hello(packet, size, &split));
    size = make_hello(packet, host);
    CHECK(size == size4);

    // Browsers send ClientHellos larger than one packet. A packet that ends
    // after the hostname still splits; one that cuts the hostname does not.
    const size_t name_end = HEADER_SIZE + 61 + strlen(host);
    for (size_t cut = HEADER_SIZE; cut < size; ++cut) {
        write_u16(packet + 2, cut);
        CHECK(split_hello(packet, cut, &split) == (cut >= name_end));
    }
    write_u16(packet + 2, name_end);
    CHECK(split_hello(packet, name_end, &split));
    CHECK(split.first_size + split.second_size == name_end + HEADER_SIZE);
    CHECK(memcmp(split.second + HEADER_SIZE, packet + split.first_size,
                 split.second_size - HEADER_SIZE) == 0);

    // Hostname past the end of the first packet: forward unchanged.
    size = make_padded_hello(packet, "discord.com", 1400);
    CHECK(split_hello(packet, size, &split));
    const size_t first_packet = HEADER_SIZE + 1400;
    write_u16(packet + 2, first_packet);
    CHECK(!split_hello(packet, first_packet, &split));

    // Reassembly: the hostname arrives in the next packet, which gets split.
    uint8_t next[2048];
    const size_t next_size = HEADER_SIZE + size - first_packet;
    memcpy(next, packet, HEADER_SIZE);
    memcpy(next + HEADER_SIZE, packet + first_packet, size - first_packet);
    write_u16(next + 2, next_size);
    write_u32(next + 24, read_u32(packet + 24) + 1400);
    PacketInfo info;
    HelloContinuation continuation;
    const Owner owner = {.pid = 42};
    const WINDIVERT_ADDRESS held_address = {.Outbound = 1};
    CHECK(parse_packet(packet, first_packet, &info));
    CHECK(!continue_hello(packet, first_packet, &info, &split, &continuation));
    CHECK(track_hello(packet, first_packet, &info, &owner, &held_address));
    CHECK(continue_hello(packet, first_packet, &info, &split, &continuation));
    // A retransmission of the first packet goes out instead of the held one.
    CHECK(!continuation.found && !continuation.send_first);
    CHECK(parse_packet(next, next_size, &info));
    CHECK(continue_hello(next, next_size, &info, &split, &continuation));
    CHECK(continuation.found && continuation.split && continuation.owner.pid == 42);
    CHECK(!continuation.send_first && continuation.first_size == first_packet);
    // Without a retransmission, the held first packet goes out with the next.
    CHECK(parse_packet(packet, first_packet, &info));
    CHECK(track_hello(packet, first_packet, &info, &owner, &held_address));
    CHECK(parse_packet(next, next_size, &info));
    CHECK(continue_hello(next, next_size, &info, &split, &continuation));
    CHECK(continuation.found && continuation.split && continuation.send_first);
    CHECK(continuation.first_size == first_packet &&
          memcmp(continuation.first, packet, first_packet) == 0 &&
          continuation.first_address->Outbound);
    CHECK(strcmp(split.hostname, "discord.com") == 0);
    CHECK(split.first_size + split.second_size == next_size + HEADER_SIZE);
    CHECK(read_u32(split.second + 24) ==
          read_u32(next + 24) + (uint32_t)(split.first_size - HEADER_SIZE));
    CHECK(memcmp(split.first + HEADER_SIZE, next + HEADER_SIZE,
                 split.first_size - HEADER_SIZE) == 0);
    CHECK(memcmp(split.second + HEADER_SIZE, next + split.first_size,
                 split.second_size - HEADER_SIZE) == 0);
    CHECK(!continue_hello(next, next_size, &info, &split, &continuation)); // Finished.

    if (test_records()) {
        return 1;
    }

    // Decoys: a fake ClientHello for another site, kept from the server.
    size = make_hello(packet, "discord.com");
    uint8_t decoy[1024];
    size_t decoy_size = make_decoy(packet, size, (Decoy){DECOY_BADSEQ, 0}, decoy);
    size_t offset;
    size_t length;
    CHECK(decoy_size > HEADER_SIZE && read_u16(decoy + 2) == decoy_size);
    CHECK(find_hello_name(decoy + HEADER_SIZE, decoy_size - HEADER_SIZE, &offset, &length) ==
          HELLO_FOUND);
    CHECK(length == strlen("www.microsoft.com") &&
          memcmp(decoy + HEADER_SIZE + offset, "www.microsoft.com", length) == 0);
    CHECK(read_u32(decoy + 24) == read_u32(packet + 24) - 10000);
    CHECK(read_u32(decoy + 28) == read_u32(packet + 28) - 66000);
    decoy_size = make_decoy(packet, size, (Decoy){DECOY_TTL, 3}, decoy);
    CHECK(decoy[8] == 3 && memcmp(decoy + 24, packet + 24, 8) == 0);
    CHECK(!make_decoy(packet, size, (Decoy){DECOY_OFF, 0}, decoy));
    const size_t size6 = to_ipv6(packet, size);
    decoy_size = make_decoy(packet, size6, (Decoy){DECOY_TTL, 4}, decoy);
    CHECK(decoy[7] == 4 && read_u16(decoy + 4) == decoy_size - 40);

    // Decoy TTL: one hop short of the server, from the SYN-ACK TTL.
    CHECK(ttl_short_of_server(58) == 5 && ttl_short_of_server(120) == 7);
    CHECK(ttl_short_of_server(250) == 4);
    CHECK(!ttl_short_of_server(64) && !ttl_short_of_server(63));

    // UDP decoys keep the addresses and ports, with a zeroed payload, and go
    // out once per flow.
    uint8_t datagram[20 + 8 + 74] = {0x45};
    write_u16(datagram + 2, sizeof datagram);
    datagram[9] = 17;
    write_u16(datagram + 22, 50007);
    write_u16(datagram + 24, 8 + 74);
    memset(datagram + 28, 0x77, 74);
    decoy_size = make_udp_decoy(datagram, sizeof datagram, decoy);
    CHECK(decoy_size == 20 + 8 + 64 && read_u16(decoy + 2) == decoy_size);
    CHECK(read_u16(decoy + 24) == 8 + 64 && read_u16(decoy + 22) == 50007 && !decoy[28]);
    CHECK(parse_packet(datagram, sizeof datagram, &info) && info.udp);
    CHECK(first_udp_packet(&info));
    CHECK(!first_udp_packet(&info));

    if (test_sites() || test_stats()) {
        return 1;
    }

    size = make_hello(packet, "discord.gg.example.org");
    CHECK(split_hello(packet, size, &split));
    CHECK(strcmp(split.hostname, "discord.gg.example.org") == 0);
    packet[HEADER_SIZE + 61] = '\n';
    CHECK(!split_hello(packet, size, &split));
    size = make_hello(packet, "discord.com");

    // Public addresses.
    const uint8_t public4[4] = {162, 159, 128, 233};
    const uint8_t private4[4] = {192, 168, 1, 1};
    const uint8_t shared4[4] = {100, 100, 0, 1};
    const uint8_t multicast4[4] = {239, 255, 255, 250};
    const uint8_t edge4[4] = {172, 32, 0, 1};
    CHECK(is_public_address(false, public4) && is_public_address(false, edge4));
    CHECK(!is_public_address(false, private4) && !is_public_address(false, shared4));
    CHECK(!is_public_address(false, multicast4));
    uint8_t address6[16] = {0x26, 0x06, 0x47, 0x00};
    CHECK(is_public_address(true, address6));
    address6[0] = 0xfe, address6[1] = 0x80;
    CHECK(!is_public_address(true, address6));
    address6[0] = 0xff;
    CHECK(!is_public_address(true, address6));

    if (test_dns()) {
        return 1;
    }
    packet[6] = 0x20; // More fragments follow.
    CHECK(!split_hello(packet, size, &split));
    packet[6] = 0x40;
    write_u16(packet + HEADER_SIZE + 59, 1000);
    CHECK(!split_hello(packet, size, &split));
    return 0;
}
