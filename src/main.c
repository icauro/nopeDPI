#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "console.h"
#include "divert.h"
#include "dns_fix.h"
#include "filter.h"
#include "flows.h"
#include "hostname.h"
#include "owner.h"
#include "packet.h"
#include "records.h"
#include "replies.h"
#include "sites.h"

enum { UDP_DECOYS = 6 };

typedef struct {
    bool block_quic;   // Drop outbound UDP 443 so browsers fall back to TCP.
    bool udp_decoys;   // Send junk datagrams before UDP sessions such as calls.
    uint8_t fixed_ttl; // Decoy TTL for every server, or 0 to use the hop count.
    bool fixed;        // Use one method for every site.
    Method method;
} Options;

// A ClientHello whose hostname is in split.hostname.
typedef struct {
    uint8_t *first; // Starts the ClientHello; decoys copy its headers.
    size_t first_size;
    const WINDIVERT_ADDRESS *first_address;
    bool send_first; // first is held back and goes out before the packet.
    bool split;      // The packet is cut in split.
    const Owner *owner;
} Hello;

static HANDLE divert;
static SRWLOCK divert_lock = SRWLOCK_INIT;
static volatile LONG draining;
static PacketSplit split;
static PacketSplit shifted; // Packets of two-record connections.
static unsigned long long split_count;
static size_t known_sites;

static BOOL WINAPI stop_capture(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) {
        return FALSE;
    }
    AcquireSRWLockShared(&divert_lock);
    BOOL stopped = FALSE;
    if (divert != INVALID_HANDLE_VALUE) {
        stopped = WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_RECV);
        if (stopped) {
            InterlockedExchange(&draining, 1);
        }
    }
    ReleaseSRWLockShared(&divert_lock);
    return stopped;
}

static void log_handshake(const Owner *owner, const char *hostname, Method method,
                          const char *action)
{
    // IPv6 addresses go in brackets so the port stays readable.
    printf("%s (PID %" PRIu32 ") -> %s%s%s:443 %s [%s: %s]\n",
           owner->exe[0] ? owner->exe : "unknown process", owner->pid,
           owner->ipv6 ? "[" : "", owner->destination[0] ? owner->destination : "unknown",
           owner->ipv6 ? "]" : "", hostname, method_name(method), action);
    fflush(stdout);
}

// Decoys only confuse the censor, so a failed send changes nothing.
static void send_decoy(const Hello *hello, Decoy decoy)
{
    uint8_t fake[1024];
    const size_t fake_size = make_decoy(hello->first, hello->first_size, decoy, fake);
    if (fake_size) {
        send_packet(divert, fake, fake_size, hello->first_address, decoy.mode == DECOY_BADSUM);
    }
}

// Sends the decoys the method calls for and describes them in note.
static void send_decoys(const Hello *hello, const PacketInfo *info, Method method,
                        Options options, char *note, size_t note_size)
{
    note[0] = '\0';
    if (method == METHOD_SPLIT || method == METHOD_RECORD) {
        return;
    }
    const uint8_t ttl = options.fixed_ttl ? options.fixed_ttl : decoy_ttl(info);
    if (ttl) {
        send_decoy(hello, (Decoy){DECOY_TTL, ttl});
    }
    if (method == METHOD_TTL && ttl) {
        snprintf(note, note_size, ", TTL %u decoy", ttl);
        return;
    }
    // Without a hop count, a bad checksum keeps the decoy from the server.
    send_decoy(hello, (Decoy){DECOY_BADSUM, 0});
    if (method == METHOD_TTL) {
        snprintf(note, note_size, ", bad-checksum decoy (hop count unknown)");
        return;
    }
    send_decoy(hello, (Decoy){DECOY_BADSEQ, 0});
    if (ttl) {
        snprintf(note, note_size, ", TTL %u, bad-checksum and bad-sequence decoys", ttl);
    } else {
        snprintf(note, note_size, ", bad-checksum and bad-sequence decoys");
    }
}

// Sends a packet of a two-record connection. Returns false when it could
// not be sent.
static bool send_shifted(uint8_t *packet, size_t size, const WINDIVERT_ADDRESS *address,
                         const RecordSplit *record)
{
    const size_t count = shift_outbound(packet, size, record, &shifted);
    if (!count) {
        return send_packet(divert, packet, size, address, false);
    }
    return send_packet(divert, shifted.first, shifted.first_size, address, false) &&
           (count == 1 ||
            send_packet(divert, shifted.second, shifted.second_size, address, false));
}

// Sends a ClientHello as two TLS records cut where split cut its packet,
// and keeps rewriting the connection. Returns false when that is not
// possible and nothing was sent.
static bool send_records(uint8_t *packet, size_t size, const PacketInfo *info,
                         const WINDIVERT_ADDRESS *address, const Hello *hello, bool *sent)
{
    // The first record's length is in the packet that starts the
    // ClientHello, which must not have gone out yet.
    PacketInfo first;
    PacketInfo second;
    RecordSplit record;
    if (!hello->split || (!hello->send_first && hello->first != packet) ||
        !parse_packet(hello->first, hello->first_size, &first) ||
        first.payload_size < RECORD_HEADER_SIZE ||
        !parse_packet(split.second, split.second_size, &second) ||
        !plan_record_split(first.sequence, first.payload, second.sequence, &record) ||
        !start_record_flow(info, &record)) {
        return false;
    }
    *sent = (!hello->send_first ||
             send_shifted(hello->first, hello->first_size, hello->first_address, &record)) &&
            send_shifted(packet, size, address, &record);
    return true;
}

// Sends a ClientHello the way its site needs and watches for the answer.
// Returns false when the packet could not be sent.
static bool send_hello(uint8_t *packet, size_t size, const PacketInfo *info,
                       const WINDIVERT_ADDRESS *address, const Hello *hello, Options options)
{
    const Method method = site_method(split.hostname);
    bool sent_records;
    if (method == METHOD_RECORD &&
        send_records(packet, size, info, address, hello, &sent_records)) {
        if (!sent_records) {
            return false;
        }
        ++split_count;
        watch_handshake(info, split.hostname, method);
        log_handshake(hello->owner, split.hostname, method, "two TLS records");
        return true;
    }
    char decoys[96];
    send_decoys(hello, info, method, options, decoys, sizeof decoys);
    if (hello->send_first &&
        !send_packet(divert, hello->first, hello->first_size, hello->first_address, false)) {
        return false;
    }
    // Disorder sends the second half first, which the server reassembles.
    const bool reverse = method == METHOD_DISORDER;
    uint8_t *const halves[2] = {reverse ? split.second : split.first,
                                reverse ? split.first : split.second};
    const size_t sizes[2] = {reverse ? split.second_size : split.first_size,
                             reverse ? split.first_size : split.second_size};
    const bool sent_split = hello->split &&
                            send_packet(divert, halves[0], sizes[0], address, false) &&
                            send_packet(divert, halves[1], sizes[1], address, false);
    // Also recover with the original if either split send fails. TCP
    // tolerates the duplicate bytes.
    if (!sent_split && !send_packet(divert, packet, size, address, false)) {
        return false;
    }
    if (sent_split) {
        ++split_count;
    }
    watch_handshake(info, split.hostname, method);
    char action[128];
    snprintf(action, sizeof action, "%s%s%s",
             !sent_split ? "not split" : reverse ? "split, second half first" : "split",
             decoys, method == METHOD_RECORD ? ", two records not possible here" : "");
    log_handshake(hello->owner, split.hostname, method, action);
    return true;
}

static void send_udp_decoys(const uint8_t *packet, size_t size, const PacketInfo *info,
                            const WINDIVERT_ADDRESS *address)
{
    uint8_t fake[256];
    const size_t fake_size = make_udp_decoy(packet, size, fake);
    for (unsigned i = 0; fake_size && i < UDP_DECOYS; ++i) {
        send_packet(divert, fake, fake_size, address, false);
    }
    char destination[46];
    format_address(info->ipv6, info->destination, destination);
    printf("UDP session -> %s%s%s:%u [%s]\n", info->ipv6 ? "[" : "", destination,
           info->ipv6 ? "]" : "", WinDivertHelperNtohs(info->destination_port),
           fake_size ? "decoys sent" : "forwarded unchanged");
    fflush(stdout);
}

// Forwards one HTTPS packet. A ClientHello goes out split, with decoys when
// its site needs them. Returns false when the packet could not be sent.
static bool forward_https(uint8_t *packet, size_t size, const PacketInfo *info,
                          const WINDIVERT_ADDRESS *address, Options options)
{
    RecordSplit record;
    if (find_record_flow(info, &record)) {
        return send_shifted(packet, size, address, &record);
    }
    HelloContinuation next;
    if (continue_hello(packet, size, info, &split, &next)) {
        if (next.found) {
            const Hello hello = {next.first,      next.first_size, next.first_address,
                                 next.send_first, next.split,      &next.owner};
            return send_hello(packet, size, info, address, &hello, options);
        }
        if (next.send_first &&
            !send_packet(divert, next.first, next.first_size, next.first_address, false)) {
            return false;
        }
        return send_packet(divert, packet, size, address, false);
    }

    size_t offset;
    size_t length;
    const HelloStatus status =
        find_hello_name(info->payload, info->payload_size, &offset, &length);
    if (status == HELLO_INVALID || !https_payload_offset(packet, size)) {
        return send_packet(divert, packet, size, address, false);
    }
    // New handshakes are a good moment to judge the ones still unanswered.
    report_timeouts();
    const Owner owner = find_owner(info);
    if (status == HELLO_INCOMPLETE) {
        return track_hello(packet, size, info, &owner, address) ||
               send_packet(divert, packet, size, address, false);
    }
    if (!split_hello(packet, size, &split)) {
        return send_packet(divert, packet, size, address, false);
    }
    const Hello hello = {packet, size, address, false, true, &owner};
    return send_hello(packet, size, info, address, &hello, options);
}

static void describe_options(Options options)
{
    if (options.fixed) {
        printf("Using %s for every site", method_name(options.method));
    } else {
        printf("Splitting every TLS handshake and moving blocked sites to stronger\n"
               "methods (%zu sites known)",
               known_sites);
    }
    if (options.fixed_ttl) {
        printf(", decoy TTL %u", options.fixed_ttl);
    }
    if (options.udp_decoys) {
        printf(", UDP session decoys");
    }
    if (options.block_quic) {
        printf(", QUIC blocked");
    }
    puts(". Press Ctrl+C to stop.");
    fflush(stdout);
}

// Loads presets.txt and learned.txt from the program's folder.
static size_t load_site_lists(void)
{
    wchar_t presets[MAX_PATH];
    const DWORD length = GetModuleFileNameW(NULL, presets, MAX_PATH);
    wchar_t *slash = length && length < MAX_PATH - 16 ? wcsrchr(presets, L'\\') : NULL;
    if (!slash) {
        return 0;
    }
    slash[1] = L'\0';
    wchar_t learned[MAX_PATH];
    wcscpy(learned, presets);
    wcscat(presets, L"presets.txt");
    wcscat(learned, L"learned.txt");
    return load_sites(presets, learned);
}

static int capture_packets(Options options)
{
    HANDLE quic = INVALID_HANDLE_VALUE;
    if (options.block_quic) {
        quic = open_divert(quic_filter, WINDIVERT_FLAG_DROP, "QUIC blocking");
        if (quic == INVALID_HANDLE_VALUE) {
            return 1;
        }
    }
    if (start_reply_capture()) {
        if (quic != INVALID_HANDLE_VALUE) {
            WinDivertClose(quic);
        }
        return 1;
    }
    divert = open_divert(options.udp_decoys ? session_filter : https_filter, 0,
                         "outbound capture");
    if (divert == INVALID_HANDLE_VALUE || !SetConsoleCtrlHandler(stop_capture, TRUE)) {
        if (divert != INVALID_HANDLE_VALUE) {
            fprintf(stderr, "Cannot install Ctrl+C handler (Windows error %lu).\n",
                    GetLastError());
            WinDivertClose(divert);
        }
        stop_reply_capture();
        if (quic != INVALID_HANDLE_VALUE) {
            WinDivertClose(quic);
        }
        return 1;
    }

    describe_options(options);
    if (options.fixed) {
        fix_method(options.method);
    }
    static uint8_t packet[PACKET_MAX];
    int result = 0;
    for (;;) {
        WINDIVERT_ADDRESS address;
        UINT size;
        if (!WinDivertRecv(divert, packet, sizeof packet, &size, &address)) {
            const DWORD error = GetLastError();
            if (error != ERROR_NO_DATA) {
                fprintf(stderr, "WinDivertRecv failed (Windows error %lu).\n", error);
                result = 1;
            }
            break;
        }

        PacketInfo info;
        bool sent;
        if (InterlockedCompareExchange(&draining, 0, 0) || !parse_packet(packet, size, &info)) {
            sent = send_packet(divert, packet, size, &address, false);
        } else if (info.udp) {
            // Local network peers are past any censor.
            if (is_public_address(info.ipv6, info.destination) && first_udp_packet(&info)) {
                send_udp_decoys(packet, size, &info, &address);
            }
            sent = send_packet(divert, packet, size, &address, false);
        } else {
            sent = forward_https(packet, size, &info, &address, options);
        }
        if (!sent) {
            fprintf(stderr, "Forwarding a packet failed (Windows error %lu).\n", GetLastError());
            result = 1;
            InterlockedExchange(&draining, 1);
            if (!WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_RECV)) {
                break;
            }
        }
    }

    SetConsoleCtrlHandler(stop_capture, FALSE);
    stop_record_flows();
    AcquireSRWLockExclusive(&divert_lock);
    WinDivertClose(divert);
    divert = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&divert_lock);
    printf("TLS handshakes split: %llu\n", split_count);
    if (stop_reply_capture()) {
        result = 1;
    }
    if (quic != INVALID_HANDLE_VALUE) {
        WinDivertClose(quic);
    }
    return result;
}

static int run(Options options)
{
    HANDLE instance = CreateMutexW(NULL, FALSE, L"Local\\nopeDPI.PacketCapture");
    const DWORD error = GetLastError();
    if (!instance) {
        fprintf(stderr, "Checking for another nopeDPI instance failed (Windows error %lu).\n",
                error);
        return 1;
    }
    if (error == ERROR_ALREADY_EXISTS) {
        CloseHandle(instance);
        fputs("nopeDPI is already running in this Windows session.\n", stderr);
        return 1;
    }

    const int result = capture_packets(options);
    CloseHandle(instance);
    return result;
}

static bool parse_ttl(const char *text, uint8_t *ttl)
{
    char *end;
    const unsigned long value = strtoul(text, &end, 10);
    if (end == text || *end || value < 1 || value > 64) {
        return false;
    }
    *ttl = (uint8_t)value;
    return true;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--fix-dns") == 0) {
        return fix_dns() ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "--restore-dns") == 0) {
        return restore_dns() ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        puts("Usage: nopeDPI [run] [--method=NAME] [--ttl=N] [--no-udp-decoys]\n"
             "               [--allow-quic]\n"
             "       nopeDPI --fix-dns | --restore-dns\n"
             "       nopeDPI --help\n"
             "  --method=NAME    use one method for every site instead of learning:\n"
             "                   split, ttl, fake, disorder, or record\n"
             "  --ttl=N          send TTL decoys that expire after N hops instead of\n"
             "                   measuring the hop count to each server\n"
             "  --no-udp-decoys  do not send junk before voice and WebRTC calls\n"
             "  --allow-quic     keep QUIC (HTTP/3 over UDP 443) instead of blocking it\n"
             "  --fix-dns        switch connected adapters to Quad9 DNS over HTTPS,\n"
             "                   which nopeDPI offers when DNS answers look faked\n"
             "  --restore-dns    go back to the DNS servers the network assigns");
        return 0;
    }
    Options options = {.block_quic = true, .udp_decoys = true};
    for (int i = 1; i < argc; ++i) {
        if (i == 1 && strcmp(argv[i], "run") == 0) {
            continue;
        }
        if (strcmp(argv[i], "--allow-quic") == 0) {
            options.block_quic = false;
        } else if (strcmp(argv[i], "--no-udp-decoys") == 0) {
            options.udp_decoys = false;
        } else if (strncmp(argv[i], "--method=", 9) == 0 &&
                   parse_method(argv[i] + 9, &options.method)) {
            options.fixed = true;
        } else if (strncmp(argv[i], "--ttl=", 6) != 0 ||
                   !parse_ttl(argv[i] + 6, &options.fixed_ttl)) {
            fputs("Use nopeDPI --help for usage.\n", stderr);
            return 2;
        }
    }
    known_sites = load_site_lists();
    offer_dns_fix();
    const int result = run(options);
    if (argc == 1) {
        pause_if_own_console();
    }
    return result;
}
