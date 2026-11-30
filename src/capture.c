#include "capture.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "divert.h"
#include "filter.h"
#include "flows.h"
#include "hostname.h"
#include "log.h"
#include "owner.h"
#include "packet.h"
#include "records.h"
#include "replies.h"
#include "stats.h"

enum { UDP_DECOYS = 6 };

// A ClientHello whose hostname is in split.hostname.
typedef struct {
    uint8_t *first; // Starts the ClientHello; decoys copy its headers.
    size_t first_size;
    const WINDIVERT_ADDRESS *first_address;
    bool send_first; // first is held back and goes out before the packet.
    bool split;      // The packet is cut in split.
    const Owner *owner;
} Hello;

static HANDLE divert = INVALID_HANDLE_VALUE;
static SRWLOCK divert_lock = SRWLOCK_INIT;
static volatile LONG draining;
static volatile LONG stop_requested; // Also stops a capture that is still starting.
static PacketSplit split;
static PacketSplit shifted; // Packets of two-record connections.
static volatile LONG64 split_count;
static size_t known_sites;
// What the ClientHello being sent took on the wire so far.
static long long hello_bytes;
static long long hello_packets;

// Sends a packet that belongs to a ClientHello, counting it.
static bool send_counted(uint8_t *packet, size_t size, const WINDIVERT_ADDRESS *address,
                         bool bad_checksum)
{
    const bool sent = send_packet(divert, packet, size, address, bad_checksum);
    if (sent) {
        hello_bytes += (long long)size;
        ++hello_packets;
    }
    return sent;
}

bool stop_capture(void)
{
    AcquireSRWLockShared(&divert_lock);
    InterlockedExchange(&stop_requested, 1);
    bool stopped = false;
    if (divert != INVALID_HANDLE_VALUE) {
        stopped = WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_RECV);
        if (stopped) {
            InterlockedExchange(&draining, 1);
        }
    }
    ReleaseSRWLockShared(&divert_lock);
    return stopped;
}

unsigned long long split_handshakes(void)
{
    return (unsigned long long)InterlockedCompareExchange64(&split_count, 0, 0);
}

static void log_handshake(const Owner *owner, const char *hostname, Method method,
                          const char *action)
{
    // IPv6 addresses go in brackets so the port stays readable.
    log_message(LOG_INFO, "%s (PID %" PRIu32 ") -> %s%s%s:443 %s [%s: %s]",
                owner->exe[0] ? owner->exe : "unknown process", owner->pid,
                owner->ipv6 ? "[" : "", owner->destination[0] ? owner->destination : "unknown",
                owner->ipv6 ? "]" : "", hostname, method_name(method), action);
}

// Decoys only confuse the censor, so a failed send changes nothing.
static void send_decoy(const Hello *hello, Decoy decoy)
{
    uint8_t fake[1024];
    const size_t fake_size = make_decoy(hello->first, hello->first_size, decoy, fake);
    if (fake_size) {
        send_counted(fake, fake_size, hello->first_address, decoy.mode == DECOY_BADSUM);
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
        return send_counted(packet, size, address, false);
    }
    return send_counted(shifted.first, shifted.first_size, address, false) &&
           (count == 1 || send_counted(shifted.second, shifted.second_size, address, false));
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
    // The program's own packets: this one, and the held-back start.
    const long long own_bytes =
        (long long)size + (hello->send_first ? (long long)hello->first_size : 0);
    const long long own_packets = hello->send_first ? 2 : 1;
    hello_bytes = 0;
    hello_packets = 0;
    bool sent_records;
    if (method == METHOD_RECORD &&
        send_records(packet, size, info, address, hello, &sent_records)) {
        if (!sent_records) {
            return false;
        }
        InterlockedIncrement64(&split_count);
        count_handshake(split.hostname, method, hello_bytes - own_bytes,
                        hello_packets - own_packets);
        watch_handshake(info, split.hostname, method);
        log_handshake(hello->owner, split.hostname, method, "two TLS records");
        return true;
    }
    char decoys[96];
    send_decoys(hello, info, method, options, decoys, sizeof decoys);
    if (hello->send_first &&
        !send_counted(hello->first, hello->first_size, hello->first_address, false)) {
        return false;
    }
    // Disorder sends the second half first, which the server reassembles.
    const bool reverse = method == METHOD_DISORDER;
    uint8_t *const halves[2] = {reverse ? split.second : split.first,
                                reverse ? split.first : split.second};
    const size_t sizes[2] = {reverse ? split.second_size : split.first_size,
                             reverse ? split.first_size : split.second_size};
    const bool sent_split = hello->split &&
                            send_counted(halves[0], sizes[0], address, false) &&
                            send_counted(halves[1], sizes[1], address, false);
    // Also recover with the original if either split send fails. TCP
    // tolerates the duplicate bytes.
    if (!sent_split && !send_counted(packet, size, address, false)) {
        return false;
    }
    if (sent_split) {
        InterlockedIncrement64(&split_count);
    }
    count_handshake(split.hostname, method, hello_bytes - own_bytes,
                    hello_packets - own_packets);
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
    log_message(LOG_INFO, "UDP session -> %s%s%s:%u [%s]", info->ipv6 ? "[" : "", destination,
                info->ipv6 ? "]" : "", WinDivertHelperNtohs(info->destination_port),
                fake_size ? "decoys sent" : "forwarded unchanged");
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

// Logs each used method's counts since the program started.
static void log_method_stats(void)
{
    MethodStats stats[METHOD_COUNT];
    describe_methods(stats);
    for (int method = 0; method < METHOD_COUNT; ++method) {
        const MethodStats *counts = &stats[method];
        if (!counts->handshakes) {
            continue;
        }
        log_message(LOG_INFO,
                    "%s: %llu handshakes, %llu answered (typically in %u ms), %llu blocked, "
                    "%llu bytes in %llu packets sent beyond the programs' own",
                    method_name((Method)method), counts->handshakes, counts->answered,
                    counts->typical_ms, counts->blocked, counts->extra_bytes,
                    counts->extra_packets);
    }
}

static void describe_options(Options options, const char *stop_hint)
{
    char method[128];
    if (options.fixed) {
        snprintf(method, sizeof method, "Using %s for every site", method_name(options.method));
    } else {
        snprintf(method, sizeof method,
                 "Splitting every TLS handshake and moving blocked sites to stronger\n"
                 "methods (%zu sites known)",
                 known_sites);
    }
    char ttl[32] = "";
    if (options.fixed_ttl) {
        snprintf(ttl, sizeof ttl, ", decoy TTL %u", options.fixed_ttl);
    }
    log_message(LOG_INFO, "%s%s%s%s.%s%s", method, ttl,
                options.udp_decoys ? ", UDP session decoys" : "",
                options.block_quic ? ", QUIC blocked" : "", stop_hint ? " " : "",
                stop_hint ? stop_hint : "");
}

size_t load_site_lists(void)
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
    known_sites = load_sites(presets, learned);
    return known_sites;
}

HANDLE claim_capture(void)
{
    HANDLE instance = CreateMutexW(NULL, FALSE, L"Local\\nopeDPI.PacketCapture");
    const DWORD error = GetLastError();
    if (!instance) {
        log_message(LOG_ERROR,
                    "Checking for another nopeDPI instance failed (Windows error %lu).", error);
        return NULL;
    }
    if (error == ERROR_ALREADY_EXISTS) {
        CloseHandle(instance);
        log_message(LOG_ERROR, "nopeDPI is already running in this Windows session.");
        return NULL;
    }
    return instance;
}

static int run_capture(Options options, const char *stop_hint)
{
    InterlockedExchange(&draining, 0);
    if (options.fixed) {
        fix_method(options.method);
    } else {
        learn_methods();
    }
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
    const HANDLE opened = open_divert(options.udp_decoys ? session_filter : https_filter, 0,
                                      "outbound capture");
    if (opened == INVALID_HANDLE_VALUE) {
        stop_reply_capture();
        if (quic != INVALID_HANDLE_VALUE) {
            WinDivertClose(quic);
        }
        return 1;
    }
    AcquireSRWLockExclusive(&divert_lock);
    divert = opened;
    if (InterlockedCompareExchange(&stop_requested, 0, 0) &&
        WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_RECV)) {
        InterlockedExchange(&draining, 1);
    }
    ReleaseSRWLockExclusive(&divert_lock);

    describe_options(options, stop_hint);
    static uint8_t packet[PACKET_MAX];
    int result = 0;
    for (;;) {
        WINDIVERT_ADDRESS address;
        UINT size;
        if (!WinDivertRecv(divert, packet, sizeof packet, &size, &address)) {
            const DWORD error = GetLastError();
            if (error != ERROR_NO_DATA) {
                log_message(LOG_ERROR, "WinDivertRecv failed (Windows error %lu).", error);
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
            log_message(LOG_ERROR, "Forwarding a packet failed (Windows error %lu).",
                        GetLastError());
            result = 1;
            InterlockedExchange(&draining, 1);
            if (!WinDivertShutdown(divert, WINDIVERT_SHUTDOWN_RECV)) {
                break;
            }
        }
    }

    stop_record_flows();
    AcquireSRWLockExclusive(&divert_lock);
    WinDivertClose(divert);
    divert = INVALID_HANDLE_VALUE;
    ReleaseSRWLockExclusive(&divert_lock);
    log_message(LOG_INFO, "TLS handshakes split: %llu", split_handshakes());
    if (stop_reply_capture()) {
        result = 1;
    }
    log_method_stats();
    if (quic != INVALID_HANDLE_VALUE) {
        WinDivertClose(quic);
    }
    return result;
}

int capture_packets(Options options, const char *stop_hint)
{
    const int result = run_capture(options, stop_hint);
    InterlockedExchange(&stop_requested, 0);
    return result;
}
