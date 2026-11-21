#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "console.h"
#include "divert.h"
#include "dns_fix.h"
#include "filter.h"
#include "flows.h"
#include "hostname.h"
#include "owner.h"
#include "packet.h"
#include "replies.h"

enum { UDP_DECOYS = 6 };

typedef struct {
    bool all_hosts;  // Split every TLS hostname, not only Discord domains.
    bool block_quic; // Drop outbound UDP 443 so browsers fall back to TCP.
    bool udp_decoys; // Send junk datagrams before Discord voice and STUN.
    Decoy decoy;     // Fake ClientHello sent before each real one.
} Options;

static HANDLE divert;
static SRWLOCK divert_lock = SRWLOCK_INIT;
static volatile LONG draining;
static PacketSplit split;
static unsigned long long split_count;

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

static void log_handshake(const Owner *owner, const char *hostname, const char *action)
{
    // IPv6 addresses go in brackets so the port stays readable.
    printf("%s (PID %" PRIu32 ") -> %s%s%s:443%s%s [%s]\n",
           owner->exe[0] ? owner->exe : "unknown process", owner->pid,
           owner->ipv6 ? "[" : "", owner->destination[0] ? owner->destination : "unknown",
           owner->ipv6 ? "]" : "", hostname[0] ? " " : "", hostname, action);
    fflush(stdout);
}

// Discord sites live on Cloudflare. Another address usually means the DNS
// answer was faked to point at a block page, which no split can get past.
static void check_dns(const PacketInfo *info, const char *hostname)
{
    static uint32_t warned[4];
    static bool warned_ipv6;
    if (!hostname[0] || !expects_cloudflare(hostname) ||
        is_cloudflare_address(info->ipv6, info->destination) ||
        (warned_ipv6 == info->ipv6 && memcmp(warned, info->destination, sizeof warned) == 0)) {
        return;
    }
    memcpy(warned, info->destination, sizeof warned);
    warned_ipv6 = info->ipv6;
    char destination[46];
    format_address(info->ipv6, info->destination, destination);
    printf("Warning: %s resolved to %s, which is not a Discord (Cloudflare) address.\n"
           "  Your DNS is probably sending it to a block page. Turn on secure DNS\n"
           "  (DNS over HTTPS) in your browser or Windows, then run ipconfig /flushdns.\n",
           hostname, destination);
    fflush(stdout);
}

// Decoys only confuse the censor, so a failed send changes nothing.
static void send_decoy(const uint8_t *packet, size_t size, const WINDIVERT_ADDRESS *address,
                       Decoy decoy)
{
    uint8_t fake[1024];
    const size_t fake_size = make_decoy(packet, size, decoy, fake);
    if (fake_size) {
        send_packet(divert, fake, fake_size, address, decoy.mode == DECOY_BADSUM);
    }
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
    printf("UDP call setup -> %s%s%s:%u [%s]\n", info->ipv6 ? "[" : "", destination,
           info->ipv6 ? "]" : "", WinDivertHelperNtohs(info->destination_port),
           fake_size ? "decoys sent" : "forwarded unchanged");
    fflush(stdout);
}

// Forwards one HTTPS packet, splitting or preceding it with a decoy when it
// carries a ClientHello. Returns false when the packet could not be sent.
static bool forward_https(uint8_t *packet, size_t size, const PacketInfo *info,
                          const WINDIVERT_ADDRESS *address, Options options)
{
    Owner owner = {0};
    const char *hostname = "";
    bool use_split = false;
    bool decoy = false;
    bool log = false;

    HelloContinuation next;
    size_t offset;
    size_t length;
    if (continue_hello(packet, size, info, &split, &next)) {
        owner = next.owner;
        use_split = next.split;
        log = next.found;
        hostname = next.found ? split.hostname : "";
    } else {
        const HelloStatus status = find_hello_name(info->payload, info->payload_size,
                                                   &offset, &length);
        if (status != HELLO_INVALID && https_payload_offset(packet, size)) {
            owner = find_owner(info);
            const bool wanted = options.all_hosts || owner.discord;
            if (status == HELLO_INCOMPLETE) {
                track_hello(info, &owner, wanted);
                decoy = wanted;
            } else {
                use_split = split_hello(packet, size, wanted, &split);
                decoy = use_split;
                log = use_split || owner.discord;
                hostname = use_split ? split.hostname : "";
            }
        }
    }

    if (log) {
        watch_reply(info);
    }
    if (decoy) {
        send_decoy(packet, size, address, options.decoy);
    }
    const bool sent_split =
        use_split && send_packet(divert, split.first, split.first_size, address, false) &&
        send_packet(divert, split.second, split.second_size, address, false);
    if (sent_split) {
        ++split_count;
    }
    // Also recover with the original if either split send fails. TCP
    // tolerates the duplicate prefix if the first segment was sent.
    if (!sent_split && !send_packet(divert, packet, size, address, false)) {
        return false;
    }
    if (log) {
        log_handshake(&owner, hostname, sent_split ? "split" : "forwarded unchanged");
        check_dns(info, hostname);
    }
    return true;
}

static void describe_options(Options options)
{
    static const char *const decoys[] = {"no decoys", "bad-sequence decoys",
                                         "bad-checksum decoys", "low-TTL decoys"};
    printf("Splitting TLS handshakes for %s, with %s",
           options.all_hosts ? "every hostname" : "Discord hostnames and Discord.exe",
           decoys[options.decoy.mode]);
    if (options.udp_decoys) {
        printf(", UDP call decoys");
    }
    if (options.block_quic) {
        printf(", QUIC blocked");
    }
    puts(". Press Ctrl+C to stop.");
    fflush(stdout);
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
    const char *filter = !options.udp_decoys ? https_filter
                         : options.all_hosts ? all_voice_filter
                                             : discord_voice_filter;
    divert = open_divert(filter, 0, "outbound capture");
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
            if (first_udp_packet(&info)) {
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

static bool parse_decoy(const char *mode, Decoy *decoy)
{
    if (strcmp(mode, "off") == 0) {
        *decoy = (Decoy){DECOY_OFF, 0};
    } else if (strcmp(mode, "badseq") == 0) {
        *decoy = (Decoy){DECOY_BADSEQ, 0};
    } else if (strcmp(mode, "badsum") == 0) {
        *decoy = (Decoy){DECOY_BADSUM, 0};
    } else if (strncmp(mode, "ttl=", 4) == 0) {
        char *end;
        const unsigned long ttl = strtoul(mode + 4, &end, 10);
        if (*end || ttl < 1 || ttl > 64) {
            return false;
        }
        *decoy = (Decoy){DECOY_TTL, (uint8_t)ttl};
    } else {
        return false;
    }
    return true;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--restore-dns") == 0) {
        return restore_dns() ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        puts("Usage: nopeDPI [run] [--discord-only] [--decoy=MODE] [--no-udp-decoys]\n"
             "               [--allow-quic]\n"
             "       nopeDPI --restore-dns\n"
             "       nopeDPI --help\n"
             "  --restore-dns    undo the DNS switch nopeDPI offers when discord.com\n"
             "                   resolves to a block page\n"
             "  --discord-only   split only Discord hostnames and Discord.exe traffic\n"
             "  --decoy=MODE     fake ClientHello before the real one: badseq (default),\n"
             "                   badsum, ttl=N (expires after N hops), or off\n"
             "  --no-udp-decoys  do not send junk before Discord voice and WebRTC calls\n"
             "  --allow-quic     keep QUIC (HTTP/3 over UDP 443) instead of blocking it");
        return 0;
    }
    Options options = {true, true, true, {DECOY_BADSEQ, 0}};
    for (int i = 1; i < argc; ++i) {
        if (i == 1 && strcmp(argv[i], "run") == 0) {
            continue;
        }
        if (strcmp(argv[i], "--discord-only") == 0) {
            options.all_hosts = false;
        } else if (strcmp(argv[i], "--allow-quic") == 0) {
            options.block_quic = false;
        } else if (strcmp(argv[i], "--no-udp-decoys") == 0) {
            options.udp_decoys = false;
        } else if (strncmp(argv[i], "--decoy=", 8) != 0 ||
                   !parse_decoy(argv[i] + 8, &options.decoy)) {
            fputs("Use nopeDPI --help for usage.\n", stderr);
            return 2;
        }
    }
    offer_dns_fix();
    const int result = run(options);
    if (argc == 1) {
        pause_if_own_console();
    }
    return result;
}
