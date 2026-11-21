#include "dns_fix.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <windns.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "divert.h"
#include "doh.h"
#include "sites.h"

typedef struct {
    bool ipv6;
    PWSTR servers; // Comma-separated, as SetInterfaceDnsSettings expects.
} DnsFamily;

static const DnsFamily quad9[] = {
    {false, L"9.9.9.9,149.112.112.112"},
    {true, L"2620:fe::fe,2620:fe::9"},
};

enum { MAX_ADDRESSES = 16, MAX_CHECKS = 16 };

typedef struct {
    char hostname[254];
    size_t system_count;
    size_t doh_count;
    IpAddress system[MAX_ADDRESSES]; // From the DNS servers Windows uses.
    IpAddress doh[MAX_ADDRESSES];    // From Quad9 over HTTPS.
} DnsCheck;

static size_t system_resolve(const char *hostname, IpAddress *addresses, size_t capacity)
{
    static const WORD types[] = {DNS_TYPE_A, DNS_TYPE_AAAA};
    size_t found = 0;
    for (size_t t = 0; t < sizeof types / sizeof types[0]; ++t) {
        PDNS_RECORD records = NULL;
        if (DnsQuery_A(hostname, types[t], DNS_QUERY_BYPASS_CACHE, NULL, &records, NULL) !=
            ERROR_SUCCESS) {
            continue;
        }
        for (PDNS_RECORD record = records; record && found < capacity;
             record = record->pNext) {
            if (record->wType == DNS_TYPE_A && types[t] == DNS_TYPE_A) {
                addresses[found++] = (IpAddress){false, {record->Data.A.IpAddress}};
            } else if (record->wType == DNS_TYPE_AAAA && types[t] == DNS_TYPE_AAAA) {
                addresses[found] = (IpAddress){true, {0}};
                memcpy(addresses[found++].address, &record->Data.AAAA.Ip6Address, 16);
            }
        }
        DnsRecordListFree(records, DnsFreeRecordList);
    }
    return found;
}

static bool same_network(const IpAddress *a, const IpAddress *b, size_t prefix)
{
    return a->ipv6 == b->ipv6 && memcmp(a->address, b->address, prefix) == 0;
}

// Windows DNS looks faked when encrypted DNS answers and Windows gives no
// answer or only addresses outside every network that encrypted DNS names.
// Content networks answer differently by resolver, but within the same
// networks. Only sites known to be blocked are checked, and nothing changes
// without asking.
static bool looks_fake(const DnsCheck *check)
{
    if (!check->doh_count) {
        return false;
    }
    for (size_t i = 0; i < check->system_count; ++i) {
        for (size_t j = 0; j < check->doh_count; ++j) {
            const IpAddress *answer = &check->system[i];
            if (same_network(answer, &check->doh[j], answer->ipv6 ? 4 : 2)) {
                return false;
            }
        }
    }
    return true;
}

static DWORD WINAPI run_check(void *context)
{
    DnsCheck *check = context;
    check->system_count = system_resolve(check->hostname, check->system, MAX_ADDRESSES);
    check->doh_count = doh_resolve(check->hostname, check->doh, MAX_ADDRESSES);
    return 0;
}

static void describe_answers(const IpAddress *addresses, size_t count)
{
    if (!count) {
        fputs("nothing", stdout);
    }
    for (size_t i = 0; i < count && i < 3; ++i) {
        char text[46];
        format_address(addresses[i].ipv6, addresses[i].address, text);
        printf("%s%s", i ? ", " : "", text);
    }
}

static void describe_check(const DnsCheck *check)
{
    printf("  %s: Windows DNS answers ", check->hostname);
    describe_answers(check->system, check->system_count);
    fputs(", encrypted DNS answers ", stdout);
    describe_answers(check->doh, check->doh_count);
    puts(".");
}

// Checks the known sites in parallel. Returns how many look faked; those
// come first in checks.
static size_t find_fake_answers(DnsCheck *checks, size_t capacity)
{
    char names[MAX_CHECKS][254];
    const size_t count = list_sites(names, capacity < MAX_CHECKS ? capacity : MAX_CHECKS);
    HANDLE threads[MAX_CHECKS];
    size_t started = 0;
    for (size_t i = 0; i < count; ++i) {
        checks[started] = (DnsCheck){0};
        strcpy(checks[started].hostname, names[i]);
        threads[started] = CreateThread(NULL, 0, run_check, &checks[started], 0, NULL);
        if (threads[started]) {
            ++started;
        }
    }
    if (started) {
        WaitForMultipleObjects((DWORD)started, threads, TRUE, INFINITE);
    }
    size_t fake = 0;
    for (size_t i = 0; i < started; ++i) {
        CloseHandle(threads[i]);
        if (looks_fake(&checks[i])) {
            const DnsCheck swap = checks[fake];
            checks[fake++] = checks[i];
            checks[i] = swap;
        }
    }
    return fake;
}

typedef bool (*AdapterAction)(const IP_ADAPTER_ADDRESSES *adapter, GUID guid);

// Calls the action for every adapter that is up and has a default gateway,
// which are the ones that carry internet traffic.
static bool for_each_connected_adapter(AdapterAction action)
{
    ULONG size = 16 * 1024;
    IP_ADAPTER_ADDRESSES *adapters = NULL;
    ULONG error;
    do {
        free(adapters);
        adapters = malloc(size);
        if (!adapters) {
            return false;
        }
        error = GetAdaptersAddresses(AF_UNSPEC,
                                     GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST |
                                         GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                     NULL, adapters, &size);
    } while (error == ERROR_BUFFER_OVERFLOW);

    bool ok = error == NO_ERROR;
    bool found = false;
    for (IP_ADAPTER_ADDRESSES *adapter = ok ? adapters : NULL; adapter;
         adapter = adapter->Next) {
        GUID guid;
        if (adapter->OperStatus != IfOperStatusUp || !adapter->FirstGatewayAddress ||
            adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK || adapter->IfType == IF_TYPE_TUNNEL ||
            ConvertInterfaceLuidToGuid(&adapter->Luid, &guid) != NO_ERROR) {
            continue;
        }
        found = true;
        ok = action(adapter, guid) && ok;
    }
    free(adapters);
    if (!found) {
        fputs("No connected network adapter found.\n", stderr);
    }
    return ok && found;
}

static void flush_dns_cache(void)
{
    // Exported by dnsapi.dll but not declared in the SDK.
    HMODULE dnsapi = GetModuleHandleW(L"dnsapi.dll");
    BOOL(WINAPI * flush)(void) =
        dnsapi ? (BOOL(WINAPI *)(void))(void (*)(void))GetProcAddress(dnsapi,
                                                                       "DnsFlushResolverCache")
               : NULL;
    if (flush) {
        flush();
    }
}

static bool set_servers(GUID guid, const DnsFamily *family, bool encrypt)
{
    const ULONG64 ipv6 = family->ipv6 ? DNS_SETTING_IPV6 : 0;
    DNS_DOH_SERVER_SETTINGS doh = {NULL, DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO};
    DNS_SERVER_PROPERTY properties[2] = {
        {DNS_SERVER_PROPERTY_VERSION1, 0, DnsServerDohProperty, {.DohSettings = &doh}},
        {DNS_SERVER_PROPERTY_VERSION1, 1, DnsServerDohProperty, {.DohSettings = &doh}},
    };
    DNS_INTERFACE_SETTINGS3 settings = {
        .Version = DNS_INTERFACE_SETTINGS_VERSION3,
        .Flags = DNS_SETTING_NAMESERVER | ipv6,
        .NameServer = family->servers,
    };
    if (encrypt) {
        settings.Flags |= DNS_SETTING_DOH;
        settings.cServerProperties = 2;
        settings.ServerProperties = properties;
        if (SetInterfaceDnsSettings(guid, (const DNS_INTERFACE_SETTINGS *)&settings) ==
            NO_ERROR) {
            return true;
        }
    }
    // Plain servers, for older Windows builds or to reset to the network's.
    const DNS_INTERFACE_SETTINGS plain = {
        .Version = DNS_INTERFACE_SETTINGS_VERSION1,
        .Flags = DNS_SETTING_NAMESERVER | ipv6,
        .NameServer = family->servers,
    };
    return SetInterfaceDnsSettings(guid, &plain) == NO_ERROR;
}

static bool use_quad9(const IP_ADAPTER_ADDRESSES *adapter, GUID guid)
{
    bool ok = true;
    for (size_t i = 0; i < sizeof quad9 / sizeof quad9[0]; ++i) {
        ok = set_servers(guid, &quad9[i], true) && ok;
    }
    printf("  %ls: %s\n", adapter->FriendlyName,
           ok ? "now uses Quad9 DNS" : "could not be changed");
    return ok;
}

static bool use_network_dns(const IP_ADAPTER_ADDRESSES *adapter, GUID guid)
{
    bool ok = true;
    for (size_t i = 0; i < 2; ++i) {
        const DnsFamily automatic = {i == 1, L""};
        ok = set_servers(guid, &automatic, false) && ok;
    }
    printf("  %ls: %s\n", adapter->FriendlyName,
           ok ? "uses the network's DNS again" : "could not be changed");
    return ok;
}

static bool interactive_console(void)
{
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode);
}

void offer_dns_fix(void)
{
    DnsCheck checks[MAX_CHECKS];
    const size_t fake = find_fake_answers(checks, MAX_CHECKS);
    if (!fake) {
        return;
    }
    puts("Your DNS answers these sites differently from encrypted DNS. The answers\n"
         "probably lead to a block page that no split can get past:");
    for (size_t i = 0; i < fake; ++i) {
        describe_check(&checks[i]);
    }
    if (!interactive_console()) {
        puts("Run nopeDPI --fix-dns, or turn on secure DNS (DNS over HTTPS).");
        return;
    }
    fputs("Switch your network adapters to Quad9 DNS (9.9.9.9) with DNS over\n"
          "HTTPS? Run nopeDPI --restore-dns to undo. [y/N] ",
          stdout);
    fflush(stdout);
    char answer[16];
    if (!fgets(answer, sizeof answer, stdin) || (answer[0] != 'y' && answer[0] != 'Y')) {
        puts("DNS left unchanged.");
        return;
    }
    if (fix_dns()) {
        run_check(&checks[0]);
        if (looks_fake(&checks[0])) {
            printf("%s still resolves differently. Check your router or VPN settings.\n",
                   checks[0].hostname);
        } else {
            puts("DNS now answers correctly. Restart your browser and apps.");
        }
    }
    fflush(stdout);
}

bool fix_dns(void)
{
    const bool ok = for_each_connected_adapter(use_quad9);
    flush_dns_cache();
    return ok;
}

bool restore_dns(void)
{
    const bool ok = for_each_connected_adapter(use_network_dns);
    flush_dns_cache();
    return ok;
}

static DWORD WINAPI report_site_dns(void *context)
{
    DnsCheck *check = context;
    run_check(check);
    if (looks_fake(check)) {
        printf("%s: Windows DNS answers ", check->hostname);
        describe_answers(check->system, check->system_count);
        fputs(", but encrypted DNS answers ", stdout);
        describe_answers(check->doh, check->doh_count);
        puts(".\n  DNS probably sends it to a block page. Run nopeDPI --fix-dns to\n"
             "  switch to Quad9 DNS over HTTPS.");
    } else if (check->doh_count) {
        printf("%s: DNS answers match encrypted DNS, so the network may block the\n"
               "  server's address itself.\n",
               check->hostname);
    }
    fflush(stdout);
    free(check);
    return 0;
}

void check_site_dns(const char *hostname)
{
    DnsCheck *check = calloc(1, sizeof *check);
    if (!check) {
        return;
    }
    strcpy(check->hostname, hostname);
    HANDLE thread = CreateThread(NULL, 0, report_site_dns, check, 0, NULL);
    if (thread) {
        CloseHandle(thread);
    } else {
        free(check);
    }
}
