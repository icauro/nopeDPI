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
#include "log.h"
#include "sites.h"

typedef struct {
    bool ipv6;
    PWSTR servers; // Comma-separated, as SetInterfaceDnsSettings expects.
} DnsFamily;

typedef struct {
    const char *name;
    DnsFamily families[2]; // IPv4, then IPv6.
    const char *addresses[4];
} Provider;

// Windows knows the DNS over HTTPS address of each of these servers.
static const Provider providers[PROVIDER_COUNT] = {
    [PROVIDER_QUAD9] = {"Quad9",
                        {{false, L"9.9.9.9,149.112.112.112"}, {true, L"2620:fe::fe,2620:fe::9"}},
                        {"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"}},
    [PROVIDER_CLOUDFLARE] = {"Cloudflare",
                             {{false, L"1.1.1.1,1.0.0.1"},
                              {true, L"2606:4700:4700::1111,2606:4700:4700::1001"}},
                             {"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111",
                              "2606:4700:4700::1001"}},
};

enum { MAX_ADDRESSES = 16, MAX_CHECKS = 16 };

#define FIX_DNS_HINT                                                                       \
    "Switch to Quad9 or Cloudflare DNS over HTTPS with the DNS buttons in nopeDPI or "     \
    "with nopeDPI-console --fix-dns."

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

// Writes up to three addresses, or "nothing".
static void describe_answers(const IpAddress *addresses, size_t count, char text[160])
{
    strcpy(text, count ? "" : "nothing");
    for (size_t i = 0; i < count && i < 3; ++i) {
        char address[46];
        format_address(addresses[i].ipv6, addresses[i].address, address);
        if (i) {
            strcat(text, ", ");
        }
        strcat(text, address);
    }
}

static void describe_check(const DnsCheck *check, const char *joiner)
{
    char system[160];
    char doh[160];
    describe_answers(check->system, check->system_count, system);
    describe_answers(check->doh, check->doh_count, doh);
    log_message(LOG_INFO, "  %s: Windows DNS answers %s,%s encrypted DNS answers %s.",
                check->hostname, system, joiner, doh);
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

typedef bool (*AdapterAction)(const IP_ADAPTER_ADDRESSES *adapter, GUID guid, void *context);

// Calls the action for every adapter that is up and has a default gateway,
// which are the ones that carry internet traffic.
static bool for_each_connected_adapter(AdapterAction action, void *context, bool report)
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
                                         GAA_FLAG_SKIP_MULTICAST,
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
        ok = action(adapter, guid, context) && ok;
    }
    free(adapters);
    if (!found && report) {
        log_message(LOG_ERROR, "No connected network adapter found.");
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

static void report_adapter(const IP_ADAPTER_ADDRESSES *adapter, const char *result)
{
    char name[256];
    if (!WideCharToMultiByte(CP_UTF8, 0, adapter->FriendlyName, -1, name, sizeof name, NULL,
                             NULL)) {
        strcpy(name, "An adapter");
    }
    log_message(LOG_INFO, "  %s: %s", name, result);
}

static bool use_provider(const IP_ADAPTER_ADDRESSES *adapter, GUID guid, void *context)
{
    const Provider *provider = context;
    bool ok = true;
    for (size_t i = 0; i < 2; ++i) {
        ok = set_servers(guid, &provider->families[i], true) && ok;
    }
    char result[64];
    snprintf(result, sizeof result, "now uses %s DNS", provider->name);
    report_adapter(adapter, ok ? result : "could not be changed");
    return ok;
}

static bool use_network_dns(const IP_ADAPTER_ADDRESSES *adapter, GUID guid, void *context)
{
    (void)context;
    bool ok = true;
    for (size_t i = 0; i < 2; ++i) {
        const DnsFamily automatic = {i == 1, L""};
        ok = set_servers(guid, &automatic, false) && ok;
    }
    report_adapter(adapter, ok ? "uses the network's DNS again" : "could not be changed");
    return ok;
}

bool offer_dns_fix(AskUser ask)
{
    DnsCheck checks[MAX_CHECKS];
    const size_t fake = find_fake_answers(checks, MAX_CHECKS);
    if (!fake) {
        return false;
    }
    log_message(LOG_NOTICE,
                "Your DNS answers %zu known site%s differently from encrypted DNS. The\n"
                "answers probably lead to a block page that no split can get past:",
                fake, fake == 1 ? "" : "s");
    for (size_t i = 0; i < fake; ++i) {
        describe_check(&checks[i], "");
    }
    if (!ask || !ask("Your DNS gives faked answers for blocked sites.\n\n"
                     "Switch your network adapters to Quad9 DNS (9.9.9.9) with DNS over "
                     "HTTPS? You can switch back later.")) {
        log_message(LOG_INFO, "DNS left unchanged. " FIX_DNS_HINT);
        return true;
    }
    if (use_dns(PROVIDER_QUAD9)) {
        run_check(&checks[0]);
        if (looks_fake(&checks[0])) {
            log_message(LOG_NOTICE,
                        "%s still resolves differently. Check your router or VPN settings.",
                        checks[0].hostname);
        } else {
            log_message(LOG_NOTICE, "DNS now answers correctly. Restart your browser and apps.");
        }
    }
    return true;
}

const char *provider_name(DnsProvider provider)
{
    return provider < PROVIDER_COUNT ? providers[provider].name : "other";
}

bool use_dns(DnsProvider provider)
{
    const bool ok = for_each_connected_adapter(use_provider, (void *)&providers[provider], true);
    flush_dns_cache();
    return ok;
}

bool restore_dns(void)
{
    const bool ok = for_each_connected_adapter(use_network_dns, NULL, true);
    flush_dns_cache();
    return ok;
}

static DnsProvider find_provider(const char *address)
{
    for (int provider = 0; provider < PROVIDER_COUNT; ++provider) {
        for (size_t i = 0; i < 4; ++i) {
            if (strcmp(address, providers[provider].addresses[i]) == 0) {
                return (DnsProvider)provider;
            }
        }
    }
    return PROVIDER_OTHER;
}

typedef struct {
    AdapterDns *adapters;
    size_t capacity;
    size_t count;
} AdapterList;

// Reads whether the adapter sets its own servers for one address family and
// whether each of them uses DNS over HTTPS. Returns false when it sets none.
static bool read_family(GUID guid, bool ipv6, AdapterDns *dns)
{
    DNS_INTERFACE_SETTINGS3 settings = {
        .Version = DNS_INTERFACE_SETTINGS_VERSION3,
        .Flags = ipv6 ? DNS_SETTING_IPV6 : 0,
    };
    if (GetInterfaceDnsSettings(guid, (DNS_INTERFACE_SETTINGS *)&settings) != NO_ERROR) {
        return false;
    }
    const bool own = settings.NameServer && settings.NameServer[0];
    if (own) {
        // Count the servers, then check that each has DNS over HTTPS on.
        ULONG servers = 1;
        for (const wchar_t *c = settings.NameServer; *c; ++c) {
            servers += *c == L',' || *c == L' ';
        }
        ULONG encrypted = 0;
        for (ULONG i = 0; i < settings.cServerProperties; ++i) {
            const DNS_SERVER_PROPERTY *property = &settings.ServerProperties[i];
            const DNS_DOH_SERVER_SETTINGS *doh = property->Property.DohSettings;
            if (property->Type == DnsServerDohProperty && doh &&
                (doh->Flags &
                 (DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO | DNS_DOH_SERVER_SETTINGS_ENABLE))) {
                ++encrypted;
                dns->fallback |= (doh->Flags & DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP) != 0;
            }
        }
        dns->encrypted = dns->encrypted && encrypted >= servers;
    }
    FreeInterfaceDnsSettings((DNS_INTERFACE_SETTINGS *)&settings);
    return own;
}

static bool describe_adapter(const IP_ADAPTER_ADDRESSES *adapter, GUID guid, void *context)
{
    AdapterList *list = context;
    if (list->count == list->capacity) {
        return true;
    }
    AdapterDns *dns = &list->adapters[list->count++];
    *dns = (AdapterDns){.provider = PROVIDER_OTHER, .encrypted = true};
    wcsncpy(dns->adapter, adapter->FriendlyName,
            sizeof dns->adapter / sizeof dns->adapter[0] - 1);

    // The servers Windows uses, whether set here or by the network.
    bool any = false;
    bool same = true;
    for (const IP_ADAPTER_DNS_SERVER_ADDRESS *server = adapter->FirstDnsServerAddress; server;
         server = server->Next) {
        const SOCKADDR *address = server->Address.lpSockaddr;
        uint32_t words[4] = {0};
        char text[46];
        if (address->sa_family == AF_INET) {
            words[0] = ((const SOCKADDR_IN *)address)->sin_addr.s_addr;
            format_address(false, words, text);
        } else if (address->sa_family == AF_INET6) {
            const unsigned char *bytes = ((const SOCKADDR_IN6 *)address)->sin6_addr.s6_addr;
            // Windows lists unset IPv6 servers as fec0:0:0:ffff::1 to ::3.
            static const unsigned char unset[8] = {0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff};
            if (memcmp(bytes, unset, sizeof unset) == 0) {
                continue;
            }
            memcpy(words, bytes, 16);
            format_address(true, words, text);
        } else {
            continue;
        }
        const DnsProvider provider = find_provider(text);
        if (!any) {
            strcpy(dns->server, text);
            dns->provider = provider;
            any = true;
        } else if (provider != dns->provider) {
            same = false;
        }
    }
    if (!same) {
        dns->provider = PROVIDER_OTHER;
    }

    const bool own_ipv4 = read_family(guid, false, dns);
    const bool own_ipv6 = read_family(guid, true, dns);
    dns->automatic = !own_ipv4 && !own_ipv6;
    if (dns->automatic || !any) {
        dns->encrypted = false;
    }
    return true;
}

size_t read_adapter_dns(AdapterDns *adapters, size_t capacity)
{
    AdapterList list = {adapters, capacity, 0};
    for_each_connected_adapter(describe_adapter, &list, false);
    return list.count;
}

static DWORD WINAPI report_site_dns(void *context)
{
    DnsCheck *check = context;
    run_check(check);
    if (looks_fake(check)) {
        log_message(LOG_NOTICE, "%s: DNS probably sends it to a block page.", check->hostname);
        describe_check(check, " but");
        log_message(LOG_INFO, "  " FIX_DNS_HINT);
    } else if (check->doh_count) {
        log_message(LOG_NOTICE,
                    "%s: DNS answers match encrypted DNS, so the network may block the\n"
                    "  server's address itself.",
                    check->hostname);
    }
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
