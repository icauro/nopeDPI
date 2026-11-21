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
#include "hostname.h"

typedef struct {
    bool ipv6;
    PWSTR servers; // Comma-separated, as SetInterfaceDnsSettings expects.
} DnsFamily;

static const DnsFamily cloudflare[] = {
    {false, L"1.1.1.1,1.0.0.1"},
    {true, L"2606:4700:4700::1111,2606:4700:4700::1001"},
};

// Finds the first answer for discord.com outside Cloudflare, or returns false
// when every answer is a Cloudflare address.
static bool find_fake_answer(char text[46])
{
    static const WORD types[] = {DNS_TYPE_A, DNS_TYPE_AAAA};
    for (size_t t = 0; t < sizeof types / sizeof types[0]; ++t) {
        PDNS_RECORD records = NULL;
        if (DnsQuery_W(L"discord.com", types[t], DNS_QUERY_BYPASS_CACHE, NULL, &records,
                       NULL) != ERROR_SUCCESS) {
            continue;
        }
        bool fake = false;
        for (PDNS_RECORD record = records; record && !fake; record = record->pNext) {
            uint32_t address[4] = {0};
            if (record->wType == DNS_TYPE_A) {
                address[0] = record->Data.A.IpAddress;
            } else if (record->wType == DNS_TYPE_AAAA) {
                memcpy(address, &record->Data.AAAA.Ip6Address, sizeof address);
            } else {
                continue;
            }
            const bool ipv6 = record->wType == DNS_TYPE_AAAA;
            if (!is_cloudflare_address(ipv6, address)) {
                format_address(ipv6, address, text);
                fake = true;
            }
        }
        DnsRecordListFree(records, DnsFreeRecordList);
        if (fake) {
            return true;
        }
    }
    return false;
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

static bool use_cloudflare(const IP_ADAPTER_ADDRESSES *adapter, GUID guid)
{
    bool ok = true;
    for (size_t i = 0; i < sizeof cloudflare / sizeof cloudflare[0]; ++i) {
        ok = set_servers(guid, &cloudflare[i], true) && ok;
    }
    printf("  %ls: %s\n", adapter->FriendlyName,
           ok ? "now uses Cloudflare DNS" : "could not be changed");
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
    char fake[46];
    if (!find_fake_answer(fake)) {
        return;
    }
    printf("Your DNS answers discord.com with %s, which is not a Discord (Cloudflare)\n"
           "address. It is probably a block page that no split can get past.\n",
           fake);
    if (!interactive_console()) {
        puts("Turn on secure DNS (DNS over HTTPS) to reach Discord.");
        return;
    }
    fputs("Switch your network adapters to Cloudflare DNS (1.1.1.1) with DNS over\n"
          "HTTPS? Run nopeDPI --restore-dns to undo. [y/N] ",
          stdout);
    fflush(stdout);
    char answer[16];
    if (!fgets(answer, sizeof answer, stdin) || (answer[0] != 'y' && answer[0] != 'Y')) {
        puts("DNS left unchanged.");
        return;
    }
    const bool ok = for_each_connected_adapter(use_cloudflare);
    flush_dns_cache();
    if (ok && !find_fake_answer(fake)) {
        puts("discord.com now resolves to Cloudflare. Restart your browser and Discord.");
    } else if (ok) {
        printf("discord.com still resolves to %s. Check your router or VPN settings.\n", fake);
    }
    fflush(stdout);
}

bool restore_dns(void)
{
    const bool ok = for_each_connected_adapter(use_network_dns);
    flush_dns_cache();
    return ok;
}
