#ifndef NOPEDPI_DNS_FIX_H
#define NOPEDPI_DNS_FIX_H

#include <stdbool.h>
#include <stddef.h>
#include <wchar.h>

// Asks the user a yes-or-no question and returns true for yes.
typedef bool (*AskUser)(const char *question);

// Compares Windows DNS answers for the known sites with Quad9 DNS over
// HTTPS. When they look faked, asks before switching every connected adapter
// to Quad9 DNS over HTTPS. Without a way to ask, it only reports them.
// Returns true when some answers looked faked.
bool offer_dns_fix(AskUser ask);
// Public DNS services that Windows can reach over HTTPS.
typedef enum { PROVIDER_QUAD9, PROVIDER_CLOUDFLARE, PROVIDER_COUNT } DnsProvider;
// Marks servers that belong to no provider.
#define PROVIDER_OTHER PROVIDER_COUNT

// What one connected adapter resolves names with.
typedef struct {
    wchar_t adapter[128];
    DnsProvider provider; // PROVIDER_OTHER for any other servers.
    bool automatic;       // The network assigns the servers.
    bool encrypted;       // Every server uses DNS over HTTPS.
    bool fallback;        // Windows may still send plain DNS.
    char server[46];      // The first server, for PROVIDER_OTHER.
} AdapterDns;

const char *provider_name(DnsProvider provider);
// Switches every connected adapter to the provider's servers with DNS over
// HTTPS, without asking. Returns false when an adapter could not be changed.
bool use_dns(DnsProvider provider);
// Describes up to capacity connected adapters. Returns how many were found.
size_t read_adapter_dns(AdapterDns *adapters, size_t capacity);
// Returns the connected adapters to the DNS servers their network assigns.
// Returns false when an adapter could not be changed.
bool restore_dns(void);
// Compares one hostname's DNS answers on a background thread and reports
// whether DNS or the address is blocked.
void check_site_dns(const char *hostname);

#endif
