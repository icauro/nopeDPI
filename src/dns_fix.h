#ifndef NOPEDPI_DNS_FIX_H
#define NOPEDPI_DNS_FIX_H

#include <stdbool.h>

// Resolves discord.com through Windows. When an answer points outside
// Cloudflare and the console is interactive, asks before switching every
// connected adapter to Cloudflare DNS over HTTPS.
void offer_dns_fix(void);
// Returns the connected adapters to the DNS servers their network assigns.
// Returns false when an adapter could not be changed.
bool restore_dns(void);

#endif
