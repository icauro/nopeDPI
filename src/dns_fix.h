#ifndef NOPEDPI_DNS_FIX_H
#define NOPEDPI_DNS_FIX_H

#include <stdbool.h>

// Asks the user a yes-or-no question and returns true for yes.
typedef bool (*AskUser)(const char *question);

// Compares Windows DNS answers for the known sites with Quad9 DNS over
// HTTPS. When they look faked, asks before switching every connected adapter
// to Quad9 DNS over HTTPS. Without a way to ask, it only reports them.
// Returns true when some answers looked faked.
bool offer_dns_fix(AskUser ask);
// Switches every connected adapter to Quad9 DNS over HTTPS without asking.
// Returns false when an adapter could not be changed.
bool fix_dns(void);
// Returns the connected adapters to the DNS servers their network assigns.
// Returns false when an adapter could not be changed.
bool restore_dns(void);
// Compares one hostname's DNS answers on a background thread and reports
// whether DNS or the address is blocked.
void check_site_dns(const char *hostname);

#endif
