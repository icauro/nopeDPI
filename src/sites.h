#ifndef NOPEDPI_SITES_H
#define NOPEDPI_SITES_H

#include <stdbool.h>
#include <stddef.h>
#include <wchar.h>

// The most sites the presets and learned file can hold together.
#define SITE_LIMIT 1024
// Blocked handshakes in a row, with no answer between them, that move a site
// to the next method. One alone can be a slow or flaky server.
#define FAILURES_TO_ESCALATE 2

// Ways to send a ClientHello, from lightest to strongest. A site blocked
// FAILURES_TO_ESCALATE times in a row moves to the next one, and after the
// strongest one back to the first.
typedef enum {
    METHOD_SPLIT,    // Split inside the hostname.
    METHOD_TTL,      // Split, after a decoy that expires before the server.
    METHOD_FAKE,     // Split, after decoys of every kind.
    METHOD_DISORDER, // Every decoy, then the second half before the first.
    METHOD_RECORD,   // Two TLS records cut inside the hostname, for censors
                     // that put TCP segments back together.
    METHOD_COUNT
} Method;

// A known site, for showing the list.
typedef struct {
    char name[254];
    Method method;
    bool learned;   // Saved to the learned file.
    bool exhausted; // Every method failed once, so it started over.
    bool preset;    // Listed in the presets, with preset_method.
    Method preset_method;
} SiteInfo;

typedef enum {
    SITE_UNCHANGED, // Another connection already moved the site on.
    SITE_COUNTED,   // Counted, but too few failures in a row to move on.
    SITE_ESCALATED, // The site uses the next method from now on.
    SITE_EXHAUSTED, // The strongest method failed for the first time, so the
                    // site starts over with the first.
    SITE_RESTARTED  // The strongest method failed again; starting over again.
} Escalation;

const char *method_name(Method method);
bool parse_method(const char *name, Method *method);

// Writes the part of a hostname that its owner registered, such as
// example.com for cdn.example.com or example.co.uk for www.example.co.uk.
void site_key(const char *hostname, char key[254]);

// Writes the name of the listed site that covers the hostname, or its key
// when no listed site does.
void site_name(const char *hostname, char name[254]);

// Reads "site method" lines from the presets, then from the learned file,
// whose entries win. Learned methods are saved back to learned_path.
// Missing files are fine. Returns the number of sites known.
size_t load_sites(const wchar_t *presets_path, const wchar_t *learned_path);
// Uses one method for every site and stops learning.
void fix_method(Method method);
// Goes back to a method per site, learning as sites are found blocked.
void learn_methods(void);
// Returns the method for the most specific matching site, or METHOD_SPLIT.
Method site_method(const char *hostname);
// Records that a connection with the given method was blocked. *next gets
// the method the site uses from now on.
Escalation escalate_site(const char *hostname, Method failed, Method *next);
// Records that a connection with the given method was answered, which
// clears the site's count of failures in a row.
void site_answered(const char *hostname, Method method);
// Copies up to capacity known site names. Returns how many were copied.
size_t list_sites(char (*sites)[254], size_t capacity);
// Copies up to capacity known sites. Returns how many were copied.
size_t describe_sites(SiteInfo *sites, size_t capacity);
// Counts changes to the known sites, so a list can tell when to reload.
unsigned long site_changes(void);
// Saves a method for the site to the learned file.
bool set_site_method(const char *name, Method method);
// Removes the site from the learned file, back to its preset method or a
// plain split. Returns false when the site was not learned.
bool forget_site(const char *name);

#endif
