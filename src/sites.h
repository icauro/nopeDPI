#ifndef NOPEDPI_SITES_H
#define NOPEDPI_SITES_H

#include <stdbool.h>
#include <stddef.h>
#include <wchar.h>

// The most sites the presets and learned file can hold together.
#define SITE_LIMIT 1024

// Ways to send a ClientHello, from lightest to strongest. A site that stays
// blocked moves to the next one.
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
    bool exhausted; // The strongest method already failed.
    bool preset;    // Listed in the presets, with preset_method.
    Method preset_method;
} SiteInfo;

typedef enum {
    SITE_UNCHANGED, // Another connection already moved the site on.
    SITE_ESCALATED, // The site uses the next method from now on.
    SITE_EXHAUSTED  // The strongest method failed for the first time.
} Escalation;

const char *method_name(Method method);
bool parse_method(const char *name, Method *method);

// Writes the part of a hostname that its owner registered, such as
// example.com for cdn.example.com or example.co.uk for www.example.co.uk.
void site_key(const char *hostname, char key[254]);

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
// Records that a connection with the given method was blocked.
Escalation escalate_site(const char *hostname, Method failed, Method *next);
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
