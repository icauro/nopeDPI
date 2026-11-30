#include "sites.h"

#include <windows.h>

#include <stdio.h>
#include <string.h>

#include "hostname.h"


typedef struct {
    char name[254];
    Method method;
    bool learned;         // Saved to the learned file.
    bool exhausted;       // Every method failed once, so it started over.
    unsigned failures;    // Blocked handshakes in a row with the method.
    bool preset;          // Listed in the presets, with preset_method.
    Method preset_method;
} Site;

static const char *const method_names[METHOD_COUNT] = {"split", "ttl", "fake", "disorder",
                                                                 "record"};

static SRWLOCK lock = SRWLOCK_INIT;
static Site sites[SITE_LIMIT];
static size_t site_count;
static wchar_t learned_file[MAX_PATH];
static bool fixed;
static Method fixed_method;
static volatile LONG changes; // Counts changes to the site list.

const char *method_name(Method method)
{
    return method < METHOD_COUNT ? method_names[method] : "unknown";
}

bool parse_method(const char *name, Method *method)
{
    for (int i = 0; i < METHOD_COUNT; ++i) {
        if (_stricmp(name, method_names[i]) == 0) {
            *method = (Method)i;
            return true;
        }
    }
    return false;
}

// Second-level labels under which country domains register names, as in
// example.co.uk or example.com.tr.
static bool is_registry_label(const char *label, size_t size)
{
    static const char *const labels[] = {"ac", "co", "com", "edu", "gen", "gov", "net",
                                         "ne", "or", "org", "web", "info", "biz", "nom"};
    for (size_t i = 0; i < sizeof labels / sizeof labels[0]; ++i) {
        if (strlen(labels[i]) == size && _strnicmp(label, labels[i], size) == 0) {
            return true;
        }
    }
    return false;
}

void site_key(const char *hostname, char key[254])
{
    // Find where the last three labels start.
    const char *starts[3] = {hostname, hostname, hostname};
    size_t labels = 1;
    for (const char *c = hostname; *c; ++c) {
        if (*c == '.') {
            starts[2] = starts[1];
            starts[1] = starts[0];
            starts[0] = c + 1;
            ++labels;
        }
    }
    // starts[0] is the top-level label, starts[1] the second level.
    const char *start = labels >= 2 ? starts[1] : hostname;
    const size_t top_size = strlen(starts[0]);
    if (labels >= 3 && top_size == 2 &&
        is_registry_label(starts[1], (size_t)(starts[0] - starts[1] - 1))) {
        start = starts[2];
    }
    const size_t size = strlen(start);
    for (size_t i = 0; i <= size; ++i) {
        const char c = start[i];
        key[i] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
    }
}

// Returns the most specific site that covers the hostname, or NULL.
static Site *find_site(const char *hostname)
{
    const size_t size = strlen(hostname);
    Site *best = NULL;
    size_t best_size = 0;
    for (size_t i = 0; i < site_count; ++i) {
        const size_t length = strlen(sites[i].name);
        if (length > size || length <= best_size) {
            continue;
        }
        const size_t start = size - length;
        if ((!start || hostname[start - 1] == '.') &&
            _stricmp(hostname + start, sites[i].name) == 0) {
            best = &sites[i];
            best_size = length;
        }
    }
    return best;
}

static Site *add_site(const char *name)
{
    for (size_t i = 0; i < site_count; ++i) {
        if (_stricmp(sites[i].name, name) == 0) {
            return &sites[i];
        }
    }
    if (site_count == SITE_LIMIT) {
        return NULL;
    }
    Site *site = &sites[site_count++];
    *site = (Site){.method = METHOD_SPLIT};
    strcpy(site->name, name);
    _strlwr(site->name);
    return site;
}

static void load_file(const wchar_t *path, bool learned)
{
    FILE *file = _wfopen(path, L"r");
    if (!file) {
        return;
    }
    char line[512];
    while (fgets(line, sizeof line, file)) {
        char *comment = strchr(line, '#');
        if (comment) {
            *comment = '\0';
        }
        char name[256];
        char method_text[32];
        Method method;
        if (sscanf(line, "%255s %31s", name, method_text) != 2 ||
            !is_valid_hostname(name, strlen(name)) || !parse_method(method_text, &method)) {
            continue;
        }
        Site *site = add_site(name);
        if (site) {
            site->method = method;
            site->learned = learned;
            if (!learned) {
                site->preset = true;
                site->preset_method = method;
            }
        }
    }
    fclose(file);
}

size_t load_sites(const wchar_t *presets_path, const wchar_t *learned_path)
{
    AcquireSRWLockExclusive(&lock);
    site_count = 0;
    load_file(presets_path, false);
    load_file(learned_path, true);
    wcsncpy(learned_file, learned_path, MAX_PATH - 1);
    const size_t count = site_count;
    InterlockedIncrement(&changes);
    ReleaseSRWLockExclusive(&lock);
    return count;
}

void fix_method(Method method)
{
    AcquireSRWLockExclusive(&lock);
    fixed = true;
    fixed_method = method;
    ReleaseSRWLockExclusive(&lock);
}

void learn_methods(void)
{
    AcquireSRWLockExclusive(&lock);
    fixed = false;
    ReleaseSRWLockExclusive(&lock);
}

Method site_method(const char *hostname)
{
    AcquireSRWLockShared(&lock);
    const Site *site = fixed ? NULL : find_site(hostname);
    const Method method = fixed ? fixed_method : site ? site->method : METHOD_SPLIT;
    ReleaseSRWLockShared(&lock);
    return method;
}

void site_name(const char *hostname, char name[254])
{
    AcquireSRWLockShared(&lock);
    const Site *site = find_site(hostname);
    if (site) {
        strcpy(name, site->name);
    }
    ReleaseSRWLockShared(&lock);
    if (!site) {
        site_key(hostname, name);
    }
}

// Rewrites the learned file. Call with the lock held.
static void save_learned(void)
{
    if (!learned_file[0]) {
        return;
    }
    FILE *file = _wfopen(learned_file, L"w");
    if (!file) {
        return;
    }
    fputs("# Sites nopeDPI found blocked, with the method that it uses for them.\n"
          "# Delete a line to start that site over with a plain split.\n",
          file);
    for (size_t i = 0; i < site_count; ++i) {
        if (sites[i].learned) {
            fprintf(file, "%s %s\n", sites[i].name, method_name(sites[i].method));
        }
    }
    fclose(file);
}

Escalation escalate_site(const char *hostname, Method failed, Method *next)
{
    AcquireSRWLockExclusive(&lock);
    Escalation result = SITE_UNCHANGED;
    Site *site = NULL;
    if (!fixed) {
        site = find_site(hostname);
        if (!site) {
            char key[254];
            site_key(hostname, key);
            site = add_site(key);
        }
    }
    if (site && site->method == failed) {
        *next = failed;
        if (++site->failures < FAILURES_TO_ESCALATE) {
            result = SITE_COUNTED;
        } else {
            site->failures = 0;
            site->learned = true;
            if (failed + 1 < METHOD_COUNT) {
                site->method = (Method)(failed + 1);
                result = SITE_ESCALATED;
            } else {
                site->method = METHOD_SPLIT;
                result = site->exhausted ? SITE_RESTARTED : SITE_EXHAUSTED;
                site->exhausted = true;
            }
            *next = site->method;
            save_learned();
            InterlockedIncrement(&changes);
        }
    }
    ReleaseSRWLockExclusive(&lock);
    return result;
}

void site_answered(const char *hostname, Method method)
{
    AcquireSRWLockExclusive(&lock);
    Site *site = fixed ? NULL : find_site(hostname);
    if (site && site->method == method) {
        site->failures = 0;
    }
    ReleaseSRWLockExclusive(&lock);
}

size_t list_sites(char (*names)[254], size_t capacity)
{
    AcquireSRWLockShared(&lock);
    size_t count = 0;
    for (; count < site_count && count < capacity; ++count) {
        strcpy(names[count], sites[count].name);
    }
    ReleaseSRWLockShared(&lock);
    return count;
}

unsigned long site_changes(void)
{
    return (unsigned long)InterlockedCompareExchange(&changes, 0, 0);
}

size_t describe_sites(SiteInfo *infos, size_t capacity)
{
    AcquireSRWLockShared(&lock);
    size_t count = 0;
    for (; count < site_count && count < capacity; ++count) {
        const Site *site = &sites[count];
        SiteInfo *info = &infos[count];
        strcpy(info->name, site->name);
        info->method = site->method;
        info->learned = site->learned;
        info->exhausted = site->exhausted;
        info->preset = site->preset;
        info->preset_method = site->preset_method;
    }
    ReleaseSRWLockShared(&lock);
    return count;
}

bool set_site_method(const char *name, Method method)
{
    AcquireSRWLockExclusive(&lock);
    Site *site = add_site(name);
    if (site) {
        site->method = method;
        site->learned = true;
        site->exhausted = false;
        site->failures = 0;
        save_learned();
        InterlockedIncrement(&changes);
    }
    ReleaseSRWLockExclusive(&lock);
    return site != NULL;
}

bool forget_site(const char *name)
{
    AcquireSRWLockExclusive(&lock);
    bool forgotten = false;
    for (size_t i = 0; i < site_count; ++i) {
        Site *site = &sites[i];
        if (_stricmp(site->name, name) != 0 || !site->learned) {
            continue;
        }
        if (site->preset) {
            site->method = site->preset_method;
            site->learned = false;
            site->exhausted = false;
            site->failures = 0;
        } else {
            sites[i] = sites[--site_count];
        }
        save_learned();
        InterlockedIncrement(&changes);
        forgotten = true;
        break;
    }
    ReleaseSRWLockExclusive(&lock);
    return forgotten;
}
