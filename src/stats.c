#include "stats.h"

#include <windows.h>

#include <stdlib.h>
#include <string.h>

enum { TIME_SAMPLES = 32 };

// The latest answer times, for a median that follows changes.
typedef struct {
    unsigned ms[TIME_SAMPLES];
    unsigned count; // How many of ms hold samples.
    unsigned next;  // Where the next sample goes.
} Times;

typedef struct {
    MethodStats counts;
    Times times;
} MethodEntry;

typedef struct {
    SiteStats counts;
    Times times;
    unsigned long long used; // When it was last counted, in counting order.
} SiteEntry;

static SRWLOCK lock = SRWLOCK_INIT;
static MethodEntry methods[METHOD_COUNT];
static SiteEntry sites[STATS_SITE_LIMIT];
static size_t site_count;
static unsigned long long uses; // Counts lookups, to tell which site was seen last.
static volatile LONG changes;

static void add_time(Times *times, unsigned ms)
{
    times->ms[times->next] = ms;
    times->next = (times->next + 1) % TIME_SAMPLES;
    if (times->count < TIME_SAMPLES) {
        ++times->count;
    }
}

static int compare_ms(const void *a, const void *b)
{
    const unsigned x = *(const unsigned *)a;
    const unsigned y = *(const unsigned *)b;
    return (x > y) - (x < y);
}

static unsigned median(const Times *times)
{
    if (!times->count) {
        return 0;
    }
    unsigned sorted[TIME_SAMPLES];
    memcpy(sorted, times->ms, times->count * sizeof sorted[0]);
    qsort(sorted, times->count, sizeof sorted[0], compare_ms);
    return sorted[times->count / 2];
}

// Returns the site's entry, making one when create is set. Call with the
// lock held exclusively.
static SiteEntry *find_entry(const char *hostname, bool create)
{
    char name[254];
    site_name(hostname, name);
    for (size_t i = 0; i < site_count; ++i) {
        if (strcmp(sites[i].counts.name, name) == 0) {
            sites[i].used = ++uses;
            return &sites[i];
        }
    }
    if (!create) {
        return NULL;
    }
    SiteEntry *entry;
    if (site_count < STATS_SITE_LIMIT) {
        entry = &sites[site_count++];
    } else {
        entry = &sites[0];
        for (size_t i = 1; i < site_count; ++i) {
            if (sites[i].used < entry->used) {
                entry = &sites[i];
            }
        }
    }
    *entry = (SiteEntry){.used = ++uses};
    strcpy(entry->counts.name, name);
    return entry;
}

void count_handshake(const char *hostname, Method method, long long extra_bytes,
                     long long extra_packets)
{
    if (method >= METHOD_COUNT) {
        return;
    }
    AcquireSRWLockExclusive(&lock);
    MethodStats *counts = &methods[method].counts;
    ++counts->handshakes;
    counts->extra_bytes += extra_bytes > 0 ? (unsigned long long)extra_bytes : 0;
    counts->extra_packets += extra_packets > 0 ? (unsigned long long)extra_packets : 0;
    SiteEntry *site = find_entry(hostname, true);
    ++site->counts.handshakes;
    site->counts.method = method;
    InterlockedIncrement(&changes);
    ReleaseSRWLockExclusive(&lock);
}

void count_answer(const char *hostname, Method method, unsigned milliseconds)
{
    if (method >= METHOD_COUNT) {
        return;
    }
    AcquireSRWLockExclusive(&lock);
    ++methods[method].counts.answered;
    add_time(&methods[method].times, milliseconds);
    SiteEntry *site = find_entry(hostname, false);
    if (site) {
        ++site->counts.answered;
        add_time(&site->times, milliseconds);
    }
    InterlockedIncrement(&changes);
    ReleaseSRWLockExclusive(&lock);
}

void count_block(const char *hostname, Method method)
{
    if (method >= METHOD_COUNT) {
        return;
    }
    AcquireSRWLockExclusive(&lock);
    ++methods[method].counts.blocked;
    SiteEntry *site = find_entry(hostname, false);
    if (site) {
        ++site->counts.blocked;
    }
    InterlockedIncrement(&changes);
    ReleaseSRWLockExclusive(&lock);
}

void describe_methods(MethodStats stats[METHOD_COUNT])
{
    AcquireSRWLockShared(&lock);
    for (int i = 0; i < METHOD_COUNT; ++i) {
        stats[i] = methods[i].counts;
        stats[i].typical_ms = median(&methods[i].times);
    }
    ReleaseSRWLockShared(&lock);
}

size_t describe_site_stats(SiteStats *stats, size_t capacity)
{
    AcquireSRWLockShared(&lock);
    size_t count = 0;
    for (; count < site_count && count < capacity; ++count) {
        stats[count] = sites[count].counts;
        stats[count].typical_ms = median(&sites[count].times);
    }
    ReleaseSRWLockShared(&lock);
    return count;
}

unsigned long stats_changes(void)
{
    return (unsigned long)InterlockedCompareExchange(&changes, 0, 0);
}

void clear_stats(void)
{
    AcquireSRWLockExclusive(&lock);
    memset(methods, 0, sizeof methods);
    site_count = 0;
    InterlockedIncrement(&changes);
    ReleaseSRWLockExclusive(&lock);
}
