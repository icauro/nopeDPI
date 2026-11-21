#include "hostname.h"

#include <stdint.h>
#include <string.h>

bool is_valid_hostname(const char *name, size_t size)
{
    if (!size || size > 253) {
        return false;
    }
    size_t label_size = 0;
    for (size_t i = 0; i < size; ++i) {
        const char c = name[i];
        if (c == '.') {
            if (!label_size || name[i - 1] == '-') {
                return false;
            }
            label_size = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || (c == '-' && label_size)) {
            if (++label_size > 63) {
                return false;
            }
        } else {
            return false;
        }
    }
    return label_size && name[size - 1] != '-';
}

typedef struct {
    uint8_t prefix[4]; // Leading bytes of the address.
    uint8_t bits;
} Range;

static bool in_range(const uint8_t *address, const Range *range)
{
    const size_t whole = range->bits / 8;
    const unsigned rest = range->bits % 8;
    if (memcmp(address, range->prefix, whole) != 0) {
        return false;
    }
    const uint8_t mask = (uint8_t)(0xff << (8 - rest));
    return !rest || (address[whole] & mask) == (range->prefix[whole] & mask);
}

bool is_public_address(bool ipv6, const void *address)
{
    const uint8_t *bytes = address;
    if (ipv6) {
        return (bytes[0] & 0xe0) == 0x20; // Global unicast, 2000::/3.
    }
    // Private, shared, loopback, link-local, benchmark, multicast and reserved.
    static const Range ipv4[] = {
        {{0}, 8},          {{10}, 8},         {{100, 64}, 10},  {{127}, 8},
        {{169, 254}, 16},  {{172, 16}, 12},   {{192, 0, 0}, 24}, {{192, 168}, 16},
        {{198, 18}, 15},   {{224}, 3},
    };
    for (size_t i = 0; i < sizeof ipv4 / sizeof ipv4[0]; ++i) {
        if (in_range(bytes, &ipv4[i])) {
            return false;
        }
    }
    return true;
}
