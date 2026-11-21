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

bool is_discord_domain(const char *name, size_t size)
{
    static const char *const domains[] = {
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
        "discord.media"
    };

    for (size_t i = 0; i < sizeof domains / sizeof domains[0]; ++i) {
        const size_t length = strlen(domains[i]);
        if (size < length) {
            continue;
        }
        const size_t start = size - length;
        if ((!start || name[start - 1] == '.') &&
            _strnicmp(name + start, domains[i], length) == 0) {
            return true;
        }
    }
    return false;
}

bool is_discord_hostname(const char *hostname)
{
    const size_t size = strlen(hostname);
    return is_valid_hostname(hostname, size) && is_discord_domain(hostname, size);
}

bool expects_cloudflare(const char *hostname)
{
    const size_t size = strlen(hostname);
    static const char media[] = "discord.media";
    const size_t media_size = sizeof media - 1;
    const bool voice = size >= media_size &&
                       (size == media_size || hostname[size - media_size - 1] == '.') &&
                       _stricmp(hostname + size - media_size, media) == 0;
    return !voice && is_discord_domain(hostname, size);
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

bool is_cloudflare_address(bool ipv6, const void *address)
{
    // https://www.cloudflare.com/ips/
    static const Range ipv4[] = {
        {{173, 245, 48}, 20}, {{103, 21, 244}, 22}, {{103, 22, 200}, 22},
        {{103, 31, 4}, 22},   {{141, 101, 64}, 18}, {{108, 162, 192}, 18},
        {{190, 93, 240}, 20}, {{188, 114, 96}, 20}, {{197, 234, 240}, 22},
        {{198, 41, 128}, 17}, {{162, 158}, 15},     {{104, 16}, 13},
        {{104, 24}, 14},      {{172, 64}, 13},      {{131, 0, 72}, 22},
    };
    static const Range ipv6_ranges[] = {
        {{0x24, 0x00, 0xcb, 0x00}, 32}, {{0x26, 0x06, 0x47, 0x00}, 32},
        {{0x28, 0x03, 0xf8, 0x00}, 32}, {{0x24, 0x05, 0xb5, 0x00}, 32},
        {{0x24, 0x05, 0x81, 0x00}, 32}, {{0x2a, 0x06, 0x98, 0xc0}, 29},
        {{0x2c, 0x0f, 0xf2, 0x48}, 32},
    };
    const Range *ranges = ipv6 ? ipv6_ranges : ipv4;
    const size_t count = ipv6 ? sizeof ipv6_ranges / sizeof ipv6_ranges[0]
                              : sizeof ipv4 / sizeof ipv4[0];
    for (size_t i = 0; i < count; ++i) {
        if (in_range(address, &ranges[i])) {
            return true;
        }
    }
    return false;
}
