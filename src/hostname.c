#include "hostname.h"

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
