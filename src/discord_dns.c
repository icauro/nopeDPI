#include <windows.h>
#include <winhttp.h>

#include <string.h>

#include "discord_dns.h"
#include "packet.h"

static unsigned read_u16(const uint8_t *bytes)
{
    return (unsigned)bytes[0] << 8 | bytes[1];
}

static size_t make_query(const char *hostname, uint8_t query[272])
{
    // Standard recursive query with one A/IN question. DoH does not need a DNS ID.
    query[2] = 1;
    query[5] = 1;
    size_t size = 12;
    const char *label = hostname;
    for (;;) {
        const char *dot = strchr(label, '.');
        const size_t length = dot ? (size_t)(dot - label) : strlen(label);
        query[size++] = (uint8_t)length;
        memcpy(query + size, label, length);
        size += length;
        if (!dot) {
            break;
        }
        label = dot + 1;
    }
    static const uint8_t question_end[] = {0, 0, 1, 0, 1};
    memcpy(query + size, question_end, sizeof question_end);
    return size + sizeof question_end;
}

static BOOL skip_name(const uint8_t *message, size_t size, size_t *offset)
{
    while (*offset < size) {
        const size_t label = message[(*offset)++];
        if (!label) {
            return TRUE;
        }
        if ((label & 0xc0) == 0xc0) {
            if (*offset >= size) {
                return FALSE;
            }
            ++*offset;
            return TRUE;
        }
        if (label > 63 || label > size - *offset) {
            return FALSE;
        }
        *offset += label;
    }
    return FALSE;
}

static BOOL public_address(const uint8_t *address)
{
    const uint8_t a = address[0], b = address[1];
    return a != 0 && a != 10 && a != 127 && a < 224 &&
           !(a == 100 && b >= 64 && b < 128) &&
           !(a == 169 && b == 254) &&
           !(a == 172 && b >= 16 && b < 32) &&
           !(a == 192 && (b == 0 || b == 168)) &&
           !(a == 198 && (b == 18 || b == 19));
}

static size_t parse_answer(const uint8_t *message, size_t size, const uint8_t *query,
                           size_t query_size, uint32_t *addresses, size_t capacity)
{
    if (size < query_size || read_u16(message) != 0 ||
        (message[2] & 0xfa) != 0x80 || (message[3] & 0x0f) != 0 ||
        read_u16(message + 4) != 1 ||
        memcmp(message + 12, query + 12, query_size - 12) != 0) {
        return 0;
    }
    size_t offset = query_size;
    size_t found = 0;
    const unsigned answers = read_u16(message + 6);
    for (unsigned i = 0; i < answers && found < capacity; ++i) {
        if (!skip_name(message, size, &offset) || size - offset < 10) {
            return 0;
        }
        const unsigned type = read_u16(message + offset);
        const unsigned class_code = read_u16(message + offset + 2);
        const size_t data_size = read_u16(message + offset + 8);
        offset += 10;
        if (data_size > size - offset) {
            return 0;
        }
        if (type == 1 && class_code == 1 && data_size == 4 && public_address(message + offset)) {
            memcpy(&addresses[found++], message + offset, 4);
        }
        offset += data_size;
    }
    return found;
}

size_t resolve_discord_ipv4(const char *hostname, uint32_t *addresses, size_t capacity)
{
    if (!is_discord_hostname(hostname) || !capacity) {
        return 0;
    }
    uint8_t query[272] = {0};
    const size_t query_size = make_query(hostname, query);
    uint8_t response[4096];
    DWORD size = 0;
    size_t found = 0;
    HINTERNET connection = NULL;
    HINTERNET request = NULL;
    HINTERNET session = WinHttpOpen(L"nopeDPI/0.1", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session || !WinHttpSetTimeouts(session, 5000, 5000, 5000, 5000)) {
        goto done;
    }
    connection = WinHttpConnect(session, L"1.1.1.1", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!connection) {
        goto done;
    }
    request = WinHttpOpenRequest(connection, L"POST", L"/dns-query", NULL,
                                 WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                 WINHTTP_FLAG_SECURE);
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS;
    static const wchar_t headers[] = L"Content-Type: application/dns-message\r\n"
                                     L"Accept: application/dns-message\r\n";
    if (!request || !WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE,
                                     &disabled, sizeof disabled) ||
        !WinHttpSendRequest(request, headers, (DWORD)-1, query, (DWORD)query_size,
                            (DWORD)query_size, 0) ||
        !WinHttpReceiveResponse(request, NULL)) {
        goto done;
    }
    DWORD status;
    DWORD status_size = sizeof status;
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                             WINHTTP_NO_HEADER_INDEX) || status != 200) {
        goto done;
    }
    while (size < sizeof response) {
        DWORD read = 0;
        if (!WinHttpReadData(request, response + size, (DWORD)sizeof response - size, &read)) {
            goto done;
        }
        if (!read) {
            found = parse_answer(response, size, query, query_size, addresses, capacity);
            break;
        }
        size += read;
    }

done:
    if (request) {
        WinHttpCloseHandle(request);
    }
    if (connection) {
        WinHttpCloseHandle(connection);
    }
    if (session) {
        WinHttpCloseHandle(session);
    }
    return found;
}
