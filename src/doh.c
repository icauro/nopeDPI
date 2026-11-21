#include "doh.h"

#include <windows.h>
#include <winhttp.h>

#include <string.h>

#include "bytes.h"
#include "hostname.h"

size_t make_dns_query(const char *hostname, unsigned type, uint8_t query[272])
{
    const size_t length = strlen(hostname);
    if (!is_valid_hostname(hostname, length)) {
        return 0;
    }
    // A recursive query with one question. DoH does not need a DNS ID.
    memset(query, 0, 12);
    query[2] = 1;
    query[5] = 1;
    size_t size = 12;
    const char *label = hostname;
    for (;;) {
        const char *dot = strchr(label, '.');
        const size_t label_size = dot ? (size_t)(dot - label) : strlen(label);
        query[size++] = (uint8_t)label_size;
        memcpy(query + size, label, label_size);
        size += label_size;
        if (!dot) {
            break;
        }
        label = dot + 1;
    }
    query[size++] = 0;
    write_u16(query + size, type);
    write_u16(query + size + 2, 1); // IN
    return size + 4;
}

static bool skip_name(const uint8_t *message, size_t size, size_t *offset)
{
    while (*offset < size) {
        const size_t label = message[(*offset)++];
        if (!label) {
            return true;
        }
        if ((label & 0xc0) == 0xc0) {
            return ++*offset <= size;
        }
        if (label > 63 || label > size - *offset) {
            return false;
        }
        *offset += label;
    }
    return false;
}

size_t parse_dns_answer(const uint8_t *message, size_t size, const uint8_t *query,
                        size_t query_size, IpAddress *addresses, size_t capacity)
{
    // A response without truncation or an error code, echoing the question.
    if (size < query_size || (message[2] & 0xfa) != 0x80 || (message[3] & 0x0f) != 0 ||
        read_u16(message + 4) != 1 || memcmp(message + 12, query + 12, query_size - 12) != 0) {
        return 0;
    }
    const unsigned type = read_u16(query + query_size - 4);
    const size_t address_size = type == DNS_TYPE_IPV6 ? 16 : 4;
    size_t offset = query_size;
    size_t found = 0;
    const unsigned answers = read_u16(message + 6);
    for (unsigned i = 0; i < answers && found < capacity; ++i) {
        if (!skip_name(message, size, &offset) || size - offset < 10) {
            return found;
        }
        const size_t data_size = read_u16(message + offset + 8);
        const bool match = read_u16(message + offset) == type &&
                           read_u16(message + offset + 2) == 1 && data_size == address_size;
        offset += 10;
        if (data_size > size - offset) {
            return found;
        }
        // CNAME records come first and are skipped.
        if (match) {
            addresses[found] = (IpAddress){type == DNS_TYPE_IPV6, {0}};
            memcpy(addresses[found++].address, message + offset, address_size);
        }
        offset += data_size;
    }
    return found;
}

// Sends one query over an open connection. Returns how many were stored.
static size_t doh_query(HINTERNET connection, const char *hostname, unsigned type,
                        IpAddress *addresses, size_t capacity)
{
    uint8_t query[272];
    const size_t query_size = make_dns_query(hostname, type, query);
    if (!query_size || !capacity) {
        return 0;
    }
    HINTERNET request = WinHttpOpenRequest(connection, L"POST", L"/dns-query", NULL,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           WINHTTP_FLAG_SECURE);
    if (!request) {
        return 0;
    }
    static const wchar_t headers[] = L"Content-Type: application/dns-message\r\n"
                                     L"Accept: application/dns-message\r\n";
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS;
    DWORD status = 0;
    DWORD status_size = sizeof status;
    size_t found = 0;
    if (WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disabled,
                         sizeof disabled) &&
        WinHttpSendRequest(request, headers, (DWORD)-1, query, (DWORD)query_size,
                           (DWORD)query_size, 0) &&
        WinHttpReceiveResponse(request, NULL) &&
        WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                            WINHTTP_NO_HEADER_INDEX) &&
        status == 200) {
        uint8_t response[4096];
        DWORD size = 0;
        DWORD read = 0;
        while (size < sizeof response &&
               WinHttpReadData(request, response + size, (DWORD)sizeof response - size,
                               &read) &&
               read) {
            size += read;
        }
        found = parse_dns_answer(response, size, query, query_size, addresses, capacity);
    }
    WinHttpCloseHandle(request);
    return found;
}

size_t doh_resolve(const char *hostname, IpAddress *addresses, size_t capacity)
{
    size_t found = 0;
    HINTERNET session = WinHttpOpen(L"nopeDPI", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    // Quad9 answers DNS over HTTPS only over HTTP/2.
    DWORD http2 = WINHTTP_PROTOCOL_FLAG_HTTP2;
    HINTERNET connection =
        session && WinHttpSetTimeouts(session, 3000, 3000, 3000, 3000) &&
                WinHttpSetOption(session, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &http2,
                                 sizeof http2)
            ? WinHttpConnect(session, L"9.9.9.9", INTERNET_DEFAULT_HTTPS_PORT, 0)
            : NULL;
    if (connection) {
        found = doh_query(connection, hostname, DNS_TYPE_IPV4, addresses, capacity);
        found += doh_query(connection, hostname, DNS_TYPE_IPV6, addresses + found,
                           capacity - found);
        WinHttpCloseHandle(connection);
    }
    if (session) {
        WinHttpCloseHandle(session);
    }
    return found;
}
