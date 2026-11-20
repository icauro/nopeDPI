#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <process.h>
#include <stdio.h>
#include <string.h>

#include "discord_dns.h"
#include "discord_launcher.h"
#include "packet.h"

enum { MAX_CLIENTS = 32, IO_TIMEOUT_MS = 5000 };

static volatile LONG clients;

static BOOL send_all(SOCKET socket, const void *buffer, size_t size)
{
    const char *bytes = buffer;
    while (size) {
        const int sent = send(socket, bytes, (int)size, 0);
        if (sent <= 0) {
            return FALSE;
        }
        bytes += sent;
        size -= (size_t)sent;
    }
    return TRUE;
}

static BOOL receive_all(SOCKET socket, void *buffer, size_t size)
{
    char *bytes = buffer;
    while (size) {
        const int received = recv(socket, bytes, (int)size, 0);
        if (received <= 0) {
            return FALSE;
        }
        bytes += received;
        size -= (size_t)received;
    }
    return TRUE;
}

static void send_text(SOCKET socket, const char *text)
{
    send_all(socket, text, strlen(text));
}

static void set_timeouts(SOCKET socket)
{
    const DWORD timeout = IO_TIMEOUT_MS;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
    setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof timeout);
}

static SOCKET connect_address(uint32_t address)
{
    SOCKET upstream = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (upstream == INVALID_SOCKET) {
        return upstream;
    }

    struct sockaddr_in remote = {0};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(443);
    remote.sin_addr.s_addr = address;
    u_long nonblocking = 1;
    if (ioctlsocket(upstream, FIONBIO, &nonblocking) != 0) {
        closesocket(upstream);
        return INVALID_SOCKET;
    }
    if (connect(upstream, (const struct sockaddr *)&remote, sizeof remote) != 0) {
        fd_set writable, failed;
        FD_ZERO(&writable);
        FD_ZERO(&failed);
        FD_SET(upstream, &writable);
        FD_SET(upstream, &failed);
        struct timeval timeout = {3, 0};
        if (WSAGetLastError() != WSAEWOULDBLOCK ||
            select(0, NULL, &writable, &failed, &timeout) <= 0 ||
            !FD_ISSET(upstream, &writable) || FD_ISSET(upstream, &failed)) {
            closesocket(upstream);
            return INVALID_SOCKET;
        }
    }
    nonblocking = 0;
    if (ioctlsocket(upstream, FIONBIO, &nonblocking) != 0) {
        closesocket(upstream);
        return INVALID_SOCKET;
    }
    set_timeouts(upstream);
    return upstream;
}

static SOCKET connect_discord(const char *hostname)
{
    uint32_t addresses[8];
    const size_t count = resolve_discord_ipv4(hostname, addresses, 8);
    for (size_t i = 0; i < count; ++i) {
        const SOCKET upstream = connect_address(addresses[i]);
        if (upstream != INVALID_SOCKET) {
            return upstream;
        }
    }
    return INVALID_SOCKET;
}

static void relay(SOCKET client, SOCKET upstream)
{
    const SOCKET peers[] = {client, upstream};
    BOOL open[] = {TRUE, TRUE};
    char buffer[16384];
    while (open[0] || open[1]) {
        fd_set readable;
        FD_ZERO(&readable);
        for (size_t i = 0; i < 2; ++i) {
            if (open[i]) {
                FD_SET(peers[i], &readable);
            }
        }
        struct timeval idle_timeout = {300, 0};
        if (select(0, &readable, NULL, NULL, &idle_timeout) <= 0) {
            return;
        }
        for (size_t i = 0; i < 2; ++i) {
            if (!FD_ISSET(peers[i], &readable)) {
                continue;
            }
            const int received = recv(peers[i], buffer, sizeof buffer, 0);
            if (received < 0) {
                return;
            }
            if (!received) {
                shutdown(peers[1 - i], SD_SEND);
                open[i] = FALSE;
            } else if (!send_all(peers[1 - i], buffer, (size_t)received)) {
                return;
            }
        }
    }
}

static BOOL read_request(SOCKET client, char header[8192])
{
    const ULONGLONG deadline = GetTickCount64() + IO_TIMEOUT_MS;
    for (size_t i = 0; i < 8191 && GetTickCount64() < deadline; ++i) {
        if (recv(client, header + i, 1, 0) != 1 || !header[i]) {
            return FALSE;
        }
        if (i >= 3 && memcmp(header + i - 3, "\r\n\r\n", 4) == 0) {
            header[i + 1] = '\0';
            char *line_end = strchr(header, '\r');
            *line_end = '\0';
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL forward_hello(SOCKET client, SOCKET upstream, const char *hostname)
{
    uint8_t record[TLS_RECORD_MAX];
    uint8_t output[TLS_RECORD_MAX + 5];
    if (!receive_all(client, record, 5) || record[0] != 22) {
        return FALSE;
    }
    const size_t payload_size = (size_t)record[3] * 256 + record[4];
    if (payload_size > sizeof record - 5 || !receive_all(client, record + 5, payload_size)) {
        return FALSE;
    }
    const size_t split_size = split_tls_record(record, payload_size + 5, hostname,
                                              output, sizeof output);
    return split_size && send_all(upstream, output, split_size);
}

static void handle_client(SOCKET client)
{
    set_timeouts(client);
    char request[8192];
    if (!read_request(client, request)) {
        return;
    }

    if (strncmp(request, "CONNECT ", 8) != 0) {
        send_text(client, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    char *hostname = request + 8;
    char *version = strchr(hostname, ' ');
    if (!version || (strcmp(version, " HTTP/1.1") != 0 && strcmp(version, " HTTP/1.0") != 0)) {
        return;
    }
    *version = '\0';
    char *port = strrchr(hostname, ':');
    if (!port || strcmp(port, ":443") != 0) {
        send_text(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    *port = '\0';
    if (!is_discord_hostname(hostname)) {
        send_text(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    }

    const SOCKET upstream = connect_discord(hostname);
    if (upstream == INVALID_SOCKET) {
        fprintf(stderr, "%s: encrypted DNS or upstream TCP connection failed.\n", hostname);
        send_text(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    static const char established[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
    if (send_all(client, established, sizeof established - 1) &&
        forward_hello(client, upstream, hostname)) {
        printf("%s: sent two TLS handshake records.\n", hostname);
        fflush(stdout);
        relay(client, upstream);
    } else {
        fprintf(stderr, "%s: could not relay an eligible TLS ClientHello.\n", hostname);
    }
    closesocket(upstream);
}

static unsigned __stdcall serve_client(void *context)
{
    const SOCKET client = (SOCKET)(uintptr_t)context;
    handle_client(client);
    closesocket(client);
    InterlockedDecrement(&clients);
    return 0;
}

static int serve(BOOL launch_discord)
{
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        fprintf(stderr, "Opening the proxy socket failed (Winsock %d).\n", WSAGetLastError());
        return 1;
    }
    struct sockaddr_in loopback = {0};
    loopback.sin_family = AF_INET;
    loopback.sin_port = htons(NOPEDPI_PROXY_PORT);
    loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const BOOL exclusive = TRUE;
    if (setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   (const char *)&exclusive, sizeof exclusive) ||
        bind(listener, (const struct sockaddr *)&loopback, sizeof loopback) ||
        listen(listener, MAX_CLIENTS)) {
        fprintf(stderr, "Cannot listen on 127.0.0.1:%d (Winsock %d).\n",
                NOPEDPI_PROXY_PORT, WSAGetLastError());
        closesocket(listener);
        return 1;
    }

    printf("Discord HTTPS proxy listening on 127.0.0.1:%d. Press Ctrl+C to stop.\n",
           NOPEDPI_PROXY_PORT);
    fflush(stdout);
    if (launch_discord && launch_discord_through_proxy()) {
        closesocket(listener);
        return 1;
    }
    for (;;) {
        const SOCKET client = accept(listener, NULL, NULL);
        if (client == INVALID_SOCKET) {
            fprintf(stderr, "Accepting a client failed (Winsock %d).\n", WSAGetLastError());
            break;
        }
        if (InterlockedIncrement(&clients) <= MAX_CLIENTS) {
            const uintptr_t thread = _beginthreadex(NULL, 0, serve_client,
                                                   (void *)(uintptr_t)client, 0, NULL);
            if (thread) {
                CloseHandle((HANDLE)thread);
                continue;
            }
        }
        closesocket(client);
        InterlockedDecrement(&clients);
    }
    closesocket(listener);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        puts("Usage: nopeDPI-proxy [--proxy-only | --resolve Discord-hostname]");
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--resolve") == 0) {
        uint32_t addresses[8];
        const size_t count = resolve_discord_ipv4(argv[2], addresses, 8);
        if (!count) {
            fputs("Encrypted DNS did not return a supported Discord IPv4 address.\n", stderr);
            return 1;
        }
        for (size_t i = 0; i < count; ++i) {
            char address[INET_ADDRSTRLEN];
            if (InetNtopA(AF_INET, &addresses[i], address, sizeof address)) {
                puts(address);
            }
        }
        return 0;
    }
    const BOOL proxy_only = argc == 2 && strcmp(argv[1], "--proxy-only") == 0;
    if (argc != 1 && !proxy_only) {
        fputs("Use nopeDPI-proxy --help for usage.\n", stderr);
        return 2;
    }

    WSADATA data;
    const int error = WSAStartup(MAKEWORD(2, 2), &data);
    if (error) {
        fprintf(stderr, "Starting Winsock failed (Winsock %d).\n", error);
        return 1;
    }
    const int result = serve(!proxy_only);
    WSACleanup();
    DWORD attached_process;
    DWORD input_mode;
    if (result && argc == 1 && GetConsoleProcessList(&attached_process, 1) == 1 &&
        GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &input_mode)) {
        fputs("Press Enter to close.\n", stderr);
        (void)getchar();
    }
    return result;
}
