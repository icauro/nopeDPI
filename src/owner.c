#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "owner.h"
#include "divert.h"

static DWORD find_pid(const void *table, const TcpPacket *packet)
{
    if (packet->ipv6) {
        const MIB_TCP6TABLE_OWNER_PID *rows = table;
        for (DWORD i = 0; i < rows->dwNumEntries; ++i) {
            const MIB_TCP6ROW_OWNER_PID *row = &rows->table[i];
            if (row->dwState == MIB_TCP_STATE_ESTAB &&
                memcmp(row->ucLocalAddr, packet->source, 16) == 0 &&
                memcmp(row->ucRemoteAddr, packet->destination, 16) == 0 &&
                (uint16_t)row->dwLocalPort == packet->source_port &&
                (uint16_t)row->dwRemotePort == packet->destination_port) {
                return row->dwOwningPid;
            }
        }
        return 0;
    }
    const MIB_TCPTABLE_OWNER_PID *rows = table;
    for (DWORD i = 0; i < rows->dwNumEntries; ++i) {
        const MIB_TCPROW_OWNER_PID *row = &rows->table[i];
        if (row->dwState == MIB_TCP_STATE_ESTAB &&
            row->dwLocalAddr == packet->source[0] &&
            row->dwRemoteAddr == packet->destination[0] &&
            (uint16_t)row->dwLocalPort == packet->source_port &&
            (uint16_t)row->dwRemotePort == packet->destination_port) {
            return row->dwOwningPid;
        }
    }
    return 0;
}

static DWORD tcp_owner(const TcpPacket *packet)
{
    void *table = NULL;
    DWORD bytes = 0;
    DWORD pid = 0;
    // Windows can add more connections between measuring and fetching the table.
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        const DWORD status = GetExtendedTcpTable(table, &bytes, FALSE,
                                                packet->ipv6 ? AF_INET6 : AF_INET,
                                                TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (status == NO_ERROR) {
            pid = find_pid(table, packet);
            break;
        }
        if (status != ERROR_INSUFFICIENT_BUFFER) {
            break;
        }
        void *larger = realloc(table, bytes);
        if (!larger) {
            break;
        }
        table = larger;
    }
    free(table);
    return pid;
}

// Stable Discord uses Discord\app-<version>\Discord.exe.
static bool is_discord_path(wchar_t *path)
{
    wchar_t *exe = wcsrchr(path, L'\\');
    if (!exe || _wcsicmp(exe + 1, L"Discord.exe") != 0) {
        return false;
    }
    *exe = L'\0';
    wchar_t *version = wcsrchr(path, L'\\');
    if (!version || _wcsnicmp(version + 1, L"app-", 4) != 0 || !version[5]) {
        return false;
    }
    *version = L'\0';
    const wchar_t *directory = wcsrchr(path, L'\\');
    return directory && _wcsicmp(directory + 1, L"Discord") == 0;
}

static void describe_process(Owner *owner)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, owner->pid);
    if (!process) {
        return;
    }
    wchar_t path[1024];
    DWORD length = sizeof path / sizeof path[0];
    const BOOL queried = QueryFullProcessImageNameW(process, 0, path, &length);
    CloseHandle(process);
    if (!queried) {
        return;
    }

    const wchar_t *exe = wcsrchr(path, L'\\');
    if (!WideCharToMultiByte(CP_UTF8, 0, exe ? exe + 1 : path, -1,
                             owner->exe, sizeof owner->exe, NULL, NULL)) {
        owner->exe[0] = '\0';
    }
    owner->discord = is_discord_path(path);
}

Owner find_owner(const uint8_t *packet, size_t size)
{
    Owner owner = {0};
    TcpPacket tcp;
    if (!parse_tcp(packet, size, &tcp)) {
        return owner;
    }
    owner.ipv6 = tcp.ipv6;
    format_address(tcp.ipv6, tcp.destination, owner.destination);
    owner.pid = tcp_owner(&tcp);
    if (owner.pid) {
        describe_process(&owner);
    }
    return owner;
}
