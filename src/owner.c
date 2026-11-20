#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

#include <stdlib.h>
#include <wchar.h>

#include "owner.h"
#include "divert.h"

static DWORD tcp_owner(const WINDIVERT_IPHDR *ip, const WINDIVERT_TCPHDR *tcp)
{
    MIB_TCPTABLE_OWNER_PID *table = NULL;
    DWORD bytes = 0;
    DWORD pid = 0;
    // Windows can add more connections between measuring and fetching the table.
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        const DWORD status = GetExtendedTcpTable(table, &bytes, FALSE, AF_INET,
                                                TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (status == NO_ERROR) {
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const MIB_TCPROW_OWNER_PID *row = &table->table[i];
                if (row->dwState == MIB_TCP_STATE_ESTAB &&
                    row->dwLocalAddr == ip->SrcAddr && row->dwRemoteAddr == ip->DstAddr &&
                    (uint16_t)row->dwLocalPort == tcp->SrcPort &&
                    (uint16_t)row->dwRemotePort == tcp->DstPort) {
                    pid = row->dwOwningPid;
                    break;
                }
            }
            break;
        }
        if (status != ERROR_INSUFFICIENT_BUFFER) {
            break;
        }
        MIB_TCPTABLE_OWNER_PID *larger = realloc(table, bytes);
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
    PWINDIVERT_IPHDR ip;
    PWINDIVERT_TCPHDR tcp;
    if (!parse_tcp(packet, size, &ip, &tcp)) {
        return owner;
    }
    if (!WinDivertHelperFormatIPv4Address(WinDivertHelperNtohl(ip->DstAddr),
                                          owner.destination, sizeof owner.destination)) {
        owner.destination[0] = '\0';
    }
    owner.pid = tcp_owner(ip, tcp);
    if (owner.pid) {
        describe_process(&owner);
    }
    return owner;
}
