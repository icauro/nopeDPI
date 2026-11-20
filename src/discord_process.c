#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <windivert.h>

#include <stdlib.h>
#include <wchar.h>

#include "discord_process.h"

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

static BOOL is_discord_process(DWORD pid)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return FALSE;
    }

    wchar_t path[1024];
    DWORD length = sizeof path / sizeof path[0];
    const BOOL queried = QueryFullProcessImageNameW(process, 0, path, &length);
    CloseHandle(process);
    if (!queried) {
        return FALSE;
    }

    // Stable Discord uses Discord\app-<version>\Discord.exe.
    wchar_t *exe = wcsrchr(path, L'\\');
    if (!exe || _wcsicmp(exe + 1, L"Discord.exe") != 0) {
        return FALSE;
    }
    *exe = L'\0';
    wchar_t *version = wcsrchr(path, L'\\');
    if (!version || _wcsnicmp(version + 1, L"app-", 4) != 0 || !version[5]) {
        return FALSE;
    }
    *version = L'\0';
    const wchar_t *directory = wcsrchr(path, L'\\');
    return directory && _wcsicmp(directory + 1, L"Discord") == 0;
}

uint32_t find_discord_owner(const uint8_t *packet, size_t size, char destination[16])
{
    PWINDIVERT_IPHDR ip;
    PWINDIVERT_TCPHDR tcp;
    if (!WinDivertHelperParsePacket(packet, (UINT)size, &ip, NULL, NULL, NULL,
                                   NULL, &tcp, NULL, NULL, NULL, NULL, NULL) ||
        !ip || !tcp) {
        return 0;
    }

    const DWORD pid = tcp_owner(ip, tcp);
    if (!pid || !is_discord_process(pid)) {
        return 0;
    }
    if (!WinDivertHelperFormatIPv4Address(WinDivertHelperNtohl(ip->DstAddr), destination, 16)) {
        destination[0] = '\0';
    }
    return pid;
}
