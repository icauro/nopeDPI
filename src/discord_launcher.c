#include <windows.h>
#include <tlhelp32.h>

#include <stdbool.h>
#include <stdio.h>
#include <wchar.h>

#include "discord_launcher.h"

enum { PATH_CAPACITY = 1024, COMMAND_CAPACITY = PATH_CAPACITY + 128 };

static bool find_discord(wchar_t folder[PATH_CAPACITY], wchar_t path[PATH_CAPACITY])
{
    wchar_t app_data[PATH_CAPACITY];
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", app_data, PATH_CAPACITY);
    if (!length || length >= PATH_CAPACITY || !*app_data) {
        return false;
    }

    wchar_t pattern[PATH_CAPACITY];
    if (swprintf(pattern, PATH_CAPACITY, L"%ls\\Discord\\app-*", app_data) < 0) {
        return false;
    }
    WIN32_FIND_DATAW entry;
    HANDLE search = FindFirstFileW(pattern, &entry);
    if (search == INVALID_HANDLE_VALUE) {
        return false;
    }

    FILETIME newest = {0};
    bool found = false;
    do {
        if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (found && CompareFileTime(&entry.ftLastWriteTime, &newest) <= 0)) {
            continue;
        }
        wchar_t candidate[PATH_CAPACITY];
        if (swprintf(candidate, PATH_CAPACITY, L"%ls\\Discord\\%ls\\Discord.exe",
                     app_data, entry.cFileName) < 0) {
            continue;
        }
        const DWORD attributes = GetFileAttributesW(candidate);
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }
        wcscpy_s(path, PATH_CAPACITY, candidate);
        newest = entry.ftLastWriteTime;
        found = true;
    } while (FindNextFileW(search, &entry));
    FindClose(search);
    if (found) {
        wcscpy_s(folder, PATH_CAPACITY, path);
        *wcsrchr(folder, L'\\') = L'\0';
    }
    return found;
}

// The caller needs to distinguish a process-list error from Discord being closed.
static int discord_running(void)
{
    HANDLE processes = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (processes == INVALID_HANDLE_VALUE) {
        return -1;
    }
    PROCESSENTRY32W entry = {.dwSize = sizeof entry};
    BOOL more = Process32FirstW(processes, &entry);
    while (more && _wcsicmp(entry.szExeFile, L"Discord.exe") != 0) {
        more = Process32NextW(processes, &entry);
    }
    const DWORD error = more ? ERROR_SUCCESS : GetLastError();
    CloseHandle(processes);
    return more ? 1 : error == ERROR_NO_MORE_FILES ? 0 : -1;
}

static int start_discord(const wchar_t *path, const wchar_t *folder)
{
    wchar_t proxy_url[32];
    wchar_t command[COMMAND_CAPACITY];
    if (swprintf(proxy_url, sizeof proxy_url / sizeof proxy_url[0],
                 L"http://127.0.0.1:%d", NOPEDPI_PROXY_PORT) < 0 ||
        swprintf(command, COMMAND_CAPACITY, L"\"%ls\" --proxy-server=%ls", path, proxy_url) < 0) {
        return 1;
    }
    // These settings apply to this process and its child, never to the user's
    // global Windows proxy configuration. The native updater reads the environment.
    if (!SetEnvironmentVariableW(L"HTTPS_PROXY", proxy_url) ||
        !SetEnvironmentVariableW(L"HTTP_PROXY", proxy_url) ||
        !SetEnvironmentVariableW(L"NO_PROXY", L"localhost,127.0.0.1")) {
        fprintf(stderr, "Setting Discord's proxy environment failed (Windows error %lu).\n",
                GetLastError());
        return 1;
    }

    STARTUPINFOW startup = {.cb = sizeof startup};
    PROCESS_INFORMATION process;
    if (!CreateProcessW(path, command, NULL, NULL, FALSE, 0, NULL, folder,
                        &startup, &process)) {
        fprintf(stderr, "Launching Discord failed (Windows error %lu).\n", GetLastError());
        return 1;
    }
    printf("Started Discord through nopeDPI (PID %lu).\n", process.dwProcessId);
    fflush(stdout);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}

int launch_discord_through_proxy(void)
{
    wchar_t folder[PATH_CAPACITY];
    wchar_t path[PATH_CAPACITY];
    if (!find_discord(folder, path)) {
        fputs("Could not find the stable Discord desktop installation.\n", stderr);
        return 1;
    }

    int running = discord_running();
    while (running > 0) {
        puts("Close Discord and quit it from the system tray if it is still running. Then press Enter here.");
        fflush(stdout);
        if (getchar() == EOF) {
            return 1;
        }
        running = discord_running();
    }
    if (running < 0) {
        fputs("Could not check for a running Discord process.\n", stderr);
        return 1;
    }
    return start_discord(path, folder);
}
