// The tray program: nopeDPI with a notification-area icon, menu and window
// instead of a console window. Started with --background, as at sign-in, it
// opens no window.

#include <windows.h>
#include <shellapi.h>
#include <objbase.h>

#include <stdint.h>
#include <stdio.h>
#include <wchar.h>

#include "autostart.h"
#include "capture.h"
#include "dns_fix.h"
#include "log.h"
#include "replies.h"
#include "sites.h"
#include "tray_log.h"
#include "tray_window.h"

enum {
    WM_TRAY = WM_APP + 1, // Events from the notification icon.
    WM_LOG_WAITING,       // Messages wait for the log view.
    WM_CAPTURE_ENDED,     // The capture thread finished; wparam is its result.
    WM_DNS_DONE,          // A DNS check or change finished.
    TRAY_ICON_ID = 1,
    STATUS_TIMER = 1,
    STATUS_INTERVAL_MS = 1000,
    EXIT_WAIT_MS = 5000
};

typedef enum {
    DNS_STARTUP_CHECK,
    DNS_CHECK,
    DNS_USE_QUAD9,
    DNS_USE_CLOUDFLARE,
    DNS_RESTORE
} DnsJob;

enum { ADAPTER_READ_INTERVAL_MS = 2000 };

static const wchar_t window_class[] = L"nopeDPI.Tray";
static const wchar_t settings_key[] = L"Software\\nopeDPI";

static HWND window; // The hidden window that owns the icon and runs commands.
static UINT taskbar_created;
static HICON icon; // Shows the state's color and the blocked handshake count.
static State icon_state = STATE_COUNT;
static unsigned long long icon_count;
static State state = STATE_PAUSED;
static HANDLE capture_claim;
static Options options;
static Options worker_options; // A copy that only the capture thread reads.
static HANDLE worker;
static bool restart;  // Start again with new options when the capture ends.
static bool autostart;
static volatile LONG dns_busy;
static volatile LONG dns_finding = DNS_NOT_CHECKED;
// What the connected adapters resolve names with, read while the window shows.
static AdapterDns adapters[MAX_SHOWN_ADAPTERS];
static size_t adapter_count;
static ULONGLONG adapters_read; // GetTickCount64 time, or 0 to read again.

// Draws a rounded square in the given color with short white text, smaller
// for longer text.
static HICON make_icon(COLORREF color, const wchar_t *text)
{
    const int size = GetSystemMetrics(SM_CXSMICON);
    const size_t text_length = wcslen(text);
    const int text_height = text_length <= 1 ? size * 3 / 4 : text_length == 2 ? size * 5 / 8
                                                                               : size / 2;
    HDC screen = GetDC(NULL);
    HDC dc = CreateCompatibleDC(screen);
    HBITMAP picture = CreateCompatibleBitmap(screen, size, size);
    HBITMAP mask = CreateBitmap(size, size, 1, 1, NULL);
    HFONT font = CreateFontW(-text_height, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    HBRUSH fill = CreateSolidBrush(color);
    const int corner = size / 3;
    HICON icon = NULL;
    if (dc && picture && mask && font && fill) {
        // Black mask pixels are drawn; white ones stay transparent.
        HGDIOBJ old_bitmap = SelectObject(dc, mask);
        HGDIOBJ old_pen = SelectObject(dc, GetStockObject(NULL_PEN));
        HGDIOBJ old_brush = SelectObject(dc, GetStockObject(BLACK_BRUSH));
        PatBlt(dc, 0, 0, size, size, WHITENESS);
        RoundRect(dc, 0, 0, size + 1, size + 1, corner, corner);

        SelectObject(dc, picture);
        PatBlt(dc, 0, 0, size, size, BLACKNESS);
        SelectObject(dc, fill);
        RoundRect(dc, 0, 0, size + 1, size + 1, corner, corner);
        HGDIOBJ old_font = SelectObject(dc, font);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        RECT area = {0, 0, size, size};
        DrawTextW(dc, text, (int)text_length, &area, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

        SelectObject(dc, old_font);
        SelectObject(dc, old_brush);
        SelectObject(dc, old_pen);
        SelectObject(dc, old_bitmap);
        ICONINFO parts = {TRUE, 0, 0, mask, picture};
        icon = CreateIconIndirect(&parts);
    }
    if (fill) {
        DeleteObject(fill);
    }
    if (font) {
        DeleteObject(font);
    }
    if (mask) {
        DeleteObject(mask);
    }
    if (picture) {
        DeleteObject(picture);
    }
    if (dc) {
        DeleteDC(dc);
    }
    ReleaseDC(NULL, screen);
    return icon ? icon : LoadIconW(NULL, IDI_APPLICATION);
}

static DWORD read_setting(const wchar_t *name, DWORD fallback)
{
    DWORD value;
    DWORD size = sizeof value;
    return RegGetValueW(HKEY_CURRENT_USER, settings_key, name, RRF_RT_REG_DWORD, NULL, &value,
                        &size) == ERROR_SUCCESS
               ? value
               : fallback;
}

static void write_setting(const wchar_t *name, DWORD value)
{
    RegSetKeyValueW(HKEY_CURRENT_USER, settings_key, name, REG_DWORD, &value, sizeof value);
}

static void load_settings(void)
{
    options = (Options){
        .block_quic = read_setting(L"BlockQuic", 1) != 0,
        .udp_decoys = read_setting(L"UdpDecoys", 1) != 0,
    };
    // Zero learns a method per site; otherwise it is one more than the method.
    const DWORD method = read_setting(L"Method", 0);
    if (method >= 1 && method <= METHOD_COUNT) {
        options.fixed = true;
        options.method = (Method)(method - 1);
    }
}

static void save_settings(void)
{
    write_setting(L"BlockQuic", options.block_quic);
    write_setting(L"UdpDecoys", options.udp_decoys);
    write_setting(L"Method", options.fixed ? (DWORD)options.method + 1 : 0);
}

static void describe_status(wchar_t *text, size_t size)
{
    static const wchar_t *const names[STATE_COUNT] = {L"on", L"paused",
                                                      L"stopped by an error"};
    unsigned long long answered;
    unsigned long long blocked;
    count_replies(&answered, &blocked);
    swprintf(text, size, L"nopeDPI is %ls\n%llu connections helped, %llu blocked",
             names[state], split_handshakes(), blocked);
}

// Redraws the icon when the state or the blocked handshake count changed.
// It shows N until a handshake is blocked, then the count.
static void refresh_icon(void)
{
    unsigned long long answered;
    unsigned long long blocked;
    count_replies(&answered, &blocked);
    if (icon && state == icon_state && blocked == icon_count) {
        return;
    }
    wchar_t text[4] = L"N";
    if (blocked > 99) {
        wcscpy(text, L"99+");
    } else if (blocked) {
        swprintf(text, sizeof text / sizeof text[0], L"%llu", blocked);
    }
    // The shell keeps its own copy of an icon it shows.
    HICON drawn = make_icon(state_colors[state], text);
    if (icon) {
        DestroyIcon(icon);
    }
    icon = drawn;
    icon_state = state;
    icon_count = blocked;
}

static NOTIFYICONDATAW icon_data(UINT flags)
{
    refresh_icon();
    NOTIFYICONDATAW data = {
        .cbSize = sizeof data,
        .hWnd = window,
        .uID = TRAY_ICON_ID,
        .uFlags = flags,
        .uCallbackMessage = WM_TRAY,
        .hIcon = icon,
    };
    describe_status(data.szTip, sizeof data.szTip / sizeof data.szTip[0]);
    return data;
}

static void add_tray_icon(void)
{
    NOTIFYICONDATAW data = icon_data(NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP);
    if (Shell_NotifyIconW(NIM_ADD, &data)) {
        data.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &data);
    }
}

static void refresh_window(void)
{
    if (!main_window_visible()) {
        return;
    }
    const ULONGLONG now = GetTickCount64();
    if (!adapters_read || now - adapters_read >= ADAPTER_READ_INTERVAL_MS) {
        adapter_count = read_adapter_dns(adapters, MAX_SHOWN_ADAPTERS);
        adapters_read = now;
    }
    WindowView view = {
        .state = state,
        .capturing = worker != NULL,
        .split = split_handshakes(),
        .options = options,
        .autostart = autostart,
        .dns_busy = InterlockedCompareExchange(&dns_busy, 0, 0) != 0,
        .dns = (DnsFinding)InterlockedCompareExchange(&dns_finding, 0, 0),
    };
    memcpy(view.adapters, adapters, adapter_count * sizeof adapters[0]);
    view.adapter_count = adapter_count;
    count_replies(&view.answered, &view.blocked);
    update_main_window(&view);
}

// Shows the window with the adapters' DNS read afresh.
static void open_window(Tab tab)
{
    show_main_window(tab);
    adapters_read = 0;
    refresh_window();
}

// Brings the icon, its tooltip and the window up to date. The icon is added
// again when it is missing, as when nopeDPI started at sign-in before the
// notification area was ready, so the status timer retries every second.
static void update_tray_icon(void)
{
    NOTIFYICONDATAW data = icon_data(NIF_ICON | NIF_TIP | NIF_SHOWTIP);
    if (!Shell_NotifyIconW(NIM_MODIFY, &data)) {
        add_tray_icon();
    }
    refresh_window();
}

static void set_state(State new_state)
{
    state = new_state;
    update_tray_icon();
}

static DWORD WINAPI run_capture_thread(void *context)
{
    (void)context;
    const int result = capture_packets(worker_options, NULL);
    PostMessageW(window, WM_CAPTURE_ENDED, (WPARAM)result, 0);
    return 0;
}

static void start_capture(void)
{
    // The console version may hold the capture; it can be closed and
    // filtering resumed from the menu.
    if (!capture_claim && !(capture_claim = claim_capture())) {
        set_state(STATE_FAILED);
        return;
    }
    worker_options = options;
    worker = CreateThread(NULL, 0, run_capture_thread, NULL, 0, NULL);
    if (!worker) {
        log_message(LOG_ERROR, "Starting the capture thread failed (Windows error %lu).",
                    GetLastError());
        set_state(STATE_FAILED);
        return;
    }
    set_state(STATE_RUNNING);
}

static void capture_ended(int result)
{
    if (!worker) {
        return;
    }
    WaitForSingleObject(worker, INFINITE);
    CloseHandle(worker);
    worker = NULL;
    if (restart) {
        restart = false;
        start_capture();
    } else if (state == STATE_PAUSED) {
        log_message(LOG_INFO, "Filtering paused.");
    } else {
        log_message(LOG_ERROR, "Filtering stopped%s. The log above has the details.",
                    result ? " after an error" : "");
        set_state(STATE_FAILED);
    }
}

static void toggle_pause(void)
{
    if (worker) {
        restart = false;
        set_state(STATE_PAUSED);
        stop_capture();
    } else {
        log_message(LOG_INFO, "Filtering resumed.");
        start_capture();
    }
}

// Saves changed options and restarts a running capture so they apply.
static void apply_options(void)
{
    save_settings();
    if (worker) {
        restart = true;
        stop_capture();
    }
}

// Checks DNS answers without asking anything; the window and the DNS menu
// show what the check found.
static void check_dns(void)
{
    const bool faked = offer_dns_fix(NULL);
    InterlockedExchange(&dns_finding, faked ? DNS_FAKED : DNS_MATCHES);
}

static DWORD WINAPI run_dns_job(void *context)
{
    const DnsJob job = (DnsJob)(INT_PTR)context;
    switch (job) {
    case DNS_STARTUP_CHECK:
        check_dns();
        break;
    case DNS_CHECK:
        log_message(LOG_INFO, "Checking DNS answers for the known sites.");
        check_dns();
        if (dns_finding == DNS_MATCHES) {
            log_message(LOG_NOTICE, "DNS answers for the known sites match encrypted DNS.");
        }
        break;
    case DNS_USE_QUAD9:
    case DNS_USE_CLOUDFLARE: {
        const DnsProvider provider = job == DNS_USE_QUAD9 ? PROVIDER_QUAD9 : PROVIDER_CLOUDFLARE;
        log_message(LOG_INFO, "Switching network adapters to %s DNS over HTTPS:",
                    provider_name(provider));
        if (use_dns(provider)) {
            log_message(LOG_NOTICE, "DNS now uses %s over HTTPS. Restart your browser and apps.",
                        provider_name(provider));
        } else {
            log_message(LOG_NOTICE, "Some adapters kept their DNS.");
        }
        check_dns();
        break;
    }
    case DNS_RESTORE:
        log_message(LOG_INFO, "Switching network adapters back to the network's DNS:");
        log_message(LOG_NOTICE, restore_dns() ? "DNS uses the network's servers again."
                                              : "Some adapters kept their DNS.");
        check_dns();
        break;
    }
    InterlockedExchange(&dns_busy, 0);
    PostMessageW(window, WM_DNS_DONE, 0, 0);
    return 0;
}

static void start_dns_job(DnsJob job)
{
    if (InterlockedExchange(&dns_busy, 1)) {
        log_message(LOG_NOTICE, "A DNS check or change is still running.");
        return;
    }
    HANDLE thread = CreateThread(NULL, 0, run_dns_job, (void *)(INT_PTR)job, 0, NULL);
    if (thread) {
        CloseHandle(thread);
    } else {
        InterlockedExchange(&dns_busy, 0);
        log_message(LOG_ERROR, "Starting the DNS thread failed (Windows error %lu).",
                    GetLastError());
    }
    refresh_window();
}

static void add_item(HMENU menu, UINT command, const wchar_t *label, bool checked)
{
    AppendMenuW(menu, MF_STRING | (checked ? MF_CHECKED : MF_UNCHECKED), command, label);
}

static HMENU build_menu(void)
{
    HMENU menu = CreatePopupMenu();
    HMENU methods = CreatePopupMenu();
    HMENU dns = CreatePopupMenu();
    if (!menu || !methods || !dns) {
        DestroyMenu(methods);
        DestroyMenu(dns);
        DestroyMenu(menu);
        return NULL;
    }
    wchar_t status[128];
    describe_status(status, sizeof status / sizeof status[0]);
    *wcschr(status, L'\n') = L'\0';
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, status);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    add_item(menu, CMD_OPEN, L"Open nopeDPI", false);
    add_item(menu, CMD_SHOW_LOG, L"Show log", false);
    add_item(menu, CMD_PAUSE, worker ? L"Pause" : L"Resume", false);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    add_item(menu, CMD_BLOCK_QUIC, L"Make browsers use connections nopeDPI can help",
             options.block_quic);
    add_item(menu, CMD_UDP_DECOYS, L"Help calls connect", options.udp_decoys);
    add_item(methods, CMD_LEARN_METHODS, L"Automatic (recommended)", false);
    AppendMenuW(methods, MF_SEPARATOR, 0, NULL);
    for (int method = 0; method < METHOD_COUNT; ++method) {
        wchar_t item[64];
        swprintf(item, 64, L"Always %ls", method_labels[method]);
        add_item(methods, CMD_FIRST_METHOD + method, item, false);
    }
    const UINT chosen = options.fixed ? CMD_FIRST_METHOD + options.method : CMD_LEARN_METHODS;
    CheckMenuRadioItem(methods, CMD_LEARN_METHODS, CMD_FIRST_METHOD + METHOD_COUNT - 1, chosen,
                       MF_BYCOMMAND);
    AppendMenuW(menu, MF_POPUP, (UINT_PTR)methods, L"How to hide site names");

    const UINT dns_flags = InterlockedCompareExchange(&dns_busy, 0, 0) ? MF_GRAYED : 0;
    AppendMenuW(dns, MF_STRING | dns_flags, CMD_DNS_QUAD9, L"Use Quad9 (encrypted)");
    AppendMenuW(dns, MF_STRING | dns_flags, CMD_DNS_CLOUDFLARE, L"Use Cloudflare (encrypted)");
    AppendMenuW(dns, MF_STRING | dns_flags, CMD_DNS_RESTORE, L"Use the network's DNS");
    AppendMenuW(dns, MF_SEPARATOR, 0, NULL);
    AppendMenuW(dns, MF_STRING | dns_flags, CMD_DNS_CHECK, L"Check for faked DNS again");
    AppendMenuW(menu, MF_POPUP, (UINT_PTR)dns,
                InterlockedCompareExchange(&dns_finding, 0, 0) == DNS_FAKED
                    ? L"DNS (your network fakes answers)"
                    : L"DNS");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    add_item(menu, CMD_AUTOSTART, L"Start with Windows", autostart);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    add_item(menu, CMD_EXIT, L"Exit nopeDPI", false);
    SetMenuDefaultItem(menu, CMD_OPEN, FALSE);
    return menu;
}

// Toggles and method choices leave the menu open, so several can be changed
// in a row.
static bool keeps_menu_open(UINT command)
{
    return command == CMD_PAUSE || command == CMD_BLOCK_QUIC || command == CMD_UDP_DECOYS ||
           command == CMD_LEARN_METHODS || command == CMD_AUTOSTART ||
           (command >= CMD_FIRST_METHOD && command < CMD_FIRST_METHOD + METHOD_COUNT);
}

static void run_command(UINT command);

static void show_menu(int x, int y)
{
    UINT command;
    do {
        HMENU menu = build_menu();
        if (!menu) {
            return;
        }
        // The menu closes on a click elsewhere only when its window is in front.
        SetForegroundWindow(window);
        command = (UINT)TrackPopupMenuEx(menu,
                                         TPM_RIGHTBUTTON | TPM_RIGHTALIGN | TPM_BOTTOMALIGN |
                                             TPM_RETURNCMD | TPM_NONOTIFY,
                                         x, y, window, NULL);
        PostMessageW(window, WM_NULL, 0, 0);
        DestroyMenu(menu);
        if (command) {
            run_command(command);
        }
    } while (command && keeps_menu_open(command) && IsWindow(window));
}

static void exit_program(void)
{
    if (worker) {
        restart = false;
        stop_capture();
        if (WaitForSingleObject(worker, EXIT_WAIT_MS) == WAIT_OBJECT_0) {
            CloseHandle(worker);
            worker = NULL;
        }
    }
    NOTIFYICONDATAW data = icon_data(0);
    Shell_NotifyIconW(NIM_DELETE, &data);
    DestroyWindow(window);
}

static void run_command(UINT command)
{
    switch (command) {
    case CMD_PAUSE:
        toggle_pause();
        break;
    case CMD_OPEN:
        open_window(TAB_COUNT);
        break;
    case CMD_SHOW_LOG:
        open_window(TAB_LOG);
        break;
    case CMD_BLOCK_QUIC:
        options.block_quic = !options.block_quic;
        apply_options();
        break;
    case CMD_UDP_DECOYS:
        options.udp_decoys = !options.udp_decoys;
        apply_options();
        break;
    case CMD_LEARN_METHODS:
        options.fixed = false;
        apply_options();
        break;
    case CMD_DNS_QUAD9:
        start_dns_job(DNS_USE_QUAD9);
        break;
    case CMD_DNS_CLOUDFLARE:
        start_dns_job(DNS_USE_CLOUDFLARE);
        break;
    case CMD_DNS_RESTORE:
        start_dns_job(DNS_RESTORE);
        break;
    case CMD_DNS_CHECK:
        start_dns_job(DNS_CHECK);
        break;
    case CMD_AUTOSTART:
        if (set_autostart(!autostart)) {
            autostart = !autostart;
        }
        break;
    case CMD_EXIT:
        exit_program();
        break;
    default:
        if (command >= CMD_FIRST_METHOD && command < CMD_FIRST_METHOD + METHOD_COUNT) {
            options.fixed = true;
            options.method = (Method)(command - CMD_FIRST_METHOD);
            apply_options();
        }
        break;
    }
    refresh_window();
}

static LRESULT CALLBACK tray_window_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_TRAY:
        switch (LOWORD(lparam)) {
        case WM_CONTEXTMENU:
            show_menu((short)LOWORD(wparam), (short)HIWORD(wparam));
            break;
        case NIN_SELECT:
        case NIN_KEYSELECT:
            open_window(TAB_COUNT);
            break;
        }
        return 0;
    case WM_LOG_WAITING:
        flush_log();
        return 0;
    case WM_CAPTURE_ENDED:
        capture_ended((int)wparam);
        refresh_window();
        return 0;
    case WM_DNS_DONE:
        adapters_read = 0;
        refresh_window();
        return 0;
    case WM_COMMAND:
        run_command(LOWORD(wparam));
        return 0;
    case WM_TIMER:
        update_tray_icon();
        return 0;
    case WM_ENDSESSION:
        if (wparam) {
            exit_program();
        }
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        if (message == taskbar_created && taskbar_created) {
            add_tray_icon(); // Explorer restarted and lost the icon.
            return 0;
        }
        return DefWindowProcW(hwnd, message, wparam, lparam);
    }
}

static bool create_tray_window(HINSTANCE instance)
{
    const WNDCLASSEXW window_type = {
        .cbSize = sizeof window_type,
        .lpfnWndProc = tray_window_proc,
        .hInstance = instance,
        .lpszClassName = window_class,
    };
    if (!RegisterClassExW(&window_type)) {
        return false;
    }
    // A hidden top-level window, because message-only windows miss the
    // TaskbarCreated broadcast.
    window = CreateWindowExW(0, window_class, L"nopeDPI", WS_OVERLAPPED, 0, 0, 0, 0, NULL, NULL,
                             instance, NULL);
    if (!window) {
        return false;
    }
    // nopeDPI runs as administrator, so Windows blocks Explorer's broadcast
    // unless this window accepts it.
    if (taskbar_created) {
        ChangeWindowMessageFilterEx(window, taskbar_created, MSGFLT_ALLOW, NULL);
    }
    return true;
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command_line, int show)
{
    (void)previous;
    (void)show;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        return 1;
    }
    // A second start opens the running copy's window instead.
    HWND running = FindWindowW(window_class, NULL);
    if (running) {
        PostMessageW(running, WM_COMMAND, CMD_OPEN, 0);
        CoUninitialize();
        return 0;
    }
    HICON window_icon = make_icon(state_colors[STATE_RUNNING], L"N");
    taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

    int result = 1;
    if (!create_tray_window(instance) ||
        !create_main_window(instance, window_icon, window)) {
        // Without its windows the program has no other way to report.
        MessageBoxW(NULL, L"Cannot create the nopeDPI windows.", L"nopeDPI", MB_ICONERROR);
    } else {
        start_log(window, WM_LOG_WAITING);
        load_settings();
        log_message(LOG_INFO, "%zu sites known.", load_site_lists());
        autostart = autostart_enabled();
        add_tray_icon();
        start_capture();
        start_dns_job(DNS_STARTUP_CHECK);
        SetTimer(window, STATUS_TIMER, STATUS_INTERVAL_MS, NULL);
        if (!wcsstr(command_line, L"--background")) {
            open_window(TAB_STATUS);
        }

        MSG message;
        while (GetMessageW(&message, NULL, 0, 0) > 0) {
            if (!main_window_message(&message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        result = (int)message.wParam;
        if (capture_claim) {
            CloseHandle(capture_claim);
        }
    }

    DestroyIcon(window_icon);
    if (icon) {
        DestroyIcon(icon);
    }
    CoUninitialize();
    return result;
}
