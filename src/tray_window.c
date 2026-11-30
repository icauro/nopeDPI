#include "tray_window.h"

#include <commctrl.h>
#include <uxtheme.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "log.h"
#include "tray_log.h"

// Use the current look for buttons, check boxes and tabs.
#pragma comment(linker, "\"/manifestdependency:type='win32' "                                   \
                        "name='Microsoft.Windows.Common-Controls' version='6.0.0.0' "           \
                        "processorArchitecture='*' publicKeyToken='6595b64144ccf1df' "          \
                        "language='*'\"")

enum { ID_TABS = 1000, ID_METHOD_LIST, ID_SITE_LIST, ID_SITE_METHOD, ID_FORGET, MAX_CONTROLS = 32 };

const COLORREF state_colors[STATE_COUNT] = {RGB(22, 128, 61), RGB(110, 110, 110),
                                            RGB(196, 43, 28)};
const wchar_t *const method_labels[METHOD_COUNT] = {L"Split", L"TTL decoy", L"All decoys",
                                                    L"Disorder", L"Two TLS records"};
_Static_assert(METHOD_COUNT == 5, "Give every method a label.");

static const wchar_t window_class[] = L"nopeDPI.Window";
static const wchar_t page_class[] = L"nopeDPI.Page";
static const wchar_t *const tab_names[TAB_COUNT] = {L"Status", L"Sites", L"Settings", L"Log"};

static HWND window;
static HWND commands; // Receives the commands that the controls send.
static HWND tabs;
static HWND pages[TAB_COUNT]; // One window per tab holds its controls.
static HWND state_label, counts_label, pause_button;
static HWND dns_heading, dns_label, check_button;
// One line per adapter, with a mark that shows whether its DNS is safe.
enum { DNS_LINES = 2 };
static HWND dns_marks[DNS_LINES], dns_lines[DNS_LINES];
static bool dns_safe[DNS_LINES];
static HWND quad9_button, cloudflare_button, restore_button;
static HWND closing_note, exit_button;
static HWND quic_box, decoys_box, autostart_box, method_label, method_list, settings_note;
static HWND sites_note, site_list, site_method_label, site_method_list, forget_button;
static HWND log_view;
static HFONT text_font, heading_font, state_font, mark_font;
static UINT dpi = 96;
static Tab shown_tab = TAB_STATUS;
static State shown_state = STATE_PAUSED;

// The Sites tab's rows, sorted by name.
static SiteInfo shown_sites[SITE_LIMIT];
static size_t shown_site_count;
static unsigned long shown_site_changes = (unsigned long)-1;
static bool methods_fixed; // Every site uses one method, so the list does not apply.

// Every control on the pages, for setting fonts.
static HWND controls[MAX_CONTROLS];
static size_t control_count;

static int scale(int pixels)
{
    return MulDiv(pixels, (int)dpi, 96);
}

static HWND add_control(Tab tab, const wchar_t *type, const wchar_t *text, DWORD style, int id)
{
    HWND control = CreateWindowExW(0, type, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0,
                                   pages[tab], (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    if (control && control_count < MAX_CONTROLS) {
        controls[control_count++] = control;
    }
    return control;
}

static HWND add_button(Tab tab, const wchar_t *text, int command)
{
    return add_control(tab, L"BUTTON", text, WS_TABSTOP | BS_PUSHBUTTON, command);
}

static HWND add_check_box(Tab tab, const wchar_t *text, int command)
{
    // The tray program decides the checks, so the boxes do not toggle themselves.
    return add_control(tab, L"BUTTON", text, WS_TABSTOP | BS_CHECKBOX, command);
}

static HWND add_label(Tab tab, const wchar_t *text, DWORD style)
{
    return add_control(tab, L"STATIC", text, SS_NOPREFIX | style, 0);
}

static void make_fonts(void)
{
    NONCLIENTMETRICSW metrics = {.cbSize = sizeof metrics};
    LOGFONTW text = {.lfHeight = -scale(12), .lfWeight = FW_NORMAL, .lfFaceName = L"Segoe UI"};
    if (SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0, dpi)) {
        text = metrics.lfMessageFont;
    }
    LOGFONTW heading = text;
    heading.lfWeight = FW_SEMIBOLD;
    LOGFONTW large = heading;
    large.lfHeight = text.lfHeight * 5 / 3;

    // Windows 11's icon font draws the marks smoothly at any size.
    LOGFONTW mark = {.lfHeight = text.lfHeight * 4 / 3, .lfCharSet = DEFAULT_CHARSET,
                     .lfQuality = CLEARTYPE_QUALITY, .lfFaceName = L"Segoe Fluent Icons"};

    HFONT old[] = {text_font, heading_font, state_font, mark_font};
    text_font = CreateFontIndirectW(&text);
    heading_font = CreateFontIndirectW(&heading);
    state_font = CreateFontIndirectW(&large);
    mark_font = CreateFontIndirectW(&mark);
    SendMessageW(tabs, WM_SETFONT, (WPARAM)text_font, FALSE);
    SendMessageW(tabs, TCM_SETPADDING, 0, MAKELPARAM(scale(14), scale(5)));
    for (size_t i = 0; i < control_count; ++i) {
        SendMessageW(controls[i], WM_SETFONT, (WPARAM)text_font, FALSE);
    }
    SendMessageW(state_label, WM_SETFONT, (WPARAM)state_font, FALSE);
    for (size_t i = 0; i < DNS_LINES; ++i) {
        SendMessageW(dns_marks[i], WM_SETFONT, (WPARAM)mark_font, FALSE);
    }
    SendMessageW(dns_heading, WM_SETFONT, (WPARAM)heading_font, FALSE);
    set_log_dpi(dpi);
    for (size_t i = 0; i < sizeof old / sizeof old[0]; ++i) {
        if (old[i]) {
            DeleteObject(old[i]);
        }
    }
}

static void place(HWND control, int x, int y, int width, int height)
{
    MoveWindow(control, x, y, width, height, FALSE);
}

static void lay_out(void)
{
    RECT client;
    GetClientRect(window, &client);
    const int margin = scale(10);
    RECT page = {margin, margin, client.right - margin, client.bottom - margin};
    place(tabs, page.left, page.top, page.right - page.left, page.bottom - page.top);
    TabCtrl_AdjustRect(tabs, FALSE, &page);
    const int page_width = page.right - page.left;
    const int page_height = page.bottom - page.top;
    for (int tab = 0; tab < TAB_COUNT; ++tab) {
        place(pages[tab], page.left, page.top, page_width, page_height);
    }

    // The controls' positions are relative to their page.
    const int pad = scale(14);
    const int left = pad;
    const int top = pad;
    const int right = page_width - pad;
    const int bottom = page_height - pad;
    const int width = right - left;
    const int line = scale(20);
    const int button = scale(30);
    const int gap = scale(8);

    int y = top;
    place(state_label, left, y, width, scale(34));
    y += scale(38);
    place(counts_label, left, y, width, line);
    y += line + gap;
    place(pause_button, left, y, scale(150), button);
    y += button + scale(26);
    place(dns_heading, left, y, width, line);
    y += line + scale(4);
    for (size_t i = 0; i < DNS_LINES; ++i) {
        place(dns_marks[i], left, y, scale(22), scale(24));
        place(dns_lines[i], left + scale(28), y + scale(2), width - scale(28), line);
        y += scale(26);
    }
    y += gap;
    int x = left;
    place(quad9_button, x, y, scale(150), button);
    x += scale(150) + gap;
    place(cloudflare_button, x, y, scale(170), button);
    x += scale(170) + gap;
    place(restore_button, x, y, scale(180), button);
    y += button + scale(12);
    place(dns_label, left, y + scale(5), width - scale(120) - gap, line);
    place(check_button, right - scale(120), y, scale(120), button);
    place(exit_button, right - scale(120), bottom - button, scale(120), button);
    place(closing_note, left, bottom - button, width - scale(130), button);

    y = top;
    place(quic_box, left, y, width, scale(24));
    y += scale(30);
    place(decoys_box, left, y, width, scale(24));
    y += scale(30);
    place(autostart_box, left, y, width, scale(24));
    y += scale(30) + gap;
    place(method_label, left, y + scale(4), scale(70), line);
    place(method_list, left + scale(76), y, scale(260), scale(220));
    y += scale(36) + gap;
    place(settings_note, left, y, width, line * 4);

    y = top;
    place(sites_note, left, y, width, line * 2);
    y += line * 2 + gap;
    const int row = bottom - button;
    place(site_list, left, y, width, row - gap - y);
    // The Note column takes the width the others leave.
    static const int column_widths[] = {180, 120, 170};
    RECT list;
    GetClientRect(site_list, &list);
    int note = list.right - GetSystemMetricsForDpi(SM_CXVSCROLL, dpi);
    for (int column = 0; column < 3; ++column) {
        ListView_SetColumnWidth(site_list, column, scale(column_widths[column]));
        note -= scale(column_widths[column]);
    }
    ListView_SetColumnWidth(site_list, 3, note > scale(120) ? note : scale(120));
    place(site_method_label, left, row + scale(5), scale(190), line);
    place(site_method_list, left + scale(196), row + scale(2), scale(180), scale(200));
    place(forget_button, right - scale(150), row, scale(150), button);

    place(log_view, 0, 0, page_width, page_height);
    RedrawWindow(window, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
}

static void show_tab(Tab tab)
{
    shown_tab = tab;
    TabCtrl_SetCurSel(tabs, tab);
    for (int page = 0; page < TAB_COUNT; ++page) {
        ShowWindow(pages[page], page == (int)tab ? SW_SHOWNA : SW_HIDE);
    }
    if (tab == TAB_LOG) {
        scroll_log_to_end();
    }
}

static bool create_controls(void)
{
    tabs = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS |
                                                       WS_TABSTOP,
                           0, 0, 0, 0, window, (HMENU)ID_TABS, GetModuleHandleW(NULL), NULL);
    if (!tabs) {
        return false;
    }
    for (int tab = 0; tab < TAB_COUNT; ++tab) {
        TCITEMW item = {.mask = TCIF_TEXT, .pszText = (wchar_t *)tab_names[tab]};
        TabCtrl_InsertItem(tabs, tab, &item);
        // Tab moves the keyboard focus into the page's controls.
        pages[tab] = CreateWindowExW(WS_EX_CONTROLPARENT, page_class, L"",
                                     WS_CHILD | WS_CLIPCHILDREN, 0, 0, 0, 0, window, NULL,
                                     GetModuleHandleW(NULL), NULL);
        if (!pages[tab]) {
            return false;
        }
    }

    state_label = add_label(TAB_STATUS, L"", 0);
    counts_label = add_label(TAB_STATUS, L"", 0);
    pause_button = add_button(TAB_STATUS, L"Pause filtering", CMD_PAUSE);
    dns_heading = add_label(TAB_STATUS, L"DNS", 0);
    for (size_t i = 0; i < DNS_LINES; ++i) {
        dns_marks[i] = add_label(TAB_STATUS, L"", SS_CENTER | SS_CENTERIMAGE);
        dns_lines[i] = add_label(TAB_STATUS, L"", SS_ENDELLIPSIS);
    }
    quad9_button = add_button(TAB_STATUS, L"Use Quad9", CMD_DNS_QUAD9);
    cloudflare_button = add_button(TAB_STATUS, L"Use Cloudflare", CMD_DNS_CLOUDFLARE);
    restore_button = add_button(TAB_STATUS, L"Use the network's DNS", CMD_DNS_RESTORE);
    dns_label = add_label(TAB_STATUS, L"", SS_ENDELLIPSIS);
    check_button = add_button(TAB_STATUS, L"Check sites", CMD_DNS_CHECK);
    closing_note = add_label(TAB_STATUS,
                             L"Closing this window keeps nopeDPI running in the notification "
                             L"area.",
                             SS_CENTERIMAGE);
    exit_button = add_button(TAB_STATUS, L"Exit nopeDPI", CMD_EXIT);

    quic_box = add_check_box(TAB_SETTINGS,
                             L"Block QUIC, so browsers use HTTPS over TCP, which nopeDPI handles",
                             CMD_BLOCK_QUIC);
    decoys_box = add_check_box(TAB_SETTINGS, L"Send decoys before voice and video calls",
                               CMD_UDP_DECOYS);
    autostart_box = add_check_box(TAB_SETTINGS, L"Start with Windows", CMD_AUTOSTART);
    method_label = add_label(TAB_SETTINGS, L"Method:", 0);
    method_list = add_control(TAB_SETTINGS, WC_COMBOBOXW, L"",
                              WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, ID_METHOD_LIST);
    SendMessageW(method_list, CB_ADDSTRING, 0, (LPARAM)L"Learn per site (recommended)");
    for (int method = 0; method < METHOD_COUNT; ++method) {
        SendMessageW(method_list, CB_ADDSTRING, 0, (LPARAM)method_labels[method]);
    }
    settings_note = add_label(
        TAB_SETTINGS,
        L"Changes apply at once. Learning per site starts every site with a split and moves a "
        L"site that stays blocked to stronger methods. Choose one method to use it for every "
        L"site.",
        0);

    sites_note = add_label(TAB_SITES, L"", 0);
    site_list = add_control(TAB_SITES, WC_LISTVIEWW, L"",
                            WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SINGLESEL |
                                LVS_SHOWSELALWAYS,
                            ID_SITE_LIST);
    ListView_SetExtendedListViewStyle(site_list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    SetWindowTheme(site_list, L"Explorer", NULL);
    static const wchar_t *const column_names[] = {L"Site", L"Method", L"Source", L"Note"};
    for (int column = 0; column < 4; ++column) {
        LVCOLUMNW item = {.mask = LVCF_TEXT, .pszText = (wchar_t *)column_names[column]};
        ListView_InsertColumn(site_list, column, &item);
    }
    site_method_label = add_label(TAB_SITES, L"Method for the selected site:", 0);
    site_method_list = add_control(TAB_SITES, WC_COMBOBOXW, L"",
                                   WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, ID_SITE_METHOD);
    for (int method = 0; method < METHOD_COUNT; ++method) {
        SendMessageW(site_method_list, CB_ADDSTRING, 0, (LPARAM)method_labels[method]);
    }
    forget_button = add_button(TAB_SITES, L"Start over", ID_FORGET);

    log_view = create_log_view(pages[TAB_LOG]);
    if (!log_view) {
        return false;
    }
    ShowWindow(log_view, SW_SHOWNA);
    // The pages lie on the tabs and take their clicks.
    SetWindowPos(tabs, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    make_fonts();
    show_tab(TAB_STATUS);
    return true;
}

// Returns the site on the selected row, or NULL.
static const SiteInfo *selected_site(void)
{
    const int row = ListView_GetNextItem(site_list, -1, LVNI_SELECTED);
    return row >= 0 && (size_t)row < shown_site_count ? &shown_sites[row] : NULL;
}

static void update_site_controls(void)
{
    const SiteInfo *site = selected_site();
    EnableWindow(site_method_label, site && !methods_fixed);
    EnableWindow(site_method_list, site && !methods_fixed);
    EnableWindow(forget_button, site && site->learned && !methods_fixed);
    const LRESULT method = site ? (LRESULT)site->method : -1;
    if (SendMessageW(site_method_list, CB_GETCURSEL, 0, 0) != method) {
        SendMessageW(site_method_list, CB_SETCURSEL, (WPARAM)method, 0);
    }
}

static int compare_sites(const void *a, const void *b)
{
    return strcmp(((const SiteInfo *)a)->name, ((const SiteInfo *)b)->name);
}

static void set_cell(int row, int column, const wchar_t *text)
{
    ListView_SetItemText(site_list, row, column, (wchar_t *)text);
}

static void load_site_list(void)
{
    char selected[254] = "";
    const SiteInfo *site = selected_site();
    if (site) {
        strcpy(selected, site->name);
    }
    shown_site_changes = site_changes();
    shown_site_count = describe_sites(shown_sites, SITE_LIMIT);
    qsort(shown_sites, shown_site_count, sizeof shown_sites[0], compare_sites);

    SendMessageW(site_list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(site_list);
    int reselect = -1;
    for (size_t i = 0; i < shown_site_count; ++i) {
        const SiteInfo *info = &shown_sites[i];
        const int row = (int)i;
        wchar_t name[254];
        if (!MultiByteToWideChar(CP_UTF8, 0, info->name, -1, name, 254)) {
            name[0] = L'\0';
        }
        LVITEMW item = {.mask = LVIF_TEXT, .iItem = row, .pszText = name};
        ListView_InsertItem(site_list, &item);
        set_cell(row, 1, method_labels[info->method]);
        wchar_t source[96];
        if (info->learned && info->preset) {
            swprintf(source, 96, L"Learned (preset: %ls)", method_labels[info->preset_method]);
        } else {
            wcscpy(source, info->learned ? L"Learned" : L"Preset");
        }
        set_cell(row, 2, source);
        set_cell(row, 3, info->exhausted ? L"Blocked with every method" : L"");
        if (strcmp(info->name, selected) == 0) {
            reselect = row;
        }
    }
    if (reselect >= 0) {
        ListView_SetItemState(site_list, reselect, LVIS_SELECTED | LVIS_FOCUSED,
                              LVIS_SELECTED | LVIS_FOCUSED);
    }
    SendMessageW(site_list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(site_list, NULL, TRUE);
    update_site_controls();
}

static void change_selected_site(int id)
{
    const SiteInfo *site = selected_site();
    if (!site) {
        return;
    }
    char name[254];
    strcpy(name, site->name);
    if (id == ID_SITE_METHOD) {
        const LRESULT chosen = SendMessageW(site_method_list, CB_GETCURSEL, 0, 0);
        if (chosen < 0 || chosen >= METHOD_COUNT || (Method)chosen == site->method) {
            return;
        }
        if (set_site_method(name, (Method)chosen)) {
            log_message(LOG_NOTICE, "%s now uses the %s method.", name,
                        method_name((Method)chosen));
        } else {
            log_message(LOG_ERROR, "Could not save the method for %s.", name);
        }
    } else if (forget_site(name)) {
        log_message(LOG_NOTICE, "%s starts over with its preset method or a split.", name);
    }
    load_site_list();
}

static void send_command(WPARAM wparam)
{
    const int id = LOWORD(wparam);
    if (id == IDCANCEL) {
        ShowWindow(window, SW_HIDE); // Esc closes the window.
    } else if (id == ID_METHOD_LIST) {
        if (HIWORD(wparam) == CBN_SELCHANGE) {
            const LRESULT chosen = SendMessageW(method_list, CB_GETCURSEL, 0, 0);
            if (chosen == 0) {
                PostMessageW(commands, WM_COMMAND, CMD_LEARN_METHODS, 0);
            } else if (chosen > 0) {
                PostMessageW(commands, WM_COMMAND, CMD_FIRST_METHOD + (WPARAM)chosen - 1, 0);
            }
        }
    } else if (id == ID_SITE_METHOD) {
        if (HIWORD(wparam) == CBN_SELCHANGE) {
            change_selected_site(id);
        }
    } else if (id == ID_FORGET) {
        if (HIWORD(wparam) == BN_CLICKED) {
            change_selected_site(id);
        }
    } else if (id >= CMD_PAUSE && id <= CMD_EXIT && HIWORD(wparam) == BN_CLICKED) {
        PostMessageW(commands, WM_COMMAND, (WPARAM)id, 0);
    }
}

static LRESULT CALLBACK main_window_proc(HWND hwnd, UINT message, WPARAM wparam,
                                         LPARAM lparam);

// Pages pass their controls' messages to the main window.
static LRESULT CALLBACK page_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_COMMAND:
    case WM_NOTIFY:
    case WM_CTLCOLORSTATIC:
        return main_window_proc(window, message, wparam, lparam);
    default:
        return DefWindowProcW(hwnd, message, wparam, lparam);
    }
}

static LRESULT CALLBACK main_window_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_CREATE:
        window = hwnd;
        dpi = GetDpiForWindow(hwnd);
        return create_controls() ? 0 : -1;
    case WM_SIZE:
        lay_out();
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *limits = (MINMAXINFO *)lparam;
        limits->ptMinTrackSize.x = scale(600);
        limits->ptMinTrackSize.y = scale(470);
        return 0;
    }
    case WM_DPICHANGED: {
        dpi = HIWORD(wparam);
        make_fonts();
        const RECT *suggested = (const RECT *)lparam;
        SetWindowPos(hwnd, NULL, suggested->left, suggested->top,
                     suggested->right - suggested->left, suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        lay_out();
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        // Labels, check boxes and the read-only log share the page color.
        HDC dc = (HDC)wparam;
        SetBkColor(dc, GetSysColor(COLOR_WINDOW));
        COLORREF color = (HWND)lparam == state_label ? state_colors[shown_state]
                                                     : GetSysColor(COLOR_WINDOWTEXT);
        for (size_t i = 0; i < DNS_LINES; ++i) {
            if ((HWND)lparam == dns_marks[i]) {
                color = dns_safe[i] ? state_colors[STATE_RUNNING] : RGB(196, 120, 0);
            }
        }
        SetTextColor(dc, color);
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }
    case WM_NOTIFY: {
        const NMHDR *header = (const NMHDR *)lparam;
        if (header->hwndFrom == tabs && header->code == TCN_SELCHANGE) {
            show_tab((Tab)TabCtrl_GetCurSel(tabs));
        } else if (header->hwndFrom == site_list && header->code == LVN_ITEMCHANGED) {
            const NMLISTVIEW *change = (const NMLISTVIEW *)lparam;
            if ((change->uChanged & LVIF_STATE) &&
                ((change->uOldState ^ change->uNewState) & LVIS_SELECTED)) {
                update_site_controls();
            }
        }
        return 0;
    }
    case WM_COMMAND:
        send_command(wparam);
        return 0;
    case WM_CLOSE:
        ShowWindow(hwnd, SW_HIDE);
        return 0;
    default:
        return DefWindowProcW(hwnd, message, wparam, lparam);
    }
}

bool create_main_window(HINSTANCE instance, HICON icon, HWND command_window)
{
    INITCOMMONCONTROLSEX classes = {sizeof classes, ICC_TAB_CLASSES | ICC_STANDARD_CLASSES |
                                                       ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&classes);
    commands = command_window;
    const WNDCLASSEXW window_type = {
        .cbSize = sizeof window_type,
        .lpfnWndProc = main_window_proc,
        .hInstance = instance,
        .hIcon = icon,
        .hIconSm = icon,
        .hCursor = LoadCursorW(NULL, IDC_ARROW),
        .hbrBackground = (HBRUSH)(COLOR_WINDOW + 1),
        .lpszClassName = window_class,
    };
    const WNDCLASSEXW page_type = {
        .cbSize = sizeof page_type,
        .lpfnWndProc = page_proc,
        .hInstance = instance,
        .hCursor = LoadCursorW(NULL, IDC_ARROW),
        .hbrBackground = (HBRUSH)(COLOR_WINDOW + 1),
        .lpszClassName = page_class,
    };
    if (!RegisterClassExW(&window_type) || !RegisterClassExW(&page_type)) {
        return false;
    }
    const int system_dpi = (int)GetDpiForSystem();
    return CreateWindowExW(0, window_class, L"nopeDPI", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                           CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(720, system_dpi, 96),
                           MulDiv(540, system_dpi, 96), NULL, NULL, instance, NULL) != NULL;
}

void show_main_window(Tab tab)
{
    if (tab != TAB_COUNT) {
        show_tab(tab);
    }
    ShowWindow(window, IsIconic(window) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(window);
    if (shown_tab == TAB_LOG) {
        scroll_log_to_end();
    }
}

// Changes a control's text only when it differs, so it does not flicker.
static void set_text(HWND control, const wchar_t *text)
{
    wchar_t current[512];
    GetWindowTextW(control, current, sizeof current / sizeof current[0]);
    if (wcscmp(current, text) != 0) {
        SetWindowTextW(control, text);
    }
}

static void set_check(HWND box, bool checked)
{
    SendMessageW(box, BM_SETCHECK, checked ? BST_CHECKED : BST_UNCHECKED, 0);
}

bool main_window_visible(void)
{
    return window && IsWindowVisible(window) && !IsIconic(window);
}

// Describes what one adapter resolves names with, such as
// "Wi-Fi: Quad9, encrypted with DNS over HTTPS".
static void describe_adapter_dns(const AdapterDns *dns, wchar_t *text, size_t size)
{
    const wchar_t *encryption = !dns->encrypted ? L"not encrypted"
                                : dns->fallback ? L"encrypted with DNS over HTTPS when it can"
                                                : L"encrypted with DNS over HTTPS";
    if (!dns->server[0]) {
        swprintf(text, size, L"%ls: no DNS servers", dns->adapter);
    } else if (dns->provider != PROVIDER_OTHER) {
        swprintf(text, size, L"%ls: %hs%ls, %ls", dns->adapter, provider_name(dns->provider),
                 dns->automatic ? L" from the network" : L"", encryption);
    } else {
        swprintf(text, size, L"%ls: %ls (%hs), %ls", dns->adapter,
                 dns->automatic ? L"the network's DNS" : L"DNS set by hand", dns->server,
                 encryption);
    }
}

static void update_dns(const WindowView *view)
{
    // Quad9 and Cloudflare over HTTPS are safe: the network can neither read
    // nor fake their answers. Anything else gets a warning mark.
    for (size_t i = 0; i < DNS_LINES; ++i) {
        wchar_t line[256] = L"";
        const wchar_t *mark = L"";
        bool safe = false;
        if (i < view->adapter_count) {
            const AdapterDns *dns = &view->adapters[i];
            safe = dns->provider != PROVIDER_OTHER && dns->encrypted && !dns->fallback;
            mark = safe ? L"\xEC61" : L"\xE7BA"; // Filled check mark, or warning.
            describe_adapter_dns(dns, line, sizeof line / sizeof line[0]);
            if (i == DNS_LINES - 1 && view->adapter_count > DNS_LINES) {
                wchar_t more[64];
                swprintf(more, 64, L" (and %zu more)", view->adapter_count - DNS_LINES);
                wcsncat(line, more, sizeof line / sizeof line[0] - wcslen(line) - 1);
            }
        } else if (i == 0) {
            wcscpy(line, L"No connected network adapter.");
        }
        if (safe != dns_safe[i]) {
            dns_safe[i] = safe;
            InvalidateRect(dns_marks[i], NULL, TRUE);
        }
        set_text(dns_marks[i], mark);
        set_text(dns_lines[i], line);
    }

    // A provider's button is off while every adapter already uses it encrypted.
    bool everywhere[PROVIDER_COUNT] = {true, true};
    bool all_automatic = true;
    for (size_t i = 0; i < view->adapter_count; ++i) {
        const AdapterDns *dns = &view->adapters[i];
        for (int provider = 0; provider < PROVIDER_COUNT; ++provider) {
            everywhere[provider] &= dns->provider == (DnsProvider)provider && dns->encrypted &&
                                    !dns->automatic;
        }
        all_automatic &= dns->automatic;
    }
    const bool none = view->adapter_count == 0;
    set_text(quad9_button, everywhere[PROVIDER_QUAD9] && !none ? L"Quad9 in use" : L"Use Quad9");
    set_text(cloudflare_button, everywhere[PROVIDER_CLOUDFLARE] && !none ? L"Cloudflare in use"
                                                                         : L"Use Cloudflare");
    set_text(restore_button, all_automatic && !none ? L"Network's DNS in use"
                                                    : L"Use the network's DNS");
    EnableWindow(quad9_button, !view->dns_busy && !none && !everywhere[PROVIDER_QUAD9]);
    EnableWindow(cloudflare_button, !view->dns_busy && !none && !everywhere[PROVIDER_CLOUDFLARE]);
    EnableWindow(restore_button, !view->dns_busy && !none && !all_automatic);
    EnableWindow(check_button, !view->dns_busy);

    set_text(dns_label,
             view->dns_busy             ? L"Checking or changing DNS. The Log tab shows how."
             : view->dns == DNS_FAKED   ? L"Blocked sites get faked answers. Switch to Quad9 "
                                          L"or Cloudflare."
             : view->dns == DNS_MATCHES ? L"Blocked sites get the same answers as encrypted "
                                          L"DNS."
                                        : L"Blocked sites have not been checked yet.");
}

void update_main_window(const WindowView *view)
{
    static const wchar_t *const state_names[STATE_COUNT] = {L"Filtering", L"Paused",
                                                            L"Stopped by an error"};
    if (view->state != shown_state) {
        shown_state = view->state;
        InvalidateRect(state_label, NULL, TRUE);
    }
    set_text(state_label, state_names[view->state]);
    wchar_t text[256];
    swprintf(text, sizeof text / sizeof text[0],
             L"%llu handshakes split, %llu answered by the server, %llu blocked", view->split,
             view->answered, view->blocked);
    set_text(counts_label, text);
    set_text(pause_button, view->capturing                 ? L"Pause filtering"
                           : view->state == STATE_FAILED ? L"Start filtering"
                                                         : L"Resume filtering");

    update_dns(view);

    set_check(quic_box, view->options.block_quic);
    set_check(decoys_box, view->options.udp_decoys);
    set_check(autostart_box, view->autostart);
    const LRESULT method = view->options.fixed ? (LRESULT)view->options.method + 1 : 0;
    if (!SendMessageW(method_list, CB_GETDROPPEDSTATE, 0, 0) &&
        SendMessageW(method_list, CB_GETCURSEL, 0, 0) != method) {
        SendMessageW(method_list, CB_SETCURSEL, (WPARAM)method, 0);
    }

    if (view->options.fixed) {
        swprintf(text, sizeof text / sizeof text[0],
                 L"Every site uses the %ls method now. Choose Learn per site on the Settings "
                 L"tab to use these methods.",
                 method_labels[view->options.method]);
    } else {
        wcscpy(text, L"Sites that need more than a split. nopeDPI adds a site when it stays "
                     L"blocked and saves it to learned.txt. A site not listed gets a split.");
    }
    set_text(sites_note, text);
    const bool changed = site_changes() != shown_site_changes;
    if (changed || methods_fixed != view->options.fixed) {
        methods_fixed = view->options.fixed;
        if (changed) {
            load_site_list();
        } else {
            update_site_controls();
        }
    }
}

bool main_window_message(MSG *message)
{
    return window && IsWindowVisible(window) && IsDialogMessageW(window, message);
}
