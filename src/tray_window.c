#include "tray_window.h"

#include <commctrl.h>
#include <uxtheme.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "log.h"
#include "stats.h"
#include "tray_log.h"

// Use the current look for buttons, check boxes and tabs.
#pragma comment(linker, "\"/manifestdependency:type='win32' "                                   \
                        "name='Microsoft.Windows.Common-Controls' version='6.0.0.0' "           \
                        "processorArchitecture='*' publicKeyToken='6595b64144ccf1df' "          \
                        "language='*'\"")

enum {
    ID_TABS = 1000,
    ID_METHOD_LIST,
    ID_SITE_LIST,
    ID_SITE_METHOD,
    ID_FORGET,
    ID_METHOD_TABLE,
    MAX_CONTROLS = 32
};

const COLORREF state_colors[STATE_COUNT] = {RGB(22, 128, 61), RGB(110, 110, 110),
                                            RGB(196, 43, 28)};
const wchar_t *const method_labels[METHOD_COUNT] = {
    L"Split", L"Split + decoy", L"Split + all decoys", L"Reversed + all decoys", L"Two records"};
static const wchar_t *const method_tips[METHOD_COUNT] = {
    L"The lightest method. Cuts the site's name in the connection's first message into two "
    L"packets, so a simple filter cannot read it. Costs one small extra packet.",
    L"Sends a fake first message for www.microsoft.com that runs out just before it reaches "
    L"the site (a short TTL), so only the censor sees it. Then the split.",
    L"Sends several fake first messages the site throws away: one that runs out early, one "
    L"with a broken checksum and one out of order. Then the split.",
    L"Like Split + all decoys, but sends the second piece before the first. The site puts "
    L"them back in order; some filters cannot.",
    L"The strongest method. Packs the first message as two TLS records cut inside the site's "
    L"name, for filters that put packets back together. nopeDPI then handles every packet of "
    L"that connection, and a few servers refuse it."};
_Static_assert(METHOD_COUNT == 5, "Give every method a label.");

static const wchar_t window_class[] = L"nopeDPI.Window";
static const wchar_t page_class[] = L"nopeDPI.Page";
static const wchar_t *const tab_names[TAB_COUNT] = {L"Status", L"Sites", L"Settings", L"Log"};

static const wchar_t sources_tip[] =
    L"Built-in: on nopeDPI's list of sites known to need more than a split (presets.txt).\n"
    L"Learned: nopeDPI moved it to a stronger method after it kept getting blocked, or you "
    L"chose its method. Saved in learned.txt.\n"
    L"Default: on no list, so it gets a split.";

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
static HWND methods_heading, method_table;
static HWND closing_note, exit_button;
static HWND quic_box, decoys_box, autostart_box, method_label, method_list, settings_note;
static HWND sites_note, site_list, site_method_label, site_method_list, forget_button;
static HWND log_view;
static HWND tips; // Shows the longer explanations on hover.
static HFONT text_font, heading_font, state_font, mark_font;
static UINT dpi = 96;
static Tab shown_tab = TAB_STATUS;
static State shown_state = STATE_PAUSED;

// A row of the Sites tab: a listed site, or one only seen since the
// program started.
typedef struct {
    SiteInfo site;
    bool listed;
    SiteStats stats; // Zero counts when it has not been seen.
} SiteRow;

enum { MAX_SITE_ROWS = SITE_LIMIT + STATS_SITE_LIMIT };

// The Sites tab's rows, sorted by name.
static SiteRow shown_sites[MAX_SITE_ROWS];
static size_t shown_site_count;
static unsigned long shown_site_changes = (unsigned long)-1;
static unsigned long shown_stats_changes = (unsigned long)-1;
static unsigned long shown_method_changes = (unsigned long)-1;

// How each table is sorted. A first click on a column sorts counts and notes
// from the most, and text from A; a second click reverses it.
static int site_sort_column;
static bool site_sort_descending;
static int method_sort_column;
static bool method_sort_descending;
static MethodStats shown_methods[METHOD_COUNT];
static Method method_rows[METHOD_COUNT] = {METHOD_SPLIT, METHOD_TTL, METHOD_FAKE,
                                           METHOD_DISORDER, METHOD_RECORD};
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
    SendMessageW(methods_heading, WM_SETFONT, (WPARAM)heading_font, FALSE);
    SendMessageW(tips, WM_SETFONT, (WPARAM)text_font, FALSE);
    SendMessageW(tips, TTM_SETMAXTIPWIDTH, 0, scale(380));
    set_log_dpi(dpi);
    for (size_t i = 0; i < sizeof old / sizeof old[0]; ++i) {
        if (old[i]) {
            DeleteObject(old[i]);
        }
    }
}

// Controls with a tooltip. Windows sends a greyed-out control's mouse
// messages to its parent, so each also has a tool on the parent that covers
// its rectangle, numbered by its place here from 1.
static HWND tipped[MAX_CONTROLS];
static size_t tipped_count;

static void place(HWND control, int x, int y, int width, int height)
{
    MoveWindow(control, x, y, width, height, FALSE);
    for (size_t i = 0; i < tipped_count; ++i) {
        if (tipped[i] == control) {
            TTTOOLINFOW tool = {.cbSize = sizeof tool,
                                .hwnd = GetParent(control),
                                .uId = i + 1,
                                .rect = {x, y, x + width, y + height}};
            SendMessageW(tips, TTM_NEWTOOLRECTW, 0, (LPARAM)&tool);
        }
    }
}

// Columns of the Sites tab's list and the Status tab's method table. The
// last column of each takes the width the others leave.
enum { SITE_COLUMNS = 7, METHOD_COLUMNS = 6 };
static const wchar_t *const site_column_names[SITE_COLUMNS] = {
    L"Site", L"Method", L"Why", L"Connections", L"Blocked", L"Typical wait", L"Note"};
static const wchar_t *const site_column_tips[SITE_COLUMNS] = {
    L"The name the site's owner registered. It covers its subdomains too, such as "
    L"cdn.example.com for example.com.",
    L"How nopeDPI hides this site's name from the censor. Hover a row for what the method "
    L"does.",
    sources_tip,
    L"Connections to this site since nopeDPI started.",
    L"Connections the network cut or left unanswered for 4 seconds. Two in a row move the "
    L"site to a stronger method.",
    L"The usual time from asking the site to connect to its first answer (the median of the "
    L"latest 32). It includes the distance to the site's server.",
    L"Tried every method means the site was blocked with all of them, so nopeDPI started "
    L"over with a split. Its DNS may be faked: see the DNS section on the Status tab."};
static const unsigned site_numbers = 1u << 3 | 1u << 4 | 1u << 5; // Right-aligned columns.
static const int site_column_widths[SITE_COLUMNS - 1] = {160, 150, 80, 85, 65, 95};
static const wchar_t *const method_column_names[METHOD_COLUMNS] = {
    L"Method", L"Used", L"Opened", L"Blocked", L"Typical wait", L"Extra data"};
static const wchar_t *const method_column_tips[METHOD_COLUMNS] = {
    L"The ways nopeDPI can hide a site's name, from lightest to strongest. Hover a row for "
    L"what each does.",
    L"Connections that used this method.",
    L"Connections the site answered, so the method worked.",
    L"Connections the network cut or left unanswered for 4 seconds.",
    L"The usual time from asking a site to connect to its first answer (the median of the "
    L"latest 32). It includes the distance to each site's server, so compare methods on "
    L"the same site rather than here.",
    L"What nopeDPI sends per connection on top of the app's own data. Even a few kilobytes "
    L"is tiny next to a web page."};
static const unsigned method_numbers = 1u << 1 | 1u << 2 | 1u << 3 | 1u << 4;
static const int method_column_widths[METHOD_COLUMNS - 1] = {170, 70, 70, 70, 95};

// Adds a tooltip to a control, shown whether or not the control is greyed
// out. Labels need SS_NOTIFY to notice the mouse.
static void add_tip(HWND control, const wchar_t *text)
{
    TTTOOLINFOW tool = {.cbSize = sizeof tool,
                        .uFlags = TTF_IDISHWND | TTF_SUBCLASS,
                        .hwnd = GetParent(control),
                        .uId = (UINT_PTR)control,
                        .lpszText = (wchar_t *)text};
    SendMessageW(tips, TTM_ADDTOOLW, 0, (LPARAM)&tool);
    if (tipped_count < MAX_CONTROLS) {
        tipped[tipped_count++] = control;
        tool.uFlags = TTF_SUBCLASS;
        tool.uId = tipped_count; // place() sets its rectangle.
        SendMessageW(tips, TTM_ADDTOOLW, 0, (LPARAM)&tool);
    }
}

static HWND add_table(Tab tab, int id, const wchar_t *const *names,
                      const wchar_t *const *column_tips, int columns, unsigned numbers,
                      DWORD style)
{
    HWND table = add_control(tab, WC_LISTVIEWW, L"",
                             WS_TABSTOP | WS_BORDER | LVS_REPORT | LVS_SHOWSELALWAYS | style, id);
    // Info tips explain the row under the mouse.
    ListView_SetExtendedListViewStyle(table,
                                      LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_INFOTIP);
    SetWindowTheme(table, L"Explorer", NULL);
    HWND header = ListView_GetHeader(table);
    for (int column = 0; column < columns; ++column) {
        // Counts line up on the right.
        LVCOLUMNW item = {.mask = LVCF_TEXT | LVCF_FMT,
                          .fmt = numbers & 1u << column ? LVCFMT_RIGHT : LVCFMT_LEFT,
                          .pszText = (wchar_t *)names[column]};
        ListView_InsertColumn(table, column, &item);
        TTTOOLINFOW tool = {.cbSize = sizeof tool,
                            .uFlags = TTF_SUBCLASS,
                            .hwnd = header,
                            .uId = (UINT_PTR)column,
                            .lpszText = (wchar_t *)column_tips[column]};
        SendMessageW(tips, TTM_ADDTOOLW, 0, (LPARAM)&tool);
    }
    return table;
}

// Moves each column header's tooltip to where the column is now.
static void place_header_tips(HWND table, int columns)
{
    HWND header = ListView_GetHeader(table);
    for (int column = 0; column < columns; ++column) {
        TTTOOLINFOW tool = {.cbSize = sizeof tool, .hwnd = header, .uId = (UINT_PTR)column};
        if (Header_GetItemRect(header, column, &tool.rect)) {
            SendMessageW(tips, TTM_NEWTOOLRECTW, 0, (LPARAM)&tool);
        }
    }
}

// Shows the sort arrow on one column title.
static void show_sort_arrow(HWND table, int columns, int sorted, bool descending)
{
    HWND header = ListView_GetHeader(table);
    for (int column = 0; column < columns; ++column) {
        HDITEMW item = {.mask = HDI_FORMAT};
        Header_GetItem(header, column, &item);
        item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (column == sorted) {
            item.fmt |= descending ? HDF_SORTDOWN : HDF_SORTUP;
        }
        Header_SetItem(header, column, &item);
    }
}

static void fit_columns(HWND table, const int *widths, int columns)
{
    RECT list;
    GetClientRect(table, &list);
    int rest = list.right - GetSystemMetricsForDpi(SM_CXVSCROLL, dpi);
    for (int column = 0; column < columns - 1; ++column) {
        ListView_SetColumnWidth(table, column, scale(widths[column]));
        rest -= scale(widths[column]);
    }
    ListView_SetColumnWidth(table, columns - 1, rest > scale(120) ? rest : scale(120));
    place_header_tips(table, columns);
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
    y += button + scale(22);
    place(methods_heading, left, y, width, line);
    y += line + scale(4);
    const int table_bottom = bottom - button - scale(12);
    place(method_table, left, y, width, table_bottom > y ? table_bottom - y : 0);
    fit_columns(method_table, method_column_widths, METHOD_COLUMNS);
    place(exit_button, right - scale(120), bottom - button, scale(120), button);
    place(closing_note, left, bottom - button, width - scale(130), button);

    y = top;
    place(quic_box, left, y, width, scale(24));
    y += scale(30);
    place(decoys_box, left, y, width, scale(24));
    y += scale(30);
    place(autostart_box, left, y, width, scale(24));
    y += scale(30) + gap;
    place(method_label, left, y + scale(4), scale(150), line);
    place(method_list, left + scale(156), y, scale(360), scale(220));
    y += scale(36) + gap;
    place(settings_note, left, y, width, line * 4);

    y = top;
    place(sites_note, left, y, width, line * 2);
    y += line * 2 + gap;
    const int row = bottom - button;
    place(site_list, left, y, width, row - gap - y);
    fit_columns(site_list, site_column_widths, SITE_COLUMNS);
    place(site_method_label, left, row + scale(5), scale(220), line);
    place(site_method_list, left + scale(226), row + scale(2), scale(200), scale(200));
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

    tips = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, NULL,
                           WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX, CW_USEDEFAULT, CW_USEDEFAULT,
                           CW_USEDEFAULT, CW_USEDEFAULT, window, NULL, GetModuleHandleW(NULL),
                           NULL);
    // Long explanations stay up while they are read.
    SendMessageW(tips, TTM_SETDELAYTIME, TTDT_AUTOPOP, 30000);

    state_label = add_label(TAB_STATUS, L"", SS_NOTIFY);
    add_tip(state_label,
            L"On: nopeDPI hides the names of the sites you open from censors, so blocked "
            L"sites can open. It works for every browser and app, with no VPN.\n"
            L"Paused: everything goes through untouched, as if nopeDPI were closed.\n"
            L"Stopped by an error: nopeDPI could not run. The Log tab says why.");
    counts_label = add_label(TAB_STATUS, L"", SS_NOTIFY);
    add_tip(counts_label,
            L"Every secure (HTTPS) connection starts with a message, the TLS handshake, that "
            L"names the site in plain text. Censors read that name to block sites. nopeDPI "
            L"changes how that message is sent so they cannot read it.\n"
            L"Opened: the site answered. Blocked: the network cut the connection or nothing "
            L"answered for 4 seconds.");
    pause_button = add_button(TAB_STATUS, L"Pause", CMD_PAUSE);
    add_tip(pause_button,
            L"Pause: let every connection through untouched until you resume. Blocked sites may "
            L"not open meanwhile.\n"
            L"Resume or Try again: start hiding site names again.");
    dns_heading = add_label(TAB_STATUS, L"DNS: how your computer finds sites", SS_NOTIFY);
    add_tip(dns_heading,
            L"DNS turns a site's name, such as discord.com, into the address of its server. "
            L"Many networks give fake addresses for blocked sites, and then the site cannot "
            L"open even with nopeDPI. Encrypted DNS from Quad9 or Cloudflare cannot be read "
            L"or faked by the network.");
    for (size_t i = 0; i < DNS_LINES; ++i) {
        dns_marks[i] = add_label(TAB_STATUS, L"", SS_CENTER | SS_CENTERIMAGE | SS_NOTIFY);
        add_tip(dns_marks[i], L"Green check: safe. Quad9 or Cloudflare over DNS over HTTPS, "
                              L"which the network cannot read or fake.\n"
                              L"Orange warning: the network can see which sites you look up "
                              L"and can fake the answers.");
        dns_lines[i] = add_label(TAB_STATUS, L"", SS_ENDELLIPSIS | SS_NOTIFY);
        add_tip(dns_lines[i],
                L"The DNS each connected network adapter uses.\n"
                L"Encrypted: sent with DNS over HTTPS, so the network cannot read or change "
                L"it.\n"
                L"Encrypted when possible: Windows falls back to plain DNS when encryption "
                L"fails, which the network can fake.\n"
                L"Not encrypted: the network sees and can fake every answer.");
    }
    quad9_button = add_button(TAB_STATUS, L"Use Quad9", CMD_DNS_QUAD9);
    add_tip(quad9_button,
            L"Switch every connected network adapter to Quad9 (9.9.9.9), a free DNS run by a "
            L"Swiss non-profit, encrypted with DNS over HTTPS. The change is a Windows setting: "
            L"it stays after nopeDPI exits and after a restart. Use the network's DNS undoes it.\n"
            L"Greyed out while every adapter already uses Quad9.");
    cloudflare_button = add_button(TAB_STATUS, L"Use Cloudflare", CMD_DNS_CLOUDFLARE);
    add_tip(cloudflare_button,
            L"Switch every connected network adapter to Cloudflare (1.1.1.1), a free DNS, "
            L"encrypted with DNS over HTTPS. The change is a Windows setting: it stays after "
            L"nopeDPI exits and after a restart. Use the network's DNS undoes it.\n"
            L"Greyed out while every adapter already uses Cloudflare.");
    restore_button = add_button(TAB_STATUS, L"Use the network's DNS", CMD_DNS_RESTORE);
    add_tip(restore_button,
            L"Go back to the DNS your router or internet provider gives you. DNS servers you "
            L"had typed in yourself are not brought back.\n"
            L"Greyed out while every adapter already uses the network's DNS.");
    dns_label = add_label(TAB_STATUS, L"", SS_ENDELLIPSIS | SS_NOTIFY);
    add_tip(dns_label,
            L"nopeDPI looks up the sites on its lists with your DNS and with encrypted Quad9. "
            L"When your DNS gives no answer or an address outside the site's own networks, the "
            L"network is faking it. nopeDPI never changes your DNS by itself.");
    check_button = add_button(TAB_STATUS, L"Check again", CMD_DNS_CHECK);
    add_tip(check_button, L"Compare your DNS answers for the listed sites with encrypted Quad9 "
                          L"again. The Log tab shows each site.\n"
                          L"The DNS buttons are greyed out while nopeDPI is working on DNS.");
    methods_heading = add_label(TAB_STATUS, L"How each method is doing", SS_NOTIFY);
    add_tip(methods_heading,
            L"nopeDPI has several ways (methods) to hide a site's name, from lightest to "
            L"strongest. Each site starts with the lightest and moves to a stronger one only "
            L"when it keeps getting blocked. These counts start when nopeDPI starts.");
    method_table = add_table(TAB_STATUS, ID_METHOD_TABLE, method_column_names,
                             method_column_tips, METHOD_COLUMNS, method_numbers, 0);
    for (int method = 0; method < METHOD_COUNT; ++method) {
        LVITEMW item = {.mask = LVIF_TEXT, .iItem = method,
                        .pszText = (wchar_t *)method_labels[method]};
        ListView_InsertItem(method_table, &item);
    }
    closing_note = add_label(TAB_STATUS,
                             L"Closing this window keeps nopeDPI working. Click its icon near "
                             L"the clock to open it again.",
                             SS_CENTERIMAGE);
    exit_button = add_button(TAB_STATUS, L"Exit nopeDPI", CMD_EXIT);
    add_tip(exit_button, L"Stop nopeDPI completely. Blocked sites stop opening until you start "
                         L"it again.");

    quic_box = add_check_box(TAB_SETTINGS,
                             L"Make browsers use connections nopeDPI can help (block QUIC)",
                             CMD_BLOCK_QUIC);
    add_tip(quic_box,
            L"When on, nopeDPI blocks QUIC (HTTP/3), a newer kind of connection it cannot "
            L"disguise. Browsers then switch to regular HTTPS within a moment, which nopeDPI "
            L"handles. Turn this off only if a site misbehaves.");
    decoys_box = add_check_box(TAB_SETTINGS,
                               L"Help voice and video calls connect (Discord and WebRTC calls)",
                               CMD_UDP_DECOYS);
    add_tip(decoys_box,
            L"When on, nopeDPI sends a few empty packets to the call server before a call "
            L"starts. Some censors decide whether to block a call from its first packets, and "
            L"the empty ones throw them off. The server ignores them. Games and VPNs are left "
            L"alone.");
    autostart_box = add_check_box(TAB_SETTINGS, L"Start with Windows", CMD_AUTOSTART);
    add_tip(autostart_box,
            L"When on, nopeDPI starts in the background when you sign in, without the "
            L"permission prompt or this window. It uses a Task Scheduler task named nopeDPI.");
    method_label = add_label(TAB_SETTINGS, L"How to hide site names:", SS_NOTIFY);
    method_list = add_control(TAB_SETTINGS, WC_COMBOBOXW, L"",
                              WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, ID_METHOD_LIST);
    SendMessageW(method_list, CB_ADDSTRING, 0,
                 (LPARAM)L"Automatic: learn what each site needs (recommended)");
    for (int method = 0; method < METHOD_COUNT; ++method) {
        wchar_t item[64];
        swprintf(item, 64, L"Always %ls", method_labels[method]);
        SendMessageW(method_list, CB_ADDSTRING, 0, (LPARAM)item);
    }
    static const wchar_t method_list_tip[] =
        L"Automatic: start every site with Split, the lightest method, and move a site to a "
        L"stronger method when it is blocked twice in a row. After the strongest, start over.\n"
        L"Always one method: use it for every site and stop learning. Mostly useful for "
        L"testing.";
    add_tip(method_label, method_list_tip);
    add_tip(method_list, method_list_tip);
    settings_note = add_label(
        TAB_SETTINGS,
        L"Changes apply right away and are remembered. Hover a setting to learn more.", 0);

    sites_note = add_label(TAB_SITES, L"", 0);
    site_list = add_table(TAB_SITES, ID_SITE_LIST, site_column_names, site_column_tips,
                          SITE_COLUMNS, site_numbers, LVS_SINGLESEL);
    site_method_label = add_label(TAB_SITES, L"Method for the selected site:", SS_NOTIFY);
    site_method_list = add_control(TAB_SITES, WC_COMBOBOXW, L"",
                                   WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, ID_SITE_METHOD);
    for (int method = 0; method < METHOD_COUNT; ++method) {
        SendMessageW(site_method_list, CB_ADDSTRING, 0, (LPARAM)method_labels[method]);
    }
    static const wchar_t site_method_tip[] =
        L"Use the chosen method for the selected site from now on. It is saved in learned.txt, "
        L"and nopeDPI still moves the site on if it gets blocked.\n"
        L"Greyed out until you select a site, and while the Settings tab uses one method for "
        L"every site.";
    add_tip(site_method_label, site_method_tip);
    add_tip(site_method_list, site_method_tip);
    show_sort_arrow(site_list, SITE_COLUMNS, site_sort_column, site_sort_descending);
    show_sort_arrow(method_table, METHOD_COLUMNS, method_sort_column, method_sort_descending);
    forget_button = add_button(TAB_SITES, L"Reset site", ID_FORGET);
    add_tip(forget_button, L"Forget what nopeDPI learned for this site and go back to its "
                           L"built-in method or a split.\n"
                           L"Greyed out unless nopeDPI learned something for the selected site.");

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
    return row >= 0 && (size_t)row < shown_site_count ? &shown_sites[row].site : NULL;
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

// Sorts by the clicked column, or reverses the order when it is sorted already.
static void sort_by(int *sorted, bool *descending, int column, unsigned most_first)
{
    if (*sorted == column) {
        *descending = !*descending;
    } else {
        *sorted = column;
        *descending = (most_first & 1u << column) != 0;
    }
}

static int compare_numbers(unsigned long long a, unsigned long long b)
{
    return (a > b) - (a < b);
}

static const wchar_t *site_source(const SiteRow *entry)
{
    return !entry->listed ? L"Default" : entry->site.learned ? L"Learned" : L"Built-in";
}

static bool site_cell_empty(const SiteRow *entry, int column)
{
    switch (column) {
    case 3:
    case 4:
        return !entry->stats.handshakes;
    case 5:
        return !entry->stats.answered;
    case 6:
        return !entry->site.exhausted;
    default:
        return false;
    }
}

static int compare_site_cells(const SiteRow *a, const SiteRow *b, int column)
{
    switch (column) {
    case 1:
        return compare_numbers(a->site.method, b->site.method);
    case 2:
        return wcscmp(site_source(a), site_source(b));
    case 3:
        return compare_numbers(a->stats.handshakes, b->stats.handshakes);
    case 4:
        return compare_numbers(a->stats.blocked, b->stats.blocked);
    case 5:
        return compare_numbers(a->stats.typical_ms, b->stats.typical_ms);
    case 6:
        return 0; // Every note that is not empty says the same.
    default:
        return strcmp(a->site.name, b->site.name);
    }
}

// Empty cells go last either way, and rows that tie go by name.
static int compare_rows(const void *first, const void *second)
{
    const SiteRow *a = first;
    const SiteRow *b = second;
    const bool a_empty = site_cell_empty(a, site_sort_column);
    if (a_empty != site_cell_empty(b, site_sort_column)) {
        return a_empty ? 1 : -1;
    }
    int order = compare_site_cells(a, b, site_sort_column);
    if (site_sort_descending) {
        order = -order;
    }
    return order ? order : strcmp(a->site.name, b->site.name);
}

static unsigned long long average_extra_bytes(const MethodStats *stats)
{
    return stats->handshakes ? stats->extra_bytes / stats->handshakes : 0;
}

static bool method_cell_empty(const MethodStats *stats, int column)
{
    return (column == 4 && !stats->answered) || (column == 5 && !stats->handshakes);
}

static int compare_method_cells(Method a, Method b, int column)
{
    const MethodStats *x = &shown_methods[a];
    const MethodStats *y = &shown_methods[b];
    switch (column) {
    case 1:
        return compare_numbers(x->handshakes, y->handshakes);
    case 2:
        return compare_numbers(x->answered, y->answered);
    case 3:
        return compare_numbers(x->blocked, y->blocked);
    case 4:
        return compare_numbers(x->typical_ms, y->typical_ms);
    case 5:
        return compare_numbers(average_extra_bytes(x), average_extra_bytes(y));
    default:
        return compare_numbers(a, b); // From lightest to strongest.
    }
}

// Empty cells go last either way, and methods that tie go lightest first.
static int compare_methods(const void *first, const void *second)
{
    const Method a = *(const Method *)first;
    const Method b = *(const Method *)second;
    const bool a_empty = method_cell_empty(&shown_methods[a], method_sort_column);
    if (a_empty != method_cell_empty(&shown_methods[b], method_sort_column)) {
        return a_empty ? 1 : -1;
    }
    int order = compare_method_cells(a, b, method_sort_column);
    if (method_sort_descending) {
        order = -order;
    }
    return order ? order : compare_numbers(a, b);
}

// Changes a cell only when its text differs, so the table does not flicker.
static void set_cell(HWND table, int row, int column, const wchar_t *text)
{
    wchar_t current[256];
    ListView_GetItemText(table, row, column, current, 256);
    if (wcscmp(current, text) != 0) {
        ListView_SetItemText(table, row, column, (wchar_t *)text);
    }
}

static void format_count(unsigned long long count, wchar_t text[32])
{
    swprintf(text, 32, L"%llu", count);
}

static void format_time(unsigned long long answered, unsigned ms, wchar_t text[32])
{
    if (answered) {
        swprintf(text, 32, L"%u ms", ms);
    } else {
        text[0] = L'\0';
    }
}

// Collects the listed sites and the sites seen since the program started.
static size_t collect_rows(SiteRow *rows)
{
    static SiteInfo listed[SITE_LIMIT];
    static SiteStats seen[STATS_SITE_LIMIT];
    const size_t listed_count = describe_sites(listed, SITE_LIMIT);
    const size_t seen_count = describe_site_stats(seen, STATS_SITE_LIMIT);
    size_t count = 0;
    for (size_t i = 0; i < listed_count; ++i) {
        rows[count++] = (SiteRow){.site = listed[i], .listed = true};
    }
    for (size_t i = 0; i < seen_count; ++i) {
        SiteRow *row = NULL;
        for (size_t j = 0; j < listed_count; ++j) {
            if (strcmp(rows[j].site.name, seen[i].name) == 0) {
                row = &rows[j];
                break;
            }
        }
        if (!row) {
            row = &rows[count++];
            *row = (SiteRow){.site = {.method = METHOD_SPLIT}};
            strcpy(row->site.name, seen[i].name);
        }
        row->stats = seen[i];
    }
    qsort(rows, count, sizeof rows[0], compare_rows);
    return count;
}

static void fill_site_row(int row, const SiteRow *entry)
{
    const SiteInfo *info = &entry->site;
    set_cell(site_list, row, 1, method_labels[info->method]);
    set_cell(site_list, row, 2, site_source(entry));
    wchar_t text[32];
    const SiteStats *stats = &entry->stats;
    if (stats->handshakes) {
        format_count(stats->handshakes, text);
    } else {
        text[0] = L'\0';
    }
    set_cell(site_list, row, 3, text);
    if (stats->handshakes) {
        format_count(stats->blocked, text);
    }
    set_cell(site_list, row, 4, text);
    format_time(stats->answered, stats->typical_ms, text);
    set_cell(site_list, row, 5, text);
    set_cell(site_list, row, 6, info->exhausted ? L"Tried every method" : L"");
}

// Writes what a Sites row means, for its info tip.
static void describe_site_row(const SiteRow *entry, wchar_t *text, size_t size)
{
    const SiteInfo *info = &entry->site;
    wchar_t name[254];
    if (!MultiByteToWideChar(CP_UTF8, 0, info->name, -1, name, 254)) {
        name[0] = L'\0';
    }
    const wchar_t *why = !entry->listed ? L"It is on no list, so it gets a split."
                         : info->learned
                             ? L"nopeDPI moved it here after it kept getting blocked, or you "
                               L"chose this method."
                             : L"It is on nopeDPI's built-in list of sites known to need this.";
    wchar_t preset[96] = L"";
    if (info->learned && info->preset) {
        swprintf(preset, 96, L" Its built-in method is %ls.", method_labels[info->preset_method]);
    }
    swprintf(text, size, L"%ls uses %ls. %ls%ls\n\n%ls: %ls%ls", name,
             method_labels[info->method], why, preset, method_labels[info->method],
             method_tips[info->method],
             info->exhausted ? L"\n\nIt was blocked with every method, so nopeDPI started over "
                               L"with a split. If it still fails, its DNS may be faked."
                             : L"");
}

static void load_site_list(void)
{
    static SiteRow rows[MAX_SITE_ROWS];
    shown_site_changes = site_changes();
    shown_stats_changes = stats_changes();
    const size_t count = collect_rows(rows);

    // The same sites in the same order only need their cells updated, which
    // keeps the scroll position and the selection.
    bool same = count == shown_site_count;
    for (size_t i = 0; same && i < count; ++i) {
        same = strcmp(rows[i].site.name, shown_sites[i].site.name) == 0;
    }
    if (same) {
        memcpy(shown_sites, rows, count * sizeof rows[0]);
        for (size_t i = 0; i < count; ++i) {
            fill_site_row((int)i, &shown_sites[i]);
        }
        update_site_controls();
        return;
    }

    char selected[254] = "";
    const SiteInfo *site = selected_site();
    if (site) {
        strcpy(selected, site->name);
    }
    const int top = ListView_GetTopIndex(site_list);
    memcpy(shown_sites, rows, count * sizeof rows[0]);
    shown_site_count = count;

    SendMessageW(site_list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(site_list);
    int reselect = -1;
    for (size_t i = 0; i < shown_site_count; ++i) {
        const SiteRow *entry = &shown_sites[i];
        const int row = (int)i;
        wchar_t name[254];
        if (!MultiByteToWideChar(CP_UTF8, 0, entry->site.name, -1, name, 254)) {
            name[0] = L'\0';
        }
        LVITEMW item = {.mask = LVIF_TEXT, .iItem = row, .pszText = name};
        ListView_InsertItem(site_list, &item);
        fill_site_row(row, entry);
        if (strcmp(entry->site.name, selected) == 0) {
            reselect = row;
        }
    }
    if (reselect >= 0) {
        ListView_SetItemState(site_list, reselect, LVIS_SELECTED | LVIS_FOCUSED,
                              LVIS_SELECTED | LVIS_FOCUSED);
    }
    // Keep the rows that were in view.
    RECT first;
    if (top > 0 && ListView_GetItemRect(site_list, 0, &first, LVIR_BOUNDS)) {
        ListView_Scroll(site_list, 0, top * (first.bottom - first.top));
    }
    SendMessageW(site_list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(site_list, NULL, TRUE);
    update_site_controls();
}

// Describes the average extra traffic per handshake, such as "1.6 KB in 3
// packets".
static void format_extra(const MethodStats *stats, wchar_t text[64])
{
    if (!stats->handshakes) {
        text[0] = L'\0';
        return;
    }
    const unsigned long long bytes = (stats->extra_bytes + stats->handshakes / 2) /
                                     stats->handshakes;
    const unsigned long long packets = (stats->extra_packets + stats->handshakes / 2) /
                                       stats->handshakes;
    wchar_t size[32];
    if (bytes < 1000) {
        swprintf(size, 32, L"%llu B", bytes);
    } else {
        swprintf(size, 32, L"%.1f KB", (double)bytes / 1000.0);
    }
    swprintf(text, 64, L"%ls in %llu packet%ls", size, packets, packets == 1 ? L"" : L"s");
}

static void update_method_table(void)
{
    const unsigned long changes = stats_changes();
    if (changes == shown_method_changes) {
        return;
    }
    shown_method_changes = changes;
    describe_methods(shown_methods);
    qsort(method_rows, METHOD_COUNT, sizeof method_rows[0], compare_methods);
    for (int row = 0; row < METHOD_COUNT; ++row) {
        const MethodStats *counts = &shown_methods[method_rows[row]];
        wchar_t text[64];
        set_cell(method_table, row, 0, method_labels[method_rows[row]]);
        format_count(counts->handshakes, text);
        set_cell(method_table, row, 1, text);
        format_count(counts->answered, text);
        set_cell(method_table, row, 2, text);
        format_count(counts->blocked, text);
        set_cell(method_table, row, 3, text);
        format_time(counts->answered, counts->typical_ms, text);
        set_cell(method_table, row, 4, text);
        format_extra(counts, text);
        set_cell(method_table, row, 5, text);
    }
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
        limits->ptMinTrackSize.x = scale(640);
        limits->ptMinTrackSize.y = scale(620);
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
        } else if (header->code == LVN_GETINFOTIPW &&
                   (header->hwndFrom == site_list || header->hwndFrom == method_table)) {
            NMLVGETINFOTIPW *tip = (NMLVGETINFOTIPW *)lparam;
            if (header->hwndFrom == method_table && tip->iItem >= 0 &&
                tip->iItem < METHOD_COUNT) {
                const Method method = method_rows[tip->iItem];
                swprintf(tip->pszText, (size_t)tip->cchTextMax, L"%ls: %ls",
                         method_labels[method], method_tips[method]);
            } else if (header->hwndFrom == site_list && tip->iItem >= 0 &&
                       (size_t)tip->iItem < shown_site_count) {
                describe_site_row(&shown_sites[tip->iItem], tip->pszText,
                                  (size_t)tip->cchTextMax);
            }
        } else if (header->code == LVN_COLUMNCLICK && header->hwndFrom == site_list) {
            const NMLISTVIEW *click = (const NMLISTVIEW *)lparam;
            sort_by(&site_sort_column, &site_sort_descending, click->iSubItem,
                    site_numbers | 1u << 6);
            show_sort_arrow(site_list, SITE_COLUMNS, site_sort_column, site_sort_descending);
            load_site_list();
        } else if (header->code == LVN_COLUMNCLICK && header->hwndFrom == method_table) {
            const NMLISTVIEW *click = (const NMLISTVIEW *)lparam;
            sort_by(&method_sort_column, &method_sort_descending, click->iSubItem,
                    method_numbers | 1u << 5);
            show_sort_arrow(method_table, METHOD_COLUMNS, method_sort_column,
                            method_sort_descending);
            shown_method_changes = (unsigned long)-1;
            update_method_table();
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
                           CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(860, system_dpi, 96),
                           MulDiv(680, system_dpi, 96), NULL, NULL, instance, NULL) != NULL;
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
                                : dns->fallback ? L"encrypted when possible"
                                                : L"encrypted";
    if (!dns->server[0]) {
        swprintf(text, size, L"%ls: no DNS servers", dns->adapter);
    } else if (dns->provider != PROVIDER_OTHER) {
        swprintf(text, size, L"%ls: %hs%ls, %ls", dns->adapter, provider_name(dns->provider),
                 dns->automatic ? L" (given by the network)" : L"", encryption);
    } else {
        swprintf(text, size, L"%ls: %ls (%hs), %ls", dns->adapter,
                 dns->automatic ? L"your network's DNS" : L"DNS you set", dns->server,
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
            wcscpy(line, L"No network connection found.");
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
    bool all_safe = view->adapter_count > 0;
    for (size_t i = 0; i < view->adapter_count; ++i) {
        const AdapterDns *dns = &view->adapters[i];
        all_safe &= dns->provider != PROVIDER_OTHER && dns->encrypted && !dns->fallback;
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
             view->dns_busy ? L"Working on DNS. The Log tab shows the details."
             : view->dns == DNS_FAKED && all_safe
                 ? L"Some blocked sites still get odd DNS answers. The Log tab lists them."
             : view->dns == DNS_FAKED
                 ? L"Your network fakes DNS for blocked sites. Use Quad9 or Cloudflare."
             : view->dns == DNS_MATCHES ? L"DNS answers for blocked sites look genuine."
                                        : L"DNS for blocked sites not checked yet.");
}

void update_main_window(const WindowView *view)
{
    static const wchar_t *const state_names[STATE_COUNT] = {
        L"On", L"Paused", L"Stopped by an error (see the Log tab)"};
    if (view->state != shown_state) {
        shown_state = view->state;
        InvalidateRect(state_label, NULL, TRUE);
    }
    set_text(state_label, state_names[view->state]);
    wchar_t text[256];
    swprintf(text, sizeof text / sizeof text[0],
             L"%llu connections helped: %llu opened, %llu blocked", view->split, view->answered,
             view->blocked);
    set_text(counts_label, text);
    set_text(pause_button, view->capturing                 ? L"Pause"
                           : view->state == STATE_FAILED ? L"Try again"
                                                         : L"Resume");

    update_dns(view);
    update_method_table();
    // Columns can be resized by hand, so their tooltips follow.
    place_header_tips(method_table, METHOD_COLUMNS);
    place_header_tips(site_list, SITE_COLUMNS);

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
                 L"Every site uses %ls now, so the methods below are not used. Choose "
                 L"Automatic on the Settings tab to use them.",
                 method_labels[view->options.method]);
    } else {
        wcscpy(text, L"Each site you visited since nopeDPI started, and each site that needs "
                     L"a stronger method. Hover a row or a column title to learn more; select "
                     L"a site to change its method.");
    }
    set_text(sites_note, text);
    const bool changed =
        site_changes() != shown_site_changes || stats_changes() != shown_stats_changes;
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
