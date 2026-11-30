#ifndef NOPEDPI_TRAY_WINDOW_H
#define NOPEDPI_TRAY_WINDOW_H

#include <windows.h>

#include <stdbool.h>

#include "capture.h"
#include "dns_fix.h"
#include "sites.h"

// The tray program's window: filtering status, known sites, settings and
// the log on four tabs. Its controls send the tray menu's commands to the
// tray window; the Sites tab changes sites directly.

// Commands from the tray menu and the window. They start above the dialog
// IDs that keyboard handling sends, such as IDOK.
enum {
    CMD_PAUSE = 100,
    CMD_OPEN,
    CMD_SHOW_LOG,
    CMD_BLOCK_QUIC,
    CMD_UDP_DECOYS,
    CMD_LEARN_METHODS,
    CMD_FIRST_METHOD, // One command per method follows.
    CMD_DNS_QUAD9 = CMD_FIRST_METHOD + METHOD_COUNT,
    CMD_DNS_CLOUDFLARE,
    CMD_DNS_RESTORE,
    CMD_DNS_CHECK,
    CMD_AUTOSTART,
    CMD_EXIT
};

enum { MAX_SHOWN_ADAPTERS = 4 };

typedef enum { STATE_RUNNING, STATE_PAUSED, STATE_FAILED, STATE_COUNT } State;

typedef enum { DNS_NOT_CHECKED, DNS_MATCHES, DNS_FAKED } DnsFinding;

typedef enum { TAB_STATUS, TAB_SITES, TAB_SETTINGS, TAB_LOG, TAB_COUNT } Tab;

// What the window shows.
typedef struct {
    State state;
    bool capturing;
    unsigned long long split;
    unsigned long long answered;
    unsigned long long blocked;
    Options options;
    bool autostart;
    bool dns_busy;
    DnsFinding dns;
    AdapterDns adapters[MAX_SHOWN_ADAPTERS]; // What each connected adapter uses.
    size_t adapter_count;
} WindowView;

extern const COLORREF state_colors[STATE_COUNT];
extern const wchar_t *const method_labels[METHOD_COUNT];

// Creates the hidden window with the log view in its Log tab.
bool create_main_window(HINSTANCE instance, HICON icon, HWND command_window);
// Shows the window on the given tab, or on its current tab with TAB_COUNT.
void show_main_window(Tab tab);
bool main_window_visible(void);
void update_main_window(const WindowView *view);
// Handles keyboard navigation between the window's controls. Returns true
// when the message needs no further dispatch.
bool main_window_message(MSG *message);

#endif
