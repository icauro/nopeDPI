#ifndef NOPEDPI_TRAY_LOG_H
#define NOPEDPI_TRAY_LOG_H

#include <windows.h>

// The tray program's log view, a read-only text box on the window's Log tab.
// Messages from any thread wait in a buffer until the GUI thread moves them
// into the view, so it keeps the recent history even while hidden.

// Creates the view as a hidden child of parent. Call before start_log.
HWND create_log_view(HWND parent);
// Makes the view the log sink. Messages post wake_message to wake_window.
void start_log(HWND wake_window, UINT wake_message);
// Picks the view's font size for the window's DPI.
void set_log_dpi(UINT dpi);
// Moves waiting messages into the view. Call on the GUI thread when
// wake_message arrives.
void flush_log(void);
void scroll_log_to_end(void);

#endif
