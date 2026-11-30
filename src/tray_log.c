#include "tray_log.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"

enum {
    PENDING_SIZE = 256 * 1024, // Bytes of messages waiting for the GUI thread.
    KEEP_CHARS = 1000000,      // The view drops its oldest lines past this.
    DROP_CHARS = 250000
};

static HWND edit;
static HFONT font;
static HWND wake_window;
static UINT wake_message;

// Other threads fill one buffer while the GUI thread empties the other.
static SRWLOCK lock = SRWLOCK_INIT;
static char buffers[2][PENDING_SIZE];
static size_t filling; // Index of the buffer that collects messages.
static size_t pending_size;
static bool dropped;

// Call with the lock held. Returns false when the text does not fit.
static bool append_pending(const char *text, size_t length)
{
    if (PENDING_SIZE - pending_size < length) {
        dropped = true;
        return false;
    }
    memcpy(buffers[filling] + pending_size, text, length);
    pending_size += length;
    return true;
}

static void collect_message(LogLevel level, const char *message)
{
    (void)level;
    SYSTEMTIME now;
    GetLocalTime(&now);
    char stamp[16];
    const int stamp_length = snprintf(stamp, sizeof stamp, "%02u:%02u:%02u  ", now.wHour,
                                      now.wMinute, now.wSecond);

    AcquireSRWLockExclusive(&lock);
    const bool wake = !pending_size;
    if (append_pending(stamp, (size_t)stamp_length)) {
        // The edit control needs CRLF line ends.
        for (const char *line = message; line;) {
            const char *end = strchr(line, '\n');
            const size_t length = end ? (size_t)(end - line) : strlen(line);
            if (!append_pending(line, length) || !append_pending("\r\n", 2)) {
                break;
            }
            line = end ? end + 1 : NULL;
        }
    }
    ReleaseSRWLockExclusive(&lock);
    if (wake) {
        PostMessageW(wake_window, wake_message, 0, 0);
    }
}

static void append_to_window(const char *text, size_t size)
{
    const int length = MultiByteToWideChar(CP_UTF8, 0, text, (int)size, NULL, 0);
    wchar_t *wide = length > 0 ? malloc(((size_t)length + 1) * sizeof *wide) : NULL;
    if (!wide) {
        return;
    }
    MultiByteToWideChar(CP_UTF8, 0, text, (int)size, wide, length);
    wide[length] = L'\0';

    if (GetWindowTextLengthW(edit) > KEEP_CHARS) {
        const LRESULT line = SendMessageW(edit, EM_LINEFROMCHAR, DROP_CHARS, 0);
        const LRESULT start = SendMessageW(edit, EM_LINEINDEX, line + 1, 0);
        SendMessageW(edit, EM_SETSEL, 0, start);
        SendMessageW(edit, EM_REPLACESEL, FALSE, (LPARAM)L"");
    }
    const int end = GetWindowTextLengthW(edit);
    SendMessageW(edit, EM_SETSEL, end, end);
    SendMessageW(edit, EM_REPLACESEL, FALSE, (LPARAM)wide);
    free(wide);
}

void flush_log(void)
{
    AcquireSRWLockExclusive(&lock);
    const size_t taken = filling;
    const size_t size = pending_size;
    const bool lost = dropped;
    filling ^= 1;
    pending_size = 0;
    dropped = false;
    ReleaseSRWLockExclusive(&lock);

    append_to_window(buffers[taken], size);
    if (lost) {
        static const char gap[] = "(Some messages were dropped while the log was busy.)\r\n";
        append_to_window(gap, sizeof gap - 1);
    }
}


void start_log(HWND wake, UINT message)
{
    wake_window = wake;
    wake_message = message;
    set_log_sink(collect_message);
}

void set_log_dpi(UINT dpi)
{
    HFONT previous = font;
    font = CreateFontW(-MulDiv(9, (int)dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    SendMessageW(edit, WM_SETFONT, (WPARAM)font, TRUE);
    const WORD margin = (WORD)MulDiv(8, (int)dpi, 96);
    SendMessageW(edit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELONG(margin, margin));
    if (previous) {
        DeleteObject(previous);
    }
}

HWND create_log_view(HWND parent)
{
    edit = CreateWindowExW(0, L"EDIT", L"",
                           WS_CHILD | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY |
                               ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                           0, 0, 0, 0, parent, NULL, GetModuleHandleW(NULL), NULL);
    if (edit) {
        SendMessageW(edit, EM_SETLIMITTEXT, 4 * KEEP_CHARS, 0);
    }
    return edit;
}

void scroll_log_to_end(void)
{
    const int end = GetWindowTextLengthW(edit);
    SendMessageW(edit, EM_SETSEL, end, end);
    SendMessageW(edit, EM_SCROLLCARET, 0, 0);
}
