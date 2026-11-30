#ifndef NOPEDPI_LOG_H
#define NOPEDPI_LOG_H

// Every message nopeDPI reports goes through here, so the console program
// can print it and the tray program can show it in its log window.

typedef enum {
    LOG_INFO,   // Routine progress, such as each handshake.
    LOG_NOTICE, // Worth telling the user about, such as a site found blocked.
    LOG_ERROR
} LogLevel;

// Receives one UTF-8 message, which may span lines but has no final newline.
// Called from any thread.
typedef void (*LogSink)(LogLevel level, const char *message);

// Replaces the default sink, which prints errors to stderr and the rest to
// stdout. Set it before other threads log.
void set_log_sink(LogSink sink);
void log_message(LogLevel level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

#endif
