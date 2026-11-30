#include "log.h"

#include <stdarg.h>
#include <stdio.h>

static void print_message(LogLevel level, const char *message)
{
    FILE *stream = level == LOG_ERROR ? stderr : stdout;
    fputs(message, stream);
    fputc('\n', stream);
    fflush(stream);
}

static LogSink sink = print_message;

void set_log_sink(LogSink new_sink)
{
    sink = new_sink ? new_sink : print_message;
}

void log_message(LogLevel level, const char *format, ...)
{
    char message[1024];
    va_list arguments;
    va_start(arguments, format);
    const int length = vsnprintf(message, sizeof message, format, arguments);
    va_end(arguments);
    if (length >= 0) {
        sink(level, message);
    }
}
