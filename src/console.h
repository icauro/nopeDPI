#ifndef NOPEDPI_CONSOLE_H
#define NOPEDPI_CONSOLE_H

#include <stdbool.h>

// Asks a yes-or-no question in the console. Returns false for no, or when
// nobody can answer because input is not a console.
bool ask_console(const char *question);
// Keeps a console window open when Explorer started the program in it.
void pause_if_own_console(void);

#endif
