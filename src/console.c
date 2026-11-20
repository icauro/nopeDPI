#include <windows.h>

#include <stdio.h>

#include "console.h"

void pause_if_own_console(void)
{
    DWORD attached_process;
    DWORD input_mode;
    if (GetConsoleProcessList(&attached_process, 1) == 1 &&
        GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &input_mode)) {
        fflush(stdout);
        fputs("Press Enter to close.\n", stderr);
        (void)getchar();
    }
}
