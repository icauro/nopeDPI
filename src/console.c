#include <windows.h>

#include <stdio.h>

#include "console.h"

static bool interactive_console(void)
{
    DWORD input_mode;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &input_mode);
}

bool ask_console(const char *question)
{
    if (!interactive_console()) {
        return false;
    }
    printf("%s [y/N] ", question);
    fflush(stdout);
    char answer[16];
    return fgets(answer, sizeof answer, stdin) && (answer[0] == 'y' || answer[0] == 'Y');
}

void pause_if_own_console(void)
{
    DWORD attached_process;
    if (GetConsoleProcessList(&attached_process, 1) == 1 && interactive_console()) {
        fflush(stdout);
        fputs("Press Enter to close.\n", stderr);
        (void)getchar();
    }
}
