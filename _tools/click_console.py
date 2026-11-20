"""Provide console streams if Explorer launched a script through windowed Python."""
import os
import sys


def ensure_console():
    if os.name != 'nt' or all(stream is not None for stream in (sys.stdin, sys.stdout, sys.stderr)):
        return
    import ctypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    if not kernel.GetConsoleWindow() and not kernel.AllocConsole():
        raise ctypes.WinError(ctypes.get_last_error())
    sys.stdin = open('CONIN$', 'r', encoding='utf-8')
    sys.stdout = open('CONOUT$', 'w', encoding='utf-8', buffering=1)
    sys.stderr = open('CONOUT$', 'w', encoding='utf-8', buffering=1)


def pause_before_exit():
    if '--no-pause' not in sys.argv and sys.stdin is not None and sys.stdin.isatty():
        try:
            input('\nPress Enter to close...')
        except (EOFError, OSError, KeyboardInterrupt):
            pass
