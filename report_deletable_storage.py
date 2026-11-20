"""Report .artifacts and .builds storage under this development folder."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / '_tools'))
from click_console import ensure_console, pause_before_exit

if __name__ == '__main__':
    try:
        ensure_console()
        from workspace_storage import report_main
        if '--json' not in sys.argv and not any(flag in sys.argv for flag in ('--help', '-h')):
            print('Scanning total and cleanable workspace storage...\nThis can take a few minutes. Please wait.\n', flush=True)
        raise SystemExit(report_main())
    except Exception as error:
        print(f'Storage report failed: {error}', file=sys.stderr)
        raise SystemExit(1)
    finally:
        pause_before_exit()
