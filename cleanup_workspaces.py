"""Preview cleanup targets and ask Y/N before deleting anything."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / '_tools'))
from click_console import ensure_console, pause_before_exit

if __name__ == '__main__':
    try:
        ensure_console()
        from workspace_storage import cleanup_main
        raise SystemExit(cleanup_main())
    except Exception as error:
        print(f'Workspace cleanup failed: {error}', file=sys.stderr)
        raise SystemExit(1)
    finally:
        pause_before_exit()
