"""Discover explicitly declared cleanup owners without following linked folders."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / '_tools/cleanup'))
KINDS = {'artifacts': '.artifacts', 'builds': '.builds'}


def linked(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & 0x400)


def owned_path(owner, relative, allow_absent=False):
    relative = Path(relative)
    if relative.is_absolute() or not relative.parts or '..' in relative.parts:
        raise ValueError(f'Expected a path inside {owner}: {relative}')
    path = owner / relative
    for current in reversed([path, *path.parents]):
        if current == owner or current.is_relative_to(owner):
            if not current.exists() and not current.is_symlink():
                if allow_absent:
                    continue
                raise ValueError(f'Missing declared path: {current}')
            if linked(current):
                raise ValueError(f'Refusing linked/reparse path: {current}')
    if not path.resolve().is_relative_to(owner.resolve()):
        raise ValueError(f'Path leaves its owner: {path}')
    return path


def add_selection(parser):
    parser.add_argument('--no-pause', action='store_true',
                        help='Exit immediately instead of waiting for Enter in an interactive console')
    parser.add_argument('--workspace', action='append', default=[], metavar='NAME',
                        help='Select a relative child workspace; repeat to select several')
    parser.add_argument('--current-only', action='store_true',
                        help='Only selected workspace owners, without their declared children')
    parser.add_argument('--kind', choices=('all', 'artifacts', 'builds'), default='all')


def pause_before_exit():
    import sys
    if '--no-pause' in sys.argv or sys.stdin is None or not sys.stdin.isatty():
        return
    try:
        input('\nPress Enter to close...')
    except (EOFError, OSError, KeyboardInterrupt):
        pass


def discover(selected, current_only):
    nodes = []
    seen = set()
    aliases = {'.': ROOT, ROOT.name: ROOT}

    def visit(owner):
        if owner in seen:
            raise ValueError(f'Duplicate workspace owner: {owner}')
        seen.add(owner)
        nodes.append(('.', owner))
        if owner != ROOT:
            aliases[owner.relative_to(ROOT).as_posix()] = owner
        config = json.loads(owned_path(owner, '_tools/workspace.json').read_text(encoding='utf-8-sig'))
        children = config.get('children', [])
        if not isinstance(children, list):
            raise ValueError(f'Expected a children list: {owner}')
        for relative in children:
            if set(Path(relative).parts) & {'.artifacts', '.builds'}:
                raise ValueError(f'Child workspace inside disposable output: {relative}')
            visit(owned_path(owner, relative))

    visit(ROOT)
    unknown = set(selected) - set(aliases)
    if unknown:
        raise ValueError('Unknown workspace selection: ' + ', '.join(sorted(unknown)))
    chosen = [aliases[name] for name in selected] if selected else [ROOT]
    return [(family, owner) for family, owner in nodes if any(owner == root or
            (not current_only and owner.is_relative_to(root)) for root in chosen)]


def selected_kinds(kind):
    return list(KINDS) if kind == 'all' else [kind]


def cleanup_engine(owner, family, relative):
    # Children may reuse a cleanup engine within their workspace tree.
    if Path(relative).is_absolute():
        raise ValueError(f'Cleanup engine must use a relative path: {relative}')
    family_root = ROOT / family
    path = Path(os.path.abspath(owner / relative))
    if not path.is_relative_to(family_root):
        raise ValueError(f'Cleanup engine leaves its workspace family: {path}')
    return owned_path(family_root, path.relative_to(family_root))


def report_main():
    from storage_report import local_main
    return local_main(ROOT)


def cleanup_main():
    from storage_targets import cleanup_targets
    import subprocess
    import sys
    parser = argparse.ArgumentParser(description='Preview or invoke existing workspace cleanup commands.')
    add_selection(parser)
    parser.add_argument('--apply', action='store_true', help='Ask Y/N, then invoke cleanup if confirmed')
    args = parser.parse_args()
    nodes = discover(args.workspace, args.current_only)
    commands = []
    # Validate the complete command plan before any child process can run.
    for family, owner in nodes:
        config = json.loads(owned_path(owner, '_tools/workspace.json').read_text(encoding='utf-8-sig'))
        cleanup_engine(owner, family, config['cleanup_engine'])
        for kind in selected_kinds(args.kind):
            script = owned_path(owner, f'_tools/cleanup/cleanup_{kind}.py')
            if not script.is_file():
                raise ValueError(f'Expected cleanup script: {script}')
            targets = cleanup_targets(owner, KINDS[kind])
            commands.append((owner, [sys.executable, str(script), '--current-only'], targets))
    print(f'PREVIEW: {len(commands)} cleanup commands. Nothing deleted yet.', flush=True)
    for owner, command, targets in commands:
        for target, _ in targets:
            print(f'Target: {target}', flush=True)
        print(subprocess.list2cmdline(command), flush=True)
    interactive = sys.stdin is not None and sys.stdin.isatty()
    wants_cleanup = args.apply or (len(sys.argv) == 1 and interactive)
    if not wants_cleanup:
        print('Nothing executed or deleted. Add --apply to review and confirm cleanup.')
        return 0
    if not interactive:
        print('Cleanup requires interactive Y/N confirmation. Nothing deleted.')
        return 1
    try:
        while True:
            answer = input('\nDelete the folders shown above? [y/N]: ').strip().casefold()
            if answer in ('', 'n', 'no'):
                print('Cleanup cancelled. Nothing deleted.')
                return 0
            if answer in ('y', 'yes'):
                break
            print('Enter Y or N; pressing Enter cancels.')
    except (EOFError, KeyboardInterrupt):
        print('\nCleanup cancelled. Nothing deleted.')
        return 0
    # Recheck the full approved target set and Unity state before starting any deletion.
    for owner, command, targets in commands:
        kind = '.artifacts' if Path(command[1]).name == 'cleanup_artifacts.py' else '.builds'
        if cleanup_targets(owner, kind, require_unity_closed=True) != targets:
            raise ValueError('Cleanup targets changed; run again to preview the new targets')
    failures = 0
    for owner, command, _ in commands:
        print(subprocess.list2cmdline(command), flush=True)
        try:
            result = subprocess.run(command, cwd=owner, check=False)
            failures += int(result.returncode != 0)
        except OSError as error:
            failures += 1
            print(f'FAILED: {error}', flush=True)
    if failures:
        print(f'{failures} cleanup commands failed; review the output above.')
    else:
        print('Cleanup commands completed.')
    return 1 if failures else 0
