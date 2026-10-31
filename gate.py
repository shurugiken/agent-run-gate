"""Approve output only when review, content fingerprint and proof agree."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import time


def fingerprint(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('directory required')
    digest = hashlib.sha256()
    for current, directories, files in os.walk(root, followlinks=False,
                                              onerror=lambda error: (_ for _ in ()).throw(error)):
        if Path(current) == root:
            directories[:] = [name for name in directories if name != '.git']
            files = [name for name in files if name != '.git']
        for name in sorted(directories + files):
            path = Path(current) / name
            before = path.lstat()
            if stat.S_ISLNK(before.st_mode) or getattr(before, 'st_file_attributes', 0) & 0x400:
                raise ValueError('linked tree entries refused')
            relative = path.relative_to(root).as_posix()
            entry = [relative, stat.S_IMODE(before.st_mode), 'directory' if path.is_dir() else 'file']
            digest.update(json.dumps(entry, ensure_ascii=True).encode() + b'\0')
            if stat.S_ISREG(before.st_mode):
                content = hashlib.sha256()
                with path.open('rb') as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        content.update(chunk)
                digest.update(content.digest())
                after = path.stat()
                if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                    raise ValueError('tree changed while reading')
            elif not stat.S_ISDIR(before.st_mode):
                raise ValueError('special files refused')
        directories.sort()
    # Bind the commit and staging area as well as all ignored and untracked files.
    if (root / '.git').exists():
        for command in (['rev-parse', '--verify', 'HEAD'], ['ls-files', '--stage', '-z']):
            result = subprocess.run(['git', '-C', str(root), *command], capture_output=True,
                                    timeout=15, stdin=subprocess.DEVNULL)
            if result.returncode and command[0] != 'rev-parse':
                raise ValueError('index unavailable')
            digest.update(str(result.returncode).encode() + b'\0' + result.stdout)
    return digest.hexdigest()


def review_ok(review, current):
    if not isinstance(review, dict):
        return False
    if review.get('verdict') != 'APPROVED' or review.get('fingerprint') != current:
        return False
    if not isinstance(review.get('summary'), str) or not review['summary'].strip():
        return False
    for key in ('coverage', 'limitations'):
        items = review.get(key)
        if not isinstance(items, list) or any(not isinstance(item, str) or not item.strip() for item in items):
            return False
    if not review['coverage'] or not isinstance(review.get('findings'), list):
        return False
    for item in review['findings']:
        if (not isinstance(item, dict) or item.get('severity') != 'low'
                or any(not isinstance(item.get(key), str) or not item[key].strip()
                       for key in ('path', 'evidence', 'fix'))):
            return False
    return True


def gate(repo, review, proof, timeout=60, runner=subprocess.run):
    if not proof or not isinstance(proof, list) or any(not isinstance(arg, str) or not arg for arg in proof):
        return {'status': 'blocked', 'reason': 'proof-required'}, 1
    if not math.isfinite(timeout) or timeout <= 0:
        return {'status': 'blocked', 'reason': 'invalid-timeout'}, 1
    try:
        before = fingerprint(repo)
        if not review_ok(review, before):
            return {'status': 'blocked', 'reason': 'review-or-fingerprint'}, 1
        result = runner(proof, cwd=repo, capture_output=True, timeout=timeout,
                        shell=False, stdin=subprocess.DEVNULL)
        if result.returncode:
            return {'status': 'blocked', 'reason': 'proof-failed'}, 1
        if fingerprint(repo) != before:
            return {'status': 'blocked', 'reason': 'tree-changed'}, 1
        return {'status': 'approved', 'fingerprint': before, 'proof_exit': 0}, 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'status': 'blocked', 'reason': 'verification-incomplete'}, 1


def watcher_state(run_dir, alive, now, previous_size, changed_at, stall_seconds):
    if stall_seconds <= 0 or not math.isfinite(stall_seconds):
        raise ValueError('invalid stall threshold')
    root = Path(run_dir)
    if (root / 'run.done').is_file():
        return 'DONE', previous_size, changed_at
    if not alive:
        return 'DIED', previous_size, changed_at
    log = root / 'agent.log'
    size = log.stat().st_size if log.exists() else 0
    if size != previous_size:
        return 'RUNNING', size, now
    if now - changed_at >= stall_seconds:
        return 'STALL', size, changed_at
    return 'RUNNING', size, changed_at


def process_alive(pid):
    if pid <= 0:
        raise ValueError('positive PID required')
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            # Access denied means it may be alive; do not claim it crashed.
            if ctypes.get_last_error() == 5:
                return True
            return False
        try:
            code = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
                raise OSError('process status unavailable')
            return code.value == 259
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    snapshot = commands.add_parser('fingerprint')
    snapshot.add_argument('repo', type=Path)
    check = commands.add_parser('check')
    check.add_argument('repo', type=Path)
    check.add_argument('--review', required=True, type=Path)
    check.add_argument('--proof', required=True, help='JSON array of trusted operator arguments')
    check.add_argument('--timeout', type=float, default=60)
    watch = commands.add_parser('watch')
    watch.add_argument('run_dir', type=Path)
    watch.add_argument('--pid', type=int, required=True)
    watch.add_argument('--stall-seconds', type=float, default=1200)
    args = parser.parse_args(argv)
    try:
        if args.command == 'fingerprint':
            print(fingerprint(args.repo))
            return 0
        if args.command == 'check':
            review_path = args.review.resolve(strict=True)
            if review_path.is_relative_to(args.repo.resolve()):
                raise ValueError('review must be outside the tree')
            review = json.loads(review_path.read_text(encoding='utf-8'))
            result, code = gate(args.repo, review, json.loads(args.proof), args.timeout)
            print(json.dumps(result, sort_keys=True))
            return code
        size, changed = -1, time.monotonic()
        while True:
            state, size, changed = watcher_state(args.run_dir, process_alive(args.pid),
                time.monotonic(), size, changed, args.stall_seconds)
            if state != 'RUNNING':
                print(state)
                return {'DONE': 0, 'DIED': 2, 'STALL': 3}[state]
            time.sleep(1)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print('ERROR: verification incomplete; output withheld')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
