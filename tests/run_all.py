"""Runs every test file, several at a time: python tests/run_all.py [-j N] [--limit SECONDS] [FILE ...]

Each file gets a pytest process of its own, so the tests run side by side on every system
without a plugin, and no test can depend on one in another file. They are the same tests as
in `python -m pytest`, which runs them one after the other. A file whose tests cannot be
collected fails the run, and so does a run in which nothing passed. One that does not end
within the limit is stopped and fails, and its output says where it stood. At the end stands
what was skipped, and why.
"""
from __future__ import annotations

import argparse
import collections
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NO_TESTS = 5  # pytest's exit code when a whole file is skipped before its tests are collected


def processors() -> int:
    try:
        return len(os.sched_getaffinity(0))  # what this process may use; Linux and Android
    except AttributeError:
        return os.cpu_count() or 2


def run(path: Path, limit: float) -> tuple[Path, int, str, float]:
    begun = time.monotonic()
    with tempfile.TemporaryFile() as said:  # a pipe would stay open for as long as anything that a test has started
        try:
            # Of a test that takes half the limit, pytest writes down where each of its threads stands.
            code = subprocess.run([sys.executable, '-m', 'pytest', '-q', '-rs', '-p', 'no:cacheprovider',
                                   '-o', f'faulthandler_timeout={limit / 2:.0f}', str(path)], cwd=ROOT, check=False,
                                  stdin=subprocess.DEVNULL, stdout=said, stderr=subprocess.STDOUT, timeout=limit).returncode
            late = ''
        except subprocess.TimeoutExpired:
            code, late = 1, f'\nno end after {limit:.0f} seconds: stopped'
        said.seek(0)
        return path, code, said.read().decode('utf-8', 'replace') + late, time.monotonic() - begun


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('files', nargs='*', type=Path, help='test files (default: every tests/test_*.py)')
    parser.add_argument('-j', '--jobs', type=int, default=processors(), help='files at a time (default: one per processor)')
    parser.add_argument('--limit', type=float, default=600, metavar='SECONDS', help='for each file (default: 600)')
    args = parser.parse_args(argv)
    # The largest first: a long one that starts last would keep the others waiting.
    files = sorted(args.files or (ROOT / 'tests').glob('test_*.py'), key=lambda path: path.stat().st_size, reverse=True)
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    print(f'{len(files)} test files, {args.jobs} at a time, Python {sys.version.split()[0]} on {sys.platform}', flush=True)
    counts, reasons, failed, begun = collections.Counter(), collections.Counter(), [], time.monotonic()
    with ThreadPoolExecutor(args.jobs) as pool:
        for task in as_completed([pool.submit(run, path, args.limit) for path in files]):
            path, code, out, seconds = task.result()
            last = (out.strip().splitlines() or ['no output'])[-1]
            counts.update({what.rstrip('s'): int(number) for number, what in re.findall(r'(\d+) (passed|skipped|failed|errors?)\b', last)})
            for number, reason in re.findall(r'^SKIPPED \[(\d+)\] [^ ]+ (.*)$', out, re.M):
                reasons[reason] += int(number)
            if code not in (0, NO_TESTS):
                failed.append(path.name)
                print(out, flush=True)
            print(f'{"ok" if path.name not in failed else "FAILED":<6} {seconds:6.1f}s  {path.name}: {last}', flush=True)
    print('\nskipped, and why:' if reasons else '\nnothing was skipped')
    for reason, number in reasons.most_common():
        print(f'  {number:4d}  {reason}')
    print(f'\n{counts["passed"]} passed, {counts["skipped"]} skipped, {counts["failed"]} failed, {counts["error"]} error(s) '
          f'in {len(files)} files, {time.monotonic() - begun:.0f}s')
    if failed:
        print('FAILED: ' + ' '.join(sorted(failed)))
    return 1 if failed or not counts['passed'] else 0


if __name__ == '__main__':
    sys.exit(main())
