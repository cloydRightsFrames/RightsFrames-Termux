#!/usr/bin/env python3
"""Backups that are proven to restore, on the command line (the engine: core/rf_backup.py).

    python tools/rf_backup.py backup PINS TARGET...     back up now and prove every copy
    python tools/rf_backup.py status TARGET...          each target's newest backup, and its age
    python tools/rf_backup.py drill PINS TARGET...      fetch and restore the newest one, to throw away
    python tools/rf_backup.py restore SOURCE PINS [FOLDER]

On a phone, termux/rf-backup.sh calls it: that is the command to use there. A TARGET is a folder or an
rclone remote (gdrive:RightsFrames), a SOURCE a target or one .rfb file, PINS a file of anchor pins
from outside the node, one JSON object per line; it may be empty.

Settings (environment): RF_DATA_DIR, the data directory; RF_KEY_PASSPHRASE_FILE, the passphrase that
seals the backups; RF_BACKUP_KEEP (14), the newest backups that stay and the days that keep their last
one; RF_BACKUP_MONTHS (12), the months that keep their first one; RF_BACKUP_MAX_MB (512), the most of
everything but the ledger and its anchors; RF_BACKUP_MAX_AGE_HOURS (48), for status; RF_BACKUP_TMP, a
folder with room for twice the record; RF_BACKUP_RECORD=0, no node.backup entry in the ledger. With
RF_STATE_DIR the node's own records on a phone are saved too.

It prints KIND<TAB>LABEL<TAB>TEXT lines (ok, note, warn, bad). Exit codes: 0 done; 2 a target was out of
reach; 4 needs attention; 1 a wrong command, or no key passphrase given.
"""
from __future__ import annotations

import getpass
import os
import re
import signal
import sqlite3
import subprocess  # nosec B404 - for its exceptions only
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core import rf_backup  # noqa: E402


def tell(kind: str, label: str, text: str) -> None:
    print(kind, *(re.sub(r'[^ -~]+', ' ', part) for part in (label, text)), sep='\t', flush=True)


def _ask() -> bytes:
    return getpass.getpass('key passphrase: ').encode()


def main(argv: list[str]) -> int:
    command, *rest = argv or ['']
    if command in ('-h', '--help'):
        print(__doc__)
        return 0
    least, most = {'backup': (2, 999), 'status': (1, 999), 'drill': (2, 999), 'restore': (2, 3)}.get(command, (1, 0))
    if not least <= len(rest) <= most:
        print(__doc__, file=sys.stderr)
        return 1
    if not os.environ.get('RF_DATA_DIR'):
        tell('bad', command, 'RF_DATA_DIR is not set')
        return 1
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # so that the copies it works with are deleted
    try:
        settings = rf_backup.Settings.from_env()
        if command == 'backup':
            return rf_backup.backup(settings, Path(rest[0]), rest[1:], tell).code
        if command == 'status':
            return rf_backup.status(settings, rest, tell)
        if command == 'drill':
            return rf_backup.drill(settings, Path(rest[0]), rest[1:], tell)
        return rf_backup.restore(settings, rest[0], Path(rest[1]), tell, rest[2] if rest[2:] else '', ask=_ask)
    except rf_backup.Unreachable as exc:
        tell('warn', 'target', f'not reachable: {exc}')
        return 2
    except EOFError:
        tell('bad', 'restore', 'no key passphrase given')
        return 1
    except (rf_backup.BadBackup, OSError, ValueError, KeyError, TypeError, sqlite3.Error,
            subprocess.SubprocessError) as exc:
        tell('bad', command, str(exc))
        return 4


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
