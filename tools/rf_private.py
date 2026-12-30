#!/usr/bin/env python3
"""The private parts of entries in the node of RF_DATA_DIR: show one, erase them, check them.

    python tools/rf_private.py disclose --entry 17 --output disclosure.json
    python tools/rf_private.py erase --entry 17 --entry 18 --reference case-2031
    python tools/rf_private.py erase --subject customer-4711
    python tools/rf_private.py erase --due          all whose time has come (from a daily job)
    python tools/rf_private.py erase --due --dry-run
    python tools/rf_private.py check                compare each with what its entry committed to

A disclosure (rf.disclosure.v1) proves with a receipt for its entry what the entry said:
rf_verify.py receipt.json --receipt --disclosure disclosure.json. Erasing cannot be undone. Both are
entries in the ledger, which name the entries but never a subject. docs/PERSONAL-DATA.md says more.

Exit codes: 0 done; 1 it failed, or the check found damage; 3 erased, but the old pages are still in
SQLite's log, because a program is reading the ledger: run the same command again.
"""
from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _disclose(rf_core: Any, rf_private: Any, entry_id: int, output: str) -> int:
    with contextlib.closing(rf_core._connect()) as conn:
        document = rf_private.disclosure(conn, entry_id)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        # Recorded before anybody has it.
        rf_core.append_entry('audit.cli', {'actor': getpass.getuser(), 'action': 'private.read', 'entries': [entry_id]})
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            handle.write(rf_core._canonical_json(document) + '\n')
    except BaseException:
        os.unlink(output)
        raise
    print(f'DISCLOSURE={output}')
    return 0


def _erase(rf_core: Any, rf_private: Any, what: dict[str, Any], reference: str | None, dry_run: bool) -> int:
    total, more = 0, True
    while more:
        with contextlib.closing(rf_core._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            done = rf_private.erase(conn, f'local-cli:{getpass.getuser()}', reference=reference, **what)
            conn.execute('ROLLBACK' if dry_run else 'COMMIT')
        total, more = total + len(done['erased']), done['more'] and not dry_run
        for entry_id in done['erased']:
            print(f'{"WOULD_ERASE" if dry_run else "ERASED"}={entry_id}')
    if dry_run:
        return 0
    print(f'PRIVATE_PARTS_ERASED={total}')
    with contextlib.closing(rf_core._connect()) as conn:
        if not rf_core.empty_log(conn):
            print('Erased, but a program is reading the ledger, so that the old pages are still in ledger.db-wal: '
                  'run this again when it is done.', file=sys.stderr)
            return 3
    return 0


def _check(rf_core: Any, rf_private: Any) -> int:
    with contextlib.closing(rf_core._connect()) as conn:
        conn.execute('BEGIN')
        kept, due = rf_private.count(conn)
        damage = 0
        for damage, line in enumerate(rf_private.damaged(conn), 1):
            print(f'DAMAGED: {line}')
    print(f'PRIVATE_PARTS={kept}')
    print(f'PRIVATE_PARTS_DUE={due}')
    print(f'PRIVATE_PARTS_DAMAGED={damage}')
    return 1 if damage else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)
    disclose = sub.add_parser('disclose', help='write the private part of an entry to a new file')
    disclose.add_argument('--entry', type=int, required=True, metavar='ID')
    disclose.add_argument('--output', required=True, metavar='FILE')
    erase = sub.add_parser('erase', help='erase private parts for good')
    which = erase.add_mutually_exclusive_group(required=True)
    which.add_argument('--entry', type=int, action='append', metavar='ID', help='of this entry; repeatable')
    which.add_argument('--subject', help='all about this subject')
    which.add_argument('--due', action='store_true', help='all whose erase_after_days are over')
    erase.add_argument('--reference', help='a case number for the ledger, say; nothing personal')
    erase.add_argument('--dry-run', action='store_true', help='only say which ones')
    sub.add_parser('check', help='compare what is kept with the ledger')
    args = parser.parse_args(argv)

    if not os.environ.get('RF_DATA_DIR'):
        print('RF_DATA_DIR must be set', file=sys.stderr)
        return 2
    sys.path.insert(0, str(ROOT / 'core'))
    import rf_core
    import rf_private

    if not rf_core.DB_PATH.is_file():
        print(f'ERROR: there is no ledger at {rf_core.DB_PATH}', file=sys.stderr)
        return 1
    try:
        rf_core.init_db()  # a ledger of an older release has no place for private parts yet
        if args.cmd == 'disclose':
            return _disclose(rf_core, rf_private, args.entry, args.output)
        if args.cmd == 'erase':
            what = {'entry_ids': args.entry, 'subject': args.subject, 'due': args.due}
            return _erase(rf_core, rf_private, what, args.reference, args.dry_run)
        return _check(rf_core, rf_private)
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
