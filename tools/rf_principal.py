#!/usr/bin/env python3
"""Who may use the API of the node in RF_DATA_DIR: its principals, their scopes and tokens.

    python tools/rf_principal.py create --id billing-agent --scopes entries:write
    python tools/rf_principal.py create --id ops --scopes admin:principals,ledger:read --token-file ops.token
    python tools/rf_principal.py rotate --id billing-agent --overlap-seconds 3600
    python tools/rf_principal.py list
    python tools/rf_principal.py revoke --id billing-agent

A new token is shown once, on the line TOKEN=…, or written to a new file with --token-file (mode
0600). The node keeps only a salted hash of it: a lost token cannot be shown again, only rotated.
Every change is an entry in the ledger. Run this as the user who owns the data directory.
"""
from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'core'))
import rf_durable  # noqa: E402


@contextlib.contextmanager
def _token_file(path: str | None) -> Iterator[int | None]:
    """The new file for a token, open for writing. It is made before the token is, so that no
    token is lost to a file that cannot be written, and removed if there is no token after all."""
    if path is None:
        yield None
        return
    descriptor, holds_it = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600), False
    try:
        yield descriptor
        os.fsync(descriptor)
        rf_durable.sync_folder(Path(path).absolute().parent)
        holds_it = True
    finally:
        os.close(descriptor)
        if not holds_it:
            os.unlink(path)  # once it is closed: Windows deletes no open file


def _hand_over(token: str, descriptor: int | None, path: str | None) -> None:
    if descriptor is None:
        print(f'TOKEN={token}')
        print('This is the only time that the token is shown.', file=sys.stderr)
    else:
        os.write(descriptor, token.encode('ascii') + b'\n')
        print(f'TOKEN_FILE={path}')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)
    create = sub.add_parser('create', help='a new principal and its token')
    create.add_argument('--scopes', required=True, help='what it may do, by comma')
    create.add_argument('--label', default='', help='a note for people, up to 128 characters')
    create.add_argument('--if-absent', action='store_true', help='succeed without a change if it exists')
    rotate = sub.add_parser('rotate', help='a new token for a principal')
    rotate.add_argument('--overlap-seconds', type=int, default=0,
                        help='how long the old token stays valid (default 0)')
    for command in (create, rotate):
        command.add_argument('--expires-in-days', type=int, help='how long the token lasts (default: no end)')
        command.add_argument('--token-file', help='write the token to this new file instead of showing it')
    sub.add_parser('list', help='all principals, without anything secret')
    revoke = sub.add_parser('revoke', help='end a principal for good; its name is never used again')
    for command in (create, rotate, revoke):
        command.add_argument('--id', required=True)
    args = parser.parse_args(argv)

    if not os.environ.get('RF_DATA_DIR'):
        print('RF_DATA_DIR must be set', file=sys.stderr)
        return 2
    import rf_auth  # it finds the ledger through RF_DATA_DIR

    actor = f'local-cli:{getpass.getuser()}'
    try:
        if args.cmd == 'create':
            if args.if_absent and rf_auth.get_principal(args.id) is not None:
                print(f'EXISTS={args.id}')
                return 0
            scopes = [s.strip() for s in args.scopes.split(',') if s.strip()]
            with _token_file(args.token_file) as descriptor:
                token = rf_auth.create_principal(args.id, scopes, args.label, actor, args.expires_in_days)
                print(f'PRINCIPAL={args.id}')
                print('SCOPES=' + ','.join(sorted(set(scopes))))
                _hand_over(token, descriptor, args.token_file)
        elif args.cmd == 'rotate':
            with _token_file(args.token_file) as descriptor:
                token = rf_auth.rotate_token(args.id, actor, args.overlap_seconds, args.expires_in_days)
                print(f'ROTATED={args.id}')
                _hand_over(token, descriptor, args.token_file)
        elif args.cmd == 'list':
            print(json.dumps(rf_auth.list_principals(), indent=2))
        else:
            rf_auth.revoke_principal(args.id, actor)
            print(f'REVOKED={args.id}')
    except (ValueError, LookupError, OSError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
