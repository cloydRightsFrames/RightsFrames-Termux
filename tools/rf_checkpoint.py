#!/usr/bin/env python3
"""Have independent witnesses cosign the node's anchor log (docs/WITNESSING.md).

    python tools/rf_checkpoint.py init                 # create the checkpoint key (sealed)
    python tools/rf_checkpoint.py init --device        # or adopt one held in a device
    python tools/rf_checkpoint.py show                 # origin, log verifier key, witnesses
    python tools/rf_checkpoint.py request [--contact WHERE]  # the witness network request
    python tools/rf_checkpoint.py add-witness --vkey VKEY --url https://witness.example/
                                                       # once per key: a witness with an
                                                       # ML-DSA-44 and an Ed25519 key is
                                                       # added twice, with one URL
    python tools/rf_checkpoint.py remove-witness --name NAME
    python tools/rf_checkpoint.py quorum N
    python tools/rf_checkpoint.py submit [--out-dir DIR --have-file FILE]

`submit` signs a checkpoint of the anchor log as it is now (refusing an anchor log that
does not verify), sends it to every configured witness with the consistency proof from
the size that witness last cosigned, checks each cosignature it gets back, and stores
the checkpoint as witnessed_checkpoint.txt when at least `quorum` witnesses cosigned
it. With --out-dir it also writes, for publishing, that checkpoint as
SSSSSSSS.checkpoint (S = the number of anchors it covers) and SSSSSSSS.leaves: the
anchor hashes the published checkpoints do not cover yet, one `SEQ HASH` line each, so
that the published .leaves files together list every anchor hash in order and anyone
can recompute each checkpoint's root. --have-file lists the names already published
(one per line); a checkpoint already published is not written again.

Output ends with machine-readable lines (size:, cosignatures:, quorum:, quorum_met:,
waiting:, published:) for termux/rf-daily.sh. `waiting: yes` means the quorum has never
been met and the only witnesses that did not cosign answered that they do not know this
log yet: a new log waits for the witness network to list it. Exit status: 0 quorum met;
3 quorum not met (a witness was unreachable or refused: the reason is printed); 1 error.

Removing the last witness deletes witnesses.conf, which turns witnessing off.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKPOINT_FILE = re.compile(r'^(\d{8})\.checkpoint\Z')


def _modules():
    # rf_core resolves its data directory at import time.
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from core import rf_checkpoint
    return rf_checkpoint


def _print_status(report: dict) -> None:
    for key in ('anchors', 'origin', 'vkey', 'custody', 'quorum'):
        if key in report:
            label = 'log verifier key' if key == 'vkey' else key
            print(f'{label}: {report[key]}')
    for item in report.get('witnesses', []):
        size = item['cosigned_size']
        algorithms = ' + '.join(item.get('algorithms') or ['Ed25519'])
        print(f"witness: {item['name']} {item['url']} [{algorithms}] (last cosigned: "
              f"{'never' if size is None else f'{size} anchors'})")
    witnessed = report.get('witnessed')
    if witnessed:
        by_name: dict[str, list[str]] = {}
        for item in witnessed['cosigners']:
            by_name.setdefault(item['name'], []).append(item.get('algorithm', 'Ed25519'))
        names = ', '.join(f"{name} ({' + '.join(sorted(algs))})" for name, algs in by_name.items()) \
            or 'no configured witness'
        print(f"witnessed: anchors 1..{witnessed['size']}, cosigned by {names}")


def _print_config(config: dict) -> None:
    if config['witnesses']:
        names = list(dict.fromkeys(item['name'] for item in config['witnesses']))
        print(f"witnesses: {len(names)} ({len(config['witnesses'])} keys), quorum: {config['quorum']}")
    else:
        print('witnesses: 0 (witnessing is off)')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Witness cosignatures for the anchor log.')
    parser.add_argument('--data-dir', default=os.environ.get('RF_DATA_DIR'),
                        help='node data directory (default: RF_DATA_DIR)')
    sub = parser.add_subparsers(dest='command', required=True)
    p_init = sub.add_parser('init', help='create the checkpoint key')
    p_init.add_argument('--device', action='store_true',
                        help='the key is held in a device (RF_CHECKPOINT_SIGNER_COMMAND)')
    sub.add_parser('show', help='origin, log verifier key, custody and witnesses')
    p_request = sub.add_parser('request', help='print the participation request for witness-network.org')
    p_request.add_argument('--contact', help='where witness operators can reach you (email or web page; '
                                             'the network publishes it)')
    p_add = sub.add_parser('add-witness', help='ask this witness to cosign')
    p_add.add_argument('--vkey', required=True,
                       help="the witness's verifier key (ML-DSA-44 or Ed25519; add each key it has)")
    p_add.add_argument('--url', required=True, help="the witness's submission URL prefix")
    p_remove = sub.add_parser('remove-witness', help='stop asking a witness')
    p_remove.add_argument('--name', required=True)
    p_quorum = sub.add_parser('quorum', help='how many witnesses must cosign')
    p_quorum.add_argument('n', type=int)
    p_submit = sub.add_parser('submit', help='sign the current checkpoint and ask the witnesses')
    p_submit.add_argument('--out-dir', type=Path, help='also write SSSSSSSS.checkpoint here')
    p_submit.add_argument('--have-file', type=Path, help='names already published, one per line')
    p_submit.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    if not args.data_dir:
        parser.error('--data-dir or RF_DATA_DIR is required')
    os.environ['RF_DATA_DIR'] = args.data_dir
    rf_checkpoint = _modules()
    try:
        if args.command == 'init':
            report = rf_checkpoint.create_key(device=args.device)
            _print_status(report)
            print('next: send the log verifier key to your witnesses '
                  '(python tools/rf_checkpoint.py request prints the witness-network.org request)')
        elif args.command == 'show':
            _print_status(rf_checkpoint.status())
        elif args.command == 'request':
            report = rf_checkpoint.status()
            if not report.get('vkey'):
                raise ValueError('run init first (and sign at least one anchor)')
            print(rf_checkpoint.participation_request(report['origin'], report['vkey'], args.contact))
        elif args.command == 'add-witness':
            _print_config(rf_checkpoint.add_witness(args.vkey, args.url))
        elif args.command == 'remove-witness':
            _print_config(rf_checkpoint.remove_witness(args.name))
        elif args.command == 'quorum':
            _print_config(rf_checkpoint.set_quorum(args.n))
        else:
            return _submit(rf_checkpoint, args)
    except (ValueError, TypeError, OSError, RuntimeError) as exc:
        print(f'rf_checkpoint: {exc}', file=sys.stderr)
        return 1
    return 0


def published_size(names: set[str]) -> int:
    """The number of anchors the newest published checkpoint covers (0: none published)."""
    return max((int(match.group(1)) for match in map(CHECKPOINT_FILE.match, names) if match), default=0)


def leaves_text(anchor_hashes: list[str], first: int) -> bytes:
    """`SEQ HASH` lines for anchors first..len(anchor_hashes)."""
    return ''.join(f'{seq} {anchor_hashes[seq - 1]}\n'
                   for seq in range(first, len(anchor_hashes) + 1)).encode('ascii')


def _write_new(path: Path, data: bytes) -> None:
    """Write a new file; never replaces one, and leaves nothing behind when it fails."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _publish_pair(out_dir: Path, size: int, leaves: bytes, note: bytes) -> None:
    """Write SSSSSSSS.leaves and SSSSSSSS.checkpoint together, or neither: a published
    file is never changed, so half a pair would stay broken for good."""
    out_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    try:
        for path, data in ((out_dir / f'{size:08d}.leaves', leaves), (out_dir / f'{size:08d}.checkpoint', note)):
            _write_new(path, data)
            created.append(path)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise


def _submit(rf_checkpoint, args) -> int:
    result = rf_checkpoint.submit()
    published = 'none'
    if result['quorum_met'] and args.out_dir is not None:
        size = result['size']
        name = f'{size:08d}.checkpoint'
        have: set[str] = set()
        if args.have_file is not None and args.have_file.exists():
            have = {line.strip() for line in args.have_file.read_text(encoding='utf-8').splitlines()
                    if line.strip()}
        last = published_size(have)
        if name not in have:
            if size < last:
                raise ValueError(f'the anchor log ({size} anchors) is shorter than the checkpoint '
                                 f'already published ({last} anchors); nothing written')
            _publish_pair(args.out_dir, size, leaves_text(result['anchor_hashes'], last + 1),
                          result['checkpoint'])
            published = name
    if args.json:
        print(json.dumps({key: value for key, value in result.items()
                          if key not in ('checkpoint', 'anchor_hashes')}, sort_keys=True))
    else:
        for item in result['witnesses']:
            detail = 'cosigned' if item['status'] == 'cosigned' else f"{item['status']}: {item['error']}"
            print(f"witness: {item['name']} {detail}")
    print(f"size: {result['size']}")
    print(f"cosignatures: {result['cosignatures']}")
    print(f"quorum: {result['quorum']}")
    print(f"quorum_met: {'yes' if result['quorum_met'] else 'no'}")
    print(f"waiting: {'yes' if result['waiting'] else 'no'}")
    print(f'published: {published}')
    return 0 if result['quorum_met'] else 3


if __name__ == '__main__':
    sys.exit(main())
