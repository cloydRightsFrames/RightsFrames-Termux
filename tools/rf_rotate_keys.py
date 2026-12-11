#!/usr/bin/env python3
"""Rotate a RightsFrames node's signing keys with pre-committed next keys (rf.anchor.v5, v6).

  status   keys in force, the next-key commitment, rotations so far.
  prepare  generate the NEXT keys into a kit directory. From the next anchor on, every
           anchor commits to them. Move the kit OFF the node (offline media, a safe, a
           second site): whoever steals the node's keys then still cannot rotate the
           ledger, and the owner can.
  rotate   install the committed kit's keys with a signed rotation anchor. It also
           commits to the keys after it (a new kit in --new-kit). Planned by default:
           the current keys co-sign. --recovery when the current keys are lost or
           stolen: only the committed kit can then rotate.
  upgrade  move a suite v5 node (Ed25519 + ML-DSA-65) to suite v6 keys (Ed25519 +
           ML-DSA-87 + SLH-DSA-SHA2-256s, rf.anchor.v6) with signed rotations: one
           when the commitment in force names suite v6 keys, two when it names suite v5
           keys (--kit, the committed kit, first; then keys made on the node). It ends
           committed to a new suite v6 kit in --new-kit. If interrupted, run it again.
  check-kit
           check a kit without using it: its keys open with the key passphrase and match
           its manifest. Says what the record holds it for: the next keys, a pending
           replacement (usable from when), the keys in force (a used kit) or nothing.
  replace-lost-kit
           the committed kit is lost: commit to a new kit in --new-kit instead, after a
           public waiting period (14 days by default, --wait-days up to 366). The keys
           in force sign the replacement and every anchor restates it until it takes
           effect; until then the lost kit, if found, can still rotate the keys and void
           it. Then rotate (or upgrade) with the new kit. Tell the daily record check
           about it (RF_KIT_REPLACEMENTS), which otherwise treats it as theft.

    python tools/rf_rotate_keys.py --data-dir /data status
    python tools/rf_rotate_keys.py --data-dir /data prepare --kit /media/usb/rf-kit-1
    python tools/rf_rotate_keys.py --data-dir /data rotate --kit /media/usb/rf-kit-1 \
        --new-kit /media/usb/rf-kit-2 [--recovery]
    python tools/rf_rotate_keys.py --data-dir /data upgrade --kit /media/usb/rf-kit-1 \
        --new-kit /media/usb/rf-kit-2
    python tools/rf_rotate_keys.py --data-dir /data check-kit --kit /media/usb/rf-kit-2
    python tools/rf_rotate_keys.py --data-dir /data replace-lost-kit \
        --new-kit /media/usb/rf-kit-2 [--suite v6] [--wait-days 14]

Suites: a new node makes suite v6 keys (RF_SIGNATURE_SUITE=v5 for suite v5); prepare
--suite and rotate --new-suite choose the suite of the keys a kit holds. Suite v5 keys
may commit to suite v6 keys, never the other way round.

Kits hold private keys. They are sealed under RF_KEY_PASSPHRASE when it is set, as the
node's keys are. If a rotation is interrupted after its anchor was written, run the
same rotate command again: it finishes installing the keys. The tool verifies the
ledger before and after, and exits non-zero unless both pass.

Keys held in an HSM, KMS or other device (docs/EXTERNAL-SIGNERS.md): put the public key
exported from the device in the kit directory first (signing_key.pub.pem for Ed25519,
signing_key_mldsa65.pub.pem for ML-DSA-65, signing_key_mldsa87.pub.pem for ML-DSA-87,
signing_key_slhdsa.pub.pem for SLH-DSA) and name its role with --device (prepare) or
--new-device (rotate, upgrade). The device must prove it holds the key before the node commits
to it. Every signature by a device key goes through the role's signer command, which is
told the key id, so one command serves the current and the next key:

    RF_MLDSA65_SIGNER_COMMAND="/opt/rf/kms-sign" python tools/rf_rotate_keys.py \
        --data-dir /data prepare --kit /media/usb/rf-kit-1 --device mldsa65
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEVICE_ROLES = ('ed25519', 'mldsa65', 'mldsa87', 'slhdsa')
SUITES = ('v5', 'v6')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Signed key rotation for a RightsFrames node.')
    parser.add_argument('--data-dir', default=os.environ.get('RF_DATA_DIR'))
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('status', help='show keys, commitment and rotations')
    prepare = sub.add_parser('prepare', help='generate and commit to the next key pair')
    prepare.add_argument('--kit', required=True, help='new, empty directory for the next key pair')
    prepare.add_argument('--replace', action='store_true',
                         help='replace prepared next keys that no anchor has committed to yet')
    prepare.add_argument('--device', action='append', default=[], choices=DEVICE_ROLES,
                         help='this key is held in a device; its exported public key is in the kit')
    prepare.add_argument('--suite', choices=SUITES,
                         help="the next keys' suite (default: the node's own); a suite v5 node may "
                              'prepare suite v6 keys')
    rotate = sub.add_parser('rotate', help='rotate to the committed keys')
    rotate.add_argument('--kit', required=True, help='the kit committed to (from prepare or the last rotation)')
    rotate.add_argument('--new-kit', help='new, empty directory for the keys after these')
    rotate.add_argument('--recovery', action='store_true',
                        help='the current keys are lost or stolen: rotate without them')
    rotate.add_argument('--new-device', action='append', default=[], choices=DEVICE_ROLES,
                        help='this key of the new kit is held in a device; its public key is in --new-kit')
    rotate.add_argument('--new-suite', choices=SUITES,
                        help="the new kit's suite (default: the suite of --kit)")
    upgrade = sub.add_parser('upgrade', help='move a suite v5 node to suite v6 keys (rf.anchor.v6)')
    upgrade.add_argument('--kit', help='the kit committed to, if any (from prepare or the last rotation)')
    upgrade.add_argument('--new-kit', required=True,
                         help='new, empty directory for the suite v6 keys committed to at the end')
    upgrade.add_argument('--new-device', action='append', default=[], choices=DEVICE_ROLES,
                         help='this key of the new kit is held in a device; its public key is in --new-kit')
    check = sub.add_parser('check-kit', help='check a kit without using it, and what the record holds it for')
    check.add_argument('--kit', required=True, help='the kit directory')
    replace = sub.add_parser('replace-lost-kit',
                             help='the committed kit is lost: commit to a new one after a public wait')
    replace.add_argument('--new-kit', required=True, help='new, empty directory for the replacement kit')
    replace.add_argument('--suite', choices=SUITES,
                         help="the new kit's suite (default: the node's own); a suite v5 node may "
                              'choose v6')
    replace.add_argument('--device', action='append', default=[], choices=DEVICE_ROLES,
                         help='this key is held in a device; its exported public key is in the kit')
    replace.add_argument('--wait-days', type=int, default=14,
                         help='days until the replacement takes effect, 14 to 366 (default 14)')
    args = parser.parse_args(argv)
    if not args.data_dir:
        parser.error('--data-dir or RF_DATA_DIR is required')
    data_dir = Path(args.data_dir).resolve()
    if not (data_dir / 'ledger.db').is_file():
        print(f'rf-rotate-keys: no ledger.db in {data_dir}', file=sys.stderr)
        return 1
    # rf_core resolves its data directory at import time.
    os.environ['RF_DATA_DIR'] = str(data_dir)
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from core import rf_core

    try:
        if args.command == 'status':
            result = rf_core.key_status()
        elif args.command == 'prepare':
            result = rf_core.prepare_next_keys(args.kit, replace=args.replace, device_roles=args.device,
                                               suite=args.suite)
        elif args.command == 'rotate':
            result = rf_core.rotate_keys(args.kit, args.new_kit, recovery=args.recovery,
                                         new_device_roles=args.new_device, new_suite=args.new_suite)
        elif args.command == 'replace-lost-kit':
            result = rf_core.replace_lost_kit(args.new_kit, device_roles=args.device, suite=args.suite,
                                              wait_days=args.wait_days)
        elif args.command == 'check-kit':
            result = rf_core.check_kit(args.kit)
        else:
            result = rf_core.upgrade_keys(args.kit, args.new_kit, new_device_roles=args.new_device)
    except (OSError, ValueError, TypeError, RuntimeError) as exc:  # RuntimeError: a signer failed
        print(f'rf-rotate-keys: {exc}', file=sys.stderr)
        return 1
    chain_ok, chain_reason = rf_core.verify_chain()
    anchors_ok, anchors_reason = rf_core.verify_anchor_log()  # public keys only
    result['chain'], result['anchors'] = chain_reason, anchors_reason
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.command == 'rotate' and result.get('status') in ('rotated', 'resumed'):
        print(f'rf-rotate-keys: the node now signs with {result["key_id"]}. Move the new kit off '
              'the node, update key pins to the new key ids, and delete the used kit once '
              'this node has a verified backup.', file=sys.stderr)
    elif args.command == 'upgrade' and result.get('status') == 'upgraded':
        print(f'rf-rotate-keys: the node now signs rf.anchor.v6 with {result["key_id"]}, '
              f'{result["pq_key_id"]} and {result["slh_key_id"]}. Move {args.new_kit} off the '
              'node, update key pins to the new key ids, and delete the used kit once this node '
              'has a verified backup.', file=sys.stderr)
    elif args.command == 'replace-lost-kit':
        print(f'rf-rotate-keys: anchor {result["seq"]} replaces the lost kit with {result["new_kit"]}, '
              f'from {result["effective_at"]}; until then the lost kit can still rotate the keys. '
              f'Move {result["new_kit"]} off the node now, and set RF_KIT_REPLACEMENTS to '
              f'{result["seq"]} so the daily record check knows you made it. After '
              f'{result["effective_at"]}, rotate or upgrade with it as --kit.', file=sys.stderr)
    elif args.command == 'prepare':
        print(f'rf-rotate-keys: next keys {result["key_id"]} prepared. Move {result["kit"]} off '
              'the node; the next anchor commits to it.', file=sys.stderr)
    elif args.command == 'check-kit':
        held = {'next': f'the next keys, committed at anchor {result["committed_at_anchor"]}',
                'replacement': f'the replacement kit made at anchor {result["committed_at_anchor"]}, '
                               f'usable from {result["effective_at"]}',
                'in force': 'the keys the node signs with now (a used kit)',
                'none': 'nothing in this record'}[result['role']]
        print(f'rf-rotate-keys: {result["kit"]} opens and matches its manifest; it holds {held}.',
              file=sys.stderr)
    for note in result.get('notes', []):
        print(f'rf-rotate-keys: {note}', file=sys.stderr)
    return 0 if chain_ok and anchors_ok else 1


if __name__ == '__main__':
    sys.exit(main())
