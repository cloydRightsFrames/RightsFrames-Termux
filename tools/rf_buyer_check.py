#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""Check the RightsFrames node's published record in one command, and write a report.

The Termux node publishes to the rf-node-pins branch once a day (termux/rf-daily.sh):
a pin for each signed ledger anchor, the append-only proof between each two
consecutive pins, and RFC 3161 time-stamps of each anchor from independent
time-stamping authorities. This tool fetches that branch and checks, offline and with
the project's independent verifiers (verifier/rf_verify.py, verifier/rf_timestamp.py),
that:

  history  the branch was only ever appended to: one root, no merges, each commit's
           pins file starts with the previous commit's byte for byte, and no
           published proof or time-stamp was ever changed or removed (with --since:
           the commit you checked last time is still in the history)
  pins     the pins file is well formed, with increasing anchor numbers
  proofs   every proof verifies pinned to BOTH of its anchors: both hybrid-signed
           (Ed25519 + ML-DSA-65, or from rf.anchor.v6 on Ed25519 + ML-DSA-87 +
           SLH-DSA-SHA2-256s), every key rotation in between follows from the keys
           before it, the RFC 9162 consistency path reproduces both signed Merkle
           roots, and the pins file agrees with the signed anchors (key, ledger size,
           time)
  chain    consecutive pins are linked by proofs: how long the unbroken run is, and
           how many calendar days its signed anchor times cover
  timestamps
           every time-stamp token verifies over its pin's anchor hash and chains to
           a pinned authority root (--tsa-roots, default verifier/tsa-roots.pem);
           the days the authorities, not the node, vouch for; anchors whose token
           came long after their signed time (their signed time is unconfirmed: a
           backdated record shows up here). Revocation evidence published beside a
           token (revocation/<token>.ocsp or .crl, docs/DESIGN-TSA-REVOCATION.md)
           must show the authority's certificate was not revoked when it signed; a
           token whose certificate was later revoked for a key compromise does not
           count. With --require-revocation-evidence only tokens with such evidence
           count
  witnesses
           every published checkpoint of the node's anchor log (C2SP signed note)
           has the RFC 6962 root of the anchor hashes its .leaves files list, every
           pin agrees with them, and the newest is cosigned by the witnesses you
           trust (--witness VKEY, repeatable; --witness-quorum N of them, default
           all). A witness cosigns only extensions of what it cosigned before, so
           the node cannot show anyone a different history with their cosignatures
           (docs/WITNESSING.md)
  kits     replacements of a lost next-key kit the proofs show: a key period's keys
           may commit to a new kit in place of the one committed in advance, which
           takes effect only after a public wait of at least 14 days, while the old
           kit can still rotate past it. Whoever steals the node's keys could make
           one, so with --known-kit-replacements SEQS (or none) any replacement not
           named fails the check: the owner then has until it takes effect to rotate
           with the original kit. Also warns when an independent time-stamp confirms
           a replacement for less of its waiting period than its signed time claims
  fresh    (with --max-age-hours H) the newest signed anchor is at most H hours old,
           and so is the newest independent time-stamp of an anchor: the node is
           still publishing, and an authority still confirms it. This is an alarm
           for whoever watches the record (.github/workflows/record-check.yml runs
           it every day), not a statement about what the record proves
  github   (best effort, needs the network) GitHub's public rules API shows the
           branch refuses deletion and non-fast-forward pushes
  demo     tools/rf_demo.py builds a fresh ledger and every tampering attack on it
           must be rejected
  posture  which evidence rests on which signature algorithms, and which of it holds
           against a quantum computer: the anchor signatures by range of anchors, the
           SHA-256 hashing every proof rests on, and the classical signatures (RSA or
           ECDSA, Ed25519) of time-stamps, checkpoints and witness cosignatures

With --pq-only, only post-quantum evidence counts. The time-stamp check, which rests on
classical signatures, is still run and shown, and can still fail the check, but never
counts as a pass. The witness check counts only when the witnesses you name reach the
quorum with ML-DSA-44 cosignatures (c2sp.org/tlog-cosignature, type 0x06); with Ed25519
cosignatures alone it is shown and not counted, like the time-stamps.

and writes rf-buyer-report.html and rf-buyer-report.json (into .rf-buyer-check/ by
default). No ledger entry is needed or disclosed. On Windows, tools/rf-buyer-check.ps1
sets up Python and runs this.

    python tools/rf_buyer_check.py [--since COMMIT] [--skip-demo] [--skip-github]
        [--no-fetch] [--repo DIR] [--remote NAME] [--branch NAME] [--tsa-roots PEM]
        [--witness VKEY ...] [--witness-quorum N] [--max-age-hours H] [--pq-only]
        [--known-kit-replacements SEQS|none] [--out-dir DIR] [--json]

Verdict: VERIFIED, FAILED (a check failed: the record does not verify or, with
--max-age-hours, is out of date), or NOTHING TO VERIFY YET (no check failed, but no
append-only proof is published yet).
Exit status: 0 VERIFIED; 1 FAILED or NOTHING TO VERIFY YET; 2 the check could not run
(git missing, branch not found, bad arguments).
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import importlib.util
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

TOOL_VERSION = '1.6.2'
CLONE = 'git clone https://github.com/cloydRightsFrames/RightsFrames-Termux.git'
REPORT_SCHEMA = 'rf.buyer-check.v1'
ROOT = Path(__file__).resolve().parents[1]
PINS_NAME = 'node-pins.jsonl'
PROOF_NAME = re.compile(r'^(\d{8})-(\d{8})\.json\Z')
TOKEN_NAME = re.compile(r'^(\d{8})-([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\.tst\Z')
# Revocation evidence for the token with the same stem: an OCSP response or a CRL.
EVIDENCE_NAME = re.compile(r'^(\d{8})-([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\.(ocsp|crl)\Z')
CHECKPOINT_FILE = re.compile(r'^(\d{8})\.(checkpoint|leaves)\Z')
LEAF_LINE = re.compile(r'^([1-9][0-9]*) ([0-9a-f]{64})\Z')
# Files there are published once, never changed.
PUBLISHED_DIRS = ('proofs', 'timestamps', 'revocation', 'checkpoints')
# A --witness key that needs no quoting in a POSIX shell or in PowerShell.
PLAIN_ARGUMENT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/:+=-]*\Z')
# So long after a token the node still looks for its evidence (tools/rf_timestamp_anchor.py): it dates
# from within 7 days of the token, and an authority's list of revoked certificates comes out once a week.
EVIDENCE_LOOK_BACK = dt.timedelta(days=14)
# A token within this long after its anchor's signed time confirms that time.
ON_TIME = dt.timedelta(hours=1)
# How far the node's clock may run ahead of a time-stamping authority's.
CLOCK_SKEW = dt.timedelta(minutes=5)
# A kit replacement's shortest waiting period (rf_rotation), and how much less of it an
# independent time-stamp may confirm before the check warns: a day, the time between
# two daily runs, so the first time-stamped anchor after the replacement can be a day late.
KIT_REPLACEMENT_MIN = dt.timedelta(days=14)
KIT_WAIT_SLACK = dt.timedelta(days=1)
KNOWN_KITS = re.compile(r'^(none|[1-9][0-9]{0,8}([ ,]+[1-9][0-9]{0,8})*)\Z')
# The largest --max-age-hours (about eleven years); a timedelta cannot hold any amount.
MAX_AGE_LIMIT = 100_000
HEX64 = re.compile(r'^[0-9a-f]{64}\Z')
GITHUB_URL = re.compile(r'github\.com[:/]+([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/*\Z')
# The exit code rf_demo expects of the verifier for a forgery. Honest evidence ends with 0, or with
# 10 (internal_only) without a pin, as a rewritten history does that nobody compares with a pin.
FORGERY_REJECTED = 1
# Checks whose evidence rests on classical signatures alone (--pq-only does not count them).
CLASSICAL_CHECKS = ('timestamps', 'witnesses')
# What a hybrid anchor signature suite holds on against a quantum computer, which can
# forge Ed25519: a forged anchor needs every one of its signatures.
QUANTUM_SAFE_SUITES = {
    'Ed25519 + ML-DSA-65': 'Holds while ML-DSA-65 (FIPS 204, lattice-based) holds.',
    'Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s':
        'Holds while either ML-DSA-87 (FIPS 204, lattice-based) or SLH-DSA-SHA2-256s (FIPS 205, '
        'hash-based) holds: two independent post-quantum families.'}

GITHUB_NAME = re.compile(r'[A-Za-z0-9_.-]+\Z')
GITHUB_BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]*\Z')

# One caveat per paragraph.
CAVEATS = [' '.join(paragraph.split()) for paragraph in """
Anchor times are signed by the node, which sets its own clock. Only the RFC 3161
time-stamps are independent: each shows its anchor existed no later than the time an
outside authority signed. That rests on trusting those authorities. Revocation of their
certificates is checked only where evidence captured soon after a token was published
with it; tokens from before that began, or fetched while a CA's responder had nothing
newer than the token, carry none.

Each proof shows the ledger was only appended to between two anchors. It does not
disclose or judge what the entries say.

Anyone holding the node's private keys could start a different record. What they
cannot do is change this one: every published pin and proof is fixed in a branch
whose history this check verifies, and --since catches a rewrite between two checks.

The GitHub check reads the repository's current rules; it cannot show what the
rules were in the past.
""".strip().split('\n\n')]


class CheckError(Exception):
    """The check could not run (exit 2)."""


def _load_verifier(name: str = 'rf_verify_buyer', file: str = 'rf_verify.py'):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'verifier' / file)
    if spec is None or spec.loader is None:
        raise ImportError(f'verifier/{file} is not a Python module')
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# ------------------------------------------------------------------- git ---
class Git:
    def __init__(self, repo: Path):
        if shutil.which('git') is None:
            raise CheckError('git is not installed')
        self.repo = repo

    def run(self, *args: str, check: bool = True, data: bytes | None = None) -> bytes:
        proc = subprocess.run(['git', '-C', str(self.repo), *args], input=data,
                              capture_output=True)
        if check and proc.returncode != 0:
            message = proc.stderr.decode('utf-8', 'replace').strip().splitlines()
            raise CheckError(f'git {args[0]} failed: {message[-1] if message else proc.returncode}')
        return proc.stdout

    def text(self, *args: str, check: bool = True) -> str:
        return self.run(*args, check=check).decode('utf-8', 'replace').strip()

    def exists(self, rev: str) -> bool:
        proc = subprocess.run(['git', '-C', str(self.repo), 'cat-file', '-e', rev],
                              capture_output=True)
        return proc.returncode == 0

    def blobs(self, shas: list[str]) -> dict[str, bytes]:
        """Read many blobs with one `git cat-file --batch`."""
        wanted = list(dict.fromkeys(shas))
        if not wanted:
            return {}
        out = self.run('cat-file', '--batch', data=('\n'.join(wanted) + '\n').encode('ascii'))
        blobs: dict[str, bytes] = {}
        pos = 0
        for sha in wanted:
            end = out.index(b'\n', pos)
            header = out[pos:end].decode('ascii').split()
            if len(header) != 3 or header[1] != 'blob':
                raise CheckError(f'object {sha} is not a blob')
            size = int(header[2])
            blobs[sha] = out[end + 1:end + 1 + size]
            pos = end + 1 + size + 1
        return blobs


def safe_url(url: str) -> str:
    """The remote URL without any credential it might embed."""
    return re.sub(r'//[^/@]*@', '//', url)


# --------------------------------------------------------------- checks ---
class Report:
    def __init__(self):
        self.checks: list[dict[str, Any]] = []

    def add(self, name: str, status: str, summary: str, details: list[str] | None = None) -> None:
        self.checks.append({'name': name, 'status': status, 'summary': summary,
                            'details': details or []})

    @property
    def failed(self) -> bool:
        return any(c['status'] == 'fail' for c in self.checks)

    @property
    def verdict(self) -> str:
        if self.failed:
            return 'FAILED'
        if any(c['status'] == 'none' for c in self.checks):
            return 'NOTHING TO VERIFY YET'
        return 'VERIFIED'


def fetch(git: Git, remote: str, branch: str, report: Report, no_fetch: bool) -> str:
    ref = f'refs/remotes/{remote}/{branch}'
    note = None
    if not no_fetch:
        proc = subprocess.run(['git', '-C', str(git.repo), 'fetch', '--quiet', '--no-tags', remote,
                               f'+refs/heads/{branch}:{ref}'], capture_output=True)
        if proc.returncode != 0:
            note = 'could not fetch from the remote; checking the copy fetched earlier'
    tip = git.text('rev-parse', '-q', '--verify', f'{ref}^{{commit}}', check=False)
    if not tip and no_fetch:
        tip = git.text('rev-parse', '-q', '--verify', f'refs/heads/{branch}^{{commit}}', check=False)
    if not tip:
        raise CheckError(f'branch {branch} not found on {remote}; the node has not published yet '
                         'or the remote is unreachable')
    if note:
        report.add('fetch', 'warn', note)
    return tip


def check_history(git: Git, tip: str, since: str | None, report: Report) -> dict[str, Any]:
    """Walk the branch from its root and require that it was only ever appended to."""
    log = git.text('log', '--reverse', '--topo-order', '--root', '--raw', '--no-renames',
                   '--no-abbrev', '--format=commit %H %P%x09%cI', tip)
    commits: list[dict[str, Any]] = []
    for line in log.splitlines():
        if line.startswith('commit '):
            head, _, when = line[len('commit '):].partition('\t')
            sha, *parents = head.split()
            commits.append({'sha': sha, 'parents': parents, 'date': when, 'changes': []})
        elif line.startswith(':') and commits:
            meta, _, path = line.partition('\t')
            _, _, old, new, status = meta.split()
            commits[-1]['changes'].append((status[0], path, old, new))

    problems: list[str] = []
    roots = [c for c in commits if not c['parents']]
    merges = [c for c in commits if len(c['parents']) > 1]
    if len(roots) != 1:
        problems.append(f'{len(roots)} root commits; an append-only branch has exactly one')
    for c in merges:
        problems.append(f'merge commit {c["sha"][:12]}; the branch must be linear')

    pins_versions: list[tuple[str, str]] = []  # (commit, blob)
    published: dict[str, dict[str, str]] = {d: {} for d in PUBLISHED_DIRS}
    what = {'proofs': 'proof', 'timestamps': 'time-stamp', 'revocation': 'revocation evidence',
            'checkpoints': 'checkpoint file'}
    others: set[str] = set()
    for c in commits:
        for status, path, _old, new in c['changes']:
            top, _, name = path.partition('/')
            if path == PINS_NAME:
                if status == 'D':
                    problems.append(f'commit {c["sha"][:12]} deletes {PINS_NAME}')
                else:
                    pins_versions.append((c['sha'], new))
            elif top in published and name:
                files = published[top]
                if status == 'A' and name not in files:
                    files[name] = new
                elif status == 'D':
                    problems.append(f'commit {c["sha"][:12]} removes published {what[top]} {name}')
                    files.pop(name, None)
                else:
                    problems.append(f'commit {c["sha"][:12]} changes published {what[top]} {name}')
                    files[name] = new
            elif path != 'README.md':
                others.add(path)
    if not pins_versions:
        problems.append(f'no commit adds {PINS_NAME}')

    blobs = git.blobs([blob for _, blob in pins_versions])
    for (_, before), (commit, after) in zip(pins_versions, pins_versions[1:]):
        shorter, longer = blobs[before], blobs[after]
        if not longer.startswith(shorter) or len(longer) <= len(shorter):
            problems.append(f'commit {commit[:12]} rewrites {PINS_NAME} instead of appending to it')

    since_detail = None
    if since:
        if not git.exists(f'{since}^{{commit}}'):
            problems.append(f'commit {since[:12]} you checked before is not in this branch\'s '
                            'history: the branch was rewritten since then')
        else:
            full = git.text('rev-parse', f'{since}^{{commit}}')
            ancestor = subprocess.run(['git', '-C', str(git.repo), 'merge-base', '--is-ancestor',
                                       full, tip], capture_output=True).returncode == 0
            if not ancestor:
                problems.append(f'commit {full[:12]} you checked before is no longer in this '
                                'branch\'s history: the branch was rewritten since then')
            else:
                since_detail = (f'contains {full[:12]}, the tip you checked before, so nothing '
                                'published up to then was rewritten')

    details = [since_detail] if since_detail else []
    if others:
        details.append('other files on the branch (not checked): ' + ', '.join(sorted(others)))
    if problems:
        report.add('history', 'fail', problems[0], problems[1:] + details)
    else:
        # Commit dates carry the committer's own UTC offset; report them in UTC, like every
        # other date in the report.
        first, last = _day(commits[0]['date']).isoformat(), _day(commits[-1]['date']).isoformat()
        report.add('history', 'pass',
                   f'{len(commits)} commit(s), {first} to {last}, one root, linear: pins only '
                   'appended, no published proof, time-stamp, revocation evidence or checkpoint '
                   'changed or removed',
                   details)
    final_pins = blobs[pins_versions[-1][1]] if pins_versions else b''
    return {'commits': len(commits), 'pins_blob': final_pins, 'proofs': published['proofs'],
            'timestamps': published['timestamps'], 'revocation': published['revocation'],
            'checkpoints': published['checkpoints'],
            'first_commit': commits[0]['sha'] if commits else None}


def check_pins(blob: bytes, report: Report) -> list[dict[str, Any]]:
    pins: list[dict[str, Any]] = []
    problems: list[str] = []
    try:
        text = blob.decode('utf-8')
    except UnicodeDecodeError:
        report.add('pins', 'fail', f'{PINS_NAME} is not UTF-8')
        return []
    last = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            problems.append(f'line {number} is not JSON')
            continue
        seq = item.get('seq') if isinstance(item, dict) else None
        digest = item.get('anchor_hash') if isinstance(item, dict) else None
        if (not isinstance(seq, int) or isinstance(seq, bool) or seq < 1
                or not isinstance(digest, str) or not HEX64.match(digest)):
            problems.append(f'line {number} is malformed')
            continue
        if seq <= last:
            problems.append(f'line {number} pins anchor {seq} after anchor {last}; pins must increase')
            continue
        last = seq
        pins.append(item)
    if problems:
        report.add('pins', 'fail', problems[0], problems[1:])
    elif not pins:
        report.add('pins', 'fail', f'{PINS_NAME} holds no pins')
    else:
        report.add('pins', 'pass', f'{len(pins)} pin(s), anchors #{pins[0]["seq"]} to #{pins[-1]["seq"]}')
    return pins


def check_proofs(git: Git, verifier, proofs: dict[str, str], pins: list[dict[str, Any]],
                 report: Report, now: dt.datetime | None = None) -> dict[tuple[int, int], dict[str, Any]]:
    """Verify every published proof pinned to both of its anchors; `now` is the time kit
    replacements' waiting periods are held to (default: this computer's clock)."""
    by_seq = {p['seq']: p for p in pins}
    verified: dict[tuple[int, int], dict[str, Any]] = {}
    problems: list[str] = []
    blobs = git.blobs(list(proofs.values()))
    with tempfile.TemporaryDirectory(prefix='rf-buyer-') as tmp:
        for name in sorted(proofs):
            match = PROOF_NAME.match(name)
            if not match:
                problems.append(f'proofs/{name} is not a proof file name')
                continue
            a, b = int(match.group(1)), int(match.group(2))
            if a not in by_seq or b not in by_seq:
                problems.append(f'proofs/{name}: anchor {a if a not in by_seq else b} is not pinned')
                continue
            path = Path(tmp) / name
            path.write_bytes(blobs[proofs[name]])
            try:
                result = verifier.verify_consistency(
                    str(path), pin_anchors=[(a, by_seq[a]['anchor_hash']), (b, by_seq[b]['anchor_hash'])],
                    now=None if now is None else int(now.timestamp()))
                if (result['first_anchor_seq'], result['second_anchor_seq']) != (a, b):
                    raise verifier.VerificationError(
                        f"proves anchors {result['first_anchor_seq']} to {result['second_anchor_seq']}")
                if result['trust_level'] != 'anchor_pinned' or result['pinned_anchors'] != [a, b]:
                    raise verifier.VerificationError(f"verified only to {result['trust_level']}")
                doc = json.loads(path.read_bytes())
            except verifier.VerificationError as exc:
                problems.append(f'proofs/{name} does not verify: {exc}')
                continue
            first, second = doc['first_anchor'], doc['second_anchor']
            # Each anchor is compared with its own signing key: with a key rotation in
            # between, the two anchors of one proof are signed by different keys.
            mismatch = _pins_disagree(by_seq[a], first) or _pins_disagree(by_seq[b], second)
            if mismatch:
                problems.append(f'proofs/{name}: {mismatch}')
                continue
            verified[(a, b)] = {
                'name': name, 'first_key_id': first['key_id'], 'first_pq_key_id': first['pq_key_id'],
                'key_id': second['key_id'], 'pq_key_id': second['pq_key_id'],
                'slh_key_id': second.get('slh_key_id'),
                'first_suite': result['first_signature_suite'],
                'second_suite': result['second_signature_suite'],
                'key_rotations': result.get('key_rotation_anchors', []),
                'first_created_at': first['created_at'], 'second_created_at': second['created_at'],
                'first_tree_size': result['first_tree_size'],
                'second_tree_size': result['second_tree_size'],
                'appended_entries': result['appended_entries'],
                'kit_replacements': result.get('kit_replacements', [])}
    if problems:
        report.add('proofs', 'fail', problems[0], problems[1:])
    elif not proofs:
        report.add('proofs', 'none', 'no append-only proofs published yet; rf-daily 1.1.0 or '
                   'later publishes one a day, starting with the second pin')
    else:
        suites = list(dict.fromkeys(i[side] for _, i in sorted(verified.items())
                                    for side in ('first_suite', 'second_suite')))
        report.add('proofs', 'pass',
                   f'{len(verified)}/{len(proofs)} verify, each pinned to both anchors '
                   f'({", then ".join(suites)}; RFC 9162 consistency)')
    return verified


def _pins_disagree(pin: dict[str, Any], anchor: dict[str, Any]) -> str | None:
    seq, key_id = anchor['seq'], anchor['key_id']
    if 'key_id' in pin and pin['key_id'] != key_id:
        return f'pin {seq} names key {pin["key_id"]}, the signed anchor uses {key_id}'
    if 'ledger_count' in pin and pin['ledger_count'] != anchor['ledger_count']:
        return f'pin {seq} says {pin["ledger_count"]} entries, the signed anchor {anchor["ledger_count"]}'
    if 'anchor_created_at' in pin and pin['anchor_created_at'] != anchor['created_at']:
        return f'pin {seq} time {pin["anchor_created_at"]} differs from the signed anchor\'s'
    return None


def _runs(flags: list[bool]) -> list[tuple[int, int]]:
    """(start, length) of each run of True values."""
    runs, start = [], None
    for index, flag in enumerate(flags + [False]):
        if flag and start is None:
            start = index
        elif not flag and start is not None:
            runs.append((start, index - start))
            start = None
    return runs


def _time(stamp: str) -> dt.datetime:
    return dt.datetime.fromisoformat(stamp.replace('Z', '+00:00')).astimezone(dt.timezone.utc)


def _day(stamp: str) -> dt.date:
    return _time(stamp).date()


def _span(seqs: list[int]) -> str:
    """'#1, #3 to #5' for [1, 3, 4, 5]."""
    parts, start = [], None
    for index, seq in enumerate(seqs):
        if start is None:
            start = seq
        if index + 1 == len(seqs) or seqs[index + 1] != seq + 1:
            parts.append(f'#{start}' if start == seq else f'#{start} to #{seq}')
            start = None
    return ', '.join(parts)


def _duration(delta: dt.timedelta) -> str:
    hours = delta.total_seconds() / 3600
    return f'{hours / 24:.1f} days' if hours >= 48 else f'{hours:.1f} hours'


def check_chain(pins: list[dict[str, Any]], verified: dict[tuple[int, int], dict[str, Any]],
                report: Report) -> dict[str, Any]:
    pairs = [(p['seq'], q['seq']) for p, q in zip(pins, pins[1:])]
    flags = [pair in verified for pair in pairs]
    runs = _runs(flags)
    record: dict[str, Any] = {'pins': len(pins), 'proofs_verified': len(verified)}
    if not runs:
        if pins:
            report.add('chain', 'fail' if verified else 'none',
                       'no two consecutive pins are linked by a verified proof yet')
        return record
    start, length = max(runs, key=lambda r: (r[1], r[0]))
    current = runs[-1] if runs[-1][0] + runs[-1][1] == len(pairs) else None
    run_pairs = pairs[start:start + length]
    infos = [verified[pair] for pair in run_pairs]
    days = sorted({_day(i['first_created_at']) for i in infos} | {_day(i['second_created_at']) for i in infos})
    span = (days[-1] - days[0]).days + 1
    streak = best = 1
    for before, after in zip(days, days[1:]):
        streak = streak + 1 if (after - before).days == 1 else 1
        best = max(best, streak)
    keys = {(i[f'{side}key_id'], i[f'{side}pq_key_id']) for i in verified.values() for side in ('first_', '')}
    newest = verified[max(verified, key=lambda pair: pair[1])]
    rotations = sorted({seq for i in verified.values() for seq in i['key_rotations']})
    record.update({
        'longest_run': length, 'run_first_anchor': run_pairs[0][0], 'run_last_anchor': run_pairs[-1][1],
        'current_run': current[1] if current else 0, 'days_covered': len(days),
        'first_day': days[0].isoformat(), 'last_day': days[-1].isoformat(), 'span_days': span,
        'longest_daily_streak': best, 'ledger_entries_start': infos[0]['first_tree_size'],
        'ledger_entries_end': infos[-1]['second_tree_size'],
        'key_id': newest['key_id'], 'pq_key_id': newest['pq_key_id'],
        'slh_key_id': newest['slh_key_id'], 'key_sets': len(keys),
        'key_rotation_anchors': rotations})
    details = []
    gaps = [f'#{a} to #{b}' for (a, b), flag in zip(pairs, flags) if not flag]
    at_first = sum(1 for flag in flags[:start] if not flag)
    if gaps:
        details.append(f'{len(gaps)} pair(s) of consecutive pins without a proof: '
                       + ', '.join(gaps[:10]) + (' ...' if len(gaps) > 10 else '')
                       + (' (pins before the first proof come from before rf-daily 1.1.0 or before '
                          'hybrid signing)' if at_first == len(gaps) else ''))
    if not current:
        details.append('the newest pin is not linked to the one before it yet')
    if rotations:
        details.append(f'signing keys rotated at anchor(s) {_span(rotations)}; each rotation was '
                       'verified to follow from the keys before it')
    elif len(keys) > 1:
        details.append(f'{len(keys)} different signing key sets across the proofs')
    status = 'pass' if current and length == current[1] else 'warn'
    report.add('chain', status,
               f'{length} consecutive proof(s) link anchors #{run_pairs[0][0]} to #{run_pairs[-1][1]}; '
               f'ledger grew from {infos[0]["first_tree_size"]} to {infos[-1]["second_tree_size"]} '
               'entries without a rewrite', details)
    report.add('days', 'pass' if len(days) == span else 'warn',
               f'signed anchor times cover {len(days)} of {span} day(s), {days[0]} to {days[-1]}; '
               f'longest daily streak {best}',
               [] if len(days) == span else [f'{span - len(days)} day(s) in that span have no anchor'])
    return record


def _evidence_by_token(evidence: dict[str, str], tokens: dict[str, str],
                       problems: list[str]) -> dict[str, tuple[str, str]]:
    """Token name -> (kind, evidence file name), for well-formed evidence beside a token."""
    found: dict[str, tuple[str, str]] = {}
    for name in sorted(evidence):
        match = EVIDENCE_NAME.match(name)
        if not match:
            problems.append(f'revocation/{name} is not a revocation evidence file name')
            continue
        token = name.rsplit('.', 1)[0] + '.tst'
        if token not in tokens:
            problems.append(f'revocation/{name} has no published time-stamp {token}')
        elif token in found:
            problems.append(f'revocation/{name}: {token} already has revocation evidence '
                            f'({found[token][1]}); a token has at most one')
        else:
            found[token] = (match.group(3), name)
    return found


def check_timestamps(git: Git, ts_verifier, roots, tokens: dict[str, str], pins: list[dict[str, Any]],
                     record: dict[str, Any], report: Report, evidence: dict[str, str] | None = None,
                     require_evidence: bool = False,
                     now: dt.datetime | None = None) -> dict[int, dict[str, Any]]:
    """Verify every published RFC 3161 token over its pin's anchor hash, and the revocation
    evidence published beside it, and say which anchor times the authorities confirm.

    Returns, for each time-stamped anchor, the earliest time an authority signed for
    it ('time') and the authorities' hosts; nothing when any token or evidence fails.
    A token counts unless its certificate was revoked later for a key compromise, or
    (require_evidence) it has no revocation evidence."""
    by_seq = {p['seq']: p for p in pins}
    stamped: dict[int, dict[str, Any]] = {}  # seq -> earliest authority time and hosts
    algorithms: dict[str, set[str]] = {}  # host -> the key algorithms its tokens are signed with
    problems: list[str] = []
    evidence = evidence or {}
    beside = _evidence_by_token(evidence, tokens, problems)
    blobs = git.blobs(list(tokens.values()) + [evidence[name] for _, name in beside.values()])
    with_evidence: list[tuple[int, str, dict[str, Any]]] = []
    without_evidence: list[tuple[int, str, dt.datetime]] = []
    for name in sorted(tokens):
        match = TOKEN_NAME.match(name)
        if not match:
            problems.append(f'timestamps/{name} is not a time-stamp file name')
            continue
        seq, host = int(match.group(1)), match.group(2)
        if seq not in by_seq:
            problems.append(f'timestamps/{name}: anchor {seq} is not pinned')
            continue
        digest = bytes.fromhex(by_seq[seq]['anchor_hash'])
        try:
            result = ts_verifier.verify_token(blobs[tokens[name]], digest, roots)
        except ts_verifier.TimestampError as exc:
            problems.append(f'timestamps/{name} does not verify: {exc}')
            continue
        when = _time(result['gen_time'])
        if name in beside:
            kind, evidence_name = beside[name]
            try:
                revocation = ts_verifier.verify_token(
                    blobs[tokens[name]], digest, roots, **{kind: blobs[evidence[evidence_name]]})['revocation']
            except ts_verifier.TimestampError as exc:
                problems.append(f'revocation/{evidence_name} does not show that the certificate of '
                                f'timestamps/{name} was good when it signed: {exc}')
                continue
            with_evidence.append((seq, name, revocation))
            if revocation.get('key_compromise'):
                continue  # its key may have been compromised before the revocation said so
        else:
            without_evidence.append((seq, name, when))
            if require_evidence:
                continue
        algorithms.setdefault(host, set()).add(result.get('tsa_key_algorithm', 'unknown'))
        entry = stamped.setdefault(seq, {'time': when, 'hosts': []})
        entry['time'] = min(entry['time'], when)
        entry['hosts'].append(host)
    if problems:
        report.add('timestamps', 'fail', problems[0], problems[1:])
        return {}
    if not tokens:
        report.add('timestamps', 'warn', 'no independent time-stamps published yet: anchor times rest '
                   'on the node\'s clock alone (rf-daily 1.2.0 or later publishes them)')
        return {}
    revocation_notes, revocation_warnings = _revocation_findings(
        with_evidence, without_evidence, now or dt.datetime.now(dt.timezone.utc), record)
    if not stamped:
        # Asked to count only tokens with evidence, and none has any: that is what the
        # buyer said should fail. Every token compromised: nothing confirms any time.
        why = ('--require-revocation-evidence counts only tokens with revocation evidence, and none has '
               'any' if require_evidence else 'every token\'s certificate was revoked for a key compromise')
        report.add('timestamps', 'fail', f'{len(tokens)} token(s) verify, but none counts: {why}',
                   revocation_warnings + revocation_notes)
        return {}

    # When the token came, relative to the anchor's own signed time.
    on_time, late, ahead, unknown = [], [], [], []
    worst = dt.timedelta(0)
    for seq, entry in sorted(stamped.items()):
        signed = by_seq[seq].get('anchor_created_at')
        if not isinstance(signed, str):
            unknown.append(seq)
            continue
        try:
            delay = entry['time'] - _time(signed)
        except ValueError:
            unknown.append(seq)
            continue
        if delay < -CLOCK_SKEW:
            ahead.append(seq)
        elif delay > ON_TIME:
            late.append(seq)
            worst = max(worst, delay)
        else:
            on_time.append(seq)
    first_on_time = on_time[0] if on_time else None
    backfilled = [s for s in late if first_on_time is not None and s < first_on_time]
    late_after = [s for s in late if s not in backfilled]
    missing_after = [p['seq'] for p in pins if first_on_time is not None
                     and p['seq'] > first_on_time and p['seq'] not in stamped]

    hosts = sorted({h for entry in stamped.values() for h in entry['hosts']})
    days = sorted({entry['time'].date() for entry in stamped.values()})
    run = range(record.get('run_first_anchor', 0), record.get('run_last_anchor', -1) + 1)
    run_days = sorted({stamped[s]['time'].date() for s in run if s in stamped})
    record.update({
        'timestamp_tokens': len(tokens), 'timestamped_pins': len(stamped), 'tsa_hosts': hosts,
        'timestamped_on_time': len(on_time), 'timestamped_late': len(late),
        'independent_days': len(days), 'independent_first_day': days[0].isoformat(),
        'independent_last_day': days[-1].isoformat(),
        'tsa_key_algorithms': {host: ', '.join(sorted(algs)) for host, algs in sorted(algorithms.items())}})
    if record.get('longest_run'):
        record.update({'run_timestamped': sum(1 for s in run if s in stamped), 'run_anchors': len(run),
                       'run_independent_days': len(run_days)})

    details, warnings = [], []
    newest = pins[-1]['seq'] if pins else None
    if newest is not None and newest not in stamped:
        warnings.append(f'the newest pin (#{newest}) has no time-stamp yet')
    if stamped and not on_time:
        warnings.append('no anchor was time-stamped within an hour of its signed time, so none of the '
                        'signed times is independently confirmed (a record made, or backdated, '
                        'all at once looks like this)')
    if late_after:
        warnings.append(f'anchor(s) {_span(late_after)} time-stamped up to {_duration(worst)} after '
                        'their signed times: those signed times are not independently confirmed')
    if missing_after:
        warnings.append(f'anchor(s) {_span(missing_after)} have no time-stamp, though anchors before '
                        'them do')
    if ahead:
        warnings.append(f'anchor(s) {_span(ahead)} claim a signed time after their time-stamp: the '
                        'node\'s clock was ahead')
    if backfilled:
        details.append(f'anchor(s) {_span(backfilled)} were time-stamped later, when time-stamping '
                       'began; the token still bounds when each existed')
    if unknown:
        details.append(f'pin(s) {_span(unknown)} carry no signed time to compare with')
    unstamped = [p['seq'] for p in pins if p['seq'] not in stamped and p['seq'] not in missing_after
                 and p['seq'] != newest]
    if unstamped:
        details.append(f'pin(s) {_span(unstamped)} have no time-stamp (made before time-stamping began)')
    if require_evidence and without_evidence:
        details.append(f'{len(without_evidence)} token(s) without revocation evidence are not counted '
                       '(--require-revocation-evidence)')
    warnings += revocation_warnings
    details += revocation_notes
    summary = (f'{len(tokens)} token(s) from {", ".join(hosts)} verify for {len(stamped)} of {len(pins)} '
               f'pin(s); the authorities vouch for {len(days)} day(s), {days[0]} to {days[-1]}; '
               f'{len(on_time)} anchor time(s) independently confirmed')
    if with_evidence:
        summary += f'; {len(with_evidence)} with revocation evidence'
    report.add('timestamps', 'warn' if warnings else 'pass', summary, warnings + details)
    return stamped


def _revocation_findings(with_evidence: list[tuple[int, str, dict[str, Any]]],
                         without_evidence: list[tuple[int, str, dt.datetime]], now: dt.datetime,
                         record: dict[str, Any]) -> tuple[list[str], list[str]]:
    """What the published revocation evidence says, as (details, warnings), and its counts
    in the record. Tokens from before the node captured evidence are a detail, like pins
    from before time-stamping began; tokens since then that never got any are a warning."""
    details, warnings = [], []
    good = [name for _, name, r in with_evidence if r['status'] == 'good']
    later = [(name, r) for _, name, r in with_evidence if r['status'] == 'revoked-after']
    compromised = [name for name, r in later if r.get('key_compromise')]
    record.update({'revocation_evidence': len(with_evidence), 'revocation_good': len(good),
                   'revocation_revoked_after': len(later), 'revocation_missing': len(without_evidence)})
    if compromised:
        warnings.append(f'{len(compromised)} token(s) were signed with a certificate later revoked for a key '
                        f'compromise and do not count: {", ".join(compromised[:5])}')
    for name, r in later:
        if not r.get('key_compromise'):
            details.append(f'the certificate behind {name} was revoked after it signed ({r["reason"]}, '
                           f'{r["revoked_at"]}); the token still counts')
    if good:
        kinds = sorted({r['kind'].upper() for _, _, r in with_evidence})
        details.append(f'{len(good)} token(s) carry {" or ".join(kinds)} evidence that the authority\'s '
                       'certificate was good when it signed')
    first = min((seq for seq, _, _ in with_evidence), default=None)
    if first is None:
        if without_evidence:
            details.append('no revocation evidence published yet (rf-daily 1.4.0 or later publishes '
                           'it), so whether the authorities\' certificates were revoked is not checked')
        return details, warnings
    before = [name for seq, name, _ in without_evidence if seq < first]
    pending = [name for seq, name, when in without_evidence if seq >= first and now - when <= EVIDENCE_LOOK_BACK]
    lapsed = [name for seq, name, when in without_evidence if seq >= first and now - when > EVIDENCE_LOOK_BACK]
    if before:
        details.append(f'{len(before)} token(s) from before revocation evidence was captured carry none')
    if pending:
        details.append(f'{len(pending)} recent token(s) have no revocation evidence yet; the node looks for '
                       f'it for {EVIDENCE_LOOK_BACK.days} days')
    if lapsed:
        warnings.append(f'{len(lapsed)} token(s) made since the node began capturing revocation evidence '
                        f'never got any: {", ".join(lapsed[:5])}')
    return details, warnings


def _known_kits(text: str) -> set[int]:
    """--known-kit-replacements: 'none', or anchor numbers separated by commas or spaces."""
    return set() if text.strip() == 'none' else {int(item) for item in re.split(r'[ ,]+', text.strip())}


def check_kit_replacements(verified: dict[tuple[int, int], dict[str, Any]],
                           stamped: dict[int, dict[str, Any]], known: set[int] | None,
                           record: dict[str, Any], report: Report) -> None:
    """The replacements of a lost next-key kit that the verified proofs show.

    A replacement lets the keys in force commit to a new kit in place of the one
    committed in advance, after a public wait (rf_rotation). The proofs hold it to
    its rules; this says what it means. With `known`, any replacement not in it fails:
    if the owner did not make it, whoever did holds the node's keys, and the owner can
    rotate with the original kit until it takes effect. Without, a pending one warns.
    Independent time-stamps bound when it existed: one confirmed for much less of its
    waiting period than its signed time claims may be backdated, which warns.
    """
    merged: dict[int, dict[str, Any]] = {}
    for _, info in sorted(verified.items()):
        for entry in info.get('kit_replacements', []):
            seen = merged.setdefault(entry['seq'], dict(entry))
            if entry['status'] != 'pending':
                seen.update(entry)  # a later proof shows how it ended
    if not merged:
        if known is not None:
            extra = (f'; --known-kit-replacements names anchor(s) {_span(sorted(known))}, which no '
                     'verified proof shows' if known else '')
            report.add('kits', 'pass', 'no lost-kit replacement: every rotation is controlled by the '
                       f'next keys committed in advance{extra}')
        return
    stamps = sorted((seq, entry['time']) for seq, entry in stamped.items())
    problems, warnings, lines = [], [], []
    for seq, entry in sorted(merged.items()):
        effective = _time(entry['effective_at'])
        if entry['status'] == 'pending':
            state = (f'pending until {_utc_text(effective)}; until then the kit committed before it '
                     'can still rotate the keys, which voids it')
        elif entry['status'] == 'effective':
            state = f'in effect since {_utc_text(effective)}' + (
                f', its keys installed by the rotation at anchor #{entry["used_at"]}'
                if 'used_at' in entry else '')
        else:
            state = f'void: the rotation at anchor #{entry["voided_at"]} used the kit committed before it'
        line = f'anchor #{seq} replaced the committed next keys (a lost kit): {state}'
        confirmed = min((when for stamp_seq, when in stamps if stamp_seq >= seq), default=None)
        if confirmed is not None and effective - confirmed < KIT_REPLACEMENT_MIN - KIT_WAIT_SLACK:
            gap = (f'only {_duration(effective - confirmed)} before it took effect' if confirmed < effective
                   else 'only after it took effect')
            warnings.append(f'an independent time-stamp confirms the replacement at anchor #{seq} existed '
                            f'by {_utc_text(confirmed)}, {gap}: its signed time, and so its waiting '
                            'period, may be backdated')
        if known is not None and seq not in known:
            problems.append(f'{line}. It is not in --known-kit-replacements: if the owner did not make '
                            'it, whoever did holds the node\'s keys'
                            + (f', and the owner can rotate with the original kit until '
                               f'{_utc_text(effective)}' if entry['status'] == 'pending' else ''))
        else:
            lines.append(line)
    record['kit_replacements'] = [merged[seq] for seq in sorted(merged)]
    pending = [seq for seq, entry in merged.items() if entry['status'] == 'pending']
    summary = (f'{len(merged)} lost-kit replacement(s) at anchor(s) {_span(sorted(merged))}'
               + (f', {len(pending)} pending' if pending else ''))
    if problems:
        report.add('kits', 'fail', problems[0], problems[1:] + warnings + lines)
    elif warnings or (known is None and pending):
        report.add('kits', 'warn', summary, warnings + lines)
    elif known is None:
        report.add('kits', 'info', summary, lines)
    else:
        report.add('kits', 'pass', f'{summary}, each named in --known-kit-replacements', lines)


def check_fresh(verified: dict[tuple[int, int], dict[str, Any]], stamped: dict[int, dict[str, Any]],
                max_age: float | None, now: dt.datetime, record: dict[str, Any], report: Report) -> None:
    """How old the newest signed anchor and the newest time-stamped anchor are.

    Only anchors that a verified proof shows the node signed count. The record always
    gets both times; with `max_age` (hours), the 'fresh' check fails when either is
    older: the node stopped publishing, or no authority has time-stamped a new anchor
    since. Authorities sign their own times, so a node clock set ahead cannot hide that.
    """
    signed: dict[int, dt.datetime] = {}
    for (first, second), info in verified.items():
        signed[first] = _time(info['first_created_at'])
        signed[second] = _time(info['second_created_at'])
    if not signed:
        if max_age is not None:
            report.add('fresh', 'none', 'no anchor is linked by a verified proof yet, so how recent the '
                       'record is cannot be told')
        return
    newest = max(signed)
    record.update({'newest_anchor': newest, 'newest_anchor_signed_at': _utc_text(signed[newest])})
    last = max((seq for seq in stamped if seq in signed), default=None)
    if last is not None:
        record.update({'newest_stamped_anchor': last, 'newest_stamped_at': _utc_text(stamped[last]['time'])})
    if max_age is None:
        return

    limit = dt.timedelta(hours=max_age)
    problems, warnings = [], []
    age = now - signed[newest]
    if age > limit:
        problems.append(f'the newest signed anchor (#{newest}) is {_duration(age)} old, more than '
                        f'{max_age:g} hours: the node has published no new anchor since '
                        f'{_utc_text(signed[newest])}')
    elif age < -CLOCK_SKEW:
        warnings.append(f'the newest signed anchor (#{newest}) claims a time {_duration(-age)} in the '
                        f'future ({_utc_text(signed[newest])}): the node\'s clock or this computer\'s '
                        'is wrong')
    summary = f'the newest signed anchor (#{newest}) is {_duration(max(age, dt.timedelta(0)))} old'
    if last is not None:
        stamp_age = now - stamped[last]['time']
        if stamp_age > limit:
            problems.append(f'no new anchor was time-stamped by an independent authority in the last '
                            f'{max_age:g} hours: the newest time-stamped anchor (#{last}) was '
                            f'time-stamped {_duration(stamp_age)} ago')
        summary += (f'; an independent authority time-stamped anchor #{last} '
                    f'{_duration(max(stamp_age, dt.timedelta(0)))} ago')
    else:
        warnings.append('no verified anchor carries an independent time-stamp, so how recent the record '
                        'is rests on the node\'s clock alone')
    if problems:
        report.add('fresh', 'fail', problems[0], problems[1:] + warnings)
    else:
        report.add('fresh', 'warn' if warnings else 'pass',
                   f'{summary}; {"that is" if last is None else "both"} within {max_age:g} hours', warnings)


def _leaves(data: bytes, first: int) -> list[str]:
    """The anchor hashes of a .leaves file, which must start at anchor `first`."""
    if not data.endswith(b'\n'):
        raise ValueError('does not end with a newline')
    hashes: list[str] = []
    for line in data[:-1].split(b'\n'):
        match = LEAF_LINE.match(line.decode('ascii', 'replace'))
        if not match:
            raise ValueError('holds a line that is not "SEQ HASH"')
        if int(match.group(1)) != first + len(hashes):
            raise ValueError(f'lists anchor {match.group(1)} where anchor {first + len(hashes)} belongs')
        hashes.append(match.group(2))
    return hashes


def _utc_text(when: dt.datetime) -> str:
    return when.astimezone(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')


def _utc(seconds: int) -> str:
    return _utc_text(dt.datetime.fromtimestamp(seconds, dt.timezone.utc))


def check_witnesses(git: Git, witness, files: dict[str, str], pins: list[dict[str, Any]],
                    trusted: list[dict[str, Any]], quorum: int | None, record: dict[str, Any],
                    report: Report) -> None:
    """Check the published witness-cosigned checkpoints of the node's anchor log.

    The .leaves files, in order, list every anchor hash; each checkpoint's root must be
    the RFC 6962 root of the first `size` of them, every pin must agree with them, and
    the newest checkpoint must be cosigned by the witnesses the buyer trusts (--witness).
    An honest witness cosigns only extensions of what it cosigned before, so a node
    cannot show anyone a history other than this one with these witnesses' cosignatures.
    """
    if not files:
        if trusted:
            report.add('witnesses', 'fail', 'no witness-cosigned checkpoint is published, so none of '
                       'the witnesses you named (--witness) vouches for this record')
        else:
            report.add('witnesses', 'warn', 'no witness-cosigned checkpoint published yet: only '
                       'comparing pins with other parties would reveal a node showing them a '
                       'different history (rf-daily 1.3.0 or later publishes checkpoints once '
                       'witnesses are set up; docs/WITNESSING.md)')
        return
    problems: list[str] = []
    notes: dict[int, str] = {}
    leaf_files: dict[int, str] = {}
    for name, sha in files.items():
        match = CHECKPOINT_FILE.match(name)
        if not match:
            problems.append(f'checkpoints/{name} is not a checkpoint or leaves file name')
            continue
        (notes if match.group(2) == 'checkpoint' else leaf_files)[int(match.group(1))] = sha
    for size in sorted(set(notes) ^ set(leaf_files)):
        missing = 'leaves' if size in notes else 'checkpoint'
        problems.append(f'checkpoints/{size:08d}.{missing} is missing: a checkpoint and its leaves '
                        'are published together')
    sizes = sorted(set(notes) & set(leaf_files))
    blobs = git.blobs([notes[size] for size in sizes] + [leaf_files[size] for size in sizes])
    hashes: list[str] = []
    for size in sizes:
        try:
            hashes += _leaves(blobs[leaf_files[size]], len(hashes) + 1)
        except ValueError as exc:
            problems.append(f'checkpoints/{size:08d}.leaves {exc}')
            break
        if len(hashes) != size:
            problems.append(f'checkpoints/{size:08d}.leaves ends at anchor {len(hashes)}, not {size}')
            break
    by_seq = {p['seq']: p['anchor_hash'] for p in pins}
    disagree = [seq for seq, digest in sorted(by_seq.items())
                if seq <= len(hashes) and hashes[seq - 1] != digest]
    if disagree:
        problems.append(f'pin(s) {_span(disagree)} disagree with the anchor log the witnesses cosigned: '
                        'the node published one history here and had witnesses cosign another')
    results: dict[int, dict[str, Any]] = {}
    # A witness may be named with an ML-DSA-44 and an Ed25519 key: it counts once.
    need = len(dict.fromkeys(key['name'] for key in trusted)) if quorum is None else quorum
    if not problems and sizes:
        for size in sizes:
            try:
                # Older checkpoints predate witnesses added since; only the newest needs a quorum.
                result = witness.verify_rightsframes_checkpoint(
                    blobs[notes[size]], hashes, witnesses=trusted, quorum=need if size == sizes[-1] else 0)
            except ValueError as exc:
                problems.append(f'checkpoints/{size:08d}.checkpoint: {exc}')
                continue
            if result['size'] != size:
                problems.append(f'checkpoints/{size:08d}.checkpoint covers {result["size"]} anchors, '
                                f'not {size}')
                continue
            results[size] = result
    if problems or not sizes:
        report.add('witnesses', 'fail', (problems or ['no checkpoint has its leaves'])[0], problems[1:])
        return

    newest_size = sizes[-1]
    newest = results[newest_size]
    cosigners = [{'name': c['name'], 'cosigned_at': _utc(c['timestamp']), 'algorithms': c['algorithms'],
                  'post_quantum': c['post_quantum']} for c in newest['cosigners']]
    pq_count = sum(1 for c in cosigners if c['post_quantum'])
    record.update({'witnessed_size': newest_size, 'witness_checkpoints': len(sizes),
                   'witness_cosigners': cosigners, 'witness_quorum': need if trusted else 0,
                   'witness_pq_cosigners': pq_count,
                   'witness_pq_quorum_met': bool(trusted) and pq_count >= need,
                   'witness_unchecked': newest['untrusted_cosigners']})
    details, warnings = [], []
    newest_pin = pins[-1]['seq'] if pins else 0
    if newest_pin > newest_size:
        warnings.append(f'pins after anchor #{newest_size} are not witnessed yet (the newest pin is '
                        f'#{newest_pin})')
    unpinned = [seq for seq in range(1, newest_size + 1) if seq not in by_seq]
    if unpinned:
        details.append(f'anchor(s) {_span(unpinned)} are in the witnessed log but not pinned (made '
                       'between daily runs, such as a key rotation, or before pinning began): the '
                       'witnesses vouch for their place in the history, the pins do not')
    covered = f'{len(sizes)} checkpoint(s) agree with the pins; the newest covers anchors #1 to #{newest_size}'
    if trusted:
        names = ', '.join(f'{c["name"]} ({" + ".join(c["algorithms"])}, {c["cosigned_at"]})' for c in cosigners)
        summary = (f'{covered}, cosigned by {names}: {len(cosigners)} of the {len(trusted)} witness(es) '
                   f'you named, {need} required')
        if newest['untrusted_cosigners']:
            details.append('also cosigned by witnesses you did not name (not checked): '
                           + ', '.join(newest['untrusted_cosigners']))
        report.add('witnesses', 'warn' if warnings else 'pass', summary, warnings + details)
    else:
        others = ', '.join(newest['untrusted_cosigners']) or 'no witness'
        warnings.append(f'cosigned by {others}, but those cosignatures were not checked: pass '
                        '--witness VKEY for each witness you trust (its verifier key, from the '
                        'witness operator)')
        report.add('witnesses', 'warn', covered, warnings + details)


def https_only_opener() -> urllib.request.OpenerDirector:
    """An opener that can fetch only https:// URLs (never file://, ftp:// or data:),
    through the system proxy when one is configured. Redirects are not followed."""
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.ProxyHandler(), urllib.request.HTTPSHandler(),
                    urllib.request.UnknownHandler(),  # any other scheme: URLError
                    urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def check_github(git: Git, remote: str, branch: str, report: Report) -> None:
    url = git.text('config', '--get', f'remote.{remote}.url', check=False)
    match = GITHUB_URL.search(url)
    if not match:
        report.add('github', 'skip', 'the remote is not a GitHub repository')
        return
    owner, repo = match.group(1), match.group(2)
    if not (GITHUB_NAME.match(owner) and GITHUB_NAME.match(repo) and GITHUB_BRANCH.match(branch)
            and '..' not in branch):
        report.add('github', 'skip', 'the repository or branch name is not one GitHub allows')
        return
    # Fixed scheme and host; the path holds only the validated names above.
    api = f'https://api.github.com/repos/{owner}/{repo}/rules/branches/{branch}'
    request = urllib.request.Request(api, headers={
        'Accept': 'application/vnd.github+json', 'User-Agent': 'rf-buyer-check',
        'X-GitHub-Api-Version': '2022-11-28'})
    try:
        with https_only_opener().open(request, timeout=15) as response:
            rules = json.loads(response.read(1_000_000))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        report.add('github', 'skip', f'could not read GitHub\'s rules for {branch} ({exc})')
        return
    types = {rule.get('type') for rule in rules if isinstance(rule, dict)} if isinstance(rules, list) else set()
    missing = [t for t in ('deletion', 'non_fast_forward') if t not in types]
    if missing:
        report.add('github', 'warn', f'GitHub does not enforce {", ".join(missing)} on {branch}; '
                   'the history check still catches a rewrite, but GitHub would not refuse it')
    else:
        report.add('github', 'pass', f'GitHub refuses deleting {branch} and any non-fast-forward push to it')


def check_demo(report: Report) -> dict[str, Any] | None:
    try:
        proc = subprocess.run([sys.executable, str(ROOT / 'tools' / 'rf_demo.py'), '--json'],
                              cwd=ROOT, capture_output=True, text=True, timeout=900)
        result = json.loads(proc.stdout.strip().splitlines()[-1])
    except (subprocess.TimeoutExpired, IndexError, ValueError, OSError) as exc:
        report.add('demo', 'fail', f'the tamper demo did not run ({exc})')
        return None
    results = result.get('results', [])
    held = sum(1 for r in results if r.get('held'))
    attacks = [r for r in results if r.get('expected_exit') == FORGERY_REJECTED]
    rejected = sum(1 for r in attacks if r.get('held'))
    summary = (f'{held}/{len(results)} expectations held: {rejected}/{len(attacks)} tampering '
               f'attacks rejected, honest evidence accepted ({result.get("post_quantum")})')
    failed = [r['check'] for r in results if not r.get('held')]
    status = 'pass' if proc.returncode == 0 and result.get('passed') and not failed else 'fail'
    report.add('demo', status, summary, [f'did not hold: {c}' for c in failed])
    return {'passed': status == 'pass', 'post_quantum': result.get('post_quantum'),
            'held': held, 'total': len(results), 'attacks': len(attacks),
            'attacks_rejected': rejected, 'results': results}


def signature_suites(pins: list[dict[str, Any]],
                     verified: dict[tuple[int, int], dict[str, Any]]) -> list[dict[str, Any]]:
    """The signature suites of the pinned anchors that verified proofs cover, as runs of
    consecutive pins: [{'first_anchor', 'last_anchor', 'suite'}]. A pin no verified proof
    covers ends a run."""
    suite_of: dict[int, str] = {}
    for (first, second), info in verified.items():
        suite_of[first], suite_of[second] = info['first_suite'], info['second_suite']
    runs: list[dict[str, Any]] = []
    previous = None
    for pin in pins:
        seq = pin['seq']
        suite = suite_of.get(seq)
        if suite is not None and runs and previous == runs[-1]['last_anchor'] and runs[-1]['suite'] == suite:
            runs[-1]['last_anchor'] = seq
        elif suite is not None:
            runs.append({'first_anchor': seq, 'last_anchor': seq, 'suite': suite})
        previous = seq if suite is not None else None
    return runs


def _anchors(run: dict[str, Any]) -> str:
    first, last = run['first_anchor'], run['last_anchor']
    return f'#{first}' if first == last else f'#{first} to #{last}'


def check_posture(pins: list[dict[str, Any]], verified: dict[tuple[int, int], dict[str, Any]],
                  record: dict[str, Any], report: Report) -> None:
    """Which verified evidence rests on which signature algorithms, and which of it a
    quantum computer could forge. Informational: it never changes the verdict."""
    suites = signature_suites(pins, verified)
    rows: list[dict[str, Any]] = []
    for run in suites:
        rows.append({'evidence': f'Anchor signatures, pinned anchors {_anchors(run)}',
                     'short': f'anchor signatures {_anchors(run)} ({run["suite"]})',
                     'algorithms': run['suite'], 'quantum_safe': run['suite'] in QUANTUM_SAFE_SUITES,
                     'note': QUANTUM_SAFE_SUITES.get(run['suite'],
                                                     'A quantum computer could forge these signatures.')})
    if suites:
        rows.append({'evidence': 'Ledger hashes, Merkle trees, append-only proofs, next-key commitments',
                     'short': 'SHA-256 hashing', 'algorithms': 'SHA-256', 'quantum_safe': True,
                     'note': 'Grover\'s algorithm leaves SHA-256 128-bit security against preimages.'})
    if record.get('tsa_key_algorithms'):
        hosts_of: dict[str, list[str]] = {}
        for host, algorithm in record['tsa_key_algorithms'].items():
            hosts_of.setdefault(algorithm, []).append(host)
        algorithms = ', '.join(f'{alg} ({", ".join(hosts)})' for alg, hosts in sorted(hosts_of.items()))
        rows.append({'evidence': 'Independent time-stamps (RFC 3161)',
                     'short': f'time-stamps ({", ".join(sorted(hosts_of))})', 'algorithms': algorithms,
                     'quantum_safe': False,
                     'note': 'A quantum computer could forge these tokens. Tokens published before one '
                             'exists stay fixed in the branch history, which --since checks.'})
    if record.get('witnessed_size'):
        by_witnesses = sorted({alg for c in record.get('witness_cosigners') or [] for alg in c['algorithms']})
        if record.get('witness_pq_quorum_met'):
            rows.append({'evidence': 'Anchor-log checkpoints and witness cosignatures',
                         'short': f'witness cosignatures ({" + ".join(by_witnesses)})',
                         'algorithms': ', '.join({'ML-DSA-44': 'ML-DSA-44 (C2SP signed note, subtree/v1)',
                                                  'Ed25519': 'Ed25519 (C2SP signed note, cosignature/v1)'}[a]
                                                 for a in by_witnesses),
                         'quantum_safe': True,
                         'note': f'{record["witness_pq_cosigners"]} of the witnesses you named cosigned with '
                                 'ML-DSA-44, enough for the quorum: showing someone a different history '
                                 'would take forging post-quantum signatures.'})
        else:
            rows.append({'evidence': 'Anchor-log checkpoints and witness cosignatures',
                         'short': 'checkpoints and witness cosignatures (Ed25519)',
                         'algorithms': 'Ed25519 (C2SP signed note, cosignature/v1)', 'quantum_safe': False,
                         'note': 'A quantum computer could forge cosignatures, and with them show someone '
                                 'a different history. Witnesses with ML-DSA-44 keys (type 0x06) remove '
                                 'this: name them with --witness.'})
    record['signature_suites'] = suites
    record['posture'] = [{k: v for k, v in row.items() if k != 'short'} for row in rows]
    if not suites:
        report.add('posture', 'info', 'no anchor is covered by a verified proof yet, so no evidence '
                   'is classified')
        return
    safe = [row['short'] for row in rows if row['quantum_safe']]
    classical = [row['short'] for row in rows if not row['quantum_safe']]
    report.add('posture', 'info',
               f'post-quantum: {", ".join(safe) or "nothing"}; classical, forgeable by a quantum '
               f'computer: {", ".join(classical) or "nothing"}',
               [f'{row["evidence"]}: {row["algorithms"]}. {row["note"]}' for row in rows])


def apply_pq_only(report: Report, record: dict[str, Any]) -> None:
    """--pq-only: the checks of evidence that rests on classical signatures alone are
    still shown, and still fail the check when they fail, but never count as a pass."""
    tsa = sorted({alg for algs in record.get('tsa_key_algorithms', {}).values() for alg in algs.split(', ')})
    rests_on = {'timestamps': ('time-stamps', ', '.join(tsa) or 'RSA or ECDSA'),
                'witnesses': ('witness cosignatures', 'Ed25519')}
    for check in report.checks:
        if check['name'] == 'witnesses' and record.get('witness_pq_quorum_met') and check['status'] in ('pass', 'warn'):
            check['summary'] = (f'counted (--pq-only: {record["witness_pq_cosigners"]} witness(es) you named '
                                f'cosigned with ML-DSA-44, post-quantum): {check["summary"]}')
            continue
        if check['name'] in CLASSICAL_CHECKS and check['status'] in ('pass', 'warn'):
            what, algorithms = rests_on[check['name']]
            check['status'] = 'info'
            check['summary'] = (f'not counted (--pq-only: {what} rest on {algorithms}, which a quantum '
                                f'computer could forge): {check["summary"]}')


# --------------------------------------------------------------- output ---
def _suites_text(record: dict[str, Any]) -> str:
    """'hybrid Ed25519 + ML-DSA-65, then hybrid ... from anchor #N'."""
    changes: list[str] = []
    last = None
    for run in record.get('signature_suites') or []:
        if run['suite'] == last:
            continue
        name = ('hybrid ' if '+' in run['suite'] else '') + run['suite']
        changes.append(name if last is None else f'{name} from anchor #{run["first_anchor"]}')
        last = run['suite']
    return ', then '.join(changes) or 'hybrid Ed25519 + ML-DSA-65'


def headline(record: dict[str, Any], verdict: str, checks: list[dict[str, Any]],
             pq_only: bool = False) -> str:
    if verdict == 'FAILED':
        failed = [c for c in checks if c['status'] == 'fail']
        if failed and all(c['name'] == 'fresh' for c in failed):
            return f'The published record verifies, but it is out of date: {failed[0]["summary"]}.'
        return 'The published record does not verify. See the failed checks.'
    if verdict != 'VERIFIED':
        return ('No check failed, but no append-only proof is published yet, so the record '
                'cannot be verified. Check again after the node\'s next daily run.')
    if record.get('longest_run'):
        days = record['days_covered']
        stamps = ''
        if record.get('run_timestamped'):
            independent = record['run_independent_days']
            share = ('' if record['run_timestamped'] == record['run_anchors']
                     else f' ({record["run_timestamped"]} of {record["run_anchors"]} anchors)')
            stamps = (f', independently time-stamped on {independent} '
                      f'day{"" if independent == 1 else "s"}{share}')
        witnessed = ''
        if record.get('witness_cosigners'):
            count = len(record['witness_cosigners'])
            witnessed = (f' Witnessed through anchor #{record["witnessed_size"]} by {count} '
                         f'witness{"" if count == 1 else "es"} you named.')
        if pq_only:
            stamps = ''
            if record.get('witness_pq_quorum_met'):
                count = record['witness_pq_cosigners']
                witnessed = (f' Witnessed through anchor #{record["witnessed_size"]} by {count} '
                             f'witness{"" if count == 1 else "es"} you named, with ML-DSA-44 cosignatures. '
                             'Post-quantum evidence only (--pq-only): time-stamps are not counted.')
            else:
                witnessed = (' Post-quantum evidence only (--pq-only): time-stamps and witness '
                             'cosignatures are not counted.')
        return (f'{record["longest_run"]} consecutive append-only proofs verify '
                f'(anchors #{record["run_first_anchor"]} to #{record["run_last_anchor"]}, signed on '
                f'{days} day{"" if days == 1 else "s"}{stamps}), {_suites_text(record)}, '
                f'no rewrites.{witnessed}')
    return 'The published record verifies.'


def write_html(path: Path, data: dict[str, Any]) -> None:
    e = html.escape
    record = data['record']
    colors = {'pass': 'ok', 'warn': 'warn', 'fail': 'bad', 'skip': 'dim', 'none': 'dim', 'info': 'dim'}
    rows = []
    for check in data['checks']:
        details = ''.join(f'<li>{e(d)}</li>' for d in check['details'])
        rows.append(f'<tr><td><span class="tag {colors[check["status"]]}">{e(check["status"].upper())}'
                    f'</span></td><td>{e(check["name"])}</td><td>{e(check["summary"])}'
                    f'{"<ul>" + details + "</ul>" if details else ""}</td></tr>')
    stats = []
    for label, key in (('Proofs verified', 'proofs_verified'), ('Longest unbroken run', 'longest_run'),
                       ('Days covered', 'days_covered'),
                       ('Independently time-stamped days', 'independent_days'),
                       ('Witnessed anchors', 'witnessed_size'), ('Pins', 'pins'),
                       ('Ledger entries (latest)', 'ledger_entries_end')):
        if record.get(key) is not None:
            stats.append(f'<div class="stat"><div class="n">{e(str(record[key]))}</div>'
                         f'<div class="l">{e(label)}</div></div>')
    demo_rows = ''
    if data.get('demo'):
        demo_rows = ''.join(
            f'<tr><td><span class="tag {"ok" if r.get("held") else "bad"}">{"PASS" if r.get("held") else "FAIL"}'
            f'</span></td><td>{e(r.get("check", ""))}</td><td>{e(str(r.get("outcome", "")))}</td></tr>'
            for r in data['demo']['results'])
        demo_rows = (f'<h2>Tamper demo</h2><p class="dim">{e(data["demo"]["post_quantum"] or "")}: a fresh '
                     'ledger is built, then attacked by someone who recomputes everything that does not '
                     'need the private keys.</p><table>' + demo_rows + '</table>')
    posture = ''
    if record.get('posture'):
        posture = ''.join(
            f'<tr><td><span class="tag {"ok" if r["quantum_safe"] else "warn"}">'
            f'{"POST-QUANTUM" if r["quantum_safe"] else "CLASSICAL"}</span><br>{e(r["evidence"])}</td>'
            f'<td>{e(r["algorithms"])}<ul><li>{e(r["note"])}</li></ul></td></tr>'
            for r in record['posture'])
        counted = (' With --pq-only, only the post-quantum evidence counted toward the verdict.'
                   if data.get('pq_only') else '')
        posture = ('<h2>Quantum posture</h2><p class="dim">Which evidence rests on which algorithms. A '
                   'quantum computer able to break today\'s public-key cryptography could forge the '
                   f'classical signatures, not the post-quantum ones.{e(counted)}</p>'
                   f'<table class="posture">{posture}</table>')
    keys = ''
    if record.get('key_id'):
        keys = (f'<h2>Signing keys</h2><p><code>{e(record["key_id"])}</code><br>'
                f'<code>{e(record["pq_key_id"])}</code>'
                + (f'<br><code>{e(record["slh_key_id"])}</code>' if record.get('slh_key_id') else '')
                + '</p>')
    caveats = ''.join(f'<li>{e(c)}</li>' for c in data['caveats'])
    verdict_class = {'VERIFIED': 'ok', 'FAILED': 'bad'}.get(data['verdict'], 'warn')
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RightsFrames Record Check</title>
<style>
:root {{ --bg:#f7f7f5; --fg:#1d1d1b; --card:#fff; --line:#deded8; --dim:#6b6b66;
  --ok:#1f7a3f; --warn:#9a6500; --bad:#b3261e; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#161615; --fg:#ececea; --card:#1f1f1d;
  --line:#353532; --dim:#9d9d97; --ok:#5cc983; --warn:#e3b04b; --bad:#f2766d; }} }}
body {{ margin:0; background:var(--bg); color:var(--fg);
  font:15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }}
main {{ max-width:960px; margin:0 auto; padding:24px 16px 48px; }}
h1 {{ font-size:22px; margin:0 0 4px; }} h2 {{ font-size:17px; margin:28px 0 8px; }}
.verdict {{ border:1px solid var(--line); background:var(--card); border-radius:10px; padding:16px; margin:16px 0; }}
.verdict b.ok {{ color:var(--ok); }} .verdict b.bad {{ color:var(--bad); }} .verdict b.warn {{ color:var(--warn); }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; }}
.stat {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px; }}
.stat .n {{ font-size:26px; font-weight:650; }} .stat .l {{ color:var(--dim); font-size:13px; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line);
  border-radius:10px; overflow:hidden; }}
td {{ padding:8px 10px; border-top:1px solid var(--line); vertical-align:top; overflow-wrap:anywhere; }}
tr:first-child td {{ border-top:0; }} td:first-child {{ width:60px; }} td:nth-child(2) {{ white-space:nowrap; }}
.posture td:first-child {{ width:38%; }} .posture td:nth-child(2) {{ white-space:normal; }}
ul {{ margin:6px 0 0; padding-left:18px; color:var(--dim); }}
.tag {{ font-size:12px; font-weight:650; }} .ok {{ color:var(--ok); }} .warn {{ color:var(--warn); }}
.bad {{ color:var(--bad); }} .dim {{ color:var(--dim); }}
code {{ font-size:13px; word-break:break-all; }}
pre {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px;
  white-space:pre-wrap; overflow-wrap:anywhere; }}
@media (max-width:600px) {{ td:nth-child(2) {{ white-space:normal; overflow-wrap:normal; }} }}
</style></head><body><main>
<h1>RightsFrames record check</h1>
<div class="dim">{e(data['repository'])} &middot; branch {e(data['branch'])} at <code>{e(data['tip'][:12])}</code>
&middot; {e(data['generated_at'])}</div>
<div class="verdict"><b class="{verdict_class}">{e(data['verdict'])}</b> &mdash; {e(data['headline'])}</div>
<div class="stats">{''.join(stats)}</div>
<h2>Checks</h2><table>{''.join(rows)}</table>
{demo_rows}{posture}{keys}
<h2>What this does not show</h2><ul>{caveats}</ul>
<h2>Check again later</h2><p>Run this to confirm nothing published up to now was rewritten in between:</p>
<pre>{e(data['next_check'])}</pre>
<p class="dim">rf-buyer-check {e(data['tool_version'])}. Verified offline with verifier/rf_verify.py,
verifier/rf_timestamp.py and verifier/rf_witness.py; no ledger entry was needed or disclosed.</p>
</main></body></html>
"""
    path.write_text(page, encoding='utf-8')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Check the RightsFrames node\'s published record and write a report.')
    parser.add_argument('--repo', default=str(ROOT), help='git checkout to fetch into (default: this one)')
    parser.add_argument('--remote', default='origin')
    parser.add_argument('--branch', default='rf-node-pins')
    parser.add_argument('--since', help='the tip a previous check reported; must still be in the history')
    parser.add_argument('--no-fetch', action='store_true', help='check the copy already fetched')
    parser.add_argument('--skip-demo', action='store_true', help='do not run tools/rf_demo.py')
    parser.add_argument('--skip-github', action='store_true', help='do not ask GitHub for the branch rules')
    parser.add_argument('--tsa-roots', help='pinned time-stamping authority roots, PEM '
                        '(default: verifier/tsa-roots.pem)')
    parser.add_argument('--witness', action='append', default=[], metavar='VKEY',
                        help='verifier key of a witness you trust, ML-DSA-44 or Ed25519 (repeat for '
                        'each key); the newest published checkpoint must carry its cosignature')
    parser.add_argument('--witness-quorum', type=int, metavar='N',
                        help='how many of the --witness witnesses must have cosigned (default: all)')
    parser.add_argument('--max-age-hours', type=float, metavar='H',
                        help='fail unless the newest signed anchor, and the newest anchor an '
                        'independent authority time-stamped, are at most H hours old')
    parser.add_argument('--pq-only', action='store_true',
                        help='count only post-quantum evidence: time-stamps, and Ed25519-only witness '
                        'cosignatures, are shown but can only fail the check; ML-DSA-44 witness '
                        'cosignatures that reach the quorum count')
    parser.add_argument('--require-revocation-evidence', action='store_true',
                        help='count only time-stamps published with revocation evidence (an OCSP '
                        'response or CRL) showing the authority\'s certificate was good when it signed')
    parser.add_argument('--known-kit-replacements', metavar='SEQS|none',
                        help='the lost-kit replacements you know the owner made, as anchor numbers '
                        '(comma-separated), or none: any other replacement fails the check')
    parser.add_argument('--now', help=argparse.SUPPRESS)  # tests: the time to judge freshness at
    parser.add_argument('--out-dir', help='report directory (default: <repo>/.rf-buyer-check)')
    parser.add_argument('--json', action='store_true', help='print the JSON report instead of a summary')
    parser.add_argument('--rerun', default='python tools/rf_buyer_check.py --since',
                        help=argparse.SUPPRESS)
    parser.add_argument('--rerun-style', choices=('python', 'powershell'), default='python',
                        help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.since is not None and not re.fullmatch(r'[0-9a-fA-F]{7,64}', args.since):
        parser.error('--since takes a commit id (7 to 64 hex characters)')
    named = len({text.partition('+')[0] for text in args.witness})
    if args.witness_quorum is not None and not 1 <= args.witness_quorum <= named:
        parser.error('--witness-quorum must be between 1 and the number of witnesses named with --witness')
    if args.max_age_hours is not None and not (math.isfinite(args.max_age_hours)
                                               and 0 < args.max_age_hours <= MAX_AGE_LIMIT):
        parser.error(f'--max-age-hours takes a number of hours above 0 and at most {MAX_AGE_LIMIT}')
    known_kits = None
    if args.known_kit_replacements is not None:
        if not KNOWN_KITS.match(args.known_kit_replacements.strip()):
            parser.error('--known-kit-replacements takes anchor numbers separated by commas, or none')
        known_kits = _known_kits(args.known_kit_replacements)
    now = dt.datetime.now(dt.timezone.utc)
    if args.now is not None:
        try:
            now = _time(args.now)
        except ValueError:
            parser.error('--now takes an ISO 8601 time')

    report = Report()
    repo = Path(args.repo).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else repo / '.rf-buyer-check'
    try:
        git = Git(repo)
        if git.text('rev-parse', '--is-inside-work-tree', check=False) != 'true':
            raise CheckError(f'{repo} is not a git checkout, and the record is on a branch of the repository. '
                             f'Get it, and run this check in there: {CLONE}')
        verifier = _load_verifier()
        ts_verifier = _load_verifier('rf_timestamp_buyer', 'rf_timestamp.py')
        try:
            tsa_roots = ts_verifier.load_roots(args.tsa_roots)
        except (OSError, ValueError, ts_verifier.TimestampError) as exc:
            raise CheckError(f'cannot read the TSA roots: {exc}') from None
        try:
            trusted = verifier.parse_witness_keys(args.witness)
            witness = verifier._witness_module()
        except verifier.VerificationError as exc:
            raise CheckError(str(exc)) from None
        tip = fetch(git, args.remote, args.branch, report, args.no_fetch)
        history = check_history(git, tip, args.since, report)
        pins = check_pins(history['pins_blob'], report)
        verified = check_proofs(git, verifier, history['proofs'], pins, report, now)
        record = check_chain(pins, verified, report)
        stamped = check_timestamps(git, ts_verifier, tsa_roots, history['timestamps'], pins, record, report,
                                   history['revocation'], args.require_revocation_evidence, now)
        check_witnesses(git, witness, history['checkpoints'], pins, trusted, args.witness_quorum,
                        record, report)
        check_kit_replacements(verified, stamped, known_kits, record, report)
        check_fresh(verified, stamped, args.max_age_hours, now, record, report)
        if not args.skip_github and not args.no_fetch:
            check_github(git, args.remote, args.branch, report)
        demo = None if args.skip_demo else check_demo(report)
        check_posture(pins, verified, record, report)
        if args.pq_only:
            apply_pq_only(report, record)
        url = safe_url(git.text('config', '--get', f'remote.{args.remote}.url', check=False))
    except CheckError as exc:
        print(f'rf-buyer-check: {exc}', file=sys.stderr)
        return 2
    except ImportError as exc:
        print(f'rf-buyer-check: {exc} (install the verifier\'s dependency: pip install '
              '--require-hashes -r core/requirements.txt)', file=sys.stderr)
        return 2

    verdict = report.verdict
    rerun = [args.rerun, tip]
    plain = [key for key in args.witness if PLAIN_ARGUMENT.match(key)]
    if args.rerun_style == 'powershell':
        if plain:
            rerun += ['-Witness', ','.join(plain)]
        if args.witness_quorum is not None:
            rerun += ['-WitnessQuorum', str(args.witness_quorum)]
        if args.max_age_hours is not None:
            rerun += ['-MaxAgeHours', f'{args.max_age_hours:g}']
        if args.pq_only:
            rerun.append('-PqOnly')
        if args.require_revocation_evidence:
            rerun.append('-RequireRevocationEvidence')
        if known_kits is not None:
            rerun += ['-KnownKitReplacements', ','.join(map(str, sorted(known_kits))) or 'none']
    else:
        for key in plain:
            rerun += ['--witness', key]
        if args.witness_quorum is not None:
            rerun += ['--witness-quorum', str(args.witness_quorum)]
        if args.max_age_hours is not None:
            rerun += ['--max-age-hours', f'{args.max_age_hours:g}']
        if args.pq_only:
            rerun.append('--pq-only')
        if args.require_revocation_evidence:
            rerun.append('--require-revocation-evidence')
        if known_kits is not None:
            rerun += ['--known-kit-replacements', ','.join(map(str, sorted(known_kits))) or 'none']
    data = {
        'schema': REPORT_SCHEMA, 'tool_version': TOOL_VERSION,
        'generated_at': _utc_text(now),
        'repository': url or str(repo), 'branch': args.branch, 'tip': tip, 'since': args.since,
        'commits': history['commits'], 'verdict': verdict, 'pq_only': args.pq_only,
        'require_revocation_evidence': args.require_revocation_evidence,
        'headline': headline(record, verdict, report.checks, args.pq_only),
        'record': record, 'checks': report.checks, 'demo': demo, 'caveats': CAVEATS,
        'next_check': ' '.join(rerun)}
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path, html_path = out_dir / 'rf-buyer-report.json', out_dir / 'rf-buyer-report.html'
    json_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    write_html(html_path, data)

    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        print(f'RightsFrames record check ({args.branch} at {tip[:12]})')
        for check in report.checks:
            print(f'  [{check["status"].upper():<4}] {check["name"]:<10} {check["summary"]}')
            for detail in check['details']:
                print(f'                    {detail}')
        print(f'\n{verdict}: {data["headline"]}')
        print(f'Report: {html_path}')
        print('Check again later (shows nothing published up to now was rewritten):')
        print(f'  {data["next_check"]}')
    return 0 if verdict == 'VERIFIED' else 1


if __name__ == '__main__':
    sys.exit(main())
