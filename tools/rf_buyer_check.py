#!/usr/bin/env python3
"""Check the RightsFrames node's published record in one command, and write a report.

The Termux node publishes to the rf-node-pins branch once a day (termux/rf-daily.sh):
a pin for each signed ledger anchor, and the append-only proof between each two
consecutive pins. This tool fetches that branch and checks, offline and with the
project's independent verifier (verifier/rf_verify.py), that:

  history  the branch was only ever appended to: one root, no merges, each commit's
           pins file starts with the previous commit's byte for byte, and no
           published proof was ever changed or removed (with --since: the commit
           you checked last time is still in the history)
  pins     the pins file is well formed, with increasing anchor numbers
  proofs   every proof verifies pinned to BOTH of its anchors: both hybrid-signed
           (Ed25519 + ML-DSA-65) under the same keys, the RFC 9162 consistency path
           reproduces both signed Merkle roots, and the pins file agrees with the
           signed anchors (key, ledger size, time)
  chain    consecutive pins are linked by proofs: how long the unbroken run is, and
           how many calendar days its signed anchor times cover
  github   (best effort, needs the network) GitHub's public rules API shows the
           branch refuses deletion and non-fast-forward pushes
  demo     tools/rf_demo.py builds a fresh ledger and every tampering attack on it
           must be rejected

and writes rf-buyer-report.html and rf-buyer-report.json (into .rf-buyer-check/ by
default). No ledger entry is needed or disclosed. On Windows, tools/rf-buyer-check.ps1
sets up Python and runs this.

    python tools/rf_buyer_check.py [--since COMMIT] [--skip-demo] [--skip-github]
        [--no-fetch] [--repo DIR] [--remote NAME] [--branch NAME] [--out-dir DIR] [--json]

Verdict: VERIFIED, FAILED (a check failed: the record does not verify), or NOTHING TO
VERIFY YET (no check failed, but no append-only proof is published yet).
Exit status: 0 VERIFIED; 1 FAILED or NOTHING TO VERIFY YET; 2 the check could not run
(git missing, branch not found, bad arguments).
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

TOOL_VERSION = '1.0.0'
REPORT_SCHEMA = 'rf.buyer-check.v1'
ROOT = Path(__file__).resolve().parents[1]
PINS_NAME = 'node-pins.jsonl'
PROOF_NAME = re.compile(r'^(\d{8})-(\d{8})\.json\Z')
HEX64 = re.compile(r'^[0-9a-f]{64}\Z')
GITHUB_URL = re.compile(r'github\.com[:/]+([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/*\Z')
ATTACK_FREE = 0  # rf_demo expectations with expected_exit 0 are honest inputs, not attacks

GITHUB_NAME = re.compile(r'[A-Za-z0-9_.-]+\Z')
GITHUB_BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]*\Z')

# One caveat per paragraph.
CAVEATS = [' '.join(paragraph.split()) for paragraph in """
Anchor times are signed by the node, but the node sets its own clock. They show when
the node says each anchor was made, not an independent timestamp.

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


def _load_verifier():
    name = 'rf_verify_buyer'
    spec = importlib.util.spec_from_file_location(name, ROOT / 'verifier' / 'rf_verify.py')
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
    proofs: dict[str, str] = {}
    others: set[str] = set()
    for c in commits:
        for status, path, _old, new in c['changes']:
            if path == PINS_NAME:
                if status == 'D':
                    problems.append(f'commit {c["sha"][:12]} deletes {PINS_NAME}')
                else:
                    pins_versions.append((c['sha'], new))
            elif path.startswith('proofs/'):
                name = path[len('proofs/'):]
                if status == 'A' and name not in proofs:
                    proofs[name] = new
                elif status == 'D':
                    problems.append(f'commit {c["sha"][:12]} removes published proof {name}')
                    proofs.pop(name, None)
                else:
                    problems.append(f'commit {c["sha"][:12]} changes published proof {name}')
                    proofs[name] = new
            elif path != 'README.md':
                others.add(path)
    if not pins_versions:
        problems.append(f'no commit adds {PINS_NAME}')

    blobs = git.blobs([blob for _, blob in pins_versions])
    for (_, before), (commit, after) in zip(pins_versions, pins_versions[1:]):
        old, new = blobs[before], blobs[after]
        if not new.startswith(old) or len(new) <= len(old):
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
        first, last = commits[0]['date'][:10], commits[-1]['date'][:10]
        report.add('history', 'pass',
                   f'{len(commits)} commit(s), {first} to {last}, one root, linear: pins only '
                   'appended, no published proof changed or removed', details)
    final_pins = blobs[pins_versions[-1][1]] if pins_versions else b''
    return {'commits': len(commits), 'pins_blob': final_pins, 'proofs': proofs,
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
                 report: Report) -> dict[tuple[int, int], dict[str, Any]]:
    """Verify every published proof pinned to both of its anchors."""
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
                    str(path), pin_anchors=[(a, by_seq[a]['anchor_hash']), (b, by_seq[b]['anchor_hash'])])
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
            mismatch = _pins_disagree(by_seq[a], first, result['key_id']) or \
                _pins_disagree(by_seq[b], second, result['key_id'])
            if mismatch:
                problems.append(f'proofs/{name}: {mismatch}')
                continue
            verified[(a, b)] = {
                'name': name, 'key_id': result['key_id'], 'pq_key_id': result['pq_key_id'],
                'first_created_at': first['created_at'], 'second_created_at': second['created_at'],
                'first_tree_size': result['first_tree_size'],
                'second_tree_size': result['second_tree_size'],
                'appended_entries': result['appended_entries']}
    if problems:
        report.add('proofs', 'fail', problems[0], problems[1:])
    elif not proofs:
        report.add('proofs', 'none', 'no append-only proofs published yet; rf-daily 1.1.0 or '
                   'later publishes one a day, starting with the second pin')
    else:
        report.add('proofs', 'pass',
                   f'{len(verified)}/{len(proofs)} verify, each pinned to both anchors '
                   '(Ed25519 + ML-DSA-65, RFC 9162 consistency)')
    return verified


def _pins_disagree(pin: dict[str, Any], anchor: dict[str, Any], key_id: str) -> str | None:
    seq = anchor['seq']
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


def _day(stamp: str) -> dt.date:
    return dt.datetime.fromisoformat(stamp.replace('Z', '+00:00')).astimezone(dt.timezone.utc).date()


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
    keys = sorted({(i['key_id'], i['pq_key_id']) for i in verified.values()})
    record.update({
        'longest_run': length, 'run_first_anchor': run_pairs[0][0], 'run_last_anchor': run_pairs[-1][1],
        'current_run': current[1] if current else 0, 'days_covered': len(days),
        'first_day': days[0].isoformat(), 'last_day': days[-1].isoformat(), 'span_days': span,
        'longest_daily_streak': best, 'ledger_entries_start': infos[0]['first_tree_size'],
        'ledger_entries_end': infos[-1]['second_tree_size'],
        'key_id': keys[-1][0], 'pq_key_id': keys[-1][1], 'key_sets': len(keys)})
    details = []
    gaps = [f'#{a} to #{b}' for (a, b), flag in zip(pairs, flags) if not flag]
    before = sum(1 for flag in flags[:start] if not flag)
    if gaps:
        details.append(f'{len(gaps)} pair(s) of consecutive pins without a proof: '
                       + ', '.join(gaps[:10]) + (' ...' if len(gaps) > 10 else '')
                       + (' (pins before the first proof come from before rf-daily 1.1.0 or before '
                          'hybrid signing)' if before == len(gaps) else ''))
    if not current:
        details.append('the newest pin is not linked to the one before it yet')
    if len(keys) > 1:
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
    attacks = [r for r in results if r.get('expected_exit') != ATTACK_FREE]
    rejected = sum(1 for r in attacks if r.get('held'))
    summary = (f'{held}/{len(results)} expectations held: {rejected}/{len(attacks)} tampering '
               f'attacks rejected, honest evidence accepted ({result.get("post_quantum")})')
    failed = [r['check'] for r in results if not r.get('held')]
    status = 'pass' if proc.returncode == 0 and result.get('passed') and not failed else 'fail'
    report.add('demo', status, summary, [f'did not hold: {c}' for c in failed])
    return {'passed': status == 'pass', 'post_quantum': result.get('post_quantum'),
            'held': held, 'total': len(results), 'attacks': len(attacks),
            'attacks_rejected': rejected, 'results': results}


# --------------------------------------------------------------- output ---
def headline(record: dict[str, Any], verdict: str) -> str:
    if verdict == 'FAILED':
        return 'The published record does not verify. See the failed checks.'
    if verdict != 'VERIFIED':
        return ('No check failed, but no append-only proof is published yet, so the record '
                'cannot be verified. Check again after the node\'s next daily run.')
    if record.get('longest_run'):
        days = record['days_covered']
        return (f'{record["longest_run"]} consecutive append-only proofs verify '
                f'(anchors #{record["run_first_anchor"]} to #{record["run_last_anchor"]}, signed on '
                f'{days} day{"" if days == 1 else "s"}), hybrid Ed25519 + ML-DSA-65, no rewrites.')
    return 'The published record verifies.'


def write_html(path: Path, data: dict[str, Any]) -> None:
    e = html.escape
    record = data['record']
    colors = {'pass': 'ok', 'warn': 'warn', 'fail': 'bad', 'skip': 'dim', 'none': 'dim'}
    rows = []
    for check in data['checks']:
        details = ''.join(f'<li>{e(d)}</li>' for d in check['details'])
        rows.append(f'<tr><td><span class="tag {colors[check["status"]]}">{e(check["status"].upper())}'
                    f'</span></td><td>{e(check["name"])}</td><td>{e(check["summary"])}'
                    f'{"<ul>" + details + "</ul>" if details else ""}</td></tr>')
    stats = []
    for label, key in (('Proofs verified', 'proofs_verified'), ('Longest unbroken run', 'longest_run'),
                       ('Days covered', 'days_covered'), ('Pins', 'pins'),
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
    keys = ''
    if record.get('key_id'):
        keys = (f'<h2>Signing keys</h2><p><code>{e(record["key_id"])}</code><br>'
                f'<code>{e(record["pq_key_id"])}</code></p>')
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
ul {{ margin:6px 0 0; padding-left:18px; color:var(--dim); }}
.tag {{ font-size:12px; font-weight:650; }} .ok {{ color:var(--ok); }} .warn {{ color:var(--warn); }}
.bad {{ color:var(--bad); }} .dim {{ color:var(--dim); }}
code {{ font-size:13px; word-break:break-all; }}
pre {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px;
  white-space:pre-wrap; overflow-wrap:anywhere; }}
@media (max-width:600px) {{ td:nth-child(2) {{ white-space:normal; }} }}
</style></head><body><main>
<h1>RightsFrames record check</h1>
<div class="dim">{e(data['repository'])} &middot; branch {e(data['branch'])} at <code>{e(data['tip'][:12])}</code>
&middot; {e(data['generated_at'])}</div>
<div class="verdict"><b class="{verdict_class}">{e(data['verdict'])}</b> &mdash; {e(data['headline'])}</div>
<div class="stats">{''.join(stats)}</div>
<h2>Checks</h2><table>{''.join(rows)}</table>
{demo_rows}{keys}
<h2>What this does not show</h2><ul>{caveats}</ul>
<h2>Check again later</h2><p>Run this to confirm nothing published up to now was rewritten in between:</p>
<pre>{e(data['next_check'])}</pre>
<p class="dim">rf-buyer-check {e(data['tool_version'])}. Verified offline with verifier/rf_verify.py; no ledger
entry was needed or disclosed.</p>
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
    parser.add_argument('--out-dir', help='report directory (default: <repo>/.rf-buyer-check)')
    parser.add_argument('--json', action='store_true', help='print the JSON report instead of a summary')
    parser.add_argument('--rerun', default='python tools/rf_buyer_check.py --since',
                        help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.since is not None and not re.fullmatch(r'[0-9a-fA-F]{7,64}', args.since):
        parser.error('--since takes a commit id (7 to 64 hex characters)')

    report = Report()
    repo = Path(args.repo).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else repo / '.rf-buyer-check'
    try:
        git = Git(repo)
        if git.text('rev-parse', '--is-inside-work-tree', check=False) != 'true':
            raise CheckError(f'{repo} is not a git checkout')
        verifier = _load_verifier()
        tip = fetch(git, args.remote, args.branch, report, args.no_fetch)
        history = check_history(git, tip, args.since, report)
        pins = check_pins(history['pins_blob'], report)
        verified = check_proofs(git, verifier, history['proofs'], pins, report)
        record = check_chain(pins, verified, report)
        if not args.skip_github and not args.no_fetch:
            check_github(git, args.remote, args.branch, report)
        demo = None if args.skip_demo else check_demo(report)
        url = safe_url(git.text('config', '--get', f'remote.{args.remote}.url', check=False))
    except CheckError as exc:
        print(f'rf-buyer-check: {exc}', file=sys.stderr)
        return 2
    except ImportError as exc:
        print(f'rf-buyer-check: {exc} (install the verifier\'s dependency: pip install '
              '--require-hashes -r core/requirements.txt)', file=sys.stderr)
        return 2

    verdict = report.verdict
    data = {
        'schema': REPORT_SCHEMA, 'tool_version': TOOL_VERSION,
        'generated_at': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ'),
        'repository': url or str(repo), 'branch': args.branch, 'tip': tip, 'since': args.since,
        'commits': history['commits'], 'verdict': verdict, 'headline': headline(record, verdict),
        'record': record, 'checks': report.checks, 'demo': demo, 'caveats': CAVEATS,
        'next_check': f'{args.rerun} {tip}'}
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path, html_path = out_dir / 'rf-buyer-report.json', out_dir / 'rf-buyer-report.html'
    json_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    write_html(html_path, data)

    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        print(f'RightsFrames record check ({args.branch} at {tip[:12]})')
        for check in report.checks:
            print(f'  [{check["status"].upper():<4}] {check["name"]:<8} {check["summary"]}')
            for detail in check['details']:
                print(f'                  {detail}')
        print(f'\n{verdict}: {data["headline"]}')
        print(f'Report: {html_path}')
        print('Check again later (shows nothing published up to now was rewritten):')
        print(f'  {data["next_check"]}')
    return 0 if verdict == 'VERIFIED' else 1


if __name__ == '__main__':
    sys.exit(main())
