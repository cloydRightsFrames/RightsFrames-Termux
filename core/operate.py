"""Runs a node by itself, on a server: python -m core.operate

  run              the default: look every five minutes, and do what is due
  once             look once, for cron or another scheduler
  anchor           look once and sign now, however old the newest anchor is
  status [--json]  what was done when, and what is wrong: exit 0 if nothing is, else 4
  drill            restore the newest backup of every target into a folder that is thrown away
  restore SOURCE   put the node back from a backup, into a data directory that is still empty
  prepare          before the server starts: where the data directory is empty, restore the node from
                   RF_RESTORE_FROM. Without that setting a new node may begin, but not where the
                   record of an older one is published: then its data were lost. The database gets a
                   folder of its own, ledger/, the only one that the server beside this needs to write

What a round does, in an order in which a failure cannot harm the record:

  1  erases private parts of entries whose time has come
  2  fetches the published record. This node must go on from it: a node that was restored from an
     old backup, or a second one with the same keys, is refused before it signs anything
  3  signs an anchor, checks the whole ledger against every anchor published so far with the
     independent verifier, and pins the new one
  4  makes a backup that holds the anchor, and proves it by restoring it
  5  exports the proof that nothing before it changed, and asks time-stamp authorities and
     witnesses, if there are any, to vouch for it
  6  publishes all of that as a fast-forward (core/rf_record.py), and brings the copies up to date
  7  now and then restores the newest backup of every target from there

What fails is tried again after 5 minutes, then more seldom, up to once an hour. Settings are
environment variables, checked before anything starts:

  RF_DATA_DIR             the data directory (/data), which nobody else runs an operator for
  RF_KEY_PASSPHRASE_FILE  the passphrase of the signing keys and the backups
  RF_PUBLISH_TO           a git repository to publish to: https://..., ssh, or a folder. none: nowhere
  RF_PUBLISH_BRANCH       its branch (rf-node-pins)
  RF_PUBLISH_TOKEN_FILE   a file with the password or token for https
  RF_PUBLISH_KEY_FILE, RF_PUBLISH_KNOWN_HOSTS
                          for ssh: the private key, and the server's public keys (as in known_hosts).
                          Without them, ssh does what its own settings say
  RF_PUBLISH_COPIES       more places for the published files: folders and rclone remotes
  RF_BACKUP_TO            where backups go: folders and rclone remotes, separated by spaces. none: nowhere
  RF_BACKUP_FIRST         hours for which an anchor waits for a backup before it is published anyway
                          (12); always: until there is one; off: published first, one backup a day
  RF_BACKUP_KEEP, RF_BACKUP_MONTHS
                          the newest backups and last ones of a day that stay (14), and the first
                          ones of a month (12)
  RF_BACKUP_TMP           a folder with room for two copies of the record (tmp in the data directory)
  RF_RESTORE_FROM         a backup, or a place with backups, for prepare
  RF_ANCHOR_EVERY         how often to sign when there are new entries (24h; 15m, 1h, ...). A day
                          without new entries gets an anchor too
  RF_DRILL_EVERY          how often to restore for practice (30d)
  RF_TSA_URLS             time-stamp authorities (DigiCert's and Sectigo's). Empty: none
  RF_TSA_ROOTS            their root certificates (verifier/tsa-roots.pem)
  RF_LOG                  text or json, a line for everything that is done

docs/OPERATIONS.md says what to do about each thing that status can say. Exit codes of once and anchor: 0 all
done; 1 it could not run; 2 a setting cannot be used; 4 something needs attention; 5 an anchor is
signed and not published yet.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import importlib.util
import json
import logging
import multiprocessing
import os
import re
import shutil
import signal
import sqlite3
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'core'))  # as the tools find them: one rf_core in this process, not two
import rf_durable  # noqa: E402  the others read the settings when they are imported

LOG = logging.getLogger('rightsframes.operator')
SCHEMA, FOLDER = 'rf.operator.v1', 'operator'
MINUTE, HOUR, DAY = 60, 3600, 86400
LOOK_SECONDS, ROUND_SECONDS = 5 * MINUTE, DAY
WITNESS_SECONDS = HOUR  # they are promised at most 24 checkpoints a day
# What this program and the record's own tools write. They are no reason for an anchor of their own.
OWN_ENTRIES = ('audit.cli', 'node.backup', 'node.backup.drill', 'private.erased')
ACTOR = 'operator'


class SettingError(ValueError):
    """A setting that cannot be used. Its text names the variable."""


class Refused(Exception):
    """This node must not sign or publish: it is not the one that the published record belongs to."""


class Settings(NamedTuple):
    data: Path
    publish_to: str              # '' is nowhere
    branch: str
    token_file: str
    key_file: str
    known_hosts: str
    copies: tuple[str, ...]
    backup_to: tuple[str, ...]
    backup_first: str            # off, always or a number of hours
    anchor_seconds: int
    drill_seconds: int
    tsa_urls: tuple[str, ...]
    tsa_roots: str | None
    temp: Path                   # for copies of the ledger
    log: str

    @property
    def folder(self) -> Path:
        return self.data / FOLDER

    @property
    def pins(self) -> Path:
        return self.folder / 'node-pins.jsonl'


def _seconds(env: Mapping[str, str], name: str, default: str) -> int:
    raw = env.get(name, '').strip().lower() or default
    match = re.fullmatch(r'([1-9][0-9]{0,4})(m|h|d)', raw)
    seconds = int(match[1]) * {'m': MINUTE, 'h': HOUR, 'd': DAY}[match[2]] if match else 0
    if not 5 * MINUTE <= seconds <= 366 * DAY:
        raise SettingError(f'{name} must be a time such as 15m, 1h or 7d, and at least 5m')
    return seconds


def _places(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    places = tuple(dict.fromkeys(env.get(name, '').split()))
    if any(place.startswith('-') for place in places):
        raise SettingError(f'{name}: a place cannot begin with -')
    if any(re.match(r'[^/]*,[^/]*[=:]', place) for place in places):  # rclone takes a password there too
        raise SettingError(f'{name}: name a remote of rclone\'s configuration file (RCLONE_CONFIG), without settings of '
                           'its own: the place is shown in the log, the ledger and the metrics')
    return places


def settings_from(env: Mapping[str, str]) -> Settings:
    import rf_record
    from rf_telemetry import LOG_FORMS

    for name, what in (('RF_PUBLISH_TO', 'a git repository, so that others see the record'),
                       ('RF_BACKUP_TO', 'folders or rclone remotes, so that the node can be restored')):
        if not env.get(name, '').strip():
            raise SettingError(f'{name} is not set: name {what}, or none')
    publish_to = env['RF_PUBLISH_TO'].strip()
    token_file = env.get('RF_PUBLISH_TOKEN_FILE', '').strip()
    try:
        rf_record.check_place(publish_to, bool(token_file))
    except ValueError as exc:
        raise SettingError(str(exc)) from None
    branch = env.get('RF_PUBLISH_BRANCH', '').strip() or rf_record.BRANCH
    if not rf_record.BRANCH_NAME.fullmatch(branch):
        raise SettingError('RF_PUBLISH_BRANCH is no name for a branch')
    ssh = {name: env.get(name, '').strip() for name in ('RF_PUBLISH_KEY_FILE', 'RF_PUBLISH_KNOWN_HOSTS')}
    for name in ('RF_PUBLISH_TOKEN_FILE', *ssh, 'RF_KEY_PASSPHRASE_FILE', 'RF_TSA_ROOTS'):
        path = env.get(name, '').strip()
        if path and not (os.path.isfile(path) and os.access(path, os.R_OK)):
            raise SettingError(f'{name}: {path} is not a file that this user can read')
    if ssh['RF_PUBLISH_KEY_FILE'] and not ssh['RF_PUBLISH_KNOWN_HOSTS']:
        raise SettingError('RF_PUBLISH_KNOWN_HOSTS is not set: without the public keys of the server, the record could '
                           'go to anybody who answers in its place')
    backup_to = () if env['RF_BACKUP_TO'].strip() == 'none' else _places(env, 'RF_BACKUP_TO')
    if backup_to and not (env.get('RF_KEY_PASSPHRASE_FILE') or env.get('RF_KEY_PASSPHRASE')):
        raise SettingError('RF_KEY_PASSPHRASE_FILE is not set: it seals the signing keys and the backups')
    first = env.get('RF_BACKUP_FIRST', '').strip() or '12'
    if not re.fullmatch(r'off|always|0|[1-9][0-9]{0,3}', first):
        raise SettingError('RF_BACKUP_FIRST must be a number of hours, always or off')
    for name in ('RF_BACKUP_KEEP', 'RF_BACKUP_MONTHS'):
        if not re.fullmatch(r'|[0-9]{1,4}', env.get(name, '').strip()):
            raise SettingError(f'{name} must be a number')
    tsa_urls = tuple(env.get('RF_TSA_URLS', tool('rf_timestamp_anchor').DEFAULT_TSA_URLS).split())
    if tsa_urls:
        try:
            tool('rf_timestamp_anchor').tsa_hosts(tsa_urls)
        except ValueError as exc:
            raise SettingError(f'RF_TSA_URLS: {exc}') from None
    log = env.get('RF_LOG', '').strip().lower() or 'text'
    if log not in LOG_FORMS:
        raise SettingError(f'RF_LOG must be {" or ".join(LOG_FORMS)}')
    data = Path(env.get('RF_DATA_DIR') or '/data').absolute()
    return Settings(
        data=data, temp=Path(env.get('RF_BACKUP_TMP') or data / 'tmp').absolute(),
        publish_to='' if publish_to == 'none' else publish_to, branch=branch, token_file=token_file,
        key_file=ssh['RF_PUBLISH_KEY_FILE'], known_hosts=ssh['RF_PUBLISH_KNOWN_HOSTS'],
        copies=_places(env, 'RF_PUBLISH_COPIES'), backup_to=backup_to, backup_first=first,
        anchor_seconds=_seconds(env, 'RF_ANCHOR_EVERY', '24h'), drill_seconds=_seconds(env, 'RF_DRILL_EVERY', '30d'),
        tsa_urls=tsa_urls, tsa_roots=env.get('RF_TSA_ROOTS', '').strip() or None, log=log)


_TOOLS: dict[str, Any] = {}


def tool(name: str) -> Any:
    """A program in tools/ as a module. By its path: some have the name of a module in core/."""
    if name not in _TOOLS:
        spec = importlib.util.spec_from_file_location(f'rf_tool_{name}', ROOT / 'tools' / f'{name}.py')
        if spec is None or spec.loader is None:
            raise RuntimeError(f'tools/{name}.py is not a Python module')
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        _TOOLS[name] = module
    return _TOOLS[name]


# --- time and the state ---

def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _text(at: dt.datetime) -> str:
    return at.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _time(text: Any) -> dt.datetime:
    """The time that a text names; long ago if it names none."""
    with contextlib.suppress(ValueError, TypeError, AttributeError):
        at = dt.datetime.fromisoformat(text.replace('Z', '+00:00'))
        if at.tzinfo is not None:
            return at
    return dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


def _age(text: Any) -> float:
    return (_now() - _time(text)).total_seconds()


def read_state(data: Path) -> dict[str, Any]:
    """What the operator wrote down of its last round: {} if there was none."""
    from rf_telemetry import operator_state
    return operator_state(data)


def _record(settings: Settings, repo: Path) -> Any:
    import rf_record
    return rf_record.Record(repo, settings.publish_to, settings.branch, settings.token_file, settings.key_file,
                            settings.known_hosts)


# --- a round ---

class Round:
    def __init__(self, settings: Settings, now: bool = False) -> None:
        self.settings, self.state = settings, read_state(settings.data)
        self.state.update(schema=SCHEMA, version=_version())
        self.found: dict[str, str] = {}  # what is wrong, by what it concerns
        self.last = ''                   # what a step complained about last
        self.sign_now = now
        self.online = True
        self.record = _record(settings, settings.folder / 'record.git')

    # --- what the steps say ---

    def tell(self, kind: str, label: str, text: str) -> None:
        level = {'ok': logging.INFO, 'note': logging.INFO, 'warn': logging.WARNING}.get(kind, logging.ERROR)
        LOG.log(level, '%s: %s', label, text, extra={'fields': {'step': label, 'outcome': kind}})
        if level > logging.INFO:
            self.last = text

    def problem(self, what: str, text: str) -> None:
        self.found[what] = text
        self.tell('bad', what, text)

    def save(self, done: bool = False) -> None:
        if done:
            before = self.state.get('problems', {})
            self.state['problems'] = {what: {'since': before.get(what, {}).get('since', _text(_now())), 'text': text}
                                      for what, text in self.found.items()}
        rf_durable.write_file(self.settings.folder / 'state.json', json.dumps(self.state, indent=2, sort_keys=True).encode() + b'\n')

    # --- what there is to do ---

    def newest(self) -> dict[str, Any]:
        """The newest anchor, {} before the first."""
        import rf_anchorlog
        import rf_core
        log = rf_anchorlog.shown(rf_core.ANCHOR_PATH)
        return dict(log[-1], seq=len(log)) if len(log) else {}

    def _entries(self) -> tuple[int, bool]:
        """How many entries there are, and whether some since the newest anchor are not our own."""
        import rf_core
        count = self.newest().get('ledger_count', 0)
        with contextlib.closing(rf_core._connect()) as conn:
            entries = conn.execute('SELECT id FROM ledger_entries ORDER BY id DESC LIMIT 1').fetchone()
            new = conn.execute('SELECT 1 FROM ledger_entries WHERE id > ? AND entry_type NOT IN '  # nosec B608
                               f'({",".join("?" * len(OWN_ENTRIES))}) LIMIT 1', (count, *OWN_ENTRIES)).fetchone()
        return entries[0] if entries else 0, new is not None

    def anchor_due_in(self) -> float:
        """Seconds until the next anchor is due, by what the ledger holds now."""
        newest = self.newest()
        if not newest or self.sign_now:
            return 0
        every = self.settings.anchor_seconds
        return (every if self._entries()[1] else max(every, DAY)) - _age(newest['created_at'])

    def _late_backups(self) -> list[str]:
        """The targets without the newest anchor; when the record does not wait for them, once a day."""
        newest, held = self.newest().get('seq', 0), self.state.get('backed_up', {})
        return [target for target in self.settings.backup_to
                if held.get(target, {}).get('anchor', 0) < newest
                and (self.settings.backup_first != 'off' or _age(held.get(target, {}).get('at')) >= DAY)]

    def drill_due(self) -> bool:
        last, held = self.state.get('drilled', {}), self.state.get('backed_up', {})
        return any(target in held for target in self.settings.backup_to) and _age(last.get('at')) >= (
            self.settings.drill_seconds if last.get('ok') else DAY)

    def reasons(self) -> list[str]:
        """Why a round is needed now."""
        newest = self.newest().get('seq', 0)
        done = self.state.get('published', {}).get('anchor', 0) if self.settings.publish_to else self.state.get('recorded', 0)
        retry = bool(self.state.get('problems')) and _age(self.state.get('retry_at')) >= 0
        waiting = bool(self.state.get('problems')) and not retry
        found = {'an anchor is due': self.anchor_due_in() <= 0,
                 'something went wrong before': retry,
                 'an anchor is not published': not waiting and newest > done,
                 'an anchor is in no backup': not waiting and bool(self._late_backups()),
                 'a drill is due': not waiting and self.drill_due()}
        return [reason for reason, holds in found.items() if holds]

    # --- the steps ---

    def erase(self) -> None:
        import rf_core
        import rf_private
        with contextlib.closing(rf_core._connect()) as conn:
            if not rf_private.count(conn)[1]:
                return
        more = True
        while more:
            with rf_core.write_transaction() as conn:
                erased = rf_private.erase(conn, ACTOR, due=True)
            more = erased['more']
            self.tell('ok', 'erased', f'{len(erased["erased"])} private part(s) whose time had come')
        with contextlib.closing(rf_core._connect()) as conn:
            if not rf_core.empty_log(conn):
                self.problem('erase', 'erased private parts may still be in ledger.db-wal: somebody reads the ledger '
                             'all the time')

    def agree(self) -> None:
        """Take over what is published, or raise Refused if this node is not the one that goes on from it."""
        import rf_record
        try:
            if self.record.fetch():
                self.problem('publish', f'the branch {self.settings.branch} was deleted at the place where the record '
                             'is published; it is published again')
        except rf_record.Unpublished as exc:
            self.online = False
            self.problem('publish', f'the repository cannot be reached: {exc}')
        pins = self.settings.pins
        rf_durable.finish_append(pins)
        ours = pins.read_bytes() if pins.exists() else b''
        ours = ours[:ours.rfind(b'\n') + 1]
        theirs = self.record.published_pins()
        if not theirs.startswith(ours) and not ours.startswith(theirs):
            raise Refused('the published pins and the pins of this node are two histories: another node with the same '
                          'keys has published, or somebody changed the pins. Nothing is signed until this is settled')
        rf_durable.write_file(pins, max(ours, theirs, key=len))
        last = max((pin['seq'] for pin in tool('rf_pin_anchor').read_pins(pins)), default=0)
        newest = self.newest().get('seq', 0)
        if last > newest:
            raise Refused(f'the published record goes on to anchor #{last}, and this node ends at #{newest}: it was '
                          'restored from an older backup, or another node goes on with the same keys. Restore the newest '
                          'backup; for a new record, name another branch (RF_PUBLISH_BRANCH)')

    def anchor(self) -> None:
        import rf_core
        repaired = rf_core.repair_anchor_log()
        if repaired['status'] == 'finished':
            self.tell('warn', 'anchor', 'an anchor that a crash or a power loss interrupted is finished')
        if repaired['status'] == 'repaired':
            self.tell('warn', 'anchor', f'the anchor log was cut short by a crash and is repaired ({repaired["action"]}); '
                      f'ledger entry {repaired["ledger_entry"]} says so')
        pins = tool('rf_pin_anchor')
        due = self.anchor_due_in() <= 0
        pinned = max((pin['seq'] for pin in pins.read_pins(self.settings.pins)), default=0)
        if not due and self.newest().get('seq', 0) <= pinned:
            return
        try:
            result = pins.pin(self.settings.data, self.settings.pins, create_anchor=due)
        except (pins.PinError, ValueError) as exc:
            raise Refused(f'the record does not verify, so that nothing is signed or published: {exc}') from exc
        self.tell('ok', 'anchor', f'#{result["seq"]} over {self.newest()["ledger_count"]} entries, '
                  f'{"signed and " if due else ""}checked against every pin')
        self.state['verified_at'] = _text(_now())
        self.sign_now = False

    def sign_roots(self) -> None:
        import rf_core
        import rf_cose
        signed = rf_cose.sign_roots(rf_core)['signed']
        if signed:
            self.tell('ok', 'receipts', f'the ledger as of {len(signed)} anchor(s) is signed for COSE receipts')

    def back_up(self) -> None:
        import rf_backup
        settings, held = self.settings, self.state.setdefault('backed_up', {})
        late, away = [], {}
        for target in self._late_backups():
            try:
                rf_backup.listing(target)
                late.append(target)
            except (rf_backup.Unreachable, OSError) as exc:
                away[target] = str(exc)
        if late:
            self.last = ''
            outcome = rf_backup.backup(self._backups(), settings.pins, late, self.tell)
            for target in outcome.proven:
                held[target] = {'anchor': outcome.anchor, 'at': _text(_now())}
            self.save()
            away.update({target: self.last for target in late if target not in outcome.proven})
            if outcome.code == 4 and not away:
                away['the backup'] = self.last
        if away:
            self.problem('backup', '; '.join(f'{target}: {why}' for target, why in away.items()))

    def _backups(self) -> Any:
        import rf_backup
        env = os.environ
        return rf_backup.Settings(data=self.settings.data, keep=int(env.get('RF_BACKUP_KEEP') or 14),
                                  months=int(env.get('RF_BACKUP_MONTHS') or 12), version=_version(),
                                  temp=str(self.settings.temp))

    def may_publish(self) -> bool:
        """Whether a backup holds the newest anchor, or it has waited long enough for one. A node
        that is lost after it has published an anchor which no backup holds cannot go on."""
        first, newest = self.settings.backup_first, self.newest()
        if first == 'off' or not self.settings.backup_to or not newest:
            return True
        if any(held.get('anchor', 0) >= newest['seq'] for target, held in self.state.get('backed_up', {}).items()
               if target in self.settings.backup_to):
            return True
        waited = _age(newest['created_at'])
        if first == 'always' or waited < int(first) * HOUR:
            self.tell('warn', 'publish', f'anchor #{newest["seq"]} waits until a backup holds it')
            return False
        self.found['backup'] = f'anchor #{newest["seq"]} is published although no backup holds it: ' \
                               + self.found.get('backup', 'none was made')
        return True

    def publish(self, temp: Path) -> None:
        import rf_record
        pins, new = self.settings.pins, temp / 'new'
        if self.record.ready():
            self._collect(new, temp)
            newest = self.newest().get('seq', 0)
            if self.record.add(new, pins.read_bytes(), f'record: node anchor #{newest}\n'):
                self.tell('ok', 'record', f'{sum(1 for path in new.rglob("*") if path.is_file())} new file(s), '
                          f'to anchor #{newest}')
            self.state['recorded'] = newest
            if self.settings.publish_to and self.online:
                try:
                    commit = self.record.push()
                    self.state['published'] = {'anchor': newest, 'at': _text(_now()), 'commit': commit}
                    self.tell('ok', 'publish', f'anchor #{newest} is public ({self.settings.branch} {commit[:12]})')
                except rf_record.Unpublished as exc:
                    self.problem('publish', f'anchor #{newest} is not published yet: {exc}')
            self._copies(temp)

    def _collect(self, new: Path, temp: Path) -> None:
        """Proofs, time-stamps and cosignatures that are not in the record yet."""
        proofs = tool('rf_pin_proofs').export_pin_proofs(self.settings.data, self.settings.pins, new / 'proofs',
                                                         self.record.names('proofs'))
        if proofs['failed']:
            self.problem('proofs', '; '.join(f'{name}: {why}' for name, why in proofs['failed'][:3]))
        if self.settings.tsa_urls:
            self._time_stamps(new, temp)
        if (self.settings.data / 'witnesses.conf').exists() and _age(self.state.get('witnesses_asked')) >= WITNESS_SECONDS:
            self._witnesses(new)

    def _time_stamps(self, new: Path, temp: Path) -> None:
        stamps, have = tool('rf_timestamp_anchor'), self.record.names('timestamps')
        ask: Callable[..., dict[str, Any]] = lambda **more: stamps.timestamp_pins(  # noqa: E731
            self.settings.pins, new / 'timestamps', list(self.settings.tsa_urls), roots_path=self.settings.tsa_roots,
            evidence_dir=new / 'revocation', **more)
        # The newest anchor first: without an authority that answers, asking for all others takes long.
        result = ask(have=have, max_pins=1)
        if result['newest_ok']:
            evidence = self.record.names('revocation')
            recent = self._recent_without_evidence(have, evidence, temp / 'recent')
            here = {path.name for path in (new / 'timestamps').glob('*')}
            more = ask(have=have | here, published_dir=recent, have_evidence=evidence)
            result = {key: result[key] + more[key] if isinstance(more[key], list) else more[key] for key in more}
        for name, status, _ in result['evidence']:
            if status.startswith('revoked'):
                self.tell('warn', 'timestamps', f'{name}: {status}')
        if result['tokens']:
            self.tell('ok', 'timestamps', ', '.join(f'{name[:-4]} ({at})' for name, at in result['tokens'][:6]))
        if result['revoked'] or not result['newest_ok']:
            said = [*result['revoked'], *result['failures']]
            self.problem('timestamps', f'anchor #{result["newest"]} has no time-stamp yet: '
                         + '; '.join(f'{name}: {why}' for name, why in said[:2]))

    def _recent_without_evidence(self, have: set[str], evidence: set[str], folder: Path) -> Path:
        """Published tokens that may still get evidence on their authority's certificate."""
        names = tool('rf_timestamp_anchor').evidence_names
        recent = {f'{pin["seq"]:08d}' for pin in tool('rf_pin_anchor').read_pins(self.settings.pins)
                  if _age(pin.get('pinned_at')) <= 15 * DAY}
        self.record.write_out([f'timestamps/{name}' for name in sorted(have)
                               if name[:8] in recent and not evidence.intersection(names(name))], folder)
        return folder / 'timestamps'

    def _witnesses(self, new: Path) -> None:
        import rf_checkpoint
        try:
            result = rf_checkpoint.submit()
        except (ValueError, OSError) as exc:
            self.problem('witnesses', str(exc))
            return
        self.state['witnesses_asked'] = _text(_now())
        if result['quorum_met']:
            publishing, size, have = tool('rf_checkpoint'), result['size'], self.record.names('checkpoints')
            if f'{size:08d}.checkpoint' not in have:
                leaves = publishing.leaves_text(result['anchor_hashes'], publishing.published_size(have) + 1)
                publishing._publish_pair(new / 'checkpoints', size, leaves, result['checkpoint'])
            self.tell('ok', 'witnesses', f'{result["cosignatures"]} cosigned the log of {size} anchors')
        elif result['waiting']:
            self.tell('note', 'witnesses', 'they have not listed this log yet')
        else:
            self.problem('witnesses', f'{result["cosignatures"]} of {result["quorum"]} cosigned: ' + '; '.join(
                f'{item["name"]}: {item["error"]}' for item in result['witnesses'] if item['status'] != 'cosigned'))

    def _copies(self, temp: Path) -> None:
        import rf_backup
        import rf_record
        tip, copied = self.record.tip(), self.state.setdefault('copied', {})
        for target in self.settings.copies:
            if copied.get(target, {}).get('commit') == tip:
                continue
            try:
                count = self.record.copy_to(target, temp)
                copied[target] = {'commit': tip, 'at': _text(_now())}
                self.tell('ok', 'copies', f'{target}: {count} new file(s)')
            except (rf_backup.Unreachable, rf_record.Conflict, OSError) as exc:
                self.problem('copies', f'{target}: {exc}')

    def drill(self) -> None:
        import rf_backup
        self.last = ''
        code = rf_backup.drill(self._backups(), self.settings.pins, self.settings.backup_to, self.tell)
        self.state['drilled'] = {'at': _text(_now()), 'ok': code == 0}
        if code:
            self.problem('drill', self.last)

    # --- all of it ---

    @contextlib.contextmanager
    def _step(self, what: str) -> Iterator[None]:
        """A step that fails is a problem to try again, not the end of the round."""
        import rf_backup
        import rf_record
        try:
            yield
        except (rf_backup.BadBackup, rf_backup.Unreachable, rf_record.Unpublished, rf_record.Conflict) as exc:
            self.problem(what, str(exc))
        except (OSError, ValueError, RuntimeError) as exc:
            LOG.debug('%s', what, exc_info=True)
            self.problem(what, f'{type(exc).__name__}: {exc}')

    def run(self) -> int:
        try:
            self._look()
        except Exception as exc:  # so that status and the metrics say so, whatever it is
            LOG.exception('the round broke off', extra={'fields': {'step': 'round', 'outcome': 'bad'}})
            self.found['operator'] = f'the last round broke off: {type(exc).__name__}: {exc}'
            self.state.pop('working_since', None)
            self._plan()
            self.save(done=True)
        return self.code()

    def _look(self) -> None:
        import rf_core
        rf_core.init_db()
        with self._step('erase'):
            self.erase()
        reasons = self.reasons()
        if reasons or self.found:
            LOG.info('a round begins: %s', ', '.join(reasons) or 'erasing goes on', extra={'fields': {'step': 'round'}})
            self.state['working_since'] = _text(_now())
            self.save()
            self._work()
            self.state.pop('working_since', None)
            self._plan()
            self.save(done=True)
        entries, _ = self._entries()
        self.state.update(looked_at=_text(_now()), entries=entries, anchors=self.newest().get('seq', 0),
                          next_look=_text(_now() + dt.timedelta(seconds=self._next_look())))
        self.save()

    def _work(self) -> None:
        settings = self.settings
        with tempfile.TemporaryDirectory(prefix='round-', dir=settings.temp) as folder:
            temp = Path(folder)
            try:
                self.agree()
                self.anchor()
            except Refused as exc:
                self.problem('record', str(exc))
                return
            with self._step('receipts'):
                self.sign_roots()
            if settings.backup_first != 'off':
                with self._step('backup'):
                    self.back_up()
            if self.may_publish():
                with self._step('publish'):
                    self.publish(temp)
            if settings.backup_first == 'off':
                with self._step('backup'):
                    self.back_up()
            if self.drill_due():
                with self._step('drill'):
                    self.drill()

    def _plan(self) -> None:
        """When to try again: after 5 minutes, 10, 20, 40, then every hour."""
        if not self.found:
            self.state.update(failures=0, retry_at=None)
            return
        failures = min(int(self.state.get('failures', 0)) + 1, 10)
        self.state.update(failures=failures, retry_at=_text(_now() + dt.timedelta(
            seconds=min(HOUR, LOOK_SECONDS * 2 ** (failures - 1)))))

    def _next_look(self) -> float:
        return max(1.0, min(LOOK_SECONDS, self.anchor_due_in() if self.anchor_due_in() > 0 else LOOK_SECONDS))

    def code(self) -> int:
        problems = set(self.state.get('problems', {}))
        if problems - {'publish'}:
            return 4
        return 5 if problems else 0


def once(settings: Settings, sign_now: bool = False) -> int:
    """One look, and the round that it finds necessary."""
    import rf_backup
    import rf_filelock
    for folder in (settings.data, settings.folder, settings.temp):
        rf_durable.make_folder(folder, 0o700)
    tempfile.tempdir = str(settings.temp)  # all copies of the ledger stay beside it
    with rf_filelock.exclusive_file_lock(settings.folder / 'operator.lock'):
        # What was left by a round or a restore that was killed: copies of the ledger, perhaps of what
        # is erased today.
        for name in ('round-*', 'rf-pin-*', 'restore-*', 'prepare-*'):
            for left in settings.temp.glob(name):
                shutil.rmtree(left, ignore_errors=True)
        rf_backup._clear_what_was_left(settings.temp)
        return Round(settings, sign_now).run()


def _version() -> str:
    from rf_version import VERSION
    return VERSION


# --- the service ---

def _prepare(settings: Settings) -> None:
    """For this process and what it starts."""
    from rf_telemetry import set_up_logs
    os.umask(0o077)
    os.environ['LOGNAME'] = 'rightsframes-operator'  # who the ledger says has asked for an anchor
    os.environ['RF_SIGNING'] = 'on'  # should it have the settings of the server beside it
    os.environ.setdefault('RF_REQUIRE_SEALED_KEYS', '1')
    set_up_logs(settings.log)
    if settings.log == 'text':
        root = logging.getLogger()
        root.setLevel(logging.INFO)
        root.handlers[:] = [logging.StreamHandler(sys.stdout)]
        root.handlers[0].setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))


def _leave(_signal: int, _frame: Any) -> None:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)  # whoever asks again does not break off the tidying up
    raise SystemExit(143)  # and tidy up on the way out


def _child(settings: Settings) -> None:
    signal.signal(signal.SIGTERM, _leave)
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C reaches the service too, which then asks this one
    _prepare(settings)
    raise SystemExit(once(settings))


def _broke_off(settings: Settings, code: int | None) -> None:
    """Note that a round ended without saying how."""
    import rf_filelock
    why = f'signal {-code}' if code is not None and code < 0 else f'exit {code}'
    if code == -signal.SIGKILL:
        why += ', perhaps for want of memory'
    LOG.error('a round broke off: %s', why, extra={'fields': {'step': 'round', 'outcome': 'bad'}})
    rf_durable.make_folder(settings.folder, 0o700)
    with rf_filelock.exclusive_file_lock(settings.folder / 'operator.lock'):
        left = Round(settings)
        left.found = {what: item['text'] for what, item in left.state.get('problems', {}).items()}
        left.found['operator'] = f'the last round broke off ({why}); the log says more'
        left.state.pop('working_since', None)
        left._plan()
        left.save(done=True)


def run(settings: Settings) -> int:
    """Look again and again, each time in a process of its own: its memory is free afterwards, and
    what breaks it off does not end the service."""
    stop, context = threading.Event(), multiprocessing.get_context('spawn')
    rounds: list[Any] = []

    def leave(_signal: int, _frame: Any) -> None:
        stop.set()
        for child in rounds:
            child.terminate()

    signal.signal(signal.SIGTERM, leave)
    signal.signal(signal.SIGINT, leave)
    LOG.info('operating %s: an anchor every %s, published to %s, backups to %s', settings.data,
             _span(settings.anchor_seconds), settings.publish_to or 'nowhere', ' '.join(settings.backup_to) or 'nowhere',
             extra={'fields': {'step': 'start'}})
    while not stop.is_set():
        child = context.Process(target=_child, args=(settings,), name='round')
        child.start()
        rounds[:] = [child]
        if stop.is_set():  # asked to leave just before the line above
            child.terminate()
        child.join(ROUND_SECONDS)
        if child.is_alive():
            child.terminate()
            child.join(30)
            child.kill()
            child.join()
        if stop.is_set():
            break
        if child.exitcode not in (0, 4, 5):
            _broke_off(settings, child.exitcode)
        stop.wait(max(1.0, min(LOOK_SECONDS, -_age(read_state(settings.data).get('next_look')))))
    signal.signal(signal.SIGTERM, signal.SIG_IGN)  # asked again on its way out, it still ends well
    return 0


# --- by hand ---

def _span(seconds: float) -> str:
    for size, name in ((DAY, 'day'), (HOUR, 'hour'), (MINUTE, 'minute')):
        if seconds >= 2 * size or seconds == size:
            count = round(seconds / size)
            return f'{count} {name}' + ('' if count == 1 else 's')
    return f'{max(0, round(seconds))} seconds'


def _say(kind: str, label: str, text: str) -> None:
    print(f'{kind:<5}{label:<12}{text}', flush=True)


def status(settings: Settings, as_json: bool) -> int:
    state = read_state(settings.data)
    problems = {what: (item['since'], item['text']) for what, item in state.get('problems', {}).items()}
    if not state:
        problems['operator'] = (_text(_now()), 'it has not finished a round here yet')
    elif 'working_since' in state:
        if _age(state['working_since']) > ROUND_SECONDS + HOUR:
            problems['operator'] = (state['working_since'], 'a round began then and has not ended')
    elif _age(state.get('looked_at')) > 4 * LOOK_SECONDS:
        problems['operator'] = (state.get('looked_at', ''), 'it has not looked since: is it running?')
    if as_json:
        print(json.dumps({**state, 'problems': {what: {'since': since, 'text': text}
                                                for what, (since, text) in problems.items()}}, indent=2, sort_keys=True))
        return 4 if problems else 0
    if state:
        _say('ok', 'record', f'{state.get("entries", 0)} entries, {state.get("anchors", 0)} anchors; ' + (
            f'looked {_span(_age(state["looked_at"]))} ago' if state.get('looked_at') else 'this is its first round'))
        for label, item in (('published', state.get('published')), *(
                (f'backup {target}', held) for target, held in sorted(state.get('backed_up', {}).items()))):
            if item:
                _say('ok', label.partition(' ')[0], f'anchor #{item["anchor"]}, {_span(_age(item["at"]))} ago'
                     + (f', on {label.partition(" ")[2]}' if ' ' in label else ''))
        if state.get('drilled', {}).get('ok'):
            _say('ok', 'drill', f'restored for practice {_span(_age(state["drilled"]["at"]))} ago')
    for what, (since, text) in sorted(problems.items()):
        _say('bad', what, f'{text} (since {since})')
    return 4 if problems else 0


def drill(settings: Settings) -> int:
    import rf_backup
    for folder in (settings.folder, settings.temp):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        return rf_backup.drill(Round(settings)._backups(), settings.pins if settings.pins.exists() else None,
                               settings.backup_to, _say)
    except (rf_backup.BadBackup, rf_backup.Unreachable, OSError) as exc:
        _say('bad', 'drill', str(exc))
        return 4


def restore(settings: Settings, source: str) -> int:
    """Put the node back, proven against what is published."""
    import rf_backup
    import rf_record
    if not rf_backup._is_new(settings.data):
        _say('bad', 'restore', f'{settings.data} already holds a node: restore into an empty data directory')
        return 1
    settings.temp.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='restore-', dir=settings.temp) as folder:
        pins = None
        try:
            if settings.publish_to:
                record = _record(settings, Path(folder) / 'record.git')
                record.fetch(make=False)
                pins = Path(folder) / 'pins.jsonl'
                pins.write_bytes(record.published_pins())
                if not pins.stat().st_size:
                    _say('warn', 'restore', f'nothing is published there on the branch {settings.branch}, so that nothing '
                         'shows whether this is the newest backup')
        except (rf_record.Unpublished, rf_record.Conflict) as exc:
            _say('bad', 'restore', f'what is published cannot be read, and shows whether a backup is the newest: {exc}')
            return 4
        try:
            code = rf_backup.restore(Round(settings)._backups(), source, pins, _say, str(Path(folder) / 'node'))
        except (rf_backup.BadBackup, rf_backup.Unreachable, OSError) as exc:
            _say('bad', 'restore', str(exc))
            return 4
        if (Path(folder) / 'node' / 'home').is_dir():
            _say('note', 'restore', 'the backup also holds files that a phone keeps for itself; they stay in it')
    return code


def _separate(data: Path) -> None:
    """Put ledger.db into a folder of its own, a link in its place, and see that its tables are there.

    The server beside this program writes nothing else, so that it can get the rest of the data
    directory read-only (deploy/). Whoever breaks into it can then not touch the anchors, the keys,
    the pins or the published record, and the operator signs nothing that contradicts them."""
    import rf_auth
    import rf_core
    here, folder = data / 'ledger.db', data / rf_core.LEDGER_FOLDER
    rf_durable.make_folder(folder, 0o700)
    if not here.is_symlink():
        if here.exists():
            if (folder / here.name).exists():
                raise FileExistsError(f'{here} and {folder / here.name} are two ledgers: which one is it?')
            with contextlib.closing(rf_core._connect()) as conn:
                rf_core.empty_log(conn)
            if here.with_name(here.name + '-wal').exists():  # SQLite removes it with the last connection
                raise RuntimeError(f'another program uses {here}: end it first')
            os.replace(here, folder / here.name)
            rf_durable.sync_folder(folder)
        here.symlink_to(os.path.join(folder.name, here.name))
        rf_durable.sync_folder(data)
    rf_core.init_db()
    rf_auth.prepare()


def prepare(settings: Settings, source: str) -> int:
    """See to it that the server beside this one does not begin a new ledger where one was lost, and
    has to write nothing but the ledger."""
    code = _node_or_new(settings, source)
    if code == 0:
        try:
            _separate(settings.data)
        except (OSError, RuntimeError, sqlite3.Error) as exc:
            _say('bad', 'prepare', str(exc))
            return 1
    return code


def _node_or_new(settings: Settings, source: str) -> int:
    import rf_backup
    import rf_record
    if not rf_backup._is_new(settings.data):
        _say('ok', 'prepare', f'{settings.data} holds a node')
        return 0
    if source:
        return restore(settings, source)
    if settings.publish_to and not rf_record.is_new_folder(settings.publish_to):
        settings.temp.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(prefix='prepare-', dir=settings.temp) as folder:
                record = _record(settings, Path(folder) / 'record.git')
                record.fetch(make=False)
                published = record.published_pins().count(b'\n')
        except (rf_record.Unpublished, rf_record.Conflict) as exc:
            _say('bad', 'prepare', f'{settings.data} is empty, and whether a node was here before cannot be seen: {exc}')
            return 4
        if published:
            _say('bad', 'prepare', f'{settings.data} is empty, but {published} anchor(s) of a node are published in '
                 f'{settings.publish_to}: set RF_RESTORE_FROM to where its backups are, or let a new node publish elsewhere')
            return 4
    _say('ok', 'prepare', f'{settings.data} is empty: a new node may begin')
    return 0


def main(argv: list[str]) -> int:
    command, *rest = argv or ['run']
    if command not in ('run', 'once', 'anchor', 'status', 'drill', 'restore', 'prepare') \
            or len(rest) != (command == 'restore') and not (command == 'status' and rest == ['--json']):
        print((__doc__ or '').split('\n\n')[1], file=sys.stderr)
        return 2
    try:
        settings = settings_from(os.environ)
    except SettingError as exc:
        print(f'core.operate: {exc}', file=sys.stderr)
        return 2
    os.environ['RF_DATA_DIR'] = str(settings.data)
    if command == 'status':
        return status(settings, bool(rest))
    _prepare(settings)
    if command == 'run':
        return run(settings)
    signal.signal(signal.SIGTERM, _leave)
    if command in ('once', 'anchor'):
        code, state = once(settings, command == 'anchor'), read_state(settings.data)
        if code and _age(state.get('retry_at')) < 0:
            LOG.warning('not in order: %s. The next try is due at %s; the command anchor tries at once',
                        ', '.join(sorted(state['problems'])), state['retry_at'], extra={'fields': {'step': 'retry'}})
        return code
    if command == 'prepare':
        return prepare(settings, os.environ.get('RF_RESTORE_FROM', '').strip())
    return drill(settings) if command == 'drill' else restore(settings, rest[0])


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
