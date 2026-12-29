"""termux/rf-all.sh, everything RightsFrames on the phone updated and checked by one command.

What rf-all decides itself is tested with stand-ins for rf.sh, Termux's package tools, pip and
gh that note each call, so a refusal is known to have changed nothing. The last tests run it
over the project's real tools, on test_rf_cli's phone.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from conftest import node_free_path  # noqa: E402
from test_rf_cli import Node  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'termux' / 'rf-all.sh'
BASH = shutil.which('bash')
pytestmark = pytest.mark.skipif(
    sys.platform not in ('linux', 'android') or BASH is None or shutil.which('git') is None
    or shutil.which('flock') is None,
    reason='rf-all targets Termux (Linux or Android, with bash, git and flock)')

WHEEL = ('https://github.com/cloydRightsFrames/rightsframes-verify/releases/download/v0.2.0/'
         'rightsframes_verify-0.2.0-py3-none-any.whl')
VERIFIER = {'rf_verify.py': 'print("verify")\n', 'rf_witness.py': 'print("witness")\n'}
PLAN = '''NOTE: This is only a simulation!
Inst openssl [1:4.1.0] (1:4.1.1 Termux-main:stable [aarch64])
Inst python [3.14.10] (3.14.11 Termux-main:stable [aarch64]) []
Inst postgresql [18.5] (18.7-1 Termux-main:stable [aarch64])
Conf openssl (1:4.1.1 Termux-main:stable [aarch64])
'''
UP = '''── rf up ── 2026-12-29 06:00:00 UTC · rf 1.0.0
  ○ sync       skipped (--no-sync)
  ○ heal       not requested (--heal repairs and supervises the service stack)
  ○ anchor     not due: anchor #42 published 2h ago (--anchor forces one)
▸ 3 attest check the node and the ledger against its pins (read-only)
  ● attest     14 pass · 0 warn · 0 fail · 0 skip
▸ 4 check the published record, as anyone outside checks it
  ● check      VERIFIED: 41 consecutive append-only proofs verify
── rf up: ok in 9s ──
'''
ADVICE = UP.replace('  ● attest     14 pass · 0 warn', '''    ▲ termux.sshd          password logins allowed
    ▲ termux.packages      3 package(s) have updates pending; run: pkg upgrade
  ▲ attest     12 pass · 2 warn''').replace('rf up: ok', 'rf up: attention')


class Phone:
    """A phone whose tools are stand-ins. Each notes its call in `calls` and then runs what the
    test put under its name in `answers`, if anything."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.home, self.bin, self.answers = tmp / 'home', tmp / 'prefix' / 'bin', tmp / 'answers'
        self.calls_file = tmp / 'calls'
        self.repo = self.home / 'RightsFrames-Termux'
        self.state = self.home / '.rightsframes'
        for path in (self.bin, self.answers, self.repo / 'termux', self.repo / 'core', self.state / 'backup'):
            path.mkdir(parents=True)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(('GIT_', 'RF_', 'GH_', 'PYTHON'))}
        self.env.update(
            HOME=str(self.home), PREFIX=str(tmp / 'prefix'), PATH=node_free_path(os.environ['PATH']),
            TMPDIR=str(tmp), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
            GIT_AUTHOR_NAME='node', GIT_AUTHOR_EMAIL='node@example.invalid',
            GIT_COMMITTER_NAME='node', GIT_COMMITTER_EMAIL='node@example.invalid',
            PYTHON=str(self.bin / 'rf-python'), CALLS=str(self.calls_file), ANSWERS=str(self.answers),
            REAL_PYTHON=sys.executable, PYTHONPATH=str(tmp / 'site-packages'))
        self.script = self.repo / 'termux' / 'rf-all.sh'
        shutil.copy2(SCRIPT, self.script)
        (self.repo / 'core' / 'requirements.txt').write_text('fastapi==1\n')
        (self.state / 'backup' / 'targets').write_text('gdrive:RightsFrames\n')
        self.stub(self.repo / 'termux' / 'rf.sh', 'answer "rf $*" "rf-$1${2:+-${2#--}}"')
        self.stub(self.bin / 'dpkg', 'answer "dpkg $*" dpkg')
        self.stub(self.bin / 'apt-get', '''kind=
case " $* " in *' -s '*) kind=-s ;; *' --print-uris '*) kind=-uris ;; esac
answer "apt-get $*" "apt-${!#}$kind"''')
        self.stub(self.bin / 'apt-mark', 'grep -xF "$2" "$ANSWERS/auto" 2>/dev/null')
        self.stub(self.bin / 'apt-cache', '''case $1 in
  show) for name in "${@:3}"; do cat "$ANSWERS/about-$name" 2>/dev/null; done ;;
  -i) for name in "${@:4}"; do printf '%s\\nReverse Depends:\\n' "$name"; cat "$ANSWERS/users-$name" 2>/dev/null; done
    [[ ! -f $ANSWERS/no-users ]] ;;
esac''')
        self.stub(self.bin / 'rf-python',
                  '[[ "$1 $2" != "-m pip" ]] || { answer "pip ${*:3}" pip; exit; }\n'
                  'exec "$REAL_PYTHON" -S "$@"')  # -S: not what this machine itself has from pip
        self.stub(self.bin / 'gh', 'answer "gh $*" "gh-$([[ $1 == auth ]] && echo auth || basename "${2%/pulls*}")"')
        self.stub(self.bin / 'termux-wake-lock', 'answer termux-wake-lock wake')
        self.answer('apt-dist-upgrade-s', f"cat <<'PLAN'\n{PLAN}PLAN\n")
        self.answer('rf-up-no-sync', f"cat <<'UP'\n{UP}UP\n")
        self.verifier(VERIFIER)
        self.site('LIVE: rightsframes.online shows the front page in this folder', 0)
        self.git('init', '-q', '-b', 'main')
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'code')
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')
        self.head = self.git('rev-parse', '--short', 'HEAD')

    def git(self, *args: str) -> str:
        return subprocess.run(['git', *args], cwd=self.repo, env=self.env, check=True,
                              text=True, capture_output=True).stdout.strip()

    def stub(self, path: Path, body: str) -> None:
        path.write_text(f'''#!{BASH}
answer() {{
  echo "$1" >>"$CALLS"
  [[ ! -f $ANSWERS/$2 ]] || . "$ANSWERS/$2"
}}
{body}
''')
        path.chmod(0o755)

    def answer(self, name: str, body: str) -> None:
        (self.answers / name).write_text(body)

    def verifier(self, files: dict[str, str], version: str = '0.2.0') -> None:
        """What pip has as rightsframes-verify, beside a checkout whose verifier/ is a copy of 0.2.0."""
        (self.repo / 'verifier').mkdir(exist_ok=True)
        (self.repo / 'verifier' / 'UPSTREAM.json').write_text(json.dumps({
            'repository': WHEEL.split('/releases')[0], 'package': 'rightsframes-verify', 'version': '0.2.0',
            'path': 'rightsframes_verify/',
            'sha256': {n: hashlib.sha256(t.encode()).hexdigest() for n, t in VERIFIER.items()}}))
        site = self.tmp / 'site-packages'
        shutil.rmtree(site, ignore_errors=True)
        for name, text in {**{f'rightsframes_verify/{n}': t for n, t in files.items()},
                           f'rightsframes_verify-{version}.dist-info/METADATA':
                           f'Metadata-Version: 2.1\nName: rightsframes-verify\nVersion: {version}\n'}.items():
            (site / name).parent.mkdir(parents=True, exist_ok=True)
            (site / name).write_text(text)

    def site(self, says: str, code: int) -> None:
        (self.repo / 'site').mkdir(exist_ok=True)
        (self.repo / 'site' / 'check.py').write_text(f'print({says!r})\nraise SystemExit({code})\n')

    def run(self, *args: str, script: Path | None = None, **env: str) -> subprocess.CompletedProcess:
        self.calls_file.write_text('')
        proc = subprocess.run([BASH, str(script or self.script), *args], cwd=self.tmp, env={**self.env, **env},
                              text=True, capture_output=True, timeout=120)
        proc.out = proc.stdout + proc.stderr
        return proc

    def calls(self) -> list[str]:
        return self.calls_file.read_text().splitlines()

    def upgraded(self) -> bool:
        """Whether Termux's packages were changed, and not just looked at."""
        return bool(self.upgrades())

    def upgrades(self) -> list[str]:
        """The calls that change Termux's packages, or fail to."""
        return [c for c in self.calls() if re.fullmatch(r'apt-get .*dist-upgrade', c)
                and ' -s ' not in c and ' --print-uris ' not in c]


@pytest.fixture
def phone(tmp_path):
    return Phone(tmp_path)


def screen(proc: subprocess.CompletedProcess) -> dict[str, str]:
    """Each step's name and the rest of its line, with the lines under it."""
    found: dict[str, str] = {}
    name = ''
    for line in proc.stdout.splitlines():
        if (m := re.match(r'  \S \d (\w+) +(OK|NO|--) *(.*)$', line)):
            name = m[1]
            found[name] = f'{m[2]} {m[3]}'.strip()
        elif not line:
            name = ''
        elif name:
            found[name] += '\n' + line.strip()
    return found


def test_all_of_it_in_order(phone):
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert proc.stderr == ''
    head, *lines = proc.stdout.splitlines()
    assert re.fullmatch(r'── RightsFrames, all of it ── \d{4}-\d\d-\d\d \d\d:\d\d UTC', head)
    assert lines == [
        '  ● 1 backup    OK  the last one is recent',
        '  ● 2 packages  OK  3 updated',
        f'  ● 3 code      OK  up to date ({phone.head})',
        '  ● 4 verifier  OK  up to date (0.2.0)',
        '  ● 5 node      OK  anchor #42 published 2h ago',
        '  ● 6 health    OK  ',
        '  ● 7 website   OK  shows the newest page',
        '  ● 8 GitHub    OK  no pull request is open',
        '',
        'ALL DONE']
    calls = [re.sub(r' (-y|-o \S+|-oDpkg\S+|--force-conf\w+)(?= )', '', c) for c in phone.calls()]
    assert calls == [
        'termux-wake-lock', 'rf backup status', 'rf backup catch-up', 'rf backup drill --monthly',
        'dpkg --configure -a', 'apt-get update', 'apt-get -s dist-upgrade', 'apt-get dist-upgrade', 'apt-get clean',
        'gh --version',  # does it still start? (the others asked are this machine's own)
        'rf sync',
        'pip install --quiet --disable-pip-version-check --require-hashes -r core/requirements.txt',
        'rf install', 'rf up --no-sync --full --quiet',
        'rf verify', 'rf doctor --strict', 'rf backup catch-up', 'rf backup status', 'rf oversight verify',
        'gh auth token',
        *(c for c in calls if c.startswith('gh api repos/cloydRightsFrames/RightsFrames-Termux/pulls?state=open')),
        *(c for c in calls if c.startswith('gh api repos/cloydRightsFrames/rightsframes-verify/pulls?state=open'))]
    assert len([c for c in calls if c.startswith('gh api')]) == 2
    # Nothing asks a question, and a settings file the user edited stays.
    upgrade = next(c for c in phone.calls() if c.endswith(' dist-upgrade') and ' -s ' not in c)
    assert '-y ' in upgrade and '-oDpkg::Options::=--force-confdef -oDpkg::Options::=--force-confold' in upgrade
    log = (phone.state / 'rf' / 'rf-all.log').read_text()
    assert PLAN in log and UP in log
    assert sorted(p.name for p in (phone.state / 'rf').iterdir()) == ['rf-all.lock', 'rf-all.log']


@pytest.mark.parametrize('line, why', [
    ('Remv nginx [1.31.0]', 'nginx would be removed'),
    ('Inst python [3.14.10] (3.15.0 Termux-main:stable [aarch64])',
     'python would move from 3.14 to 3.15, and the Python packages here would stay behind'),
    ('Inst postgresql [17.6-1] (18.7-1 Termux-main:stable [aarch64])',
     'postgresql would move from 17 to 18, and it cannot read the database here'),
])
def test_an_upgrade_that_would_break_the_phone_changes_nothing(phone, line, why):
    phone.answer('apt-dist-upgrade-s', f"echo '{line}'\necho 'Inst git [2.97.0] (2.98.0 Termux-main:stable [aarch64])'")
    proc = phone.run()
    assert proc.returncode == 4, proc.out
    assert screen(proc)['packages'] == f'NO {why}: nothing was updated'
    assert not phone.upgraded()
    # The other steps are done all the same.
    assert 'rf sync' in phone.calls() and 'rf up --no-sync --full --quiet' in phone.calls()
    assert [s[:2] for s in screen(proc).values()] == ['OK', 'NO', 'OK', 'OK', 'OK', 'OK', 'OK', 'OK']
    assert proc.stdout.endswith('NOT ALL DONE: look at each NO above (the whole output: ~/.rightsframes/rf/rf-all.log)\n')


def test_a_package_may_go_that_only_came_along_or_has_a_successor(phone):
    phone.answer('auto', 'libicu77\n')
    phone.answer('apt-dist-upgrade-s', "echo 'Remv libicu77 [77.1]'\necho 'Inst libicu78 (78.2 Termux-main:stable [aarch64])'\n"
                                       "echo 'Inst python (3.15.0 Termux-main:stable [aarch64])'")
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['packages'] == 'OK 2 updated' and phone.upgraded()
    # One the user installed, whose files another package brings from now on.
    phone.answer('apt-dist-upgrade-s', "echo 'Remv openssl-tool [1.1]'\necho 'Inst openssl [1:3.6.5] (1:4.1.1 Termux-main:stable [aarch64])'")
    phone.answer('about-openssl', 'Package: openssl\nBreaks: openssl-dev\nReplaces: libssl, openssl-tool (<< 4.0), openssl-dev\n')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['packages'] == 'OK 1 updated' and phone.upgraded()
    phone.answer('about-openssl', 'Package: openssl\nReplaces: openssl-tools\nBreaks: openssl-tool\n')
    assert screen(phone.run())['packages'] == 'NO openssl-tool would be removed: nothing was updated'


def test_an_update_that_broke_off_is_finished(phone):
    phone.answer('dpkg', 'echo "dpkg: error processing package git (--configure):" >&2; exit 1')
    phone.answer('apt-dist-upgrade-s', 'echo "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['packages'] == 'OK all up to date' and phone.upgraded()  # by apt, which repairs more
    assert all('-o APT::Get::Fix-Broken=true ' in c for c in phone.calls() if c.endswith(('-upgrade', ' update')))
    phone.answer('apt-dist-upgrade', 'echo "E: Sub-process dpkg returned an error code (1)"; exit 100')
    assert screen(phone.run())['packages'] == ('NO\ndpkg: error processing package git (--configure):\n'
                                               'E: Sub-process dpkg returned an error code (1)')


@pytest.mark.parametrize('percent, plugged, goes_on', [
    (29, 'UNPLUGGED', False), (30, 'UNPLUGGED', True), (5, 'PLUGGED_AC', True)])
def test_a_low_battery_waits_for_the_charger(phone, percent, plugged, goes_on):
    phone.stub(phone.bin / 'termux-battery-status',
               f'echo \'{{\n  "health": "GOOD",\n  "percentage": {percent},\n  "plugged": "{plugged}"\n}}\'')
    proc = phone.run()
    assert phone.upgraded() is goes_on and proc.returncode == (0 if goes_on else 4), proc.out
    if not goes_on:
        assert screen(proc)['packages'] == ('NO battery at 29% and no charger: '
                                            'plug the phone in, then run rf-all again')


def test_programs_that_no_longer_start_are_named(phone):
    for name in ('rclone', 'cloudflared'):
        phone.stub(phone.bin / name, f'echo \'CANNOT LINK EXECUTABLE "{name}": library "libx.so.4" not found\' >&2; exit 1')
    phone.stub(phone.bin / 'nginx', 'echo "nginx: invalid option: \\"$1\\"" >&2; exit 1')  # it starts
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['packages'] == 'NO 3 updated, but these no longer start: rclone cloudflared'


def test_nothing_waiting_and_an_apt_that_fails(phone):
    phone.answer('apt-dist-upgrade-s', 'echo "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."')
    proc = phone.run()
    assert screen(proc)['packages'] == 'OK all up to date' and not phone.upgraded()
    phone.answer('apt-update', 'echo "Get:1 one"; echo "E: Failed to fetch https://packages.example/ Timeout"; exit 100')
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['packages'] == 'NO\nE: Failed to fetch https://packages.example/ Timeout'
    # Without a network apt keeps its old lists and ends well: nothing new is known.
    phone.answer('apt-update', 'echo "W: Failed to fetch https://packages.example/ Could not resolve"')
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['packages'] == 'NO\nW: Failed to fetch https://packages.example/ Could not resolve'
    # Where only one of several repositories did not answer, the others' updates still come.
    phone.answer('apt-dist-upgrade-s', f"cat <<'PLAN'\n{PLAN}PLAN\n")
    more = '\n▲ not every package list could be fetched, so there may be more (the next run looks again)'
    assert screen(phone.run())['packages'] == 'OK 3 updated' + more
    phone.answer('apt-update', 'echo "E: The repository \'https://tur.example\' no longer has a Release file."; exit 100')
    proc = phone.run()
    assert proc.returncode == 0 and screen(proc)['packages'] == 'OK 3 updated' + more
    # The list's failure is not one of the update: that one is not tried a second time.
    phone.answer('apt-update', 'echo "E: Failed to fetch https://tur.example/Release  404  Not Found"; exit 100')
    phone.answer('apt-dist-upgrade', """echo 'dpkg: error processing archive /data/nano_8.7_aarch64.deb (--unpack):'
echo " trying to overwrite '/data/usr/bin/pico', which is also in package pico 1.0"
echo 'E: Sub-process /data/usr/bin/dpkg returned an error code (1)'; exit 100""")
    proc = phone.run()
    assert proc.returncode == 4 and len(phone.upgrades()) == 1
    assert screen(proc)['packages'].splitlines()[2:] == [
        'dpkg: error processing archive /data/nano_8.7_aarch64.deb (--unpack):',
        "trying to overwrite '/data/usr/bin/pico', which is also in package pico 1.0",
        'E: Sub-process /data/usr/bin/dpkg returned an error code (1)']


HYDRA = 'Inst thc-hydra [9.6-1] (9.7-1 Termux-user-repository tur-packages:tur-packages [aarch64])\n'


def no_download(phone: Phone, files: list[str], second: str, first: str = PLAN + HYDRA) -> None:
    """apt cannot download these files, so it updates nothing. SECOND is its plan without them."""
    uris = ''.join(f"'https://tur.example/pool/{f}' {f} 427448 SHA256:050dcdc0\n" for f in files)
    phone.answer('apt-dist-upgrade-uris', f"cat <<'URIS'\nReading package lists...\n{uris}URIS\n")
    phone.answer('apt-dist-upgrade-s', f"""if [[ $1 == *Preferences=* ]]; then
  cat "$(sed 's/.*Preferences=\\([^ ]*\\).*/\\1/' <<<"$1")" >"$ANSWERS/pins"
  cat <<'PLAN'
{second}PLAN
else
  cat <<'PLAN'
{first}PLAN
fi""")
    phone.answer('apt-dist-upgrade', """[[ $1 != *Preferences=* ]] || exit 0
echo 'E: Failed to fetch https://tur.example/thc-hydra_9.7-1_aarch64.deb  404  Not Found [IP: 192.0.2.3 443]'
echo 'E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?'; exit 100""")


def test_a_package_that_cannot_be_downloaded_does_not_hold_up_the_others(phone):
    no_download(phone, ['thc-hydra_9.7-1_aarch64.deb'], PLAN)
    (phone.bin.parent / 'etc' / 'apt').mkdir(parents=True)
    (phone.bin.parent / 'etc' / 'apt' / 'preferences').write_text('Package: nano\nPin: version 8*\nPin-Priority: 900')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['packages'] == ('OK 3 updated\n▲ not updated, as the download failed: thc-hydra '
                                        '(the next run tries again)')
    assert [' -o Dir::Etc::Preferences=' in c for c in phone.upgrades()] == [False, True]
    # For this run only, and beside what the user set.
    assert (phone.answers / 'pins').read_text().split('\n\n') == [
        'Package: nano\nPin: version 8*\nPin-Priority: 900',
        'Package: thc-hydra\nPin: version 9.7-1\nPin-Priority: -1\n']
    assert not (phone.state / 'rf' / 'rf-all.pins').exists()
    # Nothing but that one waiting: as up to date as it can be.
    no_download(phone, ['thc-hydra_9.7-1_aarch64.deb'], '', first=HYDRA)
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['packages'].startswith('OK all up to date\n▲ not updated, as the download failed: thc-hydra ')
    assert len(phone.upgrades()) == 1
    # But not where the lists could not be fetched either: that is a phone without a network.
    phone.answer('apt-update', 'echo "W: Failed to fetch https://packages.example/ Could not resolve"')
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['packages'].startswith('NO\nW: Failed to fetch https://packages.example/ Could not resolve\n')


@pytest.mark.parametrize('name, answer, body, who', [
    ('openssl', 'users-openssl', '  thc-hydra\n |libcurl\n', 'libcurl'),
    ('git', 'dpkg', '[[ $1 != "dpkg -S "*/git ]] || echo "git: ${1#dpkg -S }"', 'RightsFrames'),
])
def test_a_package_that_others_need_holds_up_all_of_them(phone, name, answer, body, who):
    # An old library under new programs, or an old git over a new library, may not start any more.
    phone.answer(answer, body)
    no_download(phone, [f'{name}_1%3a4.1.1_aarch64.deb', 'thc-hydra_9.7-1_aarch64.deb'], 'Inst nano [8.6] (8.7)\n',
                first=f'Inst {name} [1:4.1.0] (1:4.1.1)\nInst nano [8.6] (8.7)\n{HYDRA}')
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['packages'] == (f'NO {name} could not be downloaded, and {who} needs it: '
                                        'nothing was updated, so run rf-all again later')
    assert len(phone.upgrades()) == 1  # the one that could not download it
    assert f'Package: {name}\nPin: version 1:4.1.1\n' in (phone.answers / 'pins').read_text()


def test_what_is_left_after_a_failed_download_is_looked_at_again(phone):
    # Two that only need each other may wait together.
    phone.answer('users-libssh', '  thc-hydra\n')
    no_download(phone, ['libssh_0.12_aarch64.deb'], PLAN, first=f'Inst libssh [0.11] (0.12)\n{PLAN}{HYDRA}')
    assert screen(phone.run())['packages'].startswith(
        'OK 3 updated\n▲ not updated, as the download failed: libssh, thc-hydra ')
    no_download(phone, ['thc-hydra_9.7-1_aarch64.deb'], f'Remv nginx [1.31.0]\n{PLAN}')
    proc = phone.run()
    assert screen(proc)['packages'] == 'NO nginx would be removed: nothing was updated' and len(phone.upgrades()) == 1
    # No third try, and none at all when leaving it out changes nothing.
    no_download(phone, ['thc-hydra_9.7-1_aarch64.deb'], PLAN)
    phone.answer('apt-dist-upgrade', 'echo "E: Failed to fetch https://tur.example/x.deb  404  Not Found"\n'
                                     'echo "E: Unable to fetch some archives, maybe ..."; exit 100')
    proc = phone.run()
    assert proc.returncode == 4 and len(phone.upgrades()) == 2
    assert screen(proc)['packages'].startswith('NO\nE: Failed to fetch https://tur.example/x.deb')
    no_download(phone, [], PLAN + HYDRA)
    assert screen(phone.run())['packages'].startswith('NO\nE: Failed to fetch https://tur.example/')
    assert len(phone.upgrades()) == 1
    # Nor when it cannot be told who needs it.
    no_download(phone, ['thc-hydra_9.7-1_aarch64.deb'], PLAN)
    phone.answer('no-users', '')
    assert screen(phone.run())['packages'].startswith('NO\nE: Failed to fetch https://tur.example/')
    assert len(phone.upgrades()) == 1


def test_packages_are_left_alone_when_asked_and_outside_termux(phone):
    proc = phone.run('--no-packages')
    assert proc.returncode == 0, proc.out
    assert screen(proc)['packages'] == '-- left for another time'
    assert not [c for c in phone.calls() if c.startswith(('apt-get', 'dpkg'))]
    # A computer's own apt-get is none of its business.
    elsewhere = phone.tmp / 'computer'
    elsewhere.mkdir()
    for name in ('apt-get', 'dpkg'):
        (phone.bin / name).rename(elsewhere / name)
    proc = phone.run(PATH=f'{elsewhere}:{phone.env["PATH"]}')
    assert proc.returncode == 0, proc.out
    assert screen(proc)['packages'] == '-- this is not Termux'
    assert not [c for c in phone.calls() if c.startswith(('apt-get', 'dpkg'))]


def test_a_step_that_fails_says_why_and_the_rest_is_done(phone):
    phone.answer('rf-sync', 'echo "  ● Repository  here"; echo "  ✖ Update      local history diverged from GitHub"\n'
                            'echo "               fix: rf sync --dry-run"; echo "  ○ Ledger      unchanged"; exit 3')
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['code'] == 'NO\n✖ Update      local history diverged from GitHub\nfix: rf sync --dry-run'
    assert 'rf install' not in phone.calls()  # of a version that did not arrive
    assert screen(proc)['node'].startswith('OK') and screen(proc)['health'] == 'OK'
    log = (phone.state / 'rf' / 'rf-all.log').read_text()
    assert '  ○ Ledger      unchanged\nexit 3 \n' in log


def test_the_code_says_what_it_moved_to(phone):
    phone.answer('rf-sync', f'cd {phone.repo} && git commit -q --allow-empty -m new && git update-ref refs/remotes/origin/main HEAD')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['code'] == f"OK updated from {phone.head} to {phone.git('rev-parse', '--short', 'HEAD')}"


def test_advice_on_the_phone_is_shown_and_does_not_count(phone):
    phone.answer('rf-up-no-sync', f"cat <<'UP'\n{ADVICE}UP\nexit 4")
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['node'] == ('OK anchor #42 published 2h ago\n'
                                    '▲ advice on termux.sshd, termux.packages (rf-attest shows it)')
    assert proc.stdout.endswith('\nALL DONE\n')


@pytest.mark.parametrize('line, code', [
    ('  ▲ anchor     anchor #43 pinned on the phone, not pushed; the next run pushes it', 5),
    ('  ▲ anchor     needs attention', 4),
    ('  ✖ attest     11 pass · 2 warn · 1 fail: ledger.chain broken', 4),
    ('  ✖ check      NOT VERIFIED: anchor #42 is 41.0 hours old', 4)])
def test_anything_else_the_node_reports_counts(phone, line, code):
    phone.answer('rf-up-no-sync', f"cat <<'UP'\n{ADVICE}{line}\nUP\nexit {code}")
    proc = phone.run()
    assert proc.returncode == 4
    said = screen(proc)['node'].splitlines()
    assert said[0] == 'NO' and line.strip() in said


def test_services_get_the_new_supervisor_only_where_it_runs(phone):
    phone.answer('rf-sync', 'echo "  ▲ Node installer rf-pinnacle.sh changed; apply with: ..."')
    assert phone.run().returncode == 0
    assert 'rf up --no-sync --full --quiet' in phone.calls()
    (phone.state / 'pinnacle' / 'state').mkdir(parents=True)
    (phone.state / 'pinnacle' / 'state' / 'watchdog.json').write_text('{}')
    assert phone.run().returncode == 0
    assert 'rf up --no-sync --heal --full --quiet' in phone.calls()


def test_a_backup_that_is_missing_is_made_at_once(phone):
    phone.answer('rf-backup-status', '[[ -f $ANSWERS/made ]] || { echo "  ✖ gdrive:RightsFrames no backup here yet"; exit 4; }')
    phone.answer('rf-backup', 'touch "$ANSWERS/made"; echo "── RightsFrames backup 1.2.0 ──"')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['backup'] == 'OK made a new one'
    assert phone.calls()[1:4] == ['rf backup status', 'rf backup', 'rf backup drill --monthly']
    assert phone.calls()[4].startswith('dpkg ')
    (phone.state / 'backup' / 'targets').unlink()
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['backup'] == '-- none set up yet (README, rf backup)'
    assert not [c for c in phone.calls() if c.startswith('rf backup')]


def test_a_restore_test_that_was_due_is_told_and_one_that_fails_is_a_no(phone):
    phone.answer('rf-backup-drill', 'echo "── RightsFrames backup drill 1.3.0 ── now"')
    assert screen(phone.run())['backup'] == 'OK the last one is recent, and it was restored as a test'
    phone.answer('rf-backup-drill', 'echo "  ✖ gdrive:RightsFrames it was changed"; exit 4')
    proc = phone.run()
    assert proc.returncode == 4 and screen(proc)['backup'].startswith('NO'), proc.out
    assert '✖ gdrive:RightsFrames it was changed' in screen(proc)['backup']


def test_a_file_edited_in_the_checkout_is_named(phone):
    (phone.repo / 'core' / 'requirements.txt').write_text('fastapi==2\n')
    phone.git('commit', '-q', '-am', 'mine')
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['health'] == f'NO\n✖ files edited in {phone.repo}:'
    assert 'core/requirements.txt | 2 +-' in (phone.state / 'rf' / 'rf-all.log').read_text()


@pytest.mark.parametrize('files, version', [
    (VERIFIER, '0.1.0'), ({**VERIFIER, 'rf_witness.py': 'print("changed")\n'}, '0.2.0'),
    ({'rf_verify.py': VERIFIER['rf_verify.py']}, '0.2.0')], ids=['older', 'changed', 'incomplete'])
def test_a_verifier_that_is_not_the_release_is_replaced_by_it(phone, files, version):
    phone.verifier(VERIFIER)
    shutil.copytree(phone.tmp / 'site-packages', phone.tmp / 'release')
    phone.verifier(files, version)
    phone.answer('pip', f'[[ $* != *https://* ]] || {{ rm -r {phone.tmp}/site-packages; '
                        f'cp -r {phone.tmp}/release {phone.tmp}/site-packages; }}')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['verifier'] == 'OK updated to 0.2.0'
    assert f'pip install --quiet --disable-pip-version-check --force-reinstall --no-deps {WHEEL}' in phone.calls()


def test_a_verifier_that_still_differs_is_a_no_and_none_is_none(phone):
    phone.verifier({**VERIFIER, 'rf_witness.py': 'print("changed")\n'})
    proc = phone.run()
    assert proc.returncode == 4
    assert screen(proc)['verifier'] == 'NO installed, but its files are not those of 0.2.0'
    shutil.rmtree(phone.tmp / 'site-packages')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['verifier'] == '-- not installed on its own'
    assert not [c for c in phone.calls() if WHEEL in c]


def test_the_website_follows_by_itself(phone):
    phone.site('NOT LIVE: rightsframes.online still shows another front page.', 1)
    proc = phone.run()
    assert screen(proc)['website'] == 'OK takes the newest page from GitHub by itself, within half an hour'
    phone.site('error: https://rightsframes.online/ did not answer', 1)
    assert screen(phone.run())['website'] == 'NO\nerror: https://rightsframes.online/ did not answer'


def test_open_pull_requests_are_only_listed(phone):
    phone.answer('gh-RightsFrames-Termux', 'printf "https://github.com/x/y/pull/7 One\\nhttps://github.com/x/y/pull/8 Two\\n"')
    phone.answer('gh-rightsframes-verify', 'echo "https://github.com/x/z/pull/4 Three"')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert screen(proc)['GitHub'] == ('OK open pull requests:\nhttps://github.com/x/y/pull/7 One\n'
                                      'https://github.com/x/y/pull/8 Two\nhttps://github.com/x/z/pull/4 Three')
    phone.answer('gh-rightsframes-verify', 'exit 1')
    proc = phone.run()
    assert (proc.returncode, screen(proc)['GitHub']) == (0, '-- did not answer')
    phone.answer('gh-auth', 'exit 1')
    proc = phone.run()
    assert (proc.returncode, screen(proc)['GitHub']) == (0, '-- gh is not signed in here (gh auth login)')


def test_one_at_a_time_and_a_timer_it_starts_does_not_keep_the_next_run_out(phone):
    # rf install may start crond, which runs on after rf-all ends.
    phone.answer('rf-install', '[[ -e $ANSWERS/crond ]] || { sleep 20 >/dev/null 2>&1 & echo $! >"$ANSWERS/crond"; }')
    assert phone.run().returncode == 0
    phone.answer('rf-sync', 'touch "$ANSWERS/started"; while [[ -f $ANSWERS/started ]]; do sleep 0.05; done')
    started = phone.answers / 'started'
    with ThreadPoolExecutor(1) as other:
        first = other.submit(phone.run)
        try:
            deadline = time.monotonic() + 60
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            second = phone.run()
        finally:
            started.unlink()
            subprocess.run(['kill', (phone.answers / 'crond').read_text().strip()], check=False)
        assert (second.returncode, second.out) == (1, 'rf-all: it is already running\n')
        assert first.result().returncode == 0 and first.result().out.endswith('ALL DONE\n')


def test_on_a_terminal_it_shows_how_far_it_is(phone):
    import pty  # not on Windows, where this file is read and its tests are skipped
    # apt's own word for it, on the descriptor rf-all names: its share of the packages and of the download.
    phone.answer('apt-dist-upgrade', 'echo "dlstatus:1:35.7143:Retrieving file 1 of 3" >&3; sleep 2.6\n'
                                     'echo "pmstatus:git:55.2:Unpacking git (aarch64)" >&3; sleep 2.2')
    master, slave = pty.openpty()
    with ThreadPoolExecutor(1) as other:
        ran = other.submit(subprocess.run, [BASH, str(phone.script)], env=phone.env, stdin=subprocess.DEVNULL,
                           stdout=slave, stderr=slave, timeout=60)
        ran.add_done_callback(lambda _: os.close(slave))
        seen = b''
        while True:
            try:
                seen += os.read(master, 4096)
            except OSError:  # nothing has the terminal open any more
                break
        assert ran.result().returncode == 0
    os.close(master)
    text = seen.decode()
    assert '\r\x1b[K  … 2 packages  downloading, 35%' in text and '\r\x1b[K  … 2 packages  installing, 55%' in text
    # What moves is wiped before the step's line is written.
    lines = [re.sub(r'\x1b\[\d*m', '', line.rsplit('\r\x1b[K', 1)[-1]).rstrip() for line in text.split('\r\n')]
    assert lines[1:4] == ['  ● 1 backup    OK  the last one is recent', '  ● 2 packages  OK  3 updated',
                          f'  ● 3 code      OK  up to date ({phone.head})']


def test_install_takes_only_a_name_that_is_free_or_its_own(phone):
    link = phone.bin / 'rf-all'
    proc = phone.run('--install')
    assert proc.returncode == 0, proc.out
    assert Path(os.readlink(link)) == phone.script and phone.calls() == []
    # A copy that was here before the checkout had one is this project's own.
    old = phone.state / 'termux' / 'rf-all.sh'
    old.parent.mkdir()
    shutil.copy2(phone.script, old)
    link.unlink()
    link.symlink_to(old)
    assert phone.run('--install').returncode == 0 and Path(os.readlink(link)) == phone.script
    # Another tool's command is not, in the same folder or anywhere on PATH.
    link.unlink()
    for place in (link, phone.home / 'bin' / 'rf-all'):
        place.parent.mkdir(exist_ok=True)
        place.write_text('#!/bin/sh\necho mine\n')
        place.chmod(0o755)
        proc = phone.run('--install', PATH=f'{phone.home}/bin:{phone.env["PATH"]}')
        assert proc.returncode == 1 and f'rf-all is another command on this phone ({place})' in proc.stderr
        assert place.read_text() == '#!/bin/sh\necho mine\n' and (place == link or not link.exists())
        place.unlink()


def test_a_copy_outside_the_checkout_works_on_the_phones_checkout(phone):
    copy = phone.state / 'termux' / 'rf-all.sh'
    copy.parent.mkdir()
    shutil.copy2(phone.script, copy)
    phone.script.unlink()
    phone.git('commit', '-q', '-am', 'before rf-all')
    phone.git('update-ref', 'refs/remotes/origin/main', 'HEAD')
    proc = phone.run(script=copy)
    assert proc.returncode == 0, proc.out
    assert 'rf up --no-sync --full --quiet' in phone.calls()
    proc = phone.run(script=copy, RF_REPO_DIR=str(phone.tmp / 'nowhere'))
    assert proc.returncode == 1 and 'no RightsFrames at' in proc.stderr and phone.calls() == []


def test_usage(phone):
    help_text = phone.run('--help').stdout
    assert help_text.startswith('  rf-all                 do all of it') and '8 GitHub' in help_text
    assert re.fullmatch(r'rf-all \d+\.\d+\.\d+\n', phone.run('--version').stdout)
    for args in (('--nosuch',), ('--no-packages', '--nosuch')):
        proc = phone.run(*args)
        assert proc.returncode == 1 and proc.stderr.startswith('rf-all: unknown option: --nosuch')
    assert phone.calls() == []


# ------------------------------------------------- over the project's real tools ---

@pytest.fixture
def node(tmp_path):
    node = Node(tmp_path, pq=True)
    node.stub('pgrep', 'exit 0\n')  # crond runs
    node.stub('gh', 'exit 1\n')
    # Asks pip for nothing: what a test installs would stay on the machine that runs the tests.
    node.stub('rf-python', f'if [ "$1 $2" = "-m pip" ]; then echo "pip $*" >>"{tmp_path}/pip"; exit; fi\n'
                           f'exec "{sys.executable}" "$@"\n')
    node.env['PYTHON'] = str(node.stubs / 'rf-python')
    return node


def test_a_phone_that_is_behind_is_brought_up_to_date(node, tmp_path):
    drive = tmp_path / 'drive'
    drive.mkdir()
    backups = node.home / '.rightsframes' / 'backup'
    backups.mkdir(mode=0o700)
    (backups / 'targets').write_text(f'{drive}\n')
    before = node.git('rev-parse', '--short', 'HEAD')
    after = node.upstream_commit('README.md', lambda text: text + 'newer\n')

    proc = node.rf('all')
    seen = screen(proc)
    assert seen['backup'] == 'OK made a new one, and it was restored as a test', proc.out
    # One before anything was changed, and one that holds the anchor published since.
    held = sorted(path.name[-12:] for path in drive.rglob('*.rfb'))
    assert held == ['00000001.rfb', '00000002.rfb']
    assert seen['packages'] == '-- this is not Termux'
    assert seen['code'] == f'OK updated from {before} to {node.git("rev-parse", "--short", "HEAD")}'
    assert node.git('rev-parse', 'HEAD') == after and 'newer' in (node.repo / 'README.md').read_text()
    assert seen['node'].startswith('OK anchor #2 published')
    assert node.steps() == {'sync': 'skip', 'heal': 'skip', 'anchor': 'ok', 'check': 'ok'}
    assert Path(os.readlink(node.prefix / 'bin' / 'rf-all')) == node.repo / 'termux' / 'rf-all.sh'
    # What rf doctor says about this machine is not the point here; that nothing else is wrong is.
    assert seen['health'] == 'OK' or not re.search(r'✖', seen['health']), seen['health']

    # Again: nothing is left to do, and nothing is done twice.
    timer, saved = node.crontab.read_text(), len(list(node.daily.glob('crontab.before-*')))
    proc = node.rf('all')
    seen = screen(proc)
    assert seen['backup'] == 'OK the last one is recent', proc.out
    assert seen['code'].startswith('OK up to date (')
    assert seen['node'].startswith('OK anchor #2 published') and node.steps()['anchor'] == 'skip'
    assert len(list(drive.rglob('*.rfb'))) == 2, 'nothing new to save'
    assert node.crontab.read_text() == timer and len(list(node.daily.glob('crontab.before-*'))) == saved
