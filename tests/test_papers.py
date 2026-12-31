"""The papers lead somewhere, and the handbook (docs/OPERATIONS.md) names what the code has.

A handbook is read on the worst day of the year. An alarm without a row in it, a command that was
renamed or a link to a heading that is gone is found then, or here.
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HANDBOOK = (ROOT / 'docs' / 'OPERATIONS.md').read_text(encoding='utf-8')
VERSION = re.search(r"^VERSION = '([\d.]+)'$", (ROOT / 'core' / 'rf_version.py').read_text(encoding='utf-8'), re.M)[1]
PAPERS = sorted(path.relative_to(ROOT).as_posix() for folder in ('.', 'docs', 'docs/releases', 'legal', 'site', 'verifier', 'pins', '.github')
                for path in (ROOT / folder).glob('*.md'))


def _without_code(text: str) -> str:
    return re.sub(r'^( *)(```|~~~).*?^\1\2 *$', '', text, flags=re.M | re.S)


@lru_cache(maxsize=None)
def anchors(path: Path) -> set[str]:
    """What GitHub calls the headings of a page."""
    found: set[str] = set()
    for title in re.findall(r'^#{1,6} +(.+?) *#*$', _without_code(path.read_text(encoding='utf-8')), re.M):
        text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', title)
        name = re.sub(r'[^\w\- ]', '', text.lower()).replace(' ', '-')
        found.add(name if name not in found else next(f'{name}-{n}' for n in range(1, 99) if f'{name}-{n}' not in found))
    return found


def links(name: str) -> list[str]:
    text = re.sub(r'`[^`\n]*`', '', _without_code((ROOT / name).read_text(encoding='utf-8')))
    return re.findall(r'\]\(<?([^)\s>]+)>?(?: "[^"]*")?\)', text)


@pytest.mark.parametrize('name', PAPERS)
def test_every_link_in_a_paper_leads_somewhere(name):
    lost = []
    for link in links(name):
        if re.match(r'(https?|mailto):', link):
            ours = re.match(rf'https://github\.com/cloydRightsFrames/RightsFrames-Termux/(?:blob|tree)/(?:main|v{VERSION})/([^#?]+)(?:#(.+))?$', link)
            if not ours:
                continue
            target, heading = ROOT / ours[1], ours[2]
        else:
            path, _, heading = link.partition('#')
            target = (ROOT / name).parent / path if path else ROOT / name
        if not target.exists() or (heading and target.suffix == '.md' and heading not in anchors(target)):
            lost.append(link)
    assert not lost, f'{name}: {lost}'


def section(title: str) -> str:
    return re.split(r'^## ', HANDBOOK.split(f'\n## {title}\n')[1], maxsplit=1, flags=re.M)[0]


def test_every_alarm_has_a_row_that_says_what_to_do():
    alarms = re.findall(r'^ +- alert: (\w+)$', (ROOT / 'deploy' / 'prometheus-rules.yml').read_text(encoding='utf-8'), re.M)
    rows = re.findall(r'^\| `(\w+)` \| .+ \| .+ \|$', section('Alarms, and what to do'), re.M)
    assert len(alarms) > 10 and sorted(rows) == sorted(alarms)


def test_every_problem_that_the_operator_can_name_has_a_row():
    """The first word of a problem is the first argument of problem() or _step(), or a key of `problems`."""
    named = set()
    for node in ast.walk(ast.parse((ROOT / 'core' / 'operate.py').read_text(encoding='utf-8'))):
        first: ast.expr | None = None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ('problem', '_step'):
            first = node.args[0]
        elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == 'problems':
            first = node.slice
        if isinstance(first, ast.Constant):
            named.add(first.value)
    rows = re.findall(r'^\| `(\w+)` \| .+ \| .+ \|$', section('Problems that `status` names'), re.M)
    assert len(named) > 8 and sorted(rows) == sorted(named)


# What core/ reads for the phone's own programs, which set it themselves (termux/).
PHONE = {'RF_BACKUP_ALSO', 'RF_BACKUP_HOME', 'RF_BACKUP_MAX_AGE_HOURS', 'RF_BACKUP_MAX_MB', 'RF_BACKUP_RECORD', 'RF_BACKUP_VERSION',
         'RF_KIT_REPLACEMENTS', 'RF_REPO_DIR', 'RF_STATE_DIR'}


def _settings(text: str) -> set[str]:
    return set(re.findall(r'\bRF_[A-Z0-9]+(?:_[A-Z0-9]+)*\b', text))


def _strings(path: Path) -> str:
    """The text of a program that is neither a comment nor its docstring."""
    tree = ast.parse(path.read_text(encoding='utf-8'))
    docstring = ast.get_docstring(tree, clean=False)
    return '\n'.join(node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)
                     and node.value != docstring)


def test_every_setting_has_its_place_and_none_is_made_up():
    read = set().union(*(_settings(_strings(path)) for path in (ROOT / 'core').glob('*.py')))
    # The page leaves the list of the operator's and of the server's settings to the two programs.
    lists = [ast.get_docstring(ast.parse((ROOT / 'core' / name).read_text(encoding='utf-8'))) or '' for name in ('operate.py', 'serve.py')]
    told = _settings(HANDBOOK).union(*map(_settings, lists))
    assert len(read) > 40 and read - told - PHONE == set(), 'a setting that no operator is told of'
    deployed = set().union(*(_settings(path.read_text(encoding='utf-8')) for path in (ROOT / 'deploy').glob('*.*')))
    assert told - read - deployed == set(), 'the handbook names a setting that nothing reads'
    assert PHONE <= read and not PHONE & _settings(HANDBOOK)


def test_every_command_in_the_handbook_exists():
    text = HANDBOOK.replace('\\\n', ' ')
    ways = set(re.findall(r'-m core\.operate ([a-z]+)', text))
    assert len(ways) >= 3 and ways <= set(re.findall(r'^  (\w+) (?:\[|SOURCE| )', ast.get_docstring(
        ast.parse((ROOT / 'core' / 'operate.py').read_text(encoding='utf-8'))) or '', re.M))
    tools: dict[str, set[str]] = {}
    for tool, rest in re.findall(r'(tools/\w+\.py)((?: +[^\s`|]+)*)', text):
        assert (ROOT / tool).is_file(), tool
        words = rest.split()
        tools.setdefault(tool, set()).update(word for word in words if re.fullmatch(r'--[a-z-]+', word))
        tools[tool].update(words[:1] if words and re.fullmatch(r'[a-z][a-z-]+', words[0]) else [])
    assert len(tools) >= 4
    for tool, words in tools.items():
        def help_of(*way: str) -> str:
            done = subprocess.run([sys.executable, ROOT / tool, *way, '--help'], env={**os.environ, 'PYTHONUTF8': '1'},
                                  capture_output=True, encoding='utf-8', check=False)
            assert done.returncode == 0, (tool, way, done.stderr)
            return done.stdout
        said = help_of()
        ways = {word for word in words if not word.startswith('--')}
        assert all(re.search(rf'\b{way}\b', said) for way in ways), (tool, ways)
        said += ''.join(help_of(way) for way in sorted(ways))
        for word in words - ways:
            assert re.search(rf'(?<![\w-]){word}(?![\w-])', said), (tool, word)
    for path in re.findall(r'`((?:core|deploy|tests|tools|docs)/[\w./-]+)`', HANDBOOK):
        assert (ROOT / path).exists() or path.startswith(('deploy/places/', 'deploy/secrets/')), path  # those two are the operator's own


def test_what_people_copy_names_this_release():
    """The commands of a page lead to the release that the page belongs to."""
    assert f'git clone --branch v{VERSION} ' in HANDBOOK
    for name in ('docs/OPERATIONS.md', 'deploy/kubernetes.yml'):
        images = re.findall(r'registry\.example\.com/rightsframes-(?:api|operator):([\w.]+)', (ROOT / name).read_text(encoding='utf-8'))
        assert len(images) >= 2 and set(images) == {VERSION}, name
    for name in ('README.md', 'docs/EXTERNAL-VERIFICATION.md', f'docs/releases/v{VERSION}.md'):
        text = (ROOT / name).read_text(encoding='utf-8')
        named = re.findall(r'verify_release_external\.sh v([\d.]+)$|^TAG=v([\d.]+)$', text, re.M)
        assert named and {one or other for one, other in named} == {VERSION}, name


def test_the_release_has_its_notes_and_its_place_in_the_changelog():
    """What scripts/cut_release.sh asks for on the day itself."""
    assert re.search(rf'^## v{re.escape(VERSION)}$', (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8'), re.M)
    notes = (ROOT / 'docs' / 'releases' / f'v{VERSION}.md').read_text(encoding='utf-8')
    older = set(re.findall(r'RightsFrames-Termux/(?:blob|tree)/(v[\d.]+)/', notes)) - {f'v{VERSION}'}
    assert not older and 'no independent security audit' in notes
