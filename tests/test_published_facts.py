"""The website and the review scope say what the code does.

site/ holds the source of rightsframes.online, which takes its pages from `main`. Nothing else
notices when a fact on them goes stale: in December 2026 the front page still named ML-DSA-65,
14 demo expectations and a verifier of under 900 lines. The review scope a prospective
reviewer is quoted on had old line counts too. Two of the front page's facts are checked in
tests/test_suite_v6.py, which has a suite v6 ledger and runs the demo: how many expectations
the demo checks, and that the two verifier files the page names check a ledger alone.
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys
import xml.etree.ElementTree as ElementTree
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core, rf_keys  # noqa: E402

SITE = ROOT / 'site'
HOME = 'https://rightsframes.online/'
REPOSITORY = 'https://github.com/cloydRightsFrames/RightsFrames-Termux'
# Pages of the website whose source is not in site/.
OTHER_PAGES = {'/gateway.html', '/demo/report.html'}
PAGES = ['index.html', '404.html']


class Page(HTMLParser):
    """The tags of a page with their attributes, its visible text and its command blocks."""

    def __init__(self, name: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict]] = []
        self.words: list[str] = []
        self.commands: list[str] = []
        self.open: list[str] = []
        self.source = (SITE / name).read_text(encoding='utf-8')
        self.feed(self.source)
        self.close()
        self.text = ' '.join(''.join(self.words).split())

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag in ('style', 'title', 'pre'):
            self.open.append(tag)

    def handle_endtag(self, tag):
        if tag in self.open:
            self.open.remove(tag)

    def handle_data(self, data):
        if 'pre' in self.open:
            self.commands += data.splitlines()
        if not {'style', 'title'} & set(self.open):
            self.words.append(data)


def _lines(path: str) -> int:
    return len((ROOT / path).read_text(encoding='utf-8').splitlines())


@pytest.fixture(scope='module')
def front() -> Page:
    return Page('index.html')


@pytest.mark.parametrize('name', PAGES)
def test_a_page_runs_nothing_and_loads_nothing_from_elsewhere(name):
    """SECURITY.md says so of the site: its own pages have no scripts."""
    page = Page(name)
    used = {tag for tag, _ in page.tags}
    assert not used & {'script', 'iframe', 'object', 'embed', 'form', 'base', 'img', 'video', 'audio'}
    for tag, attrs in page.tags:
        assert not [key for key in attrs if key.startswith('on') or key in ('src', 'srcset')], (tag, attrs)
        if tag == 'link':
            assert (attrs['rel'], attrs['href']) == ('canonical', HOME) or (
                attrs['rel'] == 'icon' and attrs['href'].startswith('data:image/svg+xml,')), attrs
    assert 'url(' not in page.source and '@import' not in page.source


@pytest.mark.parametrize('name', PAGES)
def test_every_link_on_a_page_leads_somewhere(name):
    page = Page(name)
    ids = {attrs['id'] for _, attrs in page.tags if 'id' in attrs}
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    links = [attrs['href'] for tag, attrs in page.tags if tag == 'a']
    assert links
    for link in links:
        if link.startswith('mailto:'):
            assert link.removeprefix('mailto:').split('?')[0] in readme, link
        elif link.startswith('#'):
            assert link == '#' or link[1:] in ids, link
        elif link.startswith('/'):
            assert link == '/' or link in OTHER_PAGES, link
        else:
            assert link == REPOSITORY or link.startswith(REPOSITORY + '/'), link
            rest = link.removeprefix(REPOSITORY)
            if rest.startswith('/blob/main/'):
                name, _, heading = rest.removeprefix('/blob/main/').partition('#')
                headings = re.findall(r'^#+ (.+)$', (ROOT / name).read_text(encoding='utf-8'), re.M)
                assert not heading or heading in [re.sub(r'[^\w -]', '', h).lower().replace(' ', '-') for h in headings], link
            else:
                assert rest in ('', '/releases/latest', '/security/advisories/new', '/tree/rf-node-pins'), link


def test_the_front_page_says_what_the_validation_page_says(front):
    status = 'a serious, technically ambitious, early-stage security product. It is not yet an independently audited'
    page = ' '.join((ROOT / 'docs' / 'VALIDATION.md').read_text(encoding='utf-8').split())
    assert status in page and status.replace('technically ambitious, ', '') in front.text
    assert ('no third-party audit yet' in front.text) == ('**No independent audit.**' in page)


def test_the_sitemap_lists_the_pages_of_the_site():
    listed = [loc.text for loc in ElementTree.parse(SITE / 'sitemap.xml').iter(
        '{http://www.sitemaps.org/schemas/sitemap/0.9}loc')]
    assert listed == [HOME] + [HOME + page[1:] for page in ('/gateway.html', '/demo/report.html')]
    assert set(listed[1:]) == {HOME + page[1:] for page in OTHER_PAGES}


def test_the_front_page_names_the_signatures_of_a_new_ledger(front):
    suite = rf_keys.SUITES[rf_core.DEFAULT_SUITE]
    assert suite.slh is not None
    family = suite.slh.name.removesuffix('-SHA2-256s')
    assert f'Ed25519 + {suite.pq.name} + {family}' in front.text
    assert f'Ed25519, {suite.pq.name} and {family} signatures, and all three must verify' in front.text
    description = next(attrs['content'] for _, attrs in front.tags if attrs.get('name') == 'description')
    assert f'signed with Ed25519, {suite.pq.name} and {family}' in description
    for other in rf_keys.SUITES.values():
        assert other is suite or other.pq.name not in front.source


def test_the_front_page_runs_commands_that_exist(front):
    assert front.commands[:2] == [f'git clone {REPOSITORY}', 'cd ' + REPOSITORY.rsplit('/', 1)[1]]
    scripts = [line.split()[1] for line in front.commands if re.match(r'python \S+\.py$', line)]
    locks = [line.split()[-1] for line in front.commands if '--require-hashes -r ' in line]
    assert scripts == ['tools/rf_demo.py', 'tools/rf_buyer_check.py'] and len(locks) == 1
    assert len(front.commands) == 2 + len(scripts) + len(locks)
    for name in scripts + locks:
        assert (ROOT / name).is_file(), name


def test_the_verifier_is_what_the_front_page_says(front):
    claim = re.search(r'Checking a ledger takes two files, (\w+\.py) and (\w+\.py): about ([\d,]+) lines, '
                      r'MIT-licensed, that import nothing from RightsFrames', front.text)
    assert claim, 'reworded: change this test with the page'
    names = claim.group(1, 2)
    actual = sum(_lines(f'verifier/{name}') for name in names)
    assert abs(int(claim[3].replace(',', '')) - actual) <= actual * 0.05, f'they have {actual} lines'
    for name in names:
        tree = ast.parse((ROOT / 'verifier' / name).read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            modules = [alias.name for alias in node.names] if isinstance(node, ast.Import) else (
                [node.module or ''] if isinstance(node, ast.ImportFrom) else [])
            for module in modules:
                assert module.split('.')[0] in sys.stdlib_module_names | {'cryptography'}, (name, module)


def test_the_review_scope_counts_the_lines_it_asks_to_review():
    text = (ROOT / 'docs' / 'INDEPENDENT-REVIEW-SCOPE.md').read_text(encoding='utf-8')
    rows = re.findall(r'^\| [^|]+ \| ((?:`[^`|]+`(?:, )?)+) \| ~([\d,]+) \|', text, re.M)
    total = re.search(r'^About ([\d,]+) lines, pinned to one commit', text, re.M)
    assert len(rows) == 25 and total, 'reworded: change this test with the document'
    counted = 0
    for paths, stated in rows:
        actual = sum(_lines(path) for path in re.findall(r'`([^`]+)`', paths))
        counted += actual
        assert abs(int(stated.replace(',', '')) - actual) <= max(10, actual * 0.05), f'{paths}: {actual} lines'
    assert abs(int(total[1].replace(',', '')) - counted) <= counted * 0.03, f'{counted} lines in all'


def test_the_page_about_github_names_the_secrets_and_schedules_that_exist():
    """It listed languages, branches and rules from October 2026 that never were."""
    page = (ROOT / '.github' / 'SECURITY_SETUP.md').read_text(encoding='utf-8')
    workflows = {path.name: path.read_text(encoding='utf-8') for path in (ROOT / '.github' / 'workflows').glob('*.yml')}
    assert set(re.findall(r'`([A-Z]+(?:_[A-Z]+)+)`', page)) == set(re.findall(r'secrets\.([A-Z_]+)\b', ''.join(workflows.values())))
    listed = {name: when for when, name in re.findall(r'^\| ([^|]+) \| [^|]+ \| `([\w-]+\.yml)` \|', page, re.M)}
    assert set(listed) == {name for name, text in workflows.items() if 'cron:' in text}
    days = ['Sundays', 'Mondays', 'Tuesdays', 'Wednesdays', 'Thursdays', 'Fridays', 'Saturdays']
    for name, when in listed.items():
        minute, hour, day = re.search(r"cron: ['\"](\d+) (\S+) \* \* (\S+)['\"]", workflows[name]).groups()
        assert when.split(',')[0] == ('Hourly' if hour == '*' else 'Daily' if day == '*' else days[int(day)]), name
        assert hour == '*' or f'{int(hour):02}:{int(minute):02}' in when, name


def test_the_site_is_tracked_whole():
    """A page that exists only on one computer is how the old facts came to stay."""
    if not (ROOT / '.git').exists():
        pytest.skip('not a git checkout')
    untracked = subprocess.run(['git', 'ls-files', '--others', '--exclude-standard', 'site'],
                               cwd=ROOT, capture_output=True, text=True, check=True)
    assert untracked.stdout == ''
