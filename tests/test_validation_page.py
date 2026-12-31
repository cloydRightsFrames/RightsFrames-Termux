"""docs/VALIDATION.md says what each claim rests on: whatever it names must exist."""
from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / 'docs' / 'VALIDATION.md').read_text(encoding='utf-8')
SCOPE = (ROOT / 'docs' / 'INDEPENDENT-REVIEW-SCOPE.md').read_text(encoding='utf-8')
ROWS = re.findall(r'^\| (\d+)\. ([^|]+?) \| (.+?) \| ([^|]+?) \|$', PAGE, re.M)


def test_every_claim_of_the_review_scope_has_one_row_here():
    claims = re.findall(r'^(\d+)\. \*\*([^*]+?)\.?\*\*', SCOPE.split('## 3. ')[1].split('## 4. ')[0], re.M)
    assert [int(number) for number, _ in claims] == list(range(1, len(claims) + 1))
    assert [(number, re.sub(r' \(.*\)', '', name)) for number, name in claims] == [row[:2] for row in ROWS]
    assert f'the {len(claims)} claims of the' in PAGE
    assert f'claims {claims[-1][0]}' in SCOPE or f'to {claims[-1][0]})' in SCOPE


def test_every_status_is_one_that_the_page_explains():
    marks = re.findall(r'^\| \*\*(\w+)\*\* \|', PAGE, re.M)
    assert marks == ['Outside', 'Own', 'Live', 'Open']
    for number, _, text, status in ROWS:
        used = status.split(', ')
        assert used == [mark for mark in marks if mark in used], f'claim {number}: {status}'
        # What is open is said in the row, not only marked.
        assert ('Open' in used) == bool(re.search(r'\b(yet|still)\b', text)), f'claim {number}: {text}'


def test_every_file_test_and_job_it_names_exists():
    named = set(re.findall(r'`((?:tests|tools|docs|core|verifier|fuzz|termux|\.github)/[\w./-]*)(?:::(\w+))?`', PAGE))
    assert len(named) > 30
    for path, test in named:
        assert (ROOT / path).exists(), path
        if test:
            tree = ast.parse((ROOT / path).read_text(encoding='utf-8'))
            assert test in {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}, f'{path}::{test}'
    workflows = '\n'.join(path.read_text(encoding='utf-8') for path in (ROOT / '.github' / 'workflows').glob('*.yml'))
    jobs = re.findall(r'jobs? "([^"]+)"', PAGE)
    assert len(jobs) >= 4
    for job in jobs:
        assert f'name: {job.removesuffix(" ...")}' in workflows, job


def test_the_limits_it_states_are_those_of_the_code():
    for path in ('verifier/rf_verify.py', 'tools/rf_export_evidence.py'):
        limit = re.search(r'^MAX_MEMBER_BYTES = (\d+) \* 1024 \*\* 3$', (ROOT / path).read_text(encoding='utf-8'), re.M)
        assert limit and f'A bundle can hold {limit[1]} GiB of entries' in PAGE, path
    memory = re.search(r'tests/scale\.py --at-most-mib (\d+) 1000000$', (ROOT / '.github' / 'workflows' / 'validation.yml').read_text(encoding='utf-8'), re.M)
    assert memory and f'takes more than {memory[1]} MiB' in PAGE


def test_the_documents_a_buyer_reads_first_lead_to_it():
    for path, link in {'README.md': 'docs/VALIDATION.md', 'docs/EVALUATION.md': 'VALIDATION.md',
                       'docs/INDEPENDENT-REVIEW-SCOPE.md': 'VALIDATION.md'}.items():
        assert f']({link}' in (ROOT / path).read_text(encoding='utf-8'), path
