"""legal/sign_declaration.py: the owner's declaration is signed by a person, once, and on record."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rf_backup import entries, on_a_terminal  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'legal' / 'sign_declaration.py'
FORM = ROOT / 'legal' / 'OWNERSHIP-DECLARATION.md'
CLAIMS, TOOLS, PLACE, NAME = b'or who and why: ', b'or which ones: ', b'(city and state)? ', b'signs nothing: '
pytestmark = pytest.mark.skipif(os.name == 'nt', reason='a terminal of its own needs POSIX')


@pytest.fixture
def phone(tmp_path):
    """A node with one entry, and the environment of its owner's shell."""
    env = {**os.environ, 'HOME': str(tmp_path), 'RF_DATA_DIR': str(tmp_path / 'rightsframes-data'), 'TZ': 'EST5'}
    code, screen = on_a_terminal([sys.executable, '-c', "from core import rf_core; rf_core.init_db(); rf_core.append_entry('e', {})"],
                                 {**env, 'PYTHONPATH': str(ROOT)})
    assert code == 0, screen
    return env


def sign(env, *answers):
    return on_a_terminal([sys.executable, str(TOOL)], env, *zip((CLAIMS, TOOLS, PLACE, NAME), answers))


def signed(env):
    folder = Path(env['HOME']) / '.rightsframes' / 'legal'
    return sorted(folder.iterdir()) if folder.exists() else []


def test_the_typed_name_signs_a_complete_copy_and_the_ledger_holds_its_hash(phone):
    code, screen = sign(phone, 'no', 'none', 'Springfield, Illinois', 'charlie loyd')
    assert code == 0, screen
    assert 'any rights they have or may have in the Project' in ' '.join(screen.split())  # it was there to read
    [path] = signed(phone)
    text = path.read_text(encoding='utf-8')
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    assert '- [x] No employer,' in text and '- [x] None.' in text and text.count('- [ ]') == 2
    assert 'Signature: /s/ Charlie Loyd' in text and 'Place: Springfield, Illinois' in text and '____' not in text.split('Signature:')[1]
    today = dt.datetime.now(dt.timezone(dt.timedelta(hours=-5)))
    assert re.search(rf'^Date: {today:%Y-%m-%d}  Place', text, re.M) and re.search(r'at \d{4}-\S+-05:00\.', text)
    # Apart from the answers it is the declaration, word for word.
    form = FORM.read_text(encoding='utf-8').split('\n---\n')[1]
    blank = re.sub(r'\n\nSigned electronically: .*', '', text.split('\n---\n')[1].replace('[x]', '[ ]'))
    blank = blank.replace('/s/ Charlie Loyd', '_' * 32)
    assert re.sub(r'Date: .*', 'Date', blank).split() == re.sub(r'Date: .*', 'Date', form).split()

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    entry = entries(Path(phone['RF_DATA_DIR']))[-1]
    payload = json.loads(entry[3])
    assert entry[2] == 'legal.declaration' and payload['sha256'] == digest and payload['covers'] in text
    assert 'Springfield' not in entry[3] and 'Loyd' not in entry[3]  # the hash alone
    assert f'declaration {payload["covers"]} signed ' in screen and digest in screen


def test_the_hash_of_a_copy_cannot_be_used_to_guess_the_answers_in_it(phone):
    numbers = []
    for _ in range(2):
        code, screen = sign(phone, 'no', 'none', 'Springfield', 'Charlie Loyd')
        assert code == 0, screen
        numbers += re.findall(r'gives nothing in it away: ([0-9a-f]{32})$', signed(phone)[-1].read_text(encoding='utf-8'), re.M)
        assert numbers and numbers[-1] not in screen and numbers[-1] not in entries(Path(phone['RF_DATA_DIR']))[-1][3]
        time.sleep(1.1)  # the file names count in seconds
    assert len(set(numbers)) == 2, numbers


def test_exceptions_and_other_tools_are_written_down(phone):
    code, screen = sign(phone, 'Acme Ltd, from a contract of 2025', 'ChatGPT', 'Springfield', 'Charlie Loyd')
    assert code == 0, screen
    text = signed(phone)[0].read_text(encoding='utf-8')
    assert '- [x] Exceptions, with details: Acme Ltd, from a contract of 2025' in text and '- [x] These: ChatGPT' in text
    assert '- [ ] No employer,' in text and '- [ ] None.' in text


def test_enter_alone_is_no_answer_to_a_question(phone):
    code, screen = on_a_terminal([sys.executable, str(TOOL)], phone, (CLAIMS, ''), (CLAIMS, 'no'), (TOOLS, ''),
                                 (TOOLS, 'none'), (PLACE, ''), (PLACE, 'Springfield'), (NAME, 'Charlie Loyd'))
    assert code == 0 and len(signed(phone)) == 1, screen


@pytest.mark.parametrize('answers', [('no', 'none', 'Springfield', 'yes'), ('no', 'none', 'Springfield', ''),
                                     ('no', 'none', '\x04')])  # the last one: Ctrl+D
def test_without_the_full_name_nothing_is_signed_or_recorded(phone, answers):
    code, screen = sign(phone, *answers)
    assert code == 1 and 'NOT SIGNED' in screen, screen
    assert signed(phone) == [] and len(entries(Path(phone['RF_DATA_DIR']))) == 1


def test_a_program_cannot_sign_it(phone, monkeypatch):
    import subprocess
    done = subprocess.run([sys.executable, str(TOOL)], env=phone, input='no\nnone\nSpringfield\nCharlie Loyd\n', text=True,
                          capture_output=True, check=False)
    assert done.returncode == 1 and 'A person signs this' in done.stderr and signed(phone) == []


def test_without_a_node_it_is_signed_and_says_that_no_ledger_has_it(phone):
    code, screen = sign({**phone, 'RF_DATA_DIR': phone['HOME'] + '/elsewhere'}, 'no', 'none', 'Springfield', 'Charlie Loyd')
    assert code == 0 and 'in no ledger yet' in screen and len(signed(phone)) == 1, screen
