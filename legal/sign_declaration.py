#!/usr/bin/env python3
"""Read, complete and sign legal/OWNERSHIP-DECLARATION.md:  python legal/sign_declaration.py

It shows the declaration, asks what only the owner can answer, and takes the typed full name as
the signature. Nothing is signed, written or recorded unless that name is typed at the end.

The signed copy stays out of the repository, in ~/.rightsframes/legal, where every backup takes it
along (rf backup). Its SHA-256, and nothing of its text, goes into the ledger: the next anchor
signs it, and outside authorities time-stamp that anchor. The text is public but for a few short
answers, so a random number in the copy keeps them from being guessed with the help of its SHA-256.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import secrets
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORM = ROOT / 'legal' / 'OWNERSHIP-DECLARATION.md'
SIGNED = Path(os.environ.get('RF_STATE_DIR') or Path.home() / '.rightsframes') / 'legal'
RULE = '\n---\n'
NONE = ('n', 'no', 'none')


class Unsigned(Exception):
    """The reason why nothing was signed."""


def on_screen(text: str, width: int = 78) -> str:
    """The declaration as plain paragraphs for a narrow terminal, with the same words."""
    blocks = re.split(r'\n\s*\n|\n(?=\s*- )', text.strip())
    shown = []
    for block in blocks:
        first = re.match(r'\s*(\d+\. |- (?:\[.\] )?)?', block)
        line = re.sub(r'[*`]', '', ' '.join(block.split()))
        indent = ' ' * len(first[1] or '') if first else ''
        shown.append(textwrap.fill(line, width, subsequent_indent=indent, break_long_words=False))
    return '\n\n'.join(shown)


def fill(form: str, old: str, new: str) -> str:
    if form.count(old) != 1:
        raise Unsigned(f'{FORM.name} has changed and no longer has the line "{old[:40]}"')
    return form.replace(old, new)


def answer(question: str, needed: bool = True) -> str:
    """What is typed. Enter alone answers nothing in a legal paper, so the question comes again."""
    while True:
        print()
        typed = ' '.join(input(question).split())
        if typed or not needed:
            return typed


def complete(form: str) -> str:
    """The declaration with the owner's answers and signature."""
    match = re.search(r'^Name: (.+)$', form, re.M)
    if not match:
        raise Unsigned(f'{FORM.name} names no signer')
    name = match[1].strip()
    claims = answer('Does an employer, client, school or anyone else have a claim to RightsFrames?\n'
                    'Type no, or who and why: ')
    if claims.lower() in NONE:
        form = fill(form, '- [ ] No employer,', '- [x] No employer,')
    else:
        form = fill(form, '- [ ] Exceptions, with details: ' + '_' * 46, f'- [x] Exceptions, with details: {claims}')
    tools = answer('Did AI tools other than Claude Code and Copilot Autofix write code or text in it\n'
                   '(ChatGPT, Codex, Gemini, Qwen and the like)? Type none, or which ones: ')
    if tools.lower() in NONE:
        form = fill(form, '- [ ] None.', '- [x] None.')
    else:
        form = fill(form, '- [ ] These: ' + '_' * 46, f'- [x] These: {tools}')
    place = answer('Where are you now (city and state)? ')
    typed = answer('If all of it is true, sign it: type your full name as it stands above.\n'
                   'Anything else signs nothing: ', needed=False)
    if typed.casefold() != name.casefold():
        raise Unsigned('the name was not typed')
    now = dt.datetime.now().astimezone()
    form = fill(form, 'Signature: ' + '_' * 32, f'Signature: /s/ {name}')
    return fill(form, 'Date: ' + '_' * 20 + '  Place: ' + '_' * 20,
                f'Date: {now:%Y-%m-%d}  Place: {place}\n\n'
                f'Signed electronically: the signer read this text on a terminal and typed the name above '
                f'as the signature, at {now.isoformat(timespec="seconds")}. Random number, so that this '
                f"copy's SHA-256 gives nothing in it away: {secrets.token_hex(16)}")


def record(covers: str, digest: str, commit: str) -> int | None:
    """The entry in the ledger of this machine's node, or None where there is no node."""
    os.environ.setdefault('RF_DATA_DIR', str(Path.home() / 'rightsframes-data'))
    if not (Path(os.environ['RF_DATA_DIR']) / 'ledger.db').is_file():
        return None
    sys.path.insert(0, str(ROOT))
    from core import rf_core
    return rf_core.append_entry('legal.declaration', {
        'schema': 'rf.legal-declaration.v1', 'document': 'legal/OWNERSHIP-DECLARATION.md', 'covers': covers,
        'commit': commit, 'sha256': digest})['id']


def main() -> int:
    if len(sys.argv) > 1:
        print(__doc__)
        return 0 if sys.argv[1] in ('-h', '--help') else 1
    if not sys.stdin.isatty():
        print('A person signs this: run it in a terminal.', file=sys.stderr)
        return 1
    head, form, _ = FORM.read_text(encoding='utf-8').split(RULE)
    covers = re.search(r'\bv\d+\.\d+\.\d+\b', head)[0]
    commit = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                            check=False).stdout.strip() or 'unknown'
    print(on_screen(head.split('\n\n')[1] + '\n\n' + form))
    try:
        signed = complete(form)
    except (Unsigned, EOFError, KeyboardInterrupt) as exc:
        print(f'\nNOT SIGNED: {exc or "stopped"}. Nothing was written.')
        return 1
    text = head.split('\n\n')[0] + '\n\n' + head.split('\n\n')[1] + f'\nRepository commit: {commit}\n{RULE}{signed}'
    SIGNED.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = SIGNED / f'OWNERSHIP-DECLARATION-{covers}-{dt.datetime.now():%Y%m%dT%H%M%S}.md'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write(text)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f'\nSIGNED. The signed copy: {path}')
    try:
        entry = record(covers, digest, commit)
        print(f'In the ledger as entry {entry}; the next anchor signs it.' if entry
              else 'No node on this machine, so its SHA-256 is in no ledger yet.')
    except Exception as exc:  # the signature stands, whatever the ledger says
        print(f'Not in the ledger: {exc}')
    print(f'\nSend Claude this line:\ndeclaration {covers} signed {dt.date.today()}, SHA-256 {digest}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
