#!/usr/bin/env python3
"""Says whether rightsframes.online shows the front page in this folder: python site/check.py

The site takes the page from `main` on GitHub by itself (worker.mjs), within half an hour of a
merge. A plain comparison would always find a difference, because Cloudflare changes the HTML
it serves on every visit; this one leaves those changes out.
"""
from __future__ import annotations

import html
import re
import urllib.request
from pathlib import Path

PAGE = 'https://rightsframes.online/'
# What Cloudflare puts in: scripts of its own (a bot check, a visitor counter), and mail
# addresses hidden behind a key that changes, in links and in the text.
SCRIPT = re.compile(r'<script\b(?:(?!</script>).)*?(?:/cdn-cgi/|__CF\$cv\$params|cloudflareinsights\.com)'
                    r'(?:(?!</script>).)*</script>', re.S)
MAIL_LINK = re.compile(r'/cdn-cgi/l/email-protection#([0-9a-f]+)')
MAIL_TEXT = re.compile(r'<(a|span)\b[^>]*\bdata-cfemail="([0-9a-f]+)"[^>]*>.*?</\1>', re.S)


def shown(code: str) -> str:
    """A hidden mail address: the first byte is the key of the others."""
    key, *rest = bytes.fromhex(code)
    return bytes(byte ^ key for byte in rest).decode('utf-8', 'replace')


def same(text: str) -> str:
    """A page as it was made: without what Cloudflare adds, and without a care for white space."""
    text = MAIL_LINK.sub(lambda found: 'mailto:' + shown(found.group(1)), SCRIPT.sub('', text))
    return ' '.join(html.unescape(MAIL_TEXT.sub(lambda found: shown(found.group(2)), text)).split())


def main() -> int:
    request = urllib.request.Request(PAGE, headers={'User-Agent': 'rf-site-check', 'Cache-Control': 'no-cache'})
    with urllib.request.build_opener().open(request, timeout=30) as answer:
        live, stamp = answer.read().decode('utf-8', 'replace'), answer.headers.get('x-rf-served-by') or 'no stamp'
    if same(live) == same((Path(__file__).parent / 'index.html').read_text(encoding='utf-8')):
        print(f'LIVE: rightsframes.online shows the front page in this folder ({stamp}).')
        return 0
    print(f'NOT LIVE: rightsframes.online shows another front page than the one in this folder ({stamp}).')
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
