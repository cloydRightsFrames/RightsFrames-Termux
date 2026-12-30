# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| Latest release (`v0.8.x`) | Yes: security fixes are released as a new patch version |
| Older releases | No: upgrade to the latest release |

Every release can be verified independently, without trusting this
repository's owner: see [docs/EXTERNAL-VERIFICATION.md](docs/EXTERNAL-VERIFICATION.md).

## Reporting a vulnerability

If you find a real flaw in the hash-chain, anchor, or signature logic —
something that lets a tampered ledger or evidence bundle pass verification —
report it privately. Do not open a public issue.

Email: charlieloydrightsframes2027@gmail.com

Include:

- The specific claim being broken (e.g., "content-hash chain fails to detect X")
- A minimal reproduction, ideally a script like the attacks in
  `tools/rf_demo.py` or the tests in `tests/`
- Your assessment of severity
- Whether and when you intend to publish

## What happens next

1. Acknowledgement within 5 days.
2. An assessment (confirmed or not, and severity) within 14 days of the
   acknowledgement.
3. For a confirmed flaw, a fix released as soon as it is ready, with a
   regression test that proves the attack is now detected, and a GitHub
   security advisory crediting you unless you prefer otherwise.
4. Coordinated disclosure: please allow up to 90 days from your report, or
   the release of the fix if sooner, before publishing details.

This is a solo project, not a funded security team; the timelines above are
commitments, not marketing.

## Scope

In scope:

- The ledger, its anchors, keys and API (`core/`)
- The independent verifier (`verifier/`) and everything that exports or checks evidence
  (`tools/rf_export_evidence.py`, `tools/rf_buyer_check.py` and the other `tools/`)
- The node on a phone (`termux/`): the daily run, publishing, backups, recovery, kits
- Releases: `tools/verify_release_external.sh`, `tools/rf_release_sbom.py`,
  `tools/verify_supply_chain_policy.py` and the workflows that build and attest them
- The container images and their runtime hardening (`core/Dockerfile`,
  `core/docker-compose.yml`, `deploy/`)
- The website's Worker (`site/worker.mjs`)

Out of scope: flaws of FastAPI, Starlette or other packages themselves (report those
upstream). Test on a node of your own: attacks on the maintainer's phone, on
api.rightsframes.online or on anyone else's node are not authorised by this policy.

## The project website

rightsframes.online is a static page served through Cloudflare. Its source is
[`site/index.html`](site/index.html), and `tests/test_published_facts.py` fails when the
page says something about the code that is no longer true. The Worker that serves it
([`site/worker.mjs`](site/worker.mjs)) takes the page from `main` every 15 minutes, so a change
of the website needs the same approvals and checks as a change of the code, and no key. Its
Content-Security-Policy allows `'unsafe-inline'` in `script-src` for one reason:
Cloudflare's bot check (JavaScript detections) arrives as an inline script that
Cloudflare adds to the page, and it cannot be switched off while Bot Fight Mode is
on. The page's own HTML has no inline scripts. Report anything else you find on the
site as described above.

What a visit leaves behind, seen with a browser on 29 December 2026: the site has no forms and
stores nothing itself. Cloudflare adds two scripts. The bot check keeps its result in the cookie
`cf_clearance`, which Cloudflare calls
[strictly necessary](https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/).
[Web Analytics](https://www.cloudflare.com/web-analytics/) counts visits and measures how fast
pages load; it uses no cookies and, says Cloudflare, does not fingerprint visitors. Cloudflare,
and DreamHost for the pages it hosts, can see the address each request comes from, as every web
server can.
