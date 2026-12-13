# Security policy

This package decides whether evidence can be trusted, so a flaw that lets forged or
altered evidence pass, or that crashes the verifier on hostile input, is a vulnerability.

## Reporting a vulnerability

Please report it privately, not in a public issue:

- **GitHub:** the [Security tab](https://github.com/cloydRightsFrames/rightsframes-verify/security/advisories/new)
  → *Report a vulnerability* (private to the maintainer).
- **Email:** charlieloydrightsframes2027@gmail.com

Include what you ran, what you expected, what happened, and a file that shows it if you
can. You will get a reply within 14 days, usually much sooner. Once a fix is ready it is
released, and a GitHub security advisory (with a CVE where one applies) credits you
unless you prefer otherwise. Please give us a reasonable time to fix it before you
publish; 90 days is the default, sooner when a fix is out.

## Supported versions

The newest release gets security fixes. Older releases do not; upgrade with
`pip install --upgrade rightsframes-verify`.

## What is in scope

- `rightsframes_verify/`: the bundle, receipt and consistency verifier, witness and
  checkpoint checks, SLH-DSA, RFC 3161 and COSE Receipt verification.
- This repository's release process (workflows, published packages).

RightsFrames itself (the node, its API and its website) has its own policy:
https://github.com/cloydRightsFrames/RightsFrames-Termux/blob/main/SECURITY.md
