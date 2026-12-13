# Changelog

Every release is listed here with what changed and what users need to do. Security fixes
name the vulnerability and its identifier (CVE or GitHub advisory) when there is one.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0]

First release as a package of its own. The code is the independent verifier from
RightsFrames (`verifier/` in RightsFrames-Termux), unchanged, now installable with
`pip install rightsframes-verify`.

### Added
- The `rightsframes-verify` command and `python -m rightsframes_verify`: evidence bundles
  (`rf.evidence.v1` to `v4`), receipts (`--receipt`) and append-only proofs
  (`--consistency`), with anchor pins, key pins and witnesses.
- `python -m rightsframes_verify.rf_timestamp` (RFC 3161 time-stamps with revocation
  evidence) and `python -m rightsframes_verify.rf_cose` (COSE Receipts, RFC 9942).
- Tests on genuine evidence from a RightsFrames node, signature suites v5 and v6
  (`tests/fixtures/`), with tampering and hostile-input cases.
- CI on Linux, Windows and macOS, CodeQL, OpenSSF Scorecard, and releases published to
  PyPI by trusted publishing with build provenance.

### Upgrading
- Nothing to change for RightsFrames users: the command takes the same arguments and
  gives the same exit codes as `verifier/rf_verify.py`.
