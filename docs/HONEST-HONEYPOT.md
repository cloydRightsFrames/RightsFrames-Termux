# RightsFrames Honest Honeypot — controlled prototype

Status: prototype primitives only; not enabled on the public API.

This feature is limited to systems Rights Frames owns or is expressly authorized to
test. It is not a legal evidence guarantee or a substitute for independent review.

## Included
- Domain-separated SHA-256 commitment binding answer, real/decoy classification,
  context, random 256-bit salt and nonce. Only digest and non-sensitive metadata enter
  the existing hash-chained RightsFrames ledger.
  The entry carries no separate context hash and no answer length.
- Offline reveal verification; edits to answer, classification or context fail.
- Cryptographically random weighted real/decoy selection.
- Interaction events restricted to three fixed door IDs and enumerated outcomes.
  No IP addresses, cookies, user-agent strings or arbitrary URLs are accepted.
  Resource and canary IDs are limited to 1-96 characters of `A-Za-z0-9_-`.
- Canary content-digest registration with optional RightsFrames signed ledger anchor.

## Evidence and limitations
The reveal object contains the answer and salt. This module does not persist it; retain
it in an owner-controlled secret manager or encrypted evidence vault. Losing it makes
reveal impossible. A ledger anchor is not itself an RFC 3161 timestamp or an outside
witness. Use the existing timestamp and witness workflows and retain their original
tokens and statements separately.

## Deployment guardrails
1. Dedicated test hostname or strict allowlist on systems under operator control.
2. Exclude authenticated customers and known-good automation from experiments.
3. No retaliation, credential collection, execution of visitor-supplied code, or real
   customer data in decoys.
4. Publish a privacy notice covering purpose, data categories, retention, lawful basis
   and contact route; obtain counsel review.
5. Define retention/deletion; independently protect any operational logs outside this
   module.
6. Commission independent security review before production enablement.

## API status
Library prototype in core/rf_honeypot.py. It is intentionally not wired into core/app.py,
creates no public routes and changes no existing API behavior. Next integration phase
must add separately scoped authenticated endpoints after review of auth scopes,
deployment topology, privacy notice and timestamp/witness pipeline.

## Tests
Run: python -m pytest -q tests/test_rf_honeypot.py
