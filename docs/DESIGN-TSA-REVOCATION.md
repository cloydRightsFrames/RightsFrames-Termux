# Design: revocation checks for time-stamp certificates

Status: decided 2026-12-11; built 2026-12-12 (rf-daily 1.4.0, buyer check 1.6.0). Item 9
of the independent-review plan. **Decision:** capture revocation evidence for each TSA
certificate when the token is fetched, publish it with the token, and check it offline.
Do not query revocation services when verifying.

## As built: where it differs from the design below

- **Where evidence is published.** `revocation/<seq>-<host>.ocsp` or `.crl`, not beside
  the token in `timestamps/`. Buyer checks before 1.6.0 fail any file in `timestamps/`
  that is not a token, so evidence there would have made every older checkout report the
  live record as broken. In a directory of its own, an older check lists it as "not
  checked" and still passes; 1.6.0 treats `revocation/` as append-only, like the rest.
- **Pre-generated responses.** Large CAs (DigiCert among them) sign OCSP responses ahead
  of time and serve them for days, so the response fetched right after a token can have
  a `producedAt` before its `genTime` and must be refused (it says nothing about the
  certificate at that time). Retrying is therefore the normal path, not a fallback:
  every run copies the tokens published in the last 15 days without evidence out of the
  branch and looks for evidence again (`rf_timestamp_anchor.py --published-dir`,
  `--have-evidence-file`), asking each address once for all of them.
- **Looking for longer than 7 days (rf-daily 1.6.0).** Evidence must date from within 7
  days of its token, but may be fetched later. In practice DigiCert's evidence is always
  its CRL, issued once a week, so a daily run could first see the one that covers a token
  when that token was a few minutes too old to be looked at. Runs now look for 14 days.
- **`thisUpdate`, not `producedAt`, must follow `genTime`.** The design below bounds
  `producedAt`. But an OCSP status is known correct as of `thisUpdate` (RFC 6960
  section 2.4), and a responder can sign a new response (`producedAt`) from status it
  cached earlier; a revocation between that `thisUpdate` and `genTime` would not show.
  The verifier requires `genTime <= thisUpdate <= genTime + 7 days`, as it does for a
  CRL's `thisUpdate`, and `thisUpdate <= producedAt`.
- **No OCSP nonce.** Freshness comes from `genTime <= thisUpdate`: no response with
  status from before the token can pass, so replaying an older one gains nothing, and
  RFC 5019 responders (the CAs here) ignore nonces anyway. A response must answer for
  exactly one certificate and carry no critical extension.
- **SHA-256 CertIDs.** The design below asks with a SHA-1 CertID, as RFC 5019 had it.
  RFC 9919 (July 2026) obsoletes RFC 5019 and has clients use SHA-256, so the node asks
  with SHA-256 only. A responder that cannot answer that leaves the CRL, which both
  configured authorities publish, and the 7-day retries.
- **Who signed is decided by the signature.** A ResponderID by key is a SHA-1 hash, and
  the verifier's own code never computes SHA-1, so it tries the issuer and each
  certificate the response carries and takes the one whose key verifies it (by name, the
  candidates are narrowed first). To match the CertID, it has `cryptography` hash the
  issuer's name and key with whatever algorithm the CertID names, SHA-1 in practice:
  those hashes identify the certificate, they do not authenticate anything, and the
  response's signature must be SHA-256 or stronger.
- **CRLs are not deduplicated.** A CRL fallback is published per token, as
  `revocation/<seq>-<host>.crl`. The configured TSAs' CRLs are under 1 KB, and git stores
  the same file once; `crl/<sha256>.crl` with references can follow if that changes.
- **Stricter than the design.** A CRL whose issuing distribution point names a
  distribution point covers only certificates that name it (RFC 5280 section 6.3.3), so
  a partition for other certificates is refused, as is a delta CRL however its indicator
  is marked. An invalidity date (RFC 5280 section 5.3.2) at or before `genTime` fails the
  token like a revocation at that time would. Both kinds of failure raise `RevokedError`,
  and the capture tool then never keeps the token at all; rf-daily reports it as needing
  attention, since a published token cannot be withdrawn.
- **Counting.** A token whose certificate was revoked after `genTime` for a key
  compromise does not count at all (the other authority's token for the same anchor
  still does). Tokens from before capture began are reported as details, not warnings,
  so the live record keeps passing; a token made after capture began that never got
  evidence within 7 days is a warning. With `--require-revocation-evidence`, tokens
  without evidence are not counted (rather than failing the whole check), so the
  stricter check stays usable on a record that began before capture; it fails when no
  token has evidence.
- **What it cannot show.** Evidence is captured once, within 7 days of the token: a
  revocation after that is never seen, and the evidence is not bound into the token's
  signature. Someone holding an authority key whose compromise was not yet revoked could
  make a token dated in the past and attach genuine evidence from that week, or none.
  What stands against that is outside this check: each anchor is time-stamped by two
  independent authorities, both of whose keys would have to be held, and `--since` shows
  that nothing published before an earlier check was changed afterwards.

## What is checked today

`verifier/rf_timestamp.py` checks each RFC 3161 token:

- the DER and the CMS signed attributes;
- the RFC 3161 section 2.3 rules for the signing certificate (one critical
  `id-kp-timeStamping` extended key usage, and a key usage that allows signing);
- a chain to the TSA roots pinned in `verifier/tsa-roots.pem`;
- that every certificate in the chain was within its validity period at the token's
  `genTime`;
- the signature itself.

It does **not** check whether the TSA's certificate was revoked.

## Why revocation matters for time-stamps

A TSA whose key is compromised can be made to sign tokens with any `genTime`, including
times in the past. Its CA then revokes the certificate, often with reason
`keyCompromise`. RFC 3161 section 4 notes that tokens from a compromised key are no
longer trustworthy unless other evidence shows they were made before the compromise.
Without a revocation check, the verifier would accept tokens from a key everyone knows
is compromised.

## Why not check online at verification time

| Concern | Online check (OCSP or CRL when verifying) | Evidence captured at fetch time |
|---|---|---|
| Reproducible result | No: the answer depends on when you ask | Yes: the same files give the same result for everyone, forever |
| Works offline (buyer, court, air-gapped auditor) | No | Yes |
| Expired certificates | CAs stop serving status for expired certificates, so old tokens become uncheckable | The response was captured while the certificate was current |
| Privacy | Tells the CA which token is being checked, and when | Fetched once by the node |
| Evidence that the certificate was good *at the token's time* | Indirect | Direct: an OCSP response produced shortly after `genTime` saying `good` |

The long-term-validation profiles (CAdES-LT and -LTA, and RFC 4998's `cryptoInfos`) take
the same approach: they collect revocation data close to signing time and keep it with
the evidence.

## Design

### Capture (node, `tools/rf_timestamp_anchor.py`)

Right after a token verifies:

1. Take the signing certificate and its issuer from the token's certificates, and the
   pinned roots.
2. Ask the issuer's OCSP responder, from the certificate's Authority Information Access,
   per RFC 6960 and RFC 5019: an HTTP POST with a SHA-1 `CertID`, as RFC 5019 requires
   of responders, and a nonce when the responder supports one. Retry with a GET.
3. If there is no OCSP URL or no good answer, download the CRL from the certificate's CRL
   distribution point instead.
4. Verify the response with the independent verifier before keeping it.
5. Write it beside the token:
   - `timestamps/<seq>-<host>.ocsp` (DER `OCSPResponse`); or
   - `timestamps/crl/<sha256>.crl`, published once per distinct CRL and referenced by
     hash from `timestamps/<seq>-<host>.crlref`.
6. A responder that cannot be reached does not stop the daily run. The token is kept,
   the run reports `revocation evidence: missing`, and the next run retries for tokens
   newer than seven days.

### Verification (`verifier/rf_timestamp.py`, MIT)

**An OCSP response is accepted when:**
- its `responseStatus` is `successful` and it is a `BasicOCSPResponse`;
- it was signed by the issuing CA itself, or by a delegated responder certificate that
  the issuing CA issued with `id-kp-OCSPSigning` and that was valid at `producedAt`;
- the `CertID` matches the token's signing certificate: issuer name hash, issuer key hash
  and serial number;
- `thisUpdate ≤ producedAt` and `genTime ≤ producedAt ≤ genTime + 7 days` (configurable).
  That means it speaks about the certificate after the token was made and soon enough
  that a compromise in between is unlikely.

**The status decides the outcome:**
- `good`: the token passes the revocation check.
- `revoked` with `revocationTime ≤ genTime`: the token fails.
- `revoked` after `genTime`: the token passes, with a warning. With reason
  `keyCompromise`, the warning says the compromise may predate the revocation, and the
  token counts only if the other TSA's token for the same anchor passes.
- `unknown`: the token fails.

**A CRL** is checked the same way: signed by the issuer, with `thisUpdate ≥ genTime`,
and the certificate's serial not listed with a revocation date at or before `genTime`.

### Reporting (`tools/rf_buyer_check.py`)

- The `timestamps` check states how many tokens carry revocation evidence and its
  result.
- Tokens without evidence (all tokens before this ships, and any fetch that failed)
  produce a warning, not a failure, unless the buyer passes
  `--require-revocation-evidence`.
- The JSON report lists, for each token, `revocation: good | revoked-after | missing`,
  with the responder and `producedAt`.

### Tests

`tests/tsa_stub.py` already issues tokens from a test CA. It gains an OCSP responder,
built with `cryptography.x509.ocsp.OCSPResponseBuilder`, and a CRL. The tests cover:

- a `good` response;
- revoked before `genTime`, and revoked after `genTime` with `keyCompromise`;
- `unknown`;
- a responder not authorized by the CA, and a delegated responder without the extended
  key usage;
- a `CertID` for another certificate;
- `producedAt` before `genTime`, and more than seven days after it;
- a tampered signature;
- a CRL that lists the serial;
- an unreachable responder, which still keeps the token;
- old tokens without evidence, which warn.

### Interaction with evidence records

At each renewal ([DESIGN-TIMESTAMP-RENEWAL.md](DESIGN-TIMESTAMP-RENEWAL.md)), the
captured responses and the TSA chain go into the RFC 4998 `cryptoInfos` of the archive
time-stamp. The proof that the old TSA was good at its time travels with the evidence.

## Cost

- One OCSP request per TSA per day; about 1.5 to 2 KB per response published.
- Verification adds no network access.

## Delivery

One PR, after the witness and inventory PRs merge. It touches:
- `tools/rf_timestamp_anchor.py` (capture);
- `verifier/rf_timestamp.py` (verification);
- `termux/rf-daily.sh` (publishes `*.ocsp` and `crl/`);
- `tools/rf_buyer_check.py` (reporting, `--require-revocation-evidence`);
- `tests/tsa_stub.py` and the tests above;
- `docs/EVIDENCE-BUNDLE-SPEC.md` and the CBOM, because OCSP uses SHA-1 `CertID`s as
  identifiers. The CBOM lists that as non-security use.
