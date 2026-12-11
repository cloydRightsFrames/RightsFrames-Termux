# Design: revocation checks for time-stamp certificates

Status: decided, 2026-12-11. Item 9 of the independent-review plan. **Decision:** capture
revocation evidence for each TSA certificate when the token is fetched, publish it with
the token, and check it offline. Do not query revocation services when verifying.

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
