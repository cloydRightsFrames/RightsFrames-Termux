# Design: renewing time-stamps before their algorithms fail (RFC 4998)

Status: proposed, 2026-12-11. Item 5 of the independent-review plan. It needs review
before implementation, because no public post-quantum time-stamping authority is
established yet.

## The problem

Every pinned anchor gets RFC 3161 time-stamp tokens from two public time-stamping
authorities (TSAs), DigiCert and Sectigo (`tools/rf_timestamp_anchor.py`, verified by
`verifier/rf_timestamp.py`). A token is the only evidence in the record of *when* an
anchor existed that does not rest on the node's own clock.

Those tokens are signed with RSA or ECDSA. Three things can end their worth:

1. **Algorithm transition.** NIST IR 8547 (final, 27 October 2026) deprecates RSA and
   ECDSA after 2030 and disallows them after 2035.
2. **A cryptographically relevant quantum computer.** Once one exists, anyone with it
   can mint an RSA- or ECDSA-signed token claiming any time. A token made before then is
   still honest, but nothing in the token itself lets a verifier tell it from a forgery
   made after.
3. **Certificate end of life, or key compromise.** TSA certificates expire, and a TSA key
   can be compromised. Revocation is covered in [DESIGN-TSA-REVOCATION.md](DESIGN-TSA-REVOCATION.md).

The record has a partial defense today. Tokens are published once, in the git history
of `rf-node-pins`, and a buyer who ran `rf_buyer_check --since COMMIT` before a forgery
existed holds a commit that fixes them. That protects only buyers who checked early. It
does nothing for a court or an auditor who first sees the record in 2040.

The standard remedy is to **renew** the evidence while its algorithms are still strong:
time-stamp the old token itself with a newer, stronger algorithm. The new time-stamp
then proves the old token existed at a time when it could not have been forged. RFC 4998
(Evidence Record Syntax, ERS) specifies how.

## RFC 4998 in brief

An `EvidenceRecord` protects one or more data objects with an `ArchiveTimeStampSequence`:

- An **`ArchiveTimeStamp`** is an RFC 3161 token, optionally with a `reducedHashtree`.
  The reduced hash tree lets one token cover many data objects: each object carries only
  its path to the root the token signed.
- An **`ArchiveTimeStampChain`** is a list of archive time-stamps that all use one hash
  algorithm. **Time-stamp renewal** (RFC 4998 section 5.2) appends a new archive time-stamp
  over the hash of the previous one's time-stamp. Do this before the previous TSA's
  signature algorithm or certificate becomes untrustworthy.
- An **`ArchiveTimeStampSequence`** is a list of chains. **Hash-tree renewal** (section
  5.3) starts a new chain with a new hash algorithm. It hashes the data objects again,
  together with the whole previous sequence. Do this before the old hash algorithm
  weakens.
- Verification (section 5.3) checks each archive time-stamp against the one before it.
  It also checks that every token was valid at the time the next renewal was made, using
  the certificates and revocation data stored in `cryptoInfos`.

ERS is established. RFC 6283 is the XML form, and ETSI's preservation standards build
on it. BouncyCastle ships an implementation (`org.bouncycastle.tsp.ers`) that can serve
as an interoperability reference.

## Design for RightsFrames

### Data objects

One data object per pinned anchor: the 32-byte anchor hash, and the DER of each of its
published tokens. The anchor hash is already what the tokens time-stamp. Including the
tokens in the object means a renewal covers them too, so the evidence that they existed
early is itself preserved.

### Evidence records

- One `EvidenceRecord` (DER) per anchor, published as
  `timestamps/evidence/<seq>.ers` on `rf-node-pins`.
- Published once and never changed, like the other published files. A renewal publishes
  a new version as `timestamps/evidence/<seq>.<n>.ers`, where `n` counts renewals. The
  buyer check reads the highest `n`, and every earlier version stays in the history.
- The first archive time-stamp of each record is the anchor's existing token, with no
  reduced hash tree. Today's tokens become ERS records without asking any TSA again.

### Renewal

Renewal is batched: one new token per renewal run covers every anchor.

1. For each anchor, take the hash of the newest archive time-stamp's `timeStamp` field.
   This is a time-stamp renewal; the chain's hash algorithm stays SHA-256.
2. Build a hash tree of those hashes (RFC 4998 section 4.2 ordering), and ask the
   post-quantum TSAs to time-stamp its root. Require at least one TSA, and accept two.
3. Append to each record an archive time-stamp holding the new token and that anchor's
   reduced hash tree. Store the old TSA's certificate chain and revocation responses in
   `cryptoInfos`.
4. Verify every new record with the independent verifier before publishing it.

`tools/rf_ers.py` gets three commands: `build` (wrap existing tokens), `renew`
(steps 1 to 4) and `verify`. The verifier code (`verifier/rf_ers.py`) is MIT and shares
nothing with the node, like `rf_timestamp.py`. The buyer check reports, for each anchor,
the strongest algorithm in its newest renewal, and the quantum posture counts an anchor
as post-quantum time-stamped once a post-quantum archive time-stamp covers it.

Hash-tree renewal (section 5.3) is needed only if SHA-256 weakens. It is designed with
suite v7 ([DESIGN-SUITE-V7.md](DESIGN-SUITE-V7.md)) and is not part of the first
implementation.

### Where post-quantum tokens come from

A renewal is worth only as much as its TSA's independence and algorithm. The CMS
standards are ready: RFC 9882 (October 2025) specifies ML-DSA in CMS, and RFC 3161
tokens are CMS SignedData. The public TSAs RightsFrames uses today do not issue them.

| Option | Independence | Readiness | Notes |
|---|---|---|---|
| Commercial TSA with ML-DSA keys (contract) | High: a qualified third party | On-premises TSA products already list ML-DSA keys; public services have not announced them | Preferred. Ask DigiCert and Sectigo for their post-quantum TSA roadmaps; ask an eIDAS-qualified TSA for a quote |
| A post-quantum TSA run by an independent party, such as a witness operator or an auditor | Medium: as independent as the operator | Open-source post-quantum TSAs exist but are immature | Acceptable as a second source, never the only one |
| ML-DSA-44 witness cosignatures ([WITNESSING.md](WITNESSING.md)) | High when the witnesses are independent | Shipped in the witness PR | Not RFC 3161, but each one is an independent, post-quantum signed statement that a witness saw a checkpoint covering anchors 1 to N at a stated time. Interim evidence of time until a post-quantum TSA is contracted |

The renewal tool accepts any RFC 3161 TSA URL with pinned roots, so switching TSAs
needs no code change. The verifier accepts ML-DSA-65 and ML-DSA-87 CMS signatures
(RFC 9882) and SLH-DSA ones (RFC 9814), with pinned post-quantum TSA roots in a separate
roots file.

## Timeline

Renewal must finish well before 2030, while RSA and ECDSA tokens are still unquestioned
and NIST has not yet deprecated them.

| When | What |
|---|---|
| 2027 Q1 | Review this design. Ask DigiCert, Sectigo and one eIDAS-qualified TSA for post-quantum TSA availability. (Revocation-evidence capture, [DESIGN-TSA-REVOCATION.md](DESIGN-TSA-REVOCATION.md), is already on: rf-daily 1.4.0.) |
| 2027 Q2 | `verifier/rf_ers.py` and `tools/rf_ers.py build/verify`, tested against RFC 4998 examples and BouncyCastle-written records; existing tokens wrapped as records |
| 2027 Q3 | Contract a post-quantum TSA; `renew` against it in staging |
| 2027 Q4 | First renewal of all anchors on the published record; the buyer check and posture count it |
| 2028 onward | Daily: new anchors also get a post-quantum token as soon as one is available. Yearly: renew whenever a TSA's certificate is within two years of expiry or its algorithm is deprecated. Deadline for full post-quantum coverage: 2028-12-31 |

## Risks and open questions

- **No public post-quantum TSA by mid-2027.** Fall back to a contracted commercial TSA,
  and keep ML-DSA-44 witness cosignatures as the interim post-quantum time evidence.
- **Privacy.** Only hashes leave the node, as today.
- **Size.** One archive time-stamp per anchor per renewal adds a few kilobytes: a
  reduced hash tree of about 32 × log₂ N bytes, plus an ML-DSA token of about 5 to 8 KB.
- **For review.** Should a renewal require two independent post-quantum TSAs, matching
  today's two classical TSAs? Proposed: two when available; one plus witness
  cosignatures until then.
