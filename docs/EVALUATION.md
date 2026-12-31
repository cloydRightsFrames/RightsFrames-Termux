# Evaluating RightsFrames

This page is for reviewers, auditors, and prospective adopters. It states what
RightsFrames claims, how to check each claim yourself, and what it does not
claim. What each claim rests on today, and what is still open, is in
[VALIDATION.md](VALIDATION.md).

## What it is

An append-only ledger for governance and audit events (for example, the
actions of an AI agent or an operator) that produces **evidence bundles** a
third party can verify offline, without trusting the operator.

| Component | Path | Role |
|---|---|---|
| Ledger core | `core/rf_core.py` | SQLite-backed hash chain; signed anchor chain |
| HTTP API | `core/serve.py`, `core/app.py`, `core/rf_api_v1.py`, `core/rf_auth.py` | Append, read and prove, with a token and scopes for each program; the contract is [`openapi.json`](openapi.json), explained in [API-V1.md](API-V1.md) |
| Private parts | `core/rf_private.py`, `tools/rf_private.py` | What may have to be erased one day, beside the ledger, which holds a salted digest of it ([PERSONAL-DATA.md](PERSONAL-DATA.md)) |
| Server edition | `core/operate.py`, `core/rf_record.py`, `deploy/` | A node on a company's own server that signs, backs up, publishes and watches itself, apart from the API ([OPERATIONS.md](OPERATIONS.md)) |
| Exporter | `tools/rf_export_evidence.py` | Writes `rf.evidence.v1` to `v4` bundles (zip); v3 adds the newest witnessed checkpoint; v4 carries signature suite v6 keys, with or without one |
| Independent verifier | `verifier/rf_verify.py` | Verifies bundles; imports nothing from RightsFrames |
| Check by hand | `tools/check_by_hand.sh` | Checks a bundle with `unzip`, `jq` and OpenSSL alone ([how](EXTERNAL-VERIFICATION.md#checking-the-evidence-itself-without-our-programs)) |
| Anchor pinning | `tools/rf_pin_anchor.py`, `pins/` | Records anchor hashes outside the operator's control |
| Merkle tree | `core/rf_merkle.py` | RFC 9162 roots and inclusion paths over entry hashes |
| Inclusion receipts | `core/rf_receipt.py`, `tools/rf_export_receipt.py` | `rf.receipt.v1`: proves one entry without the rest |
| Consistency proofs | `core/rf_consistency.py`, `tools/rf_export_consistency.py` | `rf.consistency.v1`: proves a later anchor only appended to an earlier one, with no entries |
| Key sealing | `core/rf_keyseal.py`, `tools/rf_seal_keys.py` | `rf.sealed-key.v1`: private keys encrypted at rest |
| Key rotation | `core/rf_rotation.py`, `tools/rf_rotate_keys.py` | `rf.anchor.v5` and `v6`: rotation to next keys committed in advance, planned or after theft; `upgrade` moves a suite v5 node to suite v6; `replace-lost-kit` replaces a lost kit after a public wait |
| Key suites | `core/rf_keys.py`, `verifier/rf_slhdsa.py` | One table of key roles, files and ids for both signature suites; a pure-Python SLH-DSA (FIPS 205) checked against the NIST vectors |
| External signers | `core/rf_signer.py`, `tools/rf_pkcs11_signer.py` | Keys held in an HSM, KMS or PKCS#11 token; every signature verified before use |
| Witnessing | `core/rf_checkpoint.py`, `tools/rf_checkpoint.py`, `verifier/rf_witness.py` | C2SP checkpoints of the anchor log, cosigned by independent witnesses; a reference witness and the checkpoint verifier |
| Time-stamp verifier | `verifier/rf_timestamp.py`, `verifier/tsa-roots.pem` | Independent RFC 3161 token verification (strict DER, CMS signature, ESS SigningCertificateV2, critical timeStamping EKU, chain to pinned roots at the authority's time); imports nothing from RightsFrames |
| Daily time-stamps | `tools/rf_timestamp_anchor.py` | Gets and verifies DigiCert and Sectigo tokens over each pinned anchor hash for `rf-daily` |
| Live record check | `tools/rf_buyer_check.py`, `tools/rf-buyer-check.ps1` | Verifies the node's published daily pins, proofs, time-stamps and witness checkpoints (`rf-node-pins`), and how recent they are, and writes a report |
| Daily record check | `.github/workflows/record-check.yml` | Runs the live record check every day on GitHub's machines and fails when the record breaks, is rewritten or goes stale |
| Fuzz targets | `fuzz/`, `.github/workflows/fuzz.yml` | Atheris / libFuzzer runs of the verifier's parsers, of the time-stamp verifier and the OCSP/CRL revocation evidence it checks, of both Merkle implementations, and of the reference witness with the checkpoint verifier |
| Release provenance | `.github/workflows/slsa-build-l3.yml`, `tools/verify_release_external.sh` | Reproducible release tarball with SLSA provenance |
| Daily run, backups, recovery | `termux/rf-daily.sh`, `termux/rf-backup.sh`, `core/rf_backup.py`, `termux/rf-kit.sh`, `tools/rf-kit.ps1` | Anchor, back up and publish the day; prove and restore a backup; keep the next-key kit off the phone ([CONTINUITY.md](CONTINUITY.md)) |
| Validation | `.github/workflows/validation.yml`, `.github/workflows/macos.yml`, `tests/outside/`, `tests/evidence_exchange.py`, `tests/power_loss.py`, `tests/upgrades.py`, `tests/server_edition.py`, `tests/scale.py` | RightsFrames against other projects' programs, libraries and test vectors; evidence exchanged between Linux, Windows, macOS and Termux; power loss at any moment; the data of every older release; the server edition from start to loss; a million entries |

## Security model

- **Entry hash**: `sha256(id | prev_hash | ts | entry_type | canonical_payload)`.
  The verifier recomputes it from content; it does not trust stored hashes.
- **Anchor**: a canonical JSON record committing to `ledger_count`,
  `ledger_head`, the previous anchor hash and the signing key id, signed with
  Ed25519 by the operator key.
- **Post-quantum co-signature**: when the installed `cryptography` supports
  ML-DSA-65 (NIST FIPS 204), new anchors are `rf.anchor.v3` and also commit to
  an ML-DSA-65 key id and carry an ML-DSA-65 signature over the same hash. Both
  signatures must verify, so an anchor stays unforgeable while either scheme
  holds. Once a ledger has a v3 anchor, the core refuses to write — and the
  verifier refuses to accept — any later non-v3 anchor. `RF_PQ_SIGNING`
  selects `auto` (default: hybrid when available), `on` (require it) or `off`.
- **Signature suite v6**: a new node's anchors are `rf.anchor.v6`, signed with
  Ed25519, ML-DSA-87 (FIPS 204 at its highest level, the one CNSA 2.0 names) and
  SLH-DSA-SHA2-256s (FIPS 205, hash-based), all over the same anchor hash. All
  three must verify, so an anchor stays unforgeable while any one of the three
  algorithms holds: against a quantum computer, a forger must break both a
  lattice scheme and a hash-based one. A suite v5 node (Ed25519 + ML-DSA-65)
  moves over with `tools/rf_rotate_keys.py upgrade`, a key rotation signed by
  its keys in force, and the verifier refuses any later anchor that is not v6
  and any move to v6 that is not a signed rotation. `RF_SIGNATURE_SUITE=v5`
  keeps suite v5 for a new node.
- **Merkle commitment**: from v0.4.0 hybrid anchors are `rf.anchor.v4`, which add
  `merkle_root`, the RFC 9162 tree head over the entry hashes they cover, and sign
  under the ML-DSA context `rf.anchor.v4`. Core and verifier recompute every root;
  after a v4 anchor, a v3 or v2 anchor is a downgrade and fails. Existing v3
  ledgers keep verifying and continue with v4.
- **Inclusion receipts**: `rf.receipt.v1` proves one entry against a signed
  `merkle_root` in O(log n) hashes and discloses no other entry
  (`verifier/rf_verify.py --receipt`).
- **Consistency proofs**: `rf.consistency.v1` carries two `rf.anchor.v4` anchors and an
  RFC 9162 consistency path between their signed `merkle_root`s. The verifier checks
  both hybrid signatures and that the path reproduces both roots, which holds only if
  the later ledger is the earlier one with entries appended. It contains no entry. A
  pin for the earlier anchor makes the result `anchor_pinned`, and `next_pin` names the
  later anchor (`verifier/rf_verify.py --consistency`). It does not show that the
  later anchor's `ledger_head` or any entry content is correct; a bundle or receipt
  checked against the new pin does that.
- **Keys at rest**: with `RF_KEY_PASSPHRASE_FILE` (or `RF_KEY_PASSPHRASE`) both
  private keys are stored as `rf.sealed-key.v1`: Argon2id or scrypt, AES-256-GCM,
  role and parameters authenticated, hostile parameters rejected before any key
  derivation. `RF_REQUIRE_SEALED_KEYS=1` refuses plaintext keys.
- **Bundle manifest**: digests and summaries of the bundle members. It is not
  signed; integrity comes from the content hashes and the signed anchors, and
  the verifier cross-checks every manifest field against them.

Trust levels reported by the verifier (exit code in brackets):

| Level | Meaning |
|---|---|
| `internal_only` [10] | Bundle is self-consistent. Anyone holding the operator's data directory, or any attacker key, can produce this. Proves nothing about history on its own. |
| `key_pinned` [10] | As above, and the signing key matches a key id supplied by the verifier. |
| `anchor_pinned` [0] | Every supplied `SEQ:HASH` anchor pin, held outside the operator's infrastructure, matches. History is pinned through `pinned_through_entry`; later entries are reported as `entries_beyond_pin`. Pin the newest anchor. |
| `witnessed` [0] | The witnesses named with `--witness VKEY` (all, or `--witness-quorum N`) cosigned a checkpoint whose root is the root of the bundle's anchors. Witnesses never cosign two diverging histories, so everyone relying on them sees this history; they hold the pin. `N` has to be [more than half](WITNESSING.md#limits) of them. |
| `FAILED` [1] | Any inconsistency. The verifier fails closed on unexpected errors. |

Strict flags for auditors:

| Flag | Fails unless |
|---|---|
| `--require-full-pin` | every entry is covered by a pinned anchor |
| `--require-pq` | the newest anchor carries a valid ML-DSA signature (ML-DSA-65 or ML-DSA-87) |
| `--pin-pq-key-id mldsa65:…` or `mldsa87:…` | the ML-DSA key is, or was in an earlier key period, this one |
| `--require-slh-dsa` | the newest anchor is `rf.anchor.v6` and carries a valid SLH-DSA signature |
| `--pin-slh-key-id slhdsa-sha2-256s:…` | the SLH-DSA key is, or was in an earlier key period, this one |
| `--require-witnessed-head` | the witnessed checkpoint covers every anchor in the bundle |
| `--witness-max-age HOURS` | the cosignatures counted are at most that old |

## How to check the claims

1. **One-command tamper demo** (under a minute):

       python -m pip install --require-hashes -r core/requirements.txt
       python tools/rf_demo.py

   Twenty expectations on a suite v6 ledger (seventeen with
   `RF_SIGNATURE_SUITE=v5`): an honest bundle verifies as `anchor_pinned`; five
   forgeries are rejected (content edit with stored hashes kept, content edit
   with every hash recomputed, deletion of an anchored entry, stripping of
   all anchors, full history rewrite under an attacker key); the rewrite is
   reported as `internal_only` without pins; and four post-quantum attacks are
   rejected with no anchor pin at all — a "quantum forger" holding the
   operator's Ed25519 private key (but not the post-quantum keys) who rewrites
   history and re-signs every anchor; a forger who also holds the ML-DSA-87 key,
   as if lattice cryptography fell, and whom only the SLH-DSA signatures stop;
   and two downgrades, one stripping both post-quantum signatures and one only
   the SLH-DSA ones. Five receipt checks follow: an honest single-entry receipt
   verifies as `anchor_pinned`; a receipt whose entry is edited and re-hashed,
   one re-rooted and re-signed by the quantum forger, one re-signed with both the
   Ed25519 and the ML-DSA-87 key, and an attacker ledger's receipt against the
   operator pin are rejected. Three key-rotation checks close
   the run: a node that committed to its next keys rotates to them and verifies
   against a pin of its first key, and a thief holding the stolen keys who rotates
   the ledger to keys of their own is rejected, whether the forged rotation is
   planned or a recovery. Without ML-DSA support the post-quantum, receipt and
   rotation checks are skipped. Exit status 0 means all held. `--keep DIR` keeps
   every forged bundle for inspection.

2. **The live record** (under a minute): the Termux node publishes a pin and an
   append-only proof every day to the `rf-node-pins` branch. From a clone:

       powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1      # Windows
       python tools/rf_buyer_check.py                                         # elsewhere

   Checks that the branch was only ever appended to and verifies every proof pinned to
   both of its anchors, every time-stamp against the pinned authority roots, and every
   witness checkpoint against the pins. Reports the unbroken run of daily proofs, the
   days its signed anchor times cover and the days the authorities vouch for, reads
   GitHub's public rules for the branch, and runs the demo above. Writes
   `.rf-buyer-check/rf-buyer-report.html`. Keep the `--since <tip>` command it prints,
   and run it at your next review: it fails if anything published up to now was
   rewritten in between. `--witness VKEY` requires cosignatures from witnesses you
   trust; `--max-age-hours 30` fails a record the node has stopped keeping up.
   `.github/workflows/record-check.yml` runs this every day; a buyer can run it from a
   fork of their own ([CONTINUITY.md](CONTINUITY.md)).

3. **Full test suite**:

       python -m pip install --require-hashes -r core/requirements.txt -r core/requirements-test.txt
       python tests/run_all.py

   `tests/run_all.py` runs the files side by side in a few minutes, and lists at the end which
   tests were skipped, and why; `python -m pytest -q` runs the same tests one after the other.
   CI runs them on Ubuntu and Windows (`.github/workflows/verify.yml`), inside Termux
   (`.github/workflows/validation.yml`) and on a Mac (`.github/workflows/macos.yml`). In a fork,
   **Actions**, **Validation** or **macOS**, **Run workflow** repeats what needs other people's
   programs or several systems.

4. **Coverage**:

       python -m pip install coverage
       python -m coverage run --source=core,verifier,cli,enterprise,tools -m pytest -q
       python -m coverage report

5. **Release provenance**: follow [EXTERNAL-VERIFICATION.md](EXTERNAL-VERIFICATION.md)
   to verify a release tarball's attestation, checksum, tag object, and
   byte-for-byte reproduction from the public source tree.

6. **Bundle format**: [EVIDENCE-BUNDLE-SPEC.md](EVIDENCE-BUNDLE-SPEC.md).
   The verifier, receipts and consistency proofs included, is about 2,100 lines. Beside
   it are the witness and checkpoint verifier (about 900), the RFC 3161 time-stamp
   verifier (about 900), SLH-DSA (about 650) and COSE Receipts (about 450). Each can be
   re-implemented independently.
   `tests/test_rf_timestamp.py` cross-checks the time-stamp verifier against
   `openssl ts -verify` on real tokens, `tests/test_witness.py` checks the checkpoint code
   against vectors written with the Go reference implementations, and
   `tests/test_outside_receipts.py` has the anchors' signatures and the COSE receipts checked
   by Go libraries that others wrote.

## Known limitations

- **No third-party security audit yet.** The claims above are tested by the author's
  adversarial tests and the demo, some of them against programs and libraries of others, but
  not by an independent reviewer. [INDEPENDENT-REVIEW-SCOPE.md](INDEPENDENT-REVIEW-SCOPE.md)
  defines the review that would change this, with the 30 claims it must confirm or refute.
- **Key custody.** The operator's private keys (Ed25519 with ML-DSA-65, or
  Ed25519 with ML-DSA-87 and SLH-DSA) live on the operator's host, sealed at rest
  when a passphrase is configured. An attacker with all of them (and, if sealed,
  the passphrase or the running process's memory) can rewrite history
  consistently; only anchor pins held elsewhere detect it. Any key can instead stay in an HSM, KMS or other
  device through an external signer command
  ([EXTERNAL-SIGNERS.md](EXTERNAL-SIGNERS.md)). The node verifies every
  signature the device returns.
  - The ML-DSA external-mu computation is checked against the FIPS 204
    implementation in `cryptography`.
  - A key rotation moves a ledger's keys into a device, after the device proves it
    holds them. CI does this with a real PKCS#11 token (SoftHSM2), signs anchors
    there, and has the independent verifier accept them.
  - Limit: no hardware HSM or cloud KMS has been tested, and ML-DSA and SLH-DSA
    over PKCS#11 are not supported yet.
  - Limit: a device stops key theft, not misuse of a compromised running node.
- **Key rotation** (`rf.anchor.v5` and `v6`, `tools/rf_rotate_keys.py`). Anchors
  commit in advance to the next keys, which the owner keeps off the node. A
  rotation installs those keys and is signed by the new keys and, when
  planned, by the old ones. If the current keys are stolen, the thief cannot
  rotate to keys of their own, and the owner can still rotate without the
  stolen keys (recovery).
  - Limit: until the rotation, the thief can still sign anchors and fork the
    record from the last anchor they saw. Anchor pins held elsewhere decide
    which fork is genuine, as they do today.
  - Limit: ledgers that have not prepared next keys can rotate only with the
    old keys' signatures. The verifier warns about such rotations.
  - A lost kit is replaced in public (`replace-lost-kit`): the keys in force
    commit to a new kit, which takes effect only after a wait of 14 to 366 days
    that every anchor restates. Until then the lost kit can still rotate past
    it, and every check reports it.
  - Limit: a thief holding the keys can make such a replacement too. It is
    public at once, and the daily record check fails on any replacement the
    owner has not named (`RF_KIT_REPLACEMENTS`), but if the kit is lost as
    well, only the owner's word tells their replacement from the thief's.
- **Post-quantum scope.** ML-DSA-65 (suite v5), or ML-DSA-87 and SLH-DSA (suite
  v6), protect anchor signatures. Entry and anchor hashing use SHA-256, which
  keeps a large margin against known quantum attacks. Ledgers anchored before
  upgrading stay Ed25519-only until the first hybrid anchor, which then covers
  all earlier history; likewise the first v6 anchor brings SLH-DSA to all
  history before it. Builds of `cryptography` without ML-DSA (some Termux
  packages) fall back to Ed25519 anchors; once a ledger has hybrid anchors, such
  a build refuses to anchor or verify it rather than downgrade.
  - The RFC 3161 time-stamps (the authorities' RSA or ECDSA keys) and the
    witness cosignatures (Ed25519) are classical: a quantum computer could
    forge them. The buyer check's quantum posture says which evidence rests on
    which algorithms, and `--pq-only` counts only the post-quantum evidence.
  - SLH-DSA signing is pure Python (`verifier/rf_slhdsa.py`, checked against
    NIST's ACVP test vectors): about a second per anchor. Verifying takes
    milliseconds.
- **Crash consistency.** Ledger entries and credential changes are SQLite transactions (WAL,
  `synchronous=FULL`), and an anchor is written beside the log before it is appended to it, so
  that the next start finishes what a crash or a power loss interrupted. This relies on a disk
  that has written what it says it has written. An anchor that a release before 0.9.0 left cut
  short is detected, and nothing is signed after it until it is repaired: by the API when it
  starts, by `rf-daily` before it anchors (`RF_ANCHOR_AUTO_REPAIR=off` turns both off), or by hand
  with `tools/rf_repair_anchor_log.py`. The fragment is kept, and the repair is recorded in
  the ledger before the log is rewritten.
- **Time.** Anchor times come from the operator's clock. RFC 3161 tokens from
  DigiCert and Sectigo show each anchor existed no later than the authority's
  time; they do not show it did not exist earlier, they rest on trusting those
  authorities. Validity is checked at the authority's signing time, so old tokens
  keep verifying; revocation is checked for tokens published with revocation
  evidence (an OCSP response or CRL produced within 7 days after the token, from
  rf-daily 1.4.0 on), and tokens from before that carry none. Anchors made
  before time-stamping began, or on a day the authorities were unreachable,
  carry only a later token; the record check reports them.
- **Unanchored tail.** Entries written after the newest anchor carry no
  signature, and no inclusion receipt can be issued for them, until the next
  anchor is created and pinned.
- **Integrity, not truth.** The ledger proves records were not altered after
  the fact. It does not prove the writing system recorded events truthfully.
- **COSE Receipts, but no SCITT service.** Inclusion and consistency proofs can be
  exported as COSE Receipts (RFC 9942) and checked with `verifier/rf_cose.py`; the
  format is in [EVIDENCE-BUNDLE-SPEC.md](EVIDENCE-BUNDLE-SPEC.md#cose-receipts-rfc-9942).
  Other implementations of COSE, CBOR, Merkle trees and the signatures accept them, and refuse
  them with any single byte changed (`tests/test_outside_receipts.py`). RightsFrames is not a
  SCITT (RFC 9943) transparency service, and evidence bundles use the project's own JSON format.
- **Witnesses are supported, not yet in place.** Checkpoints of the anchor log
  follow the C2SP formats, so independent witnesses can cosign them, and a party
  relying on a witness sees the same history as everyone else relying on it
  ([WITNESSING.md](WITNESSING.md)). The two programs that public witnesses run cosign a node's
  log in the tests, and refuse a rewritten one. Until witnesses cosign the live record, showing
  different histories to different pin holders is detected only when they compare
  pins. A quorum of half the witnesses or fewer does not rule out two histories either
  ([why](WITNESSING.md#limits)). The public witness network is experimental, and witnesses can collude:
  choose independent ones.
- **A young record with gaps.** The live record's independent time-stamps began on
  2026-12-04, so the authorities vouch for few days yet, and five of its first 29 days have no
  anchor. Only time adds more. The daily record check fails within a day when the node stops publishing or
  time-stamping, so a gap is noticed rather than found later.
- **Size.** A bundle holds at most 16 GiB of entries, some 35 million of ordinary size, and nobody
  has tried a record that large. Every backup and every check reads the whole record: with a million
  entries that takes seconds, with a hundred times as many, minutes. Entries cannot be deleted
  ([VALIDATION.md](VALIDATION.md#how-large-a-record-can-get)).
- **One loss ends a record.** An anchor that is public but in no backup cannot be continued,
  only forked. The node publishes an anchor only once a proven backup holds it, or after 12 hours
  without one ([VALIDATION.md](VALIDATION.md#what-is-still-open)).
- **One server.** The server edition has no second node that takes over, no users and no single
  sign-on, and no limits for each program
  ([OPERATIONS.md](OPERATIONS.md#what-this-edition-does-not-have)). Somebody who takes over its API can
  read everything in the ledger, and add to it
  ([THREAT_MODEL.md](THREAT_MODEL.md#if-somebody-takes-over-the-server)).
- **Solo maintainer.** Response times reflect a one-person project
  (see [SECURITY.md](../SECURITY.md) and [SUPPORT.md](../SUPPORT.md)). [CONTINUITY.md](CONTINUITY.md) says what keeps
  working without the maintainer and what a buyer should keep in advance.
- **Production Termux stack excluded.** The IDS, threat-intel feeds
  and process supervision used on the author's Android node are
  not in this repository; `termux/rf-pinnacle.sh` is the node installer only.
- **Code review.** Changes to `main` need two approvals, but the second comes
  from one of two reviewers who are close to the maintainer, so neither is an
  independent code review.

## License and contact

MIT for the independent verifier and the buyer check, FSL-1.1-ALv2 for everything
else — see [LICENSING.md](../LICENSING.md). Charlie Loyd —
charlieloydrightsframes2027@gmail.com
