# Independent Security Review: Scope and Statement of Work

RightsFrames makes specific, testable integrity claims. Until someone other than its
author has tried to break them, they are the author's claims. This document defines a
narrowly scoped independent review that can confirm or refute them, so that any
security statement made about RightsFrames afterwards rests on that review rather than
on self-assessment.

It is written to be sent as-is to a prospective reviewer.

## 1. Objective

Determine whether an attacker with the capabilities in section 4 can make tampered,
truncated, reordered or forged ledger history pass verification by the independent
verifier, `verifier/rf_verify.py`, at a trust level it should not reach; take over
the record through key rotation; or show two parties two histories that the witnesses
they rely on both cosign. And determine whether the product around the record keeps what it
promises: that a backup restores, that a lost or stolen phone ends neither the record nor
its owner's control of it, and that what is released is what is in the repository.

The review can be split in three phases (section 8). Phases 1 and 2 are of the **ledger,
the verifier and the record's checks**. Phase 3 is of the **node on a phone and on a server, its
backups and recovery, the API and the releases**: the rest of the product. What each claim rests on today is in
[VALIDATION.md](VALIDATION.md).

## 2. In scope

About 32,000 lines, pinned to one commit of
`github.com/cloydRightsFrames/RightsFrames-Termux` named in the engagement letter: Python,
and in phase 3 also Bash, PowerShell, JavaScript and GitHub Actions workflows. Phase 1 is
claims 1 to 13, phase 2 claims 14 to 19, phase 3 claims 20 to 30.

| Component | Path | Lines | Review focus | Phase |
|---|---|---|---|---|
| Independent verifier | `verifier/rf_verify.py` | ~2,130 | Every check; fail-closed behaviour; parser strictness; trust-level logic | 1 |
| Time-stamp verifier | `verifier/rf_timestamp.py`, `verifier/tsa-roots.pem` | ~1,040 | DER strictness, CMS signed-attribute handling, RFC 3161 section 2.3 certificate rules, chain building to pinned roots, OCSP responses and CRLs as revocation evidence | 1 |
| Ledger core | `core/rf_core.py`, `core/rf_anchorlog.py`, `core/rf_durable.py`, `core/rf_filelock.py` | ~2,960 | Entry hashing, anchor creation and verification, downgrade rules, snapshot use, crash consistency, key loading | 1 |
| Merkle tree, consistency proofs | `core/rf_merkle.py`, `core/rf_merkle_tiles.py`, `core/rf_consistency.py` | ~570 | RFC 9162 conformance (tree head, inclusion and consistency paths) | 1 |
| Inclusion receipts | `core/rf_receipt.py`, `tools/rf_export_receipt.py` | ~280 | That a receipt proves exactly what the verifier reports | 1 |
| COSE Receipts (RFC 9942) | `verifier/rf_cose.py`, `core/rf_cose.py`, `tools/rf_cose_roots.py` | ~890 | Deterministic CBOR strictness; that a receipt proves exactly what it claims (root, tree size, leaf, anchor); root signatures only for verified anchors of the current key period | 1 |
| Sealed keys | `core/rf_keyseal.py` | ~300 | KDF and AEAD use, header binding, parameter bounds, failure modes | 1 |
| Exporter | `tools/rf_export_evidence.py` | ~350 | Snapshot ordering of anchors versus ledger; the witnessed checkpoint it adds | 1 |
| Auth store (secondary) | `core/rf_auth.py` | ~450 | Token hashing, transaction atomicity of credential changes and audit entries | 1 |
| Key rotation | `core/rf_rotation.py`, `tools/rf_rotate_keys.py` | ~730 | Next-key commitments, planned and recovery rotations, replacements of a lost kit and their waiting period, key epochs in the verifier | 2 |
| External signers | `core/rf_signer.py`, `tools/rf_pkcs11_signer.py` | ~490 | That the node writes nothing a device signed until it has verified the signature; the signer protocol | 2 |
| Witnessing | `core/rf_checkpoint.py`, `verifier/rf_witness.py` | ~1,730 | C2SP signed notes, checkpoints and cosignatures; the reference witness's state and its consistency checks; the checkpoint verifier | 2 |
| Published-record check | `tools/rf_buyer_check.py` | ~1,540 | History, pins, proofs, time-stamps, witness checkpoints, lost-kit replacements and freshness of the `rf-node-pins` branch; the quantum posture and `--pq-only` | 2 |
| Signature suite v6 | `verifier/rf_slhdsa.py`, `core/rf_keys.py` | ~920 | SLH-DSA (FIPS 205) against the standard and NIST's vectors; key roles, files and ids of both suites; the suite transition rules in the verifier | 2 |
| Daily run | `termux/rf-daily.sh`, `tools/rf_pin_proofs.py`, `tools/rf_pin_anchor.py`, `tools/rf_timestamp_anchor.py` | ~2,200 | What makes a run stop; that it only ever adds to the published record; runs that break off, and catching up | 3 |
| Backups and recovery | `core/rf_backup.py`, `tools/rf_backup.py`, `termux/rf-backup.sh` | ~1,360 | The sealed archive; what counts as proven; restoring an archive that is hostile, changed or old | 3 |
| Kit custody | `termux/rf-kit.sh`, `tools/rf-kit.ps1` | ~1,780 | That no kit and no passphrase is lost, or left behind, between the phone, the PC and Google Drive, or without a PC | 3 |
| Recorded runs | `tools/rf_oversight.py`, `termux/rf-oversight.sh` | ~730 | What a command can do to the record of its own run | 3 |
| Node command, updates, upkeep | `termux/rf.sh`, `termux/rf-all.sh`, `termux/rf-sync.sh`, `termux/rf-attest.sh`, `termux/rf-reclaim.sh`, `termux/rf-pinnacle.sh` | ~5,100 | Updates from the pinned origin only, and forward only; nothing deleted that cannot be rebuilt; no secret on the screen, in a log or in a commit | 3 |
| HTTP API | `core/app.py`, `core/rf_api_v1.py`, `core/rf_api_models.py`, `core/rf_writer.py`, `core/rf_checker.py`, `core/rf_telemetry.py`, `core/serve.py` | ~2,120 | Authentication, scopes, limits, idempotency, commits that several requests share; what logs and metrics say | 3 |
| Private parts | `core/rf_private.py`, `tools/rf_private.py` | ~340 | What is committed to, what is left after an erasure, where the content could leak to | 3 |
| Server edition | `core/operate.py`, `core/rf_record.py`, `core/Dockerfile`, `deploy/compose.yml`, `deploy/kubernetes.yml` | ~1,670 | What keeps the API from the keys, the published record and the backups; when the operator refuses to sign; starting on an empty or an old volume | 3 |
| Agent gate | `core/rf_agent_gate.py`, `core/rf_agent_service.py`, `core/rf_agent_sdk.py`, `tools/rf_agent_sign.py` | ~420 | That one grant allows one recording of exactly one event | 3 |
| Releases | `.github/workflows/provenance-gate.yml`, `.github/workflows/slsa-build-l3.yml`, `scripts/cut_release.sh`, `tools/verify_release_external.sh`, `tools/rf_release_sbom.py`, `tools/verify_supply_chain_policy.py` | ~1,750 | That a release is the tagged source and nothing else, and that a buyer can tell | 3 |
| Website | `site/worker.mjs` | ~80 | That it serves this repository's pages and nothing else | 3 |

Formats: [EVIDENCE-BUNDLE-SPEC.md](EVIDENCE-BUNDLE-SPEC.md) (`rf.evidence.v1/v2/v3/v4`,
`rf.anchor.v2/v3/v4/v5/v6`, `rf.receipt.v1`, `rf.consistency.v1`), the external signer
protocol in [EXTERNAL-SIGNERS.md](EXTERNAL-SIGNERS.md), and the C2SP specifications
the witnessing follows (c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature,
tlog-witness; see [WITNESSING.md](WITNESSING.md)). A reviewer may treat the
specifications as normative and report any divergence in either direction.

## 3. Claims to test

Each claim is falsifiable. A finding is any input that violates one.

1. **Content integrity.** Any change to a past entry's `id`, `ts`, `entry_type`,
   `payload`, `prev_hash` or `entry_hash` makes bundle verification fail, unless the
   attacker also re-signs anchors (claim 4).
2. **Truncation and reordering.** Removing, duplicating or reordering anchored entries
   or anchors makes verification fail.
3. **Anchor pinning.** With a correct `--pin-anchor SEQ:HASH` obtained outside the
   operator's infrastructure, no bundle or receipt that differs from the operator's
   history through entry `ledger_count` of that anchor verifies as `anchor_pinned`,
   even if the attacker holds both private keys.
4. **Hybrid signatures.** A `rf.anchor.v3`/`v4` anchor verifies only if both the
   Ed25519 and the ML-DSA-65 signatures verify over the anchor hash, under the
   ML-DSA context string equal to the anchor's schema. Holding only the Ed25519 key
   (a "quantum forger") is insufficient to produce a verifying v3/v4 anchor.
5. **No downgrade.** After a v3 or v4 anchor, a v2 anchor is rejected; after a v4
   anchor, a v3 or v2 anchor is rejected. `--require-pq` rejects bundles whose newest
   anchor is not hybrid.
6. **Merkle commitment.** Every `merkle_root` in a v4 anchor equals the RFC 9162 tree
   head over entry hashes 1..`ledger_count`; the verifier and the core both reject
   any other value, including one signed with both keys.
7. **Receipts.** A `rf.receipt.v1` verifies only if its entry is, byte for byte, entry
   `id` of a ledger whose first `tree_size` entries produce the signed `merkle_root`.
   No two different entries can verify at the same position against the same root.
8. **Trust levels.** Exit code 0 is returned only for `anchor_pinned`. No input makes
   the verifier report a higher trust level than its pins justify, or crash in a way
   that is reported as success.
9. **Snapshot consistency.** `create_anchor` signs only ledger state it has verified,
   from one database snapshot, under concurrent appends. It never appends an anchor
   that the verifier would reject after its predecessor: not over a ledger that is
   shorter than, or differs at, the position its newest anchor signed, and not with
   a `created_at` earlier than that anchor's. (This guards the signer against
   corruption, restores and clock steps; it is not a defence against an attacker who
   can rewrite the anchor log, which only pins detect.)
10. **Crash consistency.** Whatever a program of the node has confirmed, in an answer or by
    its exit code, is there after the program was killed or the power failed, at any moment:
    entries, anchors, next keys, rotations, erasures, backups, restores, recorded runs, and
    what is published. The next start goes on from there; a command that broke off can be
    given again, and no node starts on a part of a restore. An anchor whose append was
    interrupted is finished from the copy that was written beside the log first
    (`anchors.jsonl.append`), before anything reads the log or adds to it. What a release
    before 0.9.0 left of an anchor is detected, never silently extended, and recoverable (by
    the API when it starts, by `rf-daily`, or with `tools/rf_repair_anchor_log.py`) without
    losing a signed anchor or evidence of the fragment, and never without a ledger entry that
    records it. Assumed is what SQLite assumes too: a disk that keeps what it says it has
    written, and that a write does not damage the bytes next to it.
11. **Sealed keys.** Without the passphrase, a `rf.sealed-key.v1` file yields no
    information about the key beyond its role and KDF parameters; header tampering,
    role substitution and parameter downgrade are detected before or by decryption;
    hostile parameters cannot make the loader allocate unbounded memory or CPU.
12. **Atomicity and order (secondary).** A credential change and its ledger audit entry
    commit in one transaction, and so do the entries that a client sends to the API and the
    `audit.api` entry before them that says who sent them. A write with an `Idempotency-Key`
    that is sent until it is answered is applied exactly once, also when the server is killed
    in between. Whatever many clients are told at the same time, one order of their requests
    explains all of it, in which each has its effect between the call and the answer
    (linearizability).
13. **Time-stamps.** `verify_token` returns a result only for a DER TimeStampToken
    whose TSTInfo imprint is the SHA-256 digest given, whose signed attributes carry
    id-ct-TSTInfo and the TSTInfo's digest, whose signature verifies under exactly one
    certificate in the token with a critical extended key usage of exactly
    id-kp-timeStamping, and whose chain reaches a certificate with the subject and key
    of a pinned root, every link valid at the token's own time. Every other input,
    malformed DER included, raises `TimestampError` and never another exception.
14. **Consistency proofs.** A `rf.consistency.v1` proof verifies as `anchor_pinned`
    only if both of its anchors verify, a `--pin-anchor` names one of them, and the
    RFC 9162 consistency path shows that the second anchor's ledger extends the
    first's: the first `tree_size` entries are unchanged.
15. **Key rotation.** A `rf.anchor.v5` or `v6` rotation verifies only if it installs exactly
    the next keys that the preceding anchors committed to, is signed by the new keys,
    and, unless it is a recovery rotation, by the keys it replaces. Holding the
    current private keys is not enough to rotate to keys of the attacker's choosing,
    and every anchor after a rotation must verify under the new keys. A replacement of
    the committed next keys (`kit_replacement`) takes effect only after its waiting
    period, by the anchors' times and by the verifier's own clock; until then only a
    rotation to the replaced keys verifies, and no anchor can drop or change it.
16. **External signers.** With a key held in a device (`RF_ED25519_SIGNER_COMMAND`,
    `RF_MLDSA65_SIGNER_COMMAND`, `RF_MLDSA87_SIGNER_COMMAND`, `RF_SLHDSA_SIGNER_COMMAND`,
    `RF_CHECKPOINT_SIGNER_COMMAND`), every signature the
    device returns is verified under the node's public key for that role before it is
    used. A device that returns arbitrary bytes, another key's signature, or nothing
    makes the operation fail without writing an anchor, a rotation or a checkpoint. A
    next-key kit or checkpoint key that names a device key is set up only after the
    device proves it holds that key.
17. **Witnessed checkpoints.** `verify_rightsframes_checkpoint` accepts a checkpoint
    only if it is a well-formed C2SP signed note for the node's origin, signed by the
    checkpoint key, whose root is the RFC 6962 root of the anchor hashes 1 to N it is
    checked against, and cosigned (ML-DSA-44 `subtree/v1` or Ed25519 `cosignature/v1`)
    by the required number of the named witnesses, each counted once whatever keys it
    has, and with `--witness-pq-only` by ML-DSA-44 alone. The reference witness (`verifier/rf_witness.py`) never cosigns,
    for one origin, a checkpoint that a valid consistency proof does not show extends
    the one it cosigned before, whatever requests it receives, and refuses to serve a
    log whose stored state fails its own cosignature.
18. **Published record.** `tools/rf_buyer_check.py` reports VERIFIED only if every
    published proof, time-stamp and checkpoint verifies against the pins and the
    branch was only appended to, and with `--since` only if the earlier commit is
    still in its history. No rewrite of a published file, reordering of pins or
    forged checkpoint passes. With `--pq-only`, no check of classical evidence counts
    as a pass, and every failure still fails.
19. **Signature suite v6.** A `rf.anchor.v6` anchor verifies only if its Ed25519,
    ML-DSA-87 and SLH-DSA-SHA2-256s signatures all verify over the anchor hash, the
    post-quantum ones under the context string `rf.anchor.v6`; holding any two of the
    three private keys is not enough to produce one. After a v6 anchor, every anchor
    must be v6; after a v3 to v5 anchor, the first v6 anchor must be a key rotation
    signed by the keys in force. `verifier/rf_slhdsa.py` accepts exactly the
    signatures FIPS 205 accepts for its public key, message and context.
20. **Daily run.** `rf-daily` signs an anchor only when the ledger verifies against every
    pin, and publishes only when the pins on GitHub are, byte for byte, the beginning of the
    phone's. It only adds to the `rf-node-pins` branch and never forces a push. A run that
    broke off or was slept through is made up for later, an anchor that could not be pushed
    goes out with the next run, and a run whose anchor is not on GitHub does not end with
    exit code 0. Where a backup target is set up, nothing about a new anchor leaves the phone
    (to GitHub, a time-stamp service or a witness) before a proven backup holds it, unless
    backups have failed for longer than `RF_BACKUP_FIRST` allows; the run then reports that.
21. **Backups.** An archive that was changed, cut short, reordered or put together from
    several does not open. A backup is recorded as proven for a target only after the archive was
    unpacked, every key in it opened and its ledger accepted by the independent verifier
    against the public pins, and after the copy read back from that target was the same,
    byte for byte. Older copies go only after that. Without the passphrase an archive shows
    no more than its date, size and KDF parameters and the number of its newest anchor. The
    passphrase is never in it.
22. **Recovery.** `rf backup restore` puts nothing in place from an archive that was changed,
    does not open or does not verify, and overwrites nothing. With the newest backup, the
    passphrase and a login to GitHub, another device goes on with the same record. A restored
    ledger that is behind the public pins is not anchored, so it cannot fork the record. With
    the next-key kit, the owner's rotation shuts out whoever holds the lost phone.
23. **Kit custody.** The phone deletes a next-key kit only when the PC has sent back the
    SHA-256 of every file it holds and they all match, or, without a PC, when the same file has
    come back from Google Drive and the owner says that a second place has it. A kit leaves the
    phone only sealed, and only if it is the one the record commits to.
24. **Recorded runs.** Within the limits README.md states, a run that `rf oversight run`
    records cannot be taken out of the record, given another end than its own, or have its
    log changed, without `rf oversight verify` or the next anchor failing.
25. **API and agent gate.** Without a credential of the needed scope, no request reads or
    writes the ledger through `/v1`. A grant is accepted once, before it expires, and only
    for the agent, action, resource and event it names, under the policy it was signed for
    and unless it was revoked, whatever the number of requests at the same moment.
26. **Releases.** The tarball of a release is, byte for byte, what `git archive` makes of the
    tagged commit of `main`, and `tools/verify_release_external.sh` fails for any other, for
    a changed checksum, tag or SBOM, and for an attestation of another workflow.
27. **The same everywhere.** Evidence made on Linux, Windows, macOS or Termux verifies with
    the same result on each of the others, and a node's data directory moved from one to
    another goes on with the same record.
28. **Private parts.** The private part of an entry, its salt and its `subject` are in no bundle,
    receipt, published file, metric or log line, and in no answer to a request without the scope
    for them. A disclosure passes `rf_verify.py --receipt --disclosure` only if its salt and
    content are what the entry committed to. After an erasure that the node reports as
    `"overwritten": true`, no file of its data directory holds the content or the salt, and the
    record verifies as before.
29. **Server edition.** Whoever runs code of their own in the API's container can read the
    ledger, private parts and sealed keys included, add entries, and change or remove entries that
    no anchor covers yet. They cannot sign, publish, reach the backups, or get at the passphrase
    or the logins. Whatever they do to entries that an anchor covers, or to the structure of the
    database, the operator signs nothing over it. A node whose data are gone does not begin a new
    record where one is published already.
30. **Upgrades.** The data directory of every release since v0.1.3 opens in this one, which
    goes on with the same record, and the backups made by it restore. Evidence that an earlier
    release handed out verifies with the same result, except a bundle with a checkpoint that
    witnesses cosigned under the log's name from before v0.8.0.

## 4. Attacker model

Assume an attacker who can do any of the following, alone or together, except where a
claim says otherwise:

- read and write every file in the operator's data directory (`ledger.db`,
  `anchors.jsonl`, public keys, sealed private keys) **but not** a pinned anchor hash
  held elsewhere;
- hold the Ed25519 private key (claim 4), any two of the three keys of signature
  suite v6 (claim 19), or all of the private keys (claim 3);
- craft arbitrary bundle ZIPs and receipt JSON, including malformed, oversized,
  duplicate-key and non-canonical inputs, and arbitrary time-stamp tokens built from
  genuine ones (claim 13) without any authority's private key;
- interleave writes with `append_entry` and `create_anchor` (claims 9 and 12);
- interrupt any process at any instruction, and cut the power at any moment (claim 10);
- hold the current private keys and the data directory, but not the next-key kit
  kept off the node (claim 15);
- control an external signer device or command, which may return any bytes
  (claim 16);
- send any request to a witness, and control the network between node and witnesses
  and every file of the `rf-node-pins` branch, but hold no witness key (claims 17
  and 18);
- read, change, withhold and replace every file on a backup target (claims 21 and 22),
  and hold the lost phone itself, unlocked, but not the next-key kit (claim 22);
- choose the command that `rf oversight` records, which runs as the same user (claim 24);
- send any request to the API, and any number at once (claim 25);
- change any file of a release on the way to the buyer (claim 26);
- run code of their own in the API's container of the server edition, as its user (claim 29).

Not assumed: compromise of the verifying party's machine, of Python, or of the
`cryptography` package and its OpenSSL backend; side channels on the operator's host;
collusion of every witness a party relies on.

## 5. Out of scope

- Attacks on the maintainer's own phone, on api.rightsframes.online or on the live website.
  A reviewer sets up a node of their own, on any phone with Termux or in Termux's official
  container image (`.github/workflows/validation.yml` shows how).
- Android, Termux, GitHub, Cloudflare, DreamHost, Google Drive, rclone, Tailscale, SQLite, Git,
  Docker and Kubernetes themselves.
- Parts that neither the record nor the node uses: `enterprise/`, `integrations/`,
  `provenance/`, `cli/verify.py` with the small modules it needs, and `core/rf_honeypot.py`.
- PKCS#11 modules, HSMs and KMS services themselves, and the public witnesses'
  servers.
- Truthfulness of what is logged: the ledger proves integrity, not accuracy.
- Correctness of Ed25519, ML-DSA-65, ML-DSA-87, SHA-256, Argon2id, scrypt and AES-GCM
  themselves (SLH-DSA is in scope: `verifier/rf_slhdsa.py` implements it).

## 6. What the reviewer receives

- The pinned commit, and this document.
- [VALIDATION.md](VALIDATION.md): for every claim, what it rests on so far, and which test
  to start from.
- `python tools/rf_demo.py`: builds a ledger and mounts 16 attacks against the
  verifier in under a minute.
- The test suite (`python -m pytest -q`), including the adversarial tests in
  `tests/test_post_quantum.py`, `tests/test_merkle_receipts.py`,
  `tests/test_key_sealing.py`, `tests/test_transaction_consistency.py`,
  `tests/test_key_rotation.py`, `tests/test_external_signer.py`,
  `tests/test_witness.py`, `tests/test_suite_v6.py` and `tests/test_rf_buyer_check.py`,
  the C2SP test vectors in `tests/data/c2sp/`, written with the Go reference
  implementations, and NIST's SLH-DSA vectors in `tests/data/slh-dsa/`. For phase 3:
  `tests/test_rf_daily.py`, `tests/test_rf_backup.py`, `tests/test_lost_phone.py`,
  `tests/test_rf_kit.py`, `tests/test_rf_oversight.py`, `tests/test_api_v1.py`,
  `tests/test_rf_agent_acceptance.py`, `tests/test_private_parts.py`, `tests/test_operate.py` and
  `tests/test_power_loss.py`.
- `.github/workflows/validation.yml`, `.github/workflows/container.yml` and
  `.github/workflows/macos.yml`, which a reviewer can start in a fork: other projects' programs
  and libraries, NIST's vectors, power loss at any moment, a record of a million entries, the data
  of every older release, the server edition with Docker Compose and on Kubernetes, the suite
  inside Termux and on a Mac, and evidence that goes from one system to another.
- [OPERATIONS.md](OPERATIONS.md), [PERSONAL-DATA.md](PERSONAL-DATA.md) and the API's contract
  ([`openapi.json`](openapi.json), [API-V1.md](API-V1.md)).
- Seven coverage-guided fuzz targets (`fuzz/`): the verifier's three document parsers,
  the time-stamp verifier, the OCSP responses and CRLs it accepts as revocation
  evidence, the two Merkle implementations against each other, and the reference
  witness with the checkpoint verifier.
- The live record on the `rf-node-pins` branch, which `tools/rf_buyer_check.py`
  checks in one command.
- [EVALUATION.md](EVALUATION.md): known limitations already acknowledged by the
  author (these are not findings unless the review shows them to be worse than stated).

Setup:

    python -m pip install --require-hashes -r core/requirements.txt -r core/requirements-test.txt
    python -m pytest -q && python tools/rf_demo.py

## 7. Deliverables

1. A written report listing each finding with severity, the claim it violates, a
   reproducing input or script, and a recommended fix.
2. For each claim in section 3: confirmed, refuted (with the finding), or not
   assessed (with the reason).
3. A short re-test of the fixes, against a second pinned commit.
4. Permission for RightsFrames to publish the report, or a public summary, after fixes
   ship (coordinated per [SECURITY.md](../SECURITY.md)).

## 8. Effort and reviewer profile

The author's estimate is 9 to 14 reviewer-days for phase 1 (claims 1 to 13), 6 to 9
for phase 2 (claims 14 to 19), 16 to 24 for phase 3 (claims 20 to 30), and 1 to 2 days for
the re-test; the reviewer should give their own estimate. Phase 1 alone covers what an
auditor relies on for an evidence bundle without key rotations or a witnessed checkpoint.
Phase 3 needs somebody at home in shell scripts and release pipelines rather than in
cryptography, and can go to another reviewer. For phases 1 and 2 the reviewer should
have prior published work on applied cryptography or transparency-log
implementations (for example Certificate Transparency, Sigstore or C2SP witnesses).

Funding programmes such as the Open Source Technology Improvement Fund (OSTIF)
generally support code under an open-source license. The independent verifier and the
buyer's tools are MIT-licensed; the core is source-available (FSL-1.1-ALv2), which
such programmes may not cover.

### Starting an engagement

1. The maintainer picks the commit to review and tags it.
2. The maintainer sends this document, the tag and the phase(s) wanted to the
   reviewers approached, and asks each for an estimate and their publication terms.
3. Findings are reported privately per [SECURITY.md](../SECURITY.md), fixed, and
   re-tested against a second tag (section 7).
4. The report, or its public summary, is linked from README.md and EVALUATION.md,
   and section 9 is updated.

## 9. Statement of status

Until a report under this scope is published, RightsFrames makes no claim of having
been independently audited, certified or validated, and its documentation says so.
