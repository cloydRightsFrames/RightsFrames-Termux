# Design: signature suite v7 (SHA-384), only if needed

Status: designed, not scheduled, 2026-12-11. Item 10 of the independent-review plan. Build
it only when one of the triggers below happens. Until then, `tools/rf_cbom.py policy`
runs in CI, and the CBOM records the gap.

## Triggers

1. **A buyer needs CNSA 2.0** (US national security systems, or contracts that adopt
   it). CNSA 2.0 allows ML-DSA-87, SHA-384 or SHA-512, and AES-256. RightsFrames
   hashes everything with SHA-256 today, and suite v5 signs with ML-DSA-65; neither is
   CNSA. Suite v6 already signs with ML-DSA-87.
2. **SHA-256 weakens.** That means published cryptanalysis that brings a practical
   collision within reach, or any real progress on second preimages. Second preimages
   are what would let someone substitute history under existing signatures. Nothing like
   either is known. NIST IR 8547 plans no transition away from SHA-2.

Without a trigger, a hash migration costs more than it protects. Every proof, pin, key
id, checkpoint and published file format would change.

## What suite v7 is

| | Suite v6 (today) | Suite v7 |
|---|---|---|
| Anchor schema | `rf.anchor.v6` | `rf.anchor.v7` |
| Entry hash, hash chain, anchor hash | SHA-256 | SHA-384 |
| Ledger Merkle tree | RFC 9162, SHA-256 | the RFC 9162 construction with SHA-384 (0x00 / 0x01 prefixes unchanged) |
| Signatures | Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s | **ML-DSA-87** (required) + SLH-DSA-SHA2-256s (optional) + Ed25519 (optional until 2030, then dropped) |
| Key ids | `ed25519:` / `mldsa87:` / `slhdsa-sha2-256s:` + SHA-256 | the same prefixes + `-sha384:` + SHA-384 |
| Next-key commitment | SHA-256 of the canonical key-id JSON | SHA-384 |
| Sealed keys | Argon2id or scrypt + AES-256-GCM | unchanged; AES-256-GCM is CNSA |

**The CNSA profile.** A v7 node can be set to `RF_SUITE_PROFILE=cnsa2`. ML-DSA-87 is then
the signature that must verify. SLH-DSA, which CNSA 2.0 does not list, and Ed25519 are
kept only as additional, non-counted assurance. The verifier gets a
`--profile cnsa2` option that counts only ML-DSA-87 signatures and SHA-384 hashes.

## Moving an existing ledger: a bridge anchor

History written under SHA-256 cannot be signed again under SHA-384 without rewriting
it. The bridge applies RFC 4998's hash-tree renewal idea to the ledger itself:

1. The **bridge anchor**, the first `rf.anchor.v7`, carries the SHA-256 head of the old
   history: the newest v6 anchor hash, so v6 verifiers see an unbroken chain. It also
   carries `history_sha384`, a SHA-384 Merkle root over every existing entry and every
   old anchor, each hashed again with SHA-384.
2. The bridge is signed by the v6 keys in force (a rotation, `core/rf_rotation.py`) and
   by the new v7 keys.
3. From the bridge on, entries chain with SHA-384.
4. A verifier checks history in two parts. It checks the old part as today. It then
   checks that `history_sha384` matches the entries hashed again with SHA-384. That
   check proves the old entries existed unchanged when the bridge was signed, so their
   protection no longer depends on SHA-256.

## Witnessing

C2SP formats fix the tree hash at 32 bytes. The `hash[32]` field of tlog-cosignature's
`CosignedSubtree` is one example, as are SHA-256 key ids. A SHA-384 anchor log therefore
cannot be cosigned by standard C2SP witnesses. Options, for decision when v7 is built:

- **(a)** The witness log's leaves stay 32 bytes. Each leaf is the SHA-256 of the
  SHA-384 anchor hash, and the tree stays SHA-256. Witnesses keep working, but the
  witness evidence is SHA-256 evidence, outside the CNSA profile. This is enough when
  witnessing is supplementary.
- **(b)** Propose a SHA-384 variant to C2SP. That is slow, and depends on the ecosystem.

Proposed: (a). Report witness evidence as non-CNSA in `--profile cnsa2`, the same way
`--pq-only` reports classical evidence.

## Work, when triggered

| Area | Change |
|---|---|
| `core/rf_core.py`, `core/rf_merkle.py`, `core/rf_keys.py`, `core/rf_rotation.py` | The hash function becomes a parameter of the suite, plus the bridge anchor |
| `verifier/rf_verify.py` | v7 anchors, bridge verification, `--profile cnsa2` |
| `tools/rf_buyer_check.py` | v7 in suites and posture, profile reporting |
| `docs/EVIDENCE-BUNDLE-SPEC.md` | `rf.anchor.v7`, `rf.evidence.v5` |
| Tests | SHA-384 known-answer vectors, and a bridge over a history with rotations and kit replacements. Every attack in `tools/rf_demo.py` is repeated on v7 |
| CBOM | SHA-384 moves from verify-only to integrity, and the SHA-256 note is updated |

Estimate: 3 to 4 weeks of implementation, plus a focused re-review of the bridge (about
3 to 5 reviewer-days).

## Cost

- 16 more bytes per hash: entries, proof paths, pins.
- SHA-384 is about as fast as SHA-256 on 64-bit CPUs, and faster on some.
- Proofs and receipts grow by about 50% in their hash paths.
