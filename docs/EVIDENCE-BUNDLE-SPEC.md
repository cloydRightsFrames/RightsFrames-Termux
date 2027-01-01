# RightsFrames Evidence Bundle (rf.evidence.v1 / v2 / v3 / v4)

ZIP with exactly these members:

- `rf.evidence.v1`: `manifest.json`, `ledger.jsonl`, `anchors.jsonl`, `signing_key.pub.pem`.
- `rf.evidence.v2`: the v1 members plus `signing_key_mldsa65.pub.pem` (ML-DSA-65 SPKI PEM).
  The exporter writes v2 whenever the data directory holds an ML-DSA-65 public key.
- `rf.evidence.v3` (written by v0.6.0+): the v2 members plus `checkpoint` and `checkpoint_key.pub.pem`.
  The exporter writes v3 whenever the node holds a witnessed checkpoint (`--no-checkpoint` writes v2). See
  [Witnessed checkpoint](#witnessed-checkpoint-rfevidencev3) below.
- `rf.evidence.v4` (signature suite v6): the v1 members plus `signing_key_mldsa87.pub.pem` (ML-DSA-87
  SPKI PEM) and `signing_key_slhdsa.pub.pem` (SLH-DSA-SHA2-256s SPKI PEM, RFC 9909: OID
  2.16.840.1.101.3.4.3.24, no parameters), and `checkpoint` with `checkpoint_key.pub.pem` when the node
  holds a witnessed checkpoint (both or neither). The exporter writes v4 whenever the node's keys are
  suite v6 keys. See [Signature suite v6](#signature-suite-v6-rfanchorv6) below.

Members:

- `ledger.jsonl`: one canonical JSON object per line: `id, ts, entry_type, payload (string), prev_hash, entry_hash`.
  `entry_hash = SHA-256("{id}|{prev_hash}|{ts}|{entry_type}|{payload}")`, genesis `prev_hash` = 64 zeros.
  `payload` is canonical JSON: sorted keys, separators `,` `:`, UTF-8 not ASCII-escaped, no NaN/Infinity.
- `anchors.jsonl`: one anchor per line. `anchor_hash = SHA-256(canonical JSON of the core fields)`.
  - `rf.anchor.v2` core: `schema, seq, created_at, ledger_count, ledger_head, prev_anchor_hash, key_id`;
    Ed25519 `signature` over the ASCII `anchor_hash`.
  - `rf.anchor.v3` (hybrid, post-quantum) core: v2 core plus `pq_key_id`; carries the Ed25519
    `signature` AND `pq_signature`, an ML-DSA-65 (NIST FIPS 204) signature over the same ASCII
    `anchor_hash` with context string `rf.anchor.v3`. Both signatures must verify.
  - `rf.anchor.v4` (hybrid with Merkle commitment, written by v0.4.0+) core: v3 core plus `merkle_root`,
    the RFC 9162 Merkle tree head over entries 1..`ledger_count`: leaf = SHA-256(0x00 || raw 32-byte
    `entry_hash`), node = SHA-256(0x01 || left || right), empty tree = SHA-256(""), split at the largest
    power of two below n, odd nodes never duplicated. Ed25519 `signature` and ML-DSA-65 `pq_signature`
    over the ASCII `anchor_hash`, ML-DSA context string `rf.anchor.v4`. The verifier recomputes every
    `merkle_root` from the ledger.
  - `rf.anchor.v5` (hybrid, Merkle, next-key commitment, written by v0.5.0+) core: v4 core plus
    `next_key_digest`; ML-DSA context string `rf.anchor.v5`. A key rotation anchor's core also holds
    `rotation`. See [Key rotation](#key-rotation-rfanchorv5-and-v6) below.
  - `rf.anchor.v6` (signature suite v6: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s) core: v5 core plus
    `slh_key_id`, where `next_key_digest` is `null` until the key period's first commitment. Carries
    three signatures over the ASCII `anchor_hash`: Ed25519 `signature`, ML-DSA-87 `pq_signature` and
    SLH-DSA-SHA2-256s `slh_signature` (NIST FIPS 205, pure mode), both post-quantum ones with context
    string `rf.anchor.v6`. All three must verify.
  - Legacy anchors (no `key_id`) hash `json.dumps(core, sort_keys=True)` and may not claim `rf.anchor.v3`.
  - Each anchor must satisfy `ledger_head == entry_hash of entry[ledger_count]` and chain to its
    predecessor through `prev_anchor_hash`.
  - `ledger_count` and `created_at` never decrease from one anchor to the next. The signer refuses to
    create an anchor that would break either rule, or whose ledger does not contain the entry hash its
    newest anchor signed at that anchor's `ledger_count`.
  - Formats are exact: every hash is 64 lowercase hex characters and every `ts` and `created_at` is
    `YYYY-MM-DDTHH:MM:SS.ffffffZ`, with nothing before or after (no whitespace, no trailing newline).
  - No downgrade: once a v3 to v6 anchor appears, every later anchor must be one of them; once a v4 to
    v6 anchor appears, every later anchor must be v4 to v6; once an anchor carries a next-key commitment
    (v5, or v6 with a non-null `next_key_digest`), every later anchor must carry one; once a v6 anchor
    appears, every later anchor must be v6. After a v3 to v5 anchor, the first v6 anchor must be a key
    rotation (signed by the keys in force); a ledger of v2 anchors may continue with v6 directly.
- `signing_key.pub.pem`: Ed25519 SPKI PEM, the CURRENT key (of the newest key period).
  `key_id = "ed25519:" + SHA-256(raw 32-byte public key)`.
- `signing_key_mldsa65.pub.pem` (v2, v3): `pq_key_id = "mldsa65:" + SHA-256(raw 1952-byte public key)`.
- `signing_key_mldsa87.pub.pem` (v4): `pq_key_id = "mldsa87:" + SHA-256(raw 2592-byte public key)`.
- `signing_key_slhdsa.pub.pem` (v4): `slh_key_id = "slhdsa-sha2-256s:" + SHA-256(raw 64-byte public key)`.
- `manifest.json`: member hashes/sizes and ledger/anchor summary (`pq_key_id` in v2 to v4; `slh_key_id`
  in v4; also `checkpoint_size` and `checkpoint_key_id` with a checkpoint). Integrity metadata only, not
  a trust anchor; the verifier cross-checks every field against the members.

## Size limits

So that a hostile file cannot exhaust whoever checks it, the verifier refuses anything larger than
this, and the node writes nothing larger:

| What | At most |
|---|---|
| `ledger.jsonl` or `anchors.jsonl` in a bundle, unpacked | 16 GiB each, some 35 million entries of ordinary size (440 bytes); `--max-member-gib` changes it |
| Every other member of a bundle | 1 MiB |
| Anchors in a bundle | 1,000,000 |
| A line of `ledger.jsonl` or `anchors.jsonl` | 2 MiB |
| An entry's `payload`, and its `entry_type` | 262,144 bytes, and 128 characters |
| A receipt or a consistency proof | 32 MiB |
| A disclosure, and its `content` | 2 MiB, and 262,144 bytes |
| An inclusion or consistency path | 64 hashes |
| A witnessed checkpoint | 65,536 bytes |
| Rotations, and kit replacements, in a consistency proof | 64 of each |

A bundle whose ledger or directory passes 4 GiB is a ZIP64 archive. The verifier reads the ledger and
the anchors as streams: its memory grows by about 200 bytes per anchor and not with the ledger.

A ledger may grow past what a bundle can hold: the exporter then says so and writes nothing, while
anchors, receipts and consistency proofs go on.
[VALIDATION.md](https://github.com/cloydRightsFrames/RightsFrames-Termux/blob/main/docs/VALIDATION.md#how-large-a-record-can-get)
of RightsFrames has the measured times and sizes.

## Key rotation (rf.anchor.v5 and v6)

A key period is the run of anchors signed by one set of keys: Ed25519 + ML-DSA-65 (suite v5), or
Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s (suite v6).

- **Commitment.** `next_key_digest = SHA-256(canonical JSON {"key_id": K, "pq_key_id": P})` for suite v5
  next keys, or `SHA-256(canonical JSON {"key_id": K, "pq_key_id": P, "slh_key_id": S})` for suite v6 next
  keys, where K, P and S are the key ids the next rotation must install. The first committing anchor of
  a key period fixes it, and every later anchor of the period must carry the same value. It may not
  equal the digest of the anchor's own key ids. Suite v5 keys may commit to suite v6 keys; suite v6
  keys never commit to suite v5 keys.
- **Rotation anchor.** A v5 anchor whose core also holds `rotation`, an object with exactly these fields:
  - `mode`: `planned` or `recovery`.
  - `prev_key_id`, `prev_pq_key_id`: the key ids of the period before.
  - `prev_public_key`, `prev_pq_public_key`: those public keys. Each is raw (32 or 1952 bytes) in
    canonical base64, and must hash to its key id.
  - `public_key`, `pq_public_key`: the new public keys, raw in canonical base64. They must hash to the
    anchor's own `key_id` and `pq_key_id`.
  - `prev_next_key_digest`: the commitment in force in the period before, or `null` if there was none.

  The anchor's `signature` and `pq_signature` are made with the NEW keys. A `planned` rotation also
  carries two signatures by the PREVIOUS keys over its ASCII `anchor_hash`, outside the core:
  - `rotation_signature`: Ed25519 over `"rf.key-rotation.v1:" || anchor_hash`;
  - `rotation_pq_signature`: ML-DSA-65 over `anchor_hash`, with context string `rf.key-rotation.v1`.

  A `recovery` rotation carries neither.

  A v6 rotation anchor's `rotation` also holds `prev_slh_key_id` and `prev_slh_public_key` (the previous
  SLH-DSA key, raw 64 bytes in canonical base64; both `null` when the previous keys were suite v5 keys,
  which have none) and `slh_public_key` (the new one, which must hash to the anchor's `slh_key_id`).
  `prev_pq_key_id` names an ML-DSA-65 or ML-DSA-87 key, whichever the previous keys held, and
  `rotation_pq_signature` is made with that key. A planned rotation whose previous keys held an SLH-DSA
  key also carries `rotation_slh_signature`: SLH-DSA over `anchor_hash` with context string
  `rf.key-rotation.v1`. A rotation into suite v6 is a v6 anchor, and a v6 rotation never installs suite v5
  keys.
- **Rules**, checked in chain order. A rotation is valid only if all of these hold:
  - It is not anchor 1, and the anchor before it is hybrid.
  - Its previous keys are the keys in force.
  - It replaces every key, with keys never used before in this ledger.
  - `prev_next_key_digest` equals the commitment in force (`null` if none).
  - When a commitment is in force, the new key ids must hash to it.
  - A `recovery` rotation is valid ONLY when a commitment is in force.

  A rotation starts a new key period with no commitment until a v5 anchor makes one; the rotation
  anchor itself does.
- **Bundles** carry the keys of the newest period. The first period's keys are the first rotation's
  previous keys, and each later period's keys are the ones its rotation installed. The newest period's
  keys must equal the bundle's. A key pin (`--pin-key-id`, `--pin-pq-key-id`, `--pin-slh-key-id`) may
  name the keys of any period. A pin of a retired key, and a rotation made without a commitment, both
  produce warnings.
- **Why it holds.** Someone who steals the current keys can sign anchors, but cannot rotate to keys of
  their own while a commitment is in force: the commitment names other keys, and they cannot change
  it within the period. The owner keeps the committed next keys off the node, so the owner can rotate
  even without the current keys (`recovery`), and every later anchor is signed by keys the thief never
  had. Anchor pins held outside the node still decide which fork is genuine.
- **Kit replacement (a lost next-key kit).** A committing anchor that is not a rotation may also hold
  `kit_replacement` in its core, an object with exactly these fields:
  - `replaced_at`: the `seq` of the anchor that made the replacement (1 to the anchor's own `seq`);
  - `replaces`: the commitment it replaces;
  - `effective_at`: when it takes effect, in the `created_at` format.

  The anchor's `next_key_digest` is the new commitment, which must differ from `replaces`. The anchor
  that makes the replacement (`replaced_at` equal to its own `seq`) is valid only when a commitment is
  in force, `replaces` equals it, no other replacement is pending, and `effective_at` is 14 to 366 days
  after its own `created_at`. Every later anchor dated before `effective_at` must hold the same
  `kit_replacement` and `next_key_digest`. The first anchor dated at or after `effective_at` holds no
  `kit_replacement`, and from that anchor on the new commitment is the one in force for the rest of
  the key period. Until then the replaced commitment stays in force: a rotation that installs its keys
  (with the lost kit, if it turns up) is valid and voids the replacement, and a rotation to the new
  keys is invalid. A verifier accepts an anchor dated at or after `effective_at` only if its own clock
  has reached `effective_at` too (allowing one hour); otherwise whoever holds the current keys could
  date anchors ahead and skip the wait. Verifiers report each replacement: pending, in effect, or void.

  Why it holds: someone who steals the current keys can make a replacement too, but it is public from
  its first anchor on, every anchor restates it, and the owner has the whole wait to rotate past it
  with the committed kit. `created_at` is the node's own claim; an RFC 3161 time-stamp of any later
  pinned anchor bounds when the replacement really existed, and the buyer check warns when that bound
  leaves less than 13 days of the wait. If the committed kit is lost and the keys are stolen, nothing in
  the chain tells the owner's replacement from the thief's: only the owner's own statement does (the
  daily record check's `RF_KIT_REPLACEMENTS`).

## Signature suite v6 (rf.anchor.v6)

A v6 anchor stays unforgeable while any one of its three algorithms holds: Ed25519 (classical),
ML-DSA-87 (FIPS 204, lattice-based, the level CNSA 2.0 names for national security systems) and
SLH-DSA-SHA2-256s (FIPS 205, which rests on SHA-256 alone). Against a quantum computer, which can forge
Ed25519, a forgery needs both post-quantum families broken.

- **New nodes** create suite v6 keys (`RF_SIGNATURE_SUITE=v5` keeps suite v5 for a new node).
- **Existing nodes** move over with `tools/rf_rotate_keys.py upgrade`: a key rotation signed by the keys
  in force, so every pin, receipt and proof made before stays valid, and the first v6 anchor follows
  from the keys a buyer already trusts. When the commitment in force names suite v6 keys (`prepare
  --suite v6`), the upgrade is that one rotation. When it names suite v5 keys, the upgrade is two: a
  suite v5 rotation to the committed keys, then a v6 rotation signed by them, which the first rotation's
  anchor commits to.
- **Verifier.** `--pin-slh-key-id` pins the SLH-DSA key; `--require-slh-dsa` fails unless the newest
  anchor (a receipt's anchor, a proof's second anchor) is v6. The report gives `slh_anchors`,
  `slh_protected_through_entry` and `signature_suites`: which anchors rely on which algorithms, as runs
  of anchors (`from_anchor`, `to_anchor`, `algorithms`).
- **Sizes.** An ML-DSA-87 signature is 4627 bytes and an SLH-DSA-SHA2-256s signature 29792 bytes, so a
  v6 anchor is about 46 KiB and a v6 rotation anchor about 100 KiB. Signing with the pure-Python SLH-DSA
  (verifier/rf_slhdsa.py) takes about a second; verifying takes milliseconds.

## Witnessed checkpoint (rf.evidence.v3)

The node's anchor log is a C2SP transparency log, and witnesses cosign its checkpoints
(docs/WITNESSING.md).

- **Leaves.** Leaf *i* is the raw 32-byte `anchor_hash` of anchor *i* (anchor `seq` *i*), in an
  RFC 6962 / RFC 9162 Merkle tree: leaf = SHA-256(0x00 || anchor hash), node = SHA-256(0x01 || left ||
  right).
- **Origin.** `rightsframes.online/anchor-log/` followed by the hex `anchor_hash` of anchor 1.
  RightsFrames up to v0.7.0 began it with `rightsframes/`; a checkpoint under that name is
  refused, because a node with two names could show witnesses two histories.
- **`checkpoint`.** A C2SP signed note (c2sp.org/signed-note) whose text is a C2SP checkpoint
  (c2sp.org/tlog-checkpoint) with exactly three lines and no extension lines: the origin, the tree size
  S in decimal (1 ≤ S ≤ the number of anchors), and the base64 root hash of anchors 1..S. Signature
  lines are `— <name> <base64(key hash || signature)>`, with key hash = SHA-256(name || 0x0A || type ||
  public key)[:4]:
  - the node's checkpoint key: name = the origin, type 0x01, Ed25519 over the note text;
  - each witness key (c2sp.org/tlog-cosignature), its signature being the 8-byte big-endian time T
    followed by:
    - type 0x06, ML-DSA-44: a FIPS 204 signature (empty context, 2420 bytes) over the
      `CosignedSubtree` structure `"subtree/v1\n\0"` || len(name) || name || T || len(origin) ||
      origin || 0 || S || root, the integers big-endian 64-bit and each length one byte; or
    - type 0x04, Ed25519 `cosignature/v1`: an Ed25519 signature over `cosignature/v1\ntime <T>\n` ||
      note text.

    One witness may sign with one key of each type under its name.
  At most 64 KiB.
- **`checkpoint_key.pub.pem`.** The checkpoint key, Ed25519 SPKI PEM. `checkpoint_key_id` =
  `ed25519:` + SHA-256(raw public key). Its verifier key is `<origin>+<key hash hex>+<base64(0x01 ||
  public key)>`.
- **Checks.** The verifier recomputes the root from the bundle's anchors 1..S and, when the bundle
  carries the checkpoint key (v3, or v4 with a checkpoint), checks that key's signature. With `--witness VKEY` (type 0x04 or 0x06 verifier keys, repeatable; a witness may be
  named once per key) it checks every cosignature by those keys, refuses a cosignature dated more than
  5 minutes in the future, and requires `--witness-quorum` witnesses (default: all named, each counted
  once) to have cosigned. With `--witness-pq-only`, only ML-DSA-44 cosignatures count; `--witness-max-age HOURS` counts
  only recent ones. A cosignature by a named witness that does not verify fails the bundle.
  `--require-witnessed-head` requires S to equal the number of anchors; otherwise the entries after
  anchor S are reported as not covered by the witnessed checkpoint. `--checkpoint FILE` checks a checkpoint obtained
  separately (for example from a witness's monitoring endpoint) instead of the bundle's own.

Trust levels: `internal_only` (self-consistent), `key_pinned`, `anchor_pinned`, `witnessed`. Exit code 0
only for `anchor_pinned` and `witnessed`. An anchor pin also pins `key_id` and `pq_key_id`, because the
anchor hash commits to both. `witnessed` means that a quorum of witnesses the verifier named cosigned a
checkpoint whose root commits to the bundle's anchors 1..S: those witnesses saw this history and no
other, so a party who relies on the same witnesses sees the same anchors.

Guarantee: modification, deletion, reordering or truncation of anchored history is detected IF an anchor hash
recorded outside the operator's infrastructure is supplied, or IF the bundle's checkpoint is cosigned by
witnesses the verifier trusts. Without either, nothing is proven about history.
History is pinned only up to the newest pinned anchor (`pinned_through_entry`); later entries are reported as
`entries_beyond_pin`, and `--require-full-pin` fails if any exist.

Post-quantum: the newest post-quantum anchor (v3 to v6) protects every entry up to its `ledger_count`
(`pq_protected_through_entry`), because it hash-commits to the ledger head and the whole anchor chain;
the newest v6 anchor does the same for SLH-DSA (`slh_protected_through_entry`). `--require-pq` fails
unless the newest anchor is post-quantum; `--pin-pq-key-id` pins the ML-DSA key (ML-DSA-65 or ML-DSA-87).

## Single-entry inclusion receipt (rf.receipt.v1)

One canonical JSON object with exactly these fields:

- `schema`: `rf.receipt.v1`.
- `entry`: one ledger row as in `ledger.jsonl` (`id, ts, entry_type, payload, prev_hash, entry_hash`);
  `entry_hash` must equal the entry hash recomputed from the row.
- `leaf_index` (= `id - 1`) and `tree_size` (= the anchor's `ledger_count`, at least `id`).
- `inclusion_path`: RFC 9162 section 2.1.3.1 audit path, hex SHA-256 node hashes, leaf to root.
- `anchor`: one complete `rf.anchor.v4`, `v5` or `v6` anchor; its signatures must verify with the keys below and the
  path must lead from the entry's leaf hash to its `merkle_root` (RFC 9162 section 2.1.3.2). When
  `id == tree_size`, `entry_hash` must also equal `ledger_head`.
- `signing_key_pem`, `pq_signing_key_pem`: Ed25519 and ML-DSA (ML-DSA-65, or ML-DSA-87 for a v6 anchor)
  SPKI PEM; their key ids must match the anchor's `key_id` and `pq_key_id`. After a rotation these are
  the keys of the anchor's own key period.
- `slh_signing_key_pem`: present exactly when the anchor is v6, the SLH-DSA-SHA2-256s SPKI PEM; its key
  id must match the anchor's `slh_key_id`.

Trust levels are the bundle ones. A receipt is `anchor_pinned` only when a pin names its anchor's `seq`
and hash; export it against an anchor you have pinned (`--anchor-seq`). It discloses the entry, its
`prev_hash`, the anchor, and `ceil(log2 n)` interior hashes; no other entry content.

Not covered: entries after the last anchor; truthfulness of what was logged; key compromise before revocation.

## The private part of an entry (rf.disclosure.v1)

An entry can have a private part that is not in the ledger, for personal data above all. The `payload`
then holds only its digest, in the top-level field `private_sha256`:

`private_sha256 = SHA-256("rf.private.v1" || 0x00 || salt || content)`, as 64 lowercase hex characters

- `salt`: 64 random bytes, new for every entry. Without them nobody can try out contents, however few
  there may be, against the digest.
- `content`: the UTF-8 bytes of a canonical JSON object (as for `payload`), at most 262,144 bytes.

Whoever may see the private part gets it as one JSON object with exactly these fields:

- `schema`: `rf.disclosure.v1`.
- `entry_id` and `entry_hash`: the entry that committed to it.
- `salt`: 128 lowercase hex characters.
- `content`: the content as a string, byte for byte as it was hashed.

Together with a receipt for the entry, or a bundle, it proves what the entry said (`--disclosure FILE`,
repeatable). The verifier fails unless the entry has this `entry_hash` and this digest, and unless the
entry is covered by what the caller holds: the newest pinned anchor or witnessed checkpoint, or without
either the newest anchor. The digest can also be made without any program of ours:

```bash
{ printf 'rf.private.v1\0'; printf "$(jq -j .salt disclosure.json | sed 's/../\\x&/g')"; jq -j .content disclosure.json; } | sha256sum
```

Once the operator has deleted the salt and the content, the ledger verifies as before, and the digest
says nothing about the content any more, whatever computing power somebody has: the salt is twice as
long as the digest, so that every possible content fits it, each with about 2^256 salts (taking SHA-256
as a random function). The deletion is an entry of its own (`private.erased`, with the numbers of the
`entries`), so that the ledger explains why a private part is missing. A node never puts a private part,
or its salt, into a bundle, a receipt, another entry or its log.

## Append-only consistency proof (rf.consistency.v1)

One canonical JSON object with the fields `schema` (`rf.consistency.v1`), `first_anchor`, `second_anchor`
(complete v4 to v6 anchors, first earlier than second), `consistency_path` (RFC 9162 section 2.1.4
consistency path between their two `merkle_root`s), `signing_key_pem` and `pq_signing_key_pem` (the keys
of the FIRST anchor), and `slh_signing_key_pem` exactly when the first anchor is v6. When the keys were
rotated between the two anchors (including the move to suite v6), it also has `rotations`: every
rotation anchor after the first anchor and before the second, in order (at most 64). When a kit
replacement was made after the first anchor and before the second, it also has `kit_replacements`:
every anchor in that range that makes one (`replaced_at` equal to its own `seq`), in order (at most
64). The verifier follows the key periods from the first anchor's keys through each rotation and kit
replacement, in `seq` order, applying the rules above, to the keys that must have signed the second
anchor. Leaving one out fails, unless a rotation in the same proof voided it: the next anchor would
restate a replacement the proof does not show, or commit to other keys than the ones in force. When
the first anchor restates a pending replacement, its `replaces` is taken as the commitment in force. A proof whose first anchor is v4 cannot show the
commitment in force at that time; the verifier says so, and only the bundle checks every rotation
against its commitment.

## COSE Receipts (RFC 9942)

The same inclusion and consistency proofs, in the IETF's standard COSE form, so that COSE and
SCITT (RFC 9943) tooling can check them. Each receipt is a COSE_Sign1 (CBOR tag 18) in core
deterministic CBOR (RFC 8949 section 4.2.1):

- **The protected header**, which the signature covers:
  - `1` alg: `-49` ML-DSA-65 or `-50` ML-DSA-87 (the anchor's post-quantum key), or `-19` Ed25519.
  - `4` kid: the RightsFrames key id as UTF-8 bytes (`mldsa65:<hex>`, `ed25519:<hex>`).
  - `15` CWT claims:
    - `1` iss: the node's name, `rightsframes/anchor-log/<anchor 1 hash>`. Only the witnessed
      log's origin is under `rightsframes.online`;
    - `6` iat: the anchor's `created_at` in POSIX seconds;
    - `7` cti: the 32-byte anchor hash.
  - `395` vds: `1`, RFC9162_SHA256.
  - `-65537`: the tree size, the anchor's `ledger_count`. RFC 9942 signs the root but not the
    tree size inside the proof, and an inclusion path can yield the same root under two tree
    sizes. RightsFrames therefore binds the size in this private-use label, and a verifier must
    require the proof's size to equal it.
- **The payload** is detached (`nil`). It is the anchor's `merkle_root`, which the verifier
  recomputes from the proof. A payload carried in the receipt must equal it.
- **The unprotected header**, `396` vdp, holds one of:
  - `-1`: `[bstr .cbor [tree_size, leaf_index, inclusion_path]]`. The leaf is the entry's
    32-byte `entry_hash`, and its leaf hash is SHA-256(0x00 || entry_hash), as in the JSON
    receipt.
  - `-2`: `[bstr .cbor [size_1, size_2, consistency_path]]`, with the second anchor's root as
    the payload. The verifier needs the first anchor's root.
- **The signature** is over the Sig_structure `["Signature1", protected, h'', root]`. ML-DSA
  uses the empty context. The anchors' own ML-DSA signatures use the anchor schema as their
  context and sign an anchor hash, not CBOR, so neither signature can be taken for the other.

**Root signatures.** The signature covers the root and the protected header, not the proof.
The node therefore signs each anchored root once (`tools/rf_cose_roots.py sign`, which the
daily run calls after each anchor) and keeps it in `cose_roots.jsonl` in the data directory.
The exporters (`rf_export_receipt.py --cose-dir`, `rf_export_consistency.py --cose-dir`) build
receipts from it without a private key. Before signing a root, the node checks three things:
- the whole anchor log verifies;
- the root matches the one recomputed from the ledger;
- the anchor belongs to the current key period.

It checks each new signature with the independent verifier before storing it.

SLH-DSA has no COSE algorithm identifier yet, so a v6 anchor's COSE receipts carry ML-DSA-87 and
Ed25519. Its JSON receipts carry all three signatures.

**Verification** (`verifier/rf_cose.py`, MIT, independent of the node) rejects:
- any CBOR that is not deterministic;
- an untagged receipt;
- an unknown alg, `vds ≠ 1`, or any `crit` header;
- a key whose type, key id or `--pin-key-id` does not match;
- a mismatched `--origin`;
- a malformed proof, or a leaf index at or beyond the tree size;
- a proof size that differs from the signed size;
- a signature that does not verify.
