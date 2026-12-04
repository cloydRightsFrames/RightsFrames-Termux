# RightsFrames Evidence Bundle (rf.evidence.v1 / v2 / v3)

ZIP with exactly these members:

- `rf.evidence.v1`: `manifest.json`, `ledger.jsonl`, `anchors.jsonl`, `signing_key.pub.pem`.
- `rf.evidence.v2`: the v1 members plus `signing_key_mldsa65.pub.pem` (ML-DSA-65 SPKI PEM).
  The exporter writes v2 whenever the data directory holds an ML-DSA-65 public key.
- `rf.evidence.v3` (written by v0.6.0+): the v2 members plus `checkpoint` and `checkpoint_key.pub.pem`.
  The exporter writes v3 whenever the node holds a witnessed checkpoint (`--no-checkpoint` writes v2). See
  [Witnessed checkpoint](#witnessed-checkpoint-rfevidencev3) below.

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
    `rotation`. See [Key rotation](#key-rotation-rfanchorv5) below.
  - Legacy anchors (no `key_id`) hash `json.dumps(core, sort_keys=True)` and may not claim `rf.anchor.v3`.
  - Each anchor must satisfy `ledger_head == entry_hash of entry[ledger_count]` and chain to its
    predecessor through `prev_anchor_hash`.
  - `ledger_count` and `created_at` never decrease from one anchor to the next. The signer refuses to
    create an anchor that would break either rule, or whose ledger does not contain the entry hash its
    newest anchor signed at that anchor's `ledger_count`.
  - Formats are exact: every hash is 64 lowercase hex characters and every `ts` and `created_at` is
    `YYYY-MM-DDTHH:MM:SS.ffffffZ`, with nothing before or after (no whitespace, no trailing newline).
  - No downgrade: once a v3, v4 or v5 anchor appears, every later anchor must be one of them; once a v4
    or v5 anchor appears, every later anchor must be v4 or v5; once a v5 anchor appears, every later
    anchor must be v5.
- `signing_key.pub.pem`: Ed25519 SPKI PEM, the CURRENT key (of the newest key period).
  `key_id = "ed25519:" + SHA-256(raw 32-byte public key)`.
- `signing_key_mldsa65.pub.pem` (v2 only): `pq_key_id = "mldsa65:" + SHA-256(raw 1952-byte public key)`.
- `manifest.json`: member hashes/sizes and ledger/anchor summary (`pq_key_id` in v2; also
  `checkpoint_size` and `checkpoint_key_id` in v3). Integrity metadata only, not a trust anchor; the
  verifier cross-checks every field against the members.

## Key rotation (rf.anchor.v5)

A key period is the run of anchors signed by one Ed25519 + ML-DSA-65 key pair.

- **Commitment.** `next_key_digest = SHA-256(canonical JSON {"key_id": K, "pq_key_id": P})`, where K and
  P are the key ids of the key pair the next rotation must install. The first v5 anchor of a key period
  fixes it, and every later anchor of the period must carry the same value. It may not equal the digest
  of the anchor's own key ids.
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
- **Rules**, checked in chain order. A rotation is valid only if all of these hold:
  - It is not anchor 1, and the anchor before it is hybrid.
  - Its previous keys are the keys in force.
  - It replaces both keys, with keys never used before in this ledger.
  - `prev_next_key_digest` equals the commitment in force (`null` if none).
  - When a commitment is in force, the new key ids must hash to it.
  - A `recovery` rotation is valid ONLY when a commitment is in force.

  A rotation starts a new key period with no commitment until a v5 anchor makes one; the rotation
  anchor itself does.
- **Bundles** carry the keys of the newest period. The first period's keys are the first rotation's
  previous keys, and each later period's keys are the ones its rotation installed. The newest period's
  keys must equal the bundle's. A key pin (`--pin-key-id`, `--pin-pq-key-id`) may name the keys of any
  period. A pin of a retired key, and a rotation made without a commitment, both produce warnings.
- **Why it holds.** Someone who steals the current keys can sign anchors, but cannot rotate to keys of
  their own while a commitment is in force: the commitment names other keys, and they cannot change
  it within the period. The owner keeps the committed next keys off the node, so the owner can rotate
  even without the current keys (`recovery`), and every later anchor is signed by keys the thief never
  had. Anchor pins held outside the node still decide which fork is genuine.

## Witnessed checkpoint (rf.evidence.v3)

The node's anchor log is a C2SP transparency log, and witnesses cosign its checkpoints
(docs/WITNESSING.md).

- **Leaves.** Leaf *i* is the raw 32-byte `anchor_hash` of anchor *i* (anchor `seq` *i*), in an
  RFC 6962 / RFC 9162 Merkle tree: leaf = SHA-256(0x00 || anchor hash), node = SHA-256(0x01 || left ||
  right).
- **Origin.** `rightsframes/anchor-log/` followed by the hex `anchor_hash` of anchor 1.
- **`checkpoint`.** A C2SP signed note (c2sp.org/signed-note) whose text is a C2SP checkpoint
  (c2sp.org/tlog-checkpoint) with exactly three lines and no extension lines: the origin, the tree size
  S in decimal (1 ≤ S ≤ the number of anchors), and the base64 root hash of anchors 1..S. Signature
  lines are `— <name> <base64(key hash || signature)>`, with key hash = SHA-256(name || 0x0A || type ||
  public key)[:4]:
  - the node's checkpoint key: name = the origin, type 0x01, Ed25519 over the note text;
  - each witness: type 0x04, `cosignature/v1` (c2sp.org/tlog-cosignature), whose signature is the
    8-byte big-endian time T followed by an Ed25519 signature over
    `cosignature/v1\ntime <T>\n` || note text.
  At most 64 KiB.
- **`checkpoint_key.pub.pem`.** The checkpoint key, Ed25519 SPKI PEM. `checkpoint_key_id` =
  `ed25519:` + SHA-256(raw public key). Its verifier key is `<origin>+<key hash hex>+<base64(0x01 ||
  public key)>`.
- **Checks.** The verifier recomputes the root from the bundle's anchors 1..S and, when the bundle
  carries the checkpoint key (v3), checks that key's signature. With `--witness VKEY` (type 0x04 verifier keys, repeatable) it checks every
  cosignature by those witnesses, refuses a cosignature dated more than 5 minutes in the future, and
  requires `--witness-quorum` of them (default: all) to have cosigned; `--witness-max-age HOURS` counts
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

Post-quantum: the newest v3 anchor protects every entry up to its `ledger_count`
(`pq_protected_through_entry`), because it hash-commits to the ledger head and the whole anchor chain.
`--require-pq` fails unless the newest anchor is v3; `--pin-pq-key-id` pins the ML-DSA-65 key.

## Single-entry inclusion receipt (rf.receipt.v1)

One canonical JSON object with exactly these fields:

- `schema`: `rf.receipt.v1`.
- `entry`: one ledger row as in `ledger.jsonl` (`id, ts, entry_type, payload, prev_hash, entry_hash`);
  `entry_hash` must equal the entry hash recomputed from the row.
- `leaf_index` (= `id - 1`) and `tree_size` (= the anchor's `ledger_count`, at least `id`).
- `inclusion_path`: RFC 9162 section 2.1.3.1 audit path, hex SHA-256 node hashes, leaf to root.
- `anchor`: one complete `rf.anchor.v4` or `rf.anchor.v5` anchor; both signatures must verify with the keys below and the
  path must lead from the entry's leaf hash to its `merkle_root` (RFC 9162 section 2.1.3.2). When
  `id == tree_size`, `entry_hash` must also equal `ledger_head`.
- `signing_key_pem`, `pq_signing_key_pem`: Ed25519 and ML-DSA-65 SPKI PEM; their key ids must match the
  anchor's `key_id` and `pq_key_id`. After a rotation these are the keys of the anchor's own key period.

Trust levels are the bundle ones. A receipt is `anchor_pinned` only when a pin names its anchor's `seq`
and hash; export it against an anchor you have pinned (`--anchor-seq`). It discloses the entry, its
`prev_hash`, the anchor, and `ceil(log2 n)` interior hashes; no other entry content.

Not covered: entries after the last anchor; truthfulness of what was logged; key compromise before revocation.

## Append-only consistency proof (rf.consistency.v1)

One canonical JSON object with the fields `schema` (`rf.consistency.v1`), `first_anchor`, `second_anchor`
(complete v4 or v5 anchors, first earlier than second), `consistency_path` (RFC 9162 section 2.1.4
consistency path between their two `merkle_root`s), `signing_key_pem` and `pq_signing_key_pem` (the keys
of the FIRST anchor). When the keys were rotated between the two anchors, it also has `rotations`: every
rotation anchor after the first anchor and before the second, in order (at most 64). The verifier
follows the key periods from the first anchor's keys through each rotation, applying the rules above,
to the keys that must have signed the second anchor. A proof whose first anchor is v4 cannot show the
commitment in force at that time; the verifier says so, and only the bundle checks every rotation
against its commitment.
