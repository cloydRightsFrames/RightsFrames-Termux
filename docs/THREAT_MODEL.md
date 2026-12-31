# Threat model

This page is the short version. The full model, with every check and its limits, is
[EVALUATION.md](EVALUATION.md) ("Security model" and "Known limitations");
[INDEPENDENT-REVIEW-SCOPE.md](INDEPENDENT-REVIEW-SCOPE.md) lists the claims an
independent review must confirm or refute, with the attacker each is made against,
[VALIDATION.md](VALIDATION.md) what each claim rests on today, and
[CRYPTOGRAPHY-INVENTORY.md](CRYPTOGRAPHY-INVENTORY.md) the algorithms.

```mermaid
flowchart LR
  E[Ledger entries<br/>SHA-256 hash chain] --> A[Anchors<br/>signed, RFC 9162 Merkle root]
  A --> C[Anchor-log checkpoint<br/>C2SP tlog-checkpoint]
  C --> W[Witness cosignatures]
  A --> P[Anchor pins held<br/>outside the operator]
  A --> T[RFC 3161 time-stamps]
  W --> V[Independent verifier<br/>verifier/rf_verify.py]
  P --> V
  T --> V
```

## What the verifier detects

- **Changed, removed or reordered entries.** It recomputes every entry hash and the
  chain from content, and each anchor commits to a ledger head and Merkle root.
- **History rewritten by someone holding the operator's data and keys**, but only
  against an anchor pin held outside the operator (`anchor_pinned`) or witnesses
  (`witnessed`). A bundle that is only self-consistent (`internal_only`) proves
  nothing about history: anyone with the data directory can produce one.
- **Different histories shown to different parties (split view).** A witness never
  cosigns two diverging histories of one log, so everyone who relies on the same
  witnesses, and asks for [more than half](WITNESSING.md#limits) of them, sees the same
  history. Without witnesses, pin holders find it only by comparing pins.
- **A forged anchor from breaking one signature algorithm**, a quantum computer
  included: hybrid anchors carry Ed25519 with ML-DSA-65 (suite v5), or Ed25519,
  ML-DSA-87 and SLH-DSA (suite v6), and every signature must verify. A move back to
  a weaker suite fails.
- **A private part that is not what the entry committed to.** Salt and content must give the digest in the ledger.
- **Hostile input to the verifier.** It fails closed; the fuzz targets in `fuzz/`
  and the tests check that malformed evidence ends in a verification failure, not a
  crash.

## If somebody takes over the server

The [server edition](OPERATIONS.md) runs two programs in containers of their own: the API, which can be reached, and
the operator, which signs, publishes and backs up, and only calls out. They share one data directory, of which the API
can write the folder with the database alone.

| Taken over | They can | They cannot |
|---|---|---|
| The API | read every entry, the private parts and the sealed keys; add entries, and change or remove those that no anchor covers yet; destroy the ledger; make principals; have the API and its metrics lie | sign, publish, reach the backups, open the keys, change what is signed without the operator refusing to sign and saying so |
| The operator, or the machine | all of that; sign with the keys in use, publish and back up with its logins | change what is published where the git server refuses it; rotate to keys of their own, if the next-key kit was never on the server; take back pins, time-stamps and cosignatures that others hold |

What an anchor does not cover yet is the weak spot, so anchor often (`RF_ANCHOR_EVERY=1h`). A flaw in SQLite that lets a
crafted database run code in the program that opens it would be a way from the API to the operator; the operator
opens the ledger with SQLite's defences for untrusted files on, and refuses a database whose structure is not its own.
[What to do then](OPERATIONS.md#somebody-broke-in).

On a phone there is no such wall: whoever has the user of the node has the node, and with the passphrase its keys.

## What it does not cover

- Entries written after the newest anchor (reported as unanchored).
- Whether the system that wrote an entry recorded the truth: the ledger shows
  records were not altered afterwards, nothing more.
- A thief holding the current keys can sign anchors until a key rotation; pins held
  elsewhere decide which fork is genuine.
- **The loss of an anchor that is public but in no backup.** Nobody can continue such a
  record. The node publishes an anchor only once a proven backup holds it. What is left: backups
  that fail for more than 12 hours (`RF_BACKUP_FIRST=always` waits for them however long it
  takes), a node without a backup target, and the loss of the backups themselves.
- **Copies of an erased private part** in older backups, on flash storage or with whoever was given it
  ([PERSONAL-DATA.md](PERSONAL-DATA.md#what-erasing-cannot-do)). Until it is erased, somebody who holds the node's
  files can read it: encrypt the disk.
- RFC 3161 time-stamps and Ed25519 witness cosignatures are classical signatures.
- Witnesses are supported but not yet cosigning the live record, and no independent
  security review has been done yet.
