# rf-node-pins

Written only by `termux/rf-daily.sh` on the RightsFrames Termux node. Every day, and when
a recorded run of an AI agent starts and ends, the node signs a new ledger anchor
(Ed25519 + ML-DSA-65, or with signature suite v6 Ed25519 + ML-DSA-87 +
SLH-DSA-SHA2-256s), pins it here, and publishes the proof that the ledger it signs is
the one before it with entries appended.

- `node-pins.jsonl`: one line per anchor (seq, anchor_hash, ledger_count, key_id,
  times). Lines are only ever appended.
- `proofs/AAAAAAAA-BBBBBBBB.json`: an rf.consistency.v1 append-only proof from pinned
  anchor A to pinned anchor B: two signed anchors and their public keys, no ledger
  entry. A published proof is never changed or removed.
- `timestamps/SSSSSSSS-HOST.tst`: an RFC 3161 time-stamp token from the time-stamping
  authority at HOST (DigiCert, Sectigo) over the anchor hash of pin S. It shows, without
  trusting the phone's clock, that the anchor existed no later than the time the
  authority signed. A published token is never changed or removed.
- `revocation/SSSSSSSS-HOST.ocsp` (or `.crl`): evidence that the certificate the
  authority signed token SSSSSSSS-HOST.tst with was not revoked at the token's time: an
  OCSP response (RFC 6960) or CRL (RFC 5280) from the authority's CA, produced after the
  token and at most 7 days later, so anyone can check it offline for good. Published
  once, never changed or removed.
- `checkpoints/SSSSSSSS.checkpoint`: a C2SP checkpoint (signed note) of the node's
  anchor log through anchor S, cosigned by independent witnesses. A witness cosigns only
  checkpoints that extend the ones it cosigned before, so the node cannot show anyone a
  different history with those witnesses' cosignatures. `SSSSSSSS.leaves` lists the
  anchor hashes that checkpoint adds (`SEQ HASH` per line); together the .leaves files
  list every anchor hash, from which anyone can recompute each checkpoint's root.
  Published files are never changed or removed.

The branch only fast-forwards; a repository ruleset makes GitHub refuse rewrites and
deletion.

## Check it yourself

From a clone of the repository's main branch:

    # Windows (PowerShell)
    powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1

    # Linux, macOS or Termux
    python3 -m pip install --require-hashes -r tools/requirements-buyer-check.txt
    python3 tools/rf_buyer_check.py

It verifies every proof against every pin and every time-stamp against the pinned
authority roots, checks every checkpoint against the pins (add `--witness VKEY` for each
witness you trust to check their cosignatures), checks that this branch's history was
only ever appended to, runs the tamper demo, and writes an HTML and JSON report.
