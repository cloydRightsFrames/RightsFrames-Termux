# Witnesses: one history for everyone

Pins and append-only proofs show that the history a party was shown only ever grew.
They do not show that two parties were shown the *same* history. A node that holds its
own keys could keep two anchor logs and show one to a buyer and the other to an
auditor (a "split view"). Only comparing pins would expose it.

Witnesses close that gap without anyone comparing pins. A witness is an independent
server that remembers the newest checkpoint of the node's anchor log it has cosigned.
It cosigns a new checkpoint only with a valid proof that the new one extends the old
one. An honest witness therefore never cosigns two diverging histories. A buyer who
requires cosignatures from witnesses they trust knows they see the history that
everyone else relying on those witnesses sees.

RightsFrames uses the open C2SP formats and protocol, so any C2SP witness can witness a
RightsFrames node. That includes the public witness network at witness-network.org.

## How it works

- **The log** is the node's anchor log. Leaf *i* is the raw 32-byte `anchor_hash` of
  anchor *i*, in an RFC 6962 / RFC 9162 Merkle tree.
- **The origin** is the log's name: `rightsframes.online/anchor-log/` followed by the
  anchor hash of anchor 1. The domain is the project's own, as the witness network
  recommends, and the hash gives every node a name of its own. It is derived from the
  ledger and cannot be configured, so one node has exactly one origin. A second origin
  for the same node is impossible.
- **The checkpoint key** is a separate Ed25519 key, `checkpoint_key.pem` in the data
  directory. It is sealed like the anchor keys (key role `checkpoint`), or it stays in
  a device through `RF_CHECKPOINT_SIGNER_COMMAND` (see EXTERNAL-SIGNERS.md). It does not
  rotate with the anchor keys, because every witness is configured with it.
- **A checkpoint** is a C2SP signed note (c2sp.org/signed-note, c2sp.org/tlog-checkpoint):
  the origin, the number of anchors, and the tree's root hash, signed by the checkpoint
  key. Witnesses add cosignatures (c2sp.org/tlog-cosignature):
  - **ML-DSA-44** (signature type 0x06): post-quantum, and recommended by C2SP for new
    deployments. It is FIPS 204 with an empty context over the `CosignedSubtree` structure
    (`subtree/v1`), which also commits to the witness's name.
  - **Ed25519 `cosignature/v1`** (type 0x04).

  A witness may hold one key of each type. It then returns one cosignature per key, and
  still counts as one witness toward the quorum. Clients that understand only Ed25519
  keep working, and post-quantum checks count the ML-DSA-44 cosignature.
- **Submission** follows c2sp.org/tlog-witness. The node POSTs each new checkpoint to
  every witness's `add-checkpoint` endpoint, with the consistency proof from the size
  that witness last cosigned. When a witness reports another size (HTTP 409), the node
  retries from that size.

The node never signs a checkpoint over an anchor log that does not verify, and checks
every cosignature it gets back, of either type. Its own code and the independent
verifier are checked against each other and against test vectors written with the Go
reference implementations (`golang.org/x/mod/sumdb/note`,
`github.com/transparency-dev/formats`, `github.com/transparency-dev/merkle`) in
`tests/data/c2sp/`.

ML-DSA-44 cosignatures are checked in these ways:
- a byte-for-byte test of the `CosignedSubtree` encoding, written out from the
  specification;
- the node and the verifier, which are separate implementations, must agree;
- the signatures themselves come from pyca/cryptography (OpenSSL);
- the code follows the Go reference, `filippo.io/torchwood`, in three rules:
  - it uses the empty FIPS 204 context;
  - it refuses checkpoints with extension lines;
  - it requires the empty hash for an empty tree.

**Against the programs that public witnesses run.** On every change,
`tests/test_outside_witnesses.py` starts `litewitness` (filippo.io/torchwood) and `omniwitness`
(transparency-dev/witness), which others wrote. They learn about the log from a list, as the
public witnesses do, and cosign it with ML-DSA-44 and Ed25519; the independent verifier accepts
the result; and both refuse the same node with a rewritten history. No witness cosigns the live
record yet ([VALIDATION.md](VALIDATION.md#what-is-still-open)).

## Set it up on the node (Termux)

1. Create the checkpoint key, sealed with the same passphrase as the anchor keys:

   ```
   cd ~/RightsFrames-Termux
   RF_KEY_PASSPHRASE_FILE=~/.rightsframes/secrets/rf_key_passphrase RF_REQUIRE_SEALED_KEYS=1 python tools/rf_checkpoint.py --data-dir ~/rightsframes-data init
   ```

   The output shows the origin and the **log verifier key** (`origin+keyhash+key`). This
   is what witnesses are configured with. On a node whose anchor keys are sealed or
   held in a device, `init` refuses to write the checkpoint key as a plaintext file:
   without `RF_KEY_PASSPHRASE_FILE` it stops and writes nothing.

2. Back up `~/rightsframes-data/checkpoint_key.pem` off the phone, next to your key
   kit. The file is sealed, so it is safe to store without the passphrase. If the key
   is lost, every witness has to be asked to accept a new one.

3. Ask witnesses to witness the log:

   - **The public witness network.** Print the request with
     `python tools/rf_checkpoint.py --data-dir ~/rightsframes-data request --contact WHERE`
     and email it yourself, from your own address, to the address it names. The
     maintainers may ignore requests sent by AI agents. The network publishes the
     contact in its log list, so name one that may be public. The network is
     experimental: it runs testing and staging lists, and logs join the staging list.
   - **A witness you or a counterparty run** (see below). The strongest witness for a
     buyer is one the buyer runs, or one run by someone the buyer trusts, such as
     their auditor.

4. When a witness has configured your log, add it with its verifier key and its
   submission URL (both from the witness operator's about page; the URL is the part
   before `/add-checkpoint`), then choose how many must cosign:
   [more than half of them](#limits). Public witnesses read the network's log lists on their own schedule, from every few minutes to once a
   day, and configure new logs from them. Until a witness has configured your log, it
   answers that it does not know the log.

   ```
   python tools/rf_checkpoint.py --data-dir ~/rightsframes-data add-witness --vkey VKEY --url URL
   python tools/rf_checkpoint.py --data-dir ~/rightsframes-data quorum 1
   ```

   `add-witness` refuses to run before `init`, and `quorum` refuses to run before a
   witness is added.

5. From then on, every `rf-daily` run (1.3.0 or later) signs a checkpoint after
   anchoring, asks every witness, and publishes the cosigned checkpoint on
   `rf-node-pins` when the quorum is met. When too few witnesses cosign, the day is
   still anchored, pinned and published. The run exits 4 and posts a notification,
   and the next run asks again with a proof covering both days.

   Only this run asks the witnesses. The seals of recorded agent runs
   (`rf-daily anchor`) do not, however many there are: the request promises at most 24
   checkpoints a day, and the next daily run's checkpoint covers their anchors too.

   A witness added before it configured your log does not raise that alarm. Until the
   quorum is met for the first time, a run where every witness that did not cosign
   answered that it does not know the log (and never cosigned it) only warns that it
   is waiting for the witnesses to list the log (`rf-daily` 1.3.1 or later). Anything
   else still exits 4: a witness that refuses for another reason or cannot be reached,
   a witness that cosigned the log before and no longer knows it, and any shortfall
   after the quorum was first met.

6. Only after the first cosigned checkpoint is published, tell the people who check
   your record which witnesses to require. For this repository's daily record check,
   set the repository variables `RF_WITNESS_KEYS` (the witnesses' verifier keys, taken
   from their operators) and `RF_WITNESS_QUORUM`. With `RF_WITNESS_KEYS` set and no
   cosigned checkpoint published, the check fails.

`python tools/rf_checkpoint.py --data-dir ~/rightsframes-data show` prints the origin,
the log verifier key, where the key is held, every witness with the size it last
cosigned, and the newest witnessed checkpoint.

**Turning witnessing off.** `remove-witness --name NAME` for each witness. Removing the
last one deletes `witnesses.conf`, so `rf-daily` reports witnesses as off rather than
failing. The checkpoints already published stay. Anyone who checks your record with
`--witness`, including the daily record check through `RF_WITNESS_KEYS`, will see
those checkpoints fall behind, so tell them first.

### Files

| Where | File | What |
|---|---|---|
| data directory | `checkpoint_key.pem`, `checkpoint_key.pub.pem` | the checkpoint key (sealed) |
| data directory | `witnesses.conf` | `witness <vkey> <url>` lines and `quorum N` |
| data directory | `witness_state.json` | the size each witness last cosigned |
| data directory | `witnessed_checkpoint.txt` | the newest checkpoint that met the quorum |
| `rf-node-pins` | `checkpoints/SSSSSSSS.checkpoint` | that checkpoint, for anchors 1 to S, as published |
| `rf-node-pins` | `checkpoints/SSSSSSSS.leaves` | the anchor hashes it adds, one `SEQ HASH` line each |

Together the `.leaves` files list every anchor hash in order, including anchors that are
not pinned (a key rotation between daily runs, for example). Anyone can recompute each
published checkpoint's root from them.

## Run a witness

`verifier/rf_witness.py` is a complete reference witness (MIT, Python standard library
plus `cryptography`). It serves the tlog-witness protocol and the monitoring endpoint
`GET <prefix>/<sha256 hex of origin>/checkpoint`. A counterparty, an auditor or a buyer
can run one for a RightsFrames node:

```
python verifier/rf_witness.py init --dir /srv/rf-witness --name witness.example.org/rightsframes
python verifier/rf_witness.py add-log --dir /srv/rf-witness --vkey 'LOG VERIFIER KEY'
python verifier/rf_witness.py serve --dir /srv/rf-witness --listen 127.0.0.1:8080 --prefix /rightsframes
```

`init` makes an ML-DSA-44 key and an Ed25519 key, and prints one verifier key per line.
`--algorithm mldsa44` or `--algorithm ed25519` makes only that one. Give the keys and the
public URL to the node operator.

To give an existing Ed25519 witness a post-quantum key, run:

```
python verifier/rf_witness.py add-key --dir /srv/rf-witness --algorithm mldsa44
```

Then restart it. A log may also sign its own checkpoints with an ML-DSA-44 key (type
0x06, key name = the origin); `add-log` accepts that key too. Serve it behind an HTTPS reverse proxy: the node accepts plain HTTP only on
loopback. To seal the witness key at rest, set `RF_WITNESS_PASSPHRASE_FILE` to a file
holding a passphrase of at least 16 characters before `init` and `serve`.

The reference witness:

- cosigns only checkpoints signed by a log key it trusts (Ed25519 or ML-DSA-44), for an
  origin it knows;
- cosigns with every key it has. ML-DSA-44 does not sign extension lines, so on a checkpoint
  that has them it cosigns with Ed25519 only, and an ML-DSA-44-only witness refuses it;
- cosigns only a checkpoint that a valid consistency proof shows extends the one it
  cosigned before, and keeps every inconsistent request as evidence in `evidence/`;
- re-verifies its own cosignature on its stored state and refuses to serve a log
  whose state was tampered with;
- limits each log to its configured number of checkpoints per day (`--qpd`).

Back up the witness directory. A witness that loses its state starts again from zero
and cannot tell a fork from the real history the first time it sees it.

## Verify

**An evidence bundle.** `tools/rf_export_evidence.py` exports bundle schema
`rf.evidence.v3`, which adds the newest witnessed checkpoint and the checkpoint public
key. Check it against the witnesses you trust:

```
python verifier/rf_verify.py bundle.zip --witness VKEY --witness VKEY2 --witness-quorum 1 --require-witnessed-head
```

Name a witness once for each key you trust. A witness named with both its keys counts
once. `--witness-pq-only` counts only ML-DSA-44 cosignatures toward the quorum, so the
check holds even against a quantum computer that can forge Ed25519. A bad cosignature of
either type still fails the bundle.

The verifier recomputes the checkpoint's root from the bundle's anchors, checks the
checkpoint key's signature and every cosignature by the witnesses you named, and
reports trust level `witnessed`. `--require-witnessed-head` fails unless the checkpoint
covers every anchor in the bundle. `--witness-max-age HOURS` counts only recent
cosignatures. `--checkpoint FILE` checks a checkpoint you fetched yourself from a
witness's monitoring endpoint instead of the one in the bundle. That is the strongest
check, because the node cannot choose which checkpoint you see.

**The published record.** `python tools/rf_buyer_check.py --witness VKEY` checks every
published checkpoint against the `.leaves` files and the pins, and requires the newest
one to be cosigned by the witnesses you named (all of them, or `--witness-quorum N`).
On Windows: `tools\rf-buyer-check.ps1 -Witness VKEY1,VKEY2`. Without `--witness`, the
check lists the cosigners but relies on none of them. With `--pq-only`, the witness check
counts only when the witnesses you named reach the quorum with ML-DSA-44 cosignatures. The
quantum-posture table then lists them as post-quantum evidence.

Take witness verifier keys from the witness operators, never from the node or this
repository. For the public network, each witness's key is on its operator's about page,
linked from witness-network.org/witness-tables. A key the node gives you could belong
to a witness the node runs.

## Limits

- **Witnesses can collude.** Cosignatures prove that the named witnesses saw one
  history. Choose witnesses that are independent of the node and of each other, and
  require more than one when the stakes justify it.
- **Half of the witnesses is not enough.** With a quorum of two out of four, a node could show one
  history to two of them and another one to the other two, and both would have their quorum although
  every witness was honest. So ask for more than half of the witnesses you name (`--witness-quorum`,
  `RF_WITNESS_QUORUM`, `quorum` on the node): 2 of 2, 2 of 3, 3 of 4, 4 of 6. With 3 of 4, one
  witness may even be dishonest. Without `--witness-quorum`, all that you name have to cosign.
- **Agreeing on witnesses is up to the parties.** The protection holds between parties
  who rely on at least one common honest witness.
- **Freshness is bounded, not instant.** A cosignature shows that a witness saw that
  checkpoint at the time in the cosignature. A node can delay publishing a newer one.
  `--witness-max-age` and `--require-witnessed-head` bound how stale a checkpoint may
  be.
- **Changing the checkpoint key is manual.** Witnesses are configured with the key and
  do not follow changes on their own. A new key means asking every witness again.
- **A witness configured before the log's name changed has to be asked again too.** Up to
  v0.7.0 the origin began with `rightsframes/` instead of `rightsframes.online/`. Such a
  witness answers that it does not know the log until its operator adds the new log
  verifier key (`show` prints it). A checkpoint it cosigned under the old name is refused,
  so export evidence with `--no-checkpoint` until it has cosigned the new one.
- **Not every witness has a post-quantum key yet.** A node can add a witness's ML-DSA-44
  key next to its Ed25519 key at any time (`add-witness` with the second key, same URL).
  Until enough of your witnesses have one, `--pq-only` does not count witness evidence.
- **The public witness network is experimental.** It has testing and staging lists; a
  production list does not exist yet.
- **The checkpoint key is defense in depth.** A buyer's assurance rests on the
  checkpoint root matching the node-signed anchors and on the witnesses'
  cosignatures. Someone with the checkpoint key alone still cannot make an honest
  witness cosign a second history.
