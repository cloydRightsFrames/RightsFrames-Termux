# What is proven, and what is not

**RightsFrames is a serious, technically ambitious, early-stage security product. It is not
yet an independently audited enterprise security platform.**

v0.8.0 was the validation release: it checked what was already claimed, wherever possible against
something that this project did not write. v0.9.0 repairs what that left weak, adds what a company
needs to run a node on a server of its own, and has both checked in the same way. This page takes
the 30 claims of the [review scope](INDEPENDENT-REVIEW-SCOPE.md#3-claims-to-test) one by one
and says what each of them rests on today.

| Mark | What it means |
|---|---|
| **Outside** | Checked against programs, libraries, test data or services that others wrote |
| **Own** | Checked by this project alone: by its tests, and by its verifier, which shares no code with the node but has the same author |
| **Live** | In use on the maintainer's node, with real keys and real services |
| **Open** | Not shown yet |

The tests named here run on GitHub on every change. This project wrote them and ran them, the
**Outside** ones too. Nobody else is known to have repeated any of it yet;
[anyone can](#repeat-it-yourself).

## What is still open

1. **No independent audit.** The claims, the code and the tests have one author. The
   [review scope](INDEPENDENT-REVIEW-SCOPE.md) is ready to be sent to a reviewer as it is.
2. **No outside witness cosigns the live record yet.** Node and verifier work with the two
   programs that the public witnesses run (claim 17), and the node asks four public witnesses
   every day. They answer once the log is on their list, which it is
   [proposed for](https://github.com/transparency-dev/witness-network/pull/89).
3. **A lost phone has been rehearsed, not survived.** The plan was played through on throwaway
   nodes and in an empty Termux, with stand-ins for the sign-ins at Google and GitHub.
4. **No hardware security module and no cloud key service has been tried,** only a token in
   software (claim 16), and once the security chip of an Android phone. There, on 1 January 2027,
   the maintainer had a practice ledger move its Ed25519 key into the chip and sign an anchor with
   it, which the verifier accepted; Google's certificates for the key say that secure hardware made
   it. The program for that is not part of this repository, so nobody can repeat it from here yet.
5. **One node, one maintainer.** Nobody else runs a node in public, nobody is known to run the
   server edition, and the two people who review changes besides the maintainer are close to them.
6. **One loss still ends a record:** a public anchor that no backup holds. From v0.9.0 on, a node
   publishes an anchor only when a proven backup has it. What is left is a node without a place for
   backups, the loss of the backups themselves, and backups that fail for more than 12 hours, after
   which it publishes without one (`RF_BACKUP_FIRST=always` waits however long it takes). Whoever
   steals the phone can still sign a public anchor of their own until the owner rotates the keys
   with the next-key kit.
7. **The live record has gaps.** Five of its first 29 days have no anchor. The last one, 30 December
   2026, is missing because the phone had restarted and nothing started the node again. Android's
   own alarm wakes it every hour now; the coming months have to show that this is enough.

## Claim by claim

### The record and its verifier

| Claim | What shows it | Status |
|---|---|---|
| 1. Content integrity | `tools/rf_demo.py` edits entries with and without new hashes. `tests/test_evidence_verifier.py`, `tests/test_independent_evidence_audit.py` and `tests/test_verifier_hostile_input.py` try much more, and seven fuzz targets (`fuzz/`) look for what nobody thought of. A script with nothing but `unzip`, `jq` and OpenSSL in it (`tools/check_by_hand.sh`) computes every hash again; it gets several hundred bundles after the verifier, most of them forged, and has to agree on each (`tests/test_outside_by_hand.py`). | Outside, Own |
| 2. Truncation and reordering | The same tests, and the same script: deleted, doubled and moved entries, and removed anchors. | Outside, Own |
| 3. Anchor pinning | The demo rewrites the whole history under other keys: it verifies without a pin and fails with one, with the verifier and with the script of claim 1. On the live record, every daily proof is checked against the pins. | Outside, Own, Live |
| 4. Hybrid signatures | Go's own cryptography and Cloudflare's CIRCL accept every signature of an anchor, and none over another hash (`tests/test_outside_receipts.py`). That a thief of one key cannot forge an anchor is tested by `tests/test_post_quantum.py` and the demo. | Outside, Own |
| 5. No downgrade | `tests/test_post_quantum.py` and `tests/test_suite_v6.py` strip signatures and go back to older formats. The rules are written down a second time, in jq (`tools/check_by_hand.sh`), and both ways agree on hundreds of chains that are broken at random on every change. The author of both is the same. | Own |
| 6. Merkle commitment | The Merkle library of the Go transparency logs (`transparency-dev/merkle`) reaches the same roots from this node's proofs (`tests/test_outside_receipts.py`). `tests/test_merkle_receipts.py` compares node and verifier. | Outside, Own |
| 7. Receipts | As COSE Receipts (RFC 9942), they verify with `go-cose` and other outside libraries. With any single byte changed, both those libraries and this verifier refuse them (`tests/test_outside_receipts.py`). The project's own JSON format is tested by `tests/test_merkle_receipts.py`. | Outside, Own |
| 8. Trust levels | `tests/test_evidence_verifier.py`, `tests/test_verifier_hostile_input.py` and the fuzz targets. | Own |
| 9. Snapshot consistency | Anchors that are asked for while twelve clients write: Porcupine (claim 12) finds for each a moment, between the call and the answer, at which the ledger had just the state that it signs. `tests/test_anchor_consistency.py` and `tests/test_transaction_consistency.py`: shortened and rewritten ledgers, clocks that go back. | Outside, Own |
| 10. Crash consistency | `tests/test_power_loss.py` records every call with which the node's programs change the disk, while they take entries, anchor, erase, rotate keys, back up, restore, publish and record a run. It plays that back, stops everywhere, and starts the node in each of the 9,000 or so states in which a power loss can leave the disk: whatever was confirmed has to be there, and the work has to go on. A sample of them on every change, all of them every week (job "Power loss and kills at any moment"). The same programs are also killed for real at random calls, and the disk then has to hold what the playback says. | Own |
| 11. Sealed keys | `tests/test_key_sealing.py`: wrong passphrases, swapped files, changed headers, hostile parameters. The ciphers and key derivation are OpenSSL's. A program with Go's own cryptography, which shares no code with the node, opens the keys that the node sealed, OpenSSL finds the right public key in each, and changed ones open nowhere (`tests/test_outside_unseal.py`). The maintainer's keys are sealed this way. | Outside, Own, Live |
| 12. Atomicity and order | Porcupine, a checker for linearizability that others wrote, gets every answer that twelve clients were given at the same time, while the server is killed three times and they repeat what was not answered. It has to find one order that explains all of it, and does. In five broken versions of the same answers (one entry lost, one written twice, one changed, a stale answer, two mixed up) it has to find none (`tests/test_outside_order.py`). `tests/test_transaction_consistency.py` and `tests/test_api_v1.py` have the rest. | Outside, Own |

### Time, proofs, keys and witnesses

| Claim | What shows it | Status |
|---|---|---|
| 13. Time-stamps | Real tokens of DigiCert and Sectigo, on which `openssl ts` and this verifier agree (`tests/test_rf_timestamp.py`); revoked, forged and malformed ones in `tests/test_tsa_revocation.py`. Both authorities stamp the live record every day. | Outside, Live |
| 14. Consistency proofs | As COSE Receipts they verify with the same outside libraries as claim 7; `tests/test_consistency_proofs.py` forges them. The live record has one for every day it was anchored. | Outside, Own, Live |
| 15. Key rotation | `tests/test_key_rotation.py`, `tests/test_key_rotation_core.py` and the demo play thief and owner; the script of claim 1 judges every one of these thefts too, with OpenSSL for the signatures. The live node has rotated twice (anchors 29 and 31) and replaced a lost kit after its public wait (anchor 11). | Own, Live |
| 16. External signers | A node moves its key into SoftHSM2 over PKCS#11 and signs there (`tests/test_pkcs11_signer.py`, job "PKCS#11 signer on SoftHSM2"). Devices that lie, fail or answer nothing: `tests/test_external_signer.py`, `tests/test_rotation_devices.py`. No hardware token or cloud key service yet. | Outside, Open |
| 17. Witnessed checkpoints | `litewitness` and `omniwitness`, the programs behind the public witnesses, cosign this node's log and refuse a rewritten one (`tests/test_outside_witnesses.py`). Vectors made with the Go reference code: `tests/test_witness.py`. No cosignature on the live record yet. | Outside, Open |
| 18. Published record | `tests/test_rf_buyer_check.py` rewrites, reorders and forges a published record. GitHub's machines check the live one every day (`.github/workflows/record-check.yml`). [Three commands of Git](EXTERNAL-VERIFICATION.md#checking-the-evidence-itself-without-our-programs) show the same without a program of ours: nothing published was ever changed, removed or put in before something else. | Outside, Own, Live |
| 19. Signature suite v6 | All 792 of NIST's test vectors for SLH-DSA itself, without its pre-hash variant, which RightsFrames does not use (job "NIST vectors for SLH-DSA"). CIRCL accepts the node's ML-DSA-87 and SLH-DSA signatures (claim 4). Who holds two of the three keys: `tests/test_suite_v6.py` and the demo. Live since anchor 29. | Outside, Own, Live |

### The product around the record

| Claim | What shows it | Status |
|---|---|---|
| 20. Daily run | `tests/test_rf_daily.py` runs it against a repository of its own: tampered ledgers, foreign branches, GitHub out of reach, nights slept through, a phone that was restarted, runs that Android stopped, backups that fail before an anchor goes out. The live record is its work since 3 December 2026. | Own, Live |
| 21. Backups | The published `rclone` against two servers of others, OpenSSH (SFTP) and versitygw (S3): proven, restored on another device, a copy changed on the server refused (`tests/test_outside_backups.py`). Go's own cryptography opens a backup and finds the same files in it (`tests/test_outside_unseal.py`). `tests/test_backup_engine.py` and `tests/test_rf_backup.py` have the rest. The node backs up to Google Drive every day. On 29 December 2026 it fetched its newest backup from there and restored it for the first time, as a test; `rf all` repeats that once a month, and the ledger records what came of it. | Outside, Own, Live |
| 22. Recovery | `tests/test_lost_phone.py` plays the losses through, with the buyer's check as the judge: the record goes on from the backup, a thief is locked out by a rotation, a backup that is behind forks nothing. The two commands of the [plan](CONTINUITY.md) were also run by hand in an empty Termux, on 29 December 2026. Not yet done with a phone that was really lost. | Own, Open |
| 23. Kit custody | `tests/test_rf_kit.py` runs phone and PC against each other, with both versions of PowerShell. The maintainer keeps the real kit this way. | Own, Live |
| 24. Recorded runs | `tests/test_rf_oversight.py`: commands that delete or edit their log, kill the recorder or invent a result. | Own |
| 25. API and agent gate | Schemathesis, a fuzzer for APIs that others wrote, reads nothing but the [contract](openapi.json) and makes some 2,000 requests from it on every change, half of them wrong on purpose. Each answer has to be one that the contract names, nothing may work without a token, and at the end the verifier and the script of claim 1 have to accept the record (`tests/test_outside_api.py`). `tests/test_api_v1.py`, `tests/test_api_server.py`, `tests/test_request_limits.py` and `tests/test_rf_agent_gate.py` have the rest; `tests/test_rf_agent_acceptance.py` does the whole exchange over HTTP, with six requests using one grant at the same moment. The agent gate has only met programs of this project. | Outside, Own |
| 26. Releases | GitHub's own tool checks what GitHub attested about the release and about its build, and the archive is made again from the tag and compared (`tools/verify_release_external.sh`), on four systems on every change. Another check of the newest release runs several times a day (`.github/workflows/continuous-release-integrity.yml`). Forged releases: `tests/test_release_check.py`. | Outside, Own, Live |
| 27. The same everywhere | Linux, Windows, macOS and Termux on ARM64 each make evidence with a small node, and each checks all of it and goes on with every node (`tests/evidence_exchange.py`, jobs "Evidence checked on ..."). The test suite runs on all four as well, on Windows and macOS without the tests of the phone's shell scripts. What needs a Mac is one job, "Suite and evidence on a Mac". GitHub has too few Macs, so it can come hours after the others, and for some commits not at all. | Outside, Own |
| 28. Private parts | `tests/test_private_parts.py` looks for the erased content in every byte of the node's files, and `tests/test_power_loss.py` cuts the power in the middle of an erasure. `sha256sum` alone makes the digest that the entry holds ([how](EVIDENCE-BUNDLE-SPEC.md#the-private-part-of-an-entry-rfdisclosurev1)). The live record has none. | Own |
| 29. Server edition | `tests/server_edition.py` does what the [handbook](OPERATIONS.md) tells an operator to do, with Docker Compose and in a Kubernetes cluster (job "Server edition from end to end"). Its intruder runs code in the API's container, tries every file, the passphrase and a hook for the operator's Git, and rewrites the ledger with hashes that fit: they get nothing that signs, and the operator signs nothing. Then all data are lost, and the node goes on from its backup with new keys. `tests/test_operate.py` has the rest. | Own |
| 30. Upgrades | `tests/upgrades.py` takes the real program of each of the eight releases since v0.1.3 out of the history, with the packages it had, and has it do what its users had it do. This version finds every entry and anchor as it was left, goes on with the record on a phone and on a server, restores the old backups and accepts the old evidence (job "Upgrades from every older release"). The live record began hours before v0.4.0 and has gone on through every release since. | Own, Live |

What the buyer's check reported on 31 December 2026: 40 consecutive proofs from anchor 1 to 44,
signed on 24 days, nothing rewritten; 41 of the 44 anchors time-stamped by both authorities; five
days in that time without an anchor. `python tools/rf_buyer_check.py` says what it is today.

## How large a record can get

Measured on 31 December 2026 with `python tests/scale.py` on a small cloud machine (Linux
x86-64, 4 processors), with entries of ordinary size (about 440 bytes) and suite v6. Each step is a
program of its own, and the second number is the most memory it took:

| Entries | Ledger | Sign an anchor | The node's own check | The daily check | Back up, restore the copy | Export a bundle | Verify it |
|---|---|---|---|---|---|---|---|
| 10,000 | 4.5 MB | 1.4 s, 98 MB | 0.1 s, 32 MB | 0.3 s, 34 MB | 0.8 s, 102 MB | 0.1 s, 33 MB | 0.2 s, 32 MB |
| 100,000 | 46 MB | 1.9 s, 98 MB | 0.5 s, 32 MB | 2.2 s, 34 MB | 3.5 s, 106 MB | 0.9 s, 33 MB | 1.3 s, 32 MB |
| 500,000 | 228 MB | 3.8 s, 98 MB | 2.4 s, 32 MB | 10.6 s, 34 MB | 15.5 s, 102 MB | 4.3 s, 33 MB | 6.1 s, 32 MB |
| 1,000,000 | 457 MB | 6.1 s, 98 MB | 4.7 s, 32 MB | 20.7 s, 34 MB | 30.4 s, 108 MB | 8.5 s, 33 MB | 12.2 s, 32 MB |

- **Memory does not grow with the record.** v0.8.0 needed 2.1 GB for the daily check of a million
  entries, as much for a backup and for a buyer's check, and could export no more than about 600,000
  of them. The job "A record of a million entries" fails when any step takes more than 128 MiB.
- **A bundle can hold 16 GiB of entries,** about 35 million of this size
  ([limits](EVIDENCE-BUNDLE-SPEC.md#size-limits)). Beyond it the export says so and writes nothing;
  anchors, the daily run, receipts and consistency proofs go on. Nobody has tried a record of that size.
- A receipt for one entry and a proof that a record only grew stay at about 0.1 MB, and verify
  in a tenth of a second, at every size. Making the first one takes 2 seconds with a million entries;
  a server keeps what it needs for the next.
- The sealed backup of a million such entries has 115 MB, the bundle 65 MB.
- An anchor of suite v6 takes about 48 KB: 18 MB a year when there is one a day, 420 MB when there is
  one an hour.
- About a thousand entries a second when each is a transaction of its own. Through the API it is
  about the same with one client and more with several; a batch of 1000 is one transaction.
- The job "Termux on ARM64" ends with the first two rows as measured inside Termux. A phone is
  slower than either machine; `python tests/scale.py` says by how much.

## What the validation found

Checking against others, on other systems and at every moment, turned up what this project's own
tests had not. All of it is fixed.

### In v0.9.0

- **A power loss at a bad moment could have cost the next keys.** The files of a new next-key kit
  were safely on the disk, but not their names. After a power loss within seconds, the record could
  be committed to keys whose files were gone, and only a public wait of 14 days or more leads out of
  that. The same test found that an older backup could be deleted before the new one was safe, that a
  restore was called done before its files were on the disk, that rubbish at the end of the anchor
  log could count as damage instead of an anchor cut short, and that a recorded run could leave a log
  that nothing pointed to. All of this was in v0.8.0.
- **A client could write an entry that looked like one of the node's own.** The scope `entries:write`
  was enough for an `audit.api` entry that names somebody else. The true `audit.api` entry right before it
  always said who had sent it; now such types are refused.
- **A restart of the phone ended the nightly runs** until somebody opened Termux. Now Android's own
  alarm wakes the node, and its status names the restart as the reason.
- **Several processes that opened a new ledger at the same moment could fail** with "database is
  locked", 23 of 120 in a trial of v0.8.0. Now they wait for each other.
- **An outside fuzzer read the first draft of the API's contract and found 22 places** where the
  server did something else: answers that were not named, numbers that were taken as text, limits that
  were not written down. The contract came out when it found no more.
- **The official build of rclone has two serious flaws** in a library that is built into it
  (CVE-2026-97044, CVE-2026-97047), and the operator of the server edition uses it with a login to the
  backups. So the image builds rclone from its source, with the library repaired.
- **Witnesses have to be asked for by more than half.** The papers had not said so. With two of four, two
  histories could each find two witnesses of their own ([WITNESSING.md](WITNESSING.md#limits)).

### In v0.8.0

- **A phone lost at the wrong moment would have ended the record.** The backup ran up to a day
  after the anchor. An anchor that is public but in no backup cannot be continued, only forked.
  v0.8.0 made a backup right after every anchor; since v0.9.0 the backup comes first.
- **At about 600,000 entries the daily run and the backups would have stopped,** at a limit that
  is meant for a stranger's bundle. The node's own check no longer has it.
- **On Windows, a program could fail when several opened a new ledger at the same moment,**
  because Windows locks a file in another way.
- **On a Mac, the release check would have called an honest release forged,** because the gzip
  there packs the same archive differently. And in the old bash there, it could refuse a bad
  release without saying what was wrong with it.
- **The release check said "SLSA Build Level 3" without looking for it.** GitHub attests every
  archive twice, and only the attestation of the workflow that builds it apart from the rest
  stands for Level 3. The check read the other one. It also reported GitHub's attestation of the
  release as verified without asking for it. Every release since v0.1.3 carries all of them; now
  each is checked, before a release is published and after. An older second copy of the check,
  which could no longer work at all, now leads to this one.
- **The end-to-end check of the agent gate no longer started,** and nobody had noticed, because
  it was not part of the test suite. Now it is.
- **The papers were incomplete.** They did not say that PyKCS11, which only the signer for
  hardware tokens uses, is under the GPL, and they named two of GitHub Copilot's thirteen
  contributions ([IP-OWNERSHIP.md](IP-OWNERSHIP.md)).
- **The README said that every claim had been "independently adversarially tested".** It had
  not, and no longer says so. Smaller statements were wrong too: the "hourly" check of the
  newest release runs one to five times a day, because GitHub starts it when it has room, and
  the buyer's check counted 17 rejected attacks where there are 15, and one more that it rightly
  reports as unproven. The page about this project's settings on GitHub listed scanners,
  branches and rules that were never there.
- **The release check inside Termux was skipped without a word,** when it was first added here,
  because the Termux image hands no sign-in on. It now fails if it cannot run, and it runs.

## Repeat it yourself

You need git and Python 3.12 or newer. In a clone of this repository:

    python -m pip install --require-hashes -r core/requirements.txt -r core/requirements-test.txt
    python tools/rf_demo.py                  # 16 attacks on a fresh ledger, under a minute
    python tools/rf_buyer_check.py           # the live record
    python tests/run_all.py                  # every test, about ten minutes
    bash tools/verify_release_external.sh    # the newest release; needs GitHub's gh, signed in

What needs outside programs, NIST's vectors, containers, Termux or four systems runs on GitHub's
machines, in your own account and without this project having a hand in it: fork the repository, open
**Actions** in the fork, choose **Validation** (or **Container Verification**, for the server
edition), then **Run workflow**.

Whatever comes out, please [open an issue](https://github.com/cloydRightsFrames/RightsFrames-Termux/issues)
and say what you ran and what it said, above all when it disagrees with this page. For a way
around a check, use [SECURITY.md](../SECURITY.md) instead.
