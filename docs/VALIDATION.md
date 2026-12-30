# What is proven, and what is not

**RightsFrames is a serious, technically ambitious, early-stage security product. It is not
yet an independently audited enterprise security platform.**

v0.8.0 is the validation release. It adds no large feature; it checks what v0.7.0 already
claimed, wherever possible against something that this project did not write. This page takes
the 27 claims of the [review scope](INDEPENDENT-REVIEW-SCOPE.md#3-claims-to-test) one by one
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
   software (claim 16).
5. **One node, one maintainer.** Nobody else runs a node in public, and the two people who
   review changes besides the maintainer are close to them.
6. **One loss still ends a record:** a public anchor that no backup holds. From v0.8.0 on, the
   node backs up right after each anchor, which leaves a gap of minutes, longer while no backup
   gets through. Whoever steals the phone can still sign a public anchor of their own until the
   owner rotates the keys with the next-key kit.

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
| 10. Crash consistency | `tests/test_power_loss.py` records every call with which the node's programs change the disk, while they take entries, anchor, erase, rotate keys, back up, restore, publish and record a run. It plays that back, stops everywhere, and starts the node in each of the 9,000 or so states in which a power loss can leave the disk: whatever was confirmed has to be there, and the work has to go on. A sample of them on every change, all of them every week. The same programs are also killed for real at random calls, and the disk then has to hold what the playback says. | Own |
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
| 20. Daily run | `tests/test_rf_daily.py` runs it against a repository of its own: tampered ledgers, foreign branches, GitHub out of reach, nights slept through, runs that Android stopped. The live record is its work since 3 December 2026. | Own, Live |
| 21. Backups | The published `rclone` against two servers of others, OpenSSH (SFTP) and versitygw (S3): proven, restored on another device, a copy changed on the server refused (`tests/test_outside_backups.py`). Go's own cryptography opens a backup and finds the same files in it (`tests/test_outside_unseal.py`). `tests/test_rf_backup.py` has the rest. The node backs up to Google Drive every day. On 29 December 2026 it fetched its newest backup from there and restored it for the first time, as a test; `rf all` repeats that once a month, and the ledger records what came of it. | Outside, Own, Live |
| 22. Recovery | `tests/test_lost_phone.py` plays the losses through, with the buyer's check as the judge: the record goes on from the backup, a thief is locked out by a rotation, a backup that is behind forks nothing. The two commands of the [plan](CONTINUITY.md) were also run by hand in an empty Termux, on 29 December 2026. Not yet done with a phone that was really lost. | Own, Open |
| 23. Kit custody | `tests/test_rf_kit.py` runs phone and PC against each other, with both versions of PowerShell. The maintainer keeps the real kit this way. | Own, Live |
| 24. Recorded runs | `tests/test_rf_oversight.py`: commands that delete or edit their log, kill the recorder or invent a result. | Own |
| 25. API and agent gate | Schemathesis, a fuzzer for APIs that others wrote, reads nothing but the [contract](openapi.json) and makes some 2,000 requests from it on every change, half of them wrong on purpose. Each answer has to be one that the contract names, nothing may work without a token, and at the end the verifier and the script of claim 1 have to accept the record (`tests/test_outside_api.py`). `tests/test_api_v1.py`, `tests/test_api_server.py`, `tests/test_request_limits.py` and `tests/test_rf_agent_gate.py` have the rest; `tests/test_rf_agent_acceptance.py` does the whole exchange over HTTP, with six requests using one grant at the same moment. The agent gate itself has met no outside program yet. | Outside, Own |
| 26. Releases | GitHub's own tool checks what GitHub attested about the release and about its build, and the archive is made again from the tag and compared (`tools/verify_release_external.sh`), on four systems on every change. Another check of the newest release runs several times a day (`.github/workflows/continuous-release-integrity.yml`). Forged releases: `tests/test_release_check.py`. | Outside, Own, Live |
| 27. The same everywhere | Linux, Windows, macOS and Termux on ARM64 each make evidence with a small node, and each checks all of it and goes on with every node (`tests/evidence_exchange.py`, jobs "Evidence checked on ..."). The test suite runs on all four as well, on Windows and macOS without the tests of the phone's shell scripts. What needs a Mac is one job, "Suite and evidence on a Mac". GitHub has too few Macs, so it can come hours after the others, and for some commits not at all. | Outside, Own |

What the buyer's check reported on 29 December 2026: 39 consecutive proofs from anchor 1 to 43,
signed on 23 days, nothing rewritten; 40 of the 43 anchors time-stamped by both authorities; four
days in that time without an anchor. `python tools/rf_buyer_check.py` says what it is today.

## How large a record can get

Measured on 29 December 2026 with `python tests/scale.py` on a small cloud machine (Linux
x86-64, 4 processors), with entries of ordinary size (about 440 bytes) and suite v6:

| Entries | Ledger | Sign an anchor | The daily check | Export a bundle | Verify it | Prove one entry |
|---|---|---|---|---|---|---|
| 10,000 | 5 MB | 1.2 s | 0.3 s, 56 MB | 0.2 s | 0.2 s | 0.1 s |
| 100,000 | 54 MB | 1.7 s | 2.6 s, 257 MB | 0.9 s | 1.6 s | 0.4 s |
| 500,000 | 270 MB | 3.6 s | 12.5 s, 1.1 GB | 4.4 s | 7.7 s | 1.8 s |
| 1,000,000 | 540 MB | 6.1 s | 25.5 s, 2.1 GB | too large | | 3.5 s |

- The daily check holds the whole ledger in memory (the second number), and the backup and a
  buyer's verifier need about as much. On a phone, memory is what runs out first.
- The verifier reads at most 256 MiB of a file, so that nobody can choke it with a hostile
  bundle. That is about 600,000 such entries. Beyond it the export says so and writes nothing;
  anchors, the daily run, receipts and consistency proofs go on.
- A receipt for one entry and a proof that a record only grew stay at about 0.1 MB, and verify
  in a tenth of a second, at every size.
- An anchor of suite v6 takes about 47 kB, and an anchor log can hold 256 MiB: 15 years of one
  anchor a day.
- About a thousand entries a second there when each is a transaction of its own.
- The job "Termux on ARM64" ends with the first two rows as measured inside Termux. A phone is
  slower than either machine; `python tests/scale.py` says by how much.

## What the validation found

Checking against others, and on other systems, turned up what this project's own tests had not.
All of it is fixed in v0.8.0:

- **A phone lost at the wrong moment would have ended the record.** The backup ran up to a day
  after the anchor. An anchor that is public but in no backup cannot be continued, only forked.
  Now a backup follows every anchor.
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
    python tests/run_all.py                  # every test, a few minutes
    bash tools/verify_release_external.sh    # the newest release; needs GitHub's gh, signed in

What needs outside programs, NIST's vectors, Termux or four systems runs on GitHub's machines,
in your own account and without this project having a hand in it: fork the repository, open
**Actions** in the fork, choose **Validation**, then **Run workflow**.

Whatever comes out, please [open an issue](https://github.com/cloydRightsFrames/RightsFrames-Termux/issues)
and say what you ran and what it said, above all when it disagrees with this page. For a way
around a check, use [SECURITY.md](../SECURITY.md) instead.
