# RightsFrames

[![Verify Ledger Integrity](https://github.com/cloydRightsFrames/RightsFrames-Termux/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/cloydRightsFrames/RightsFrames-Termux/actions/workflows/verify.yml)
[![Provenance Gate](https://github.com/cloydRightsFrames/RightsFrames-Termux/actions/workflows/provenance-gate.yml/badge.svg?branch=main)](https://github.com/cloydRightsFrames/RightsFrames-Termux/actions/workflows/provenance-gate.yml)
[![Container Verification](https://github.com/cloydRightsFrames/RightsFrames-Termux/actions/workflows/container.yml/badge.svg?branch=main)](https://github.com/cloydRightsFrames/RightsFrames-Termux/actions/workflows/container.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cloydRightsFrames/RightsFrames-Termux/badge)](https://scorecard.dev/viewer/?uri=github.com/cloydRightsFrames/RightsFrames-Termux)

A tamper-evident governance ledger. Every event is cryptographically
hash-chained, independently anchored against truncation, and signed against
forgery with Ed25519 plus two post-quantum signatures from different families:
ML-DSA-87 (lattice-based, NIST FIPS 204) and SLH-DSA-SHA2-256s (hash-based, FIPS 205),
so a forger needs a quantum computer AND a break of both families. Nodes made before
signature suite v6 sign Ed25519 + ML-DSA-65 and move over with a signed key rotation.
Verifiable by any third party with Python and the `cryptography` package. The independent verifier
imports nothing from RightsFrames itself. No trust in the operator required
once an anchor hash is held outside the operator's infrastructure. Each day's
anchor is also time-stamped by independent RFC 3161 authorities (DigiCert,
Sectigo), so its date does not rest on the operator's clock.

**Status:** a serious, technically ambitious, early-stage security product. It is not yet an
independently audited enterprise security platform. [What is proven, and what is
not](docs/VALIDATION.md) takes its 30 claims one by one: what each rests on today, how anyone
can repeat the checks, and what is still open.

**Where to go from here:**

| You want to | Read |
|---|---|
| see it withstand attacks, or check the live record | the next two sections |
| run it in your company | [OPERATIONS.md](docs/OPERATIONS.md), the handbook of the server edition |
| have your programs write to it | [API-V1.md](docs/API-V1.md) and the contract, [openapi.json](docs/openapi.json) |
| record personal data and be able to erase them | [PERSONAL-DATA.md](docs/PERSONAL-DATA.md) |
| answer your security department | [SECURITY-ANSWERS.md](docs/SECURITY-ANSWERS.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| know which versions are supported, and for how long | [SUPPORT.md](SUPPORT.md) |

## Prove It Yourself (one command)

    python -m pip install --require-hashes -r core/requirements.txt
    python tools/rf_demo.py

The demo builds a fresh ledger, exports a signed evidence bundle, verifies it
with `verifier/rf_verify.py` in a separate isolated process, then forges it
five ways — each attacker recomputes every hash and manifest field it can
without the private key. Every forgery is rejected; a fully rewritten history
under an attacker key is reported only as `internal_only` until checked
against the operator's pinned anchor, where it fails. Four post-quantum attacks
follow: a forger holding the operator's Ed25519 key (as a quantum computer
could recover it) re-signs rewritten history; a forger who also holds the
ML-DSA-87 key (as if lattice cryptography fell) does the same, and only the
SLH-DSA signatures stop it; and two downgrades strip the post-quantum signatures.
All four are rejected without any anchor pin. Five single-entry receipt checks
follow: an honest receipt verifies, and an edited entry, two quantum-forged
receipts (re-signed with Ed25519, then with Ed25519 and ML-DSA-87) and an
attacker ledger's receipt are rejected. Three key-rotation checks close the run: a node that committed to its next
keys rotates to them and verifies against a pin of its first key, and a thief
holding the stolen keys who rotates the ledger to keys of their own is rejected,
whether the forged rotation is planned or a recovery. Exit status 0 means every
expectation held (20 of them; `RF_SIGNATURE_SUITE=v5` runs the 17 of suite v5). See
[docs/EVALUATION.md](docs/EVALUATION.md) for the threat model, verification paths, and
known limitations.

Nobody has to trust a program of ours for this. `tools/check_by_hand.sh` checks a bundle with `unzip`,
`jq` and OpenSSL alone, and [EXTERNAL-VERIFICATION.md](docs/EXTERNAL-VERIFICATION.md#checking-the-evidence-itself-without-our-programs)
says how to check the published record with three commands of Git.

## Check the Live Record (one command)

The demo attacks a ledger it has just made. This checks the real one. Every day the
Termux node publishes a pin, an append-only proof and independent RFC 3161 time-stamps
to the `rf-node-pins` branch, and anyone can verify the whole run from a clone of this
repository:

    # Windows (PowerShell): installs Python's cryptography package privately, opens a report
    powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1

    # Linux, macOS, Termux
    python -m pip install --require-hashes -r tools/requirements-buyer-check.txt
    python tools/rf_buyer_check.py

The check confirms that the branch was only ever appended to: one root, no merges, the
pins only grew, and no proof was changed or removed. It verifies every proof with
`verifier/rf_verify.py`, pinned to both of the proof's anchors (Ed25519 + ML-DSA-65 up
to anchor #28; Ed25519 + ML-DSA-87 + SLH-DSA since the node moved to suite v6 on 23
December 2026; RFC 9162 consistency). It verifies every time-stamp token with
`verifier/rf_timestamp.py` against pinned authority roots (`verifier/tsa-roots.pem`),
over the anchor hash it claims, and refuses any token that was changed or removed. It
then reports the unbroken run, the days its signed anchor times cover, and the days the
authorities vouch for. It also reads GitHub's public rules for the branch and runs the
tamper demo. It writes `.rf-buyer-check/rf-buyer-report.html` and `.json`. No ledger
entry is needed or disclosed.

The report's quantum posture lists which evidence rests on which algorithms: the
anchor signatures by range of anchors, the SHA-256 hashing every proof rests on, and
the classical signatures of the time-stamps (the authorities' RSA or ECDSA keys) and of
witness cosignatures (Ed25519), which a quantum computer could forge. With `--pq-only`
(`-PqOnly` in PowerShell) only the post-quantum evidence counts: the classical checks
are still shown, and can still fail the check, but never count as a pass.

The time-stamps close the gap a pure signature chain leaves. Someone holding the node's
keys could build a self-consistent record in one sitting and date it as if it had grown
for months. No authority will sign a time in the past, so every token in such a record
carries the day it was really made, and the check says so: "signed on 90 days,
independently time-stamped on 1 day".

It ends with a `--since <tip>` command. Run that later to show that nothing published
up to the first check was rewritten in between. Exit status: 0 verified, 1 failed or
nothing to verify yet, 2 could not run.

Tokens published since rf-daily 1.4.0 also carry revocation evidence wherever the
authority's CA had some within 7 days: an OCSP response or CRL with status from after the
token, showing its certificate was not revoked when it signed (`revocation/` on the
branch). The check verifies it offline; a token whose certificate was later revoked for a
key compromise does not count. `--require-revocation-evidence`
(`-RequireRevocationEvidence`) counts only tokens that carry such evidence. It cannot see a
revocation made after the evidence was captured.

Three options make it stricter. `--witness VKEY` (PowerShell `-Witness`) requires the
newest published checkpoint to be cosigned by witnesses you trust, so you see the same
history as everyone relying on them. `--max-age-hours 30` (`-MaxAgeHours 30`) fails
unless the node signed, and an authority time-stamped, a new anchor within the last
30 hours. `--known-kit-replacements none` (`-KnownKitReplacements none`) fails if the
record replaces a lost next-key kit, unless you name that replacement's anchor instead
of `none`: a replacement nobody announced is how stolen keys would try to take the
record over.

The same check runs every day on GitHub's machines
([`.github/workflows/record-check.yml`](.github/workflows/record-check.yml)), with
`--since` the commit the last run verified and a 30-hour age limit. It fails when the
record breaks, is rewritten, goes stale, loses GitHub's protection against rewrites,
or replaces a lost next-key kit that the repository variable `RF_KIT_REPLACEMENTS`
does not name. You can run it from a fork of your own, independently of this repository's
owner: see [docs/CONTINUITY.md](docs/CONTINUITY.md).

## Commercial Pilot

A fixed-price, 30-day pilot puts RightsFrames on one of your AI-agent or
operational workflows:

- **Scope:** one workflow instrumented so that each action is recorded as a
  hash-chained ledger entry under signed anchors.
- **Deliverables:** evidence bundles and single-entry receipts that your
  auditors verify offline with `verifier/rf_verify.py`, anchor pins held on
  your side, and a written report on what was recorded, what the evidence
  proves and what it does not.
- **Price:** USD 2,500, invoiced after a scoping call.

A smaller first step is a USD 150 security-architecture consultation at
[rightsframes.online](https://rightsframes.online). To start either, email
charlieloydrightsframes2027@gmail.com with "Pilot" in the subject.

## Who Made This, and How

The owner, Charlie Loyd, designed RightsFrames, directed its development, integrated its parts
and verified the results, and runs the node behind the live record.

- **AI-assisted development.** A large share of the code was written by AI tools under that
  direction: Claude Code, OpenAI's ChatGPT, and GitHub Copilot Autofix for small fixes to scanner
  findings. OpenAI's Codex reviewed changes. [docs/IP-OWNERSHIP.md](docs/IP-OWNERSHIP.md) counts
  the commits that name one, and says what this means for the rights in the code.
- **Other people.** Two reviewers approve every change to `main`. The software stands on the
  packages in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), on open IETF and C2SP formats,
  and on the programs, libraries and test vectors of others that it is tested against.
- **Who tested it.** This project tested its claims itself, wherever possible against something
  that others wrote. Nobody independent has audited it yet.

## How It Works

| Layer | Protects Against | Verified By |
|---|---|---|
| Content-hash chain | Editing a past entry | verify_chain() |
| Anchor chain | Truncating/deleting recent history | verify_anchors() |
| Ed25519 signatures | Forgery, even with full database access | Signature check against a public key only |
| ML-DSA-65 co-signature (`rf.anchor.v3` to `rf.anchor.v5`) | Forgery by an attacker who can break or steal Ed25519 | Both signatures must verify; downgrade is rejected |
| ML-DSA-87 + SLH-DSA-SHA2-256s co-signatures (`rf.anchor.v6`, signature suite v6) | Forgery even after Ed25519 AND one post-quantum family fall (lattice or hash-based) | All three signatures must verify; a ledger enters suite v6 only by a signed rotation and never leaves it |
| RFC 9162 Merkle root in every hybrid anchor (`rf.anchor.v4`) | Proving one entry without exposing the others | O(log n) inclusion receipt, `rf_verify.py --receipt` |
| RFC 9162 consistency proof between two anchors (`rf.consistency.v1`) | History rewritten behind an anchor someone already pinned | O(log n) append-only proof with no entries in it, `rf_verify.py --consistency` |
| Signed key rotation with pre-committed next keys (`rf.anchor.v5`) | Stolen signing keys used to take over the record; moving the record to new keys or a new owner | Each rotation must install the keys committed in advance and follow from the keys before it; a recovery rotation needs no old key |
| Public replacement of a lost next-key kit (`kit_replacement`) | Losing the kit that rotation depends on; stolen keys swapping the kit quietly | The new commitment takes effect only after a public wait of 14 days or more, restated by every anchor; until then the lost kit can still rotate past it, and every check reports it |
| Signing keys sealed at rest (`rf.sealed-key.v1`) | Key theft from disks, backups and copies of the data directory | Argon2id/scrypt + AES-256-GCM; `RF_REQUIRE_SEALED_KEYS=1` fails closed |
| RFC 3161 time-stamps of each daily anchor from independent authorities | A record built later and backdated, even by someone holding the keys | `verifier/rf_timestamp.py`: CMS signature, RFC 3161 rules and the chain to pinned authority roots, checked at the authority's signing time |
| Revocation evidence for time-stamps (OCSP or CRL, captured within 7 days of the token) | A token signed after the authority's certificate was revoked (not a revocation that comes later) | `verifier/rf_timestamp.py --ocsp/--crl`: signed by the authority's CA or its delegated responder, about exactly that certificate, with status from after the token; checked offline, the same answer forever ([docs/DESIGN-TSA-REVOCATION.md](docs/DESIGN-TSA-REVOCATION.md)) |
| Witness-cosigned checkpoints of the anchor log (C2SP, `rf.evidence.v3`) | Showing different histories to different parties ("split view"), even by someone holding the keys | `verifier/rf_witness.py`: the checkpoint's root over the anchors, the log signature and the cosignatures of [more than half](docs/WITNESSING.md#limits) of the witnesses you trust ([docs/WITNESSING.md](docs/WITNESSING.md)) |
| Signing keys in an HSM, KMS or PKCS#11 token | Key theft from the node itself | Every signature a device returns is verified before use; a rotation moves keys into a device ([docs/EXTERNAL-SIGNERS.md](docs/EXTERNAL-SIGNERS.md)) |

## Prove One Entry, Disclose Nothing Else

Every hybrid anchor signs an RFC 9162 Merkle root over the entries it covers.
A receipt carries one entry, its inclusion path (about log2(n) hashes), the
signed anchor and the public keys, so a single record can be handed to an
auditor, court or counterparty without revealing any other record:

    python tools/rf_export_receipt.py --data-dir /data --entry-id 42 --out receipt-42.json
    python verifier/rf_verify.py receipt-42.json --receipt --pin-anchor SEQ:HASH

The API serves the same receipt at `GET /v1/entries/{id}/receipt` (scope
`ledger:read`). The verifier rejects any edit to the entry, the path, the root or
any signature; a receipt re-signed with a stolen Ed25519 key fails the
post-quantum check, and one forged with every key fails against the pinned anchor.

## Prove Nothing Was Rewritten, Disclose No Entry

An auditor, customer or regulator who pinned an anchor at the last review can check
everything written since without being given a single record. A consistency proof
carries the two signed anchors and an RFC 9162 consistency path (about 2*log2(n)
hashes at most) showing that the newer ledger is the older one with entries appended:

    python tools/rf_export_consistency.py --data-dir /data --from-seq 3 --out since-3.json
    python verifier/rf_verify.py since-3.json --consistency --pin-anchor 3:HASH

The API serves the same proof at `GET /v1/anchors/{seq}/consistency` (scope
`ledger:read`). The verifier checks both hybrid signatures and that the path
reproduces both signed Merkle roots, then prints `next_pin`, the newer anchor to hold
from now on. Each review therefore starts from the pin the last one ended with, and a
receipt against the newer anchor is then checked against a pin the reviewer derived
rather than one the operator supplied. A ledger rewritten by someone holding both
signing keys cannot be made consistent with a pin taken before the rewrite.

## Rotate Signing Keys Without Breaking the Record

Every anchor can commit to the NEXT key pair, which the owner keeps off the node.
A rotation installs those keys with a signed rotation anchor, so the record
continues unbroken under new keys: after a suspected compromise, on a schedule,
or for a new owner. Auditors keep their old pins.

    python tools/rf_rotate_keys.py --data-dir /data prepare --kit /media/usb/rf-kit-1
    python tools/rf_rotate_keys.py --data-dir /data rotate --kit /media/usb/rf-kit-1 --new-kit /media/usb/rf-kit-2
    python tools/rf_rotate_keys.py --data-dir /data status

If the node's keys are stolen, the thief cannot rotate to keys of their own, because
the committed keys are not theirs. The owner rotates past them with `--recovery`,
without the stolen keys. Format and rules: [docs/EVIDENCE-BUNDLE-SPEC.md](docs/EVIDENCE-BUNDLE-SPEC.md#key-rotation-rfanchorv5-and-v6).

A node on signature suite v5 (Ed25519 + ML-DSA-65) moves to suite v6 the same way,
with signed rotations that start from its committed kit, so every pin, receipt and
proof made before stays valid:

    python tools/rf_rotate_keys.py --data-dir /data upgrade --kit /media/usb/rf-kit-1 --new-kit /media/usb/rf-kit-2

If the kit itself is lost, the node replaces it in public. The keys in force sign an
anchor that commits to a new kit instead, which takes effect only after a wait of 14
days (`--wait-days`, up to 366). Every anchor until then restates it, every check
reports it, and the lost kit, if it turns up, can still rotate past it and void it.
That wait is the owner's time to act if stolen keys made the replacement. A suite v5
node can take a suite v6 kit (`--suite v6`) and upgrade with it once the wait is over.
Set `RF_KIT_REPLACEMENTS` to the replacement's anchor so the daily record check knows
the owner made it ([docs/CONTINUITY.md](docs/CONTINUITY.md#if-the-next-key-kit-is-lost)):

    python tools/rf_rotate_keys.py --data-dir /data replace-lost-kit --new-kit /media/usb/rf-kit-2

On a Termux node the kit goes to a Windows PC over USB and from there to Google Drive:
`rf kit send rf-kit-N` on the phone, `rf-kit save` on the PC (`tools/rf-kit.ps1`). The
phone deletes its copy only after the PC has compared both copies byte for byte with
it, and `rf-kit check` warns every week if the kit the public record commits to goes
missing from the PC ([docs/CONTINUITY.md](docs/CONTINUITY.md#keeping-the-kit-off-the-phone)).
Without a PC, the phone's own apps take it to Google Drive and to a USB drive, and back
([docs/CONTINUITY.md](docs/CONTINUITY.md#without-a-pc)).
If the key passphrase may have been seen, `rf kit rekey` changes it right before a
rotation, and `rf-kit retire` deletes the used kit's copies that the old one still opens.

## Signing Keys in a Device

Any signing key can stay in an HSM, KMS or other device: set
`RF_ED25519_SIGNER_COMMAND`, `RF_MLDSA87_SIGNER_COMMAND`, `RF_SLHDSA_SIGNER_COMMAND` (or,
on suite v5, `RF_MLDSA65_SIGNER_COMMAND`) to a command that signs with it. The node
keeps only the public key, and it verifies every signature the device returns before
writing it. For ML-DSA it also sends the FIPS 204 external mu, for devices that sign
one. Protocol and limits:
[docs/EXTERNAL-SIGNERS.md](docs/EXTERNAL-SIGNERS.md). Every change is tested with a PKCS#11
token in software (SoftHSM2, for the Ed25519 key). A key in the security chip of an Android phone
was tried once, by hand; no hardware security module and no cloud key service has been tried yet.

## Signing Keys Sealed at Rest

Point `RF_KEY_PASSPHRASE_FILE` at an owner-only file (at least 16 characters).
New keys are then written sealed: Argon2id (RFC 9106: t=3, p=4, 64 MiB; scrypt
N=2^17 where the OpenSSL build lacks Argon2id) and AES-256-GCM, with the key role
and every KDF parameter bound as authenticated data. Existing keys are sealed in
place without changing their identity, so anchors and pins stay valid:

    RF_KEY_PASSPHRASE_FILE=/run/secrets/rf_key_passphrase \
        python tools/rf_seal_keys.py --data-dir /data
    python tools/rf_seal_keys.py --data-dir /data --status

Set `RF_REQUIRE_SEALED_KEYS=1` to refuse plaintext keys. Sealing protects keys
at rest, not against an attacker who can read the running process's memory.

## Run It in Your Company

The server edition is a whole node that looks after itself, with Docker Compose or on Kubernetes. The API takes entries
from your programs and hands out receipts, proofs and bundles. A second program signs, checks, time-stamps, backs up,
publishes to a git repository of yours, restores for practice, and reports what is wrong. Somebody who breaks into the
API can neither sign nor publish, and gets no secret.

[docs/OPERATIONS.md](docs/OPERATIONS.md) is the handbook: setting it up, letting programs in, alarms and what to do about
each, a lost server, a break-in, new keys, upgrades. There is no hosted service: you run it, and nothing of yours goes to
us. It is tested from start to loss on every change, and nobody is known to run it at a large company yet.

## Quick Start (API in Docker)

This starts the API alone, to try it out.

    cd core
    RF_API_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')" \
        docker compose up --build
    curl http://127.0.0.1:8000/health

The compose file builds from the repository root (the API needs `core/` and
`tools/rf_export_evidence.py`) and publishes the port on 127.0.0.1 only.
Writes require `X-API-Key: $RF_API_KEY`. The container runs as a non-root
user with a read-only root filesystem, no Linux capabilities and
`no-new-privileges`; the ledger and keys live in the `rf_data` volume. The
image applies Debian security updates at build time and ships without pip.

Supported Python versions: 3.12 to 3.15 on Linux, 3.12 on Windows and macOS, and the
current Python of Termux on ARM64 (3.14), all tested in CI. The container image runs on 3.15.

## Engineering Assurance

Every change to `main` needs two approvals (the last push approved by
someone other than its author) and 17 checks that GitHub enforces: the test suite on
Linux and Windows, the PKCS#11 signer, CodeQL and Semgrep, the scans of dependencies,
container files and secrets, the supply-chain policy, the contributor register, and
manifests of the source that must be the same on Linux and Windows. The other checks below
run on every change as well, without blocking the merge; `scripts/cut_release.sh` refuses to
tag a release while one of them has failed. GitHub has had too few Macs since November 2026, so
everything that needs one is a single job, and GitHub is asked again until one comes. That can
take hours, and some commits may never get one.

| Control | Where |
|---|---|
| Full test suite on Linux and Windows (Python 3.12), plus Python 3.13, 3.14 and 3.15 on Linux, 3.12 on macOS, and inside Termux on ARM64; on Windows and macOS without the tests of the phone's shell scripts | `verify.yml`, `validation.yml`, `macos.yml` |
| RightsFrames against what others wrote: two witness programs, rclone with two storage servers, other implementations of COSE, Merkle trees and signatures, and NIST's test vectors for SLH-DSA | `validation.yml`, `tests/outside/` |
| Evidence made by a node on Linux, Windows, macOS and Termux, checked and continued on each of the others, and the newest release checked on all four | `validation.yml`, `macos.yml`, `tests/evidence_exchange.py` |
| Every disk state that a power loss can leave, at every call that changes the disk, and kills at random moments | `validation.yml`, `tests/power_loss.py` |
| The data of every release since v0.1.3, made by its own program, taken over by this one | `validation.yml`, `tests/upgrades.py` |
| A record of a million entries, each step in at most 128 MiB of memory | `validation.yml`, `tests/scale.py` |
| The server edition from start to loss, a break-in included, with Docker Compose and in a Kubernetes cluster | `container.yml`, `tests/server_edition.py` |
| Requests that Schemathesis makes from the API's contract, half of them wrong on purpose, and one order for what many clients are told at once (Porcupine) | `validation.yml`, `tests/test_outside_api.py`, `tests/test_outside_order.py` |
| Lint gate for correctness (pyflakes rules, syntax errors), and the types of core, tools and verifier | `verify.yml`, `ruff.toml`, `mypy.ini` |
| CodeQL, Semgrep, OWASP Dependency-Check, pip-audit of every lock file (runtime, tests, CI tools), Trivy filesystem scan, TruffleHog and GitGuardian secret scanning | `codeql-advanced.yml` |
| Container built as documented, run read-only, non-root, with no Linux capabilities, auth and restart durability tested, image scanned by Trivy | `container.yml` |
| Supply-chain policy as code: every action pinned to a commit SHA, every `pip install` hash-locked, least-privilege `permissions`, a timeout on every job, no `pull_request_target`, release controls present | `tools/verify_supply_chain_policy.py` |
| Release: annotated tag, two independent builds that must match byte for byte, SLSA provenance from the workflow that publishes and from the separate one that builds (Build Level 3), and a reproducible CycloneDX SBOM attested to the release artifact; the newest release is verified again several times a day | `provenance-gate.yml`, `slsa-build-l3.yml`, `continuous-release-integrity.yml` |
| Coverage-guided fuzzing (Atheris / libFuzzer) of the verifier's bundle, receipt and consistency-proof parsers, of the RFC 3161 time-stamp token verifier (DER-structure-aware, seeded with real DigiCert, Sectigo, GlobalSign and SSL.com tokens) and of the OCSP responses and CRLs it accepts as revocation evidence, of the two Merkle implementations against each other, and of the reference witness: two minutes per target on every change, fifteen each week | `fuzz.yml`, `fuzz/` |
| OpenSSF Scorecard published weekly | `scorecard.yml` |

Every Python package, including the CI tools, is installed from a hash-locked
file, and Dependabot waits 7 days after a release before proposing it. The Go modules and
programs used in tests are fixed to a version and a hash as well. Packages of Debian, Ubuntu
and Termux come from their distributions, at the version current that day.

Run the local enterprise gate from a clean checkout with Bash, Git and Python.

    bash scripts/rf-enterprise-gate

The gate runs the portable control-plane tests, checks both Python lock files
and the repository's workflow policy, and reports the Git commit and tree.
The JSON identifies the suite, executed test count and lock-file SHA-256 digests.
An empty or skipped suite fails the gate. The full test matrix and signed
release attestations run separately in CI.

### Verify a release yourself

    git clone https://github.com/cloydRightsFrames/RightsFrames-Termux.git
    cd RightsFrames-Termux
    bash tools/verify_release_external.sh v0.9.0

It checks what GitHub attested when it published the release, the checksums, the tag, an
exact rebuild from public source, both SLSA provenance attestations, and (from v0.3.0) that
the published SBOM lists exactly the hash-locked runtime dependencies and is the one signed
for the release. It runs on Linux, macOS, Termux and Windows.
See [docs/EXTERNAL-VERIFICATION.md](docs/EXTERNAL-VERIFICATION.md).

## What's Intentionally Not Here

The full production deployment (IDS, threat-intel feeds, self-healing process
supervision) runs as a personal
Android/Termux stack and is not included here.

## Termux Node: One Command (`rf`)

`termux/rf.sh` puts the whole node behind one command. `rf up` runs the day from start
to finish: it updates the checkout (rf-sync), anchors, pins, proves, time-stamps and
publishes the day (rf-daily, which records an rf-attest attestation first), and ends
with a one-screen dashboard and the next command to run, if any. Each step is the
existing tool, so every safety rule above still holds. Run it as often as you like:
when today's anchor is already published, `rf up` checks the node read-only instead
of anchoring again (`--anchor` forces a new one).

    bash ~/RightsFrames-Termux/termux/rf.sh install   # once: rf, rf-all, rf-sync, rf-attest, rf-daily; daily cron job; tab completion
    rf-all                                            # everything on the phone updated and checked in one go
    rf doctor                                         # what this phone is missing, and the fix for each
    rf up                                             # the whole day in one command
    rf                                                # dashboard: code, ledger, pins, daily run, security, services, Tailscale, phone

```
── rf up ── 2026-12-10 15:33:10 UTC · rf 1.0.0
▸ 1 sync update from GitHub main
  ● sync       already at c1c2155b93
▸ 3 anchor attest, anchor, pin, prove, time-stamp, publish (the last anchor is 22h old)
  ● anchor     anchor #212 published
── rf up: ok in 48s ──

── RightsFrames node ── 2026-12-10 15:34 UTC · rf 1.0.0
  ● code       c1c2155b93 on main, up to date with GitHub (fetched just now)
  ● ledger     1284 entries; anchor #212 just now (Ed25519 + ML-DSA-87 + SLH-DSA); keys sealed; verified just now
  ● pins       212 pins, newest #212 just now; all on GitHub
  ● daily      ok just now: anchor #212 published; cron 03:17
  ● security   24 pass, 0 warn, 0 fail (just now)
  ● services   6/6 healthy (watchdog just now)
  ● tailscale  running as a17 100.64.0.7; key expiry disabled
  ● phone      battery 84%, plugged ac
  → all good
```

`rf-all` (`termux/rf-all.sh`, also `rf all`) goes further than the day: it updates everything
RightsFrames on the phone, then checks all of it, with one line for each step and ALL DONE or
NOT ALL DONE at the end.

```
── RightsFrames, all of it ── 2026-12-29 15:30 UTC
  ● 1 backup    OK  the last one is recent
  ● 2 packages  OK  15 updated
  ● 3 code      OK  updated from f0f0e50 to 12d4691
  ● 4 verifier  OK  up to date (0.2.0)
  ● 5 node      OK  anchor #212 published (5s)
  ● 6 health    OK
  ● 7 website   OK  shows the newest page
  ● 8 GitHub    OK  no pull request is open

ALL DONE
```

A backup comes first, if one is due. Termux's packages are updated all together, as
`pkg upgrade` does, because updating only some can leave a program without a library it
needs. That step changes nothing, and says so, when a program you installed would be removed,
when Python or PostgreSQL would move to a version that cannot use what is on the phone, or on
a battery below 30% without a charger; `rf-all --no-packages` leaves it out. A package that
cannot be downloaded holds up the others only if something else needs it. Otherwise it stays as
it is until the next run, and the step names it. A step that fails says why, and the others
still run, so run it as often as you like.

`rf up --dry-run` shows what would happen and changes nothing. `--heal` also runs
rf-pinnacle to repair and supervise the service stack, and `--full` ends with the public
buyer check of the published record, exactly as anyone outside runs it. If the update
changes `rf` itself, the new version runs the remaining steps. GitHub being unreachable
does not stop the day: it is anchored and pinned on the phone and pushed by the next run.

If the phone already has an `rf` of its own (a launcher script, or an alias or function in
a shell start-up file), `rf install` leaves it alone and installs this one as `rfn`
(`--name NAME` picks another name), and every command it suggests uses that name.

`rf tailscale` asks the running tailscaled, on the socket it actually listens on, whether
the node is logged in and when its node key expires; the dashboard and `rf doctor` show
the same line. A tailscaled process can run for days after its key expired while the
tailnet is unreachable, and on Android a userspace tailscaled has its own socket, so a
script that runs plain `tailscale status` reports Tailscale down while it runs: the report
says which of the two it is. `rf tailscale renew` runs `tailscale up --force-reauth` on
that socket, keeping the node's other settings, and Tailscale prints the login link. For
an always-on node, turning key expiry off in the Tailscale admin console (Machines, then
the node's menu, Disable key expiry) avoids renewals altogether.

Every other tool is a subcommand with the node's settings, the same defaults cron uses:
`rf verify` (ledger, anchor log and pins, read-only; or `rf verify FILE` for a bundle,
receipt or proof), `rf receipt ENTRY_ID`, `rf proof FROM_SEQ`, `rf evidence`, `rf demo`,
`rf check`, `rf rotate`, `rf kit`, `rf seal`, `rf witness`, `rf repair`, `rf logs`,
`rf oversight` (below), and the node scripts themselves as `rf sync`, `rf attest`,
`rf daily` and `rf pinnacle`.

`rf reclaim` (`termux/rf-reclaim.sh`) frees storage before a full phone stops the daily
run. It runs as a dry run by default and only reports. `--apply` deletes, after one prompt,
only what rebuilds itself:

- unfinished Ollama downloads;
- the apt cache and packages apt marks as no longer needed;
- the pip, uv, npm, Go and Cargo caches, and tool caches under `~/.cache`;
- `__pycache__` folders, old Termux temp files, and ELF core dumps.

It never deletes or changes `~/.rightsframes`, this repository, `~/.bitcoin`, `~/.ssh`,
`~/.gnupg`, `~/Music`, shared storage, or another operating system's rootfs. It reports
those instead, with the large caches that may hold models you use offline. Add more
protected folders with `RF_RECLAIM_PROTECT=dir1:dir2`.

- `rf reclaim --git` lists big git clones. `--git --apply` makes a clone shallow only if
  it is clean, has no stash, has one branch, and every commit is pushed. Its history then
  stays on the remote, and `git fetch --unshallow` restores it.
- `rf reclaim --dupes [DIR]` reports duplicate files by content and deletes nothing.

`rf backup` (`termux/rf-backup.sh`) copies the node off the phone, so that losing the
phone does not lose the ledger. Set it up once with a target: an rclone remote (Google
Drive, OneDrive, S3, your PC over SFTP) or a folder on an SD card. For Google Drive, the
first two lines below connect it: a browser opens to sign in, and rclone can then see only
the files it made itself.

    pkg install rclone && mkdir -p ~/.rightsframes/backup
    rclone --config ~/.rightsframes/backup/rclone.conf config create --no-output gdrive drive scope=drive.file
    bash ~/RightsFrames-Termux/termux/rf-backup.sh --install gdrive:RightsFrames
    rf backup                 # back up now (it also runs by itself, see below)
    rf backup status          # each target's newest backup, its age, and the last anchor in it
    rf backup drill           # as after a loss: fetch the newest backup and restore it, to throw away
    rf backup restore         # the newest backup, proven, on this phone or a new one

A phone lost while its newest public anchor is in no backup could not continue the record.
So the backup comes first: `rf-daily` publishes an anchor, time-stamps it and shows it to
witnesses only once a proven backup holds it. If no backup can be made, the anchor waits on
the phone, signed and pinned, and is tried again every two hours. After 12 hours
(`RF_BACKUP_FIRST`) it is published without one, and the run says that this needs attention.
`rf-daily catch-up` (below) also asks twice an hour whether an anchor is in no backup yet,
the last backup is over a day old, or a target that was out of reach answers again. A cron
job at 05:23 also saves what came into the ledger after its last anchor. What to do when the
phone is gone, in two commands:
[docs/CONTINUITY.md](docs/CONTINUITY.md#if-the-phone-is-lost-or-stolen).

Keep `--no-output`: without it, rclone shows the login token on the screen. rclone's
built-in Google login will be [heavily rate limited from 1 April 2027](https://forum.rclone.org/t/google-drive-and-google-photos-users-action-required/54005/28);
before then, [make your own client ID](https://rclone.org/drive/#making-your-own-client-id)
or use another remote.

Each backup is one snapshot of the ledger, the sealed keys and the node's own records in
`~/.rightsframes` (pins, reports and logs), sealed with the key passphrase. What other
tools keep in that folder (archives, virtual environments, a database) is not in it. Each
run lists that in `~/.rightsframes/backup/left-out`, and points out names that look like
keys, with the command that adds them. To add anything else, write its name in
`~/.rightsframes/backup/also`; a running database server needs its own backup tool. Before
a backup is sent, it is opened and unpacked, every key in it is opened, and the
independent verifier checks its ledger against the public pins. Every copy is read back
and compared, and the backup is recorded in the ledger. A ledger that lost anchors is
refused, so it never pushes out a good backup. Old backups go only after a new one is
proven: the newest 14 stay (`RF_BACKUP_KEEP`), the last one of each of as many days, and the
first of each of 12 months (`RF_BACKUP_MONTHS`). A ledger of any size can be saved. Measured
on a server with 1,000,000 entries (457 MB): 30 seconds with the whole proof, about 110 MB of
memory, and a sealed file of 115 MB; meanwhile it takes free storage of about twice the
ledger's size (`RF_BACKUP_TMP` names the folder). `rf backup drill` checks the other half: that what a target
holds comes back, opens, verifies, and is the history on the phone. It records the result
in the ledger, and `rf-all` runs it once a month. The passphrase itself is never included:
**without it no backup opens**, so keep a copy off the phone, but not beside the backups,
because the two together are the signing keys. A restore overwrites nothing. Changing the
passphrase does not change older backups, which the old one still opens.

`rf oversight` (`termux/rf-oversight.sh`) records test runs, security scans and AI coding
agents so that a run cannot clean up after itself:

    rf oversight run --label agent -- claude -p "fix the failing test"
    rf oversight verify       # did every run end, and is its log still what it printed?
    rf oversight list         # the last runs, and how each ended
    rf oversight show 41      # what run 41 printed

An agent gets its task on the command line, as above: its chat screen needs the terminal to
itself and cannot be recorded this way.

A run goes into the ledger when it starts and again when it ends, with its exit code and
the SHA-256 of all it printed. On a node that runs `rf-daily`, both are sealed at once
(anchored, pinned, time-stamped and pushed to GitHub), the start before the command begins.
A run is then found out when it

- changes or deletes its log, while it runs (the true log is kept) or later;
- kills or freezes its recorder: the run has no end, and `rf oversight verify` fails until
  someone has looked and closes it (`rf oversight close ID`);
- writes a result of its own: the end of a run is signed with a key that exists only in its
  recorder's memory;
- cuts itself out of the ledger: the next anchor stops, because GitHub has the later one.

It records what a run printed, not whether that is true, and nothing the run did without
printing it. Whoever can write the phone's files as you can still close a run, which `verify`
shows for 30 days, or change these tools, which comparing the checkout with GitHub shows.

Each seal takes up to a minute. The two of a run add about 0.2 MB to the public record,
which shows when a run took place, never what it was: the output and the command line stay
on the phone. `--no-seal` leaves both to the next anchor, and so does `RF_OVERSIGHT_SEAL=off`
for every run.

Exit codes of `rf up`: 0 all good, 4 needs attention, 5 anchored and pinned on the phone
but not pushed, 1 usage or setup error. `rf` and `rf doctor` exit 4 on a failure
(`--strict`: on a warning too). Log: `~/.rightsframes/rf/rf-up.log`.

## Termux Node: Self-Healing Installer

`termux/rf-pinnacle.sh` hardens the Android/Termux node in one idempotent run:
waits out PostgreSQL crash recovery (and clears a provably stale
`postmaster.pid`), installs the `rf-watchdog` and `rf-wifi-watch` runit
services, supervises Threat Intel / Aletheia with crash-loop backoff, and
diagnoses whole-stack restarts (Android phantom-process killer, memory
pressure). Every change is backed up; `--dry-run` shows them first.

    cd ~/RightsFrames-Termux && git pull
    bash termux/rf-pinnacle.sh --dry-run   # preview
    bash termux/rf-pinnacle.sh             # apply
    bash termux/rf-pinnacle.sh status      # live watchdog view

## Termux Node: Safe Pull and Sync

`termux/rf-sync.sh` updates the node's checkout from GitHub `main` and re-syncs what
depends on it. It only fast-forwards, refuses a remote other than this repository or
rewritten history, keeps uncommitted edits (re-applied after the update, or the
checkout is rolled back exactly if they conflict), retries flaky fetches, takes the
Termux wake lock and leaves it held for the stack (`RF_SYNC_RELEASE_WAKE_LOCK=1`
releases it afterwards), and will not start below 10% battery while discharging. After updating it
installs changed hash-locked dependencies and runs `pip check`. An interrupted or
failed installation is retried on the next sync, including at the same commit.
A conflict in another app that shares this Python is named, but does not fail the sync:
only the locked set has to be sound.
It verifies the configured ledger and anchors in a single read transaction
using public keys. Supplying a missing ledger fails the check. Requested
service restarts run only after the checks pass. The sync command uses
`flock` from the Termux `util-linux` package to serialize updates.

    bash ~/RightsFrames-Termux/termux/rf-sync.sh --install   # once: adds the rf-sync command
    rf-sync --dry-run                                         # incoming commits, no changes
    rf-sync                                                   # pull and sync
    RF_DATA_DIR=~/rightsframes-data rf-sync --restart rf-api  # also verify ledger, restart a service
    rf-sync status

Exit codes: 0 synced, 2 local edits conflict (rolled back), 3 histories diverged,
4 code updated but post-sync verification needs attention, 1 any other error.

## Termux Node: Security Attestation

`termux/rf-attest.sh` checks the phone against the properties this README claims and
says how to fix each gap. It is read-only and makes no network requests. It checks that:

- the checkout's origin is this repository, no tracked file is edited, and HEAD is
  current with the last fetched `main`;
- the ledger's chain and anchors verify, the ledger verifies against the off-device
  pins file, and the newest pin is recent;
- the signing keys are sealed, `RF_REQUIRE_SEALED_KEYS=1` is set, the data directory,
  private keys and passphrase file are owner-only, and the data directory is not on
  Android shared storage;
- no plaintext credentials sit in shell start-up or history files, Termux:Boot or runit
  scripts, or `.env` files, and none are exported in the shell. Findings name the file,
  line and kind, never the value;
- Termux packages are up to date and sshd accepts key logins only.

Each run saves an owner-only JSON report. `--record` appends the report's SHA-256 and
per-check statuses to the ledger, so the node's security history becomes tamper-evident
itself; nothing is appended to a ledger that fails verification.

    bash ~/RightsFrames-Termux/termux/rf-attest.sh --install   # once: adds the rf-attest command
    RF_DATA_DIR=~/rightsframes-data rf-attest                   # all checks, report saved
    RF_DATA_DIR=~/rightsframes-data rf-attest --record          # also record the result in the ledger
    rf-attest --json --strict                                   # for scripts: warnings fail too

Exit codes: 0 no failures, 4 a failure (a warning too with `--strict`, or a refused
`--record`), 1 usage or internal error. A node an attacker fully controls can lie to its
own attestation: this finds drift and mistakes on an honest node, and off-device pins
remain what detects rewritten history.

## Termux Node: Daily Anchor and Pin

`termux/rf-daily.sh` runs once a day from cron. It records an attestation in the ledger,
signs an anchor that covers it, pins the anchor, and pushes the pins file to the
`rf-node-pins` branch of this repository on GitHub. It also pushes the proof that the
newly signed ledger is the previous one with entries appended, and RFC 3161 time-stamps
of the new anchor from independent authorities. That record lives off the phone and grows
by one pin, one proof and its time-stamps a day, and by two for each run that `rf oversight`
seals. Each run:

1. fetches `rf-node-pins` and stops unless the phone's pins file extends GitHub's copy
   byte for byte. A missing file is restored from GitHub; the first run starts from
   `pins/node-pins.jsonl` in the checkout;
2. stops unless the ledger verifies against every pin;
3. runs `rf-attest --record`. A failing check is reported, and the day is still
   anchored;
4. appends an audit entry, signs a new anchor and pins it;
5. has `rf backup` save the anchor and prove the copy, if a backup target is set up (above).
   Until then nothing about the anchor leaves the phone;
6. exports the `rf.consistency.v1` proof from the previous pin to the new one with
   `tools/rf_pin_proofs.py` and checks it with the independent verifier, pinned to both
   anchors. A proof holds two signed anchors and two public keys, and no ledger entry.
   Published proofs are never redone. A proof that fails is held back, reported, and
   exported again by the next run. Ed25519-only anchors cannot be proven and are skipped;
7. asks DigiCert and Sectigo to time-stamp the new anchor's hash with
   `tools/rf_timestamp_anchor.py`, and keeps each token only after verifying it against
   the pinned authority roots, the exact anchor hash and the request's nonce. Only the
   hash leaves the phone. Anchors without a token (a day the services were unreachable,
   or pins made before time-stamping) are time-stamped by later runs, newest first, and
   published tokens are never redone. `RF_TSA_URLS` lists the services (empty: off).
   Each token is kept with revocation evidence for the authority's certificate: an OCSP
   response from its CA (or the CA's CRL), verified offline before it is kept and produced
   after the token. A CA that pre-generates responses may have none newer than a token
   just made, so later runs look for it for two weeks; missing evidence never fails a run;
8. commits the pins file, `proofs/`, `timestamps/`, `revocation/` and a README to `rf-node-pins` as a
   fast-forward of GitHub's copy, never forced, and pushes it with retries. Anything that
   could not be pushed is kept and goes out with the next run.

A phone sleeps at night, and Android may stop Termux, so a night can still go wrong. Each
run first takes the Termux wake lock and leaves it held, so that the phone is awake for the
next night too. That costs battery; a line `RF_DAILY_WAKE_LOCK=off` above the job in
`crontab -e` leaves the lock alone. And cron asks `rf-daily catch-up` twice an hour. It does
nothing until the last run is more than a day old, or failed two hours ago: then it runs the
day, or publishes the anchor that the last run signed and could not push. With nothing to do
itself, it asks `rf backup` the same. So a night the phone slept through, or a run that Android
stopped half way, is made up once the phone is awake and Termux runs.

Cron itself runs inside Termux: once Android has stopped Termux, or the phone was restarted,
cron is gone until somebody opens Termux again. So `--install` also gives Android an alarm of
its own, for which it needs the Termux:API app and its package (`pkg install termux-api`).
About once an hour, whenever there is a network, Android then runs `rf-daily wake`, whether
Termux runs or not. That starts Termux's services again if cron is gone, and goes on as
catch-up. After a restart of the phone it rings once the phone was unlocked. Each day's run
sets the alarm anew, `rf-daily status` says when it last rang, `rf doctor` warns when it has
not rung for two days, and `RF_DAILY_ALARM=off rf-daily --install` does without it.

Android decides whether an app may run in the background. If it still restricts Termux or
Termux:API, it asks during `--install`: allow both (or Settings, Apps, the app, Battery,
Unrestricted).

Cron reads none of `~/.bashrc`, so the defaults match the node's layout:
`~/rightsframes-data`, `~/.rightsframes/secrets/rf_key_passphrase`, sealed keys required,
and pins in `~/.rightsframes/node-pins.jsonl`. `--install` also points `RF_PINS_FILE` at
that file in `~/.bashrc`, so interactive `rf-attest` checks the same pins.

    bash ~/RightsFrames-Termux/termux/rf-daily.sh --install   # once: rf-daily command, cron job at 03:17 and its catch-up
    rf-daily                                                   # run now
    rf-daily anchor                                            # the same without the attestation (for rf oversight)
    rf-daily catch-up                                          # run now if the last run is overdue
    rf-daily status                                            # last run, schedule, crond, pins, proofs, time-stamps

Exit codes: 0 done, 4 needs attention (pins or ledger refused, a proof that did not
verify, no time-stamp for the new anchor, or an attestation failure), 5 anchored and
pinned on the phone but not pushed, 1 usage or setup error. A non-zero run also posts a
Termux:API notification.

A repository ruleset that blocks force-pushes and deletion on `rf-node-pins` makes the
published copy append-only. It holds against someone with the phone's GitHub credential
only when that credential cannot change repository settings: use a fine-grained token
limited to Contents read and write on this repository for the phone's pushes, not an
administrator's login, which can delete the ruleset first.

## Honest Limitations

[docs/VALIDATION.md](docs/VALIDATION.md#what-is-still-open) lists what has not been shown
yet, and how large a record can get. What the design itself does not do:

This proves the ledger's integrity, not the security of whatever system
writes to it. Local anchoring resists a database-only attacker. An attacker
who holds the operator's signing keys (and, for sealed keys, the passphrase)
can rewrite history consistently; only
anchor hashes pinned outside the operator's infrastructure (`pins/`,
`--pin-anchor`) detect that. Entries written after the newest anchor are not
covered by any signature until the next anchor. Anchor times come from the
node's own clock. RFC 3161 time-stamps bound them from one side only: each shows
its anchor existed no later than the authority's time, which rests on trusting
DigiCert and Sectigo; revocation of their certificates is checked only for tokens
published with revocation evidence, from rf-daily 1.4.0 on
([docs/DESIGN-TSA-REVOCATION.md](docs/DESIGN-TSA-REVOCATION.md)), the tokens are
RSA or ECDSA until they are renewed with a post-quantum time-stamp
([docs/DESIGN-TIMESTAMP-RENEWAL.md](docs/DESIGN-TIMESTAMP-RENEWAL.md)), and pins
made before time-stamping began carry only a later token. Everything is hashed with
SHA-256, which CNSA 2.0 does not accept; [docs/DESIGN-SUITE-V7.md](docs/DESIGN-SUITE-V7.md)
says when and how a SHA-384 suite would be built. No third-party security
audit has been performed yet; [docs/INDEPENDENT-REVIEW-SCOPE.md](docs/INDEPENDENT-REVIEW-SCOPE.md)
is the statement of work for one. Changes to `main` need two approvals, but
the second comes from one of two reviewers who are close to the maintainer,
so neither is an independent code review.

## License

- **MIT: the independent verifier and the buyer's tools.** That is `verifier/`, the
  one-command buyer check, the release verifier, and the evidence-bundle spec. Anyone
  can audit and run them without asking. The verifier's own home is
  [rightsframes-verify](https://github.com/cloydRightsFrames/rightsframes-verify)
  (`pip install git+https://github.com/cloydRightsFrames/rightsframes-verify@v0.3.0`);
  `verifier/` holds an exact copy of a release of it.
- **Functional Source License 1.1 (FSL-1.1-ALv2): everything else, from v0.5.0 on.**
  You can read, run, evaluate and pilot it, and use it inside your own organisation.
  Offering it to others as a competing commercial product or service needs a
  commercial license. Each version becomes Apache-2.0 two years after its release.
- **Earlier versions stay MIT.** v0.4.0 and every earlier release remain MIT.

See [LICENSING.md](LICENSING.md) for which license covers which file, and
[docs/IP-OWNERSHIP.md](docs/IP-OWNERSHIP.md) for who owns what. The RightsFrames™ name and
logo are not covered by either license: see [TRADEMARKS.md](TRADEMARKS.md). The other legal
paperwork is in [legal/](legal/README.md).

## Contact

Charlie Loyd — charlieloydrightsframes2027@gmail.com
