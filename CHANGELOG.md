# Changelog

All notable changes to this project. Versions follow semantic versioning;
every release is an annotated tag built, reproduced and attested by
`.github/workflows/provenance-gate.yml`.

## v0.9.0

The release that makes a node fit for a company's server. v0.8.0 checked what was claimed; this one
repairs what was still weak: how large a record can get, how fast the API is, how a node runs on a
server, what happens at a power loss, and what becomes of personal data. Each repair has its proof
in [docs/VALIDATION.md](docs/VALIDATION.md). There has been no independent audit.

### Upgrading
- **On a phone, `rf-all` does everything.** From now on a new anchor waits until a backup holds it,
  up to 12 hours (`RF_BACKUP_FIRST`), before it becomes public.
- **There is no way back.** v0.8.0 cannot open a backup made by v0.9.0.
- **Programs that use the API go on as before**, with three exceptions. An entry may no longer have
  one of the [20 types that the node writes itself](docs/API-V1.md#endpoints), nor a type with a blank
  at an end or with invisible characters: the answer is 422. The answer to a wrong request (422)
  no longer repeats what was sent. `/health` answers within two seconds, with the last result
  (`checked_at` says from when), and its `status` can be `checking` right after a start.
- **Whoever runs the container image** gets `python -m core.serve` instead of uvicorn's own command.
  It logs JSON lines and takes at most 512 connections. Behind a proxy, name it in
  `RF_TRUSTED_PROXIES`, or all clients share one limit for wrong tokens, as they did before.
- **A buyer needs verifier 0.3.0** for a bundle with more than 256 MiB of entries. Older versions
  refuse it. Everything smaller verifies with each of them.
- `RF_BACKUP_MAX_MB` now limits only the node's logs and papers. The ledger always goes.
  `RF_BACKUP_SKIP`, which no paper named, is gone.

### Added
- **A node on a server** (`deploy/`, [docs/OPERATIONS.md](docs/OPERATIONS.md)), with Docker Compose or
  Kubernetes. Beside the API runs an operator (`python -m core.operate`) that signs when it is
  time, takes time-stamps, publishes the record to a git server, asks witnesses, keeps backups in
  several places, and once a month restores one for practice. What fails is tried again and named,
  and 14 alarms for Prometheus are ready to use. Whoever takes over the API's container can add
  entries, but cannot sign, publish or change what is signed: the operator compares the ledger
  with its own anchors before each new one. `tests/server_edition.py` plays it through on every
  change: start, use, break-in, loss of the data, new keys. A lost node comes back from its backup
  by itself (`RF_RESTORE_FROM`), checked against what is published.
- **Personal data that can be erased** ([docs/PERSONAL-DATA.md](docs/PERSONAL-DATA.md)). An entry can have
  a private part. The ledger holds only a salted digest of it, the data lie beside it. They can be
  shown to whoever may see them, proven with a receipt, and erased for good. The record verifies
  before and after.
- **The API has a contract** ([docs/openapi.json](docs/openapi.json), made from the code), and what a program
  needs beyond single entries: batches of up to 1000, one entry by its number, tokens that end and
  that can be renewed with an overlap, metrics for Prometheus, `/livez` and `/readyz`, a number for
  each request that the log has as well, and written limits, each with an answer of its own.
  `tools/rf_principal.py` manages tokens on the machine itself.
- **Checking evidence without a line of our own** (`tools/check_by_hand.sh`): `unzip`, `jq` and
  OpenSSL check every hash, every signature and every rule for anchors and for changes of keys. On
  every change it is given several hundred bundles, good and broken, and has to agree with the
  verifier on each.
- **Android's own alarm wakes the nightly run** (rf-daily 1.8.0), every hour, also after a restart of the
  phone or after Android has stopped Termux. Until now both ended the runs until somebody opened
  Termux: 30 December 2026 has no anchor for that reason. `rf daily status` and the log name a
  restart as the reason. It needs the Termux:API app; `RF_DAILY_ALARM=off` leaves it alone.
  A night without internet is now called that as well, instead of only a push or a backup that failed.
- **A next-key kit no longer needs a PC** (`rf kit`, [docs/CONTINUITY.md](docs/CONTINUITY.md#without-a-pc)). Type
  `n` after `rf kit send`, and the kit leaves the phone as one sealed file, through the phone's own
  Google Drive app. The phone deletes its copy once the same file has come back from there, byte for
  byte, and a second place has it too. `rf kit take` takes that file, or the files of a kit that a PC
  has saved.
- **More is proven, on every change.** The node is started in each of about 9,400 states that a power
  loss can leave (`tests/test_power_loss.py`). Porcupine, a checker that others wrote, looks for one
  order that explains every answer that twelve clients got while the server was killed three times.
  Schemathesis, a fuzzer that others wrote, holds the API to its contract. Go's own cryptography
  opens the sealed keys and the backups. The real program of every release since 0.1.3 makes a record,
  and this version goes on with it (`tests/upgrades.py`). A record of a million entries has to pass
  each step within 128 MiB of memory. mypy checks the types.
- **The papers a company asks for**: a handbook for operating it ([docs/OPERATIONS.md](docs/OPERATIONS.md)),
  answers to the usual security questionnaire ([docs/SECURITY-ANSWERS.md](docs/SECURITY-ANSWERS.md)), what is
  supported and what is not ([SUPPORT.md](SUPPORT.md)), and what happens if our own keys or account are
  taken over ([SECURITY.md](SECURITY.md#if-it-happens-to-us)). `tests/test_papers.py` finds an alarm, a
  problem, a setting or a command that the handbook does not have, and links that lead nowhere. The scope
  for an independent review has three more claims, 30 in all.

### Changed
- **Memory no longer grows with the record.** The daily check of a million entries took 2.1 GB, now
  34 MB. The same goes for anchors, backups, bundles, receipts and the verifier, and a bundle can
  hold 16 GiB of entries instead of 256 MiB (about 35 million instead of 600,000).
- **The API is fast enough for many programs.** It wrote 22 entries a second for one client and 88 for
  sixteen; now it is about 1,000 and 1,250 on the same machine. What arrives together shares one
  transaction, and a 201 still means that the entry is on the disk. The full check runs beside the
  requests instead of within them.
- **An anchor is saved before it becomes public** (rf-daily 1.8.0, rf-backup 1.4.0). A public anchor that
  no backup holds ends a record when the phone is lost. The backup came minutes after it, or days
  after it if none got through; now it comes first, and is opened and checked before anything leaves
  the phone. Everything on the phone that publishes an anchor does it, and the operator of the
  server edition as well.
- **Backups have a new format** (`rf.backup.v2`): sealed in pieces, so that a record of any size can be
  saved in little memory. The first one of each of the last 12 months is kept as well. Older backups
  can still be restored.
- **A new anchor log or list of pins is for the node's user alone**, whatever the system's default is.
  Files that are there keep their rights.
- `verifier/` is now a copy of
  [rightsframes-verify](https://github.com/cloydRightsFrames/rightsframes-verify) 0.3.0.
- **The papers say how many witnesses are enough: more than half.** With two of four, two histories could
  each find two witnesses of their own ([docs/WITNESSING.md](docs/WITNESSING.md#limits)).
- **Automatic updates can pass by themselves.** Dependabot now makes the Python locks with the program that
  made them. Before, it left out what only Windows or only some Pythons need, and its requests ended red.
- **A Mac that GitHub does not have no longer looks like a failed check.** Since November 2026
  GitHub has too few Macs: it gives up on a job that gets none within a quarter of an hour, and the
  run counted as failed although nothing had been tested. Now everything that needs a Mac is one
  job in a workflow of its own (`.github/workflows/macos.yml`), which stops waiting before GitHub
  gives up, and `mac-again.yml` asks for a Mac again until one comes. What fails on a Mac still
  fails the run. `scripts/cut_release.sh` waits for the first try only, and says so when it goes on
  without a Mac.
- **The ownership declaration is signed for everything up to v0.8.0**, on 29 December 2026
  (`docs/IP-OWNERSHIP.md`, `legal/README.md`). In it the owner names OpenAI's ChatGPT as a further
  AI tool that wrote code. The README, the ownership record and the copyright worksheet now say so.
- **The node's backup has been restored from Google Drive for the first time.** Right after the
  release of v0.8.0, `rf-all` fetched the newest one from there and restored it, as a test.
  [docs/VALIDATION.md](docs/VALIDATION.md) no longer lists that as open.
- **The papers have the dates of v0.8.0** (`LICENSING.md`, `legal/COPYRIGHT-REGISTRATION.md`).
- Packages: none that runs in the node was changed. The images are built on Python 3.15.3, and the
  tools of the tests and scans are up to date, each version at least 7 days after its release.

### Fixed
- **A client could write an entry that looked like one of the node's own.** The scope `entries:write` was
  enough for an entry of the type `audit.api` that names somebody else. The true `audit.api` entry right
  before it always said who had sent it, so a record can still be read rightly. Now the API refuses
  the types that the node writes itself.
- **A power loss at a bad moment could have cost the next keys.** The files of a new next-key kit were
  safely on the disk, but not their names. Within seconds of making one, a power loss could leave
  a record that is committed to keys whose files are gone, and only a public wait of 14 days or
  more leads out of that. The same test found that an older backup could be deleted before the new
  one was safe, that a restore was called done before its files were on the disk, that rubbish at
  the end of the anchor log counted as damage instead of an anchor cut short, and that a recorded
  run could leave a log that nothing pointed to.
- **Several processes that opened a new ledger at the same moment could fail** with "database is
  locked": 23 of 120 in a trial of v0.8.0. Now they wait for each other.
- **The command for changing keys can be given again** after later anchors too, and says that it is done.
  It answered "the kit holds a key this ledger has used before".
- **`/v1/evidence/export` answers 409 before the first anchor**, as its paper says. After a first check
  of the record it gave a bundle without a signature.
- **A broken sealed key is always reported as one.** With a list where the name of the key derivation
  belongs, the program stopped with an error of Python's.
- **The check of the source rules** (`tools/rf_enterprise_source_provenance_verifier.py`) ended without a
  report when GitHub was out of reach, and `tools/rf_source_l4_external_verifier.py` counted an
  approval without a name. Neither has happened on GitHub.
- **A check that GitHub stopped at its time limit no longer ends the release command**
  (`scripts/cut_release.sh`). On the day of v0.8.0 two checks ran out of time on slow downloads,
  and the command stopped although nothing was wrong. Now it asks GitHub for one more try, says
  so, and goes on waiting. A check that failed still stops it, and so does a second time-out.
- **The checks inside Termux download from Termux's own server first**
  (`.github/scripts/termux.sh`), and from a mirror only when that server fails. Until now a mirror
  was picked at random, and some of them were far too slow for GitHub's time limit.
- **The weekly search for leaked keys no longer fails on false alarms**
  (`.github/workflows/codeql-advanced.yml`). It reads the whole history, in which it takes
  signatures of public proofs and of test files, and two made-up addresses, for keys: 11 finds in
  the last such run, no real key among them. There it now counts only a key that works, or one that
  could not be tried. In every new change, anything that looks like a key still fails the check.
  Only Go's lists of public checksums (`go.sum`) are now left to the second program there, GitGuardian:
  the first one, TruffleHog, takes a checksum beside the name "yunify" for a key of UnifyID.
- **The buyer check says what to do in an unpacked release archive** (1.6.2). The record is on a
  branch of the repository, so the check needs a clone. It said only "not a git checkout"; now it
  gives the command that gets one.
- **The SHA-256 of a signed declaration no longer gives its answers away**
  (`legal/sign_declaration.py`). The copy is a public form with a few short answers, so anyone with
  its SHA-256 could have tried places, for example, until one fits. A random number in the copy now
  prevents that. The one signed on 29 December 2026 has none, so its SHA-256 stays in the ledger and
  is not published.
- **Signing the declaration no longer takes Enter for a "no"** (`legal/sign_declaration.py`). Each
  question wants a typed answer now and comes again without one.

## v0.8.0

The validation release. It adds no large feature to the product. What v0.7.0 already claims is
checked against programs, libraries and test data that others wrote, and on four systems, and
what that turned up is fixed. [docs/VALIDATION.md](docs/VALIDATION.md) says claim by claim what
is proven today, how anyone can repeat it, and what is still open. There has been no independent
audit.

### Added
- **What is proven, and what is not** (`docs/VALIDATION.md`): the 27 claims, what each rests on,
  what is still open, what the validation found, and how large a record can get. Tests keep the
  page, the claims and the tests it names together. The review scope
  (`docs/INDEPENDENT-REVIEW-SCOPE.md`) now covers the whole product, with 27 claims instead of 19.
- **Tests against what others wrote**, on every change (`.github/workflows/validation.yml`,
  `tests/outside/`). Two programs that public witnesses run, `litewitness` and `omniwitness`,
  cosign a node's log and refuse a rewritten one. The published `rclone` backs up to an OpenSSH
  and an S3 server, and the backup is restored from there. Go libraries for COSE, CBOR, Merkle
  trees and signatures accept the node's anchors and COSE receipts, and refuse them with any byte
  changed. SLH-DSA passes all 792 of NIST's test vectors for it, leaving aside its pre-hash
  variant, which RightsFrames does not use.
- **Linux, Windows, macOS and Termux check each other** (`tests/evidence_exchange.py`). A node
  made on each system goes to all the others, which verify its evidence, refuse it when it is
  changed, and go on with the node. Each of them also checks the newest release. The whole test
  suite now runs inside Termux on ARM64 as well. Started by hand in a fork (**Actions**,
  **Validation**, **Run workflow**), all of this runs without this project having a hand in it.
- **A backup follows every anchor** (rf-daily 1.7.0, rf-backup 1.3.0). A public anchor that no
  backup holds cannot be continued, only forked, and the backup used to run hours after it. Now
  the daily run asks for the backup as soon as the day is public, and the half-hourly catch-up
  after any other anchor. `rf backup status` says which of the phone's anchors the newest backup
  lacks, and the last backup of each of the last 14 days is kept.
- **`rf backup drill`** fetches the newest backup from each target, restores it to throw it away
  again, and writes into the ledger what came of it. `rf-all` does it once a month.
- **A lost phone's record goes on in two commands** on a new one (`docs/CONTINUITY.md`), with
  what to do if the old one was stolen. `tests/test_lost_phone.py` runs the two as they stand
  there, and plays the losses through with the buyer's check as the judge.
- **One command publishes a release** (`scripts/cut_release.sh`). It waits for GitHub's checks,
  tags, waits until the release is out, and checks it as a buyer does. If it stops half way, the
  same command goes on from there. The text of the release comes from `docs/releases/`, out of
  the archive that is published.
- **`python tests/run_all.py`** runs every test file, several at a time, and says at the end which
  tests were skipped, and why. `python tests/scale.py` measures what a large ledger costs.
- **The papers, brought up to date.** `docs/IP-OWNERSHIP.md` says who and what made each change on
  `main`. The ownership declaration covers v0.8.0; `python legal/sign_declaration.py` signs it and
  puts its SHA-256 into the ledger. New is a form for a paid pilot (`legal/PILOT-AGREEMENT.md`).
  `LICENSING.md` has the day each version becomes Apache-2.0, and the notices name every package
  with its license.
- **One command for everything on the phone** (`rf-all`, also `rf all`; README "Termux Node:
  One Command"). It makes a backup if one is due, updates Termux's packages, the checkout, its
  locked Python packages, the commands and an installed `rightsframes-verify`, runs
  `rf up --full`, and checks the node, the website and the open pull requests. Each step is one
  line, a step that fails says why while the others still run, and the end is ALL DONE or NOT
  ALL DONE. Termux's packages are left as they are when the update would remove a program you
  installed, or move Python or PostgreSQL to a version that cannot use what is on the phone.
  One package that cannot be downloaded does not hold up all the others, as it does with
  `pkg upgrade`, unless something else needs it.
- **A recorded agent run can no longer disappear** (`rf oversight run`, README "Termux Node:
  One Command"). It now goes into the ledger before the command begins, and again when it
  ends. On a node that runs rf-daily, each of the two is sealed at once: anchored, pinned,
  time-stamped and pushed to GitHub (new: `rf-daily anchor`, rf-daily 1.6.0), the start before
  the command begins. `rf oversight verify` names a run without an end, or whose recorder is
  frozen, and fails until someone has looked and closes it (`rf oversight close`). The end is
  signed with a key that exists only in the recorder's memory, so a command cannot write its
  own, or change it later. Each seal takes up to a minute, and a run adds two anchors, about
  0.2 MB, to the public record; `--no-seal` or `RF_OVERSIGHT_SEAL=off` leaves that to the next
  anchor. Witnesses are still asked once a day, by the daily run, whose checkpoint covers the
  seals too. Whether what a run prints is true, no record can say.
- **The website's front page is in the repository** (`site/`), with a test that fails when it
  says something about the code that is no longer true (`tests/test_published_facts.py`). The
  page before it, of 19 November, named ML-DSA-65, 14 demo expectations and a verifier of under
  900 lines. The new one names the three signatures that anchors carry, key rotation, the outside
  time-stamps and the public record, and gives the command that checks that record.
  `site/404.html` is a small page for wrong addresses, which got an old copy of the front page.
- **The website says how far the product is, who made it, and what a visit leaves behind**:
  Cloudflare's visit counter, which uses no cookies, and its bot check, which sets one
  (`SECURITY.md`).
- **The website follows the repository.** The Cloudflare Worker of rightsframes.online
  (`site/worker.mjs`) takes the front page, the page for wrong addresses and the sitemap from
  `main` every 15 minutes, so a merge changes them, and nobody has to publish anything or hold
  a key. When GitHub has nothing usable, the last good page stays. `python site/check.py` says
  whether the live page is the one in the folder.
- **Python 3.15 is tested on every change.** The container image already ran on it, but the
  test suite did not.

### Changed
- **The README says plainly what RightsFrames is, and who made it.** It is a serious, early-stage
  security product, not an independently audited platform. Its owner designed, directed,
  integrated and verified it, AI tools wrote a large share of the code under that direction, and
  what others contributed is named.
- **The log that witnesses cosign has a name under the project's own domain**:
  `rightsframes.online/anchor-log/` and the hash of anchor 1, instead of
  `rightsframes/anchor-log/` and that hash, as the public witness network asks. Each node still
  has exactly one name, worked out from its ledger. The checkpoint key stays the same, but the
  verifier key contains the name, so witnesses that know a log by its old name need the new one
  (`rf witness show` prints it). A checkpoint under the old name is refused: until witnesses
  cosign the new one, export evidence with `--no-checkpoint`. COSE receipts keep the name they
  have, because every root already signed for them carries it.
- `verifier/` is now a copy of
  [rightsframes-verify](https://github.com/cloydRightsFrames/rightsframes-verify) 0.2.0, which
  has the same change.
- Packages updated, each at least 7 days after its release: fastapi 0.168.4, uvicorn 0.58.0,
  starlette 1.11.2 and opentelemetry-api 1.46.2; for the checks on GitHub CodeQL 4.39.7,
  TruffleHog 3.100.2, Semgrep 1.190.0, Ruff 0.17.8 and what Semgrep, Ruff and pip-audit need.
  Semgrep now asks for fixed opentelemetry versions itself, so the lock no longer forces them.
- **The OWASP check leaves the Go modules of the new test programs to Trivy**, a required check
  as well. It matches Go modules by parts of their names, and took a helper library for the Go
  language itself; Trivy knows them by their exact names. Each scan's evidence names what it left
  out (`docs/owasp-ci-evidence.md`).

### Fixed
- **The release check looks at every attestation that it reports**
  (`tools/verify_release_external.sh`). It said "SLSA Build Level 3" after reading only the
  attestation of the workflow that publishes; the one that stands for Level 3, of the workflow
  that builds the archive apart from the rest, was there and never read. It also called GitHub's
  own attestation of the release verified without asking for it. Now it requires both, and so do
  the publishing workflow and the regular check of the newest release. Nothing that was published
  was wrong.
- **The release check works on every system.** It compared compressed files, so on a Mac, whose
  gzip packs differently, an honest release would have failed. It now compares what the archives
  hold, does not depend on your git settings, and names the step that failed, in the old bash of
  macOS too. `tests/test_release_check.py` tries it on forged releases.
  `provenance/verify_release.sh`, an older copy that no longer worked, leads to it.
- **The node goes on past 600,000 entries.** The daily run and the backup checked the ledger
  through a bundle, and the verifier reads at most 256 MiB of a stranger's file. The node's own
  check no longer has that limit. A ledger too large for a bundle is refused by the exporter,
  with the reason, instead of giving a bundle that nobody can check. The limits are in
  `docs/EVIDENCE-BUNDLE-SPEC.md`.
- **Several programs can open a new ledger at the same moment on Windows.** One of them could stop
  with "Permission denied", because Windows locks a file in another way.
- **`/v1/evidence/export` answers 409 before the first anchor**, instead of 500, and 507 when the
  ledger is too large for a bundle.
- **The end-to-end check of the agent gate starts again** (`tools/rf_agent_acceptance.py`), and
  runs with every test run, so that it cannot stop unnoticed once more.
- **The buyer check counts only forgeries as rejected attacks** (1.6.1): 15 of 15. It said 17 of
  17, because it counted a rewritten history without a pin, which it reports as unproven, and an
  honest ledger too. It also waits 14 days for a time-stamp's revocation evidence, as long as the
  node looks for it, before it calls it missing.
- **`rf evidence` names its file `.zip`**, which it is, and no longer `.json`.
- **Old facts in the documents.** The README said that every claim had been "independently
  adversarially tested", which it had not, and that the newest release is checked every hour,
  which GitHub does one to five times a day. `.github/SECURITY_SETUP.md` listed scanners, branches
  and rules that were never there. The notices left out that PyKCS11, which only the signer for
  hardware tokens uses, is under the GPL. The README and
  `docs/CRYPTOGRAPHY-INVENTORY.md` said the published node had yet to move to signature suite v6,
  which it did on 23 December 2026. The line counts in `docs/INDEPENDENT-REVIEW-SCOPE.md` were up
  to half too low; a test now keeps them. The release notes of v0.7.0 gave an install command for
  the verifier that does not work yet; they now give the one that does.
- **A night that the phone sleeps through no longer goes missing** (rf-daily 1.6.0). Cron skips
  the daily run for good when the phone sleeps for more than three hours over 03:17, and a run
  that began when the phone woke briefly could stop half way. Now a run takes the Termux wake
  lock first and leaves it held, as `rf sync` does (`RF_DAILY_WAKE_LOCK=off` leaves it alone),
  and cron asks `rf-daily catch-up` twice an hour, which runs the day once it is overdue. An
  anchor that could not be pushed goes out the same way when GitHub answers again, without a
  second one. A run that never ended is named by the next. On a phone that already has the
  timer, `rf install` adds the catch-up line, and `rf doctor` says so until then. Installing
  again now keeps the time you chose, leaves a timer that is already right as it is without
  saving one more copy of it, and a timer line that is commented out no longer counts as a
  schedule.
- **The nightly backup is made up for as well** (rf-backup 1.2.0). Its timer had the same gap.
  The catch-up line of rf-daily now asks for the backup too, once the day is done: for one that
  the phone slept through or that broke off, and for the copy to a target that was out of
  reach, once it answers. The other targets get no second copy then, because it would push
  older days out. The warning on the phone goes away with the next good backup, and
  `rf backup status` says when a card or drive is not there.
- **A run that cleaned its own log while it ran was recorded as if nothing had happened**, one
  that killed its recorder was not recorded at all, and neither was one stopped with Ctrl-C.
  The recorder (now `tools/rf_oversight.py`) keeps a copy of the output that the command cannot
  reach, records Ctrl-C and a closed terminal like any other end, and says when a log was
  touched. The command also runs with the umask it was typed with, not the recorder's.
- **`rf oversight verify` stops where there is no ledger.** It created an empty one and called
  it verified.
- **Time-stamps no longer miss their revocation evidence** (rf-daily 1.6.0). DigiCert's comes
  out once a week, and a run looked at no token older than 7 days and only at the 24 newest,
  so a token could be a few minutes too old when it came out, or there were too many. Runs now
  look back two weeks, at every token, and ask each address once for all of them.
- **rf-daily waits up to two minutes for another rf-daily** instead of giving up at once.
- **`rf backup` saves the ledger whatever else is in `~/.rightsframes`** (rf-backup 1.1.1). It
  copied that whole folder, so where another tool keeps large archives there, it went over
  its size limit and saved nothing. It now takes the ledger, the keys and what the node's own
  tools keep there, lists what it leaves out, and points out what looks like another tool's
  keys, with the command that adds them. A record of the node's that is too big gives
  way to the ledger and needs attention (exit 4), and an error over the limit names the files.
- **Another app's package conflict no longer fails every sync** (rf-sync 1.1.3). After it
  installs changed dependencies, `rf-sync` runs `pip check`, which judges every package on the
  phone. With one other app that asks for other versions (`emv`, for example), each sync from
  then on installed again, failed with exit 4 and held the requested service restarts back.
  Such apps are now only named. A conflict in RightsFrames' own locked set, or an answer from
  pip that is not understood, still fails the sync.
- **`rf-backup` starts in every Termux session** (`termux/rf-backup.sh`). Its first line named
  `/usr/bin/env`, which Android does not have, so the command by itself did not start where
  termux-exec is not loaded. `rf backup` and the daily cron job were not affected.
- **The Google Drive setup for `rf backup` keeps the login token off the screen**. The help
  of `termux/rf-backup.sh` named `rclone config`, which shows it at the end; it and the README
  now give the one command that does not. The README also says that rclone's built-in Google
  login will be rate limited from 1 April 2027.

## v0.7.0

### Added
- **`rf backup`: backups off the phone, each proven to restore** (`termux/rf-backup.sh`,
  README "Termux Node: One Command"). One snapshot of the ledger, the sealed keys and
  `~/.rightsframes`, sealed with the key passphrase, which is never in it. Before it is
  sent, it is unpacked, every key is opened and the independent verifier checks the ledger
  against the public pins; every copy, on an rclone remote or an SD card, is read back.
  The backup is recorded in the ledger (`node.backup`). A ledger behind the pins is
  refused, and a restore overwrites nothing. Tests: `tests/test_rf_backup.py`.
- **A torn anchor log is repaired automatically**, by the API when it starts and by rf-daily
  1.5.0 before it anchors. After a crash or power loss in the middle of an anchor, the
  node used to refuse new anchors until someone ran `tools/rf_repair_anchor_log.py`. Only an incomplete last line is touched, the fragment is
  kept, and a log that is complete but altered is left alone and still fails verification.
  rf-daily still checks the result against every pin, so a repair cannot hide a missing
  anchor. `RF_ANCHOR_AUTO_REPAIR=off` turns it off. `rf-sync` still only reports.
- **CI: wcmatch 13.0 in the Semgrep lock**, for CVE-2026-141598. No shipped code uses it.
- **Locked dependencies refreshed**, indirect ones included (Dependabot had only moved the
  direct ones), none newer than 7 days. Runtime: annotated-doc, anyio, click, idna,
  opentelemetry-api and typing-inspection. The Semgrep lock keeps OpenTelemetry below 1.46,
  which removed a class Semgrep imports, and `overrides.txt` no longer holds a leftover
  `wcmatch==11.2` that made the lock impossible to regenerate.
- **The repair is recorded in the ledger before the log is rewritten**, by the tool too, so
  a second crash can no longer leave a repair unrecorded.
- **Name policy and legal forms:** `TRADEMARKS.md` and, in `legal/`, worksheets for
  copyright and trademark registration (neither is filed), infringement notices and a
  contributor agreement. `THIRD-PARTY-NOTICES.md` now lists a license for every locked
  Python package, and the ownership declaration covers v0.7.0 (to be signed again).
- **`docs/EVALUATION.md` corrected:** it still said there were no COSE receipts, and gave
  old verifier sizes.
- **`rf kit rekey` changes the key passphrase** when the old one may have been seen, right
  before a rotation: it takes the committed kit from the PC (`rf-kit send`), makes a new
  passphrase (30 random letters and digits), shows it once and checks the copy written
  down, re-seals the node's keys and the kit with it, puts it in place of the old one and
  rotates, so the new kit is sealed with the new passphrase. Run again, a change that
  stopped half way finishes with the same new passphrase. On the PC, **`rf-kit retire`**
  then deletes the used kit's copies here and in Google Drive (the old passphrase still
  opens them): only kits whose key ids the public record shows in force, and only while
  the kit it commits to is on the PC.
- **`tools/rf_seal_keys.py --resume`** finishes an interrupted change of passphrase: a key
  that opens with the new passphrase already is checked and left as it is.
- **The independent verifier has a home of its own:**
  [rightsframes-verify](https://github.com/cloydRightsFrames/rightsframes-verify), MIT,
  installed from that repository, with its own CI, tests on genuine node evidence, and
  releases by trusted publishing with build provenance. `verifier/` is an
  exact copy of release 0.1.0; `verifier/UPSTREAM.json` records it and
  `tests/test_verifier_upstream.py` fails if a file drifts from it. The in-repository
  packaging (`pyproject.toml`, `MANIFEST.in`) is gone with it.
- **`scripts/cut_release.sh`** tags a release as CONTRIBUTING.md describes: an annotated
  (or signed) `v*` tag on a clean `main` equal to `origin/main` whose checks are all
  green. It pushes only the tag.
- **`docs/THREAT_MODEL.md`**, a one-page summary of what the verifier detects and what
  it does not, pointing to `docs/EVALUATION.md` for the full model.
- **Malformed JSON at the command line** (`tests/test_verifier_malformed_json.py`):
  seeded documents of arbitrary shape, as bundle, receipt and consistency proof, must
  fail closed with a verification error, never the internal-error catch-all.
- **Fuzzing of revocation evidence** (`fuzz/fuzz_revocation.py`, a seventh target in
  `fuzz.yml`). OCSP responses and CRLs come from the network, so they are hostile input.
  It fails if the verifier raises anything but `TimestampError`, or accepts evidence whose
  verdict differs from a genuine seed's (the fuzzer holds no CA key). Seeds are fixed
  fixtures from a throwaway PKI (`tests/data/revocation/`, written by its `generate.py`, no
  private keys kept), so crashes reproduce anywhere. `tests/test_tsa_revocation.py` runs
  1,500 mutations of the same property on every platform the test suite runs on.
  `fuzz/_der.py` holds the structure-aware DER mutator both DER targets now share.
- **Revocation evidence for time-stamps** (`docs/DESIGN-TSA-REVOCATION.md`, item 9 of the
  independent-review plan). Until now the authorities' certificates were never checked
  for revocation. Now each new token is kept with an OCSP response or CRL showing its
  certificate was not revoked when it signed, wherever the CA has one within 7 days. It
  cannot show a revocation made after that, nor expose a token backdated by someone
  holding a key whose compromise was not yet revoked; the design note says so.
  - `verifier/rf_timestamp.py --ocsp FILE | --crl FILE` (MIT, offline): an OCSP response
    must be signed, SHA-256 or stronger, by the TSA certificate's issuer or a responder it
    delegated to (issued by it, `id-kp-OCSPSigning`, not a CA, valid at `producedAt`),
    name exactly that certificate, carry no critical extension, and give status as of
    `genTime <= thisUpdate <= genTime + 7 days` (thisUpdate, not producedAt: a responder
    can sign from status cached before the token).
    A CRL must be a complete CRL signed by the issuer (no delta, indirect or
    reason-partitioned CRL, and no partition for other certificates) issued in that
    window. Revoked at or before `genTime`, an invalidity date at or before it, or
    `unknown`: refused (`RevokedError` for the revoked cases). Revoked later: accepted as
    `revoked-after`, with its reason.
  - `tools/rf_timestamp_anchor.py --evidence-dir`: right after a token verifies, asks the
    certificate's OCSP responder (POST, then GET; a SHA-256 CertID, as RFC 9919 has
    clients send), else its CRL, and keeps the answer only once the verifier accepts
    it. `--published-dir` and `--have-evidence-file` fill in evidence for published
    tokens up to 7 days old: CAs that pre-generate responses can have none newer than a
    token just made. Missing evidence never fails a run. A token whose evidence shows its
    certificate revoked before it signed is not kept at all, and is reported.
  - `termux/rf-daily.sh` 1.4.0 publishes it as `revocation/<seq>-<host>.ocsp` (or `.crl`)
    on `rf-node-pins`, reports it, warns when a certificate was revoked after signing, and
    needs attention (exit 4) when one was revoked before.
  - `tools/rf_buyer_check.py` 1.6.0 verifies it, treats `revocation/` as append-only, does
    not count a token whose certificate was later revoked for a key compromise, and warns
    about tokens made since capture began that never got evidence.
    `--require-revocation-evidence` (`-RequireRevocationEvidence`) counts only tokens with
    evidence, and fails when none has any. Checks before 1.6.0 list `revocation/` as other
    files and still pass.
- **`rf oversight`: run logs nobody can delete or edit unnoticed** (`termux/rf-oversight.sh`).
  `rf oversight run --label NAME -- COMMAND` keeps a test run's, security scan's or AI
  coding agent's whole output and records its SHA-256, size and exit code in the ledger
  the moment it ends. `rf oversight verify` names every log that was deleted or edited,
  failing runs first in mind, and fails if the ledger entry was rewritten to match. The
  ledger holds a hash of the command line, never the line or the output.
- **Kit custody: the next-key kit lives on the PC and in Google Drive, never on the
  phone** (`termux/rf-kit.sh` as `rf kit`, `tools/rf-kit.ps1` as `rf-kit`,
  docs/CONTINUITY.md "Keeping the kit off the phone").
  - `rf kit send rf-kit-N` on the phone, `rf-kit save` on the PC: the phone checks the
    kit opens and is the committed one; the PC keeps it, has it put in Google Drive,
    compares the Google Drive download byte for byte, then sends a receipt; only then
    does the phone delete its copy. Direction markers in the Download folder keep
    either side from taking a half-copied kit.
  - `rf kit rotate` with `rf-kit send`: rotation (or the v5 to v6 upgrade) from the
    PC's copy, published with rf-daily, the new kit sent back the same way.
  - `rf-kit check`, weekly through Task Scheduler (`rf-kit install`): alarms for a
    missing or damaged committed kit, a record moving to a kit not on the PC, a
    replacement of the PC's kit, a record not growing for 3 days or unreadable for 21.
    It recomputes key ids and the commitment from public keys only.
  - `rf-kit send` and `rf-kit drive` restore a lost or damaged PC copy from a Google
    Drive download that matches the record.
  - `rf kit passphrase` checks a copy of the key passphrase kept off the phone.
  - `rf_rotate_keys.py check-kit`: does a kit open, and what does the record hold it for
    (the next keys, a pending replacement and from when, the keys in force, nothing).
  - Runs on Windows PowerShell 5.1 and PowerShell 7; tested end to end against a real
    node, a stand-in adb and the tools rf-daily publishes with (`tests/test_rf_kit.py`).
- **Design notes for the independent review** (`docs/DESIGN-TIMESTAMP-RENEWAL.md`,
  `docs/DESIGN-TSA-REVOCATION.md`, `docs/DESIGN-SUITE-V7.md`):
  - Renewing every RFC 3161 token with a post-quantum archive time-stamp (RFC 4998
    evidence records, ML-DSA tokens per RFC 9882) before 2029. This includes where
    post-quantum tokens can come from, and ML-DSA-44 witness cosignatures as interim
    post-quantum time evidence.
  - The decision to capture OCSP or CRL revocation evidence for TSA certificates when
    tokens are fetched, and to verify it offline. It gives the reasons online checks
    were rejected, and the acceptance rules.
  - Suite v7 (SHA-384, the CNSA 2.0 profile): its triggers, a bridge anchor that moves
    existing history, and the C2SP witnessing constraint.
- **Reviewed gitleaks allowlist** (`.gitleaksignore`, `.gitleaks.toml`). The 53 historical
  findings (51 on GitHub, 2 on the node's local branches) were each checked at their commit
  and line: published proof JSON (public keys,
  hashes, signatures), key file names such as `signing_key_mldsa65.pem`, a sealed-key
  format marker in a docstring, a type annotation, and test-only dummy values. None is a
  secret. `.gitleaks.toml` keeps every built-in rule and exempts only the
  `generic-api-key` rule on `proofs/NNNNNNNN-NNNNNNNN.json`, so the daily proofs stop
  adding findings while the private-key rule still scans them (gitleaks 8.25+).
  `tests/test_secret_scan_config.py` keeps both files exact and scoped.
- **COSE Receipts (RFC 9942)** beside the JSON receipts and proofs.
  - `rf_export_receipt.py --cose-dir` and `rf_export_consistency.py --cose-dir` write the
    same proofs as COSE_Sign1 receipts. The detached payload is the RFC 9162 root, the
    proof sits in the unprotected header (vdp), and vds is 1.
  - The node signs each anchored root once, with ML-DSA-65 or ML-DSA-87 (COSE -49/-50)
    and Ed25519 (-19), using `tools/rf_cose_roots.py sign`. rf-daily 1.3.4 runs it after
    each anchor; `RF_COSE_ROOTS=off` turns it off. The exporters stay read-only.
  - Roots are signed only after the anchor log verifies and the root is recomputed. Every
    signature and receipt is checked by the independent `verifier/rf_cose.py`, which has
    its own strict deterministic CBOR decoder.
  - The tree size is bound in the protected header, because RFC 9942 does not sign the
    size inside the proof.
- **Cryptographic inventory (CBOM)** (`tools/rf_cbom.py`, `docs/cbom/rightsframes.cdx.json`,
  `docs/CRYPTOGRAPHY-INVENTORY.md`). A CycloneDX 1.6 cryptographic bill of materials of
  the 17 algorithms RightsFrames uses, with the files and symbols where each is used, its
  standard, its NIST IR 8547 status and dates (final, October 2026: quantum-vulnerable
  signatures deprecated after 2030, disallowed after 2035) and its CNSA 2.0 status.
  - Generated, never hand-edited. A registry holds the standards and dates; a scanner
    reads the Python syntax tree (imports, attributes and string literals such as
    `getattr(module, 'MLDSA87PublicKey')`) and shell and PowerShell hashing calls.
  - `tests/test_cbom.py` fails when code uses an algorithm the inventory does not list,
    a listed one is no longer used, a location changed, or the committed CBOM is stale.
  - `rf_cbom.py policy --as-of DATE` fails when an algorithm in use is disallowed on that
    date. Deprecated algorithms, and verifying old third-party time-stamps, are warnings.
  - The SBOM job checks the CBOM, validates it against the CycloneDX 1.6 schema and
    uploads it with each build.
- **Post-quantum witness cosignatures: ML-DSA-44** (c2sp.org/tlog-cosignature, signature
  type 0x06), alongside Ed25519 `cosignature/v1` (type 0x04). FIPS 204 with an empty
  context, over the `CosignedSubtree` structure that also commits to the witness's name.
  - The reference witness (`verifier/rf_witness.py`):
    - `init` makes an ML-DSA-44 key and an Ed25519 key, and `add-key --algorithm mldsa44`
      upgrades an existing witness.
    - It cosigns with every key it has. It refuses ML-DSA-44 on checkpoints with extension
      lines, as the Go reference (filippo.io/torchwood) does.
    - It accepts ML-DSA-44 log keys.
  - The node (`core/rf_checkpoint.py`):
    - A witness may be configured with both keys (two `add-witness` lines, one URL).
    - It is asked once, every returned cosignature is checked, and it counts once toward
      the quorum.
  - The verifier (`verifier/rf_verify.py`) accepts type 0x06 `--witness` keys and counts
    witnesses, not keys. `--witness-pq-only` counts only ML-DSA-44 cosignatures.
  - The buyer check (`tools/rf_buyer_check.py`):
    - With `--pq-only`, the witness check counts when the named witnesses reach the quorum
      with ML-DSA-44.
    - The quantum posture then lists witness cosignatures as post-quantum.
- **One command for the Termux node: `rf`** (`termux/rf.sh`, README "Termux Node: One
  Command"). `rf up` runs the whole day in one command: rf-sync, then rf-daily (attest,
  anchor, pin, append-only proof, RFC 3161 time-stamps, witnesses, push), then a summary
  and a one-screen dashboard. Each step is the existing tool with its own safety rules.
  - Idempotent: when today's daily run already succeeded (`RF_UP_ANCHOR_HOURS`, default
    20), `rf up` checks the node read-only with rf-attest instead of anchoring again;
    `--anchor` forces a new anchor, `--no-anchor` skips it.
  - `--dry-run` changes nothing; `--heal` adds rf-pinnacle; `--full` adds the public buyer
    check (`--skip-demo --max-age-hours 30`); `--verbose` shows every line of every tool,
    which otherwise go to `~/.rightsframes/rf/rf-up.log` while only warnings and failures
    are shown.
  - An update that changes `rf` itself hands the remaining steps to the new version.
    GitHub unreachable or a diverged checkout is reported and the day is still anchored;
    exit 5 means anchored and pinned on the phone but not pushed.
  - `rf` with no arguments is a read-only dashboard of the code, ledger, pins, daily run,
    attestation, rf-pinnacle services and battery, read in one Python process with no
    network, ending with the one command to run next.
  - `rf doctor` checks Python, the locked runtime packages against
    `core/requirements.txt`, ML-DSA support, flock, cron, Termux:API, the origin pin,
    data directory and passphrase permissions, sealed keys, pins, installed commands and
    the schedule, and prints the fix for each problem.
  - `rf install` links `rf`, `rf-sync`, `rf-attest` and `rf-daily`, schedules the daily
    run and installs bash completion; `rf verify`, `rf receipt`, `rf proof`, `rf evidence`
    and `rf logs` wrap the tools with the node's settings and print the command an auditor
    runs.
  - `rf install` never replaces a command that is not its own: an `rf` file in the link
    directory or on PATH, or an `rf` alias or function in a shell start-up file, is left
    alone and this one is installed as `rfn` (`--name NAME` to choose). A link left by an
    older checkout is replaced. Suggested commands use the name rf runs under.
  - `rf tailscale` reads Tailscale's state from the running daemon on the socket it listens
    on (`RF_TAILSCALE_SOCKET`, else the `--socket` on tailscaled's command line): logged in
    or not, node key expiry counted down (a warning inside 14 days, a failure inside one or
    once expired), health warnings, and whether plain `tailscale status` reaches the daemon,
    which on Android a script without `--socket` does not. The dashboard and `rf doctor`
    show the same line. `rf tailscale renew` runs `tailscale up --force-reauth` on that
    socket; when Tailscale asks for the node's other settings to be restated, it runs the
    command Tailscale prints, only if that is plain flags.
- **`rf reclaim`: free storage safely** (`termux/rf-reclaim.sh`). A full phone stops the daily
  run, and a missed day breaks the record's run of days. It runs as a dry run by default.
  `--apply` deletes, after one prompt (or with `--yes`), only what rebuilds itself:
  - unfinished Ollama downloads;
  - the apt cache and packages apt no longer needs;
  - the pip, uv, npm, Go and Cargo caches, and tool caches under `~/.cache`;
  - `__pycache__` folders, old Termux temp files, and ELF core dumps.

  It never touches `~/.rightsframes`, the RightsFrames repository, `~/.bitcoin`, keys,
  `~/Music`, shared storage, or another operating system's rootfs. It reports those
  instead. `--git --apply` makes a clone shallow only when it is clean and fully pushed,
  then verifies it with `git fsck`. `--dupes` reports duplicate files by content.
  `tests/test_rf_reclaim.py` builds a node in a temporary folder and checks that every
  protected file survives.
- **Replacing a lost next-key kit** (`tools/rf_rotate_keys.py replace-lost-kit --new-kit
  NEW`; docs/EVIDENCE-BUNDLE-SPEC.md, docs/CONTINUITY.md). The keys in force sign an
  anchor whose `kit_replacement` commits to a new kit in place of the lost one. It takes
  effect only after a public wait of 14 to 366 days (`--wait-days`, default 14), and every
  anchor until then restates it. Until then the lost kit can still rotate past it, which
  voids it, and a rotation to the new keys is refused. A suite v5 node can take a suite v6
  kit (`--suite v6`) and upgrade with it once the wait is over. `status` shows a pending
  replacement, and `prepare` points to `replace-lost-kit` when the committed kit is lost.
  - `verifier/rf_verify.py`: the same rules for bundles, receipts and consistency proofs
    (`kit_replacements`), with a warning while a replacement is pending and a note when it
    took effect or was voided. An anchor dated after the wait verifies only once this
    computer's clock has passed it too.
  - **Buyer check 1.5.0**: a `kits` check. `--known-kit-replacements SEQS|none`
    (PowerShell `-KnownKitReplacements`) fails on any replacement not named. It warns
    when an independent time-stamp shows that a replacement was made later than its
    signed time claims, as one backdated to cut its wait would be.
  - The daily record check fails on any replacement not named in the repository variable
    `RF_KIT_REPLACEMENTS`.
- **Signature suite v6: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s** (`rf.anchor.v6`,
  `rf.evidence.v4`; docs/EVIDENCE-BUNDLE-SPEC.md). Every anchor carries three signatures
  over its hash, and all three must verify: ML-DSA-87 is FIPS 204 at the level CNSA 2.0
  names for national security systems, and SLH-DSA-SHA2-256s (FIPS 205) rests on SHA-256
  alone. Against a quantum computer, which can forge Ed25519, a forger must break both a
  lattice-based and a hash-based scheme.
  - A new node creates suite v6 keys (`RF_SIGNATURE_SUITE=v5` keeps Ed25519 + ML-DSA-65).
    An existing node moves over with `tools/rf_rotate_keys.py upgrade --kit KIT --new-kit
    NEW`: one signed rotation when the commitment in force names suite v6 keys (`prepare
    --suite v6`), two when it names suite v5 keys. Every pin, receipt and proof made
    before stays valid. If interrupted, run the same command again. A cryptography build
    without ML-DSA-87 is refused before anything is written.
  - `verifier/rf_verify.py`: SLH-DSA signatures, `--pin-slh-key-id`, `--require-slh-dsa`,
    and the report's `signature_suites` (which anchors rely on which algorithms). After a
    v6 anchor every anchor must be v6, and a ledger with ML-DSA-65 anchors enters v6 only
    through a rotation signed by its keys in force. Receipts and consistency proofs of v6
    anchors carry `slh_signing_key_pem`.
  - `verifier/rf_slhdsa.py` (MIT): SLH-DSA in pure Python, checked against NIST's ACVP test
    vectors (all of them with `RF_ACVP_DIR`). Signing takes about a second; verifying,
    milliseconds. A v6 anchor is about 46 KiB.
  - `core/rf_keys.py`: one table of the key roles, files, ids and suites, used by signing,
    sealing (`tools/rf_seal_keys.py` seals all three keys), external signers
    (`RF_MLDSA87_SIGNER_COMMAND`, `RF_SLHDSA_SIGNER_COMMAND`), rotation and export.
  - The tamper demo runs 20 checks on a suite v6 ledger, among them a forger holding both
    the Ed25519 and the ML-DSA-87 keys, whom the SLH-DSA signatures alone stop.
- **Buyer check 1.4.0** (`tools/rf_buyer_check.py`, `tools/rf-buyer-check.ps1`):
  - `posture` check: which evidence rests on which algorithms. The anchor signatures by
    range of anchors, the SHA-256 hashing every proof rests on, the time-stamping
    authorities' RSA or ECDSA keys and the witnesses' Ed25519 keys, each marked
    post-quantum or classical, in the console, the JSON and a table in the HTML report.
  - `--pq-only` (PowerShell `-PqOnly`): only post-quantum evidence counts. The
    time-stamp and witness checks still run and can still fail the check, but never
    count as a pass, and the verdict leaves them out.
  - The proofs summary and the verdict name the signature suites, with the anchor where
    suite v6 begins; the report shows the SLH-DSA key.
- **The time-stamp verifier reports each authority's key algorithm** (`tsa_key_algorithm`:
  RSA-4096, ECDSA P-384, ...).

### Changed
- `termux/rf-daily.sh` 1.3.3: the `rf-node-pins` README names both signature suites.
- `termux/rf-attest.sh` 1.2.4: checks the sealing and permissions of suite v6 keys too.
- The API container image includes `verifier/rf_slhdsa.py` and `verifier/rf_witness.py`.

### Removed
- Code that nothing ran, tested, documented or launched: the three self-assessment
  scripts `tools/rf_apex_gate.py`, `tools/rf_apex_nextgen_upgrade.py` and
  `tools/rf_apex_enterprise_suite.py` (about 1,240 lines), and `core/config_validator.py`.
  Less code for a reviewer to read and nothing that could drift out of date unnoticed.
- `provenance/rf_automation.sh`, an early bootstrap script that nothing called. Run today, it
  would have switched to an old branch, overwritten the 762-line
  `.github/workflows/provenance-gate.yml` with a 225-line copy that grants `id-token: write`
  and `attestations: write` to every job, and force-pushed it.

### Fixed
- **An interrupted key upgrade finishes by itself.** If the phone lost power after an upgrade
  to suite v6 wrote its anchor and before it installed the new keys, the node's status exited
  1 (the new public keys were not in place, so the anchor log could not verify), and `rf kit
  rotate`, `rekey` and `status` stopped there instead of finishing it. They now let that one
  state through, only while the ledger itself verifies, and say what is left to do. Run again
  after a rotation that did not finish, `rf kit rotate` also publishes it if the newest pin
  does not show it, deletes the used kit from the phone, and never makes the same rotation
  twice. Found by cutting the power at 13 moments of a simulated upgrade. `rf kit status`
  also no longer exits 1 when the phone's Download folder holds no kit.
- **A second key change within a day asks for more than a yes.** `rf kit rotate` and `rekey`
  say when the keys were last changed, and go on only after `again`, before they ask the PC
  for the next kit.
- `rf-kit check` on Windows PowerShell 5.1 no longer prints `kits      none` below the only kit.
- The phone's kit tests no longer fail when CI runs from 03:00 to 03:44 UTC, when the phone
  refuses to rotate.
- **The CLI tests pass in a node's own checkout.** `tests/test_rf_cli.py` copied the code
  folders whole into the test's checkout and committed them. A node's checkout holds more
  than git does: a nested clone hidden from git was committed as an embedded repository,
  which rf counted as "1 edited file", so the dashboard suggested `git status` and `rf up`
  would not update. Modes could differ as well, where `core.fileMode=false` (cloned on shared
  storage, then moved) hides a lost executable bit, which `rf install` then restores. The
  test now copies only what git tracks, with git's modes, plus new files git does not ignore.
  The self-update test shows `rf up`'s output when the checkout did not move, and
  `test_git_head_matches_origin` says how far behind `origin/main` the checkout is and to
  run `rf sync`.
- **`rf sync` no longer rolls back on a slow `git stash list`** (rf-sync 1.1.2). Dropping
  its stash, it piped `git stash list` into an `awk` that quit at the match. On Termux,
  whose awk reads line by line, git could still be writing: it died of SIGPIPE, `pipefail`
  made that a failure and the ERR trap a rollback. A clean update was undone with exit 141,
  and a conflict printed three "Rollback" lines instead of one "Rolled back" and exit 2.
  awk now reads the whole list, and a failure while rolling back no longer starts another
  rollback.
- **`rf demo` runs where sealed keys are required.** `termux/rf.sh` exports
  `RF_REQUIRE_SEALED_KEYS=1`, and the demo node, which keeps its keys in plain files on
  purpose, inherited it and failed at its first ledger build. It no longer gets it.
- **The tests ignore a live node's own settings and commands** (`tests/conftest.py`). Run on
  the node (`rf oversight run -- python -m pytest`), they inherited its `RF_*` settings: 40
  failed under `RF_REQUIRE_SEALED_KEYS`, its passphrase file, its own `rf` and `rfn` and its
  running tailscaled, and a failing test's traceback printed the node's key passphrase.
  The node's `RF_*` settings are removed before each test, also those a tool run in-process
  by an earlier test left behind, and its own commands are hidden from the tests' PATH.
  `test_doctor_names_the_lock_by_its_full_path` no longer fails on a Python whose other
  packages differ from the lock.
- **`rf-kit` read a folder download before it was complete** (`tools/rf-kit.ps1`). A Google
  Drive download saved as a folder (Safari unzips it) keeps the files' own older times, so
  a half-filled folder looked finished and the Drive copy was reported missing files. It
  now waits until the folder itself has not changed for 5 seconds.
- **`python -m pytest -q` runs only the repository's tests** (`pytest.ini` `testpaths = tests`).
  From the root of a checkout that also held another project's folder (on a node, a
  vendored `third_party/` tree), pytest collected that project's tests too and stopped on
  their import errors before running any of RightsFrames'.
- **A non-ASCII API key gave a 500, not a 401** (`core/app.py`). `hmac.compare_digest`
  refuses `str` with non-ASCII characters, and an `X-API-Key` header can carry any
  Latin-1 byte; keys are now compared as bytes.
- **A garbled HTTP answer from a time-stamp service no longer aborts the time-stamp step**
  (`tools/rf_timestamp_anchor.py`): `http.client` reports a status line that is not HTTP
  with `HTTPException`, which is not an `OSError`, so it escaped, and the other services
  were never asked.
- **A damaged credential row can no longer make each request spin** (`core/rf_auth.py`): a
  stored PBKDF2 hash naming more than 10,000,000 iterations, or malformed, never matches
  instead of being computed.
- **The `Bearer` scheme name is case-insensitive** (RFC 9110 section 11.1) on every
  endpoint: `Authorization: bearer ...` was refused.
- **A flood of failed logins from new addresses reset every client's throttle**
  (`core/rf_api_v1.py`): past 10,000 tracked clients the whole table was cleared. Expired
  records and then the longest-quiet clients are dropped instead, a client that keeps
  trying while refused stays tracked, and global IPv6 clients are counted per /64, since
  one host can use any address in its /64 (private, unique-local and link-local addresses,
  Tailscale's among them, are still counted one by one).
- `rf tailscale` no longer says plain `tailscale status` looks in `/var/run`: it names the
  path that call tried (on Termux, a relative `tailscaled.sock`) and explains that a wrapper
  or alias adding `--socket` helps only where it comes first in PATH. A `tailscale` that is
  such a wrapper (it refuses a second `--socket`) is called without one, in the report and
  in `rf tailscale renew`. `rf doctor` names the lock in its pip fix by full path, so the fix
  works from any folder, and says that installing the lock changes those packages for every
  app sharing the Python.
- `verifier/rf_timestamp.py`: a time-stamp response whose PKIStatus is not one of RFC 3161's
  is rejected as "an unknown PKIStatus". A status of more than 4300 digits raised Python's
  ValueError instead of `TimestampError` (found by the coverage-guided fuzzer).
- **The buyer report's check names no longer wrap one letter per line on a phone.**
- **Bash scripts started with `sh` run with bash.** On Termux, `sh` is dash. A script
  started with it stopped at its first bash construct with a cryptic error (`Bad
  substitution`, `Illegal option -o pipefail`, `redirection unexpected`), and
  `tools/rf-lynis-production-hardening.sh` first created its report folders. All 15
  bash scripts now start with the same POSIX guard. Started by sh, zsh, busybox, mksh,
  ksh, yash or posh, a script runs itself again with bash, with the same arguments.
  When that is not possible (the script was piped to the shell, there is no bash, or
  the `bash` found is not bash), it prints `this script needs bash: run it with bash`
  and exits 1 before anything else runs. `tests/test_bash_guard.py` checks that every
  bash script starts with the guard, and runs each script under every other shell
  installed. rf-daily 1.3.2, rf-attest 1.2.3, rf-sync 1.1.1 and rf-pinnacle 1.0.1.

## v0.6.0

### Added
- **Witness cosignatures against split views** (`docs/WITNESSING.md`). Pins show that the
  history a party saw only grew; witnesses show that every party relying on them saw the
  same history, without anyone comparing pins. RightsFrames uses the open C2SP formats
  and protocol (signed-note, tlog-checkpoint, tlog-cosignature `cosignature/v1`,
  tlog-witness), so any C2SP witness, including the public witness network, can witness
  a node.
  - The node's anchor log is the witnessed log: leaf *i* is the hash of anchor *i*, and
    the origin is derived from anchor 1, so a node has exactly one origin.
  - `tools/rf_checkpoint.py` (`core/rf_checkpoint.py`): `init` makes a separate,
    sealed checkpoint key (or uses one held in a device), `request` prints the
    participation request for the public witness network, `add-witness` and `quorum`
    configure the witnesses, `submit` signs a checkpoint over a verified anchor log,
    sends it with consistency proofs, checks every cosignature and publishes it,
    `show` reports the state.
  - `verifier/rf_witness.py` (MIT): a complete reference witness, and the checkpoint
    verifier. It cosigns only extensions of what it cosigned before, keeps every
    inconsistent request as evidence, and refuses to serve a log whose stored state
    fails its own cosignature.
  - Evidence bundle schema `rf.evidence.v3` adds the newest witnessed checkpoint and
    the checkpoint public key. `verifier/rf_verify.py` checks it with `--witness VKEY`
    (repeatable), `--witness-quorum N`, `--witness-max-age HOURS`,
    `--require-witnessed-head`, or a checkpoint fetched elsewhere with
    `--checkpoint FILE`, and reports the new trust level `witnessed` (exit 0).
    `tools/rf_export_evidence.py --no-checkpoint` writes v2 for older verifiers. A node
    without the ML-DSA-65 key leaves the checkpoint out and says so; its checkpoint is
    checked with `--checkpoint FILE`.
  - `termux/rf-daily.sh` 1.3.0 submits each new anchor to the witnesses and publishes
    the cosigned checkpoint with the anchor hashes it adds
    (`checkpoints/SSSSSSSS.checkpoint` and `.leaves` on `rf-node-pins`), both or
    neither. A day the quorum is not met is still anchored and published; the run
    exits 4 and the next run asks again.
  - Checked against test vectors written with the Go reference implementations
    (`tests/data/c2sp/`), and by a new coverage-guided fuzz target, `witness`, that
    attacks the reference witness and the checkpoint verifier.
- **Buyer check 1.3.0** (`tools/rf_buyer_check.py`, `tools/rf-buyer-check.ps1`):
  - `witnesses` check: every published checkpoint has the RFC 6962 root of the anchor
    hashes its `.leaves` files list, every pin agrees with them, and with `--witness`
    (PowerShell `-Witness`) the newest is cosigned by the witnesses you trust.
  - `fresh` check, with `--max-age-hours H` (PowerShell `-MaxAgeHours`): fails when the
    newest signed anchor, or the newest anchor an authority time-stamped, is more than
    H hours old. A node clock set ahead cannot hide a stale record, because the
    authorities sign their own times. The report always gives both times.
- **Daily record check** (`.github/workflows/record-check.yml`): every day GitHub's
  machines, not the node, run the buyer check on `rf-node-pins` with `--since` the
  commit the last successful run verified, a 30-hour age limit and the witnesses named
  in the repository variable `RF_WITNESS_KEYS`. It also fails when GitHub stops
  refusing deletion of the branch or force-pushes to it. GitHub emails the owner about
  a failed run, and each run's report is kept for 90 days. A buyer can run the same
  check from a fork of their own (`RF_RECORD_REPOSITORY`). The steps are in
  `.github/scripts/record-check.sh`, tested against a stand-in for GitHub's API.
- **Keys in devices through rotation** (`docs/EXTERNAL-SIGNERS.md`): `rf_rotate_keys.py
  prepare --device ROLE` and `rotate --new-device ROLE` commit to and install keys held
  in an HSM, KMS or other device. The device first proves it holds the key by signing a
  fresh challenge under the context `rf.key-possession.v1`. The signer command is told
  the key id, so one command serves the current and the next key.
- **PKCS#11 signer** (`tools/rf_pkcs11_signer.py`, PyKCS11 from the hash-locked
  `tools/requirements-pkcs11.txt`): generates Ed25519 keys inside a token, never
  extractable, and signs with the one whose public key matches the requested key id. A
  new CI job, `PKCS#11 signer on SoftHSM2`, moves a ledger's Ed25519 key into a real
  PKCS#11 token by a signed rotation, signs anchors there, and has the independent
  verifier accept them.
- `docs/CONTINUITY.md`: what keeps working if the maintainer is unavailable, what a
  buyer should do in advance, and what the maintainer keeps ready.

### Changed
- `docs/INDEPENDENT-REVIEW-SCOPE.md` covers key rotation, external signers, witnessing
  and the published-record check (claims 14 to 18), in two phases, with the steps to
  start an engagement.
- The `PKCS#11 signer on SoftHSM2` CI job is a required check for every change to main
  (17 required checks), so a change that breaks signing in a real token cannot merge.
- `tools/rf_seal_keys.py` also seals the checkpoint key. `tools/rf_rotate_keys.py`
  checks the anchor log with public keys only (`verify_anchor_log`) after a rotation,
  so the check also passes on a node whose keys are held in devices.

### Fixed
- **`rf-attest` 1.2.2** no longer reports a private key where only its PEM header
  appears. A shell history line that searched for the header (`grep -l -- '-----BEGIN
  PRIVATE KEY-----'`) was reported as an exposed private key. A private key now counts
  only when key material follows its header on the same line or the next, and still
  only line numbers are reported.
- **Witness setup in any order** (`core/rf_checkpoint.py`, `termux/rf-daily.sh` 1.3.1):
  - Until the quorum is first met, a witness that answers that it does not know the
    log, and never cosigned it, means the log is waiting to be listed. `submit`
    reports `waiting: yes`, and `rf-daily` warns instead of exiting 4 and posting a
    notification. A witness that cosigned before and no longer knows the log, any
    other refusal, an unreachable witness, and any shortfall after the quorum was
    first met still exit 4.
  - `init` refuses to write a plaintext checkpoint key on a node whose anchor keys are
    sealed or held in a device. When the key is missing, the error names the whole
    command, with the data directory and `RF_KEY_PASSPHRASE_FILE`.
  - `add-witness` refuses to run before `init`, and `quorum` refuses to run before a
    witness is added. Removing the last witness deletes `witnesses.conf`, which turns
    witnessing off instead of leaving a file that fails every daily run. `show` lists
    a quorum only when there are witnesses.

## v0.5.0

### Changed
- **License.** From v0.5.0, RightsFrames is offered under two licenses, file by file as
  recorded in `REUSE.toml` and explained in `LICENSING.md`:
  - MIT, as before, for everything a buyer or auditor needs to check RightsFrames
    without asking permission: the independent verifiers in `verifier/`, the buyer
    check, the release verifier, the evidence bundle specification, and their tests
    and fuzz targets.
  - The Functional Source License 1.1 with an Apache 2.0 future license
    (FSL-1.1-ALv2) for everything else. Use, evaluation, pilots, internal use and
    auditing are permitted; offering it to others as a competing commercial product or
    service needs a commercial license. Each version becomes Apache 2.0 two years
    after its release.
  - v0.4.0 and every earlier release stay MIT.
  - `tests/test_licensing.py` fails if a tracked file is not covered, or if its SPDX
    header disagrees with `REUSE.toml`.

### Added
- Intellectual-property record (`docs/IP-OWNERSHIP.md`): who contributed, on what basis
  the owner holds the rights, and what that means for a buyer or licensee. The owner's
  signed declaration of sole authorship (`legal/OWNERSHIP-DECLARATION.md`) is recorded
  there by the SHA-256 of the signed copy.
- Contributor rights register (`.github/contributor-rights.json`) and a required CI
  check, `Contributor rights register` (`tools/rf_contributor_rights.py`). It refuses a
  pull request with a commit authored or committed by an account outside the register,
  or a Co-authored-by trailer naming anyone outside it. The register and the checker
  are read from the base branch, so a pull request cannot register its own author.
  `CONTRIBUTING.md` adds contributor terms for anyone who is not the owner.
- Signed key rotation with pre-committed next keys (`rf.anchor.v5`). A v5 anchor commits
  to the NEXT key pair (`next_key_digest`), fixed for the key period by its first v5
  anchor. A rotation anchor carries the previous and the new public keys and is signed
  by the new keys. A planned rotation is also signed by the previous keys. A recovery
  rotation, used when the current keys are lost or stolen, is valid only to the keys
  committed in advance, so a thief holding the current keys cannot rotate the ledger to
  keys of their own. Format: `docs/EVIDENCE-BUNDLE-SPEC.md`.
  - Node (`core/rf_core.py`, `core/rf_rotation.py`):
    - `tools/rf_rotate_keys.py prepare` writes the next key pair to a kit directory
      meant to live off the node, sealed under `RF_KEY_PASSPHRASE` when set. Every
      anchor from then on commits to it.
    - `rotate` appends the rotation anchor, commits to a new kit, then installs the
      keys. An interrupted rotation is finished by running the same command again.
      `--recovery` rotates without the current keys.
    - `status` shows the keys in force, the commitment and past rotations.
    - Local verification walks the key periods with the same rules as the verifier.
    - The node refuses to anchor with keys that are not the newest period's.
  - Independent verifier, which refuses:
    - a rotation to keys that were not committed;
    - a rotation that misstates or hides the commitment;
    - a change of commitment within a period;
    - a v5 to v4 downgrade;
    - reuse of a retired key;
    - a rotation that does not start from the keys in force;
    - an anchor that commits to its own keys.
  - Bundles carry the current keys. A key pin may name the key of any period, with a
    warning to move a pin of a retired key and a warning for uncommitted rotations.
  - Consistency proofs list the rotations between their two anchors (`rotations`).
    Receipts carry the keys of their anchor's period. Daily proofs (`rf_pin_proofs.py`)
    accept v5 anchors.
  - `tools/rf_buyer_check.py` 1.2.0 compares each pin with its own anchor's key, reports
    rotations, and gives the newest key as the record's key.
  - The demo adds three checks (17 in all): an honest committed rotation verifies
    against a pin of the first key, and a thief with the stolen keys who rotates to
    keys of their own is rejected, both as a planned and as a recovery rotation.
  - Fuzzing covers a rotated ledger. It found a crash on a hostile key id in a v5
    anchor, now fixed with a regression test.

- External signers (`core/rf_signer.py`, `docs/EXTERNAL-SIGNERS.md`): either private
  key, or both, can stay in an HSM, KMS or other device. The node holds only the public
  key and runs `RF_ED25519_SIGNER_COMMAND` or `RF_MLDSA65_SIGNER_COMMAND` once per
  signature, with a small JSON protocol.
  - ML-DSA-65 requests include the FIPS 204 external mu, for devices that sign a
    precomputed mu. Tests check it against `cryptography`'s `sign_mu` and `verify_mu`.
  - The node verifies every returned signature before writing it. A wrong, malformed
    or missing signature leaves the anchor log untouched.
  - The node refuses a device key that is not the ledger's key, or a key file present
    next to a signer command.
  - Not yet tested against a real device. Rotation refuses to run while a signer is
    configured.

### Fixed
- `tools/rf_buyer_check.py` 1.2.0: the history line gave the first and last commit dates
  in the committer's own time zone, while every other date in the report is UTC. A
  phone at UTC-5 publishing in the evening showed "2026-12-03 to 2026-12-03" next to
  anchor and time-stamp days ending 2026-12-04. Commit dates are now reported in UTC.

## v0.4.0

### Removed
- Root-level one-off maintenance scripts that were not part of the product:
  `rf_historical_51_88_gitworktree.py`, `rf_historical_51_88_pinnacle.py`,
  `verify_51_88.py`, `verify_51_88_no_venv.py`, `rf_verify_all_commits_continue.sh`
  and `rf-lynis-assurance.sh`. They remain in git history.

### Added
- README: commercial pilot offer (30 days, USD 2,500) and how to start one.
- `rf.anchor.v4`: every hybrid (Ed25519 + ML-DSA-65) anchor now also signs an RFC 9162
  Merkle root over the entries it covers (`core/rf_merkle.py`), with its own ML-DSA
  context string. The core and the independent verifier recompute every root; after a
  v4 anchor, any v3 or v2 anchor is rejected as a downgrade. Existing v3 ledgers keep
  verifying and continue with v4.
- Single-entry inclusion receipts (`rf.receipt.v1`): prove one entry against a signed
  Merkle root in O(log n) hashes without disclosing any other entry. New
  `core/rf_receipt.py`, `tools/rf_export_receipt.py`, `rf_verify.py --receipt`, and
  `GET /v1/entries/{id}/receipt`. The exporter refuses to emit a receipt whose root or
  key identities do not match the anchor.
- Signing keys sealed at rest (`rf.sealed-key.v1`, `core/rf_keyseal.py`): Argon2id
  (RFC 9106, 64 MiB) or scrypt, AES-256-GCM, key role and KDF parameters bound as
  authenticated data, hostile parameters rejected before key derivation. Configured with
  `RF_KEY_PASSPHRASE_FILE` (owner-only file) or `RF_KEY_PASSPHRASE`;
  `RF_REQUIRE_SEALED_KEYS=1` refuses plaintext keys. `tools/rf_seal_keys.py` seals or
  re-keys both keys as one all-or-nothing step under the anchor lock, keeping key ids,
  anchors and pins valid. Opened keys are cached per process, so `/health` cannot be
  used to force repeated memory-hard key derivations.
- Demo: four receipt checks (14 expectations with ML-DSA-65).
- Fuzzing: four Atheris (libFuzzer) targets in `fuzz/`, run by the new `fuzz.yml` for two
  minutes each on every change and fifteen each week, with Atheris installed from a
  hash-locked file. Three mutate genuine bundles, receipts and consistency proofs as
  parsed JSON (and as raw bytes) and fail if the verifier raises anything but
  `VerificationError` or accepts content that differs from the genuine ledger; the
  fourth checks the core's and the verifier's RFC 9162 code against each other.
- Append-only consistency proofs (`rf.consistency.v1`): prove that the ledger signed by a
  later `rf.anchor.v4` anchor is the ledger signed by an earlier one with entries
  appended, using an RFC 9162 consistency path between the two signed Merkle roots and
  disclosing no entry. A holder of a pin for the earlier anchor can check everything
  written since and move the pin forward (`next_pin`). New `core/rf_consistency.py`,
  `tools/rf_export_consistency.py`, `rf_verify.py --consistency`, and
  `GET /v1/anchors/{seq}/consistency`. `core/rf_merkle.py` gains `consistency_path`,
  `roots_from_consistency_path` and `verify_consistency`; the verifier carries its own
  implementation. The exporter refuses to emit a proof whose roots, path or key
  identities do not match the anchors. Anchor signing and verification are unchanged.

- `tools/rf_repair_anchor_log.py` / `rf_core.repair_anchor_log()`: recover from an
  interrupted anchor append. The trailing fragment is kept as `anchors.torn.<UTC>.bin`
  (0600), the log is truncated to its last complete anchor (or terminated, if only the
  newline was lost), and the repair is recorded in the ledger with the fragment's
  SHA-256.
- `docs/INDEPENDENT-REVIEW-SCOPE.md`: statement of work for a narrowly scoped
  independent review of the ledger and verifier, with 12 falsifiable claims.
- `termux/rf-sync.sh`: safe pull and sync for the Termux node. Fast-forward only, origin
  pinned to this repository, local edits preserved or the checkout rolled back exactly,
  fetch retries with backoff, wake lock and low-battery guard, single-run lock; after an
  update it reinstalls changed hash-locked dependencies, byte-compiles, checks the anchor
  log and verifies the ledger, and restarts named runit services. Covered by
  `tests/test_rf_sync.py` against real git repositories.
- `termux/rf-attest.sh`: read-only security attestation of the Termux node. Fourteen
  checks: checkout origin, edits and drift; ledger chain and anchors, verification
  against the off-device pins file and the age of the newest pin; signing keys sealed
  and required sealed, owner-only permissions, passphrase file outside the data
  directory, data directory off Android shared storage; plaintext credentials in shell
  start-up and history files, Termux:Boot and runit scripts and `.env` files (reported
  by file, line and kind only, never by value) and credential variables exported in the
  shell; Termux package freshness and key-only sshd. Saves an owner-only JSON report;
  `--record` appends its SHA-256 and per-check statuses to the ledger as a
  `node.attestation` entry, and only when the ledger verifies. Covered by
  `tests/test_rf_attest.py` against a real ledger, pinned and sealed with the project's
  own tools.
- `termux/rf-daily.sh`: daily job for the Termux node. Records an attestation,
  signs and pins an anchor that covers it, and publishes the pins file to the
  `rf-node-pins` branch as a fast-forward commit, never forced. Refuses to sign anything
  when the local pins file does not extend the published copy byte for byte or the ledger
  fails verification against the pins. Restores a missing pins file from GitHub, keeps an
  unpushed pin for the next run, and notifies through Termux:API on any non-zero exit.
  `--install` schedules it with cron and saves the previous crontab first; it replaces
  only its own line, so other jobs are kept, including another tool's job tagged
  `# rf-daily`. `status` shows the last run.
  Covered by `tests/test_rf_daily.py` against a real sealed ledger and a local stand-in
  for GitHub.
- `termux/rf-daily.sh` 1.1.0 also publishes, each day, the `rf.consistency.v1` proof
  from the previous pin to the new one: `proofs/AAAAAAAA-BBBBBBBB.json` on
  `rf-node-pins`, next to the pins file and a README. Each proof is exported by the new
  `tools/rf_pin_proofs.py` and checked by the independent verifier, pinned to both
  anchors, before it is published. A published proof is never exported again or
  replaced. A failed proof is held back, reported (exit 4) and retried by the next run.
- `tools/rf_buyer_check.py`: one-command check of the node's published record for anyone
  evaluating it. It checks that `rf-node-pins` was only ever appended to: one root, no
  merges, pins grown byte for byte, no proof changed or removed. With `--since`, the tip
  from an earlier check must still be in the history. It verifies every proof pinned to
  both anchors and checks that the pins agree with the signed anchors on key, ledger
  size and time. It reports the unbroken run and the days covered, reads GitHub's
  public branch rules, and runs the tamper demo. It writes HTML and JSON reports with
  the caveats stated, and never writes a credential from the remote URL into them.
  `tools/rf-buyer-check.ps1` runs it on Windows (PowerShell 5.1 or 7): it finds Python
  3.10+ and installs `tools/requirements-buyer-check.txt` (cryptography only, hashes
  copied from `core/requirements.txt`) into a private environment, then opens the report.
  Covered by `tests/test_rf_buyer_check.py`, which also runs on Windows: every way of
  rewriting, removing or forging published evidence fails the check, and a rewrite that
  is consistent on its own is caught by `--since`.
- Independent time: RFC 3161 time-stamps of every daily anchor.
  - `verifier/rf_timestamp.py`: an independent time-stamp token verifier that imports
    only `cryptography`. Strict DER (definite minimal lengths, size and depth limits,
    nothing trailing), exactly one signer, signed content type and message digest, ESS
    SigningCertificateV2 (v1, SHA-1 by definition, is checked for form only; the verifier
    computes no SHA-1), RSA >= 2048 / ECDSA P-256..P-521 / Ed25519 with SHA-2,
    a signer certificate whose extended key usage is exactly id-kp-timeStamping and
    critical (RFC 3161 section 2.3), and a chain to a pinned root built and checked by
    the verifier itself (signatures, CA basic constraints and path length, key usage,
    validity at the token's own time, no unhandled critical extension). A certificate
    with a pinned root's subject and key is that root, so cross-signed copies work.
    `verifier/tsa-roots.pem` pins four roots (DigiCert, Sectigo via USERTrust,
    GlobalSign, SSL.com), each with its SHA-256 fingerprint.
  - `tools/rf_timestamp_anchor.py`: asks each configured authority to time-stamp a pin's
    anchor hash (random nonce, certReq), keeps a token only after verifying it, never
    overwrites, and fills older gaps newest first. Only the anchor hash is sent.
  - `termux/rf-daily.sh` 1.2.0 time-stamps each new anchor with DigiCert and Sectigo
    (`RF_TSA_URLS`, `RF_TSA_ROOTS`) and publishes the tokens as
    `timestamps/<seq>-<host>.tst` on `rf-node-pins`, never changing a published one. No
    token for the new anchor is reported as needing attention; one service failing is a
    warning; later runs fill the gap.
  - `tools/rf_buyer_check.py` 1.1.0 verifies every token over its pin's anchor hash
    (`--tsa-roots`), treats a changed or removed token like a rewritten proof, and
    reports the days the authorities vouch for next to the days the node's clock
    claims. A record built in one sitting and backdated, by anyone holding the node's
    keys, verifies as append-only but shows "independently time-stamped on 1 day" and
    a warning that no anchor time is confirmed. `tools/rf-buyer-check.ps1 -TsaRoots`.
  - Tests: `tests/test_rf_timestamp.py` (real DigiCert, Sectigo, GlobalSign and SSL.com
    tokens, verified offline for good and cross-checked with `openssl ts -verify`; a
    FreeTSA token that must not verify; every RFC 3161 rule broken one at a time by a
    stand-in authority in `tests/tsa_stub.py`; strict-DER cases; every check removed one
    at a time is caught by some test), plus rf-daily and buyer-check runs against local
    stand-in authorities, including outages, impostors and a backdated record.
  - `fuzz/fuzz_timestamp.py`: a DER-structure-aware fuzz target (graft, delete,
    duplicate, retag subtrees of real tokens). It fails on any exception other than
    `TimestampError` and on any accepted token whose signed content differs from a
    genuine one. Added to `fuzz.yml`. Before release it found a SignerInfo with a missing
    field that raised `IndexError` instead of `TimestampError` (never accepted); the
    field count is now checked, with a regression test.
- `docs/INDEPENDENT-REVIEW-SCOPE.md`: claim 13 (time-stamp verification) and the
  time-stamp verifier in scope.

### Security
- Anchor signatures were accepted in more than one base64 spelling. `b64decode(validate=True)`
  ignores the unused padding bits of the last character, so an Ed25519 signature (always
  ending `==`) could be rewritten into different text with the same bytes, and the anchor
  still verified. Nothing signed could change; the anchor's bytes could. The independent
  verifier, `rf_core`'s ledger verification and agent-gate tokens now accept only the
  canonical encoding. Found by `fuzz/fuzz_receipt.py` and `fuzz/fuzz_consistency.py`;
  regression tests in `tests/test_verifier_hostile_input.py` and
  `tests/test_rf_agent_gate.py` fail on the old code.
- The independent verifier raised exceptions other than `VerificationError` for five
  kinds of malformed input: a number that overflows to infinity (`1e999`) in an entry
  payload or an anchor; a lone surrogate (`"\ud800"`) in `entry_type` or in an anchor's
  `pq_key_id`; a bundle manifest whose `schema` is a list or object; a corrupt
  LZMA-compressed bundle member; and a ZIP member name flagged UTF-8 that is not. No
  such input was accepted, and the command line already reported each as a failure
  (exit 1, "internal verifier error"), but callers of `verify_bundle`, `verify_receipt`
  and `verify_consistency` did not get the documented error. All are now rejected with
  `VerificationError`: non-finite numbers at the JSON parser, the rest where they are
  used, and any error from reading the archive as "cannot read bundle". Found by the
  new fuzz targets; `tests/test_verifier_hostile_input.py` covers each.
- A request sent with chunked transfer encoding carries no `Content-Length`, so it
  passed the request-size check and its whole body was buffered and parsed before any
  size or authentication check ran: one unauthenticated 200 MiB request raised the
  server's memory from 67 MiB to 864 MiB. The body is now counted as it arrives
  (`BodyLimitMiddleware` in `core/app.py`) and refused with 413 as soon as it passes
  `MAX_REQUEST_BYTES`, on every route, before authentication; the same request now
  peaks at 61 MiB.
- `/health` is unauthenticated and verifies the whole ledger and every anchor signature
  on each call, so its cost grew with the ledger and any client could repeat it. One
  verification is now shared by all callers for `RF_HEALTH_CACHE_SECONDS` (default 5,
  0 to 300, 0 disables sharing) and concurrent callers wait for the one in flight. A
  tampered ledger is reported as degraded at the next verification.

### Changed
- `.github/CODEOWNERS`: every path now lists all three owners, so that "Require review
  from Code Owners" can be enabled in the `main` ruleset without leaving paths that
  their only owner could never get approved.
- Every ledger connection now sets `PRAGMA synchronous=FULL` itself. The setting is
  per connection, so the value `init_db()` set on its own connection never applied to
  the connections that write; durability depended on the SQLite build's default.
- Tests use `httpx2` (the client `starlette.testclient` now expects) instead of the
  deprecated `httpx`; `core/requirements-test.txt` is regenerated. Runtime dependencies
  are unchanged.

### Fixed
- `POST /anchor` answered a refused anchor with the detail `bad entry`; it now says
  `anchor not created`.
- Three tests left SQLite connections open (`ResourceWarning: unclosed database`).
- `create_anchor` verified the chain and then read the ledger head in a separate read,
  so an entry inserted in between could be signed into an anchor without having been
  verified. Verification, head and Merkle leaves now come from one snapshot.
- A torn final line in `anchors.jsonl` (crash or power loss mid-append) made anchoring
  and verification fail with an opaque JSON error, and nothing prevented the next
  append from being glued onto the fragment. It is now detected before any parse or
  append and reported with the repair command.
- Credential changes and idempotent writes committed to `principals.db` and
  `ledger.db` in separate transactions, so a crash between them could leave an audit
  entry without its change, or append a second entry on an idempotent retry. The auth
  tables now live in `ledger.db` and each change commits with its audit entries in one
  transaction. An existing `principals.db` is migrated once, atomically, with an
  `auth.store.migrated` ledger entry, and renamed to `principals.db.migrated`.
- `core/merkle.py` and `core/evidence/merkle.py` paired an odd trailing node with a copy
  of itself, so `[a, b, c]` and `[a, b, c, c]` had the same root (CVE-2012-2459 class).
  Odd nodes are now carried up unchanged (the RFC 9162 tree shape) and proofs check
  their exact length.
- `create_anchor` signed whatever passed the hash-chain check, even when it contradicted
  its own newest anchor. Three cases, each of which left an anchor log that could never
  verify again: a ledger truncated below that anchor (it appended an anchor with a lower
  `ledger_count`), a ledger rewritten with a recomputed hash chain (it put a valid
  signature on the rewritten history), and a system clock behind that anchor (it appended
  an anchor the independent verifier rejects as `anchor time regressed`, while the core
  reported the ledger healthy). It now refuses all three and appends nothing; anchoring
  resumes once the ledger or the clock is put right.
- The core's `verify_anchors` did not check that `created_at` never decreases, so a
  ledger the independent verifier rejects was reported `ok` by `/health`. It now applies
  the same rule with the same message.
- Format patterns ended in `$`, which also matches before a trailing newline. A receipt
  whose inclusion-path elements each had a newline appended still verified as
  `anchor_pinned`, and `ts`, `created_at`, anchor pins, principal ids and idempotency
  keys were accepted with one. The verifier, `core/rf_merkle.py`, `core/rf_auth.py`,
  `core/rf_api_v1.py` and `tools/rf_pin_anchor.py` now require an exact match.
- Code scanning (CodeQL security-and-quality + security-extended) reports no results on
  `main`; it previously reported 12:
  - `py/clear-text-logging-sensitive-data` (high) in `tools/rf_apex_enterprise_suite.py`:
    the reported values were only the paths of files matching credential patterns; the
    scanner and its output are now named for what they hold, and only paths are printed.
  - `py/empty-except` (4): intentional best-effort fallbacks now say why.
  - `py/unused-global-variable` (6): the control-plane CLI default constants were stale
    (`policy.json` instead of `enterprise/policy.json`) and are now the real argparse
    defaults; a discarded `git status` result in the provenance verifier is now recorded
    as `local.worktree_clean`; dead fallback assignments removed.
- `termux/rf-sync.sh` (1.0.1) released the Termux wake lock when it finished. Termux has
  one wake lock and does not count holders, so every sync also released the lock
  `termux/rf-pinnacle.sh` holds for the stack, leaving the node open to being frozen by
  Doze. The lock is now left held; `RF_SYNC_RELEASE_WAKE_LOCK=1` restores the release
  for a phone that does not run the stack.
- `tests/test_rf_sync.py` never ran on the node it tests: Python 3.13 and later report
  Termux as `android`, and the tests were skipped unless the platform was `linux`. They
  now run on both, and use stand-ins for the Termux battery and wake-lock commands so a
  test run on a live node cannot touch the real ones.

## v0.3.0

### Added
- Release SBOM: every release publishes `RightsFrames-Termux-<tag>.cdx.json`, a
  CycloneDX 1.6 SBOM of the hash-locked runtime dependencies. It is generated twice
  and must be byte-identical, checked to list exactly the locked packages, versions
  and SHA-256 hashes, attested to the release artifact (predicate type
  `https://cyclonedx.org/bom`), recorded in `release-manifest.json`, and verified
  before publication, hourly by `continuous-release-integrity.yml`, and by
  `tools/verify_release_external.sh`. New tool: `tools/rf_release_sbom.py`.
- Container verification (`container.yml`): builds and starts the API with
  `docker compose` exactly as documented, proves it is healthy, non-root, read-only,
  capability-free and `no-new-privileges`, that writes require the API key, that
  the ledger survives a restart and that pip is absent; then scans the image with
  Trivy (fixed CRITICAL/HIGH vulnerabilities fail the build).
- Python 3.13 and 3.14 on Linux and Python 3.12 on macOS in CI, in addition to
  3.12 on Linux and Windows.
- Lint gate (`ruff`, correctness rules only) with a hash-locked ruff.
- Dependency audit: `pip-audit` (hash-locked) checks every requirements lock in the
  repository, runtime, tests and CI tools, on every change and weekly. OWASP
  Dependency-Check keeps scanning the product's runtime and test dependencies; the CI
  tool locks are left out of its scan copy (its pip analyzer cannot read their hashed
  multi-line format) and recorded in its evidence as audited by pip-audit.
- OpenSSF Scorecard workflow with a published badge.
- `CODEOWNERS`, pull request template and issue forms; `SECURITY.md` now states
  supported versions, response timelines and coordinated disclosure.

### Changed
- Supply-chain policy (`tools/verify_supply_chain_policy.py`) now enforces, for every
  workflow: actions pinned to full commit SHAs (local reusable workflows and docker
  digests allowed), `pip install` only with `--require-hashes`, top-level
  `permissions`, `timeout-minutes` on every job, plus the release SBOM controls. It
  takes `--root` and is covered by tests.
- Semgrep is installed from a hash-locked file; CodeQL uses the toolchain bundled
  with the pinned action instead of "latest"; every checkout drops its credentials.
- Docker image: Debian security updates are applied on top of the pinned base at
  build time (the first image scan found fixed HIGH vulnerabilities in apt and pcre2
  in the pinned base), and pip is removed after installing the locked runtime set;
  `docker-compose.yml` runs the service read-only, with all capabilities dropped and
  `no-new-privileges`.
- Dependabot: valid conventional commit prefixes, reviewers from `CODEOWNERS`, and
  weekly grouped updates for the CI tool locks.

### Fixed
- `python -m enterprise.control_plane.cli evaluate` reported `immutable_actions: false`
  for this repository because it rejected the local reusable workflow reference
  `./.github/workflows/slsa-build-l3.yml`. Local references and docker digests are now
  recognised as immutable; CI now runs `evaluate`, so a regression fails the build.
- Removed an unreachable expression in the control-plane `readiness` command that
  referenced an undefined name, and unused imports across the tools and tests.
- The Semgrep CLI lock carried mcp 1.29.0 (four advisories, fixed in 1.30.0) and
  opentelemetry-api 1.37.0 (CVE-2026-114603, fixed in 1.45.1), pinned by every Semgrep
  release. The lock now overrides them to fixed versions and is installed with
  `--no-deps`; the scan was re-verified with them.
- `verify_anchors` now compares each ledger entry with the anchor head it parsed
  instead of parsing the head, discarding it and reading it again.

## Earlier releases

v0.2.0, v0.1.3 and v0.1.2: see the
[GitHub Releases](https://github.com/cloydRightsFrames/RightsFrames-Termux/releases).
