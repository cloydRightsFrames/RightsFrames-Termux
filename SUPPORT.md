# Support

One person runs RightsFrames. This page says what you can count on, and what you cannot.

## Where to ask

| What | Where |
|---|---|
| A way around a check, or a hole in the software | by e-mail, not in public: [SECURITY.md](SECURITY.md) |
| Something does not work as the papers say | [open an issue](https://github.com/cloydRightsFrames/RightsFrames-Termux/issues/new/choose) |
| A question, or something in the papers that is not clear | the same: what is unclear is a fault of the papers |
| A pilot, a consultation, a commercial license | charlieloydrightsframes2027@gmail.com |

Say which version you run (`python -c "from core.rf_version import VERSION; print(VERSION)"`), what you did, and what it
said. From a server, add the output of `python -m core.operate status` and the lines of the log around it: they
hold no entries and no secrets. Never send keys, passphrases, tokens, a backup or entries, not even in private.

Only reports of security holes have an answer promised by a day, in [SECURITY.md](SECURITY.md). For the rest there is no
hotline and nobody on call at night. If your company needs response times, put them into a contract, and think of the
one person behind it: [docs/CONTINUITY.md](docs/CONTINUITY.md) says what goes on without them.

## Which versions are supported

**The newest release, and no other.** Faults and security holes are repaired in a new release. There are no repairs for
older ones, so plan for an [upgrade](docs/OPERATIONS.md#upgrade) now and then: it takes minutes, and an old record comes along.

Version numbers are `0.minor.patch`. A patch only repairs. A new minor version may ask something of you; the
[changelog](CHANGELOG.md) then says so under "Upgrading".

## What stays as it is

| What | Promise | Held by |
|---|---|---|
| Evidence that was handed out | Every later verifier accepts it, with the same result: bundles since `rf.evidence.v1`, receipts, proofs, time-stamps. One exception so far: a bundle with a checkpoint that witnesses signed under the log's name from before 0.8.0 | bundles made by releases 0.1.3 to 0.8.0, in `tests/upgrades.py` |
| Data of a node | Every release opens the data of every older one since 0.1.3, and goes on with the same record | the real program of each release, in `tests/upgrades.py` |
| Backups | Every later release restores them | the same |
| API v1 | Things are added. Nothing is renamed, removed or given another meaning ([how](docs/API-V1.md#what-may-change)) | `docs/openapi.json`, compared with the code on every change |
| Settings | One that goes away is named in the changelog, and a node that still has it says so or goes on as before | |

**Not promised: the way back.** An older release may not read what a newer one has written. Before an upgrade there is a
backup, but once the newer release has published an anchor, going back would fork the record.

## Where it runs

| System | For what | Tried on every change |
|---|---|---|
| Linux on x86-64, with Docker Compose or Kubernetes | the node of a company | start, use, break-in, loss and new keys, with both |
| Linux on x86-64, Windows | the tools and the verifier | the whole test suite; on Windows without the phone's own commands |
| Android on ARM64, inside Termux | the node on a phone | the whole test suite, in Termux's own image; a real phone every day |
| macOS on Apple silicon | the tools and the verifier | the same as on Windows, when GitHub has a Mac |

Python 3.12 to 3.15; the verifier from 3.11 on. Other systems may work, and nobody has looked.
