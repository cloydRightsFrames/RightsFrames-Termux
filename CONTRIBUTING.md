# Contributing

Any change to core/rf_core.py touching hash-chain, anchor, or signature
logic must ship with a test proving it still catches tampering.

## Set up

Python 3.12, 3.13, 3.14 or 3.15. Every install is hash-locked:

    python -m venv .venv && . .venv/bin/activate
    python -m pip install --require-hashes -r core/requirements.txt -r core/requirements-test.txt

## Before opening a pull request

    python tests/run_all.py    # every test file, several at a time; or: python -m pytest -q tests/test_...
    python -m pip install --require-hashes -r .github/scripts/requirements-lint.txt -r .github/scripts/requirements-types.txt
    ruff check .
    mypy
    python3 tools/verify_supply_chain_policy.py

`tools/verify_supply_chain_policy.py` is the same gate CI runs. It fails if
a workflow uses an action that is not pinned to a full commit SHA, runs
`pip install` without `--require-hashes`, has a job without
`timeout-minutes`, lacks top-level `permissions`, uses
`pull_request_target`, or drops one of the release controls (reproducible
builds, SLSA provenance, release SBOM).

## Fuzzing

`fuzz/` holds seven Atheris (libFuzzer) targets. Three feed mutated evidence bundles,
receipts and consistency proofs to `verifier/rf_verify.py` and fail if it raises
anything other than `VerificationError`, or accepts a document whose signed content
differs from the genuine ledger the target builds (the fuzzer holds no signing key, so
that would be a forgery). `fuzz_merkle.py` checks `core/rf_merkle.py` against the
verifier's own Merkle code; the others cover time-stamps, revocation evidence and witnesses. CI runs each for two minutes on every change and fifteen each week
(`fuzz.yml`, Python 3.12 on Linux).

    python -m pip install --require-hashes -r core/requirements.txt -r .github/scripts/requirements-fuzz.txt
    python fuzz/fuzz_receipt.py -max_total_time=300    # also fuzz_consistency, fuzz_bundle, fuzz_merkle
    python fuzz/fuzz_receipt.py crash-<hash>           # replay a saved input

The ledger a target builds is deterministic (fixed test keys and clock), so a saved
input reproduces anywhere. When a target fails, fix the cause and add the input's
essence as a case in `tests/test_verifier_hostile_input.py`.

## Dependencies

Edit the `.in` file, then regenerate the lock with the exact command in the
header of the `.txt` file. They are universal locks (every platform's
wheels), so the same file installs on Linux, Windows, macOS and Termux:

    uv pip compile core/requirements.in --universal --generate-hashes \
      --python-version 3.12 -o core/requirements.txt
    uv pip compile core/requirements-test.in --constraint core/requirements.txt \
      --universal --generate-hashes --python-version 3.12 -o core/requirements-test.txt

The CI tool locks live in `.github/scripts/requirements-*.in` and are
regenerated the same way. Prefer versions published at least 7 days ago,
matching the Dependabot cooldown (`uv pip compile --exclude-newer <date>`).
The Semgrep lock is in `.github/semgrep/`: Semgrep pins packages that
have published advisories, so its lock overrides them (`overrides.txt`),
is installed with `--no-deps`, and is kept out of the Dependabot-managed
`.github/scripts` tree (Dependabot also reads subdirectories there), so an
automated regeneration cannot drop the overrides or fail on them.

Every lock file (runtime, tests and CI tools) is audited by the
"Dependency audit (pip-audit)" job on every change and weekly.

When `main` is merged into a branch and both changed a lock, regenerate it. Git joins
the two files line by line and can keep two versions of a package, which pip refuses.

## The website

`site/` holds the front page of rightsframes.online, the page for wrong addresses and the
sitemap. The website takes them from `main` by itself, so a merge is all it takes to change
them; give it half an hour. This says whether the live page is the one in your folder:

    python site/check.py

Only a change of the Worker that does this (`site/worker.mjs`, `site/wrangler.jsonc`) has to be
published, by someone with access to the Cloudflare account. `login` prints a link to approve
at Cloudflare, on any device:

    cd site
    npx wrangler@4.176.0 login --device
    npx wrangler@4.176.0 deploy
    npx wrangler@4.176.0 logout

## Workflows

- Pin every action to a full 40-character commit SHA and note the version in
  a comment.
- Give every job `timeout-minutes` and the narrowest `permissions` it needs;
  check out with `persist-credentials: false` unless the job must push.
- Keep the names of required checks unchanged; renaming a job blocks merges
  until the ruleset is updated.

## Review and merge

`main` requires two approvals, the last push approved by someone other than
its author, and every required check green and up to date. Merges are
squash-only.

`bash scripts/cut_release.sh vX.Y.Z` publishes a release: it waits for the checks
of `main`, pushes an annotated tag, waits until `provenance-gate.yml` has built,
attested and published it, and checks the result as a buyer does. Its text is
`docs/releases/vX.Y.Z.md`, and `CHANGELOG.md` needs a `## vX.Y.Z`.

## Commit messages

Conventional prefixes: `feat`, `fix`, `ci`, `build`, `chore`, `docs`,
`test`, `security`, with an optional scope, e.g. `ci(deps): ...`.

## Contributor terms

RightsFrames is offered under two licenses (MIT for the verifier side, FSL-1.1-ALv2
for the rest; see `LICENSING.md`) and under commercial licenses. That is only
possible while one owner holds the rights in all of it. So:

- Commits are accepted only from accounts in the contributor register,
  `.github/contributor-rights.json`. The `Contributor rights register` check refuses
  any other author, committer or `Co-authored-by` name. It reads the register from
  the base branch, so a pull request cannot add its own author.
- Someone who is not the owner first signs a contributor agreement with the owner
  (the form is [`legal/CONTRIBUTOR-AGREEMENT.md`](legal/CONTRIBUTOR-AGREEMENT.md)).
  In it they assign the copyright in their contributions to the owner, or grant the
  owner a perpetual, irrevocable, worldwide, royalty-free license to use, sublicense
  and relicense them, including under commercial terms. They also confirm that they
  have the right to do so, for example that no employer claims the work. Their
  account is then added to the register, with that basis, in a separate pull request
  reviewed by the owner.
- Commit with an e-mail address linked to your registered GitHub account: an
  unlinked address fails the check.
- Say when a change was written with an AI tool. Use a `Co-authored-by` trailer the
  register recognises, such as `Claude`.

`docs/IP-OWNERSHIP.md` records who has contributed and on what basis.
