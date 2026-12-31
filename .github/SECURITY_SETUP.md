# Security settings on GitHub

What cannot be read from the workflows themselves, for the maintainer and for whoever takes over.
The checks are described in the [README](../README.md#engineering-assurance). As GitHub's API
showed it on 29 December 2026:

## Rules

- **`main`** changes only through a pull request, squashed into one commit, with two approvals. The
  last push needs an approval by someone other than its author, a push takes earlier approvals
  back, every conversation has to be resolved, the branch has to be up to date, and 17 checks have
  to pass. Nobody can force-push or delete it.
- **`rf-node-pins`**, the branch of the live record, cannot be force-pushed or deleted. The buyer's
  check asks GitHub whether that still holds.
- **Releases are immutable:** no file of a published release, nor its tag, can be changed.

## Secrets

Settings, Secrets and variables, Actions:

| Secret | What it is for |
|---|---|
| `GITGUARDIAN_API_KEY` | GitGuardian's scan in the check "Secret Detection", which fails without it |
| `NVD_API_KEY` | The vulnerability database that the check "OWASP Dependency Check" loads on every run |
| `OSS_INDEX_TOKEN`, `OSS_INDEX_USERNAME` | Optional: Sonatype's data for the same check, whose report says when they are missing ([docs/owasp-ci-evidence.md](../docs/owasp-ci-evidence.md)) |

A release needs no secret. GitHub signs its attestations for the workflow that built it.

## Schedules

Apart from every pull request and every push to `main`, in UTC:

| When | What | Workflow |
|---|---|---|
| Hourly, of which GitHub starts one to five a day | The newest release is verified again | `continuous-release-integrity.yml` |
| Daily, after 20:41 | The live record is checked | `record-check.yml` |
| Sundays, 02:00 | Every code scanner and dependency scan | `codeql-advanced.yml` |
| Mondays, 04:47 | The test suite and the evidence of other systems, on a Mac | `macos.yml` |
| Mondays, 05:23 | The validation against other people's programs and between systems | `validation.yml` |
| Mondays, 05:41 | OpenSSF Scorecard | `scorecard.yml` |
| Wednesdays, 04:23 | Longer fuzzing | `fuzz.yml` |

GitHub often has no Mac to give, and would then count a run of `macos.yml` as failed. So the run
stops itself before that, which leaves it as "cancelled", and `mac-again.yml` asks for one again,
23 times at most. A test that fails on a Mac fails the run.

Dependabot proposes new versions on Mondays, once they are seven days old, in one request for each
group: the Python packages of the node and of the buyer's check, the tools of the checks, the
container images, the actions, rclone in the operator's image, the programs in `tests/outside/`.
For a package with a known flaw it opens a request at once.
