# Third-party notices

Reviewed 2026-12-29 for release 0.8.0. All rights in the material below stay with its owners,
and none of them endorses RightsFrames. This is a record of a review by the project, not a
legal clearance. `tests/test_licensing.py` fails when a locked package is missing here or
declares another license than the one listed. RightsFrames' own licenses are in
[`LICENSING.md`](LICENSING.md).

## What a release contains

`RightsFrames-Termux-<tag>.tar.gz` holds the files of this repository and nothing else: no
package, program, font or image of others. These files in it come from others, or hold what
others published:

| Files | What they are | Source and terms |
|---|---|---|
| `verifier/tsa-roots.pem` | Public root certificates of the time-stamping authorities | Published by the certificate authorities named in the file, as in Mozilla's CA store |
| `tests/data/tsa/*.tst` | Time-stamp tokens | Answers of DigiCert, FreeTSA, GlobalSign, Sectigo and SSL.com to this project's requests |
| `tests/data/slh-dsa/vectors.json` | Part of NIST's test vectors for SLH-DSA | [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server); works of NIST are not subject to copyright in the United States |
| `LICENSES/*.txt`, `LICENSE` | License texts | The MIT License, and the Functional Source License by Functional Software, Inc. |

`tests/data/c2sp/vectors.json` was written by this project's own program with Go libraries of
others (named in the README there) and holds none of their code.

The container images are not published. Whoever builds them from `core/Dockerfile` gets Python
and Debian from the official `python` image, and the packages below from PyPI, from their
publishers and under their terms. The operator's image (`--target operator`) also has git
(GPL-2.0) and OpenSSH (BSD) from Debian, and rclone (MIT), which is compiled with the
official `golang` image from the sources that `deploy/rclone/go.sum` names by hash.
RightsFrames starts these three as programs of their own.

## Python packages the software and its tests install

Locked with their hashes in `core/requirements.txt` (runtime) and
`core/requirements-test.txt` (tests), which give the exact versions; each release's CycloneDX
SBOM lists the runtime ones. For every package the license text inside it was compared with
the license it declares. All of these are permissive: none is GPL, LGPL, AGPL or MPL.

| Package | Used by | License |
|---|---|---|
| [annotated-doc](https://pypi.org/project/annotated-doc/) | runtime | MIT |
| [annotated-types](https://pypi.org/project/annotated-types/) | runtime | MIT |
| [anyio](https://pypi.org/project/anyio/) | runtime, tests | MIT |
| [cffi](https://pypi.org/project/cffi/) | runtime | MIT-0 |
| [click](https://pypi.org/project/click/) | runtime | BSD-3-Clause |
| [colorama](https://pypi.org/project/colorama/) | tests (Windows) | BSD-3-Clause |
| [cryptography](https://pypi.org/project/cryptography/) | runtime, the verifier's only package | Apache-2.0 OR BSD-3-Clause |
| [fastapi](https://pypi.org/project/fastapi/) | runtime | MIT |
| [h11](https://pypi.org/project/h11/) | runtime, tests | MIT |
| [httpcore2](https://pypi.org/project/httpcore2/) | tests | BSD-3-Clause |
| [httpx2](https://pypi.org/project/httpx2/) | tests | BSD-3-Clause |
| [httpx2-jsfetch](https://pypi.org/project/httpx2-jsfetch/) | tests (only in a browser: never installed) | BSD-3-Clause |
| [idna](https://pypi.org/project/idna/) | runtime, tests | BSD-3-Clause |
| [iniconfig](https://pypi.org/project/iniconfig/) | tests | MIT |
| [opentelemetry-api](https://pypi.org/project/opentelemetry-api/) | runtime | Apache-2.0 |
| [packaging](https://pypi.org/project/packaging/) | tests | Apache-2.0 OR BSD-2-Clause |
| [pluggy](https://pypi.org/project/pluggy/) | tests | MIT |
| [pycparser](https://pypi.org/project/pycparser/) | runtime | BSD-3-Clause |
| [pydantic](https://pypi.org/project/pydantic/) | runtime | MIT |
| [pydantic-core](https://pypi.org/project/pydantic-core/) | runtime | MIT |
| [pygments](https://pypi.org/project/pygments/) | tests | BSD-2-Clause |
| [pytest](https://pypi.org/project/pytest/) | tests | MIT |
| [starlette](https://pypi.org/project/starlette/) | runtime | BSD-3-Clause |
| [truststore](https://pypi.org/project/truststore/) | tests | MIT |
| [typing-extensions](https://pypi.org/project/typing-extensions/) | runtime, tests | PSF-2.0 |
| [typing-inspection](https://pypi.org/project/typing-inspection/) | runtime | MIT |
| [uvicorn](https://pypi.org/project/uvicorn/) | runtime | BSD-3-Clause |

## One optional package is GPL

| Package | Used by | License |
|---|---|---|
| [PyKCS11](https://pypi.org/project/PyKCS11/) | only `tools/rf_pkcs11_signer.py`, for keys in a hardware device | GPL-2.0-or-later |

Nothing installs it unless you ask for it (`tools/requirements-pkcs11.txt`), and no release or
image contains it. The signer is a program of its own that the ledger starts and talks to over
standard input and output, so the ledger itself never loads PyKCS11. Using the two together is
allowed. Whoever wants to **distribute** the signer and PyKCS11 in one product should ask a
lawyer first, because the GPL sets terms for that which the FSL does not meet.

## Programs the node uses on the phone

Termux, Git, Python, OpenSSL, rclone, the GitHub CLI and cron are installed by the user from
Termux, under their own licenses. RightsFrames calls them and contains none of them.

## Programs that only test or check this repository

They run on GitHub's machines, or on yours when you run the tests. No release contains them:

- **Checks:** ruff, yamllint, pip-audit, cyclonedx-bom, Atheris, Semgrep, CodeQL, Trivy,
  TruffleHog, GitGuardian, OWASP Dependency-Check, OpenSSF Scorecard.
- **Other parties' implementations to test against:** torchwood (litewitness, BSD-3-Clause),
  transparency-dev's witness and merkle (Apache-2.0), go-cose (MPL-2.0), fxamacker/cbor (MIT),
  circl (BSD-3-Clause), rclone, versitygw, OpenSSH, SoftHSM2, and the official Termux image.
  `tests/outside/go.mod` and `.github/workflows/validation.yml` fix their versions and hashes.

## Standards

RightsFrames implements RFC 9162 (Merkle trees and proofs), RFC 8032 (Ed25519), RFC 3161
(time-stamps), RFC 9106 (Argon2id), RFC 9942 (COSE Receipts), FIPS 204 (ML-DSA), FIPS 205
(SLH-DSA) and the C2SP formats for signed notes, checkpoints and cosignatures. Naming a
standard claims no validation or certification.

## What this review does not cover

It compared license texts by their wording, package by package, and did not search the
repository for copied snippets, nor for patents. The operating-system packages inside the
Python base image and rclone's own libraries were not reviewed, because no image is
distributed.
