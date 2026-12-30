# Licensing

RightsFrames is offered under two licenses. `REUSE.toml` records which one applies
to each file; `tests/test_licensing.py` fails if any tracked file is not covered or if
a file's SPDX header disagrees with it. This page explains the result in plain words.
It is not legal advice.

| What | License | Why |
|---|---|---|
| `verifier/` (independent bundle, receipt, proof and time-stamp verifiers, pinned TSA roots; a copy of [rightsframes-verify](https://github.com/cloydRightsFrames/rightsframes-verify)) | MIT | Anyone must be able to audit and run the verifier without asking us. |
| `tools/rf_buyer_check.py`, `tools/rf-buyer-check.ps1`, `tools/requirements-buyer-check.txt` | MIT | A buyer checks the live record without depending on our permission. |
| `tools/verify_release_external.sh`, `docs/EXTERNAL-VERIFICATION.md` | MIT | Anyone can verify a release independently. |
| `tools/check_by_hand.sh` | MIT | Anyone can check an evidence bundle without any program of ours. |
| `docs/EVIDENCE-BUNDLE-SPEC.md` | MIT | Anyone can write a second, independent verifier. |
| Tests and fuzz targets of the above (listed in `REUSE.toml`) | MIT | They show the verifier does what it claims. |
| Everything else: core ledger and API, Termux node, agent gate, enterprise control plane, demo, CI and release tooling, documentation | FSL-1.1-ALv2 | Source-available: readable and usable, but not resold as a competing product. |

Full texts: [`LICENSES/MIT.txt`](LICENSES/MIT.txt) and
[`LICENSES/FSL-1.1-ALv2.txt`](LICENSES/FSL-1.1-ALv2.txt).
[`LICENSE`](LICENSE) gives the same split.

## What the Functional Source License allows

You may use, copy, modify and redistribute the FSL parts for any purpose other than a
*Competing Use*: making them available to others in a commercial product or service
that substitutes for RightsFrames, or offers the same or substantially similar
functionality. The license names these as permitted:
- internal use;
- non-commercial education and research;
- professional services provided to a licensee who uses the software under these terms.

Evaluating RightsFrames, running a pilot, running it inside your own organisation and
auditing it are all permitted. Offering it, or a modified version, to others as a
commercial evidence or audit-ledger product or service needs a commercial license.
Ask through the Contact section of the [README](README.md#contact).

Each version becomes available under the **Apache License 2.0 on the second
anniversary of the date it is released**. The FSL grants this in advance and
irrevocably. The two years run per version: the code you have always opens up two
years after its release, while newer versions stay under the FSL until their own
anniversary:

| Version | Released | Apache-2.0 from |
|---|---|---|
| v0.4.0 and earlier | | already MIT |
| v0.5.0, v0.6.0 | 2026-12-04 | 2028-12-04 |
| v0.7.0 | 2026-12-23 | 2028-12-23 |
| v0.8.0 | 2026-12-29 | 2028-12-29 |
| later versions | the release's date on GitHub | two years after it |

## Earlier versions stay MIT

v0.4.0 and every earlier release and commit were published under the MIT License
alone. That grant cannot be withdrawn, and those versions remain available under MIT
to anyone. The FSL applies from the commit that introduced `REUSE.toml` and
`LICENSING.md` onward. The first release under it is v0.5.0.

## Third-party components and trademarks

Dependencies keep their own licenses; see
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) and each release's CycloneDX SBOM.
Neither license grants rights to the RightsFrames name or logo:
[`TRADEMARKS.md`](TRADEMARKS.md) says what you may do with them. To report a copyright or
other rights problem, see [`legal/INFRINGEMENT-RESPONSE.md`](legal/INFRINGEMENT-RESPONSE.md).

## Ownership and contributions

Who owns the copyright, and on what basis, is documented in
[`docs/IP-OWNERSHIP.md`](docs/IP-OWNERSHIP.md). Contributions are accepted only
under the contributor terms in [`CONTRIBUTING.md`](CONTRIBUTING.md#contributor-terms),
which keep it possible to offer RightsFrames under these licenses and under commercial
terms. CI refuses a pull request containing commits from an account that is not in
the contributor register.
