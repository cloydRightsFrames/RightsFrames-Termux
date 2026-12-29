# RightsFrames external release verification

This procedure deliberately does not use the A17, Termux, the local RightsFrames runtime, local ledgers, or Charlie's local signing keys.

## Trust boundary

The verifier trusts only:

- the public Git repository and immutable Git object IDs
- GitHub Release metadata, and GitHub's attestation of each immutable release
- GitHub Actions artifact attestations
- Sigstore/GitHub trusted roots used by GitHub CLI
- the public source tree at the exact release tag
- the verifier's own local cryptographic operations

The release artifact must be reproducible from the public source tree, and its SLSA provenance must be signed both by the workflow that publishes (`provenance-gate.yml`) and by the dedicated reusable workflow that built it (`slsa-build-l3.yml`).

## Online verification

You need Git, gzip, Python 3 and a recent version of GitHub's [`gh`](https://cli.github.com),
signed in to any account (`gh auth login`), on Linux, macOS, Termux or Windows (in Git Bash):

```bash
git clone https://github.com/cloydRightsFrames/RightsFrames-Termux.git
cd RightsFrames-Termux
bash tools/verify_release_external.sh v0.8.0
```

Without a version it checks the newest release. Read the script before you run it; it is
written to be read.

It checks, in this order, and stops at the first thing that does not fit, with the name of that
step:

1. **GitHub's attestation of the published release** (`gh release verify`). Releases are
   immutable from v0.1.3 on: GitHub signs the tag, its commit and the digest of every file when
   a release is published. An older `gh`, such as the 2.45 of Ubuntu 24.04, cannot do this: the
   check then stops at the start and says so.
2. **The checksums** in `SHA256SUMS`.
3. **The tag and its commit,** read from the public repository. The source is checked out at
   exactly that commit.
4. **The release manifest:** repository, tag, commit, tree, artifact, digest and policy.
5. **A rebuild from the public source.** The archive that Git makes of the tag must be the
   published one, byte for byte. If the compressed file is the same too, it says `VERIFIED`; the
   gzip of macOS packs the same archive differently, which it also says.
6. **Two SLSA v1 provenance attestations,** each signed for the release's own tag, on GitHub's
   machines and not on a self-hosted runner: that of `provenance-gate.yml`, which publishes, and
   that of `slsa-build-l3.yml`, which built the archive.
7. **The list of packages (SBOM),** from v0.3.0 on: `RightsFrames-Termux-<tag>.cdx.json` matches
   the digest in the release manifest, lists exactly the packages, versions and SHA-256 hashes
   locked in the tag's `core/requirements.txt` (checked by the tag's own
   `tools/rf_release_sbom.py`), and is the predicate of a CycloneDX attestation signed by
   `provenance-gate.yml` for the release artifact. A release from v0.3.0 on without an SBOM
   fails.

It ends with `INDEPENDENT_EXTERNAL_VERIFICATION=PASSED` and exit code 0, or with
`INDEPENDENT_EXTERNAL_VERIFICATION=FAILED (<step>)` and another exit code.
`tests/test_release_check.py` tries it on forged releases. On every change, GitHub's machines run
it against the newest release on Linux, Windows, macOS and in Termux (`validation.yml`,
`macos.yml`), and several times a day another check does most of the same
(`continuous-release-integrity.yml`).

## Release SBOM

Each release from v0.3.0 publishes a CycloneDX 1.6 SBOM of the hash-locked runtime
dependencies. It is reproducible: CI generates it twice and requires identical bytes;
the timestamp is the tagged commit's time and the serial number is derived from the
repository, commit and version. To check one by hand:

```bash
TAG=v0.8.0
gh release download "$TAG" -R cloydRightsFrames/RightsFrames-Termux \
  -p "RightsFrames-Termux-$TAG.tar.gz" -p "RightsFrames-Termux-$TAG.cdx.json"
tar -xzf "RightsFrames-Termux-$TAG.tar.gz"
python3 "RightsFrames-Termux-$TAG/tools/rf_release_sbom.py" verify \
  --sbom "RightsFrames-Termux-$TAG.cdx.json" \
  --requirements "RightsFrames-Termux-$TAG/core/requirements.txt" --version "${TAG#v}"
gh attestation verify "RightsFrames-Termux-$TAG.tar.gz" -R cloydRightsFrames/RightsFrames-Termux \
  --predicate-type https://cyclonedx.org/bom \
  --signer-workflow cloydRightsFrames/RightsFrames-Termux/.github/workflows/provenance-gate.yml \
  --source-ref "refs/tags/$TAG" --deny-self-hosted-runners
```

The SBOM can be imported into dependency-tracking tools (for example OWASP
Dependency-Track) to watch the release for newly published vulnerabilities.

## Offline attestation verification

GitHub CLI can also download the attestation bundle and trusted roots for offline verification:

```bash
TAG=v0.8.0
gh attestation download "RightsFrames-Termux-$TAG.tar.gz" -R cloydRightsFrames/RightsFrames-Termux
gh attestation trusted-root > trusted_root.jsonl
gh attestation verify "RightsFrames-Termux-$TAG.tar.gz" -R cloydRightsFrames/RightsFrames-Termux \
  --bundle "sha256:<artifact-digest>.jsonl" --custom-trusted-root trusted_root.jsonl \
  --signer-workflow cloydRightsFrames/RightsFrames-Termux/.github/workflows/slsa-build-l3.yml \
  --source-ref "refs/tags/$TAG" --deny-self-hosted-runners
```

The trusted-root file should be obtained from a trusted online environment immediately before importing signed material into an offline environment.

## Security claim

The intended build claim is **SLSA v1.2 Build Level 3** for release artifacts produced by the hardened reusable builder. SLSA Build L3 requires a hosted hardened build platform with isolation between runs and protection of provenance-signing material from user-defined build steps. By [GitHub's own account](https://docs.github.com/en/actions/concepts/security/artifact-attestations), an artifact attestation by itself gives Build Level 2, and a reusable workflow can provide the isolation for Level 3. That is why the check above asks for the attestation of `slsa-build-l3.yml`; until v0.7.0 it named Level 3 but looked only at the other one, although every release since v0.1.3 carries both. Nobody outside the project has assessed the claim.

This repository does not claim that SLSA Build L3 makes the source itself trustworthy, nor that it removes the need to assess GitHub or Sigstore. The purpose is to remove the A17/local runtime and local self-attestation from the release verification trust path.

## Stronger trust separation

For a verifier that also refuses to trust the repository owner as a unilateral authority, the next trust-boundary upgrade is to move `slsa-build-l3.yml` into a separately governed public repository and reference that workflow by immutable commit SHA. That makes the trusted builder identity independent of the RightsFrames source repository.
