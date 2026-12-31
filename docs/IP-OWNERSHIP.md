# Intellectual property: ownership record

Status as of 2026-12-29. This record states who contributed to RightsFrames, on what
basis the owner holds the rights in those contributions, and what that means for a
buyer or licensee. It is a factual record for due diligence, not legal advice. Have
an intellectual-property lawyer review it before any sale, assignment or exclusive
license.

## Summary

- **Owner:** Charlie Loyd. Every commit on `main` was made by the owner or by an AI
  tool or automation the owner operated, or is a merge or an accepted suggestion of such
  a tool. Some of them went through the accounts of two reviewers, who have assigned
  any rights to the owner. No other person has written any part of it.
- **Declaration:** the owner confirms this in a signed declaration,
  [`legal/OWNERSHIP-DECLARATION.md`](../legal/OWNERSHIP-DECLARATION.md). Status:
  signed on 2026-12-29 for everything up to v0.8.0, and on 2026-12-04 for releases up to
  v0.4.0. For v0.9.0 it has not been signed yet. See [Signed declaration](#signed-declaration).
- **Enforcement:** a CI check refuses any pull request containing commits from an
  account outside the contributor register,
  [`.github/contributor-rights.json`](../.github/contributor-rights.json). The check
  reads the register from the base branch, so a pull request cannot register its
  own author.
- **License:** the verifier side is MIT; everything else is FSL-1.1-ALv2 from v0.5.0
  on. v0.4.0 and earlier stay MIT. See [`LICENSING.md`](../LICENSING.md).

## Contributor register

Commit counts are those GitHub lists for `main` at `d7daff9` on 2026-12-29: 193 commits
from 2026-09-09 to 2026-12-29, counted by author account.

| Account | Kind | Commits | Basis |
|---|---|---|---|
| `cloydRightsFrames` | owner | 77 | The owner's primary GitHub account. |
| `JessicaGypsy` | contributor | 5 | Used by a reviewer who is not the owner, to review, approve and merge at the owner's request; see Signed assignments below. Four of its commits (#134 to #137, 2026-12-03 and 04) were made by the owner's Claude Code sessions while they were connected to GitHub through this account; the fifth is a merge of a Dependabot update (#64). 8 suggestions of Copilot Autofix were accepted on pull requests through this account. |
| `charlieloydrightsframes2027` | contributor | 32 | Used by a reviewer who is not the owner, to review, approve and merge at the owner's request; see Signed assignments below. 31 of its commits were made by the owner's Claude Code sessions, which work through this account; one accepts a suggestion of Copilot Autofix (#61), and 13 more such suggestions were accepted on pull requests through it. |
| `dependabot[bot]` | automation | 74 | GitHub Dependabot: dependency version and hash updates, merged by the owner or, at the owner's request, by a reviewer. These change version numbers and hashes, not original expression. |
| `claude` | AI tool | (co-author) | Claude Code (Anthropic), operated by the owner. 66 of the 193 commits name it. |
| `github-advanced-security[bot]` | AI tool | (co-author) | GitHub Copilot Autofix: 22 suggestions accepted on pull requests, which are part of 13 commits on `main` (#21, #42, #45, #61, #126, #129, #141 to #145, #168, #175). Two more, accepted through `JessicaGypsy`, are part of #220, the pull request of v0.8.0. |
| `web-flow` | platform | (committer) | GitHub's committer identity for merges and web edits. It authors nothing. |

## Signed assignments

The two `contributor` accounts above are used by reviewers who are not the owner. On
2026-12-11 each reviewer signed, before a witness, a written confirmation and
assignment to the owner of any right, title or interest they have or may have in the
Project. In it they confirm that, to the best of their knowledge, they wrote and edited
no part of the Project, and that changes appearing under their accounts which they did
not make were made by the owner or by tools the owner used. The owner holds the signed
originals; a buyer's or licensee's advisers can see them on request.

Two identities have no GitHub account. They come from early work, PRs #36 to #80,
before commits were made under the owner's GitHub accounts:

| Identity | Commits | Whose |
|---|---|---|
| "Charlie Loyd", at the `RightsFrames.onmicrosoft.com` Microsoft 365 domain | 5 on `main`, 15 in those pull requests | The owner's business address. |
| "rightsframes", at `rightsframes.local` | 1 in those pull requests | A local machine identity of the owner. |

A future commit from an address not linked to one of the registered GitHub accounts
fails the CI check. Link the address to a registered account in GitHub's e-mail
settings, or commit with a linked address.

## AI-assisted development

A large share of the code was written by AI tools the owner operated: Claude Code
(the `claude` author and the `Co-Authored-By: Claude` trailers), OpenAI's ChatGPT and, for
small fixes to findings of the code scanner, GitHub Copilot Autofix. The owner chose the
work, directed it, reviewed it, and merged it through two-party review.

No commit names ChatGPT: that it wrote some of the code is what the owner declared on 29
December 2026. 46 of the 193 commits name no AI tool, which does not show that none was
used. The branches of two of them, #65 and #188, began with `codex/`, the prefix that OpenAI's
Codex gives its branches; Codex is the coding agent that comes with ChatGPT. It also
reviewed 19 pull requests. A review adds no code, but some fixes answer what it found (#190,
for example).

- **Who holds the rights.** Anthropic's terms assign to the user whatever rights
  Anthropic has in Claude's output, and
  [OpenAI's terms](https://openai.com/policies/row-terms-of-use/) do the same for the output
  of ChatGPT and Codex. GitHub does not claim ownership of Copilot suggestions. None of them
  retains rights in this code.
- **Limits of copyright.** Copyright protects human authorship. The U.S. Copyright
  Office's report *Copyright and Artificial Intelligence, Part 2: Copyrightability*
  (January 2025) concludes that material generated by AI without sufficient human
  control is not protected. The human selection, arrangement and modification of it,
  and human-written parts, can be. On 2 March 2026 the Supreme Court
  [declined to review](https://www.mayerbrown.com/en/insights/publications/2026/03/supreme-court-denies-review-in-ai-authorship-case)
  the ruling that an author must be human (*Thaler v. Perlmutter*). How much of this code
  a court would treat as protected has not been tested.
- **What follows for a buyer.** Exclusivity should not rest on copyright alone. It
  also rests on the FSL terms of new versions, the RightsFrames name, the unpublished
  production deployment, the node's signing keys and live record, and customer
  contracts.

The README's disclosure section says the same in short.

## Third-party material

- **Dependencies** are installed from hash-locked files, not copied into this
  repository. Each keeps its own license: see
  [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md) and the CycloneDX SBOM of each
  release. Every package that the software or its tests install is permissive; one
  optional package, for keys in a hardware device, is GPL, and no release contains it.
- **Test vectors.** `tests/data/slh-dsa/` holds a part of NIST's published vectors.
- **Certificates and tokens.** `verifier/tsa-roots.pem` holds public root
  certificates, and `tests/data/tsa/` holds time-stamp tokens, both published by the
  time-stamping authorities named in them.

## Licensing and what a buyer receives

- **Earlier versions.** v0.4.0 and every earlier release are MIT. Anyone may keep
  using, modifying and selling those versions, and that cannot be withdrawn.
- **New versions.** From v0.5.0, everything outside the verifier side is under the
  FSL. Offering it to others as a competing commercial product or service needs a
  commercial license from the owner. Each version becomes Apache-2.0 two years after
  its release.
- **In a sale**, the owner can transfer:
  - copyright in the human-authored work and the rights assigned under the AI
    providers' terms;
  - the licensor position under the FSL, including the right to grant commercial
    licenses and to choose the license of future versions;
  - the RightsFrames name (unregistered: see [`TRADEMARKS.md`](../TRADEMARKS.md) and
    [`legal/TRADEMARK-APPLICATION.md`](../legal/TRADEMARK-APPLICATION.md));
  - the domain;
  - control of the live record. Signed key rotation lets the record continue under
    the new owner's keys without a break in the chain.

## Keeping this record true

- A new contributor who is not the owner signs the contributor terms in
  [`CONTRIBUTING.md`](../CONTRIBUTING.md#contributor-terms). Their account is then
  added to the register in a separate, reviewed pull request before their own pull
  request can pass.
- The declaration is signed again for later releases. `legal/sign_declaration.py` does
  it on the phone in one command; the new copy's SHA-256 then goes into the table below.
  Every signed original stays outside the repository.

## Signed declaration

The owner keeps every signed copy of
[`legal/OWNERSHIP-DECLARATION.md`](../legal/OWNERSHIP-DECLARATION.md) outside the
repository. Its SHA-256 fingerprint is recorded, so that anyone given the copy can confirm
it is the same file. The first one is a filled-in PDF; from v0.8.0 on it is a text file made
by `legal/sign_declaration.py`, which puts the fingerprint into the RightsFrames ledger,
where the next anchor signs it and outside authorities time-stamp it.

| Recorded | Covers | SHA-256 of the signed copy |
|---|---|---|
| 2026-12-04 | `main` up to the date of signature; releases up to v0.4.0 | `7305a0566a9f370979011bc813bb3fd6fcb492274aa36117af898a4d9eac4645` |
| 2026-12-29 | `main` up to the date of signature; releases up to v0.8.0 | in the ledger, entry 101 |

The copy of 29 December 2026 replaces one signed earlier that day (entry 100), which did not
name ChatGPT among the AI tools.

Its fingerprint is not printed here. The copy is the public form, as it stood at the commit
that the copy names, with a few short answers, so anyone with its SHA-256 could try answers,
the place of signature for example, until one fits. Later copies contain a random number that
prevents this. The owner hands the copy over with a receipt for the entry (`rf receipt 101`),
which shows the SHA-256 and nothing else of the ledger. Check the receipt against a pin from
the `rf-node-pins` branch:

```sh
python verifier/rf_verify.py receipt-101.json --receipt --pin-anchor SEQ:HASH
```

To check a copy, compute its SHA-256 and compare it with the table or the receipt:

```powershell
Get-FileHash -Algorithm SHA256 .\OWNERSHIP-DECLARATION.pdf
```

```sh
sha256sum OWNERSHIP-DECLARATION.pdf
```

PowerShell prints the hash in upper case; it is the same value.

The fingerprint proves which file was signed, not who signed it or that its
contents are true. The owner's statements in it carry whatever legal weight a
signed declaration has in the owner's jurisdiction; a lawyer should advise on
whether a notarised, wet-ink original is also needed for a sale.
