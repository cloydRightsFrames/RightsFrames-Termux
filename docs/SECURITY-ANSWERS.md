# Answers for a security questionnaire

Companies ask whoever they buy software from much the same questions. These are the answers for RightsFrames, for the
release that these files belong to, with the place where each can be checked. Where the answer is no, it says no. They
are not legal advice. What is not answered here, such as insurance, financial figures and references,
[ask](../SUPPORT.md#where-to-ask).

- [Who makes it](#who-makes-it) · [Where it runs, and who gets your data](#where-it-runs-and-who-gets-your-data)
- [Personal data](#personal-data) · [Who gets in](#who-gets-in) · [Cryptography and keys](#cryptography-and-keys)
- [Running it](#running-it) · [How it is made](#how-it-is-made) · [When something goes wrong](#when-something-goes-wrong)

## Who makes it

| Question | Answer |
|---|---|
| Who is behind it? | One person, Charlie Loyd, who owns it ([IP-OWNERSHIP.md](IP-OWNERSHIP.md)). |
| Has somebody independent audited or attacked it? | **No.** The [scope](INDEPENDENT-REVIEW-SCOPE.md) for such a review is ready, and [VALIDATION.md](VALIDATION.md) says what each of its 30 claims rests on until then. |
| SOC 2, ISO 27001, FedRAMP, Common Criteria? | **No**, none of them. |
| Who uses it? | The maker, on one node with a [public record](../README.md#check-the-live-record-one-command). No company is known to run it yet. |
| What if the maker stops? | Your node runs on, and what it issued stays verifiable without anybody: [CONTINUITY.md](CONTINUITY.md). |
| Can we see the source? | All of it, with its history. The verifier is under the MIT license, the rest under one that allows use inside your company and becomes Apache 2.0 two years after each release ([LICENSING.md](../LICENSING.md)). |

## Where it runs, and who gets your data

There is no hosted service. You run it on your own machines, and the maker gets no access, no data and no message from it:
no telemetry, no license key, no search for updates.

What leaves the node, and only where you turn it on:

| To | What | Turned off by |
|---|---|---|
| the git server that you name | anchors, proofs, time-stamps, checkpoints: hashes, counts, times, public keys and signatures; never an entry | `RF_PUBLISH_TO=none` |
| the storage that you name | backups, sealed with your passphrase; their date, size and the number of the newest anchor can be read | `RF_BACKUP_TO=none` |
| time-stamp authorities (DigiCert and Sectigo, unless you name others) | the SHA-256 of an anchor; and a question whether their own certificate is still good | `RF_TSA_URLS=` (empty) |
| witnesses, if you add any | the number of anchors, a root hash and hashes that prove growth | not adding any |

Each of them also sees the address that the request comes from. [OPERATIONS.md](OPERATIONS.md#before-you-start) has
the names for your firewall.

| Question | Answer |
|---|---|
| Is it encrypted on the way? | The API speaks TLS 1.2 or later when you give it a certificate, with client certificates if you want, or plain HTTP to your own proxy on the same machine. It calls out over HTTPS or SSH. Time-stamps may come over HTTP: they are signed, and checked before they are kept. |
| Is it encrypted on the disk? | Signing keys and backups are. **The ledger is not:** encrypt the disk. |
| Can we delete our data? | An entry never, or the record would prove nothing. What may have to go one day belongs in its [private part](PERSONAL-DATA.md), which can be erased. |
| Can we take our data with us? | They are on your machine, in SQLite and JSON, and the [formats](EVIDENCE-BUNDLE-SPEC.md) are public. |
| Does several companies' data share a system? | No. One node keeps one ledger, for one organisation. |
| Is there AI in it, or is our data used for training? | There is none in the product, and it sends nothing to one. Large parts of its code were written with AI tools ([how](../README.md#who-made-this-and-how)). |

## Personal data

| Question | Answer |
|---|---|
| Is the maker a processor for us (GDPR, Article 28)? | Not while you run it yourself: the maker gets no personal data from you. If that is to change, for support or because the maker is to run it for you, agree on it in writing first. |
| Are there sub-processors? | None of the maker's. The git server, the storage and the authorities above are your choice. What the authorities get is a hash over the whole record, from which nothing can be learned about a person. |
| Can somebody's data be erased? | Yes, if it was sent as `private`. The digest that stays in the ledger cannot be led back to it: [PERSONAL-DATA.md](PERSONAL-DATA.md), with what the European and the UK authority say, and what erasing cannot do. |
| Can we find everything about somebody? | Under the `subject` that you gave it, over the API. |
| Health or payment data? | Nobody has assessed it for HIPAA or PCI DSS. Do not put such data into entries. |

## Who gets in

| Question | Answer |
|---|---|
| Users, roles, single sign-on, a second factor? | **There are no users.** Programs have tokens. People use the command line of the server, so who may log in there, and how, is up to you. |
| How do programs prove who they are? | With a token of their own, 256 random bits, of which the node keeps a salted hash. Each has only the [scopes](API-V1.md#tokens) it needs, an end if you set one, and can be renewed without an interruption or revoked at once. |
| What about guessing? | Ten wrong tokens in a minute, and that client waits. |
| Is it recorded what they do? | In the ledger itself, in the same transaction: who wrote, exported, signed or read private parts, and every token made, renewed or revoked. Ordinary reads are in the log. |
| Can an administrator change the record? | Not without it showing, as soon as somebody else holds a pin, a time-stamp or a witness's signature: that is what the product is for ([THREAT_MODEL.md](THREAT_MODEL.md)). |

## Cryptography and keys

| Question | Answer |
|---|---|
| Which algorithms? | SHA-256; Ed25519 with ML-DSA-87 and SLH-DSA-SHA2-256s for anchors; AES-256-GCM with Argon2id or scrypt for what is sealed. [All of them, with the file each is used in](CRYPTOGRAPHY-INVENTORY.md), also as CycloneDX. |
| FIPS 140 validated modules? | **No.** The signatures follow FIPS 204 and 205 and pass NIST's test vectors for SLH-DSA, but no validated module is used, and Argon2id is not on NIST's list. |
| Is it safe against quantum computers? | The anchors are, as far as anybody knows. Time-stamps and most witnesses' signatures are not. [Which evidence rests on what](EVALUATION.md#known-limitations). |
| Where are the signing keys? | On the server, sealed with your passphrase, and only the program that signs can open them. They can stay in a device with PKCS#11 or a command of yours; so far that was tried with a token in software only ([EXTERNAL-SIGNERS.md](EXTERNAL-SIGNERS.md)). |
| Can keys be renewed? | Yes, by a signed rotation, and past a thief as well, because the next keys are committed to in advance and kept elsewhere ([how](OPERATIONS.md#keys-and-the-passphrase)). |

## Running it

| Question | Answer |
|---|---|
| Is it highly available? | **No.** One process writes to one ledger. A restart takes seconds; programs repeat their requests, and nothing is written twice. |
| How much can be lost? | What was written since the newest anchor: an hour if it signs every hour. Programs can send it again. |
| How long does a restore take? | Half a minute for a million entries, plus the download. |
| Are backups tested? | Every one is restored before it counts, and once a month the newest one is fetched back and restored for practice ([OPERATIONS.md](OPERATIONS.md)). |
| Logs and alarms? | JSON on standard output for your log system, metrics for Prometheus, and 14 alarms that are ready to use, each with what to do about it. No log line holds a token, an entry or a query. |
| How are the containers locked down? | Read-only file system, no root, no Linux capabilities, no new privileges, seccomp; Kubernetes' level "restricted". The program that can be reached has no secret and can write nothing but the ledger. |
| Security updates? | A new release for RightsFrames itself. For the Debian packages in the images, [build them anew every month](OPERATIONS.md#what-people-have-to-do). |

## How it is made

| Question | Answer |
|---|---|
| Who writes the code, and who reviews it? | One person, with AI tools. GitHub lets nothing into `main` without two approvals and 17 checks, as long as the owner leaves that rule in place. But one approval is the maker's own, and the other comes from one of two reviewers close to the maker: **nobody independent reviews the code.** |
| How is it tested? | [Every control](../README.md#engineering-assurance): more than 2,000 tests on Linux, Windows, macOS and Android, fuzzing, power loss at any moment, the programs of others, and the data of every older release. |
| Static analysis, secret scans? | CodeQL, Semgrep, mypy, ruff; TruffleHog, GitGuardian and gitleaks for secrets; Trivy, pip-audit and OWASP Dependency-Check for known flaws. |
| Dependencies? | 17 Python packages at run time, each fixed to a version and a hash. A new version waits seven days before it is taken. Every release has a CycloneDX SBOM. |
| How do we know that a release is the source? | GitHub attests who built it from what (SLSA Build Level 3), a release cannot be changed afterwards, and you can build the same bytes yourself: [EXTERNAL-VERIFICATION.md](EXTERNAL-VERIFICATION.md). |

## When something goes wrong

| Question | Answer |
|---|---|
| How do we report a hole? | By e-mail, in private: [SECURITY.md](../SECURITY.md). An answer comes within 5 days, an assessment within 14 more. There is no bounty. |
| How do we hear of one? | As a [security advisory](https://github.com/cloydRightsFrames/RightsFrames-Termux/security/advisories) on GitHub, together with the release that repairs it. Choose **Watch**, **Custom**, **Security alerts** and **Releases** there. |
| What if the maker's own keys, account or releases are taken over? | [SECURITY.md](../SECURITY.md#if-it-happens-to-us) says what happens then, and how you can tell without us. |
| Have there been incidents? | No break-in is known, into the maker's node, the repository or a release. The faults that were found are in [VALIDATION.md](VALIDATION.md#what-the-validation-found) and [CHANGELOG.md](../CHANGELOG.md). |
| Is there a service level? | Only if you agree on one: [SUPPORT.md](../SUPPORT.md). |
