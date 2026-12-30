# Personal data: provable, and erasable

A ledger never forgets, and privacy laws give people the right to have their data deleted. So an entry
can have a **private part**. The ledger gets only a salted digest of it; the data itself lies beside the
ledger, can be shown to whoever may see it, and can be erased. The record verifies before and after.

- [Use it](#use-it) · [What is where](#what-is-where) · [Prove what was said](#prove-what-was-said)
- [What erasing does](#what-erasing-does) · [What erasing cannot do](#what-erasing-cannot-do)
- [What the regulators say](#what-the-regulators-say) · [Your part](#your-part)

## Use it

Over the [API](API-V1.md#personal-data):

```json
{"entry_type": "loan.decided", "payload": {"approved": true},
 "private": {"content": {"name": "Ada Lovelace"}, "subject": "customer-4711", "erase_after_days": 3650}}
```

`subject` is your own name for the person. It finds everything about them again: `POST /v1/private/search` shows
it, `POST /v1/private/erase` erases it, and `{"due": true}` erases all whose time has come. On the node itself:

```bash
python tools/rf_private.py disclose --entry 17 --output disclosure.json
python tools/rf_private.py erase --subject customer-4711 --reference case-2031
python tools/rf_private.py erase --due
```

A program that uses the node without its API calls `core.rf_private.append()`. A client can also keep the
private part for itself: it makes salt and digest as the
[specification](EVIDENCE-BUNDLE-SPEC.md#the-private-part-of-an-entry-rfdisclosurev1) says and sends only
`private_sha256` in the payload. The node then never sees the data.

## What is where

| What | Where | Who gets it |
|---|---|---|
| `payload`, with `private_sha256` | the ledger, for good | whoever may read the ledger, and whoever gets a bundle or a receipt |
| `private` and its salt | table `private_parts` of `ledger.db` | `private:read`; each read is an entry in the ledger before the answer goes out |
| `subject` | the same table | nobody: no answer, entry or log line names it |
| all of it | sealed backups | whoever has the key passphrase |
| all of it, for the minutes that a backup or a restore takes | a folder in `TMPDIR` (or `RF_BACKUP_TMP`) that only the node's user can open; deleted at the end, or by the next run if it was killed | whoever can read the node's files anyway |

Never in the ledger, a bundle, a receipt, the metrics, the log or anything that is published: the private
part, its salt, its subject. What the node publishes (pins, proofs, time-stamps) holds no entry at all.

## Prove what was said

`GET /v1/entries/{id}/private` answers with an `rf.disclosure.v1` document. With a receipt for the entry
anybody can check it, without the node:

```bash
python verifier/rf_verify.py receipt.json --receipt --pin-anchor SEQ:HASH --disclosure disclosure.json
```

The [specification](EVIDENCE-BUNDLE-SPEC.md#the-private-part-of-an-entry-rfdisclosurev1) has a command that
makes the digest with `sha256sum` alone.

## What erasing does

1. In one transaction it deletes the private parts with their salts and appends a `private.erased` entry: which
   entries, who asked, `request` or `due`, and your `reference`. Never whom it was about.
2. SQLite overwrites the deleted bytes with zeros, and then its log, which still has the old pages, is
   emptied. `"overwritten": false` in the answer means that somebody was reading the ledger; the server then
   tries again by itself until it is done.

What is left is the digest. The salt was twice as long, so every possible content fits that digest with some
salts, and nobody can find out which it was, whatever computing power they have (taking SHA-256 as a random
function). `tests/test_private_parts.py` looks for the erased data in every byte of the node's files.

## What erasing cannot do

- **Take back what was handed out.** Whoever got a disclosure keeps it. The ledger says what was read, when
  and with which token.
- **Change the rest of the entry.** Its type, time, `payload` and who wrote it stay. Personal data in there
  stays too.
- **Reach into backups.** They keep what they hold until they are rotated out, sealed with the key passphrase. By
  default that takes a year: `RF_BACKUP_MONTHS` (12) says how many months keep their first backup, `RF_BACKUP_KEEP`
  (14) how many days their last. With 0 and 14, no backup holds it any more once 14 more days have had one.
  After restoring an older one, erase again what was erased since: parts with `erase_after_days` go with the
  next `--due`, and asking again for the others changes nothing where it was done already.
- **Clean the medium.** Flash storage, snapshots of the file system and swap can hold old copies of blocks that
  a program cannot reach. Encrypt the disk.

## What the regulators say

This is not legal advice, and no authority has looked at RightsFrames. RightsFrames is no blockchain, but it is
append-only like one, so the European Data Protection Board's
[Guidelines 02/2025 on blockchains](https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf)
(version 2.0, 7 July 2026) name the same problem:

- Paragraph 54: "it is better to store on-chain the data only in a form which is primarily intended to function
  as a proof of existence", with what verifies the proof kept elsewhere, confidentially. That is this design.
- Paragraph 52, on salted hashes: "the hash will also be considered personal data" as long as data and salt
  exist, and "after deletion of the secret key or salt, the hash should not be linkable to the original data,
  provided that the algorithm has not been broken, the keys have not been compromised or leaked, and the salt
  was not leaked or poorly chosen". An unsalted hash "should, in general, not be considered sufficient".
- Paragraph 103: identification must not remain possible through additional data either. So if your own systems
  still say who entry 17 was about, erase it there too.
- Paragraph 81: keeping data for as long as the ledger lives needs a reason. `erase_after_days` is for the rest.

On backups, the UK's
[Information Commissioner](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure)
asks to put erased data in them beyond use until they are overwritten on a schedule, and to tell people so.

## Your part

1. Put into `payload`, `entry_type` and `reference` nothing about a person that may have to go one day. Give
   principals the names of roles or programs: who wrote an entry is in the ledger for good.
2. Give every private part a `subject`, and `erase_after_days` when you know how long you need it.
3. Have what is due erased every day. `rf-daily` on a phone and `core/operate.py` on a server do it; elsewhere, run
   `erase --due` from a daily job. The gauge `rightsframes_private_parts_due` in `/v1/metrics` must not stay above 0.
4. Keep your list of erasure requests outside the node, and repeat it after restoring an older backup.
5. Decide how long backups live (`RF_BACKUP_MONTHS`, `RF_BACKUP_KEEP`), and say so to the people whose data it is.
