# Continuity: if the maintainer is unavailable

RightsFrames has one maintainer. This page says what keeps working if that person
stops, what stops, how a buyer protects themselves in advance, and what the maintainer
keeps ready so the record can survive the loss of the node. Whoever runs a node of their own on a
server finds the same for that one in [OPERATIONS.md](OPERATIONS.md#the-data-are-lost).

## What keeps working without the maintainer

- **Every piece of evidence already issued stays verifiable, by anyone, offline.**
  The independent verifier (`verifier/`) is MIT-licensed and needs only Python and
  the `cryptography` package. Evidence bundles, receipts and proofs are specified in
  [EVIDENCE-BUNDLE-SPEC.md](EVIDENCE-BUNDLE-SPEC.md), so anyone can write a second
  verifier. No server, account or license key is involved.
- **The published record stays checkable.** The `rf-node-pins` branch holds every
  pin, append-only proof, time-stamp and witness checkpoint. GitHub refuses deleting
  it or force-pushing to it, and every clone of the repository holds a full copy.
  `tools/rf_buyer_check.py` checks a copy offline.
- **Your own data needs nothing of ours to be read.** The ledger is an SQLite file, and
  anchors, bundles and proofs are JSON. Signing keys and backups are sealed with Argon2id
  and AES-256-GCM, as described at the top of `core/rf_keyseal.py` and `core/rf_backup.py`;
  with your passphrase, 300 lines of Go that share no code with the node open both
  ([`tests/outside/unseal`](../tests/outside/unseal/main.go)). `unzip`, `jq` and OpenSSL are
  enough to check a bundle
  ([how](EXTERNAL-VERIFICATION.md#checking-the-evidence-itself-without-our-programs)).
- **The independent parts do not depend on the maintainer.** The RFC 3161
  time-stamps are signed by the authorities, and witness cosignatures by the
  witnesses. Neither can be withdrawn by the node.
- **The code opens up over time.** Each version becomes available under the Apache
  License 2.0 two years after its release ([LICENSING.md](../LICENSING.md)). Until
  then the Functional Source License already lets anyone read, run and modify it for
  any purpose except a competing product or service. Running the node for your own
  records, or checking someone else's record, is not a competing use.

## What stops

- The node stops anchoring, so no new evidence is issued, and the record's newest
  anchor ages.
- The daily record check ([`.github/workflows/record-check.yml`](../.github/workflows/record-check.yml))
  fails once the newest signed anchor, or the newest time-stamped one, is more than
  30 hours old. Anyone running the buyer check with `--max-age-hours` sees "out of
  date". Everything published before then still verifies.

GitHub emails a failed scheduled run to the account that last changed the workflow's
schedule, or that last enabled the workflow. If those emails do not reach the
maintainer, disabling and enabling the workflow on the Actions tab makes them do so.
- Security reports are not answered within the times in [SECURITY.md](../SECURITY.md).

## What a buyer should do now, not later

Each step keeps working without the maintainer or GitHub.

1. **Keep your own copy of the record.**

   ```
   git clone --mirror https://github.com/cloydRightsFrames/RightsFrames-Termux.git
   ```

   Update it with `git remote update` inside that directory. The mirror holds the code
   and every published pin, proof, time-stamp and checkpoint.

2. **Keep the pins and checks you rely on.** Note the anchor pins (`SEQ:HASH`) you
   received outside the operator's systems, and the `--since` commit each buyer check
   reports. A later check with `--since` shows that nothing you checked was rewritten.

3. **Watch the record from your own GitHub account.** Fork the repository, enable
   workflows once on the fork's Actions tab, and set the fork's repository variable
   `RF_RECORD_REPOSITORY` to `cloydRightsFrames/RightsFrames-Termux` (Settings,
   Secrets and variables, Actions, Variables). The fork's daily record check then
   checks the node's record, not the fork's copy, and GitHub emails you when it
   fails, goes stale, or GitHub stops refusing a rewrite of the branch. Your runs keep
   their own reports, so your `--since` chain does not depend on the maintainer's
   account. It also fails when the record replaces a lost next-key kit: see
   [If the next-key kit is lost](#if-the-next-key-kit-is-lost).

4. **Run a witness, or have your auditor run one.** `verifier/rf_witness.py` keeps
   the newest checkpoint of the node's anchor log that it cosigned, on your machine.
   No later checkpoint can contradict it without your witness refusing to cosign
   ([WITNESSING.md](WITNESSING.md)).

5. **Keep the evidence delivered to you.** Bundles and receipts are self-contained
   files. Store them with the verifier version you checked them with.

## What the maintainer keeps ready

Losing the phone that runs the node must not lose the record.

| Asset | Where it lives | What it allows |
|---|---|---|
| Sealed signing keys and data directory | The node, plus a backup off the phone before each new anchor is published, each proven to restore (`rf backup`), and once a month fetched and restored as a test (`rf backup drill`) | Rebuilding the node on a new device |
| Key passphrase | Off the phone, in two places | Opening the sealed keys and checkpoint key |
| Next-key kit (`rf_rotate_keys.py prepare --kit`) | Off the phone, in two places: on the PC and in Google Drive, checked weekly (`rf-kit`, below), or [without a PC](#without-a-pc) in Google Drive and on a USB drive | Rotating to new keys if the current ones are lost or stolen (`rotate --recovery`), without them. If the kit itself is lost, see below |
| Checkpoint key (`checkpoint_key.pem`, sealed) | The node, plus a copy next to the key kit | Continuing to submit to witnesses without asking each one to accept a new key |
| `rf-node-pins` branch | GitHub, every clone, every buyer's mirror | The published record itself |
| Repository | GitHub; source in every clone | Running the node and the verifier anywhere |

After losing the node, the maintainer restores it on a new device and continues the same
record, with the same keys, or with those of the kit if the old ones may have been exposed:

## If the phone is lost or stolen

1. **If it may be in someone's hands, shut it out first**, from any other device. Erase it
   with Google's [Find Hub](https://www.google.com/android/find). On GitHub, take away the
   access it had (Settings, then Applications and SSH keys), so that nobody can add to the
   public record with it. The phone's login at the backup's place can still delete the
   backups there, so download the newest `.rfb` file too: it is sealed, and
   `rf backup restore FILE` restores it on its own.

2. **On the new phone**, install Termux and paste this. It installs what is needed,
   connects Google Drive (a browser opens to sign in), fetches the newest backup and asks
   for the key passphrase. Nothing is restored unless the backup opens, every key in it
   opens, and the independent verifier accepts its ledger against the public pins.

   ```
   pkg upgrade -y && pkg install -y git python python-cryptography rclone && git clone https://github.com/cloydRightsFrames/RightsFrames-Termux ~/RightsFrames-Termux && mkdir -p ~/.rightsframes/backup && rclone --config ~/.rightsframes/backup/rclone.conf config create --no-output gdrive drive scope=drive.file && bash ~/RightsFrames-Termux/termux/rf-backup.sh restore gdrive:RightsFrames
   ```

3. **Then this.** It signs in to GitHub, puts the commands and the daily jobs back, and
   publishes the next anchor of the same record, once a backup holds it.

   ```
   pkg install -y gh && gh auth login && gh auth setup-git && bash ~/RightsFrames-Termux/termux/rf.sh install && bash ~/RightsFrames-Termux/termux/rf-backup.sh --install gdrive:RightsFrames && bash ~/RightsFrames-Termux/termux/rf.sh up --anchor
   ```

4. **If it was stolen, change the keys**: `rf-kit send` on the PC, `rf kit rotate` on the
   new phone, `rf-kit save` on the PC. [Without a PC](#without-a-pc), the new phone takes the
   kit from Google Drive. The next-key kit was never on the phone, so a thief
   cannot do this, and from that anchor on the old keys sign nothing that verifies. Anyone
   who checked the record before sees the rotation, and sees an anchor of the thief's fail.

[`tests/test_lost_phone.py`](../tests/test_lost_phone.py) plays each of these cases through
from end to end on every change, with the buyer's check as the judge.

**If the newest public anchor is in no backup**, the record ends there. The node publishes an
anchor only once a proven backup holds it, so this can only happen when backups failed for
longer than an anchor waits for them (12 hours, `RF_BACKUP_FIRST`), when a recorded run of an
AI agent had to be sealed meanwhile, or when the backups themselves are gone (`rf backup
status` says how far behind the newest one is). The restore says so (exit
code 4), and the node then refuses to anchor, because its next anchor would contradict the
public one. The same holds if a thief published an anchor before step 1. Everything
published stays verifiable. The maintainer then starts a new record and says so outside the
node's systems; buyers' pins, the time-stamps and the witnesses show what came first. In
the case of a thief, only the maintainer can also show a rotation to the committed keys.

## Keeping the kit off the phone

Two tools move a kit between the phone and the PC over USB (adb, which the PC tool
downloads from Google on first use), so the kit never stays on the phone and nobody has
to remember where a copy is:

| On the phone (Termux) | On the PC (PowerShell) | What happens |
|---|---|---|
| `rf kit send rf-kit-N` | `rf-kit save` | The phone checks that the kit opens with the key passphrase and is the one the record commits to, and puts it in its Download folder. The PC keeps it in `RightsFrames-keys`, has it put in Google Drive, downloads the Google Drive copy and compares every file byte for byte. Only then it sends the phone a receipt (the SHA-256 of every file), and only then the phone deletes its copy. |
| `rf kit rotate` | `rf-kit send`, then `rf-kit save` | Rotation day: the PC puts the committed kit in the phone's Download folder; the phone rotates (a suite v5 node upgrades to v6), publishes with rf-daily, deletes the used kit and sends the new kit back as above. |
| `rf kit status` | `rf-kit check` | What the phone holds; whether the PC holds the kit the public record commits to, complete and sealed. |
| `rf kit passphrase` | | Checks a copy of the key passphrase kept off the phone, or shows it once to make one. |
| `rf kit rekey` | `rf-kit send`, then `rf-kit save` and `rf-kit retire` | Changes the key passphrase when the old one may have been seen (on a screen, in a log, pasted somewhere), right before a rotation. The phone makes a new passphrase, shows it once and checks the copy you write down, re-seals the node's keys and the committed kit with it, puts it in place of the old one, then rotates as above, so the new kit is sealed with the new passphrase. `rf-kit retire` then deletes the used kit's copies on the PC and in Google Drive, which the old passphrase still opens. |

`rf-kit check` runs every Sunday once `rf-kit install` has set it up, and opens a
window when something is wrong: the committed kit missing or damaged on the PC, the
record moving to a kit the PC does not hold, a replacement of the PC's kit (a sign of
stolen keys while there is time to rotate past it), the record not growing for 3 days
(rf-daily stopped), or the record unreadable for 21 days. It reads only the public
record and the kit's public keys; it recomputes the key ids and the commitment itself
and opens no private key. If the PC copy is lost or damaged, `rf-kit send` and
`rf-kit drive rf-kit-N` restore it from a Google Drive download that matches the
record. A kit used in a rotation stays on the PC as a backup of the keys in force, until
`rf-kit retire` deletes it, here and in Google Drive: after `rf kit rekey`, because the old
passphrase still opens it. Retire goes by the key ids the record shows in force, and deletes
nothing while the kit the record commits to is not on the PC.

A change of passphrase that stops half way (the phone off, Ctrl+C) is finished by running
`rf kit rekey` again: it shows the same new passphrase, and `tools/rf_seal_keys.py --resume`
leaves the keys already re-sealed with it as they are. Until then `rf kit status` says so;
if it stopped after re-sealing the node's keys, the node cannot sign until it is finished.

Install on the PC (one line, then `rf-kit` works in every new window):

```
iwr https://raw.githubusercontent.com/cloydRightsFrames/RightsFrames-Termux/main/tools/rf-kit.ps1 -OutFile $env:TEMP\rf-kit.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\rf-kit.ps1 install
```

### Without a PC

The phone's own apps move the kit then, to Google Drive and to a USB drive.

- **Away from the phone:** `rf kit send rf-kit-N`, then `n` and Enter. The kit becomes one file,
  `rf-kit-N.zip`, and Android's share window opens: Drive, then Save. Download the file again in
  the Google Drive app. Once the one in the Download folder is the same, byte for byte, the phone
  asks for a second place: copy the file to a USB drive with the phone's file manager, then type
  `done`. Only then the phone deletes its copies.
- **Back to the phone:** download it in the Google Drive app, or copy it from the USB drive into
  the Download folder, then `rf kit take`. A kit that a PC has saved is a folder in Google Drive:
  select all its files there, download them, and give the kit's name, `rf kit take rf-kit-N`.
- **Changing the keys or the passphrase:** `rf kit take` first. `rf kit rotate` and `rf kit rekey`
  then go on as above, and the new kit leaves the phone in the same way.

The login at Google Drive that `rf backup` uses never takes a kit there. It is on the phone, and so
is the passphrase file: whoever breaks into the node could fetch the kit with the one and open it
with the other.

Without the PC, nothing looks after the two copies every week. Take the kit back once in a while:
`rf kit take` says whether it still opens and is the one that the record commits to, and
`rf kit send` takes it away again. The daily record check on GitHub's machines goes on as before, and
mails the owner of the repository when the record stops growing.

## If the next-key kit is lost

The kit is what lets the owner rotate past stolen keys, so losing it must not go
unnoticed, and replacing it must not be something a thief can do quietly. While the
keys in force are still the owner's, the node replaces the kit in public:

```
python tools/rf_rotate_keys.py --data-dir ~/rightsframes-data replace-lost-kit --new-kit ~/rf-kit-2
```

- The keys in force sign an anchor that commits to the new kit in place of the lost
  one. It takes effect only after a wait: 14 days, or longer with `--wait-days` (up to
  366). Every anchor until then restates it, so it cannot be dropped or changed.
- Until it takes effect, the lost kit still controls rotation. If the kit turns up,
  or if someone else made the replacement, rotating with the lost kit voids it. After
  the wait, the new kit rotates (or, from suite v5 with `--suite v6`, upgrades) the
  keys as usual.
- Every check reports it. The verifier warns about a pending replacement in bundles
  and consistency proofs, and says when it took effect or was voided. The buyer check
  shows it in its `kits` row, fails with `--known-kit-replacements` on any replacement
  not named, and warns when an independent time-stamp shows the replacement was made
  later than its signed time claims, as a replacement backdated to cut its wait
  would be.
- The owner then sets the repository variable `RF_KIT_REPLACEMENTS` to the
  replacement's anchor number (several are separated by commas), so the daily record
  check knows the owner made it. Without that, the check fails on any replacement.

A buyer whose own record check fails this way asks the maintainer, outside GitHub,
whether they made the replacement, and if so adds its number to their fork's
`RF_KIT_REPLACEMENTS`. If the maintainer did not make it, the node's keys are stolen:
anchors from that one on should not be relied on until the maintainer has rotated past
it with the lost kit. If the kit and the keys are both lost, nothing in the record
tells the owner's replacement from a thief's; only the owner's word, given outside
the node's systems, does.

## Not in place yet

- No second maintainer, and no written succession arrangement for the GitHub
  account, the domain or the node. Until there is one, a buyer's protection is the
  list above, not a promise of continued service.
- One node publishes the record. There is no second, independently operated node.
- No tool links a new record to one that ended because its newest public anchor was in no
  backup.
- Of the two approvals that changes to `main` need, the second comes from one of two
  reviewers who are close to the maintainer, so neither is an independent code review.

A pilot contract can add what this page cannot: a notice period, a hand-over of the
node's setup, and the right to run the node software for the customer's own records.
