# Continuity: if the maintainer is unavailable

RightsFrames has one maintainer. This page says what keeps working if that person
stops, what stops, how a buyer protects themselves in advance, and what the maintainer
keeps ready so the record can survive the loss of the node.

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
   account.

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
| Sealed signing keys and data directory | The node, plus a backup off the phone | Rebuilding the node on a new device |
| Key passphrase | Off the phone, in two places | Opening the sealed keys and checkpoint key |
| Next-key kit (`rf_rotate_keys.py prepare --kit`) | Off the phone, in two places, then deleted from it | Rotating to new keys if the current ones are lost or stolen (`rotate --recovery`), without them |
| Checkpoint key (`checkpoint_key.pem`, sealed) | The node, plus a copy next to the key kit | Continuing to submit to witnesses without asking each one to accept a new key |
| `rf-node-pins` branch | GitHub, every clone, every buyer's mirror | The published record itself |
| Repository | GitHub; source in every clone | Running the node and the verifier anywhere |

After losing the node, the maintainer restores the data directory on a new device
and continues. If the keys may have been exposed, the maintainer rotates with the
kit (`rotate --recovery` when the old keys are unusable). Buyers' pins, the
time-stamps and the witnesses then show which history is genuine.

## Not in place yet

- No second maintainer, and no written succession arrangement for the GitHub
  account, the domain or the node. Until there is one, a buyer's protection is the
  list above, not a promise of continued service.
- One node publishes the record. There is no second, independently operated node.
- The two approvals that changes to `main` need come from the maintainer's second
  account and one collaborator, so they are not an independent code review.

A pilot contract can add what this page cannot: a notice period, a hand-over of the
node's setup, and the right to run the node software for the customer's own records.
