# Operating a node on a server

For whoever runs RightsFrames for a company, on machines of their own. What to set up, what to watch, and what to
do when something is wrong. The commands were run as they stand here, and `tests/server_edition.py` goes through
start, use, break-in, loss and new keys on every change, with compose and on Kubernetes. A node on a phone looks
after itself: see the [README](../README.md#termux-node-daily-anchor-and-pin).

- [What runs](#what-runs) · [Before you start](#before-you-start) · [Start](#start) · [The first day](#the-first-day) · [Let programs in](#let-programs-in)
- [Watch it](#watch-it) · [What people have to do](#what-people-have-to-do) · [Alarms](#alarms-and-what-to-do) · [Problems](#problems-that-status-names)
- [The data are lost](#the-data-are-lost) · [The power went out](#the-power-went-out) · [Somebody broke in](#somebody-broke-in)
- [Keys and the passphrase](#keys-and-the-passphrase) · [Upgrade](#upgrade) · [Move](#move-to-another-machine)
- [Settings](#settings) · [Sizes](#sizes) · [What this edition does not have](#what-this-edition-does-not-have)

## What runs

Two programs share one data directory, and everything that counts is kept from the one that can be reached.

| | API (`core/serve.py`) | Operator (`core/operate.py`) |
|---|---|---|
| Does | takes entries; hands out entries, receipts, proofs and bundles | signs, checks, backs up, publishes, restores for practice |
| Reached | by your programs | by nobody: it only calls out |
| Writes | the folder with the database | the whole data directory |
| Sees | no secret | the passphrase, the logins of the git server and the storage |

So whoever takes over the API can add entries and damage the ledger, but can neither sign nor publish, nor touch what
is signed. The operator compares the ledger with its own anchors before each new one. What fails is tried again after
5 minutes, then more seldom, up to once an hour.

## Before you start

1. **A machine** with Docker Engine 26 or newer and Docker Compose, or Kubernetes 1.29 or newer with block storage.
   Two processors and 2 GB of memory do for a million entries. Encrypt its disk, and keep its clock right (NTP): an
   anchor that would be older than the one before it is refused.
2. **An empty git repository** on another machine, for the published record. It never holds an entry. Let its server
   refuse forced pushes to, and the deletion of, the branch `rf-node-pins`, and make a token that can write to this
   repository and nothing else.
3. **Storage for backups** on another machine: whatever [rclone](https://rclone.org/overview/) can reach, or a mounted
   share. A bucket with versions or object lock keeps backups even from somebody who has its login.
4. **A passphrase** made by a machine, and two places for copies of it that are not this server. No key and no backup
   opens without it. Whoever has it and a backup has the keys.
5. **Ways out** through your firewall: names (53), the git server, the storage, and for time-stamps
   `timestamp.digicert.com`, `timestamp.sectigo.com`, `ocsp.digicert.com`, `ocsp.sectigo.com`, `ocsp.usertrust.com`,
   `crl3.digicert.com`, `crl.sectigo.com` and `crl.usertrust.com` (80 and 443). Without the internet, set `RF_TSA_URLS=` or name
   an authority of your own.

Let the git server and the storage have other administrators than the server, if you can. Then nobody holds all copies.

## Start

Take a release, not `main`, and [check it](EXTERNAL-VERIFICATION.md) before you build from it. You build the images
yourself: none are published.

### With Docker Compose

```bash
git clone --branch v0.9.0 https://github.com/cloydRightsFrames/RightsFrames-Termux.git
cd RightsFrames-Termux/deploy
cp settings.example .env
mkdir -m 700 secrets places
openssl rand -base64 32 > secrets/key_passphrase
```

Put the logins beside the passphrase:

| File in `secrets/` | What |
|---|---|
| `publish_token` | the git server's token, for `https://` |
| `publish_key`, `known_hosts` | instead of it, for `ssh://`: a private key, and the line `ssh-keyscan` gives for the server, compared with what its administrator says |
| `rclone.conf` | the login for the storage, as `rclone config` writes it |
| `ca.pem` | your company's certificate authority, if the git server's certificate is from it |

`rclone.conf` for an S3 bucket:

```ini
[s3]
type = s3
provider = AWS
region = eu-central-1
access_key_id = …
secret_access_key = …
```

Say in `.env` where to publish and where backups go. `RF_ANCHOR_EVERY=1h` is a good choice: what no anchor covers yet is
what a loss can take and an intruder can change.

```ini
RF_PUBLISH_TO=https://git.example.com/audit/record.git
RF_PUBLISH_TOKEN_FILE=/secrets/publish_token
RF_BACKUP_TO=s3:bucket/rightsframes
RF_ANCHOR_EVERY=1h
```

The containers run as user 10001, who must own the secrets:

```bash
chmod 600 secrets/*
sudo chown -R 10001:10001 secrets places
docker compose up --build --detach --wait
docker compose exec operator python -m core.operate status
```

After some seconds the last command says:

```
ok   record      4 entries, 1 anchors; looked 6 seconds ago
ok   published   anchor #1, 7 seconds ago
ok   backup      anchor #1, 8 seconds ago, on s3:bucket/rightsframes
ok   drill       restored for practice 6 seconds ago
```

If something is wrong, it says what and ends with exit code 4: see [Problems](#problems-that-status-names).

The API listens on `127.0.0.1:8000`. Your own proxy in front of it adds TLS:

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 300s;  # a bundle of a large record takes a while to make
}
```

Then name it in `.env`, and run `docker compose up --detach --wait` again. A proxy on the same machine reaches the
container from one of Docker's networks. If it is not named, all clients count as one, and one that tries wrong tokens
locks out the others.

```ini
RF_ALLOWED_HOSTS=rightsframes.example.com,127.0.0.1,localhost
RF_TRUSTED_PROXIES=172.16.0.0/12
```

### On Kubernetes

Build both images, push them to your registry, and name them in `deploy/kubernetes.yml`:

```bash
docker build -f core/Dockerfile --target api -t registry.example.com/rightsframes-api:0.9.0 .
docker build -f core/Dockerfile --target operator -t registry.example.com/rightsframes-operator:0.9.0 .
```

Fill in the ConfigMap in that file, let your Ingress and Prometheus through its NetworkPolicy, make the same `secrets/`
folder as above, and:

```bash
kubectl apply -f deploy/kubernetes.yml
kubectl -n rightsframes create secret generic rightsframes --from-file=secrets/
kubectl -n rightsframes rollout status statefulset/rightsframes
```

The rest of this page says `docker compose exec operator`. On Kubernetes, that is:

```bash
kubectl -n rightsframes exec rightsframes-0 -c operator -- python -m core.operate status
```

### Without containers

`python -m core.serve` and `python -m core.operate` run on any Linux with Python 3.12, git and rclone. But on one
machine under one user nothing keeps the API from the passphrase, and then a break-in there is a break-in everywhere.
What keeps them apart in `deploy/` are the mounts of the two containers.

## The first day

1. **Take the passphrase to its two places,** then read one copy back.
2. **Make the next keys, and take them off the server.** They are the only way to shut out somebody who has stolen
   the keys in use ([why](CONTINUITY.md#if-the-next-key-kit-is-lost)):

   ```bash
   docker compose exec operator python tools/rf_rotate_keys.py prepare --kit /places/rf-kit-1
   docker compose exec operator python -m core.operate anchor
   docker compose exec operator python tools/rf_rotate_keys.py check-kit --kit /places/rf-kit-1
   ```

   The folder is `deploy/places/rf-kit-1` on the machine. Keep it in two places, and delete it here. On Kubernetes, use
   `/tmp/rf-kit-1` and fetch it with `kubectl -n rightsframes cp -c operator rightsframes-0:/tmp/rf-kit-1 rf-kit-1`.
3. **Give the newest anchor to whoever is to rely on the record,** by a way that does not go through this server: its
   number and hash are the last line of `node-pins.jsonl` in the published repository. With it, their check no longer
   depends on you.
4. **Set up the alarms and the check from outside,** next section but one.

## Let programs in

Each program gets a principal of its own, with the [scopes](API-V1.md#tokens) it needs:

```bash
docker compose exec operator python tools/rf_principal.py create --id billing --scopes entries:write --expires-in-days 365
docker compose exec operator python tools/rf_principal.py create --id prometheus --scopes metrics:read
docker compose exec operator python tools/rf_principal.py list
```

A program that writes should send an [`Idempotency-Key`](API-V1.md#write-exactly-once) with each request, so that it can
send again after a timeout, and keep `id` and `entry_hash` of the answers until an anchor covers them: that is its proof
in the meantime.

## Watch it

**From inside.** Prometheus reads `/v1/metrics`, and [`deploy/prometheus-rules.yml`](../deploy/prometheus-rules.yml) has
the alarms. The job must be called `rightsframes`:

```yaml
rule_files: [rightsframes-rules.yml]
scrape_configs:
  - job_name: rightsframes
    metrics_path: /v1/metrics
    authorization: {credentials_file: /etc/prometheus/rightsframes_token}
    static_configs:
      - targets: ["127.0.0.1:8000"]
```

Without Prometheus, run `python -m core.operate status --json` from a job of your own, and alarm when it does not end
with 0.

**From outside.** Whoever takes over the API can make its metrics lie, but not the published record. So check that once
a day, on a machine that others look after:

```bash
git clone --branch rf-node-pins https://git.example.com/audit/record.git record
python tools/rf_buyer_check.py --repo record --branch rf-node-pins --skip-github --skip-demo --max-age-hours 30
```

The second command fetches what is new and ends with 0 only if nothing published was ever changed, every signature and
proof holds, and the newest anchor is at most 30 hours old. Give the next run the commit that this one names
(`--since`). It needs `pip install --require-hashes -r tools/requirements-buyer-check.txt`.

## What people have to do

| When | What |
|---|---|
| Every day | nothing: signing, backups, publishing, erasing what is due and practice restores go by themselves |
| An alarm goes off | the [next section](#alarms-and-what-to-do) |
| Every month | build the images anew, for the security updates of Debian: `docker compose build --no-cache`, then `docker compose up --detach --wait` |
| Every three months | read `rf_principal.py list`, and revoke what nobody needs any more |
| Every year | [rehearse a loss](#rehearse-it) with the copy of the passphrase; [renew the keys](#keys-and-the-passphrase) |
| A release comes out | read [CHANGELOG.md](../CHANGELOG.md), then [upgrade](#upgrade); at once if it closes a security hole |
| Somebody leaves who knew a secret | revoke their tokens; [change the passphrase](#change-the-passphrase) and the two logins |

## Alarms, and what to do

`docker compose logs api` and `docker compose logs operator` say more about each of them, one JSON object a line.

| Alarm | What it means | What to do |
|---|---|---|
| `RightsFramesRecordDamaged` | An entry or an anchor is not what it was. | Stop both containers, change nothing on the volume. It is a [break-in](#somebody-broke-in) until you know better; a dying disk looks the same. Both ways lead over the newest backup, which was proven when it was made. |
| `RightsFramesNotChecked` | The full check has not come to an end for more than an hour. | Look for `check` in the log of the API, then at processor and disk of the machine. Nothing is wrong with the record as far as anybody knows, but nobody has looked. |
| `RightsFramesNothingSigned` | There are entries, and no anchor for more than 26 hours. | `status` names the problem, mostly `record`. After fixing it, `python -m core.operate anchor` signs at once. |
| `RightsFramesOperatorSilent` | The operator has not looked for two hours. | `docker compose ps`, its log, and `docker compose up --detach --wait`. |
| `RightsFramesOperatorProblem` | Something has been wrong for an hour. | The [table of problems](#problems-that-status-names), by the name in `problem`. |
| `RightsFramesNotPublished` | For 14 hours nobody outside could see the new anchors. | Problem `publish`, or `backup`: an anchor waits up to 12 hours for one. |
| `RightsFramesNoBackup` | A backup place has been behind the record for more than a day. | Problem `backup`. If the machine is lost now, the record may end. |
| `RightsFramesDrillFailed` | No practice restore has worked for 45 days, or the last one failed. | `python -m core.operate drill` says why. Take this one seriously: it is the alarm that the backups are of no use. |
| `RightsFramesDown` | The API does not answer. | `docker compose ps` and its log. `/readyz` answers 503 with a reason: the ledger does not open, or less than 64 MiB are free. |
| `RightsFramesErrors` | A request ended with an error of the server itself. | The log has a line with the `request_id`, and the reason. If it is a flaw of ours, [tell us](../SUPPORT.md). |
| `RightsFramesOverloaded` | Requests are turned away with 503 for ten minutes. | They were not carried out, and programs should send them again after `Retry-After`. Let fewer clients export or prove at a time, and write in batches. |
| `RightsFramesTokensTried` | Somebody keeps sending wrong tokens. | `client` in the log is where from. Often it is a program of yours with an old token; if not, shut that address out in front of the API. |
| `RightsFramesDiskFull` | Soon a backup will not fit any more. | Make the volume larger. Writes stop with 507 when it is full; nothing breaks. |
| `RightsFramesPrivateOverdue` | [Personal data](PERSONAL-DATA.md) that should be erased is still there after a day. | Problem `erase`, or the operator does not run. This one may have a legal deadline. |

## Problems that `status` names

| Problem | What it says | What to do |
|---|---|---|
| `record` | The operator refuses to sign. "Does not verify": the ledger contradicts what was signed. "Two histories": another node with the same keys has published, or somebody changed the pins. "Goes on to anchor #…": this node is older than the published record. | The first two are a [break-in](#somebody-broke-in) until you know better. The third comes after restoring an old backup, or when a second node runs with the same data: stop one, or restore the newest backup. |
| `publish` | The git server cannot be reached, refuses the token, or refused the push. | Its message is in the text. Nothing is lost, everything is published later. If the branch was deleted there, it is published again: find out who did that. |
| `backup` | A place cannot be reached, is full, or a copy read back different. | Fix the login or the place; the next try comes by itself. After 12 hours the anchors are published without one (`RF_BACKUP_FIRST`). |
| `drill` | The newest backup could not be restored. | Run `python -m core.operate drill`, and look at the storage. Then `python -m core.operate anchor` makes a new backup. |
| `timestamps` | No authority has stamped the newest anchor. | Mostly the firewall or the authority. It is caught up with; the stamp then says a later time. |
| `witnesses` | Fewer witnesses than wanted cosigned ([WITNESSING.md](WITNESSING.md)). | "Contradicts" is serious: the witness has seen another history. Everything else passes. |
| `copies` | One of `RF_PUBLISH_COPIES` cannot be reached, or has another file under the same name. | The second is no accident: files of the record never change. Compare them with the git server. |
| `proofs` | A proof that nothing before an anchor changed could not be made. | Treat it like `record`. |
| `receipts` | The ledger's root could not be signed for COSE receipts. | The text says why. JSON receipts work all the same. |
| `erase` | Private parts were erased, but somebody reads the ledger all the time, so that old pages are still in its log. | Find the program that keeps a transaction open. The operator tries again. |
| `operator` | A round broke off, began long ago, or there was none for 20 minutes. | Its log. "Perhaps for want of memory": give it more. |

## The data are lost

The volume is empty, the disk is dead, the machine is gone.

1. Take a machine, a checkout and `.env` as before, and the secrets from where you keep them.
2. Say in `.env` where the backups are, and start:

   ```ini
   RF_RESTORE_FROM=s3:bucket/rightsframes
   ```

   ```bash
   docker compose up --build --detach --wait
   docker compose exec operator python -m core.operate status
   ```

   On Kubernetes the setting is in the ConfigMap: apply it, then `kubectl -n rightsframes delete pod rightsframes-0`.

The newest backup is fetched, opened, checked against the published record and put in place before anything else runs.
A restore that broke off is repeated from the start. The setting may stay: it does nothing while there is a node.

**What is missing:** the entries since the newest anchor, so at most what came in during `RF_ANCHOR_EVERY` and the minute
after it. Have your programs send again what they wrote in that time, with the same `Idempotency-Key`: what the node
still has is not written twice. Personal data that were erased since the backup are back: [erase them again](PERSONAL-DATA.md#what-erasing-cannot-do).

**It says that the published record goes on to a later anchor:** then there is a newer backup, in another place or under
an older version of the file. If there is none, this record cannot be continued. Let a new one begin on another
branch (`RF_PUBLISH_BRANCH`), and tell those who rely on it; what was published stays valid.

An empty volume without `RF_RESTORE_FROM` never becomes a new node by accident: where a record is published already, it
refuses to start.

### Rehearse it

Once a year, on any machine with Docker, and with the copy of the passphrase from the safe instead of the one on the server.
It may even be the server itself: the running node is not touched, and the rehearsal can neither sign nor publish.

```bash
sed 's,^#*RF_RESTORE_FROM=.*,RF_RESTORE_FROM=s3:bucket/rightsframes,' .env > rehearsal.env
RF_SETTINGS=rehearsal.env docker compose --project-name rehearsal run --rm prepare
docker compose --project-name rehearsal down --volumes
```

It worked if the second command says `restored to /data`.

## The power went out

Start the machine. Docker starts the containers, and the node finds out by itself what was interrupted: an anchor that
was half written is finished or taken back, and the ledger says so. Whatever was answered with 201 is there. If an entry
is not, please [tell us](../SUPPORT.md): [`tests/test_power_loss.py`](../tests/test_power_loss.py) looks for exactly that
in some 9,000 states of the disk. It relies on a disk that has written what it says it has written. Some cheap ones, and
virtual disks whose write-back cache ignores flushes, have not.

## Somebody broke in

**First stop both,** so that nothing is signed that they have added. Your programs keep what they cannot send:

```bash
docker compose stop
```

**Into the API only?** They could read all entries, private parts among them, and the signing keys, but those sealed.
They could add entries, and change or remove what no anchor covered yet. What is signed, published and backed up is out
of their reach. **Into the operator, or the machine?** Then they have the passphrase and both logins too: take away the
login at the git server and the one at the storage now, before anything else, so that nobody publishes or deletes with
them.

Then come back beside the old volume, which stays as it is, as evidence:

1. Add to `.env`:

   ```ini
   COMPOSE_PROJECT_NAME=rightsframes-2
   RF_RESTORE_FROM=s3:bucket/rightsframes
   ```

2. Fetch the kit with the next keys, and put it into `places/`. This restores the newest backup, and changes to keys that
   were never on the server. From this anchor on, nothing that the old keys sign verifies:

   ```bash
   docker compose run --rm operator python tools/rf_rotate_keys.py rotate --recovery --kit /places/rf-kit-1 --new-kit /places/rf-kit-2
   docker compose up --detach --wait
   docker compose exec operator python -m core.operate anchor
   ```

3. Take the new kit off the server. [Change the passphrase](#change-the-passphrase) if they could have seen it.
4. Renew the token of every principal, and revoke those you do not know:

   ```bash
   docker compose exec operator python tools/rf_principal.py list
   docker compose exec operator python tools/rf_principal.py rotate --id billing
   ```

5. Have your programs send again what they wrote since the last anchor.
6. Entries that the intruder added before an anchor stay in the record, like everything in it. Append one that says which
   ones they are.
7. If there are private parts, somebody may have read personal data. In the European Union you then have
   [72 hours](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng#art_33) to report it.

On Kubernetes, `kubectl -n rightsframes scale statefulset rightsframes --replicas=0` stops both. Keep the old volume by
setting `persistentVolumeReclaimPolicy: Retain` on it before you delete the claim `data-rightsframes-0`. The restored node
starts with the old keys, so rotate as soon as it runs.

If they have published an anchor of their own with your keys, the record ends before it, as
[CONTINUITY.md](CONTINUITY.md#if-the-phone-is-lost-or-stolen) describes.

## Keys and the passphrase

**Renew the signing keys** once a year, and whenever you are in doubt. Bring the kit from its place, then:

```bash
docker compose exec operator python tools/rf_rotate_keys.py rotate --kit /places/rf-kit-1 --new-kit /places/rf-kit-2
docker compose exec operator python -m core.operate anchor
```

Take `rf-kit-2` to where `rf-kit-1` was, and delete both here. Everything signed before stays valid. A lost kit can be
replaced after a public wait: [CONTINUITY.md](CONTINUITY.md#if-the-next-key-kit-is-lost).

### Change the passphrase

```bash
openssl rand -base64 32 > secrets/key_passphrase.new
chmod 600 secrets/key_passphrase.new && sudo chown 10001:10001 secrets/key_passphrase.new
docker compose stop operator
docker compose run --rm --env RF_KEY_PASSPHRASE_FILE=/secrets/key_passphrase.new operator \
    python tools/rf_seal_keys.py --old-passphrase-file /secrets/key_passphrase
sudo mv secrets/key_passphrase secrets/key_passphrase.old
sudo mv secrets/key_passphrase.new secrets/key_passphrase
docker compose up --detach --wait
docker compose exec operator python -m core.operate anchor
```

- Backups from before still open with the old one only. Keep it, away from the server, until they are gone. If somebody
  has seen it, delete those backups once a new one exists, and renew the signing keys, which are in them.
- The kit has the old one too. Put it into `places/` and seal it again:
  `docker compose run --rm operator python tools/rf_seal_keys.py --data-dir /places/rf-kit-1 --old-passphrase-file /secrets/key_passphrase.old`

**Keys in a device** (HSM, cloud key service): [EXTERNAL-SIGNERS.md](EXTERNAL-SIGNERS.md).

## Upgrade

```bash
docker compose exec operator python -m core.operate anchor
git fetch --tags && git checkout v0.9.1
docker compose up --build --detach --wait
docker compose exec operator python -m core.operate status
```

The first command makes a backup that holds everything up to now. Programs see some seconds without an answer. On
Kubernetes, build and push the new images, and apply the file with their names.

- Data of every release since 0.1.3 are taken over as they are (`tests/upgrades.py` proves it on every change). Nodes of
  0.3.0 and older seal their keys first: `tools/rf_seal_keys.py`.
- **There is no way back.** An older release may not read what a newer one has written, and once the newer one has
  published an anchor, a backup from before it is behind the record. If an upgrade goes wrong, stop, and
  [tell us](../SUPPORT.md).

## Move to another machine

Sign and back up a last time, stop the old node for good, then go on as if [the data were lost](#the-data-are-lost):

```bash
docker compose exec operator python -m core.operate anchor
docker compose down
```

Never let two run on the same data. The second one refuses to sign as soon as the first has published, but what
programs wrote to it would be lost.

## Settings

`core/operate.py` lists every setting of the operator, `core/serve.py` those of the API's server. These are the others:

| Setting | For | What it does |
|---|---|---|
| `RF_DATA_DIR` | both | the data directory (`/data`) |
| `RF_ALLOWED_HOSTS` | API | the names in `Host` that it answers to, by comma (`127.0.0.1,localhost`) |
| `RF_ALLOWED_ORIGINS` | API | web pages that may call it from a browser (none) |
| `RF_HEALTH_CACHE_SECONDS` | API | how long all callers of `/health` share a check (5; at most 300) |
| `RF_IDEMPOTENCY_DAYS` | API | how long an `Idempotency-Key` is remembered (30) |
| `RF_EXPORT_DIR` | API | where bundles are made before they are sent |
| `RF_API_KEY` | API | one key for the calls from before v1; leave it out |
| `RF_ANCHOR_AUTO_REPAIR` | API | `off`: do not repair the end of the anchor log at the start. Beside an operator it never does |
| `RF_SIGNATURE_SUITE` | operator | keys of a new node: `v6` (Ed25519, ML-DSA-87, SLH-DSA) or `v5` (Ed25519, ML-DSA-65) |
| `RF_PQ_SIGNING` | operator | `on`: refuse to sign without post-quantum signatures (`auto`) |
| `RF_KEY_PASSPHRASE` | operator | the passphrase itself, if there can be no file |
| `RF_REQUIRE_SEALED_KEYS` | operator | `1`, which it sets by itself: keys that are not sealed are refused |
| `RF_ED25519_SIGNER_COMMAND`, `RF_MLDSA65_SIGNER_COMMAND`, `RF_MLDSA87_SIGNER_COMMAND`, `RF_SLHDSA_SIGNER_COMMAND`, `RF_CHECKPOINT_SIGNER_COMMAND` | operator | programs that sign with a key in a device ([EXTERNAL-SIGNERS.md](EXTERNAL-SIGNERS.md)) |
| `RF_AGENT_APPROVER_PUBKEY`, `RF_AGENT_POLICY_FILE` | API | the [agent gate](AGENT-GATE.md); it is off without them |
| `RF_SETTINGS`, `RF_SECRETS`, `RF_PLACES`, `RF_LISTEN`, `RF_API_IMAGE`, `RF_OPERATOR_IMAGE` | compose | other places for `.env`, `secrets/` and `places/`, the address to listen on, images that are built already |
| `RCLONE_CONFIG`, `GIT_SSL_CAINFO` | operator | rclone's logins, and the authority of the git server's certificate |

A setting that cannot be used stops the program at its start, with the name of it (exit code 2).

## Sizes

Measured numbers are in [VALIDATION.md](VALIDATION.md#how-large-a-record-can-get). To plan with:

| What | Takes |
|---|---|
| A million entries of ordinary size | 460 MB in the ledger; 5 s for a full check; half a minute for a backup with its proof |
| An anchor | 48 KB in the data directory, about 100 KB in the published repository |
| An anchor every hour, day and night | 420 MB a year in the data directory, up to 900 MB in the repository |
| An anchor a day | 18 MB and 27 MB a year |
| A backup of a million entries | 115 MB, a whole one after each anchor. The newest 14 stay, the last ones of 14 days and the first ones of 12 months. With a large record and an anchor every hour, `RF_BACKUP_FIRST=off` makes one a day instead |
| Free disk | twice the data directory, for the moment that a backup takes |

Entries cannot be deleted. When a record has become too large for you, begin a new one with an entry that names the last
anchor of the old one, and keep the old one to read.

## What this edition does not have

- **No second node that takes over.** One process writes to a ledger. A restart takes seconds, a restore about half a
  minute for a million entries plus the download, and programs that send again lose nothing meanwhile.
- **No users, no single sign-on, no web page.** Programs have tokens; people use the command line of the server.
- **No limits per program,** other than on wrong tokens. One that floods the API slows down the others.
- **No images to download and no hosted service.** You build it and you run it.
- **No independent audit,** and nobody known who runs it at a large company yet. [VALIDATION.md](VALIDATION.md) says what
  each claim rests on.
