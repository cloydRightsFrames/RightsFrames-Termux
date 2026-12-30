# RightsFrames API v1

How programs append to the record, read it, and take proofs from it. [`openapi.json`](openapi.json) is the
contract: every path, field and status, made from the code (`python tools/rf_openapi.py check` in the tests).
This page says what a contract cannot.

- [Start the server](#start-the-server) · [Tokens](#tokens) · [Endpoints](#endpoints)
- [Personal data](#personal-data) · [Write exactly once](#write-exactly-once) · [Many entries](#many-entries) · [Errors](#errors)
- [Limits](#limits) · [Watch the node](#watch-the-node) · [What may change](#what-may-change)

## Start the server

```bash
export RF_DATA_DIR=~/rightsframes-data
python tools/rf_principal.py create --id ops --scopes admin:principals,ledger:read --token-file ops.token
python -m core.serve
```

It listens on `127.0.0.1:8000`. `core/serve.py` lists its settings: address, TLS, trusted proxies, connections,
log. One server process per data directory. `uvicorn core.app:app` works too, without the limits of `core.serve`.

## Tokens

A request carries `Authorization: Bearer rfp1.<principal>.<secret>` (the scheme name in any case) or
`X-API-Key: rfp1.<principal>.<secret>`. Give each program a principal of its own: the ledger then says who wrote
what, and one can be shut out without the others.

| Scope | Allows |
|---|---|
| `entries:write` | append entries |
| `ledger:read` | read entries and anchors, have the record checked, take receipts and consistency proofs |
| `anchor:create` | sign where the record ends now |
| `evidence:export` | take the whole record with it |
| `private:read` | read the private parts of entries |
| `private:erase` | erase them |
| `metrics:read` | read the metrics |
| `admin:principals` | create, renew and revoke principals |

The first token comes from `tools/rf_principal.py` on the machine with the data directory, later ones from there or
from `POST /v1/principals`. A token is shown once: the node keeps only a salted PBKDF2-SHA256 hash of its 256-bit
secret.

- **End:** `expires_in_days` (1 to 3650) when it is made. Without it a token has no end.
- **Renewal:** `POST /v1/principals/{id}/token` gives a principal a new token. With `overlap_seconds` (up to 7 days)
  the old one stays valid that long, so that a program can change over without an interruption.
- **Revocation** counts from the next request on, and for good: the name is never used again. The last principal
  that can manage others and can still get in cannot be revoked.

Every creation, renewal and revocation commits together with its `auth.principal.*` entry in the ledger. Principals
live in `ledger.db`; a `principals.db` from before 0.4 is moved there once and renamed `principals.db.migrated`.

Ten wrong tokens in 60 seconds from one client (one IPv4 address, one /64 of global IPv6) and it gets 429 for the
rest of that minute. A token that the server has seen before still gets in, so nobody can lock out a neighbour.
Behind a proxy, name it in `RF_TRUSTED_PROXIES`, or all clients count as one.

## Endpoints

| Method | Path | Scope | Notes |
|---|---|---|---|
| POST | /v1/entries | entries:write | append one entry |
| POST | /v1/entries/batch | entries:write | append 1 to 1000 entries: all of them or none |
| GET | /v1/entries/{id} | ledger:read | one entry, as stored |
| GET | /v1/entries/{id}/private | private:read | its private part (`rf.disclosure.v1`); 404 when it has none or it was erased |
| POST | /v1/private/search | private:read | the private parts about one `subject`; go on with `next_after_id` until it is null |
| POST | /v1/private/erase | private:erase | erase private parts by `entry_ids`, by `subject`, or all that are `due` |
| GET | /v1/entries/{id}/receipt?anchor_seq | ledger:read | `rf.receipt.v1` inclusion receipt; 409 until a v4 or later anchor covers the entry |
| GET | /v1/ledger/head | ledger:read | number of entries, hash of the last one, number of anchors |
| GET | /v1/ledger/entries?after_id&limit | ledger:read | a page; go on with `next_after_id` until it is null |
| GET | /v1/ledger/verify?max_age | ledger:read | full check of ledger and anchors, or one made in the last `max_age` seconds |
| GET | /v1/anchors?after_seq&limit | ledger:read | a page; go on with `next_after_seq` until it is null |
| POST | /v1/anchors | anchor:create | check the record and sign where it ends |
| GET | /v1/anchors/{seq}/consistency?to_seq | ledger:read | `rf.consistency.v1` append-only proof from anchor `seq` to `to_seq` (default: the newest), without entries |
| GET | /v1/evidence/export | evidence:export | `rf.evidence.v1` to `v4` bundle (zip); 409 before the first anchor, 507 when the record is larger than a bundle can hold ([limits](EVIDENCE-BUNDLE-SPEC.md#size-limits)) |
| GET | /v1/metrics | metrics:read | for Prometheus |
| GET | /v1/principals | admin:principals | all principals, nothing secret |
| POST | /v1/principals | admin:principals | a new one and its token |
| POST | /v1/principals/{id}/token | admin:principals | a new token |
| DELETE | /v1/principals/{id} | admin:principals | revoke |
| GET | /livez | none | the process answers |
| GET | /readyz | none | 200 if the ledger opens and the disk has 64 MiB free, else 503 |
| GET | /health | none | what the last full check found; always 200, the status is in the answer |
| POST | /entries, /anchor | none | from before v1, with the one key in `RF_API_KEY`; deprecated |

`payload` is a JSON object when you append. Read back from `/v1/ledger/entries` and `/v1/entries/{id}` it is a
string: the canonical JSON from which the hash was made, byte for byte.

Appends write an `audit.api` entry (principal, action, digest of the request) in the same transaction, just before
the entry. Anchors, exports and reads of private parts write theirs first and then act, so that the intent is in the
ledger even if the action fails. Other reads are not recorded.

`entry_type` is one line of visible text, such as `payment.approved`, without a blank at either end. The types that
the node gives its own entries are refused (422), so that no client can write an entry that looks as if the node had
said who did something: `agent.authorization.accepted`, `agent.authorization.revoked`, `agent.execution.observed`,
`audit.api`, `audit.cli`, `auth.principal.created`, `auth.principal.revoked`, `auth.principal.rotated`,
`auth.store.migrated`, `honeypot.canary`, `honeypot.commitment`, `honeypot.interaction`,
`maintenance.anchor_log.repaired`, `node.backup`, `node.backup.drill`, `oversight.closed`, `oversight.run`,
`oversight.start`, `private.erased` and `system.bootstrap`. Entries from before 0.9.0 were not held to this: there, go
by the `audit.api` entry right before a client's entries, which says how many they are and has a digest of them.

## Personal data

What may have to be deleted one day does not belong in `payload`. Send it as `private`:

```json
{"entry_type": "loan.decided", "payload": {"approved": true},
 "private": {"content": {"name": "Ada Lovelace"}, "subject": "customer-4711", "erase_after_days": 3650}}
```

The ledger then gets `{"approved":true,"private_sha256":"…"}`, a salted digest, and the node keeps the rest beside it.
`subject` finds everything about somebody again, to show it or to erase it. Nothing inside `private` is ever in the
ledger, a bundle, a receipt, the metrics or the log. [PERSONAL-DATA.md](PERSONAL-DATA.md) has the whole picture.

## Write exactly once

A network can lose the answer to a request that was carried out. Send `Idempotency-Key` (8 to 128 of
`A-Z a-z 0-9 . _ -`, a new one for each thing you want to write), and after a timeout send the same request with the
same key again:

- If the first one was carried out, nothing is written and you get its answer again: 200 and
  `Idempotent-Replay: true` instead of 201.
- If not, it is carried out now.
- The same key with a different request is 409.

The entries, their audit entry and the record of the key commit in one transaction, so that a crash at any moment
leaves all of them or none. A key is remembered for 30 days (`RF_IDEMPOTENCY_DAYS`).

A 201 means that the entry is on the disk (`synchronous=FULL`): a power loss after it does not take it back.

## Many entries

Requests that arrive together share one commit, so more clients at a time give more entries a second. For bulk,
`/v1/entries/batch` is faster still: one request, one audit entry, up to 1000 entries. [VALIDATION.md](VALIDATION.md#how-large-a-record-can-get)
has measured numbers.

## Errors

Every error is JSON with `detail`, a sentence for a person; go by the status. Every answer has `X-Request-ID`, the
number of the request in the log of the node. If you send one (up to 64 of `A-Z a-z 0-9 . _ -`), it is kept.

| Status | Means | Then |
|---|---|---|
| 400, 422 | the request is wrong; 422 says which fields | do not send it again as it is |
| 401 | no token, or not a valid one: wrong, ended or revoked | get a new one |
| 403 | the token lacks the scope | |
| 404 | there is no such thing | |
| 408 | the request body took longer than 60 seconds | |
| 409 | it does not fit the state of the node; `detail` says why | |
| 413 | the request is over 393,216 bytes | split it |
| 429 | too many wrong tokens from this client | wait for `Retry-After` |
| 500 | the node failed | its log has more under `request_id` |
| 503 | the node is busy; nothing was done | wait for `Retry-After`, then send it again |
| 507 | the disk of the node is full, or the record is too large to export; nothing was written | |

Error answers never repeat what was sent.

## Limits

| What | Limit |
|---|---|
| Request | 393,216 bytes, within 60 seconds |
| Payload of an entry | 262,144 bytes as canonical JSON |
| `entry_type` | 128 characters |
| Batch | 1000 entries |
| Page | 1000 entries or anchors, and 4 MiB; one entry always fits |
| At a time | 512 connections (`RF_MAX_CONNECTIONS`), 4 exports, 8 waiting checks, 51 proofs; beyond that 503 |

A bundle is written to `RF_EXPORT_DIR` (by default the directory for temporary files) before it is sent, and removed
after. That directory needs room for the bundle, which is about as large as `ledger.db` and `anchors.jsonl` compressed.

## Watch the node

- `/livez`: restart the process if this fails.
- `/readyz`: send no requests while this fails.
- `/health`: alarm if `status` is `degraded` or `checked_at` is old. The check reads the whole record, so all callers
  share one, a large record is checked in a process of its own at low priority, and checks take a tenth of the time
  at most. `checking` means that the first one after the start is not over yet.
- `/v1/metrics`: requests and their duration by route and status, refused tokens, entries, anchors, entries that no
  anchor covers, the time of the newest anchor, private parts that are overdue for erasing, the last check, sizes, free
  disk, memory, the release. With `core/operate.py` beside the server, also what it has published and backed up, its
  last drill, and what is wrong since when.
- `RF_LOG=json`: one JSON object a line, one line a request: time, request id, client, principal, method, route,
  status, milliseconds. Never a token, a payload or a query.

[OPERATIONS.md](OPERATIONS.md) says what to alarm on and what to do then.

## What may change

Within v1, endpoints, fields and scopes are added, and the second number of `info.version` in the contract rises.
Nothing that exists is renamed, removed or given another meaning. So: ignore fields that you do not know.
