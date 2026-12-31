# RightsFrames Agent Evidence Gate (opt-in)

| Part | What it does |
|---|---|
| `core/rf_agent_gate.py` | Signed one-time grants, policy digests, expiry, replay protection and revocation, written to the ledger in one transaction |
| `core/rf_agent_service.py` | The HTTP service: the ledger's API with the two routes below |
| `core/rf_agent_sdk.py` | A guard for a trusted Python tool adapter: asks the gate first, then records what was observed |
| `tools/rf_agent_sign.py` | Signs grants offline with an encrypted Ed25519 approval key |
| `tools/rf_agent_acceptance.py` | The end-to-end check below |

## Product capability

This code adds a **separately launched** FastAPI surface for collecting
cryptographically authorized *agent-intent evidence* in the existing RightsFrames
ledger. An authorized agent statement requires:

- a scoped RightsFrames v1 principal (`entries:write`);
- an Ed25519 grant from the configured approval key (not from the agent);
- an exact-match allowlist policy (agent, action, resource);
- a signed digest binding the specific event payload and current policy;
- a short expiry (maximum 300 seconds);
- a unique 128-bit nonce, consumed in the **same SQLite transaction** as the
  recorded evidence; and
- no prior use or revocation of that nonce.

A revocation endpoint requires `admin:principals`, and records revocation
atomically. The evidence record stores a digest of the event rather than its
contents to reduce accidental disclosure. It records the scoped API principal.

**No external agent tools are executed by this service.** It establishes a
fail-closed pre-execution authorization and evidence endpoint, not a universal
sandbox or attestation of what an agent actually did. Tool integrators must
call this gate before executing any separately authorized tool and must
implement their own safe execution and result attestation.

## Check it yourself

With the dependencies installed (`core/requirements.txt`), and without touching any ledger or
key of yours:

```
python tools/rf_agent_acceptance.py
```

It starts the service on this machine with temporary keys and a temporary ledger, and speaks
to it over HTTP. An unauthenticated write, a second use of a grant, another event than the
granted one, a revoked grant and a changed policy must all be refused; of six requests that
use one grant at the same moment, exactly one may pass. Then it anchors the ledger, and the
independent verifier must accept the entry's receipt and refuse a forged one. It ends with
`STATUS=FULL_HTTP_PASS` and writes a report. The test suite runs the same check on every
change, on Linux, Windows and macOS and inside Termux.

## Deployment (not automatic)

The opt-in application module is `core.rf_agent_service:app`. It extends the
existing hardened RightsFrames FastAPI application, without changing the
production default `core.app:app`, which `python -m core.serve` starts. It runs under uvicorn
itself, so without the limits on connections and slow clients that `core/serve.py` adds.

Bind locally unless a reviewed TLS gateway and network policy are in place:

```
python -m uvicorn core.rf_agent_service:app --host 127.0.0.1 --port 18888
```

Requires `RF_DATA_DIR` (a dedicated isolated deployment),
`RF_AGENT_APPROVER_PUBKEY` (PEM Ed25519 public key),
`RF_AGENT_POLICY_FILE` (operator-controlled JSON allowlist), and the existing
RightsFrames v1 principals and production requirements. No key or policy is
automatically generated for production. Example policy:

```
{"version":1,"rules":[{"agent":"review-bot","action":"read","resource":"invoice/42"}]}
```

The approver should sign grants in a different trust domain from the agent and
gateway. Library API: `core.rf_agent_gate.issue(private_key, policy, agent,
action, resource, event, ttl=120)`. Never distribute the approver's private key
to an untrusted agent. Avoid storing the private key in Android Downloads.

Routes, using existing scoped authentication:

- `POST /v1/agent/record` — `{token, agent, action, resource, event}`, requires
  `entries:write`. Responds with the ledger entry ID and hash on success.
- `POST /v1/agent/revoke` — `{nonce, reason}`, requires `admin:principals`.

Entries are not immediately receiptable: call the existing `POST /v1/anchors`
afterward, retain a pinned anchor externally, and retrieve the receipt at the
existing `GET /v1/entries/{entry_id}/receipt`.

## Limits and release gates

- Single issuer trust root and manual key replacement; no distributed revocation
  protocol or HSM support.
- Replays are denied rather than transparently returning the prior response.
- Grant expiration assumes system clocks within 30 seconds of actual time.
- Does not attest to external tool execution, truthfulness, or confidentiality
  of transmitted event bodies.
- Not independently audited, not certified, and no claim of SCITT interoperability.
- Before production use, have someone independent review the authorization model, the
  principals' scopes, the handling of the approval key and your integration.
