# Test fixtures

Genuine evidence made by a RightsFrames node, so the tests check the verifier against what
it will really be given, not against data written to suit it.

`v5/` uses signature suite v5 (Ed25519 + ML-DSA-65) and `v6/` suite v6 (Ed25519 +
ML-DSA-87 + SLH-DSA-SHA2-256s). Each holds:

| File | What it is |
|---|---|
| `bundle.zip` | Ten ledger entries, four anchors, and a checkpoint one witness cosigned through anchor 3 |
| `witnessed.zip` | The same node's bundle through anchor 3 |
| `receipt.json` | Inclusion receipt for entry 2 |
| `consistency.json` | Append-only proof from anchor 1 to anchor 4 |
| `expected.json` | The anchor pins, key ids and witness key the tests check against |

They were made by `generate.py`, run in a RightsFrames-Termux checkout at commit
`b2a06575ad30`:

```
RF_SIGNATURE_SUITE=v6 python /path/to/generate.py tests/fixtures/v6
RF_SIGNATURE_SUITE=v5 python /path/to/generate.py tests/fixtures/v5
```

The keys are throwaway keys made for this and nothing else. A regenerated set has new
keys, so `expected.json` changes with it.
