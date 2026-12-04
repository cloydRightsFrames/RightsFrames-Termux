# External signers: signing keys in an HSM, KMS or other device

By default a RightsFrames node signs anchors with private key files in its data
directory, sealed at rest when `RF_KEY_PASSPHRASE` is set. With an external signer,
either private key, or both, stays in a device you control. The node holds only the
public key exported from that device.

## Configure

| Variable | Key |
|---|---|
| `RF_ED25519_SIGNER_COMMAND` | Ed25519 |
| `RF_MLDSA65_SIGNER_COMMAND` | ML-DSA-65 (FIPS 204) |

For each role you configure:

1. Put the device's public key, as SubjectPublicKeyInfo PEM, at
   `signing_key.pub.pem` (Ed25519) or `signing_key_mldsa65.pub.pem` (ML-DSA-65) in the
   data directory.
2. Remove the private key file for that role from the data directory. The node
   refuses to start with both a key file and a signer command, because it could not
   tell which one is meant.
3. Set the variable to the command that signs with the device, for example
   `/opt/rf/sign-with-hsm --slot 1 --label rf-mldsa65`.

The command line is split as a shell would split it, but it runs without a shell.

The device's key must be the ledger's key. The node refuses a public key whose id
differs from `signing_key.id`. To move an existing ledger to new keys held in a
device, use a key rotation (see the limits below).

## Protocol

For every signature the node runs the command once. It writes one JSON object to
the command's standard input:

```json
{"schema": "rf.sign-request.v1", "algorithm": "ml-dsa-65", "key_id": "mldsa65:…",
 "message_b64": "…", "context_b64": "…", "external_mu_b64": "…"}
```

- `algorithm`: `ed25519` or `ml-dsa-65`.
- `message_b64`: the bytes to sign. For anchors this is the 64-character ASCII
  anchor hash.
- `context_b64` (ML-DSA-65 only): the FIPS 204 context string, such as `rf.anchor.v5`
  or `rf.key-rotation.v1`.
- `external_mu_b64` (ML-DSA-65 only): the FIPS 204 message representative
  `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || M, 64)` for this public
  key, context and message. A device that signs a precomputed mu (often called an
  "external mu" mode) signs this value. A device that takes a message and a context
  signs those instead. Both produce the same standard ML-DSA-65 signature.

The command must print one JSON object, `{"signature_b64": "…"}`, and exit with status
0. Any other exit status, malformed output, a response over 64 KiB, or no answer
within 60 seconds is an error, and no anchor is written.

## What the node checks

- **Every returned signature.** The node verifies it with the public key before using
  it. A faulty, misconfigured or substituted device therefore cannot put a bad
  signature in the anchor log.
- **The mu computation.** The tests check it against the FIPS 204 implementation in
  `cryptography` (`sign_mu` and `verify_mu`), in both directions, for empty, typical
  and 255-byte context strings. The stub device in `tests/test_external_signer.py`
  signs every ML-DSA-65 anchor from mu, as an external-mu device does.
- **The key identity.** The public key file must hash to the ledger's key id.

## Limits

- **No real device tested.** RightsFrames has not been tested against any HSM or KMS.
  The protocol is deliberately small so that a wrapper around a vendor's CLI or SDK
  stays short. Test your wrapper against `tests/test_external_signer.py` before
  using it in production.
- **ML-DSA support varies.** Check that your device supports ML-DSA-65 with a context
  string, or an external-mu mode, before choosing it.
- **No rotation yet.** Key rotation (`tools/rf_rotate_keys.py`) refuses to run while
  an external signer is configured: the next keys would have to be generated in the
  device, which the tool cannot do yet. Rotate with file keys first, then move the new
  keys into the device.
- **The device signs what the node asks.** Whoever controls the node can ask the
  device to sign. A device stops key theft, not misuse of the running node. Anchor
  pins and time-stamps held elsewhere still decide what is genuine.
