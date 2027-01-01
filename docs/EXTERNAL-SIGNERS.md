# External signers: signing keys in an HSM, KMS or other device

By default a RightsFrames node signs anchors with private key files in its data
directory, sealed at rest when `RF_KEY_PASSPHRASE` is set. With an external signer,
any of its private keys, or all of them, stays in a device you control. The node holds
only the public key exported from that device.

## Configure

| Variable | Key |
|---|---|
| `RF_ED25519_SIGNER_COMMAND` | Ed25519 |
| `RF_MLDSA65_SIGNER_COMMAND` | ML-DSA-65 (FIPS 204), signature suite v5 |
| `RF_MLDSA87_SIGNER_COMMAND` | ML-DSA-87 (FIPS 204), signature suite v6 |
| `RF_SLHDSA_SIGNER_COMMAND` | SLH-DSA-SHA2-256s (FIPS 205), signature suite v6 |
| `RF_CHECKPOINT_SIGNER_COMMAND` | the Ed25519 checkpoint key that witnesses know (docs/WITNESSING.md) |

For the checkpoint key, put the device's public key at `checkpoint_key.pub.pem` and run
`python tools/rf_checkpoint.py init --device`: the device proves it holds the key, and
no private key file is kept. The checkpoint key never rotates (witnesses are configured
with it), so choose its device for the long term.

For each role you configure:

1. Put the device's public key, as SubjectPublicKeyInfo PEM, in the data directory:
   `signing_key.pub.pem` (Ed25519), `signing_key_mldsa65.pub.pem` (ML-DSA-65),
   `signing_key_mldsa87.pub.pem` (ML-DSA-87) or `signing_key_slhdsa.pub.pem`
   (SLH-DSA-SHA2-256s).
2. Remove the private key file for that role from the data directory. The node
   refuses to start with both a key file and a signer command, because it could not
   tell which one is meant.
3. Set the variable to the command that signs with the device, for example
   `/opt/rf/sign-with-hsm --slot 1 --label rf-mldsa65`.

The command line is split as a shell would split it, but it runs without a shell.

The device's key must be the ledger's key. The node refuses a public key whose id
differs from `signing_key.id`. To move an existing ledger to new keys held in a
device, use a key rotation: see [Rotate into a device](#rotate-into-a-device).

## A PKCS#11 HSM or token

`tools/rf_pkcs11_signer.py` is a ready signer command for any PKCS#11 module (SoftHSM2,
YubiHSM 2, Thales Luna, Entrust nShield, Utimaco, AWS CloudHSM and others). It
generates Ed25519 keys inside the token (sensitive, never extractable), exports their
public keys, and signs with the token key whose public key hashes to the requested key
id, so one command serves the current key and, during a rotation, the next one:

```
RF_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so RF_PKCS11_TOKEN=rf RF_PKCS11_PIN_FILE=/etc/rf/pin \
RF_ED25519_SIGNER_COMMAND="python3 tools/rf_pkcs11_signer.py sign" python tools/rf_rotate_keys.py ...
```

It needs PyKCS11 (`python -m pip install --require-hashes -r tools/requirements-pkcs11.txt`).
ML-DSA over PKCS#11 needs a PKCS#11 3.2 module with ML-DSA, and SLH-DSA one with SLH-DSA,
which it does not drive yet (it refuses both): keep those keys in sealed files or another
signer meanwhile.

## Rotate into a device

A key rotation (docs/EVIDENCE-BUNDLE-SPEC.md, rf.anchor.v5 and v6) moves a ledger to keys
held in a device:

1. Generate the next key in the device and export its public key into a new kit
   directory, under the file name of its role (above).
2. `python tools/rf_rotate_keys.py prepare --kit KIT --device ed25519` (and/or
   `--device mldsa65`, `mldsa87`, `slhdsa`; `--suite v6` for a suite v6 kit). The device
   proves it holds the key: it signs a fresh challenge under the domain-separated
   context `rf.key-possession.v1`, which no anchor or rotation signature can be confused
   with. Only then does the node commit to the key.
3. `python tools/rf_rotate_keys.py rotate --kit KIT --new-kit NEXT` installs it with a
   signed rotation anchor (`upgrade` instead, to move a suite v5 node to suite v6).
   `--new-device` names the roles of the following kit that are held in a device too.

## Protocol

For every signature the node runs the command once. It writes one JSON object to
the command's standard input:

```json
{"schema": "rf.sign-request.v1", "algorithm": "ml-dsa-65", "key_id": "mldsa65:…",
 "message_b64": "…", "context_b64": "…", "external_mu_b64": "…"}
```

- `algorithm`: `ed25519`, `ml-dsa-65`, `ml-dsa-87` or `slh-dsa-sha2-256s`.
- `message_b64`: the bytes to sign. For anchors this is the 64-character ASCII
  anchor hash.
- `context_b64` (ML-DSA and SLH-DSA): the FIPS 204 or FIPS 205 context string, such as
  `rf.anchor.v6` or `rf.key-rotation.v1`.
- `external_mu_b64` (ML-DSA only): the FIPS 204 message representative
  `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || M, 64)` for this public
  key, context and message. A device that signs a precomputed mu (often called an
  "external mu" mode) signs this value. A device that takes a message and a context
  signs those instead. Both produce the same standard ML-DSA signature.
- SLH-DSA requests ask for a pure SLH-DSA signature (FIPS 205 `slh_sign`, not the
  pre-hash HashSLH-DSA) over the message with the context string. Signing takes the
  device a while: the node waits up to 60 seconds.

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
  signs every ML-DSA-65 anchor from mu, as an external-mu device does; the suite v6
  tests (`tests/test_suite_v6.py`) put all three keys of suite v6 in such a device,
  ML-DSA-87 signed from mu.
- **The key identity.** The public key file must hash to the ledger's key id.

## Limits

- **Tested against a software token, not hardware.** CI (`PKCS#11 signer on
  SoftHSM2`) moves a ledger's Ed25519 key into a real PKCS#11 token (SoftHSM2) by a
  signed rotation, signs anchors there and has the independent verifier accept them.
  The same was done once by hand, on 1 January 2027, with a practice ledger and the security
  chip of an Android phone. No hardware HSM or cloud KMS has been tested yet, and ML-DSA and
  SLH-DSA over PKCS#11 are not supported yet. Test your wrapper against `tests/test_external_signer.py`
  before using it in production.
- **Post-quantum support varies.** Check that your device supports ML-DSA-65 or
  ML-DSA-87 with a context string, or an external-mu mode, and SLH-DSA-SHA2-256s in pure
  mode with a context string, before choosing it.
- **The device signs what the node asks.** Whoever controls the node can ask the
  device to sign. A device stops key theft, not misuse of the running node. Anchor
  pins and time-stamps held elsewhere still decide what is genuine.
