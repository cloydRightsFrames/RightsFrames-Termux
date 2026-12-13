# NIST SLH-DSA test vectors

`vectors.json` is a subset of the test vectors NIST publishes for SLH-DSA (FIPS 205) through
its Automated Cryptographic Validation Protocol (ACVP), the vectors that validated
implementations must reproduce. `rightsframes_verify/rf_slhdsa.py` shares no code with NIST's, so
`tests/test_rf_slhdsa.py` checks it against answers it had no part in writing.

Source: https://github.com/usnistgov/ACVP-Server, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (1 December 2026), the files
`gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/{prompt,expectedResults}.json`.
NIST's works are not subject to copyright in the United States.

The subset, for every one of the 12 parameter sets:

- keyGen: the first 2 cases (24): the three seeds and the expected public key.
- sigGen: in each group that is not pre-hash (pure or internal interface, deterministic or
  hedged), the case with the shortest message (48 cases, all 1-byte messages). The
  expected signature is stored as its length and SHA-256, so the file stays small.
- sigVer: the valid signatures of SLH-DSA-SHA2-128s, SLH-DSA-SHA2-256s and
  SLH-DSA-SHAKE-128s, in full, for both interfaces (6 cases). The tests derive invalid
  signatures from them: a bit flipped in the randomizer, in the FORS signature and in the
  first and last hypertree layers; one byte short or long; another message, context or
  public key.

`extract.py` wrote it from a checkout of ACVP-Server:

    git clone --filter=blob:none --sparse https://github.com/usnistgov/ACVP-Server
    git -C ACVP-Server sparse-checkout set gen-val/json-files/SLH-DSA-keyGen-FIPS205 \
        gen-val/json-files/SLH-DSA-sigGen-FIPS205 gen-val/json-files/SLH-DSA-sigVer-FIPS205
    git -C ACVP-Server checkout c719d09ba78c58c8a2083f0967c23fafb2e088bc
    python3 -I tests/data/slh-dsa/extract.py ACVP-Server/gen-val/json-files \
        c719d09ba78c58c8a2083f0967c23fafb2e088bc > tests/data/slh-dsa/vectors.json

To run every vector NIST publishes that is not pre-hash (120 keyGen, 336 sigGen and 336
sigVer cases, several minutes), point the tests at the same checkout:

    RF_ACVP_DIR=ACVP-Server/gen-val/json-files python -m pytest tests/test_rf_slhdsa.py

HashSLH-DSA (the pre-hash variant) is not implemented: RightsFrames signs a 64-character
anchor hash, never a large message.
