# C2SP interop vectors

`vectors.json` was written by the Go reference implementations of the formats RightsFrames
witnessing uses, so the Python code is checked against code it shares nothing with:

- `golang.org/x/mod` v0.43.0, `sumdb/note`: signed notes, Ed25519 note signatures and
  verifier keys (c2sp.org/signed-note)
- `github.com/transparency-dev/formats` v0.1.1: checkpoints (c2sp.org/tlog-checkpoint) and
  Ed25519 cosignature/v1 (c2sp.org/tlog-cosignature)
- `github.com/transparency-dev/merkle` v0.0.2: RFC 6962 roots and consistency proofs

It holds 20 leaves (32-byte stand-ins for anchor hashes), the root of every prefix, the
consistency proof between every two prefix sizes, a log key and a witness key (from fixed
seeds), and a checkpoint of 13 leaves that the log signed and the witness cosigned.
`tests/test_witness.py` requires both the node code (`core/`) and the independent verifier
(`verifier/rf_witness.py`) to reproduce or accept every one of them. The Ed25519 note
signature is deterministic, so the node's signed note must match byte for byte.

`vectors_generator.go.txt` is the program that wrote it (renamed so the repository has no
Go build). To regenerate, put it in an empty directory as `main.go`, then:

    go mod init example.invalid/c2spvectors
    go get golang.org/x/mod@v0.43.0 github.com/transparency-dev/formats@v0.1.1 \
        github.com/transparency-dev/merkle@v0.0.2
    go mod tidy
    go run . generate > vectors.json

The cosignature carries the time it was made, so a regenerated file differs there only.
`go run . verify FILE` checks the other direction: notes cosigned by the Python witness and
consistency proofs from the node, written by the Python side, must open in Go.
