# rf-node-ots

Written only by `termux/rf-ots.sh`. `SSSSSSSS.ots` is an OpenTimestamps proof that the anchor hash of pin S
(`node-pins.jsonl` on `rf-node-pins`) is committed in a Bitcoin block: SHA-256 operations up to the block
header's Merkle root, with no signature, key or authority. It shows anyone that the anchor existed before
that block (block times are good to about two hours), with nothing in it a quantum computer could forge.
Proofs here are never changed or removed. Check one with the official client and your own Bitcoin node,
`ots verify -d ANCHOR_HASH SSSSSSSS.ots`, or all of them against the pins: `bash termux/rf-ots.sh verify`.
