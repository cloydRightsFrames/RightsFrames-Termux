# rf-node-ots: Bitcoin time anchors for rf-node-pins

Written by rf-chronos 1.0.0. Each `statements/NNNNNN.json` lists the SHA-256 of every
file that was new or changed on `rf-node-pins` at one commit, and the SHA-256 of the
statement before it. `statements/NNNNNN.json.ots` is an OpenTimestamps proof that
commits the statement's SHA-256 into a Bitcoin block. Files are published once and never
changed, and only proofs that already reach a confirmed Bitcoin block are published.

Check them, from a clone of the repository:

    git fetch origin rf-node-pins rf-node-ots
    python3 rf-chronos.py verify-ots statements/000001.json   # against block explorers

or, with your own Bitcoin Core node, the reference client: `ots verify statements/000001.json.ots`.
A statement shows that every file it lists existed, with exactly that content, before the
block's time. The chain of `previous` hashes extends that to every earlier statement.
