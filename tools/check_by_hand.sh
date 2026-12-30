#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
#
# Checks an evidence bundle with unzip, jq and OpenSSL, and no program of RightsFrames:
#
#   bash tools/check_by_hand.sh bundle.zip SEQ:HASH [SEQ:HASH ...]
#
# SEQ:HASH is an anchor as you got it outside the operator's reach, such as from the published
# record. The script is meant to be read before it is run: it follows
# docs/EVIDENCE-BUNDLE-SPEC.md from top to bottom, OpenSSL computes every hash and checks every
# signature, and jq compares. It needs OpenSSL 3.5 or newer for the post-quantum signatures
# (OPENSSL=/path/to/openssl if that is not the one in your PATH) and jq 1.6 or newer, on Linux,
# macOS, Termux or WSL.
#
# Exit code 0 and CHECKED_BY_HAND=PASSED mean: every entry has the hash it says, in one unbroken
# chain; every anchor is signed by the keys in force and names the entry it covers; every change
# of keys followed the rules; and the anchors you gave are among them, word for word.
#
# What it leaves to the verifier (verifier/rf_verify.py): Merkle roots, witnessed checkpoints,
# the bundle's manifest, and limits against files made to fill your disk. It writes one small file
# for each entry, so it is slow beyond some 100,000 of them.

# Written for bash. Started by sh (dash on Termux), zsh or busybox, it would stop
# at the first bash construct with a cryptic error, so it runs itself with bash.
# Piped to a shell, or with no bash to run, it says that it needs bash and stops.
if [ -z "${BASH_VERSION:-}" ]; then
  rf_shebang=
  if [ -f "$0" ] && [ -r "$0" ]; then IFS= read -r rf_shebang < "$0"; fi
  case "$rf_shebang" in
    '#!'*bash*)
      if [ -z "${RF_BASH_REEXEC:-}" ] && command -v bash >/dev/null 2>&1; then
        RF_BASH_REEXEC=1; export RF_BASH_REEXEC; exec bash -- "$0" "$@"
      fi ;;
  esac
  printf '%s\n' 'this script needs bash: run it with bash' >&2
  exit 1
fi

set -euo pipefail
export LC_ALL=C

OPENSSL="${OPENSSL:-openssl}"
[ $# -ge 2 ] || { echo 'usage: bash tools/check_by_hand.sh bundle.zip SEQ:HASH [SEQ:HASH ...]' >&2; exit 2; }
BUNDLE="$1"
shift
for pin in "$@"; do
  [[ $pin =~ ^[1-9][0-9]*:[0-9a-f]{64}$ ]] || { echo "not an anchor (SEQ:HASH, 64 hex digits): $pin" >&2; exit 2; }
done
for tool in unzip jq "$OPENSSL"; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 2; }
done

STEP='making a folder to work in'
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; [ -z "$STEP" ] || { echo "CHECKED_BY_HAND=FAILED ($STEP)" >&2; exit 1; }' EXIT
mkdir "$TMP/keys"

# hashes FOLDER: the SHA-256 of each file in it, one per line, in the order of their names.
hashes() { (cd "$1" && find . -type f | sort | xargs "$OPENSSL" dgst -sha256 -r | cut -d ' ' -f 1); }
# apart FOLDER [escaped]: writes each NUL-terminated text of its input to a file of its own, 00000001
# and so on. A text that can itself hold a NUL, as JSON can and bash cannot, comes escaped: a
# backslash as \\ and a NUL as \0000.
apart() {
  local text name number=0
  mkdir "$1"
  while IFS= read -r -d '' text; do
    printf -v name '%08d' "$((number += 1))"
    if [ "${2:-}" = escaped ]; then printf '%b' "$text"; else printf '%s' "$text"; fi > "$1/$name"
  done
}
# same A B: stops the script unless both files are the same; the line it names is the entry or anchor.
same() { cmp "$1" "$2" >&2; }
# Every jq here gets -n and reads its lines with "inputs". Without that, jq goes on with the next
# line after an error, and its exit code tells only of the last one.

# ---------------------------------------------------------------- unpack the two lists and the keys

STEP='unpacking the bundle'
unzip -p "$BUNDLE" ledger.jsonl > "$TMP/ledger"
unzip -p "$BUNDLE" anchors.jsonl > "$TMP/anchors"
STEP='every line is one JSON object that names no field twice'
# jq keeps the last of two fields with one name, and a reader may have seen the first.
for list in ledger anchors; do
  jq -n --stream 'reduce inputs as $event ({}; $event[0] as $path | . as $seen
    | if ($event | length) == 1 then                          # an object ends here
        if ($path | length) == 1 then {} else .[$path[:-1] | tostring] = 1 end
      elif any(range($path | length); . as $i | $seen | has($path[:$i + 1] | tostring)) then
        error("\($path) twice in one line")
      else .[$path | tostring] = 1 end) | empty' "$TMP/$list" >&2
  jq -n -r 'inputs | type' "$TMP/$list" > "$TMP/types"
  [ "$(wc -l < "$TMP/types")" -eq "$(wc -l < "$TMP/$list")" ]
  [ "$(sort -u "$TMP/types")" = object ]
done

# ---------------------------------------------------------------- the entries

STEP='every entry has its six fields, in their exact form'
jq -e -n 'def hash: type == "string" and test("\\A[0-9a-f]{64}\\z");
  all(inputs; keys == ["entry_hash", "entry_type", "id", "payload", "prev_hash", "ts"]
    and (.id | type) == "number" and (.entry_type | type) == "string" and .entry_type != ""
    and (.entry_hash | hash) and (.prev_hash | hash)
    and (.ts | test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}Z\\z"))
    and (.payload | fromjson | type) == "object")' "$TMP/ledger" >/dev/null

STEP='the hash of every entry is that of its content'
jq -n -j 'inputs | "\(.id)|\(.prev_hash)|\(.ts)|\(.entry_type)|\(.payload)"
  | (split("\\") | join("\\\\") | split("\u0000") | join("\\0000")), "\u0000"' "$TMP/ledger" | apart "$TMP/entries" escaped
hashes "$TMP/entries" > "$TMP/computed"
jq -n -r 'inputs | .entry_hash' "$TMP/ledger" > "$TMP/entry_hashes"
same "$TMP/entry_hashes" "$TMP/computed"

STEP='every entry names the hash of the one before it'
ZEROS="$(printf '%064d' 0)"
{ echo "$ZEROS"; cat "$TMP/entry_hashes"; } > "$TMP/heads"   # the ledger's head after 0, 1, 2 ... entries
jq -n -r 'inputs | .prev_hash' "$TMP/ledger" > "$TMP/previous"
sed '$d' "$TMP/heads" > "$TMP/computed"
same "$TMP/previous" "$TMP/computed"

STEP='the entries are numbered 1, 2, 3 and so on'
jq -n 'inputs | .id' "$TMP/ledger" > "$TMP/numbers"
ENTRIES="$(wc -l < "$TMP/ledger")"
seq 1 "$ENTRIES" > "$TMP/computed"
same "$TMP/numbers" "$TMP/computed"

# ---------------------------------------------------------------- the anchors

STEP='the hash of every anchor is that of its content'
# All of an anchor is hashed, as JSON with sorted fields and no spaces, except this:
jq -n -j -S -c 'inputs | del(.anchor_hash, .signature, .pq_signature, .slh_signature, .rotation_signature,
                          .rotation_pq_signature, .rotation_slh_signature), "\u0000"' "$TMP/anchors" | apart "$TMP/cores"
hashes "$TMP/cores" > "$TMP/computed"
jq -n -r 'inputs | .anchor_hash' "$TMP/anchors" > "$TMP/anchor_hashes"
same "$TMP/anchor_hashes" "$TMP/computed"

STEP='every anchor names the hash of the one before it'
{ echo "$ZEROS"; sed '$d' "$TMP/anchor_hashes"; } > "$TMP/computed"
jq -n -r 'inputs | .prev_anchor_hash' "$TMP/anchors" > "$TMP/previous"
same "$TMP/previous" "$TMP/computed"

STEP='every anchor names the entry it covers, and no key signs that was not in force'
# The digest of an anchor's own keys: what the keys before them must have committed to.
jq -n -j -S -c 'inputs | {key_id, pq_key_id, slh_key_id} | with_entries(select(.value != null)), "\u0000"' "$TMP/anchors" |
  apart "$TMP/ids"
hashes "$TMP/ids" > "$TMP/own"
jq -n --rawfile heads "$TMP/heads" --rawfile own "$TMP/own" '
  def need($fact; $what): if $fact == true then . else error("not so: \($what)") end;
  def hash: type == "string" and test("\\A[0-9a-f]{64}\\z");
  def time: type == "string" and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}Z\\z");
  def plus($days): (.[:19] + "Z" | fromdateiso8601 + $days * 86400 | todateiso8601 | .[:19]) + .[19:];
  def base64: type == "string" and test("\\A[A-Za-z0-9+/]+={0,2}\\z");
  def id($kind): type == "string" and test("\\A" + $kind + ":[0-9a-f]{64}\\z");
  def fields($version): [
    "schema", "seq", "created_at", "ledger_count", "ledger_head", "prev_anchor_hash", "key_id", "anchor_hash", "signature",
    (if $version >= 3 then "pq_key_id", "pq_signature" else empty end),
    (if $version >= 4 then "merkle_root" else empty end),
    (if $version >= 5 then "next_key_digest" else empty end),
    (if $version == 6 then "slh_key_id", "slh_signature" else empty end),
    (if $version >= 5 and .kit_replacement then "kit_replacement" else empty end),
    (if $version >= 5 and .rotation then "rotation" else empty end),
    (if $version >= 5 and .rotation.mode == "planned" then "rotation_signature", "rotation_pq_signature" else empty end),
    (if $version == 6 and .rotation.mode == "planned" and .rotation.prev_slh_key_id then "rotation_slh_signature" else empty end)
    ] | sort;
  ($heads / "\n") as $heads | ($own / "\n") as $own |
  # The state after each anchor: its number, format, entries and time; the keys in force and all keys
  # so far; the next keys that are committed to; and a replacement of lost next keys, while it waits.
  reduce inputs as $a ({seq: 0, version: 2, count: 0, at: "", keys: [null, null, null], used: [], next: null, lost: null};
    .seq += 1 | "anchor \(.seq)" as $n | $own[.seq - 1] as $self
    | ($a | [.key_id, .pq_key_id, .slh_key_id]) as $keys
    | need($a.schema | type == "string"; "\($n) names its format")
    | (["rf.anchor.v2", "rf.anchor.v3", "rf.anchor.v4", "rf.anchor.v5", "rf.anchor.v6"] | index($a.schema)) as $format
    | need($format != null; "\($n) has a format this script knows")
    | ($format + 2) as $version
    | need(($a | keys) == ($a | fields($version)); "\($n) has exactly the fields of its format")
    | need($a | to_entries | map(select(.key | endswith("signature")) | .value | base64) | all; "\($n) has signatures in base64")
    | need(($a.key_id | id("ed25519")) and ($version < 3 or ($a.pq_key_id | id(if $version == 6 then "mldsa87" else "mldsa65" end)))
        and ($version < 6 or ($a.slh_key_id | id("slhdsa-sha2-256s"))); "\($n) names keys of the kinds its format has")
    | need($version < 4 or ($a.merkle_root | hash); "\($n) names a Merkle root")
    | need($version >= .version; "\($n) has no older format than the one before it")
    | need($a.seq == .seq; "\($n) has this number")
    | need(($a.created_at | time) and $a.created_at >= .at; "\($n) is no older than the one before it")
    | need(($a.ledger_count | type) == "number" and $a.ledger_count >= .count; "\($n) covers no less than the one before it")
    | need(($a.ledger_head | hash) and $a.ledger_head == $heads[$a.ledger_count]; "\($n) names the hash of entry \($a.ledger_count)")
    # Lost next keys can be replaced after a public wait, which has to be over by the clock here too.
    | if .lost and $a.created_at >= .lost.effective_at then
        need(.lost.effective_at <= (now + 3600 | todateiso8601); "\($n) does not lie in the future")
        | .next = .lost.digest | .lost = null
      else . end
    # The keys in force stay, unless this anchor changes them.
    | if $a.rotation == null then
        need(. as $before | all(range(3); $before.keys[.] == null or $before.keys[.] == $keys[.]); "\($n) is signed by the keys in force")
      else $a.rotation as $r
        | need(($r | keys) == (["mode", "prev_key_id", "prev_public_key", "prev_pq_key_id", "prev_pq_public_key",
            "prev_next_key_digest", "public_key", "pq_public_key", (if $version == 6 then
            "prev_slh_key_id", "prev_slh_public_key", "slh_public_key" else empty end)] | sort);
            "\($n) has exactly the fields of a change of keys")
        | need([$r | .prev_public_key, .prev_pq_public_key, .public_key, .pq_public_key,
            (if .prev_slh_key_id then .prev_slh_public_key else empty end), (if $version == 6 then .slh_public_key else empty end)]
            | all(base64); "\($n) has public keys in base64")
        | need($r.prev_slh_key_id != null or $r.prev_slh_public_key == null; "\($n) has a public key for each id")
        | need([$r.prev_key_id, $r.prev_pq_key_id, $r.prev_slh_key_id] == .keys; "\($n) changes the keys in force")
        | need(.keys[1] != null; "\($n) changes keys of which one is post-quantum")
        | need([$keys[] | select(. != null)] - .used | length == ($version | if . == 6 then 3 else 2 end); "\($n) changes to keys never used before")
        | need($r.prev_next_key_digest == .next; "\($n) says which next keys were committed to")
        | need(.next == null or .next == $self; "\($n) changes to the keys that were committed to")
        | need($r.mode == "planned" or ($r.mode == "recovery" and .next != null);
            "\($n) is signed by the keys before it, or changes to keys that were committed to")
        | need($a.next_key_digest != null and $a.kit_replacement == null; "\($n) commits to the keys after its own")
        | .next = null | .lost = null
      end
    | .keys = $keys | .used += [$keys[] | select(. != null)]
    # The next keys that are committed to stay as well, unless their loss is made public.
    | if $version >= 5 then $a.next_key_digest as $next
        | need(if $next == null then $version == 6 else ($next | hash) and $next != $self end; "\($n) commits to other keys than its own")
        | if $a.kit_replacement == null then
            need(.lost == null; "\($n) repeats the replacement of the next keys that is waiting")
            | need(.next == null or .next == $next; "\($n) commits to the same next keys as before")
            | .next = $next
          else ($a.kit_replacement + {digest: $next}) as $lost
            | need(($a.kit_replacement | keys) == ["effective_at", "replaced_at", "replaces"]; "\($n) has exactly the fields of a replacement")
            | if $lost.replaced_at == .seq then
                need(.lost == null and .next != null and .next == $lost.replaces; "\($n) replaces the next keys that were committed to")
                | need($next != null and $next != .next; "\($n) replaces them by others")
                | need(($lost.effective_at | time and plus(0) == .) and $lost.effective_at >= ($a.created_at | plus(14))
                    and $lost.effective_at <= ($a.created_at | plus(366)); "\($n) replaces them after 14 to 366 days")
                | .lost = $lost
              else need(.lost == $lost; "\($n) repeats the replacement of the next keys that is waiting") end
          end
      else . end
    | .version = $version | .count = $a.ledger_count | .at = $a.created_at) | .seq' "$TMP/anchors" > "$TMP/checked"
[ "$(cat "$TMP/checked")" -eq "$(wc -l < "$TMP/anchors")" ]

# ---------------------------------------------------------------- the signatures

STEP='every public key has the SHA-256 that its id names'
# The first bytes of each kind of key in the form OpenSSL reads; the raw key follows them.
declare HEAD
head_of() {
  case "$1" in
    ed25519:*) HEAD=302a300506032b6570032100 ;;
    mldsa65:*) HEAD=308207b2300b0609608648016503040312038207a100 ;;
    mldsa87:*) HEAD=30820a32300b060960864801650304031303820a2100 ;;
    slhdsa-sha2-256s:*) HEAD=3050300b0609608648016503040318034100 ;;
    *) echo "no kind of key this script knows: $1" >&2; return 1 ;;
  esac
}
# key ID: keeps the raw public key on its input under the hash that ID names.
key() {
  head_of "$1"
  cat > "$TMP/raw"
  [ "$("$OPENSSL" dgst -sha256 -r "$TMP/raw" | cut -d ' ' -f 1)" = "${1#*:}" ]
  { printf '%b' "$(printf '%s' "$HEAD" | sed 's/../\\x&/g')"; cat "$TMP/raw"; } > "$TMP/keys/${1#*:}"
}
# bytes TEXT FILE: decodes base64, which has to be spelled as everybody spells it.
bytes() { printf '%s' "$1" | "$OPENSSL" base64 -d -A > "$2"; [ "$("$OPENSSL" base64 -A < "$2")" = "$1" ]; }

# The keys of the newest anchor are in the bundle as files; an anchor that changed keys has the old and the new ones.
tail -n 1 "$TMP/anchors" | jq -r '.key_id, .pq_key_id, .slh_key_id | strings' > "$TMP/now"
while read -r id; do
  head_of "$id"
  case "$id" in
    ed25519:*) file=signing_key.pub.pem ;;
    slhdsa*) file=signing_key_slhdsa.pub.pem ;;
    *) file="signing_key_${id%%:*}.pub.pem" ;;
  esac
  unzip -p "$BUNDLE" "$file" > "$TMP/pem"
  "$OPENSSL" pkey -pubin -in "$TMP/pem" -outform DER -out "$TMP/der"
  tail -c "+$((${#HEAD} / 2 + 1))" "$TMP/der" | key "$id"
done < "$TMP/now"
jq -n -r 'inputs | select(.rotation) | [.rotation.prev_key_id, .rotation.prev_public_key], [.rotation.prev_pq_key_id, .rotation.prev_pq_public_key],
  [.rotation.prev_slh_key_id, .rotation.prev_slh_public_key], [.key_id, .rotation.public_key], [.pq_key_id, .rotation.pq_public_key],
  [.slh_key_id, .rotation.slh_public_key] | select(. != [null, null]) | join(" ")' "$TMP/anchors" > "$TMP/changed"
while read -r id text; do
  bytes "$text" "$TMP/one"
  key "$id" < "$TMP/one"
done < "$TMP/changed"

# Every signature that has to be there, one per line: key, signature, what was signed, and the context if it has one.
jq -n -r 'inputs | .anchor_hash as $hash | "rf.key-rotation.v1" as $change |
  [.key_id, .signature, $hash],
  (select(.pq_key_id) | [.pq_key_id, .pq_signature, $hash, .schema]),
  (select(.slh_key_id) | [.slh_key_id, .slh_signature, $hash, .schema]),
  (select(.rotation.mode == "planned") | .rotation as $r |
    [$r.prev_key_id, .rotation_signature, "\($change):\($hash)"],
    [$r.prev_pq_key_id, .rotation_pq_signature, $hash, $change],
    (select($r.prev_slh_key_id) | [$r.prev_slh_key_id, .rotation_slh_signature, $hash, $change]))
  | join(" ")' "$TMP/anchors" > "$TMP/signatures"
while read -r id signature text context; do
  STEP="the signature of ${id%%:*} on $text"
  printf '%s' "$text" > "$TMP/text"
  bytes "$signature" "$TMP/signature"
  "$OPENSSL" pkeyutl -verify -pubin -keyform DER -inkey "$TMP/keys/${id#*:}" -rawin -in "$TMP/text" \
    -sigfile "$TMP/signature" ${context:+-pkeyopt "context-string:$context"} >/dev/null
done < "$TMP/signatures"

# ---------------------------------------------------------------- the anchors you already had

COVERED=0
for pin in "$@"; do
  STEP="anchor ${pin%%:*} is the one you gave"
  [ "$(sed -n "${pin%%:*}p" "$TMP/anchor_hashes")" = "${pin#*:}" ]
  count="$(sed -n "${pin%%:*}p" "$TMP/anchors" | jq .ledger_count)"
  [ "$count" -le "$COVERED" ] || COVERED="$count"
done
STEP=
echo "$ENTRIES entries, $(wc -l < "$TMP/anchors") anchors, $(wc -l < "$TMP/signatures") signatures"
echo "entries 1 to $COVERED are what they were when the newest anchor you gave was made"
[ "$COVERED" -eq "$ENTRIES" ] || echo "entries $((COVERED + 1)) to $ENTRIES came later: nothing outside vouches for them"
echo 'CHECKED_BY_HAND=PASSED'
