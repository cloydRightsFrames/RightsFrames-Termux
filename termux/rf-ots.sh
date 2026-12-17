#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-ots.sh — Bitcoin time evidence for every pinned anchor (OpenTimestamps)
# =============================================================================
#  The anchors' RFC 3161 time-stamps are RSA and ECDSA signatures by two authorities: they rest
#  on trusting DigiCert and Sectigo, and a quantum computer could forge them. This commits
#  every pinned anchor hash into Bitcoin through independent OpenTimestamps calendars. A
#  finished proof is a chain of SHA-256 operations from the anchor hash to the Merkle root of a
#  Bitcoin block header: no signature, key or authority, only SHA-256 and proof-of-work, so no
#  calendar can backdate it and Shor's algorithm cannot forge it. Only the anchor hash, already
#  public on rf-node-pins, leaves the phone. A proof counts once a block header from your own
#  Bitcoin Core node, or from two block explorers that agree, holds its Merkle root with a
#  valid hash and proof-of-work. At RF_OTS_CONFIRMATIONS it goes to the rf-node-ots branch as
#  SSSSSSSS.ots: a fast-forward, never forced, never changed (rf-node-pins is never touched).
#  Official client: ots verify -d ANCHOR_HASH SSSSSSSS.ots
#
#    bash termux/rf-ots.sh --install   # once: the rf-ots command, a daily cron job at 04:47
#    rf-ots                            # submit new anchors; finish, check and publish proofs
#    rf-ots verify                     # anyone, from a clone: check every published proof
#    rf-ots verify FILE.ots [HASH]     # check one proof, against an anchor hash if given
#
#  Exit codes: 0 done; 2 incomplete, the next run retries (no network, too few calendars);
#  4 needs attention (a proof that does not verify, explorers that disagree, a rewritten
#  branch); 5 checked but not pushed; 1 usage or setup error. Settings: RF_ variables below.
# =============================================================================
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
set -Eeuo pipefail
umask 077
readonly RF_OTS_VERSION="1.1.0" EXPECTED_REPO="cloydRightsFrames/RightsFrames-Termux" CRON_TAG="# RightsFrames-Termux rf-ots"
SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
# cron starts jobs with a bare PATH and no TMPDIR, and Android has no writable /tmp.
[[ -d $PREFIX/bin ]] && export PATH="$PREFIX/bin:$PATH"
if [[ -z ${TMPDIR:-} && -d $PREFIX/tmp ]]; then export TMPDIR="$PREFIX/tmp"; fi
RF_PINS_FILE="${RF_PINS_FILE:-$HOME/.rightsframes/node-pins.jsonl}"     # rf-daily's pins
RF_REPO_DIR="${RF_REPO_DIR:-$(cd -- "$(dirname -- "$SELF")/.." && pwd -P)}"
RF_OTS_HOME="${RF_OTS_HOME:-$HOME/.rightsframes/ots}"                    # proofs, log, lock
RF_OTS_BRANCH="${RF_OTS_BRANCH:-rf-node-ots}"
RF_OTS_SCHEDULE="${RF_OTS_SCHEDULE:-47 4 * * *}"                         # after rf-daily's 03:17
export RF_OTS_CALENDARS="${RF_OTS_CALENDARS:-https://a.pool.opentimestamps.org https://b.pool.opentimestamps.org https://a.pool.eternitywall.com https://ots.btc.catallaxy.com}"
export RF_OTS_MIN_CALENDARS="${RF_OTS_MIN_CALENDARS:-2}"                 # must take each anchor
export RF_OTS_EXPLORERS="${RF_OTS_EXPLORERS:-https://mempool.space/api https://blockstream.info/api}"
export RF_OTS_BITCOIN_CLI="${RF_OTS_BITCOIN_CLI-$(command -v bitcoin-cli || printf off)}"
export RF_OTS_CONFIRMATIONS="${RF_OTS_CONFIRMATIONS:-6}"                 # before publishing
export RF_OTS_MIN_DIFFICULTY="${RF_OTS_MIN_DIFFICULTY:-30000000000000}"  # 3e13; lower only to check old blocks
PYTHON="${PYTHON:-python3}" PROOFS="$RF_OTS_HOME/proofs" LOG_FILE="$RF_OTS_HOME/rf-ots.log"
if [[ -t 1 ]]; then G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' D=$'\e[2m' N=$'\e[0m'; else G="" Y="" R="" D="" N=""; fi
ok()   { printf '  %s●%s %-10s %s\n' "$G" "$N" "$1" "$2"; }
warn() { printf '  %s▲%s %-10s %s\n' "$Y" "$N" "$1" "$2"; }
bad()  { printf '  %s✖%s %-10s %s\n' "$R" "$N" "$1" "$2"; }
note() { printf '  %s○ %-10s %s%s\n' "$D" "$1" "$2" "$N"; }
die()  { printf 'rf-ots: %s\n' "$1" >&2; exit 1; }
log()  { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG_FILE"; }
g()    { GIT_TERMINAL_PROMPT=0 git -C "$RF_REPO_DIR" "$@"; }  # never waits for a password
gnet() { g -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 "$@"; }  # give up on a stalled connection

# The proof engine: the Python standard library only, so a buyer needs nothing but python3
# and git. All a calendar, explorer or proof file sends is hostile until recomputed here.
PY=$(cat <<'PY'
import functools, hashlib, http.client, json, os, re, shlex, subprocess, sys, time, urllib.parse, urllib.request
MAGIC = b'\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94'
PENDING, BITCOIN = bytes.fromhex('83dfe30d2ef90c8e'), bytes.fromhex('0588960d73d71901')
SHA256, APPEND, PREPEND, GENESIS = 0x08, 0xf0, 0xf1, '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
ENV, DOWN = os.environ, set()  # DOWN: hosts that gave no answer at all, not asked again this run
# Calendars a proof may send this script to (RF_OTS_ALLOW): the official client's whitelist.
ALLOW = re.compile(ENV.get('RF_OTS_ALLOW') or r'https://[a-z0-9-]+(\.[a-z0-9-]+)*\.calendar\.(opentimestamps\.org|eternitywall\.com|catallaxy\.com)')
URL = re.compile(r'(https://[a-z0-9.-]+|http://(127\.0\.0\.1|localhost))(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?')
NET = (OSError, ValueError, http.client.HTTPException)
class Bad(Exception): """A proof that is malformed or does not verify."""
class Unchecked(Exception): """Evidence that cannot be fetched right now."""
class NoRedirect(urllib.request.HTTPRedirectHandler): redirect_request = lambda *args: None  # a 3xx answer is an error, never followed
OPENER = urllib.request.build_opener(NoRedirect)
def say(kind, label, text): print(kind, *(re.sub(r'[^ -~]+', ' ', str(s)) for s in (label, text)), sep='\t', flush=True)
def host(url): return urllib.parse.urlsplit(url).netloc or url[:40]
def fetch(url, data=None, ots=True, limit=65536):
    if not URL.fullmatch(url): raise Unchecked(f'refusing address {url[:80]!r}')
    headers = {'User-Agent': 'rf-ots/1.0', **({'Accept': 'application/vnd.opentimestamps.v1'} if ots else {})}
    try:
        with OPENER.open(urllib.request.Request(url, data=data, headers=headers), timeout=20) as reply:
            body = reply.read(limit + 1)
    except (OSError, http.client.HTTPException) as exc:  # an HTTP error is an answer; anything else is none
        DOWN.update(() if isinstance(exc, urllib.request.HTTPError) else [host(url)])
        raise
    if len(body) > limit: raise Unchecked(f'{host(url)} sent more than {limit} bytes')
    return body
class Reader:  # untrusted bytes, read strictly: every length bounded, nothing left over
    def __init__(self, data): self.data, self.pos = data, 0
    def take(self, n):
        if self.pos + n > len(self.data): raise Bad('proof is truncated')
        self.pos += n
        return self.data[self.pos - n:self.pos]
    def uint(self):  # unsigned LEB128, as OpenTimestamps writes it
        value = 0
        for shift in range(0, 64, 7):
            value |= ((byte := self.take(1)[0]) & 0x7f) << shift
            if byte < 0x80: return value
        raise Bad('number too long')
    def var(self, most, least=0):
        if not least <= (size := self.uint()) <= most: raise Bad('field length out of range')
        return self.take(size)
    def end(self, value):
        if self.pos != len(self.data): raise Bad('trailing bytes')
        return value
def leb(n): return bytes([n]) if n < 0x80 else bytes([n & 0x7f | 0x80]) + leb(n >> 7)  # unsigned LEB128
def enc(data): return leb(len(data)) + data  # varbytes: a LEB128 length, then the bytes
class Node:  # a message in a proof: the attestations to it, and the operations leading on from it
    def __init__(self, msg): self.msg, self.atts, self.ops = msg, [], {}
    def walk(self): return [self] + [n for child in self.ops.values() for n in child.walk()]
    def kinds(self, tag): return [(n, p) for n in self.walk() for t, p in n.atts if t == tag]
    def add(self, op, child):
        if op in self.ops: self.ops[op].merge(child)
        else: self.ops[op] = child
    def merge(self, other):
        self.atts += [att for att in other.atts if att not in self.atts]
        for op, child in other.ops.items(): self.add(op, child)
def pending_uri(payload):
    if not re.fullmatch(rb'[A-Za-z0-9._/:-]+', uri := (reader := Reader(payload)).end(reader.var(1000))): raise Bad('bad calendar address')
    return uri.decode()
def height(payload): return (reader := Reader(payload)).end(reader.uint())
def parse(reader, msg, depth=0):  # a message and all that follows it; SHA-256, append and prepend only: no weaker hash
    if depth > 256: raise Bad('proof is nested too deeply')
    node, more = Node(msg), True
    while more:
        if more := (tag := reader.take(1)[0]) == 0xff: tag = reader.take(1)[0]
        if tag == 0x00:
            att = (reader.take(8), reader.var(8192))
            {PENDING: pending_uri, BITCOIN: height}.get(att[0], len)(att[1])  # known kinds must parse
            node.atts += [att] if att not in node.atts else []
        elif tag in (SHA256, APPEND, PREPEND):
            arg = b'' if tag == SHA256 else reader.var(4096, 1)
            out = hashlib.sha256(msg).digest() if tag == SHA256 else msg + arg if tag == APPEND else arg + msg
            if len(out) > 4096: raise Bad('operation result too long')
            node.add(bytes([tag]) + (enc(arg) if arg else b''), parse(reader, out, depth + 1))
        else: raise Bad(f'operation 0x{tag:02x} is not SHA-256, append or prepend')
    return node
def dump(node):
    items = [b'\x00' + t + enc(p) for t, p in sorted(node.atts)] + [op + dump(c) for op, c in sorted(node.ops.items())]
    if not items: raise Bad('a branch ends without an attestation')
    return b''.join(b'\xff' + item for item in items[:-1]) + items[-1]
def answer(body, msg): return (reader := Reader(body)).end(parse(reader, msg))  # a calendar's proof, from msg on
def load(path):
    with open(path, 'rb') as handle: reader = Reader(handle.read((1 << 16) + 1))  # real proofs: 1-4 KB
    if len(reader.data) > 1 << 16 or reader.take(len(MAGIC)) != MAGIC or reader.take(2) != b'\x01\x08':
        raise Bad('not an OpenTimestamps proof of a SHA-256 digest')
    return reader.end(parse(reader, reader.take(32)))
def save(path, root):  # whole or not at all; the lock keeps it to one writer
    with open(path + '.part', 'wb') as handle:
        handle.write(MAGIC + b'\x01\x08' + root.msg + dump(root))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(path + '.part', path)
def stamp(digest):
    root, took = Node(digest), []
    for url in [url for url in ENV['RF_OTS_CALENDARS'].split() if host(url) not in DOWN]:
        try:
            node = answer(fetch(url.rstrip('/') + '/digest', data=digest), digest)
            if node.kinds(BITCOIN) or any(ALLOW.fullmatch(pending_uri(p)) for _, p in node.kinds(PENDING)):
                root.merge(node)
                took.append(host(url))
        except (Bad, Unchecked, *NET) as exc: say('note', 'calendar', f'{host(url)} did not take it: {exc}')
    return root, took
def upgrade(root):
    changed = False
    for node, payload in root.kinds(PENDING):
        if not ALLOW.fullmatch(uri := pending_uri(payload)) or host(uri) in DOWN: continue  # never an address of a proof's choosing
        try:  # merged only once every Bitcoin attestation in it checks out: no calendar can spoil a proof
            if bitcoin(more := answer(fetch(f'{uri}/timestamp/{node.msg.hex()}'), node.msg)):
                node.merge(more)
                node.atts.remove((PENDING, payload))
                changed = True
        except (Bad, Unchecked, *NET) as exc:  # HTTP 404: not in a Bitcoin block yet
            if getattr(exc, 'code', None) != 404: say('note', 'calendar', f'{host(uri)}: {exc}')
    return changed
def cli(*args):
    if (command := shlex.split(ENV.get('RF_OTS_BITCOIN_CLI', 'off'))) in ([], ['off']): raise Unchecked('no node')
    return subprocess.run(command + list(args), capture_output=True, text=True, timeout=60, check=True).stdout.strip()
def checked(header, block_hash, at):  # the header, once it hashes to its block's hash and meets its proof-of-work and the floor
    work = hashlib.sha256(hashlib.sha256(header).digest()).digest()
    bits = int.from_bytes(header[72:76], 'little')
    target = (bits & 0x7fffff) * 256 ** (bits >> 24) // 256 ** 3
    if len(header) != 80 or work[::-1].hex() != block_hash or bits & 0x800000 or int.from_bytes(work, 'little') > target \
            or not 0 < target <= (0xffff << 208) // int(ENV['RF_OTS_MIN_DIFFICULTY']):
        raise Bad(f'the header of block {at} fails its hash or proof-of-work check')
    return header
@functools.lru_cache(maxsize=None)
def block(at):  # (80-byte header, who vouched for it, confirmations) of the block at a height
    try:
        if cli('getblockhash', '0') != GENESIS: raise Unchecked('the node is not on Bitcoin mainnet')
        block_hash = cli('getblockhash', str(at))
        header = checked(bytes.fromhex(cli('getblockheader', block_hash, 'false')), block_hash, at)
        return header, 'your own Bitcoin node', int(cli('getblockcount')) - at + 1
    except (Unchecked, OSError, ValueError, subprocess.SubprocessError): pass  # no usable node: ask the explorers
    headers, tips = set(), []
    for base in [url.rstrip('/') for url in ENV['RF_OTS_EXPLORERS'].split() if host(url) not in DOWN]:
        try:
            block_hash = fetch(f'{base}/block-height/{at}', ots=False, limit=100).decode().strip()
            if not re.fullmatch('[0-9a-f]{64}', block_hash): raise Unchecked('no block hash in the answer')
            headers.add(checked(bytes.fromhex(fetch(f'{base}/block/{block_hash}/header', ots=False, limit=200).decode()), block_hash, at))
            tips.append(int(fetch(f'{base}/blocks/tip/height', ots=False, limit=20)))
        except (Unchecked, *NET) as exc: say('note', 'explorer', f'{host(base)}: {exc}')
    if len(headers) > 1: raise Bad(f'block explorers disagree about block {at}')
    if len(tips) < 2: raise Unchecked(f'block {at} needs your own node, or two block explorers that agree')
    return headers.pop(), f'{len(tips)} block explorers that agree', min(tips) - at + 1
def bitcoin(root):  # (block, time, confirmations, source) of each Bitcoin attestation, each reaching its Merkle root
    found = []
    for node, payload in root.kinds(BITCOIN):
        header, source, depth = block(at := height(payload))
        if header[36:68] != node.msg: raise Bad(f'the proof does not reach the Merkle root of block {at}')
        found.append((at, int.from_bytes(header[68:72], 'little'), depth, source))
    return found
def report(label, root, anchor):  # says what the proof shows; True once it is deep enough
    if root.msg.hex() != anchor.lower(): raise Bad(f'the proof is of hash {root.msg.hex()[:16]}, not of this anchor')
    if not (found := bitcoin(root)):
        pending = sorted({host(pending_uri(p)) for _, p in root.kinds(PENDING)})
        say('note', label, 'waiting for a Bitcoin block; pending at ' + (', '.join(pending) or 'no calendar'))
        return False
    at, when, depth, source = min(found)
    enough, when = depth >= int(ENV['RF_OTS_CONFIRMATIONS']), time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(when))
    say('ok' if enough else 'note', label, f'existed before Bitcoin block {at} of {when}: {depth} confirmations, per {source}')
    return enough
def pins(path):
    anchors = {}
    with open(path, encoding='utf-8') as handle:
        for line in handle:
            if not line.endswith('\n') or not line.strip(): continue  # blank, or still being written
            seq, anchor = (pin.get('seq'), pin.get('anchor_hash')) if isinstance(pin := json.loads(line), dict) else (0, '')
            if type(seq) is not int or seq < 1 or seq in anchors or not re.fullmatch('[0-9a-f]{64}', str(anchor)):
                raise Bad(f'malformed pin {line[:50]!r}')
            anchors[seq] = anchor
    return dict(sorted(anchors.items()))
def run(mode, pins_path, folder, have_path=os.devnull):  # sync: submit, finish, check unpublished proofs; check: published ones
    anchors, status, good, waiting, late, stuck = pins(pins_path), 0, 0, [], 0, set()
    with open(have_path) as handle: have = set(handle.read().split())
    for name in sorted(os.listdir(folder)) if mode == 'check' else [f'{seq:08d}.ots' for seq in anchors]:
        seq, path = int(name[:8]), os.path.join(folder, name)
        try:
            if seq not in anchors: raise Bad('not the proof of a pinned anchor')
            if name in have: continue
            if not os.path.exists(path):  # once too few calendars take an anchor, the rest wait for the next run
                root, took = stamp(bytes.fromhex(anchors[seq])) if not waiting else (None, [])
                if len(took) >= int(ENV['RF_OTS_MIN_CALENDARS']):
                    save(path, root)
                    say('ok', f'#{seq}', f'submitted to {", ".join(took)}; Bitcoin confirms it within hours')
                else: waiting.append(seq)
                continue
            root = load(path)
            if mode == 'sync' and upgrade(root): save(path, root)
            if report(f'#{seq}', root, anchors[seq]):
                good += 1
                if mode == 'sync': print(f'ready\t{name}\t', flush=True)
            elif mode == 'check': raise Bad('published without a Bitcoin block deep enough to show')
            elif not root.kinds(BITCOIN):  # in no block yet: did a calendar or explorer it needs give no answer?
                late, stuck = late + 1, stuck | (DOWN & {host(u) for u in [pending_uri(p) for _, p in root.kinds(PENDING)] + ENV['RF_OTS_EXPLORERS'].split()})
        except Unchecked as exc: status = say('warn', f'#{seq}', f'not checked: {exc}') or status or 2
        except Bad as exc: status = say('bad', f'#{seq}', exc) or 4
    if waiting:  # the calendars' notes above say why
        status = say('warn', 'calendars', f'{len(waiting)} anchor(s) from #{waiting[0]} not submitted: too few calendars took them; the next run retries') or status or 2
    if stuck:  # proofs that may be in a block by now, but their calendars or explorers gave no answer: not done
        status = say('warn', 'network', f'{late} proof(s) not finished: {", ".join(sorted(stuck))} did not answer; the next run retries') or status or 2
    if mode == 'check':  # none verified and none unreachable: nothing was published to check
        status = status or (0 if good else 4)
        say({0: 'ok', 2: 'warn', 4: 'bad'}[status], 'bitcoin', f'{good} published proof(s) verified, of {len(anchors)} pinned anchors')
    return status
def main(command, *args):
    try:
        if command != 'verify': return run(command, *args)
        root = load(args[0])
        return 0 if report(os.path.basename(args[0]), root, (args[1:] or [root.msg.hex()])[0]) else 4
    except Unchecked as exc: return say('warn', 'bitcoin', f'could not check: {exc}') or 2
    except (Bad, OSError, ValueError) as exc: return say('bad', 'bitcoin', exc) or 4
sys.exit(main(*sys.argv[1:]))
PY
)
py() { "$PYTHON" -I -c "$PY" "$@"; }
render() {  # Python's lines to the screen and the log; proofs ready to publish to $WORK/ready
  local kind label text
  while IFS=$'\t' read -r kind label text; do
    log "$kind $label $text"; case $kind in ok|warn|bad|note) "$kind" "$label" "$text" ;; ready) printf '%s\n' "$label" >>"$WORK/ready" ;; esac
  done
}
fetch() {  # a published branch, read-only: prints its tip, or nothing if it has none yet
  gnet fetch -q --no-tags origin "+refs/heads/$1:refs/remotes/origin/$1" 2>>"$LOG_FILE" || log "fetch $1 failed"
  g rev-parse -q --verify "refs/remotes/origin/$1^{commit}" 2>/dev/null || true
}
branch_readme() { cat <<'MD'
# rf-node-ots

Written only by `termux/rf-ots.sh`. `SSSSSSSS.ots` is an OpenTimestamps proof that the anchor hash of pin S (`node-pins.jsonl` on
`rf-node-pins`) is committed in a Bitcoin block: SHA-256 operations up to the block header's Merkle root, with no signature, key or
authority. It shows anyone that the anchor existed before that block (block times are good to about two hours), with nothing in it a
quantum computer could forge. Proofs here are never changed or removed. Check one with the official client and your own Bitcoin node,
`ots verify -d ANCHOR_HASH SSSSSSSS.ots`, or all of them against the pins: `bash termux/rf-ots.sh verify`.
MD
}
publish() {  # the proofs listed in $WORK/ready, as one fast-forward commit of the branch
  local tip=$1 entries="" name shown="" tree commit
  [[ -s $WORK/ready ]] || return 0
  if [[ -n $tip ]]; then entries="$(g ls-tree "$tip" | { grep -v $'\tREADME.md$' || true; })" || { bad "published" "cannot read $tip"; return 5; }; fi
  while IFS= read -r name; do  # a published proof stays exactly as it was published
    if [[ -n $tip ]] && g cat-file -e "$tip:$name" 2>/dev/null; then continue; fi
    entries+="${entries:+$'\n'}100644 blob $(g hash-object -w -- "$PROOFS/$name")"$'\t'"$name"
    shown+="${shown:+, }#$((10#${name%.ots}))"
  done <"$WORK/ready"
  [[ -n $shown ]] || return 0
  tree="$({ printf '%s\n' "$entries"; printf '100644 blob %s\tREADME.md\n' "$(branch_readme | g hash-object -w --stdin)"; } | g mktree)"
  g config --get user.email >/dev/null || export GIT_AUTHOR_NAME=rf-ots GIT_COMMITTER_NAME=rf-ots \
    GIT_AUTHOR_EMAIL=rf-ots@node.invalid GIT_COMMITTER_EMAIL=rf-ots@node.invalid
  commit="$(printf 'ots: Bitcoin proofs of anchors %s\n\nrf-ots %s\n' "$shown" "$RF_OTS_VERSION" | g commit-tree "$tree" ${tip:+-p "$tip"})"
  # A plain push of a commit that exists (an empty one would delete the branch); never forced.
  if [[ ! $commit =~ ^[0-9a-f]{40,64}$ ]] || ! gnet push -q origin "$commit:refs/heads/$RF_OTS_BRANCH" >>"$LOG_FILE" 2>&1; then
    bad "published" "push to $RF_OTS_BRANCH failed (see $LOG_FILE); the proofs go out with the next run"; return 5
  fi
  g update-ref "refs/remotes/origin/$RF_OTS_BRANCH" "$commit"
  ok "published" "$RF_OTS_BRANCH ${commit:0:12}: Bitcoin proofs of anchors $shown"
}
finish() {
  local outcome=([2]="${Y}incomplete: the next run retries" [5]="${Y}not pushed: the next run retries")
  log "END rc=$1"
  if (($1)); then printf '\n── %s (exit %d)%s ──\n' "${outcome[$1]:-${R}needs attention}" "$1" "$N"; else printf '\n── %sdone%s ──\n' "$G" "$N"; fi
  if (($1)) && command -v termux-notification >/dev/null 2>&1; then timeout 20 termux-notification --id rf-ots \
    --title "RightsFrames Bitcoin proofs: exit $1" --content "log: $LOG_FILE" >/dev/null 2>&1 || true; fi
  exit "$1"
}
do_run() {
  local tip rc=0 pushed=0 url
  exec 9>"$RF_OTS_HOME/lock"
  if command -v flock >/dev/null 2>&1; then flock -n 9 || die "another rf-ots is running"; fi
  printf '── RightsFrames Bitcoin proofs %s ── %s\n' "$RF_OTS_VERSION" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  log "START rf-ots $RF_OTS_VERSION pins=$RF_PINS_FILE repo=$RF_REPO_DIR"
  [[ -s $RF_PINS_FILE ]] || die "no pins at $RF_PINS_FILE yet: rf-daily writes them"
  # The configured URL, not `git remote get-url` (which expands insteadOf rewrites).
  url="$(g config --get remote.origin.url | tr '[:upper:]' '[:lower:]' \
    | sed -E 's#^(https?://|ssh://)?([^/@]*@)?##; s#^github\.com[:/]#github.com/#; s#\.git$##; s#/+$##' || true)"
  [[ $url == "github.com/${EXPECTED_REPO,,}" ]] || die "origin is not https://github.com/$EXPECTED_REPO; nothing is pushed elsewhere"
  mkdir -p -- "$PROOFS"
  tip="$(fetch "$RF_OTS_BRANCH")"
  if [[ -n $tip ]]; then g ls-tree --name-only "$tip" >"$WORK/have"; else : >"$WORK/have"; fi
  py sync "$RF_PINS_FILE" "$PROOFS" "$WORK/have" 2>>"$LOG_FILE" | render || rc=$?
  publish "$tip" || pushed=$?
  finish $((pushed > rc ? pushed : rc))
}
do_verify() {  # anyone's check of the published record: reads GitHub, changes nothing
  local ots pins name rc=0 checked=0
  if (($#)); then py verify "$@" | render || rc=$?; return "$rc"; fi
  ots="$(fetch "$RF_OTS_BRANCH")" pins="$(fetch rf-node-pins)"
  if [[ -z $ots || -z $pins ]]; then bad "github" "could not fetch $RF_OTS_BRANCH and rf-node-pins"; return 2; fi
  ok "github" "$RF_OTS_BRANCH ${ots:0:12} and rf-node-pins ${pins:0:12} of $(g config --get remote.origin.url)"
  # Published once, never changed: one root, no merges, and no proof edited, renamed or removed.
  if [[ $(g rev-list --max-parents=0 "$ots" | grep -c .) -ne 1 || -n $(g rev-list --min-parents=2 "$ots") \
        || -n $(g log --format= --name-only --diff-filter=DMRTC "$ots" -- . ':(exclude)README.md') ]]; then
    bad "history" "$RF_OTS_BRANCH was rewritten: a proof was changed or removed, or history merged"; rc=4
  else ok "history" "$RF_OTS_BRANCH only ever gained proofs ($(g rev-list --count "$ots") commits)"; fi
  g cat-file blob "$pins:node-pins.jsonl" >"$WORK/pins" && mkdir -p -- "$WORK/proofs"
  while IFS= read -r name; do
    [[ $name =~ ^[0-9]{8}\.ots$ ]] && g cat-file blob "$ots:$name" >"$WORK/proofs/$name" 2>/dev/null && continue
    [[ $name == README.md ]] || { bad "files" "not a proof: $name"; rc=4; }
  done < <(g ls-tree --name-only "$ots")
  py check "$WORK/pins" "$WORK/proofs" | render || checked=$?
  return $((checked > rc ? checked : rc))
}
do_install() {
  local dir="$PREFIX/bin" job previous
  [[ -d $dir && -w $dir ]] || dir="$HOME/bin"
  mkdir -p -- "$dir" && chmod 0700 -- "$SELF" && ln -sfn -- "$SELF" "$dir/rf-ots" && ok "installed" "$dir/rf-ots -> $SELF"
  command -v crontab >/dev/null 2>&1 || die "no crontab: run rf-daily --install first, it sets up cron"
  job="$RF_OTS_SCHEDULE $BASH $SELF >>$RF_OTS_HOME/cron.out 2>&1 $CRON_TAG"
  [[ $RF_OTS_SCHEDULE =~ ^[0-9*/,-]+( [0-9*/,-]+){4}$ && $job != *%* ]] || die "RF_OTS_SCHEDULE needs five cron fields, and no path a %"
  previous="$(crontab -l 2>/dev/null || true)" && printf '%s\n' "$previous" >"$RF_OTS_HOME/crontab.before-$(date -u +%Y%m%dT%H%M%SZ)"
  { printf '%s\n' "$previous" | grep -vF -- "$CRON_TAG" | grep -v '^$' || true; printf '%s\n' "$job"; } | crontab - || die "crontab could not be written"
  ok "schedule" "$RF_OTS_SCHEDULE every day (cron; other jobs kept, the old crontab saved)"
  note "next" "run rf-ots now, and add $RF_OTS_BRANCH to the rf-node-pins ruleset on GitHub"
}
MODE=${1:-run}
case $MODE in
  run|verify|--install) shift $(($# > 0)) ;;
  --version) printf 'rf-ots %s\n' "$RF_OTS_VERSION"; exit 0 ;;
  -h|--help) sed -n '/^#  The anchors/,/^#  branch); 5 checked/p' "$SELF" | sed -E 's/^# {0,2}//'; exit 0 ;;
  *) die "unknown argument: $1 (see --help)" ;;
esac
(($# == 0)) || [[ $MODE == verify && $# -le 2 ]] || die "unexpected argument: $1 (see --help)"
[[ $RF_OTS_MIN_CALENDARS =~ ^[1-9][0-9]?$ && $RF_OTS_CONFIRMATIONS =~ ^[0-9]{1,4}$ && $RF_OTS_MIN_DIFFICULTY =~ ^[1-9][0-9]{0,20}$ \
   && $RF_OTS_BRANCH =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $RF_OTS_BRANCH != *..* ]] || die "a malformed RF_OTS_ setting (see --help)"
{ command -v "$PYTHON" && command -v git; } >/dev/null 2>&1 || die "needs $PYTHON and git: pkg install python git"
if [[ $MODE == verify ]]; then LOG_FILE=/dev/null; else mkdir -p -- "$RF_OTS_HOME"; fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rf-ots.XXXXXX")"; trap 'rm -rf -- "$WORK"' EXIT
case $MODE in run) do_run ;; --install) do_install ;; verify) rc=0; do_verify "$@" || rc=$?; exit "$rc" ;; esac
