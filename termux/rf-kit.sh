#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-kit.sh — the phone's half of keeping next-key kits OFF the phone
# =============================================================================
#  A next-key kit (tools/rf_rotate_keys.py) holds the private keys the node's next
#  key rotation installs: with the key passphrase it rotates the keys even when the
#  ones in force are stolen. So it lives OFF the phone, in two places
#  (docs/CONTINUITY.md): on the PC and in Google Drive. tools/rf-kit.ps1 is the PC's
#  half. The two meet in the phone's Download folder, which the PC reaches over USB
#  with adb. Without a PC, the phone's own apps take the kit to Google Drive and to a
#  USB drive, and bring it back.
#
#  (rf kit ... runs the same commands.)
#
#    bash termux/rf-kit.sh status          the keys, the commitment, and any kit here
#    bash termux/rf-kit.sh send rf-kit-3   check that ~/rf-kit-3 opens and is the
#                                          committed kit, put it in Download for the PC
#                                          (rf-kit save), wait until the PC says it holds
#                                          the same files on the PC and in Google Drive,
#                                          then delete it from the phone. No PC: type n,
#                                          and it leaves as one file, rf-kit-3.zip
#    bash termux/rf-kit.sh take            take the kit the PC put in Download
#                                          (rf-kit send) and check it. No PC: the one that
#                                          you downloaded from Google Drive, as one file,
#                                          or the files of its folder (take rf-kit-3)
#    bash termux/rf-kit.sh rotate          rotate the keys with the committed kit (a
#                                          suite v5 node upgrades to v6), publish the
#                                          rotation with rf-daily, then send the new kit
#                                          to the PC as above
#    bash termux/rf-kit.sh passphrase      check your copy of the key passphrase that is
#                                          kept off the phone (or see it once to make one)
#    bash termux/rf-kit.sh rekey           change the key passphrase (when the old one is
#                                          seen by anyone), right before a rotation: take
#                                          the committed kit from the PC, make a new
#                                          passphrase, show it once and check your copy,
#                                          re-seal the node's keys and the kit with it,
#                                          then rotate as above, so the new kit is sealed
#                                          with the new passphrase. rf-kit retire on the PC
#                                          then deletes the used kit's copies there and in
#                                          Google Drive, which the old one opens
#
#  A kit leaves the phone only when its private keys open with the key passphrase
#  and match its public keys (rf_rotate_keys.py check-kit), only sealed, and only if
#  it is the kit the record commits to. The phone deletes its copy only when the PC
#  sends back the SHA-256 of every file it holds, and they all match; without a PC, only
#  when the file that comes back from Google Drive is the same, and you say that a second
#  place has it too. The login at Google Drive that rf backup uses never takes a kit there:
#  it is on the phone, like the passphrase file, so whoever breaks in could open the kit.
#
#  In the Download folder, rf-kit-N.to-pc says the phone finished putting rf-kit-N
#  there for the PC, rf-kit-N.to-phone that the PC finished putting it there for the
#  phone, and rf-kit-N.sha256 is the PC's receipt. Neither side takes a kit before
#  its marker is there, or one the other side is still sending.
#
#  Environment: RF_DATA_DIR (default ~/rightsframes-data), RF_KEY_PASSPHRASE_FILE
#  (default ~/.rightsframes/secrets/rf_key_passphrase), RF_KIT_SHARED_DIR (default
#  ~/storage/downloads, the Download folder), RF_KIT_WAIT_SECONDS (how long send,
#  take and rotate wait for the PC, default 3600), RF_KIT_PUBLISH (the command that
#  publishes a rotation, default: bash termux/rf-daily.sh).
#
#  Exit codes: 0 done, 1 stopped (it says what changed, if anything), 3 waited for
#  the PC in vain (run the same command again).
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

set -uo pipefail
umask 077

CODE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1
DATA_DIR="${RF_DATA_DIR:-$HOME/rightsframes-data}"
SHARED="${RF_KIT_SHARED_DIR:-$HOME/storage/downloads}"
WAIT_SECONDS="${RF_KIT_WAIT_SECONDS:-3600}"
PUBLISH="${RF_KIT_PUBLISH:-bash $CODE_DIR/termux/rf-daily.sh}"
SENDING="$HOME/.rightsframes/rf-kit-sending"   # the kit a rotation made, until it is off the phone
REKEYED="$HOME/.rightsframes/rf-kit-rekeyed"   # the kit a passphrase change re-sealed, until it is used
PYTHON="${PYTHON:-$(command -v python || command -v python3 || echo python)}"
SEALED='BEGIN RF SEALED PRIVATE KEY'
PC_HAS_IT='the PC and Google Drive hold the same files'
if [[ -z ${RF_KEY_PASSPHRASE_FILE:-} && -z ${RF_KEY_PASSPHRASE:-} \
      && -r $HOME/.rightsframes/secrets/rf_key_passphrase ]]; then
  export RF_KEY_PASSPHRASE_FILE="$HOME/.rightsframes/secrets/rf_key_passphrase"
fi

say() { printf '%s\n' "$*"; }
stop() { say "STOP: $*"; exit 1; }
valid_name() { [[ ${1:-} =~ ^rf-kit-[1-9][0-9]{0,5}$ ]]; }
rk() { (cd "$CODE_DIR" && "$PYTHON" tools/rf_rotate_keys.py --data-dir "$DATA_DIR" "$@"); }
# The phone's clock, as the phone shows it.
local_time() {
  "$PYTHON" -c 'import datetime, sys
print(datetime.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")).astimezone().strftime("%Y-%m-%d %H:%M"))' "$1"
}
manifest_value() {  # manifest_value DIR FIELD
  "$PYTHON" -c 'import json, sys
print(json.load(open(sys.argv[1] + "/rf-next-key.json")).get(sys.argv[2]) or "")' "$1" "$2" 2>/dev/null
}
need_shared() {
  [[ -d $SHARED ]] || stop "no access to the Download folder ($SHARED): run termux-setup-storage, allow it, then run this again"
}
in_daily_window() { case "$(date +%H%M)" in 03[0-3]?|034[0-4]) return 0 ;; esac; return 1; }

# Node status: sets SUITE COMMITMENT SINCE PENDING_SEQ PENDING_DIGEST PENDING_EFFECTIVE
# INSTALL_PENDING UPGRADING LAST_ROTATION_KEY ("-" where empty).
#
# A rotation cut short after its anchor was written and before its keys were installed: the new
# public keys are not in place, so the anchor log cannot verify yet and the status exits 1. That
# one state goes through (the ledger itself must verify): finishing the rotation installs the
# keys and checks the log again. Anything else that does not verify stops here.
read_status() {
  local json rc=0 chain
  json="$(rk status 2>/dev/null)" || rc=$?
  [[ -n $json ]] || stop "the node's status failed: $(rk status 2>&1 | tail -n 1)"
  read -r SUITE COMMITMENT SINCE PENDING_SEQ PENDING_DIGEST PENDING_EFFECTIVE INSTALL_PENDING UPGRADING \
    LAST_ROTATION_KEY KEY_ID LAST_ROTATION_SEQ chain < <(printf '%s' "$json" | "$PYTHON" -c 'import json, sys
s = json.load(sys.stdin)
p = s.get("kit_replacement_pending") or {}
r = (s.get("rotations") or [{}])[-1]
v = [s["suite"], s.get("next_key_digest"), s.get("committed_at_anchor"), p.get("replaced_at"),
     p.get("next_key_digest"), p.get("effective_at"), s.get("install_pending"),
     s.get("upgrade_in_progress"), r.get("key_id"), s.get("key_id"), r.get("seq"),
     str(s.get("chain")).split(" ")[0]]
print(" ".join("-" if x in (None, "") else str(x) for x in v))')
  if ((rc)) && [[ $INSTALL_PENDING != True || $chain != verified ]]; then
    stop "the node's ledger does not verify ($(printf '%s' "$json" | "$PYTHON" -c 'import json, sys
s = json.load(sys.stdin)
print(s.get("chain"), s.get("anchors"), sep="; ")'))"
  fi
}

# check_kit DIR: the kit opens with the key passphrase and matches its manifest.
# Sets ROLE (next, replacement, in-force, none), DIGEST, EFFECTIVE; else says why and fails.
check_kit() {
  local json err rc=0
  err="$(mktemp)" || return 1
  json="$(rk check-kit --kit "$1" 2>"$err")" || rc=$?
  if [[ -z $json ]]; then
    [[ -n ${QUIET_CHECK:-} ]] || sed -n 's/^rf-rotate-keys: //p' "$err" | tail -n 3
    rm -f -- "$err"; return 1
  fi
  rm -f -- "$err"
  read -r ROLE DIGEST EFFECTIVE CHAIN_ANCHORS < <(printf '%s' "$json" | "$PYTHON" -c 'import json, sys
r = json.load(sys.stdin)
print(r["role"].replace(" ", "-"), r["next_key_digest"], r.get("effective_at") or "-",
      (r.get("chain") or "") + "; " + (r.get("anchors") or ""))')
  if ((rc)); then say "the node's ledger does not verify ($CHAIN_ANCHORS)"; return 1; fi
}
# with_passphrase FILE CMD...: CMD with the key passphrase in FILE.
with_passphrase() {
  local saved=${RF_KEY_PASSPHRASE_FILE:-} rc=0
  export RF_KEY_PASSPHRASE_FILE=$1; shift
  "$@" || rc=$?
  export RF_KEY_PASSPHRASE_FILE=$saved
  return $rc
}
# printf '%s' TEXT | matches_file FILE: TEXT is the passphrase in FILE (compared in constant time).
matches_file() {
  "$PYTHON" -c 'import hmac, sys
raw = open(sys.argv[1], "rb").read()
raw = raw[:-2] if raw.endswith(b"\r\n") else raw[:-1] if raw.endswith(b"\n") else raw
sys.exit(0 if hmac.compare_digest(sys.stdin.buffer.read(), raw) else 1)' "$1"
}
# show_once FILE: the passphrase in FILE on screen until Enter, then the screen is wiped.
show_once() {
  printf 'Press Enter to show it (Ctrl+C to stop): '
  read -r _ || return 1
  say ""
  "$PYTHON" -c 'import sys
raw = open(sys.argv[1], "rb").read()
raw = raw[:-2] if raw.endswith(b"\r\n") else raw[:-1] if raw.endswith(b"\n") else raw
print("    " + raw.decode("utf-8"))' "$1"
  say ""
  printf 'Press Enter once it is written down: the screen is then wiped. '
  read -r _ || true
  clear 2>/dev/null || true
  printf '\033[3J\033[H\033[2J'
}
role_text() {
  case "$ROLE" in
    next) say "the next keys (the kit the record commits to)" ;;
    replacement) say "the replacement kit, usable from $(local_time "$EFFECTIVE") (phone time)" ;;
    in-force) say "the keys the node signs with now (a used kit)" ;;
    *) say "keys the record does not refer to" ;;
  esac
}
unsealed_keys() {
  find "$1" -maxdepth 1 -type f -name '*.pem' ! -name '*.pub.pem' -exec grep -L -- "$SEALED" {} + 2>/dev/null
}
# one_file pack DIR FILE: a kit as one file. one_file unpack FILE DIR: back from it, or from the zip
# that Google Drive makes of a kit's folder. Only the names that a kit has, and each of them once.
one_file() {
  "$PYTHON" -c 'import os, re, sys, zipfile
what, source, target = sys.argv[1:]
if what == "pack":
    with zipfile.ZipFile(target, "w") as kit:
        for name in sorted(os.listdir(source)):
            kit.write(os.path.join(source, name), name)
else:
    with zipfile.ZipFile(source) as kit:
        for entry in kit.infolist():
            name = entry.filename.rpartition("/")[2]
            if re.fullmatch(r"rf-next-key\.json|signing_key\w*(\.pub)?\.pem", name) and entry.file_size < 65536:
                with open(os.path.join(target, name), "xb") as out:
                    out.write(kit.read(entry))' "$@" 2>/dev/null
}
# receipt_ok DIR RECEIPT: the PC's receipt names every file of DIR, with its SHA-256.
receipt_ok() {
  [[ -f $2 && -d $1 ]] || return 1
  local files lines
  files="$(find "$1" -maxdepth 1 -type f | wc -l)"
  lines="$(grep -c . "$2")"
  ((files > 0 && files == lines)) && (cd "$1" && sha256sum -c --quiet --strict -- "$2" >/dev/null 2>&1)
}
# Every kit name in use here, in Download and on the record's side, for the next number.
next_kit_name() {
  local n max=1 d
  for d in "$HOME"/rf-kit-* "$SHARED"/rf-kit-* "$@"; do
    d="${d##*/}"; d="${d%%[!a-z0-9-]*}"; d="${d%.sha256}"
    [[ $d =~ ^rf-kit-([1-9][0-9]{0,5})$ ]] || continue
    n="${BASH_REMATCH[1]}"; ((n > max)) && max=$n
  done
  printf 'rf-kit-%s\n' "$((max + 1))"
}
kit_with_digest() {  # kit_with_digest DIGEST: the name of the kit in ~ that commits to it
  local d
  for d in "$HOME"/rf-kit-*; do
    [[ -f $d/rf-next-key.json ]] && valid_name "${d##*/}" || continue
    [[ $(manifest_value "$d" next_key_digest) == "$1" ]] && { say "${d##*/}"; return 0; }
  done
  return 1
}
kit_with_key() {  # kit_with_key KEY_ID: the name of the kit in ~ whose Ed25519 key it is
  local d
  for d in "$HOME"/rf-kit-*; do
    [[ -f $d/rf-next-key.json ]] && valid_name "${d##*/}" || continue
    [[ $(manifest_value "$d" key_id) == "$1" ]] && { say "${d##*/}"; return 0; }
  done
  return 1
}

# -------------------------------------------------------------------- status ---
cmd_status() {
  read_status
  say "keys      suite $SUITE, signing with ${KEY_ID:0:20}..."
  if [[ $COMMITMENT == - ]]; then
    say "next     nothing committed yet (tools/rf_rotate_keys.py prepare)"
  else
    say "next     ${COMMITMENT:0:12}, committed at anchor $SINCE"
  fi
  if [[ $PENDING_SEQ != - ]]; then
    say "         replaced at anchor $PENDING_SEQ by ${PENDING_DIGEST:0:12}, from $(local_time "$PENDING_EFFECTIVE") (phone time)"
  fi
  if [[ $INSTALL_PENDING == True ]]; then
    say "rotation cut short before its keys were installed: run  bash termux/rf-kit.sh rotate  to finish it"
  fi
  local d found=0
  for d in "$HOME"/rf-kit-*; do
    [[ -f $d/rf-next-key.json ]] || continue
    found=1
    say "on phone ${d##*/} (${d}), commits to $(manifest_value "$d" next_key_digest | cut -c1-12)"
  done
  ((found)) || say "on phone no kit (as it should be: kits live off the phone, in two places)"
  if [[ -n ${RF_KEY_PASSPHRASE_FILE:-} && -e $RF_KEY_PASSPHRASE_FILE.new ]]; then
    say "passphrase a change of the key passphrase did not finish: run  bash termux/rf-kit.sh rekey"
  fi
  if [[ -d $SHARED ]]; then
    for d in "$SHARED"/rf-kit-*; do
      [[ -e $d ]] && say "Download ${d##*/}"
    done
  fi
  return 0
}

# ---------------------------------------------------------------------- send ---
finish_send() {  # finish_send NAME WHERE: two places hold it; delete the phone's copies
  local name=$1 file
  while file="$(came_back "$name")"; do rm -f -- "$file" || break; done
  rm -rf -- "${HOME:?}/$name" "${SHARED:?}/$name" "$SHARED/$name.sha256" "$SHARED/$name.to-pc" \
    "$SHARED/$name.to-phone" "$HOME/.rightsframes/$name.zip"
  if [[ -f $SENDING && $(cat "$SENDING") == "$name" ]]; then rm -f -- "$SENDING"; fi
  say "$name is off the phone: $2."
}
came_back() {  # came_back NAME: the file in Download that is the same as the one that left without a PC
  local file
  for file in "$SHARED/$1"*.zip; do
    cmp -s -- "$file" "$HOME/.rightsframes/$1.zip" && { say "$file"; return 0; }
  done
  return 1
}

# without_pc NAME: this phone's own apps take the kit to two places, as one file. The first place has
# it once the same file came back from there.
without_pc() {
  local name=$1 file="$HOME/.rightsframes/$1.zip" waited=0 answer=
  rm -rf -- "${SHARED:?}/$name" "$SHARED/$name.to-pc" "$file"
  mkdir -p -- "${file%/*}" && one_file pack "$HOME/$name" "$file" \
    || { rm -f -- "$file"; stop "could not write $file. Nothing was sent."; }
  if ! came_back "$name" >/dev/null; then
    say "1. A window opens: tap Drive, then Save."
    termux-open --send "$file" 2>/dev/null || say "   No window? Take the file to Google Drive yourself: $file"
    say "2. In the Google Drive app, tap the three dots next to $name.zip, then Download."
    say "Waiting until it is back (Ctrl+C stops waiting; $name then stays on the phone)..."
    until came_back "$name" >/dev/null; do
      if ((waited >= WAIT_SECONDS)); then
        say "$name.zip is not back yet: ~/$name stays on the phone. Run this again once it is in Download."
        exit 3
      fi
      sleep 3; waited=$((waited + 3))
    done
  fi
  say "OK: the file that came back is the same."
  say "3. One place is not enough. Plug in a USB drive. In the app Files or My Files, copy $name.zip"
  say "   from Download to it. Then type  done  and press Enter."
  printf '> '
  IFS= read -r answer || true
  [[ $answer == 'done' ]] || stop "~/$name stays on the phone. Run this again once a second place has it."
  finish_send "$name" "Google Drive gave back the same file, and you put it in a second place"
}

# pause: three seconds, or until a line is typed (ANSWER).
pause() {
  local rc=0
  ANSWER=
  IFS= read -r -t 3 ANSWER || rc=$?
  ((rc == 0 || rc > 128)) || sleep 3  # nobody can type here
}

cmd_send() {
  local name=${1:-} dir staged receipt waited=0 bad=0 next_note=300
  valid_name "$name" || stop "usage: bash termux/rf-kit.sh send rf-kit-N"
  dir="$HOME/$name"; staged="$SHARED/$name"; receipt="$SHARED/$name.sha256"
  need_shared
  if [[ ! -d $dir ]]; then
    stop "there is no ~/$name on this phone (bash termux/rf-kit.sh status shows what is here)"
  fi
  if receipt_ok "$dir" "$receipt"; then finish_send "$name" "$PC_HAS_IT"; return 0; fi
  check_kit "$dir" || stop "~/$name is not a usable kit (above). Nothing was sent."
  case "$ROLE" in
    next|replacement) ;;
    *) stop "~/$name holds $(role_text), not the kit the record commits to. Nothing was sent." ;;
  esac
  local open; open="$(unsealed_keys "$dir")"
  [[ -z $open ]] || stop "~/$name has private keys that are not sealed (${open//$'\n'/, }). Seal the node's keys first (tools/rf_seal_keys.py). Nothing was sent."
  rm -f -- "$receipt" "$SHARED/$name.to-phone"
  if [[ -e $staged ]] && ! diff -rq -- "$dir" "$staged" >/dev/null 2>&1; then
    if [[ -f $staged/rf-next-key.json && $(manifest_value "$staged" next_key_digest) != "$DIGEST" ]]; then
      stop "the Download folder holds a different $name: move it out of Download, then run this again. Nothing was sent."
    fi
    rm -rf -- "$staged" "$SHARED/$name.to-pc"
  fi
  if [[ ! -e $staged ]]; then
    rm -f -- "$SHARED/$name.to-pc"
    cp -r -- "$dir" "$staged" || { rm -rf -- "$staged"; stop "could not copy ~/$name to the Download folder. Nothing was sent."; }
  fi
  diff -rq -- "$dir" "$staged" >/dev/null 2>&1 || { rm -rf -- "$staged" "$SHARED/$name.to-pc"; stop "the copy in the Download folder differs from ~/$name. Nothing was sent."; }
  # The PC takes the kit only once this is there: the copy above is complete.
  printf '%s\n' "$DIGEST" > "$SHARED/$name.to-pc" \
    || { rm -rf -- "$staged" "$SHARED/$name.to-pc"; stop "could not write to the Download folder. Nothing was sent."; }
  say "$name holds $(role_text). It is in the phone's Download folder now."
  say "On the PC, run:  rf-kit save"
  say "No PC? Type  n  and press Enter."
  say "Waiting for the PC (Ctrl+C stops waiting; $name then stays on the phone)..."
  while ((waited < WAIT_SECONDS)); do
    if [[ -f $receipt ]]; then
      if receipt_ok "$dir" "$receipt"; then finish_send "$name" "$PC_HAS_IT"; return 0; fi
      bad=$((bad + 1))
      ((bad >= 3)) && stop "the PC's confirmation ($receipt) does not match ~/$name: nothing was deleted. Send me this output."
    fi
    pause; waited=$((waited + 3))
    if [[ $ANSWER == [nN]* ]]; then without_pc "$name"; return; fi
    if ((waited >= next_note && waited < WAIT_SECONDS)); then
      say "still waiting for the PC ($((waited / 60)) min): run  rf-kit save  there"; next_note=$((next_note + 300))
    fi
  done
  say "The PC has not confirmed yet: ~/$name stays on the phone. Run this again after  rf-kit save  (or"
  say "rf-kit drive $name) on the PC."
  exit 3
}

# ---------------------------------------------------------------------- take ---
# take_one NAME SOURCE...: copy a kit from Download into ~ if it opens and is committed. It is there
# as a folder, as a zip, or as loose files.
take_one() {
  local name=$1 dst="$HOME/$1" tmp; shift
  tmp="$(mktemp -d "$HOME/.rf-kit-take.XXXXXX")" || return 1
  if ! case $1 in
      *.zip) one_file unpack "$1" "$tmp" ;;
      *.json) cp -- "$@" "$tmp/" ;;
      *) cp -r -- "$1/." "$tmp/" ;;
    esac || ! chmod 700 "$tmp" || ! chmod 600 "$tmp"/*; then
    rm -rf -- "$tmp"; say "could not copy $name out of the Download folder"; return 1
  fi
  if ! check_kit "$tmp"; then rm -rf -- "$tmp"; say "$name in the Download folder is not usable (above)"; return 1; fi
  case "$ROLE" in
    next|replacement) ;;
    *) rm -rf -- "$tmp"; say "$name in the Download folder holds $(role_text), not the committed kit"; return 1 ;;
  esac
  if [[ -e $dst ]]; then
    if diff -rq -- "$tmp" "$dst" >/dev/null 2>&1; then
      rm -rf -- "$tmp"
    else
      mv -- "$dst" "$dst-old-$(date +%Y%m%d%H%M%S)" && say "an older ~/$name is kept as ~/$name-old-*"
      mv -- "$tmp" "$dst" || { rm -rf -- "$tmp"; return 1; }
    fi
  else
    mv -- "$tmp" "$dst" || { rm -rf -- "$tmp"; return 1; }
  fi
  rm -rf -- "$1.to-phone" "$@"
  say "took $name into ~/$name: it holds $(role_text). Its copy in Download is deleted."
}
# try NAME SOURCE...: take_one, but a kit that was not usable is tried again only once it changes.
declare -A TAKE_FAILED=()
try() {
  local sig
  sig="$(find "${@:2}" "$2.to-phone" -maxdepth 1 -type f -printf '%f %s %T@\n' 2>/dev/null | sort | cksum)"
  [[ ${TAKE_FAILED[$2]:-} != "$sig" ]] || return 1
  take_one "$@" && return 0
  TAKE_FAILED[$2]=$sig
  return 1
}

# take_any [NAME]: take the named kit, or any kit the PC finished sending (rf-kit-N.to-phone), or any
# that is one file, from Download. Never one this phone is sending to the PC (rf-kit-N.to-pc). With its
# name also the files of its folder as Google Drive gives them back: loose, or in a zip of its own name.
take_any() {
  local d name loose=()
  for d in "$SHARED"/rf-kit-* ${1:+"$SHARED"/drive-download-*.zip}; do
    name="${d##*/}"
    if [[ -d $d ]]; then
      [[ -f $d/rf-next-key.json && ! -e $d.to-pc && ( -n ${1:-} || -f $d.to-phone ) ]] || continue
    elif [[ -f $d && $name =~ ^(rf-kit-[1-9][0-9]{0,5})([^0-9].*)?[.]zip$ ]]; then name="${BASH_REMATCH[1]}"
    elif [[ -f $d && $name == drive-download-* ]]; then name=$1
    else continue; fi
    valid_name "$name" && [[ $name == "${1:-$name}" ]] || continue
    try "$name" "$d" && return 0
  done
  if [[ -n ${1:-} && -f $SHARED/rf-next-key.json ]]; then
    for d in "$SHARED"/signing_key{,_mldsa65,_mldsa87,_slhdsa}{,.pub}.pem; do [[ ! -f $d ]] || loose+=("$d"); done
    try "$1" "$SHARED/rf-next-key.json" "${loose[@]}" && return 0
  fi
  return 1
}

cmd_take() {
  local name=${1:-} waited=0
  [[ -z $name ]] || valid_name "$name" || stop "usage: bash termux/rf-kit.sh take [rf-kit-N]"
  need_shared
  take_any "$name" && return 0
  say "No usable kit in the phone's Download folder yet. On the PC, run:  rf-kit send${name:+ $name}"
  say "No PC? Download the kit in the Google Drive app: one file, or all files of its folder."
  if [[ -z $name && -f $SHARED/rf-next-key.json ]]; then
    say "Files of a kit are in Download already. Take them with its name in Google Drive:"
    say "bash termux/rf-kit.sh take rf-kit-N"
  fi
  say "Waiting for it (Ctrl+C stops waiting)..."
  while ((waited < WAIT_SECONDS)); do
    sleep 3; waited=$((waited + 3))
    take_any "$name" && return 0
  done
  say "No kit arrived. Run this again after  rf-kit send  on the PC."
  exit 3
}

# -------------------------------------------------------------------- rotate ---
publish() {
  say "Publishing the rotation now (rf-daily), so it is time-stamped and pinned today..."
  local rc=0
  # A backup first, but a rotation never waits for one: whoever has the old keys could be faster.
  RF_BACKUP_FIRST="${RF_BACKUP_FIRST:-0}" $PUBLISH || rc=$?
  if ((rc == 0)); then say "rf-daily published it."; else say "rf-daily exit code $rc: the rotation is done, but send me its output."; fi
}

# confirm_again: the keys were changed within a day, so a yes is not enough. Two changes in a row
# are nearly always the same instructions followed twice, and each one is public for good.
confirm_again() {
  local at answer=
  at="$("$PYTHON" -c 'import datetime as dt, json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    a = json.loads(line)
    if str(a.get("seq")) == sys.argv[2]:
        made = dt.datetime.fromisoformat(a["created_at"].replace("Z", "+00:00"))
        if dt.datetime.now(dt.timezone.utc) - made < dt.timedelta(days=1):
            print(a["created_at"])' "$DATA_DIR/anchors.jsonl" "$LAST_ROTATION_SEQ" 2>/dev/null)"
  [[ -n $at ]] || return 0
  at="$(local_time "$at")"
  say "The keys were changed already, at $at (phone time, anchor $LAST_ROTATION_SEQ)."
  say "Unless someone may have seen the new keys or passphrase since then, there is nothing to do."
  printf 'Type again to change them once more, or press Enter to leave them: '
  IFS= read -r answer || true
  [[ $answer == again ]] || stop "nothing was changed: the keys are the ones from $at"
}

# published: the newest pin names the key the node signs with now (or there is no pins file to tell).
published() {
  local pins="${RF_PINS_FILE:-$HOME/.rightsframes/node-pins.jsonl}"
  [[ ! -s $pins || $(tail -n 1 -- "$pins") == *"\"$KEY_ID\""* ]]
}

# drop_used_kit NAME: the node holds its keys now, so the phone's copy of the kit goes.
drop_used_kit() {
  rm -rf -- "${HOME:?}/$1"
  say "Deleted the used kit ~/$1 from the phone (the node holds its keys now)."
  if [[ -f $REKEYED ]]; then
    rm -f -- "$REKEYED"
    say "The old passphrase still opens the copies of $1 on the PC and in Google Drive. On the PC, after"
    say "rf-kit save, run  rf-kit retire: it deletes them, here and in Google Drive. No PC? Delete $1 in"
    say "Google Drive, from its bin too, and on your USB drive."
  fi
}

# committed_kit: KIT, the name of the committed kit in ~, taken from Download once the PC
# sends it (rf-kit send); waits for it, and exits 3 if it does not come.
committed_kit() {
  local waited=0
  KIT="$(kit_with_digest "$COMMITMENT")" || KIT=
  if [[ -z $KIT ]]; then
    take_any || true
    KIT="$(kit_with_digest "$COMMITMENT")" || KIT=
  fi
  if [[ -z $KIT ]]; then
    say "The committed kit is not on the phone. On the PC, run:  rf-kit send"
    say "No PC? Press Ctrl+C, download the kit in the Google Drive app, and take it by its name there:"
    say "bash termux/rf-kit.sh take rf-kit-N . Then run this again."
    say "Waiting for it (Ctrl+C stops waiting)..."
    while [[ -z $KIT ]] && ((waited < WAIT_SECONDS)); do
      sleep 3; waited=$((waited + 3))
      take_any || true
      KIT="$(kit_with_digest "$COMMITMENT")" || KIT=
    done
    [[ -n $KIT ]] || { say "No kit arrived. Run this again after  rf-kit send  on the PC."; exit 3; }
  fi
}

cmd_rotate() {
  local yes=${1:-} kit new out rc=0
  need_shared
  in_daily_window && stop "rf-daily runs at 03:17: run this again after 03:45"
  if [[ -f $SENDING ]]; then
    local made; made="$(cat "$SENDING")"
    if valid_name "$made" && [[ -d $HOME/$made ]]; then
      say "The last rotation's new kit $made is still on the phone: sending it to the PC first."
      # The run that made it may have stopped before it published the rotation or deleted the used kit.
      read_status
      published || publish
      if kit="$(kit_with_key "$KEY_ID")"; then drop_used_kit "$kit"; fi
      cmd_send "$made"; return
    fi
    rm -f -- "$SENDING"
  fi
  read_status
  if [[ $UPGRADING == True ]]; then
    stop "an upgrade was interrupted: run the same tools/rf_rotate_keys.py upgrade command again, then this"
  fi
  if [[ $INSTALL_PENDING == True ]]; then
    # A rotation's anchor is written, its keys are not installed: finish it.
    kit="$(kit_with_key "$LAST_ROTATION_KEY")" || stop "a rotation was interrupted, and the kit it used is not on the phone. Send me this output."
    new="$(kit_with_digest "$COMMITMENT")" || stop "a rotation was interrupted, and its new kit is not on the phone. Send me this output."
    say "Finishing the interrupted rotation to $kit..."
    out="$(rk rotate --kit "$HOME/$kit" --new-kit "$HOME/$new" 2>&1)" || stop "the rotation could not be finished: ${out##*$'\n'}"
  elif ! published && kit="$(kit_with_key "$KEY_ID")" && new="$(kit_with_digest "$COMMITMENT")"; then
    # The keys in force and the next ones are both here, and no pin shows the ones in force: a
    # rotation finished, and the run that made it stopped before it said so. Never rotate twice.
    say "The rotation to $kit is done already: finishing what comes after it."
  else
    if [[ $PENDING_SEQ != - ]]; then
      stop "the replacement kit can be used from $(local_time "$PENDING_EFFECTIVE") (phone time). Run this again then."
    fi
    [[ $COMMITMENT != - ]] || stop "no kit is committed, so there is none to rotate with"
    [[ $yes == --yes ]] || confirm_again
    committed_kit; kit=$KIT
    check_kit "$HOME/$kit" || stop "~/$kit does not open (above). Nothing was rotated."
    [[ $ROLE == next ]] || stop "~/$kit holds $(role_text). Nothing was rotated."
    new="$(next_kit_name "$kit")"
    if [[ $yes != --yes ]]; then
      say "This rotates the node's signing keys to the keys in $kit, in public and for good,"
      say "and makes $new, the kit for the rotation after it."
      printf 'Type yes to rotate now: '
      local answer=; IFS= read -r answer || true
      [[ $answer == yes ]] || stop "nothing was rotated"
    fi
    if [[ $SUITE == v5 ]]; then
      out="$(rk upgrade --kit "$HOME/$kit" --new-kit "$HOME/$new" 2>&1)" || rc=$?
    else
      out="$(rk rotate --kit "$HOME/$kit" --new-kit "$HOME/$new" 2>&1)" || rc=$?
    fi
    ((rc == 0)) || stop "the rotation failed: ${out##*$'\n'}"
  fi
  mkdir -p -- "${SENDING%/*}" && printf '%s\n' "$new" > "$SENDING"
  read_status
  say "Rotated: the node signs with suite $SUITE keys now (${KEY_ID:0:20}...), committed to $new."
  publish
  drop_used_kit "$kit"
  cmd_send "$new"
}

# ---------------------------------------------------------------- passphrase ---
cmd_passphrase() {
  local file=${RF_KEY_PASSPHRASE_FILE:-} typed=
  [[ -n $file && -r $file ]] || stop "this phone has no key passphrase file (RF_KEY_PASSPHRASE_FILE), so its keys are not sealed"
  say "Type the key passphrase from your copy kept OFF the phone, then press Enter (it is not shown)."
  say "No copy off the phone yet? Just press Enter."
  printf '> '
  IFS= read -rs typed || true
  say ""
  if [[ -n $typed ]]; then
    if printf '%s' "$typed" | matches_file "$file"; then
      say "OK: your copy matches the key passphrase. Keep it away from the PC and Google Drive copies of the kit."
      return 0
    fi
    say "NO MATCH: that is not the key passphrase. Check your copy (spaces and capitals count) and run this again."
    return 1
  fi
  say "The key passphrase opens the kits. Without it, the kit copies on the PC and in Google Drive are"
  say "useless if this phone is lost. It is shown ONCE now: write it on paper, or save it in a password"
  say "manager, NOT next to the kit copies. Do not paste or screenshot this screen."
  show_once "$file" || return 1
  say "Wiped. Now check your copy:  bash termux/rf-kit.sh passphrase"
}

# --------------------------------------------------------------------- rekey ---
# reseal DIR: re-seal the private keys in DIR from the passphrase in use to the new one.
reseal() {
  local out rc=0 old=$RF_KEY_PASSPHRASE_FILE
  out="$(cd "$CODE_DIR" && RF_KEY_PASSPHRASE_FILE="$NEW_PASSPHRASE" "$PYTHON" tools/rf_seal_keys.py \
    --data-dir "$1" --old-passphrase-file "$old" --resume 2>&1)" || rc=$?
  if ((rc)); then
    RESEAL_ERROR="$(sed -n 's/^rf-seal-keys: //p' <<<"$out" | tail -n 1)"
    [[ -n $RESEAL_ERROR ]] || RESEAL_ERROR="${out##*$'\n'}"
  fi
  return $rc
}

cmd_rekey() {
  local yes=${1:-} file=${RF_KEY_PASSPHRASE_FILE:-} kit made answer typed tries ok=0 d
  [[ -n $file && -f $file ]] || stop "this phone keeps no key passphrase file (RF_KEY_PASSPHRASE_FILE), so there is no passphrase to change"
  NEW_PASSPHRASE="$file.new"
  need_shared
  in_daily_window && stop "rf-daily runs at 03:17: run this again after 03:45"
  # The passphrase was changed and the kit re-sealed, but the rotation did not happen: do it now.
  if [[ -f $REKEYED && ! -e $NEW_PASSPHRASE ]]; then
    kit="$(cat "$REKEYED")"
    if valid_name "$kit" && [[ -d $HOME/$kit ]]; then
      say "The key passphrase is changed already, and ~/$kit re-sealed with it: rotating with $kit now."
      cmd_rotate --yes; return
    fi
    rm -f -- "$REKEYED"
  fi
  [[ ! -f $SENDING ]] || stop "the last rotation's new kit is still on the phone: run  bash termux/rf-kit.sh rotate  first (it sends it to the PC)"
  read_status
  [[ $UPGRADING != True ]] || stop "an upgrade was interrupted: run the same tools/rf_rotate_keys.py upgrade command again, then this"
  [[ $INSTALL_PENDING != True ]] || stop "a rotation was interrupted: run  bash termux/rf-kit.sh rotate  first"
  if [[ $PENDING_SEQ != - ]]; then
    stop "the passphrase is changed right before a rotation, and the replacement kit can be used from $(local_time "$PENDING_EFFECTIVE") (phone time). Run this again then."
  fi
  [[ $COMMITMENT != - ]] || stop "no kit is committed, so there is no rotation to change the passphrase with"
  [[ $yes == --yes || -s $NEW_PASSPHRASE ]] || confirm_again
  committed_kit; kit=$KIT
  # The kit opens with the passphrase in use, or, after a change that did not finish, the new one.
  if ! { [[ -s $NEW_PASSPHRASE ]] && QUIET_CHECK=1 with_passphrase "$NEW_PASSPHRASE" check_kit "$HOME/$kit"; }; then
    check_kit "$HOME/$kit" || stop "~/$kit does not open (above). Nothing was changed."
  fi
  [[ $ROLE == next ]] || stop "~/$kit holds $(role_text). Nothing was changed."
  made="$(next_kit_name "$kit")"
  if [[ $yes != --yes ]]; then
    say "This makes a new key passphrase and re-seals the node's keys and $kit with it: the old"
    say "passphrase opens nothing on this phone any more. Then it rotates the node's signing keys to"
    say "the keys in $kit, in public and for good, and makes $made, sealed with the new passphrase."
    printf 'Type yes to go on: '
    answer=; IFS= read -r answer || true
    [[ $answer == yes ]] || stop "nothing was changed"
  fi
  if [[ -s $NEW_PASSPHRASE ]]; then
    say "A new passphrase was made already, by a change that did not finish: it is the same one."
  else
    "$PYTHON" -c 'import secrets
letters = "abcdefghjkmnpqrstuvwxyz23456789"
print("-".join("".join(secrets.choice(letters) for _ in range(5)) for _ in range(6)))' > "$NEW_PASSPHRASE.tmp" \
      && chmod 600 "$NEW_PASSPHRASE.tmp" && mv -f -- "$NEW_PASSPHRASE.tmp" "$NEW_PASSPHRASE" \
      || { rm -f -- "$NEW_PASSPHRASE.tmp" "$NEW_PASSPHRASE"; stop "could not write $NEW_PASSPHRASE. Nothing was changed."; }
  fi
  say "The NEW key passphrase is shown once now: write it on paper, or save it in a password manager,"
  say "NOT on this phone and NOT next to the kit copies. Do not paste or screenshot this screen."
  for tries in 1 2 3; do
    show_once "$NEW_PASSPHRASE" || stop "the passphrase was not changed. Run this again: it shows the same new one."
    say "Type the new passphrase from your copy, then press Enter (it is not shown):"
    printf '> '
    typed=; IFS= read -rs typed || true
    say ""
    if printf '%s' "$typed" | matches_file "$NEW_PASSPHRASE"; then ok=1; break; fi
    ((tries < 3)) && say "NO MATCH (dashes, letters and digits count): it is shown again."
  done
  ((ok)) || stop "your copy did not match: the passphrase was not changed. Run this again: it shows the same new one."
  say "OK: your copy matches."
  mkdir -p -- "${REKEYED%/*}" && printf '%s\n' "$kit" > "$REKEYED"
  say "Re-sealing the node's keys with the new passphrase..."
  reseal "$DATA_DIR" || stop "the node's keys could not be re-sealed ($RESEAL_ERROR). Run this again now: it finishes the change."
  for d in "$HOME"/rf-kit-*; do
    [[ -f $d/rf-next-key.json ]] && valid_name "${d##*/}" || continue
    say "Re-sealing ~/${d##*/} with the new passphrase..."
    if ! reseal "$d"; then
      rm -f -- "$d/anchors.lock"
      [[ ${d##*/} != "$kit" ]] || stop "~/$kit could not be re-sealed ($RESEAL_ERROR). Run this again now: it finishes the change."
      say "~/${d##*/} could not be re-sealed ($RESEAL_ERROR): it is not needed for the rotation; delete it."
      continue
    fi
    rm -f -- "$d/anchors.lock"
  done
  QUIET_CHECK=1 with_passphrase "$NEW_PASSPHRASE" check_kit "$HOME/$kit" \
    || stop "~/$kit does not open with the new passphrase after re-sealing. Send me this output."
  mv -f -- "$NEW_PASSPHRASE" "$file" || stop "could not put the new passphrase in $file. Run this again now: it finishes the change."
  say "The key passphrase is changed: the node's keys and ~/$kit open with the new one only."
  say "Destroy your copy of the OLD passphrase. It still opens the copies of $kit on the PC and in"
  say "Google Drive, until the rotation below and rf-kit retire on the PC."
  cmd_rotate --yes
}

usage() { sed -n '/^#    bash termux/,/^#$/p' "${BASH_SOURCE[0]}" | sed 's/^#//'; }

case "${1:-}" in
  status) cmd_status ;;
  send) cmd_send "${2:-}" ;;
  take) cmd_take "${2:-}" ;;
  rotate) cmd_rotate "${2:-}" ;;
  passphrase) cmd_passphrase ;;
  rekey) cmd_rekey "${2:-}" ;;
  *) usage; exit 1 ;;
esac
