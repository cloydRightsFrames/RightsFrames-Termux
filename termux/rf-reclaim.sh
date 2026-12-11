#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
#  rf-reclaim.sh — free storage on the Termux node without losing anything
# =============================================================================
#  A full phone stops the daily run, and a missed day breaks the record's run
#  of days. rf-reclaim finds what can be deleted because it rebuilds itself,
#  and reports what only you can decide on.
#
#    rf-reclaim                  dry run: what can be freed, and how much
#    rf-reclaim --apply          delete the safe set below, after one prompt
#    rf-reclaim --apply --yes    the same, without the prompt (cron, scripts)
#    rf-reclaim --git            big git clones, and which can be made shallow
#    rf-reclaim --git --apply    make the clean, fully pushed clones shallow
#    rf-reclaim --dupes [DIR]    duplicate files by content (read-only)
#    rf-reclaim --big            the largest folders and files
#
#  The safe set, each item rebuilt or downloaded again when needed:
#    - unfinished Ollama downloads (*-partial blobs not written for 10 minutes;
#      none while "ollama pull" runs)
#    - the apt package cache, and packages apt itself marks as no longer needed
#    - pip, uv, npm, Go build and Go module caches, Cargo's registry cache
#    - tool caches under ~/.cache (ruff, mypy, pytest, black, jedi, yarn, ...)
#    - Python __pycache__ folders, Termux temp files older than two days, and
#      core dumps (ELF core files only)
#
#  Never deleted or changed, and only reported: your data. Protected always:
#  ~/.rightsframes, ~/RightsFrames-Termux, ~/.bitcoin, ~/.ssh, ~/.gnupg,
#  ~/.termux, ~/.local/state/rf-status, ~/Music, ~/storage, and any folder that
#  holds another operating system (a proot or chroot rootfs such as kali-arm64).
#  Add more with RF_RECLAIM_PROTECT=dir1:dir2.
#
#  --git makes a clone shallow only when it is clean, has no stash, has one
#  local branch, that branch has an upstream, and every commit is pushed: its
#  history is all on the remote, and "git fetch --unshallow" brings it back.
#  Tags and other remote branches are dropped from the clone (fetchable again).
#  Your RightsFrames repository keeps its full history: it is protected.
#
#  Exit status: 0 done, 1 usage error or a failed step, 2 refused (no prompt
#  possible and no --yes).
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

readonly RF_RECLAIM_VERSION="1.0.0"

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
[[ -d $PREFIX/bin ]] && PATH="$PREFIX/bin:$PATH"
export PATH PREFIX
if [[ -z ${TMPDIR:-} && -d $PREFIX/tmp ]]; then export TMPDIR="$PREFIX/tmp"; fi

# The home to clean (RF_RECLAIM_HOME exists for the tests).
H="${RF_RECLAIM_HOME:-$HOME}"
H="${H%/}"
readonly GIT_MIN_KIB="${RF_RECLAIM_GIT_MIN_KIB:-102400}"   # report clones from 100 MB
readonly DUPES_MIN_BYTES="${RF_RECLAIM_DUPES_MIN_BYTES:-1048576}"
readonly REVIEW_MIN_KIB="${RF_RECLAIM_REVIEW_MIN_KIB:-51200}"       # report caches from 50 MB
readonly PROTECTED_MIN_KIB="${RF_RECLAIM_PROTECTED_MIN_KIB:-524288}" # and protected folders from 512 MB
readonly CACHE_DIRS=(ruff mypy pytest pylint black jedi pre-commit node-gyp yarn typescript
                     matplotlib fontconfig thumbnails pip go-build)

PROTECTED=("$H/.rightsframes" "$H/RightsFrames-Termux" "$H/.bitcoin" "$H/.ssh" "$H/.gnupg"
           "$H/.termux" "$H/.local/state/rf-status" "$H/Music" "$H/storage")
if [[ -n ${RF_RECLAIM_PROTECT:-} ]]; then
  IFS=: read -r -a extra <<< "$RF_RECLAIM_PROTECT"
  for p in "${extra[@]}"; do [[ -n $p ]] && PROTECTED+=("${p%/}"); done
fi

if [[ -t 1 ]]; then
  C_OK=$'\e[32m●\e[0m' C_WARN=$'\e[33m▲\e[0m' C_BAD=$'\e[31m✖\e[0m' C_INFO=$'\e[36m○\e[0m'
  B=$'\e[1m' R=$'\e[0m'
else
  C_OK='●' C_WARN='▲' C_BAD='✖' C_INFO='○' B='' R=''
fi

APPLY=0 YES=0 DO_GIT=0 DO_DUPES=0 DO_BIG=0
DUPES_DIRS=()

usage() {
  sed -n '7,15p' "${BASH_SOURCE[0]}" | sed 's/^#  //'
}

die() { printf '%s rf-reclaim: %s\n' "$C_BAD" "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --apply) APPLY=1 ;;
    --yes|-y) YES=1 ;;
    --git) DO_GIT=1 ;;
    --dupes)
      DO_DUPES=1
      while [[ ${2:-} && ${2:0:2} != -- ]]; do DUPES_DIRS+=("${2%/}"); shift; done ;;
    --big) DO_BIG=1 ;;
    --version) printf 'rf-reclaim %s\n' "$RF_RECLAIM_VERSION"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option $1 (see rf-reclaim --help)" ;;
  esac
  shift
done
[[ -d $H ]] || die "home $H is not a directory"

# ----------------------------------------------------------------- helpers ---

kib_of() {   # total KiB of the paths given (0 for none)
  (($#)) || { printf '0'; return; }
  du -sk -- "$@" 2>/dev/null | awk '{s += $1} END {printf "%d", s}'
}

human() {    # KiB -> "1.4 GB"
  awk -v k="${1:-0}" 'BEGIN { split("KB MB GB TB", u); i = 1
    while (k >= 1024 && i < 4) { k /= 1024; i++ }
    if (i == 1) printf "%d %s", k, u[i]; else printf "%.1f %s", k, u[i] }'
}

free_kib() { df -Pk -- "$H" 2>/dev/null | awk 'NR == 2 {print $4 + 0}'; }

is_rootfs() { [[ -f $1/etc/os-release && -d $1/usr/bin ]]; }

# Folders under $H that hold another operating system: protected like data.
for d in "$H"/*/; do
  d="${d%/}"
  [[ -d $d && ! -L $d ]] && is_rootfs "$d" && PROTECTED+=("$d")
done

protected() {
  local p
  for p in "${PROTECTED[@]}"; do
    [[ $1 == "$p" || $1 == "$p"/* ]] && return 0
  done
  return 1
}

# find(1) arguments that prune every protected folder and every .git folder.
PRUNE=()
for p in "${PROTECTED[@]}"; do PRUNE+=(-path "$p" -o); done
PRUNE+=(-name .git)

have() { command -v "$1" >/dev/null 2>&1; }

# --------------------------------------------------------- the safe set ---

NAMES=() SIZES=() NOTES=() ACTIONS=()
add() { NAMES+=("$1"); SIZES+=("$2"); NOTES+=("$3"); ACTIONS+=("$4"); }

PARTIALS=()
collect_ollama() {
  local blobs="${OLLAMA_MODELS:-$H/.ollama/models}/blobs"
  [[ -d $blobs ]] || return 0
  if pgrep -f 'ollama pull' >/dev/null 2>&1; then
    add 'Unfinished Ollama downloads' 0 'skipped: "ollama pull" is running' ':'
    return 0
  fi
  mapfile -d '' PARTIALS < <(find "$blobs" -maxdepth 1 -type f -name '*-partial*' -mmin +10 -print0 2>/dev/null)
  ((${#PARTIALS[@]})) || return 0
  add 'Unfinished Ollama downloads' "$(kib_of "${PARTIALS[@]}")" \
      "${#PARTIALS[@]} file(s); the model downloads again if you pull it" act_ollama
  return 0
}
act_ollama() { rm -f -- "${PARTIALS[@]}"; }

APT_ARCHIVES=''
collect_apt() {
  have apt-get || return 0
  if have apt-config; then
    eval "$(apt-config shell APT_ARCHIVES Dir::Cache::archives/d 2>/dev/null)" || true
  fi
  [[ -n $APT_ARCHIVES ]] || APT_ARCHIVES="$PREFIX/var/cache/apt/archives/"
  local debs=()
  mapfile -d '' debs < <(find "$APT_ARCHIVES" -type f -name '*.deb' -print0 2>/dev/null)
  if ((${#debs[@]})); then
    add 'apt package cache' "$(kib_of "${debs[@]}")" "${#debs[@]} downloaded package(s)" act_apt_clean
  fi
  local orphans=()
  mapfile -t orphans < <(apt-get -s autoremove 2>/dev/null | awk '/^Remv / {print $2}')
  if ((${#orphans[@]})); then
    local kib
    kib="$(dpkg-query -Wf '${Installed-Size}\n' "${orphans[@]}" 2>/dev/null | awk '{s += $1} END {printf "%d", s}')"
    add 'Packages no longer needed' "${kib:-0}" "apt autoremove: ${orphans[*]}" act_apt_autoremove
  fi
  return 0
}
act_apt_clean() { apt-get clean; }
act_apt_autoremove() { apt-get autoremove -y; }

collect_tool_caches() {
  local dir
  if have python3 && dir="$(python3 -m pip cache dir 2>/dev/null)" && [[ -d $dir ]] && ! protected "$dir"; then
    add 'pip cache' "$(kib_of "$dir")" "$dir" act_pip
  fi
  if have uv && dir="$(uv cache dir 2>/dev/null)" && [[ -d $dir ]] && ! protected "$dir"; then
    add 'uv cache' "$(kib_of "$dir")" "$dir" act_uv
  fi
  if have npm && dir="$(npm config get cache 2>/dev/null)" && [[ -d $dir/_cacache ]] && ! protected "$dir"; then
    add 'npm cache' "$(kib_of "$dir/_cacache")" "$dir/_cacache" act_npm
  fi
  if have go; then
    if dir="$(go env GOCACHE 2>/dev/null)" && [[ -d $dir ]] && ! protected "$dir"; then
      add 'Go build cache' "$(kib_of "$dir")" "$dir" act_go_build
    fi
    if dir="$(go env GOMODCACHE 2>/dev/null)" && [[ -d $dir ]] && ! protected "$dir"; then
      add 'Go module cache' "$(kib_of "$dir")" "$dir (downloads again on the next build)" act_go_mod
    fi
  fi
  local cargo="${CARGO_HOME:-$H/.cargo}/registry"
  if [[ -d $cargo/cache || -d $cargo/src ]] && ! protected "$cargo"; then
    add 'Cargo registry cache' "$(kib_of "$cargo/cache" "$cargo/src")" "$cargo/{cache,src}" act_cargo
  fi
  local found=()
  for dir in "${CACHE_DIRS[@]}"; do
    [[ -d $H/.cache/$dir ]] && found+=("$H/.cache/$dir")
  done
  if ((${#found[@]})); then
    add 'Tool caches in ~/.cache' "$(kib_of "${found[@]}")" "$(printf '%s ' "${found[@]##*/}")" act_cache_dirs
  fi
  CACHE_FOUND=("${found[@]}")
  return 0
}
CACHE_FOUND=()
act_pip() { python3 -m pip cache purge >/dev/null; }
act_uv() { uv cache clean >/dev/null; }
act_npm() { npm cache clean --force >/dev/null 2>&1; }
act_go_build() { go clean -cache; }
act_go_mod() { go clean -modcache; }
act_cargo() { local c="${CARGO_HOME:-$H/.cargo}/registry"; rm -rf -- "$c/cache" "$c/src"; }
act_cache_dirs() { rm -rf -- "${CACHE_FOUND[@]}"; }

PYCACHES=() TEMPS=() CORES=()
collect_files() {
  mapfile -d '' PYCACHES < <(find "$H" -xdev \( "${PRUNE[@]}" \) -prune -o \
                                 -type d -name __pycache__ -prune -print0 2>/dev/null)
  if ((${#PYCACHES[@]})); then
    add 'Python __pycache__ folders' "$(kib_of "${PYCACHES[@]}")" "${#PYCACHES[@]} folder(s)" act_pycache
  fi
  local tmp="$PREFIX/tmp"
  if [[ -d $tmp ]]; then
    mapfile -d '' TEMPS < <(find "$tmp" -mindepth 1 -maxdepth 1 -type f -mtime +2 \
        ! -name '*.pid' ! -name '*.lock' ! -name '*.sock' -print0 2>/dev/null)
    if ((${#TEMPS[@]})); then
      add 'Termux temp files (older than 2 days)' "$(kib_of "${TEMPS[@]}")" \
          "${#TEMPS[@]} file(s) in $tmp" act_temps
    fi
  fi
  local candidates=() f
  mapfile -d '' candidates < <(find "$H" -xdev -maxdepth 4 \( "${PRUNE[@]}" \) -prune -o \
      -type f \( -name core -o -name 'core.[0-9]*' \) -print0 2>/dev/null)
  for f in "${candidates[@]}"; do
    # An ELF core file: magic 7f 45 4c 46, e_type (offset 16) 4 = ET_CORE.
    [[ $(od -An -tx1 -N18 -- "$f" 2>/dev/null | tr -d ' \n') =~ ^7f454c46.{24}0400$ ]] && CORES+=("$f")
  done
  if ((${#CORES[@]})); then
    add 'Core dumps' "$(kib_of "${CORES[@]}")" "${#CORES[@]} file(s)" act_cores
  fi
  return 0
}
act_pycache() { rm -rf -- "${PYCACHES[@]}"; }
act_temps() { rm -f -- "${TEMPS[@]}"; }
act_cores() { rm -f -- "${CORES[@]}"; }

# ------------------------------------------------------------ reporting ---

report_review() {
  printf '\n%sOnly you can decide (nothing here is touched)%s\n' "$B" "$R"
  local d kib any=0
  for d in "${PROTECTED[@]}"; do
    [[ -d $d && ! -L $d ]] || continue
    kib="$(kib_of "$d")"
    ((kib >= PROTECTED_MIN_KIB)) || continue
    any=1
    if is_rootfs "$d"; then
      printf '  %s %-34s %9s  another operating system; remove it with proot-distro or rm -rf if unused\n' \
          "$C_INFO" "${d#"$H"/}" "$(human "$kib")"
    else
      printf '  %s %-34s %9s  protected\n' "$C_INFO" "${d#"$H"/}" "$(human "$kib")"
    fi
  done
  if [[ -d $H/.cache ]]; then
    for d in "$H"/.cache/*/; do
      d="${d%/}"
      [[ -d $d ]] || continue
      case " ${CACHE_DIRS[*]} " in *" ${d##*/} "*) continue ;; esac
      kib="$(kib_of "$d")"
      ((kib >= REVIEW_MIN_KIB)) || continue
      any=1
      printf '  %s %-34s %9s  a cache, but it may hold downloads you use offline (models, datasets)\n' \
          "$C_INFO" "${d#"$H"/}" "$(human "$kib")"
    done
  fi
  if have ollama && ollama list >/dev/null 2>&1; then
    local models
    models="$(ollama list 2>/dev/null | awk 'NR > 1 {printf "%s (%s %s)  ", $1, $3, $4}')"
    if [[ -n $models ]]; then
      any=1
      printf '  %s %-34s %9s  %s; remove one with: ollama rm NAME\n' "$C_INFO" 'Ollama models' '' "$models"
    fi
  fi
  local partial=()
  mapfile -d '' partial < <(find "$H" -xdev \( "${PRUNE[@]}" -o -path "$H/.ollama" \) -prune -o -type f \
      \( -name '*.part' -o -name '*.partial' -o -name '*.crdownload' -o -name '*.download' \) \
      -size +10M -print0 2>/dev/null)
  if ((${#partial[@]})); then
    any=1
    printf '  %s %-34s %9s  %s\n' "$C_WARN" 'Unfinished browser or tool downloads' \
        "$(human "$(kib_of "${partial[@]}")")" "$(printf '%s ' "${partial[@]#"$H"/}")"
  fi
  ((any)) || printf '  %s nothing large outside the safe set\n' "$C_OK"
}

report_big() {
  printf '\n%sLargest folders in %s%s\n' "$B" "$H" "$R"
  du -xk -d1 -- "$H" 2>/dev/null | sort -n | tail -16 | while read -r kib path; do
    printf '  %9s  %s\n' "$(human "$kib")" "${path#"$H"/}"
  done
  printf '\n%sLargest files (100 MB or more)%s\n' "$B" "$R"
  find "$H" -xdev -type f -size +100M -printf '%k\t%p\n' 2>/dev/null | sort -n | tail -20 |
    while IFS=$'\t' read -r kib path; do
      printf '  %9s  %s%s\n' "$(human "$kib")" "${path#"$H"/}" "$(protected "$path" && printf '  (protected)')"
    done
}

# ------------------------------------------------------------------ git ---

git_shrink() {   # make one clean, fully pushed clone shallow at its HEAD (and upstream tip)
  local repo="$1" upstream="$2" head up remote ref
  head="$(git -C "$repo" rev-parse HEAD)"
  up="$(git -C "$repo" rev-parse '@{u}')"
  remote="${upstream%%/*}"
  {
    [[ -f $repo/.git/shallow ]] && cat -- "$repo/.git/shallow"
    printf '%s\n' "$head"
    [[ $up != "$head" ]] && printf '%s\n' "$up"
  } | sort -u > "$repo/.git/shallow.rf-new"
  mv -f -- "$repo/.git/shallow.rf-new" "$repo/.git/shallow"
  while read -r ref; do
    [[ $ref == "refs/remotes/$upstream" ]] || git -C "$repo" update-ref --no-deref -d "$ref"
  done < <(git -C "$repo" for-each-ref --format='%(refname)' refs/remotes)
  git -C "$repo" tag -l | xargs -r git -C "$repo" tag -d >/dev/null
  git -C "$repo" config "remote.$remote.fetch" "+refs/heads/${upstream#*/}:refs/remotes/$upstream"
  git -C "$repo" config "remote.$remote.tagOpt" --no-tags
  git -C "$repo" reflog expire --expire=now --all
  git -C "$repo" gc --prune=now --quiet
  git -C "$repo" fsck --connectivity-only --no-progress >/dev/null 2>&1
}

report_git() {
  printf '\n%sGit clones of %s or more%s\n' "$B" "$(human "$GIT_MIN_KIB")" "$R"
  local repos=() repo kib state upstream ahead branches stash any=0 freed=0
  mapfile -d '' repos < <(find "$H" -xdev -maxdepth 6 -type d -name .git -prune -print0 2>/dev/null)
  for repo in "${repos[@]}"; do
    repo="${repo%/.git}"
    kib="$(kib_of "$repo/.git")"
    ((kib >= GIT_MIN_KIB)) || continue
    any=1
    if protected "$repo"; then
      printf '  %s %-40s %9s  protected: keeps its full history\n' "$C_INFO" "${repo#"$H"/}" "$(human "$kib")"
      continue
    fi
    upstream="$(git -C "$repo" rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null || true)"
    branches="$(git -C "$repo" for-each-ref --format=x refs/heads 2>/dev/null | wc -l)"
    stash="$(git -C "$repo" stash list 2>/dev/null | wc -l)"
    state=''
    if [[ -n $(git -C "$repo" status --porcelain 2>/dev/null) ]]; then state='uncommitted changes'
    elif ((stash)); then state="$stash stash(es)"
    elif ((branches != 1)); then state="$branches local branches"
    elif [[ -z $upstream ]]; then state='no upstream branch'
    elif ahead="$(git -C "$repo" rev-list --count '@{u}..HEAD' 2>/dev/null)" && ((ahead)); then
      state="$ahead unpushed commit(s)"
    elif (($(git -C "$repo" worktree list 2>/dev/null | wc -l) > 1)); then state='has other worktrees'
    fi
    if [[ -n $state ]]; then
      printf '  %s %-40s %9s  kept: %s\n' "$C_WARN" "${repo#"$H"/}" "$(human "$kib")" "$state"
      continue
    fi
    if ((APPLY)); then
      if git_shrink "$repo" "$upstream"; then
        local after; after="$(kib_of "$repo/.git")"
        freed=$((freed + kib - after))
        printf '  %s %-40s %9s  now shallow: %s (git fetch --unshallow restores it)\n' \
            "$C_OK" "${repo#"$H"/}" "$(human "$kib")" "$(human "$after")"
      else
        printf '  %s %-40s %9s  shrinking failed its check; run: git -C %q fetch --unshallow\n' \
            "$C_BAD" "${repo#"$H"/}" "$(human "$kib")" "$repo"
      fi
    else
      printf '  %s %-40s %9s  can be made shallow (clean, pushed to %s)\n' \
          "$C_OK" "${repo#"$H"/}" "$(human "$kib")" "$upstream"
    fi
  done
  ((any)) || printf '  %s none\n' "$C_OK"
  if ((APPLY && freed)); then printf '  freed about %s\n' "$(human "$freed")"; fi
  ((APPLY)) || printf '  rf-reclaim --git --apply makes the clean, pushed ones shallow\n'
  return 0
}

# --------------------------------------------------------------- dupes ---

report_dupes() {
  local roots=("${DUPES_DIRS[@]}")
  ((${#roots[@]})) || roots=("$H")
  have python3 || die '--dupes needs python3'
  printf '\n%sDuplicate files of %s or more (read-only)%s\n' "$B" "$(human $((DUPES_MIN_BYTES / 1024)))" "$R"
  python3 - "$DUPES_MIN_BYTES" "$(printf '%s:' "${PROTECTED[@]}")" "${roots[@]}" <<'PY'
import collections, hashlib, os, stat, sys

minimum, protected, roots = int(sys.argv[1]), [p for p in sys.argv[2].split(':') if p], sys.argv[3:]
rootfs = {p for p in protected if os.path.isfile(os.path.join(p, 'etc/os-release'))}

def human(n):
    for unit in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return f'{n:.1f} {unit}' if unit != 'B' else f'{n} B'
        n /= 1024

def digest(path, limit=None):
    h = hashlib.sha256()
    with open(path, 'rb') as handle:
        if limit:
            h.update(handle.read(limit))
        else:
            for chunk in iter(lambda: handle.read(1 << 20), b''):
                h.update(chunk)
    return h.digest()

by_size, seen = collections.defaultdict(list), set()
for root in roots:
    for folder, dirs, files in os.walk(root, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d != '.git' and os.path.join(folder, d) not in rootfs
                   and not os.path.islink(os.path.join(folder, d))]
        for name in files:
            path = os.path.join(folder, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size < minimum or (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            by_size[st.st_size].append(path)

groups = []
for size, paths in by_size.items():
    if len(paths) < 2:
        continue
    heads = collections.defaultdict(list)
    for path in paths:
        try:
            heads[digest(path, 65536)].append(path)
        except OSError:
            pass
    for same_head in heads.values():
        if len(same_head) < 2:
            continue
        full = collections.defaultdict(list)
        for path in same_head:
            try:
                full[digest(path)].append(path)
            except OSError:
                pass
        for same in full.values():
            if len(same) > 1:
                groups.append((size * (len(same) - 1), size, sorted(same)))

groups.sort(key=lambda g: (-g[0], g[2]))
if not groups:
    print('  ● no duplicates')
for wasted, size, same in groups[:40]:
    print(f'  {human(wasted):>9} wasted  {len(same)} copies of {human(size)}:')
    for path in same:
        mark = '  (protected)' if any(path == p or path.startswith(p + '/') for p in protected) else ''
        print(f'             {path}{mark}')
if len(groups) > 40:
    print(f'  ... and {len(groups) - 40} more group(s)')
total = sum(g[0] for g in groups)
if groups:
    print(f'  {human(total)} in {len(groups)} group(s) could be freed by keeping one copy of each; '
          'delete the copies you do not need yourself')
PY
}

# ------------------------------------------------------------------ main ---

before="$(free_kib)"
printf '%srf-reclaim %s%s  %s  free now: %s\n' "$B" "$RF_RECLAIM_VERSION" "$R" "$H" "$(human "$before")"
printf '\n%sSafe to delete (rebuilt or downloaded again when needed)%s\n' "$B" "$R"
collect_ollama
collect_apt
collect_tool_caches
collect_files

total=0
for i in "${!NAMES[@]}"; do
  total=$((total + SIZES[i]))
  printf '  %s %-38s %9s  %s\n' "$C_OK" "${NAMES[i]}" "$(human "${SIZES[i]}")" "${NOTES[i]}"
done
((${#NAMES[@]})) || printf '  %s nothing to delete\n' "$C_OK"
printf '  %-40s %9s\n' 'total' "$(human "$total")"

status=0
if ((APPLY && ${#NAMES[@]})); then
  if ((!YES)); then
    if [[ -t 0 ]]; then
      read -r -p "Delete these ${#NAMES[@]} item(s), about $(human "$total")? [y/N] " answer
      [[ $answer == [yY]* ]] || { printf 'nothing deleted\n'; exit 0; }
    else
      printf '%s no terminal to ask: run again with --yes to delete\n' "$C_BAD" >&2
      exit 2
    fi
  fi
  printf '\n'
  for i in "${!NAMES[@]}"; do
    [[ ${ACTIONS[i]} == ':' ]] && continue
    if "${ACTIONS[i]}"; then
      printf '  %s deleted: %s\n' "$C_OK" "${NAMES[i]}"
    else
      printf '  %s failed: %s\n' "$C_BAD" "${NAMES[i]}"
      status=1
    fi
  done
elif ((${#NAMES[@]})); then
  printf '  dry run: rf-reclaim --apply frees about %s\n' "$(human "$total")"
fi

report_review
((DO_BIG)) && report_big
((DO_GIT)) && report_git
((DO_DUPES)) && report_dupes

after="$(free_kib)"
printf '\nfree now: %s' "$(human "$after")"
((after > before)) && printf ' (%s more than before)' "$(human $((after - before)))"
printf '\n'
exit "$status"
