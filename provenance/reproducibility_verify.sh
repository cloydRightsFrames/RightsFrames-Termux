#!/data/data/com.termux/files/usr/bin/bash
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

A=${1:?artifact A required}
B=${2:?artifact B required}

test -f "$A"
test -f "$B"

HA="$(sha256sum "$A" | awk '{print $1}')"
HB="$(sha256sum "$B" | awk '{print $1}')"

printf 'A=%s\n' "$HA"
printf 'B=%s\n' "$HB"

test "$HA" = "$HB"

printf '%s\n' 'REPRODUCIBILITY=VERIFIED'
