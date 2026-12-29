#!/data/data/com.termux/files/usr/bin/bash
# What the Termux jobs of .github/workflows/validation.yml run inside the official Termux image.
#
#   termux.sh suite           every test, with the packages that core/requirements.txt locks
#   termux.sh make FOLDER     evidence for the other systems (tests/evidence_exchange.py)
#   termux.sh check FOLDER    the evidence of every system, checked and continued here, and with
#                             GH_TOKEN the newest release, checked as a buyer does
#
# /in/repo.bundle holds the commit under test: the image runs as Android's user "system", and git
# refuses a checkout that belongs to somebody else.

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

packages() {
  # As on a new phone (docs/CONTINUITY.md), with what the packages recommend: compiling cffi and
  # pydantic-core, which have no build for Android, takes the Clang that python-pip recommends.
  pkg upgrade -y
  pkg install -y git python python-cryptography rclone "$@"
}
checkout() {
  git -c advice.detachedHead=false clone -q /in/repo.bundle ~/RightsFrames-Termux
  cd ~/RightsFrames-Termux
  git log --oneline -1 | cat
}

case "${1:-}" in
  suite)
    packages openssh util-linux procps cronie termux-services dash nodejs-lts rust
    checkout
    python -m venv --system-site-packages ~/venv
    ~/venv/bin/python -m pip install --disable-pip-version-check --require-hashes \
      -r core/requirements.txt -r core/requirements-test.txt
    ~/venv/bin/python -m pip check
    ~/venv/bin/python tests/run_all.py
    ;;
  make | check)
    packages
    checkout
    python tests/evidence_exchange.py "$1" "$2"
    if [ "$1" = check ] && [ -n "${GH_TOKEN:-}" ]; then
      pkg install -y gh
      bash tools/verify_release_external.sh
    fi
    ;;
  *) sed -n '/^#   /p' "$0"; exit 1 ;;
esac
