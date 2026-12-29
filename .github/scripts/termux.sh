#!/data/data/com.termux/files/usr/bin/bash
# What the Termux jobs of validation.yml and macos.yml (.github/workflows/) run inside the official
# Termux image.
#
#   termux.sh suite           every test, with the packages that core/requirements.txt locks, and
#                             what a ledger of 10,000 and of 100,000 entries costs here
#   termux.sh make FOLDER     evidence for the other systems (tests/evidence_exchange.py)
#   termux.sh check FOLDER    the evidence of every system, checked and continued here, and the
#                             newest release, checked as a buyer does. It reads a GitHub token
#                             from stdin, because the image hands no environment variable on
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
  # Left alone, pkg takes one of some seventy mirrors at random, and a few of them send GitHub's
  # machines less than 100 kB a second: then the job runs out of time. So the first try goes to
  # Termux's own server, which sent 149 MB in two seconds. While a mirror is being updated, its
  # list does not fit its files; then a mirror in North America or Europe follows.
  local mirrors="$PREFIX/etc/termux/mirrors" from failed=''
  for from in default north_america europe default; do
    if [ -n "$failed" ]; then
      echo "Termux's packages did not all come in ($failed). In a minute the next try ($from)."
      sleep 60
    fi
    ln -sfn "$mirrors/$from" "$PREFIX/etc/termux/chosen_mirrors"
    if pkg --check-mirror upgrade -y &&
      pkg install -y git python python-cryptography rclone "$@"; then
      return
    fi
    failed=$from
  done
  return 1
}
checkout() {
  git -c advice.detachedHead=false clone -q /in/repo.bundle ~/RightsFrames-Termux
  cd ~/RightsFrames-Termux
  git log --oneline -1 | cat
}

case "${1:-}" in
  suite)
    packages openssh util-linux procps cronie termux-services dash jq nodejs-lts rust
    checkout
    python -m venv --system-site-packages ~/venv
    ~/venv/bin/python -m pip install --disable-pip-version-check --require-hashes \
      -r core/requirements.txt -r core/requirements-test.txt
    ~/venv/bin/python -m pip check
    ~/venv/bin/python tests/run_all.py
    ~/venv/bin/python tests/scale.py
    ;;
  make)
    packages
    checkout
    python tests/evidence_exchange.py make "$2"
    ;;
  check)
    IFS= read -r token
    test -n "$token"
    packages gh
    checkout
    python tests/evidence_exchange.py check "$2"
    # gh asks Android which certificates to trust, and the image has no Android to ask.
    GH_TOKEN="$token" SSL_CERT_FILE="$PREFIX/etc/tls/cert.pem" bash tools/verify_release_external.sh
    ;;
  *) sed -n '/^#   /p' "$0"; exit 1 ;;
esac
