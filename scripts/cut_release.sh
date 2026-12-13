#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
V="${1:?Usage: ./scripts/cut_release.sh v0.5.0}"
python3 -m unittest discover -s tests -v
git add pyproject.toml SECURITY.md .github docs examples test-vectors verifier tests scripts
git commit -m "chore(release): harden repo ($V)" || true
git tag -s "$V" -m "RightsFrames $V" 2>/dev/null || git tag -a "$V" -m "RightsFrames $V"
git push origin HEAD --tags
