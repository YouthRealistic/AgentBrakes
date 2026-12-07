#!/usr/bin/env bash
# Fetch the three guards compared in docs/COMPARE.md, at the exact versions measured, into $COMPARE_DIR
# (default /tmp/compare), plus this repository's guard. Nothing is installed into any .claude folder: the bench feeds
# each hook the JSON events on standard input. Run it in a throw-away machine if you can (we used a Linux VM).
# Needs git, curl, xz, jq (security-hooks) and PyYAML (damage-control), on Linux arm64; for another platform pick
# the matching dcg release file.
set -euo pipefail
DIR="${COMPARE_DIR:-/tmp/compare}"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR" && cd "$DIR"

DCG_TAG=v0.18.1
DCG_FILE=dcg-aarch64-unknown-linux-gnu.tar.xz
curl -fsSL -o "$DCG_FILE" "https://github.com/Dicklesworthstone/destructive_command_guard/releases/download/$DCG_TAG/$DCG_FILE"
curl -fsSL -o "$DCG_FILE.sha256" "https://github.com/Dicklesworthstone/destructive_command_guard/releases/download/$DCG_TAG/$DCG_FILE.sha256"
sha256sum -c "$DCG_FILE.sha256" 2>/dev/null || [ "$(sha256sum "$DCG_FILE" | cut -d' ' -f1)" = "$(cut -d' ' -f1 "$DCG_FILE.sha256")" ]
mkdir -p dcg && tar -xJf "$DCG_FILE" -C dcg

fetch() {  # name url commit
  [ -d "$1/.git" ] || git clone -q "$2" "$1"
  git -C "$1" checkout -q "$3"
}
fetch damage https://github.com/disler/claude-code-damage-control.git f4792c4350f894991292dcfd3f62319abf36360e
fetch sechooks https://github.com/slavaspitsyn/claude-code-security-hooks.git c4f126a17b572940ce25d169b8432e1200781b1e

rm -rf ours && mkdir -p ours && cp -R "$HERE/../../core" ours/
echo "ready in $DIR; now: mkdir -p ~/bench-tmp; TMPDIR=~/bench-tmp COMPARE_DIR=$DIR python3 $HERE/compare.py > main.json (see docs/COMPARE.md)"
