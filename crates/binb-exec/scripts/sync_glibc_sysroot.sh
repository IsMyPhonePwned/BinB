#!/usr/bin/env bash
# Refresh testdata/sysroots/glibc-x64-min from a sibling elfbrowser checkout
# (sysroot-x64-local — ld.so + libc only).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/testdata/sysroots/glibc-x64-min"

# Prefer env, then common sibling path next to the BinB repo.
ELFB="${ELFBROWSER_ROOT:-}"
if [[ -z "$ELFB" ]]; then
  for c in \
    "$ROOT/../../../elfbrowser" \
    "$ROOT/../../../../elfbrowser" \
    "/Users/toto/Code/elfbrowser"
  do
    if [[ -d "$c/sysroot/sysroot-x64-local" ]]; then
      ELFB="$c"
      break
    fi
  done
fi

if [[ -z "$ELFB" || ! -d "$ELFB/sysroot/sysroot-x64-local" ]]; then
  echo "elfbrowser sysroot-x64-local not found (set ELFBROWSER_ROOT)" >&2
  exit 1
fi

SRC="$ELFB/sysroot/sysroot-x64-local"
mkdir -p "$DEST/lib64" "$DEST/lib/x86_64-linux-gnu"
cp -L "$SRC/lib64/ld-linux-x86-64.so.2" "$DEST/lib64/"
cp -L "$SRC/lib/x86_64-linux-gnu/libc.so.6" "$DEST/lib/x86_64-linux-gnu/"
echo "synced from $SRC → $DEST"
ls -la "$DEST/lib64" "$DEST/lib/x86_64-linux-gnu"
