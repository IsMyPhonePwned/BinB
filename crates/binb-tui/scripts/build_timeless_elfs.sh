#!/usr/bin/env bash
# Build static musl timeless_memops ELFs (x86-64 + arm64) into examples/.
#
# Prefers Alpine via Docker (small fixtures, matches hello-*). Falls back to Zig.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EX="$ROOT/examples"
SRC="$EX/timeless_memops.c"
OUT_X64="$EX/timeless_memops-x64"
OUT_ARM="$EX/timeless_memops-arm64"

build_zig() {
  local target="$1" out="$2"
  echo "zig cc -target $target → $out"
  zig cc -target "$target" -static -O0 -fno-stack-protector -g -Wall -Wextra \
    "$SRC" -o "$out"
  if command -v llvm-strip >/dev/null 2>&1; then
    llvm-strip -g "$out" || true
  elif command -v strip >/dev/null 2>&1; then
    strip -S "$out" 2>/dev/null || strip "$out" || true
  fi
}

build_docker() {
  local platform="$1" out_name="$2"
  echo "docker $platform → $out_name"
  docker run --rm --platform "$platform" \
    -v "$EX:/out" -w /out alpine:3.20 sh -c '
      apk add --no-cache gcc musl-dev >/dev/null
      cc -static -O0 -fno-stack-protector -g -Wall \
        timeless_memops.c -o /out/'"$out_name"'
    '
}

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  build_docker linux/amd64 timeless_memops-x64
  build_docker linux/arm64 timeless_memops-arm64
elif command -v zig >/dev/null 2>&1; then
  echo "docker unavailable — using zig (fixtures may be larger)" >&2
  build_zig x86_64-linux-musl "$OUT_X64"
  build_zig aarch64-linux-musl "$OUT_ARM"
else
  echo "need docker or zig to build fixtures" >&2
  exit 1
fi

file "$OUT_X64" "$OUT_ARM"
echo "ok: $OUT_X64"
echo "ok: $OUT_ARM"
echo "try: cargo run -p binb-tui -- --file crates/binb-tui/examples/timeless_memops-x64"
