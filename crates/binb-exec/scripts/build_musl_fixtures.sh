#!/usr/bin/env bash
# Rebuild Alpine musl dynamic hellos + minimal ld-musl sysroots into testdata/.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TD="$ROOT/testdata"
SR="$TD/sysroots"

build_hello() {
  local platform="$1" out="$2"
  docker run --rm --platform "$platform" -v "$TD:/out" alpine:3.20 sh -c '
    apk add --no-cache gcc musl-dev >/dev/null
    cat > /tmp/hello.c <<EOF
#include <stdio.h>
int main(void){ puts("Hello from C"); return 0; }
EOF
    cc -O0 /tmp/hello.c -o /out/'"$out"'
  '
}

extract_ld() {
  local platform="$1" so="$2" dest="$3"
  mkdir -p "$dest/lib"
  local cid
  cid="$(docker create --platform "$platform" alpine:3.20)"
  docker cp "$cid:/lib/$so" "$dest/lib/$so"
  docker rm "$cid" >/dev/null
  ln -sfn "$so" "$dest/lib/libc.so"
  # Alpine also exposes an arch-specific libc soname used in DT_NEEDED.
  case "$so" in
    ld-musl-x86_64.so.1) ln -sfn "$so" "$dest/lib/libc.musl-x86_64.so.1" ;;
    ld-musl-aarch64.so.1)
      ln -sfn "$so" "$dest/lib/libc.musl-aarch64.so.1"
      ;;
  esac
}

build_hello linux/amd64 hello_dynamic-musl-x64
build_hello linux/arm64 hello_dynamic-arm64

rm -rf "$SR/musl-x64-min" "$SR/musl-arm64-min"
extract_ld linux/amd64 ld-musl-x86_64.so.1 "$SR/musl-x64-min"
extract_ld linux/arm64 ld-musl-aarch64.so.1 "$SR/musl-arm64-min"

echo "ok: $TD/hello_dynamic-musl-x64 + $TD/hello_dynamic-arm64"
echo "ok: $SR/musl-x64-min + $SR/musl-arm64-min"
