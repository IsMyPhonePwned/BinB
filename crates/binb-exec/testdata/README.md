# binb-exec fixtures

| File | Kind |
| --- | --- |
| `hello-x64` / `hello-x86` / `hello-arm64` | Static musl |
| `fork_hello-*.c` / binaries | `fork` + `waitpid` |
| `thread_hello-*.c` / binaries | `pthread_create` + `join` |
| `fork_mem-*.c` / binaries | fork + private paint at `0x4a000000` (TUI Maps) |
| `thread_mem-*.c` / binaries | 3 threads paint shared stripes at `0x4a000000` |
| `fork_thread_mem-*.c` / binaries | child threads then parent overwrite after wait |
| `hello_dynamic-x64` | Dynamic glibc x86-64 |
| `hello_dynamic-musl-x64` | Dynamic Alpine musl x86-64 |
| `hello_dynamic-arm64` | Dynamic Alpine musl aarch64 |
| `sysroots/glibc-x64-min` | Bundled elfbrowser `sysroot-x64-local` (ld.so + libc) |
| `sysroots/musl-x64-min` | Bundled `ld-musl-x86_64.so.1` (+ `libc.so` symlink) |
| `sysroots/musl-arm64-min` | Bundled `ld-musl-aarch64.so.1` (+ libc symlinks) |

## TUI memory demos

```sh
cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_mem-x64
# press `s` until Maps — look for 0x4a000000; status shows pid/tid/parked
# `t` then `r`, then ← / → to scrub R/W tints on the arena

# rebuild (Docker + Alpine musl):
TD=crates/binb-exec/testdata
docker run --rm --platform linux/amd64 -v "$PWD/$TD:/out" -w /out alpine:3.20 \
  sh -c 'apk add --no-cache gcc musl-dev >/dev/null
         for s in fork_mem thread_mem fork_thread_mem fork_hello thread_hello; do
           cc -static -O0 -fno-stack-protector $s.c -o ${s}-x64 -lpthread
         done'
docker run --rm --platform linux/arm64 -v "$PWD/$TD:/out" -w /out alpine:3.20 \
  sh -c 'apk add --no-cache gcc musl-dev >/dev/null
         for s in fork_mem thread_mem fork_thread_mem fork_hello thread_hello; do
           cc -static -O0 -fno-stack-protector $s.c -o ${s}-arm64 -lpthread
         done'
```

## Dynamic glibc (always-on CI)

```sh
cargo run -p binb-exec --example run_elf -- \
  --sysroot crates/binb-exec/testdata/sysroots/glibc-x64-min \
  crates/binb-exec/testdata/hello_dynamic-x64

cargo test -p binb-exec --test dynamic_hello
```

Refresh the glibc sysroot from a sibling [elfbrowser](https://github.com/IsMyPhonePwned/elfbrowser) tree:

```sh
./scripts/sync_glibc_sysroot.sh
# or: ELFBROWSER_ROOT=/path/to/elfbrowser ./scripts/sync_glibc_sysroot.sh
```

Optional: set `BINB_SYSROOT` to a fuller tree (elfbrowser `sysroot/sysroot-x64`) —
`tests/dynamic_hello.rs` prefers it when set.

## Rebuild musl dynamics + sysroots

Requires Docker:

```sh
./scripts/build_musl_fixtures.sh
```
