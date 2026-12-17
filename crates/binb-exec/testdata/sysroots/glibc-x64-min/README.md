# glibc-x64-min

Minimal Linux glibc sysroot for `hello_dynamic-x64`, taken from elfbrowser's
`sysroot/sysroot-x64-local` (ld.so + libc only).

| Guest path | Role |
| --- | --- |
| `/lib64/ld-linux-x86-64.so.2` | dynamic linker (`PT_INTERP`) |
| `/lib/x86_64-linux-gnu/libc.so.6` | glibc |

```sh
cargo run -p binb-exec --example run_elf -- \
  --sysroot crates/binb-exec/testdata/sysroots/glibc-x64-min \
  crates/binb-exec/testdata/hello_dynamic-x64
```

Refresh from a sibling elfbrowser checkout:

```sh
cp -L ../elfbrowser/sysroot/sysroot-x64-local/lib64/ld-linux-x86-64.so.2 \
  crates/binb-exec/testdata/sysroots/glibc-x64-min/lib64/
cp -L ../elfbrowser/sysroot/sysroot-x64-local/lib/x86_64-linux-gnu/libc.so.6 \
  crates/binb-exec/testdata/sysroots/glibc-x64-min/lib/x86_64-linux-gnu/
```
