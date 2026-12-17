/*
 * Stack / buffer read+write demo for BinB's timeless debugger (static musl ELF).
 *
 *   cargo run -p binb-tui -- --file crates/binb-tui/examples/timeless_memops-x64
 *   cargo run -p binb-tui -- --file crates/binb-tui/examples/timeless_memops-arm64
 *
 * Then: press `t` (record) → `r` (run) → `s` until stack → ← / → to scrub R/W tints.
 *
 * Rebuild both arches:
 *   crates/binb-tui/scripts/build_timeless_elfs.sh
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define N 16

static uint64_t fold(const uint64_t *buf, size_t n) {
    uint64_t x = 0xcbf29ce484222325ULL; /* FNV-1a-ish */
    for (size_t i = 0; i < n; i++) {
        x ^= buf[i];
        x *= 0x100000001b3ULL;
    }
    return x;
}

int main(void) {
    uint64_t buf[N];
    char tag[12] = "Timeless!!";

    /* Visible qword stores on the stack. */
    for (int i = 0; i < N; i++) {
        buf[i] = 0x1111111111110000ULL + (uint64_t)(i * 0x11);
    }

    /* In-place mutate: each slot is a read then write. */
    for (int i = 0; i < N; i++) {
        buf[i] ^= (uint64_t)(unsigned char)tag[i % 10] << ((i & 7) * 8);
    }

    /* Walk backward — pure loads. */
    uint64_t sum = 0;
    for (int i = N - 1; i >= 0; i--) {
        sum += buf[i];
    }

    uint64_t h = fold(buf, N);

    /* Byte stores: flip ASCII case on the tag. */
    for (int i = 0; tag[i]; i++) {
        if (tag[i] >= 'A' && tag[i] <= 'Z') {
            tag[i] = (char)(tag[i] + 32);
        } else if (tag[i] >= 'a' && tag[i] <= 'z') {
            tag[i] = (char)(tag[i] - 32);
        }
    }

    printf(
        "timeless-memops tag=%s sum=%llx hash=%llx\n",
        tag,
        (unsigned long long)sum,
        (unsigned long long)h
    );
    return 0;
}
