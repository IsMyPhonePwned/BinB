/*
 * Multi-thread shared-arena paint — watch stripes appear in BinB TUI.
 *
 *   cargo run -p binb-tui -- --file crates/binb-exec/testdata/thread_mem-x64
 *   cargo run -p binb-tui -- --file crates/binb-exec/testdata/thread_mem-arm64
 *
 * Tips: `t` then `r` for timeless, `s` → Maps → find ARENA 0x4a000000, then
 * hex-view that page. Three workers each own a 64-byte stripe (THR0/1/2).
 */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define ARENA ((uint8_t *)(uintptr_t)0x4a000000ULL)
#define ARENA_SZ 4096
#define NTHREADS 3
#define STRIPE 64

static uint8_t *g_arena;

static void *worker(void *arg) {
    int id = (int)(uintptr_t)arg;
    uint8_t *stripe = g_arena + (size_t)id * STRIPE;
    uint8_t fill = (uint8_t)('A' + id);

    memset(stripe, (int)fill, STRIPE);
    char tag[8];
    tag[0] = 'T';
    tag[1] = 'H';
    tag[2] = 'R';
    tag[3] = (char)('0' + id);
    tag[4] = '!';
    tag[5] = '!';
    tag[6] = '!';
    tag[7] = '!';
    memcpy(stripe, tag, 8);

    /* RMW loop — good for timeless read/write tints. */
    for (int i = 8; i < STRIPE; i++) {
        stripe[i] = (uint8_t)(stripe[i] ^ (uint8_t)(0x10 * id + i));
    }

    char line[64];
    int n = snprintf(line, sizeof line, "thread-%d stripe=%p fill=%c\n", id, (void *)stripe, fill);
    if (n > 0) {
        write(1, line, (size_t)n);
    }
    return NULL;
}

int main(void) {
    g_arena = mmap(
        ARENA,
        ARENA_SZ,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
        -1,
        0
    );
    if (g_arena == MAP_FAILED) {
        write(1, "mmap-fail\n", 10);
        return 1;
    }

    memset(g_arena, '.', ARENA_SZ);
    memcpy(g_arena + ARENA_SZ - 16, "THREAD-ARENA-END", 16);

    char head[80];
    int hn = snprintf(head, sizeof head, "main arena=%p threads=%d\n", (void *)g_arena, NTHREADS);
    if (hn > 0) {
        write(1, head, (size_t)hn);
    }

    pthread_t th[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        if (pthread_create(&th[i], NULL, worker, (void *)(uintptr_t)i) != 0) {
            write(1, "create-fail\n", 12);
            return 1;
        }
    }
    for (int i = 0; i < NTHREADS; i++) {
        if (pthread_join(th[i], NULL) != 0) {
            write(1, "join-fail\n", 10);
            return 1;
        }
    }

    /* Fold stripes into a tiny checksum so the run is self-checking. */
    uint32_t sum = 0;
    for (size_t i = 0; i < (size_t)NTHREADS * STRIPE; i++) {
        sum = sum * 131u + g_arena[i];
    }
    char out[96];
    int n = snprintf(
        out,
        sizeof out,
        "joined tags=%.8s|%.8s|%.8s sum=%08x\n",
        (char *)g_arena,
        (char *)g_arena + STRIPE,
        (char *)g_arena + 2 * STRIPE,
        sum
    );
    if (n > 0) {
        write(1, out, (size_t)n);
    }
    write(1, "thread-mem-ok\n", 14);
    return 0;
}
