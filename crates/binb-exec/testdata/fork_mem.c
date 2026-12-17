/*
 * Fork + private memory paint — watch COW-like divergence in BinB TUI.
 *
 *   cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_mem-x64
 *   cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_mem-arm64
 *
 * Tips: `r` to run, or step through fork/wait. Press `s` until Maps — look for
 * the anonymous page at ARENA (0x4a000000). Parent paints 'P', child paints 'C';
 * after wait only the parent's page remains in the active process.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define ARENA ((uint8_t *)(uintptr_t)0x4a000000ULL)
#define ARENA_SZ 4096

static void paint(uint8_t *p, uint8_t fill, const char *tag) {
    memset(p, (int)fill, ARENA_SZ);
    /* Distinct 16-byte header the hex view can spot. */
    memcpy(p, tag, 16);
    /* Qword markers every 64 bytes. */
    for (size_t i = 64; i < ARENA_SZ; i += 64) {
        uint64_t v = 0xF00D0000ULL | ((uint64_t)fill << 8) | (i / 64);
        memcpy(p + i, &v, 8);
    }
}

static void dump_head(const char *who, const uint8_t *p) {
    char buf[128];
    int n = snprintf(
        buf,
        sizeof buf,
        "%s arena=%p tag=%.16s b64=%02x\n",
        who,
        (void *)p,
        (const char *)p,
        p[64]
    );
    if (n > 0) {
        write(1, buf, (size_t)n);
    }
}

int main(void) {
    uint8_t *arena = mmap(
        ARENA,
        ARENA_SZ,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
        -1,
        0
    );
    if (arena == MAP_FAILED) {
        write(1, "mmap-fail\n", 10);
        return 1;
    }

    /* Pre-fork shared pattern (both sides start from this copy). */
    paint(arena, '.', "BEFORE-FORK!!!!!");
    dump_head("pre ", arena);

    pid_t pid = fork();
    if (pid < 0) {
        write(1, "fork-fail\n", 10);
        return 1;
    }

    if (pid == 0) {
        paint(arena, 'C', "CHILD-MEM!!!!!!! ");
        dump_head("child", arena);
        /* Touch a second stripe so timeless R/W tints light up. */
        for (int i = 0; i < 32; i++) {
            arena[128 + i] ^= (uint8_t)(0xA0 + i);
        }
        _exit(0);
    }

    /* Parent: different paint, then wait for child. */
    paint(arena, 'P', "PARENT-MEM!!!!!! ");
    dump_head("par0", arena);

    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
        write(1, "wait-fail\n", 10);
        return 1;
    }

    dump_head("par1", arena);
    write(1, "fork-mem-ok\n", 12);
    return 0;
}
