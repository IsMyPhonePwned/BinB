/*
 * Fork *and* threads over one fixed arena — stress BinB's scheduler in the TUI.
 *
 *   cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_thread_mem-x64
 *
 * Child process spawns two threads that paint half the page; parent paints the
 * other half after wait. Maps view → 0x4a000000.
 */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define ARENA ((uint8_t *)(uintptr_t)0x4a000000ULL)
#define ARENA_SZ 4096

struct Job {
    uint8_t *base;
    size_t len;
    uint8_t fill;
    char tag[8];
};

static void *paint_job(void *arg) {
    struct Job *j = (struct Job *)arg;
    memset(j->base, (int)j->fill, j->len);
    memcpy(j->base, j->tag, 8);
    for (size_t i = 8; i < j->len; i++) {
        j->base[i] ^= (uint8_t)(i + j->fill);
    }
    return NULL;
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
    memset(arena, '#', ARENA_SZ);
    memcpy(arena, "FORK+THR!!!!!!!!", 16);

    pid_t pid = fork();
    if (pid < 0) {
        write(1, "fork-fail\n", 10);
        return 1;
    }

    if (pid == 0) {
        struct Job jobs[2];
        jobs[0].base = arena;
        jobs[0].len = 2048;
        jobs[0].fill = 'c';
        memcpy(jobs[0].tag, "c-thr0!!", 8);
        jobs[1].base = arena + 2048;
        jobs[1].len = 2048;
        jobs[1].fill = 'd';
        memcpy(jobs[1].tag, "c-thr1!!", 8);
        pthread_t th[2];
        for (int i = 0; i < 2; i++) {
            if (pthread_create(&th[i], NULL, paint_job, &jobs[i]) != 0) {
                _exit(2);
            }
        }
        for (int i = 0; i < 2; i++) {
            pthread_join(th[i], NULL);
        }
        write(1, "child-threads-done\n", 19);
        _exit(0);
    }

    int status = 0;
    waitpid(pid, &status, 0);

    /* Parent overwrites after child is reaped (only parent memory remains). */
    struct Job parent;
    parent.base = arena;
    parent.len = ARENA_SZ;
    parent.fill = 'P';
    memcpy(parent.tag, "PARENT!!", 8);
    paint_job(&parent);

    char line[96];
    int n = snprintf(line, sizeof line, "parent-after-wait tag=%.8s\n", arena);
    if (n > 0) {
        write(1, line, (size_t)n);
    }
    write(1, "fork-thread-mem-ok\n", 19);
    return 0;
}
