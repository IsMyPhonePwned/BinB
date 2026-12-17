/* two POSIX threads demo for BinB (static musl + libpthread). */
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static void *worker(void *arg) {
    (void)arg;
    write(1, "thread\n", 7);
    return NULL;
}

int main(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, worker, NULL) != 0) {
        write(1, "create-fail\n", 12);
        return 1;
    }
    write(1, "main\n", 5);
    if (pthread_join(t, NULL) != 0) {
        write(1, "join-fail\n", 10);
        return 1;
    }
    write(1, "joined\n", 7);
    return 0;
}
