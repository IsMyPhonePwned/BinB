/* fork + waitpid demo for BinB (static musl). */
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t pid = fork();
    if (pid < 0) {
        write(1, "fork-fail\n", 10);
        return 1;
    }
    if (pid == 0) {
        write(1, "child\n", 6);
        _exit(0);
    }
    int status = 0;
    pid_t w = waitpid(pid, &status, 0);
    if (w != pid) {
        write(1, "wait-fail\n", 10);
        return 1;
    }
    write(1, "parent\n", 7);
    return 0;
}
