/* C99 / POSIX experiment. Only a private synthetic child receives a signal.
 * Test the process boundary and truncated replies, independently of Hiram. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int exchange(int interrupt) {
    int fd[2], status;
    if (pipe(fd) != 0) return 1;
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        const struct rlimit zero = {0, 0};
        close(fd[0]);
        if (setrlimit(RLIMIT_CORE, &zero) || signal(SIGSEGV, SIG_DFL) == SIG_ERR)
            _exit(2);
        if (write(fd[1], "A", 1) != 1) _exit(3);
        if (interrupt) {
            raise(SIGSEGV);
            _exit(4);
        }
        _exit(write(fd[1], "B", 1) == 1 ? 0 : 5);
    }
    close(fd[1]);
    char reply[3] = {0};
    size_t n = 0;
    while (n < sizeof reply) {
        ssize_t k = read(fd[0], reply + n, sizeof reply - n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        n += (size_t)k;
    }
    close(fd[0]);
    pid_t result;
    do {
        result = waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);
    if (result != child) return 1;
    if (interrupt)
        return !(n == 1 && reply[0] == 'A' && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
    return !(n == 2 && memcmp(reply, "AB", 2) == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
    if (exchange(1) || exchange(0)) return 1;
    puts("Child SIGSEGV after 1 byte. Parent observed interruption and read 2 bytes from next child.");
    return 0;
}
