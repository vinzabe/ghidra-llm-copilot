/* vuln_demo.c -- intentionally vulnerable test binary for the copilot.
 *
 * Build:
 *   gcc -O0 -g -fno-stack-protector -no-pie vuln_demo.c -o vuln_demo
 *
 * Functions:
 *   - parse_header     : strcpy to small buffer (overflow)
 *   - log_user         : printf(user_input) — format string bug
 *   - run_command      : system(concat) — command injection
 *   - read_password    : memcmp against literal string (auth bypass smell)
 *   - safe_compute     : looks fine
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void parse_header(const char *src) {
    char buf[16];
    /* BUG: strcpy w/o length check */
    strcpy(buf, src);
    printf("parsed: %s\n", buf);
}

void log_user(const char *user_supplied) {
    /* BUG: format string */
    printf(user_supplied);
}

int run_command(const char *user_arg) {
    char cmd[128];
    /* BUG: command injection via concat */
    snprintf(cmd, sizeof cmd, "echo %s", user_arg);
    return system(cmd);
}

int read_password(const char *given) {
    const char *secret = "hunter2";
    /* BUG: timing oracle and hardcoded secret */
    if (memcmp(given, secret, 7) == 0) return 1;
    return 0;
}

int safe_compute(int a, int b) {
    if (b == 0) return -1;
    return a / b;
}

int main(int argc, char **argv) {
    if (argc < 2) return 0;
    parse_header(argv[1]);
    log_user(argv[1]);
    if (argc > 2) run_command(argv[2]);
    if (argc > 3) read_password(argv[3]);
    return safe_compute(argc, argc - 1);
}
