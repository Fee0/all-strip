/* Fixture: self-contained C program for cross targets (no shared library). */
#include <stdio.h>
#include <string.h>

static const char *where = __FILE__;

static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

int main(int argc, char **argv) {
    (void)argv;
    printf("standalone argc=%d fib=%d file_len=%u\n", argc, fib(20), (unsigned)strlen(where));
    return 3;
}
