#include <stdio.h>
#include <string.h>

int square(int x);

int main(int argc, char **argv) {
    printf("hello %s %d\n", argc > 1 ? argv[1] : "-", square(argc + 5));
    return 3;
}
