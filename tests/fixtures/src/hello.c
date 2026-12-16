/* Fixture: dynamically linked C program.
 * Output must be identical before and after stripping. It prints the length of __FILE__
 * (not the path itself), so same-length path scrubbing does not change it. */
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
__declspec(dllimport)
#endif
int lib_add(int a, int b);

static const char *where = __FILE__;

int main(int argc, char **argv) {
    (void)argv;
    printf("hello fixture argc=%d sum=%d file_len=%u\n", argc, lib_add(2, 3), (unsigned)strlen(where));
    return 7;
}
