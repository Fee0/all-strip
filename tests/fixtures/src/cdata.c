/* Fixture: C strings in writable data (.data), where MSVC puts arrays initialized from string
 * literals: __FILE__ as 8-bit and UTF-16 arrays, and pointers that base relocations fix up.
 * The program prints only what scrubbing keeps (lengths, the file name's last character), so a
 * stripped copy must print the same. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#line 10 "C:\\Users\\alice\\work\\src\\cdata.c"

char where[] = __FILE__;
wchar_t wwhere[] = __FILEW__;
const char *names[] = {"first", "second", __FILE__};

int main(void) {
    size_t n = strlen(where);
    /* Written at run time: the array is the program's own. */
    where[0] = (char)(where[0] | 0x20);
    printf("cdata %u %u %u %s %s %c %c\n", (unsigned)n, (unsigned)wcslen(wwhere),
           (unsigned)strlen(names[2]), names[0], names[1], where[n - 1], (char)wwhere[n - 1]);
    return 5;
}
