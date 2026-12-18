#include <stdio.h>

int square(int x) { return x * x; }

/* Found by name with dlsym, so the export trie must keep it. */
const char *lib_name(void) { return "fixlib"; }
