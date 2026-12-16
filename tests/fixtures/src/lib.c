/* Fixture: shared library used by hello.c. */
#ifdef _WIN32
__declspec(dllexport)
#endif
int lib_add(int a, int b) {
    return a + b;
}

static const char *lib_where = __FILE__;

#ifdef _WIN32
__declspec(dllexport)
#endif
const char *lib_file(void) {
    return lib_where;
}
