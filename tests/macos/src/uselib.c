#include <dlfcn.h>
#include <stdio.h>

int square(int x);

int main(void) {
    void *h = dlopen("@loader_path/libdyn.dylib", RTLD_NOW);
    if (!h) { printf("dlopen: %s\n", dlerror()); return 1; }
    const char *(*name)(void) = (const char *(*)(void))dlsym(h, "lib_name");
    printf("%d %s\n", square(7), name ? name() : "missing");
    return 0;
}
