/* A library that names an interpreter, as glibc does (elf/interp.c) so libc.so.6 can run. */
const char ustrip_interp[] __attribute__((section(".interp"))) = "/lib64/ld-linux-x86-64.so.2";

int lib_answer(void) { return 42; }
