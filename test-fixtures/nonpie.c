// Test program for symbolicating non-PIE executables.
//
// `in_far_section` is placed into its own executable section, which the test
// links at a fixed address far away from `.text`. That gives the executable a
// second executable PT_LOAD segment, which is where using the PIE load bias
// for an ET_EXEC binary yields a non-zero (and wrong) offset.
#include <stdio.h>
#include <unistd.h>

__attribute__((noinline)) void in_text_section(void) { __asm__ volatile(""); }

__attribute__((noinline, section("far_text"))) void in_far_section(void) {
    __asm__ volatile("");
}

int main(void) {
    printf("%p %p\n", (void *)&in_text_section, (void *)&in_far_section);
    fflush(stdout);
    // Wait until the test closes our stdin
    char buf[1];
    while (read(0, buf, sizeof(buf)) > 0) {
    }
    return 0;
}
