// A sized function with a zero-sized label in the middle of its body. Looking up
// an address at or after the label must still resolve to the sized function.
__asm__(".text\n"
        ".globl sized_function\n"
        ".type sized_function, STT_FUNC\n"
        "sized_function:\n"
        "    nop\n"
        "    nop\n"
        ".globl zero_sized_label\n"
        "zero_sized_label:\n"
        "    nop\n"
        "    nop\n"
        ".size sized_function, . - sized_function\n");
