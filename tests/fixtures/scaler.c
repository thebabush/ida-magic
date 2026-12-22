/* A second freestanding program, with different names and code from adder.c. See build.sh. */
int fixture_scale(int value, int factor) {
    int total = 0;
    for (int index = 0; index < factor; index++) {
        total += value;
    }
    return total;
}

void _start(void) {
    volatile int result = fixture_scale(3, 4);
    (void)result;
    for (;;) {
    }
}
