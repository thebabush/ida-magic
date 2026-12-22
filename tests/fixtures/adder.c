/* A freestanding program with two named functions. See build.sh. */
int fixture_increment(int value) { return value + 2; }

int fixture_add(int left, int right) { return fixture_increment(left) + right; }

void _start(void) {
    volatile int result = fixture_add(1, 2);
    (void)result;
    for (;;) {
    }
}
