extern int g_data[3]; extern int bss_value[4];
int scaled(int value) { return value * 3 + g_data[1]; }
int read_storage(void) { return g_data[2] + bss_value[2]; }

int accumulate(int count) {
    int result = 0;
    int i;
    for (i = 0; i < count; ++i) {
        if (i & 1) result += g_data[i % 3];
        else result -= g_data[0];
    }
    return result;
}
