extern int dispatch(int); extern int scaled(int); extern int g_data[3]; extern int bss_value[4];
void entry(void) { bss_value[0] = dispatch(g_data[0]) + scaled(g_data[1]); }
