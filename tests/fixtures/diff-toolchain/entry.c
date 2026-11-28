/* Link-only fixture: never execute the generated PE. */
int data_value = 7;
int bss_value;
void entry(void) { bss_value = data_value; }
