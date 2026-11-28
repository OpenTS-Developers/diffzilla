// Focused VC5/VC6 SEH/EH code-generation evidence. Compile and inspect only.
extern "C" void consume(void*);
extern "C" int seh_read(volatile int* p) {
    __try { return *p; } __except (1) { return -1; }
}
extern "C" int seh_finally(volatile int* p) {
    int value = 0;
    __try { value = *p; } __finally { *p = value + 1; }
    return value;
}
struct Guard { Guard(); ~Guard(); int value; };
Guard::Guard() { value = 7; consume(this); }
Guard::~Guard() { consume(this); }
extern "C" int cpp_eh() { Guard g; consume(&g); return g.value; }
