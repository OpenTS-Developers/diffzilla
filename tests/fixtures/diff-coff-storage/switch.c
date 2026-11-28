/* Freestanding COFF observation only. Never execute generated code. */
extern int arm0(int); extern int arm1(int); extern int arm2(int);
extern int arm3(int); extern int arm4(int); extern int arm5(int);
int dispatch(int value) {
    switch(value) {
    case 0: return arm0(value); case 1: return arm1(value);
    case 2: return arm2(value); case 3: return arm3(value);
    case 4: return arm4(value); case 5: return arm5(value);
    default: return -1;
    }
}
