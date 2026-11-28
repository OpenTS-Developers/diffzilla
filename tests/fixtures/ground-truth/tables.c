/* Data-only module: read-only tables whose pointers reach code in another
   module, and a local string reached through an exported pointer. */

int cmd_a(int value);
int cmd_b(int value);
int cmd_c(int value);
int cmd_d(int value);
int cmd_e(int value);
int cmd_f(int value);
int cmd_g(int value);
int cmd_h(int value);

const int g_table[8] = {2, 3, 5, 7, 11, 13, 17, 19};

int (*const g_handlers_ro[8])(int) = {cmd_a, cmd_b, cmd_c, cmd_d, cmd_e, cmd_f, cmd_g, cmd_h};

static const char s_banner[] = "ground truth tables";

const char *const g_banner = s_banner;

/* A constant that happens to equal the entry point's address. Reference
   discovery has to propose it and a person has to reject it. */
const unsigned int g_magic = 0x00401000u;
