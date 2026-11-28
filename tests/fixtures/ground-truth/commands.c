/* Command dispatch module: a dense switch for a jump table, a static helper,
   a writable function-pointer table, and a read-only string table. */

extern int g_exit_code;

static int helper(int value)
{
    return value * 3 + 1;
}

int cmd_a(int value) { return helper(value) + 1; }
int cmd_b(int value) { return helper(value) + 2; }
int cmd_c(int value) { return helper(value) + 3; }
int cmd_d(int value) { return helper(value) + 4; }
int cmd_e(int value) { return helper(value) + 5; }
int cmd_f(int value) { return helper(value) + 6; }
int cmd_g(int value) { return helper(value) + 7; }
int cmd_h(int value) { return helper(value) + 8; }

int (*g_handlers_rw[8])(int) = {cmd_a, cmd_b, cmd_c, cmd_d, cmd_e, cmd_f, cmd_g, cmd_h};

const char *const g_names[8] = {"alpha", "bravo", "charlie", "delta",
                                "echo", "foxtrot", "golf", "shared literal"};

int run_commands(int code)
{
    int selector = code & 7;
    int result = g_exit_code;

    switch (selector) {
    case 0: result += cmd_a(code); break;
    case 1: result += cmd_b(code); break;
    case 2: result += cmd_c(code); break;
    case 3: result += cmd_d(code); break;
    case 4: result += cmd_e(code); break;
    case 5: result += cmd_f(code); break;
    case 6: result += cmd_g(code); break;
    default: result += cmd_h(code); break;
    }
    return result + (int)g_names[selector][0] + g_handlers_rw[selector](code);
}
