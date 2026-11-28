/* Entry module of the ground-truth mapping fixture.
   Every translation unit here is freestanding: no header, no CRT, no floating
   point and no 64-bit arithmetic, so the compiler cannot emit a helper call
   that this link has no definition for. */

__declspec(dllimport) void *__stdcall GetStdHandle(unsigned long which);
__declspec(dllimport) int __stdcall WriteFile(void *file, const void *buffer, unsigned long size,
                                              unsigned long *written, void *overlapped);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int code);
void __stdcall Sleep(unsigned long milliseconds);

int run_commands(int code);
int wsock_probe(void);
extern const int g_table[8];

int g_exit_code = 1;
unsigned char g_scratch[4096];
unsigned char *g_scratch_ptr = g_scratch;
const int *const g_table_end = g_table + 8;
const char *const g_entry_banner = "shared literal";

void entry(void)
{
    void *output = GetStdHandle(0xfffffff5ul);
    unsigned long written = 0;
    unsigned int span = (unsigned int)((const char *)g_table_end - (const char *)g_table);

    WriteFile(output, g_entry_banner, 14, &written, 0);
    Sleep(0);
    g_scratch_ptr[0] = (unsigned char)wsock_probe();
    ExitProcess((unsigned int)run_commands(g_exit_code) + span);
}
