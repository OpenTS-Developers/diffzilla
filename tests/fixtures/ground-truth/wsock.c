/* Socket module: imports from an ordinal-only library and a third library,
   plus a local uninitialized variable. */

__declspec(dllimport) unsigned int __stdcall socket(int family, int type, int protocol);
__declspec(dllimport) int __stdcall closesocket(unsigned int handle);
__declspec(dllimport) unsigned long __stdcall timeGetTime(void);

static unsigned int s_last_socket;

int wsock_probe(void)
{
    unsigned long started = timeGetTime();

    s_last_socket = socket(2, 2, 17);
    if (s_last_socket != 0xffffffffu) {
        closesocket(s_last_socket);
    }
    return (int)(started & 0x7ful);
}
