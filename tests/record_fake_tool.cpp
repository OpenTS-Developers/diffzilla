// Stands in for a real cl.exe or link.exe in the recording stand-in tests: prints
// its command-line tail and the CL variable, and exits with DIFFZILLA_FAKE_EXIT
// (default 0). With DIFFZILLA_FAKE_WRITE set it also writes the file a /Fo or
// /OUT: argument names, so that a make tool sees the output change.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#ifdef _WIN32
#include <windows.h>
#endif
int main(int argc, char** argv)
{
#ifdef _WIN32
    const wchar_t* line = GetCommandLineW();
    std::wprintf(L"FAKE-TOOL[%ls]\n", line);
#endif
    const char* cl = std::getenv("CL");
    std::printf("FAKE-CL[%s]\n", cl ? cl : "");
    if (std::getenv("DIFFZILLA_FAKE_WRITE"))
        for (int n = 1; n < argc; ++n) {
            const char* name = std::strncmp(argv[n], "/Fo", 3) == 0 ? argv[n] + 3
                               : std::strncmp(argv[n], "/OUT:", 5) == 0 ? argv[n] + 5
                                                                         : nullptr;
            if (!name) continue;
            if (std::FILE* output = std::fopen(name, "wb")) {
                std::fputs(argv[n], output);
                std::fclose(output);
            }
        }
    const char* code = std::getenv("DIFFZILLA_FAKE_EXIT");
    return code ? std::atoi(code) : 0;
}
