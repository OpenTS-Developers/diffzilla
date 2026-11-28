#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cwchar>

int main()
{
    const auto line = GetCommandLineW();
    const auto size = static_cast<DWORD>(std::wcslen(line) * sizeof(wchar_t));
    DWORD written = 0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, size, &written, nullptr) && written == size ? 0 : 1;
}
