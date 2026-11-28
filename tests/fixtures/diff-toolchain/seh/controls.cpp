// Explicit assembler controls establish encodings, not automatic SEH discovery rules.
extern "C" unsigned long _except_list;
extern "C" __declspec(naked) void symbolic_push_pop() {
    __asm { push dword ptr fs:[_except_list] }
    __asm { pop dword ptr fs:[_except_list] }
    __asm { ret }
}
extern "C" __declspec(naked) void numeric_push_pop() {
    __asm { push dword ptr fs:[0] }
    __asm { pop dword ptr fs:[0] }
    __asm { mov eax, dword ptr fs:[0x18] }
    __asm { ret }
}
