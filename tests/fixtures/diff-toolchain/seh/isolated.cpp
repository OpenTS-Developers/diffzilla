// Bounded acceptance object for the MOV forms established by natural.cpp.
// The assembler names the same external explicitly; these objects are never executed.
extern "C" unsigned long _except_list;
extern "C" __declspec(naked) void seh_read() {
    __asm { mov eax, dword ptr fs:[_except_list] }
    __asm { mov ecx, dword ptr fs:[_except_list] }
    __asm { mov dword ptr fs:[_except_list], eax }
    __asm { mov dword ptr fs:[_except_list], ecx }
    // Reachable alignment bytes keep the final RET at the exact compiler extent.
    __asm { nop }
    __asm { nop }
    __asm { nop }
    __asm { nop }
    __asm { nop }
    __asm { ret }
}
