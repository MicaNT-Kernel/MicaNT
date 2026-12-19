/**
 * @file ntdll32.cpp
 * @brief Sovereign Clean-Room 32-Bit x86 WoW64 Native Runtime Library
 *        (C:\Windows\SysWOW64\ntdll.dll, Milestone 65).
 *
 * Compiled as genuine 32-bit x86 PE32 (i686-w64-mingw32-clang++), executing in
 * hardware 32-bit Compatibility Mode (CS=0x0023, DS/ES/SS=0x002B, IA32_FS_BASE=TEB32).
 *
 * ZERO direct `syscall` or `int 0x2e` instructions! Every kernel transition crosses
 * Heaven's Gate (`call *%fs:0xC0` -> `0x78FE0000` -> `ljmp 0x33:Wow64CpuEntry64`
 * inside 64-bit `wow64cpu.dll` -> 64-bit `ntdll.dll` -> Ring-0 `ntoskrnl.exe`).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wow64.hpp"

extern "C" {

static inline uint32_t readFs32(uint32_t offset) noexcept {
    uint32_t v = 0u;
#if defined(__i386__)
    __asm__ __volatile__("movl %%fs:(%1), %0" : "=r"(v) : "r"(offset) : "memory");
#else
    (void)offset;
#endif
    return v;
}

static inline void writeFs32(uint32_t offset, uint32_t val) noexcept {
#if defined(__i386__)
    __asm__ __volatile__("movl %0, %%fs:(%1)" :: "r"(val), "r"(offset) : "memory");
#else
    (void)offset; (void)val;
#endif
}

/**
 * @brief Crosses Heaven's Gate (CS=0x23 -> CS=0x33 -> wow64cpu.dll -> CS=0x23).
 *        Preserves all i386 callee-saved registers (EBX, ESI, EDI, EBP) and
 *        invokes the 64-bit thunk via `call *%fs:0xC0` (TEB32.WOW32Reserved).
 */
__declspec(dllexport) uint64_t __cdecl Wow64Invoke64(micant::abi::MicaWow64CallFrame* frame) noexcept {
    if (!frame) return 0ULL;
#if defined(__i386__)
    uint32_t fPtr = reinterpret_cast<uint32_t>(frame);
    __asm__ __volatile__(
        "pushl %%ebx\n\t"
        "pushl %%esi\n\t"
        "pushl %%edi\n\t"
        "pushl %%ebp\n\t"
        "movl %0, %%ecx\n\t"
        "call *%%fs:0xC0\n\t"
        "popl %%ebp\n\t"
        "popl %%edi\n\t"
        "popl %%esi\n\t"
        "popl %%ebx\n\t"
        :
        : "r"(fPtr)
        : "eax", "ecx", "edx", "cc", "memory"
    );
#endif
    return frame->result;
}

__declspec(dllexport) uint32_t __cdecl RtlGetLastError32() noexcept {
    return readFs32(micant::abi::TEB32_LAST_ERROR_OFF);
}

__declspec(dllexport) void __cdecl RtlSetLastError32(uint32_t err) noexcept {
    writeFs32(micant::abi::TEB32_LAST_ERROR_OFF, err);
}

__declspec(dllexport) void* __cdecl RtlCopyMemory32(void* dst, const void* src, uint32_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (uint32_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

__declspec(dllexport) void* __cdecl RtlZeroMemory32(void* dst, uint32_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    for (uint32_t i = 0u; i < n; ++i) d[i] = 0u;
    return dst;
}

/**
 * @brief Authentic 32-bit WoW64 User-Mode Process Entrypoint (`LdrInitializeThunk32`).
 *        Ring-0 `iretq` lands directly here in CS=0x0023 with:
 *          - FS base = TEB32 (0x7EF00000), FS:[0x30] = PEB32 (0x7EF02000), FS:[0xC0] = 0x78FE0000
 *          - ESP     = 0x7F00FFF0 (16-byte aligned 64 KiB stack)
 *        Runs DllMain(DLL_PROCESS_ATTACH) for all loaded 32-bit DLLs, executes PE32 static
 *        TLS callbacks, transfers control to the 32-bit PE32 EXE entry point, and cleanly
 *        terminates the process via Heaven's Gate if the EXE returns.
 */
__declspec(dllexport) void __cdecl LdrInitializeThunk32() noexcept {
    uint32_t peb32Va = readFs32(micant::abi::TEB32_PEB_OFF);
    uint32_t exitCode = 0xC0000135u;
    if (peb32Va != 0u) {
        const auto* ldr = reinterpret_cast<const micant::abi::MicaPeb32LdrTable*>(
            static_cast<uintptr_t>(peb32Va + micant::abi::PEB32_LDR_TABLE_OFF)
        );
        if (ldr->magic == micant::abi::WOW64_PEB32_LDR_MAGIC && ldr->count >= 1u) {
            using DllMain32Fn = uint32_t(__attribute__((stdcall))*)(void*, uint32_t, void*);
            using TlsCb32Fn   = void(__attribute__((stdcall))*)(void*, uint32_t, void*);
            using ExeEntry32  = uint32_t(__cdecl*)();

            // 1. Run DllMain(DLL_PROCESS_ATTACH) for loaded SysWOW64 DLLs (skip index 0 = EXE)
            uint32_t count = (ldr->count <= micant::abi::WOW64_PEB32_LDR_MAX_MODS)
                ? ldr->count : micant::abi::WOW64_PEB32_LDR_MAX_MODS;
            for (uint32_t i = 1u; i < count; ++i) {
                if (ldr->entries[i].entryPointVa != 0u && (ldr->entries[i].flags & 1u) == 0u) {
                    auto fn = reinterpret_cast<DllMain32Fn>(static_cast<uintptr_t>(ldr->entries[i].entryPointVa));
                    (void)fn(reinterpret_cast<void*>(static_cast<uintptr_t>(ldr->entries[i].imageBase)), 1u, nullptr);
                }
            }

            // 2. Run PE32 static TLS callbacks (if any)
            if (ldr->tlsCallbacksVa != 0u) {
                const auto* cbs = reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(ldr->tlsCallbacksVa));
                void* exeBase = reinterpret_cast<void*>(static_cast<uintptr_t>(ldr->entries[0].imageBase));
                for (uint32_t k = 0u; k < 16u && cbs[k] != 0u; ++k) {
                    auto cb = reinterpret_cast<TlsCb32Fn>(static_cast<uintptr_t>(cbs[k]));
                    cb(exeBase, 1u, nullptr);
                }
            }

            // 3. Transfer execution to the 32-bit PE32 EXE entry point!
            if (ldr->entries[0].entryPointVa != 0u) {
                auto entry = reinterpret_cast<ExeEntry32>(static_cast<uintptr_t>(ldr->entries[0].entryPointVa));
                exitCode = entry();
            }
        }
    }

    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_TERMINATE_PROCESS;
    f.arg0 = exitCode;
    (void)Wow64Invoke64(&f);
    for (;;) {}
}

uint32_t __attribute__((stdcall)) DllMain(void*, uint32_t, void*) noexcept {
    return 1u;
}

} // extern "C"
