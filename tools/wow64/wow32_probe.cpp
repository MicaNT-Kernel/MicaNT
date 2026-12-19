/**
 * @file wow32_probe.cpp
 * @brief Sovereign Freestanding 32-Bit x86 Hardware WoW64 & WDK Probe
 *        (C:\Windows\SysWOW64\wow32_probe.exe, Milestone 65).
 *
 * Compiled as genuine 32-bit x86 PE32 (i686-w64-mingw32-clang++ -ffreestanding -nostdlib).
 * Imports ONLY C:\Windows\SysWOW64\kernel32.dll (ZERO direct syscalls!).
 *
 * Modes:
 *   Default (no args): Verifies live CPU segment selectors (CS=0x0023, DS=0x002B),
 *     IA32_FS_BASE TEB32 (0x7EF00000), PEB32 (0x7EF02000), Heaven's Gate stub (0x78FE0000),
 *     PEB32+0x38 API-Set Schema v6 (Ver=6, Contracts=36), <4 GiB VirtualAlloc / VirtualProtect
 *     / VirtualQuery / VirtualFree, File System Redirector (System32 -> 0x010B PE32,
 *     Sysnative -> 0x020B PE32+, Wow64DisableWow64FsRedirection -> 0x020B, Revert -> 0x010B),
 *     IsWow64Process == 1, IsWow64Process2 == (0x014C, 0x8664), AND live Ring-0 micadiag.sys
 *     IOCTL 0x002200CC proving IoIs32bitProcess() == 1! Exits 0x65 on full PASS.
 *   `--crash`: Deliberately dereferences unmapped 0xDEAD0000 in CS=0x0023 to prove
 *     hardware #PF crash isolation (0xC0000005) and 0-PFN leak teardown!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wow64.hpp"
#include "micant/shared/abi/apiset.hpp"

extern "C" {

void* __cdecl memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

void* __cdecl memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

__declspec(dllimport) void*    __attribute__((stdcall)) GetStdHandle(uint32_t) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) WriteFile(void*, const void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) ReadFile(void*, void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) void*    __attribute__((stdcall)) CreateFileA(const char*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) CloseHandle(void*) noexcept;
__declspec(dllimport) void*    __attribute__((stdcall)) VirtualAlloc(void*, uint32_t, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) VirtualFree(void*, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) VirtualProtect(void*, uint32_t, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) uint32_t __attribute__((stdcall)) VirtualQuery(const void*, micant::abi::MicaMemoryBasicInfo32*, uint32_t) noexcept;
__declspec(dllimport) void*    __attribute__((stdcall)) GetCurrentProcess() noexcept;
__declspec(dllimport) const char* __attribute__((stdcall)) GetCommandLineA() noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) IsWow64Process(void*, int32_t*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) IsWow64Process2(void*, uint16_t*, uint16_t*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) Wow64DisableWow64FsRedirection(void**) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) Wow64RevertWow64FsRedirection(void*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) DeviceIoControlMica(const char*, uint32_t, const void*, uint32_t, void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) void     __attribute__((stdcall)) ExitProcess(uint32_t) noexcept;

static void pWriteStr(const char* s) noexcept {
    uint32_t n = 0u;
    while (s[n]) ++n;
    uint32_t w = 0u;
    (void)WriteFile(GetStdHandle(0xFFFFFFF5u), s, n, &w, nullptr);
}

static void pWriteHex32(uint32_t v) noexcept {
    char buf[11] = "0x00000000";
    const char* hex = "0123456789ABCDEF";
    for (int i = 0; i < 8; ++i) buf[9 - i] = hex[(v >> (i * 4)) & 0xFu];
    pWriteStr(buf);
}

static bool pStrContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (uint32_t i = 0u; hay[i]; ++i) {
        uint32_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

static uint16_t readPeOptionalMagic(const char* path) noexcept {
    void* h = CreateFileA(path, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (h == reinterpret_cast<void*>(0xFFFFFFFFu) || !h) return 0u;
    uint8_t hdr[1024]{};
    uint32_t got = 0u;
    int32_t ok = ReadFile(h, hdr, sizeof(hdr), &got, nullptr);
    CloseHandle(h);
    if (!ok || got < 0x120u || hdr[0] != 'M' || hdr[1] != 'Z') return 0u;
    uint32_t lfanew = *reinterpret_cast<const uint32_t*>(hdr + 0x3Cu);
    if (lfanew + 26u > got) return 0u;
    if (hdr[lfanew] != 'P' || hdr[lfanew + 1u] != 'E') return 0u;
    return *reinterpret_cast<const uint16_t*>(hdr + lfanew + 24u);
}

uint32_t __cdecl _start() noexcept {
    const char* cmd = GetCommandLineA();
    if (pStrContains(cmd, "--crash")) {
        pWriteStr("[WOW32-PROBE] Triggering intentional 32-bit #PF at 0xDEAD0000...\n");
        volatile uint32_t* bad = reinterpret_cast<volatile uint32_t*>(0xDEAD0000u);
        *bad = 0xBAD00032u;
        ExitProcess(0xFEu);
    }

    // 1. Hardware x86 Compatibility Mode Registers + IA32_FS_BASE TEB32/PEB32/Heaven's Gate
    uint16_t regCs = 0u, regDs = 0u;
    uint32_t teb32Self = 0u, peb32Ptr = 0u, wowGatePtr = 0u;
#if defined(__i386__)
    __asm__ __volatile__("movw %%cs, %0" : "=r"(regCs));
    __asm__ __volatile__("movw %%ds, %0" : "=r"(regDs));
    __asm__ __volatile__("movl %%fs:0x18, %0" : "=r"(teb32Self));
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb32Ptr));
    __asm__ __volatile__("movl %%fs:0xC0, %0" : "=r"(wowGatePtr));
#endif
    if (regCs != 0x0023u || regDs != 0x002Bu ||
        teb32Self != micant::abi::WOW64_TEB32_VA ||
        peb32Ptr  != micant::abi::WOW64_PEB32_VA ||
        wowGatePtr != micant::abi::WOW64_GATE_STUB_VA) {
        pWriteStr("[WOW32-PROBE] FAIL: HW regs CS="); pWriteHex32(regCs);
        pWriteStr(" DS="); pWriteHex32(regDs);
        pWriteStr(" TEB32="); pWriteHex32(teb32Self);
        pWriteStr(" PEB32="); pWriteHex32(peb32Ptr);
        pWriteStr(" Gate="); pWriteHex32(wowGatePtr); pWriteStr("\n");
        ExitProcess(1u);
    }

    // 2. Binary PEB32+0x38 API-Set Schema v6 Table Verification
    uint32_t apiSetVa = *reinterpret_cast<const uint32_t*>(
        static_cast<uintptr_t>(peb32Ptr + micant::abi::PEB32_APISET_MAP_OFF)
    );
    const auto* ns = reinterpret_cast<const micant::abi::MicaApiSetNamespaceV6*>(static_cast<uintptr_t>(apiSetVa));
    if (!apiSetVa || ns->version != 6u || ns->count < 36u) {
        pWriteStr("[WOW32-PROBE] FAIL: PEB32+0x38 API-Set v6 invalid\n");
        ExitProcess(2u);
    }

    // 3. <4 GiB Private uPml4[0] VirtualAlloc + VirtualProtect(RW->RO->RW) + VirtualQuery + VirtualFree
    void* va = VirtualAlloc(nullptr, 8192u, 0x3000u, 0x04u);
    uint32_t vaNum = reinterpret_cast<uint32_t>(va);
    if (!va || vaNum < micant::abi::WOW64_HEAP_BASE || vaNum >= micant::abi::WOW64_HEAP_LIMIT) {
        pWriteStr("[WOW32-PROBE] FAIL: VirtualAlloc <4GiB range\n");
        ExitProcess(3u);
    }
    *static_cast<volatile uint32_t*>(va) = 0x574F5765u;
    uint32_t oldProt = 0u;
    if (!VirtualProtect(va, 4096u, 0x02u, &oldProt) || oldProt != 0x04u) {
        pWriteStr("[WOW32-PROBE] FAIL: VirtualProtect RW->RO\n");
        ExitProcess(4u);
    }
    micant::abi::MicaMemoryBasicInfo32 mbi{};
    uint32_t qBytes = VirtualQuery(va, &mbi, sizeof(mbi));
    if (qBytes != sizeof(mbi) || mbi.baseAddress != vaNum || mbi.protect != 0x02u || mbi.state != 0x1000u) {
        pWriteStr("[WOW32-PROBE] FAIL: VirtualQuery mismatch\n");
        ExitProcess(5u);
    }
    if (!VirtualProtect(va, 4096u, 0x04u, &oldProt) || oldProt != 0x02u) {
        pWriteStr("[WOW32-PROBE] FAIL: VirtualProtect RO->RW\n");
        ExitProcess(6u);
    }
    if (!VirtualFree(va, 0u, 0x8000u)) {
        pWriteStr("[WOW32-PROBE] FAIL: VirtualFree\n");
        ExitProcess(7u);
    }

    // 4. Authentic Windows NT WoW64 File System Redirector (System32 -> SysWOW64 & Sysnative!)
    uint16_t mSys32Redir = readPeOptionalMagic("C:\\Windows\\System32\\kernel32.dll");
    uint16_t mSysnative  = readPeOptionalMagic("C:\\Windows\\Sysnative\\kernel32.dll");
    void* oldFsVal = nullptr;
    int32_t disOk = Wow64DisableWow64FsRedirection(&oldFsVal);
    uint16_t mDisabled = readPeOptionalMagic("C:\\Windows\\System32\\kernel32.dll");
    int32_t revOk = Wow64RevertWow64FsRedirection(oldFsVal);
    uint16_t mReverted = readPeOptionalMagic("C:\\Windows\\System32\\kernel32.dll");

    if (mSys32Redir != 0x010Bu || mSysnative != 0x020Bu ||
        !disOk || mDisabled != 0x020Bu || !revOk || mReverted != 0x010Bu) {
        pWriteStr("[WOW32-PROBE] FAIL: FS Redir sys32="); pWriteHex32(mSys32Redir);
        pWriteStr(" sysnat="); pWriteHex32(mSysnative);
        pWriteStr(" dis="); pWriteHex32(mDisabled);
        pWriteStr(" rev="); pWriteHex32(mReverted); pWriteStr("\n");
        ExitProcess(8u);
    }

    // 5. IsWow64Process == 1 & IsWow64Process2 == (0x014C, 0x8664)
    int32_t isWow = 0;
    uint16_t procMach = 0u, natMach = 0u;
    if (!IsWow64Process(GetCurrentProcess(), &isWow) || isWow != 1 ||
        !IsWow64Process2(GetCurrentProcess(), &procMach, &natMach) ||
        procMach != micant::abi::MICA_IMAGE_FILE_MACHINE_I386 ||
        natMach  != micant::abi::MICA_IMAGE_FILE_MACHINE_AMD64) {
        pWriteStr("[WOW32-PROBE] FAIL: IsWow64Process/2 mismatch\n");
        ExitProcess(9u);
    }

    // 6. Live Ring-0 WDK micadiag.sys IOCTL 0x002200CC proving IoIs32bitProcess() == 1!
    micant::abi::MicaWow64WdkAuditReply wdkRep{};
    uint32_t wdkBytes = 0u;
    int32_t ioOk = DeviceIoControlMica(
        "\\Device\\MicaDiag",
        micant::abi::MICA_IOCTL_DIAG_WOW64_WDK_AUDIT,
        nullptr, 0u, &wdkRep, sizeof(wdkRep), &wdkBytes
    );
    if (!ioOk || wdkBytes != sizeof(wdkRep) || wdkRep.magic != 0x57363544u ||
        wdkRep.callerIs32Bit != 1u || wdkRep.workItemOk != 1u ||
        wdkRep.workItemMagic != 0x65C0DE55u ||
        wdkRep.timerFireOk != 1u || wdkRep.timerCancelOk != 1u ||
        wdkRep.timerDpcFired != 1u || wdkRep.wdkTotalExports != 158u) {
        pWriteStr("[WOW32-PROBE] FAIL: WDK IOCTL 0x002200CC from 32-bit caller\n");
        ExitProcess(10u);
    }

    pWriteStr("[WOW32-PROBE] PASS! CS="); pWriteHex32(regCs);
    pWriteStr(" DS="); pWriteHex32(regDs);
    pWriteStr(" TEB32="); pWriteHex32(teb32Self);
    pWriteStr(" PEB32="); pWriteHex32(peb32Ptr);
    pWriteStr(" Gate="); pWriteHex32(wowGatePtr);
    pWriteStr(" Sys32->PE32(0x010B) Sysnative->PE32+(0x020B) IoIs32bit=1\n");
    ExitProcess(0x65u);
    return 0x65u;
}

} // extern "C"
