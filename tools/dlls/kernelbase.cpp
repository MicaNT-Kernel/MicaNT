/**
 * @file kernelbase.cpp
 * @brief Sovereign Kernel Base Subsystem DLL (kernelbase.dll) for MicaNT System32.
 *
 * Authentic Windows NT 10/11-style KernelBase DLL (upgraded in Milestone 147):
 *   - Real DllMain lifecycle tracking (DLL_PROCESS_ATTACH / DLL_PROCESS_DETACH)
 *   - 220+ Real PE32+ Export Forwarders (kernelbase.def -> kernel32.dll & ntdll.dll)
 *   - Real PE32+ Ordinal Exports (@101 KBaseGetDllMainStats & @102 NONAME KBaseAddOrdinal)
 *   - Real VirtualAllocEx / VirtualFreeEx delegating through kernel32.dll IAT
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cm_ldr.hpp"

extern "C" {
__declspec(dllimport) void*   GetCurrentProcess() noexcept;
__declspec(dllimport) void*   VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) void    SetLastError(uint32_t dwErrCode) noexcept;
}

namespace {

micant::abi::MicaDllMainStats g_stats{
    0x4B423534u, // 'KB54'
    0u,
    0u,
    0xFFFFFFFFu,
    0ULL
};

} // namespace

extern "C" {

bool DllMain(void* hInst, uint32_t fdwReason, void* /*lpReserved*/) noexcept {
    g_stats.lastReason     = fdwReason;
    g_stats.lastModuleBase = reinterpret_cast<uint64_t>(hInst);
    if (fdwReason == micant::abi::MICA_DLL_PROCESS_ATTACH) {
        g_stats.attachCount++;
    } else if (fdwReason == micant::abi::MICA_DLL_PROCESS_DETACH) {
        g_stats.detachCount++;
    }
    return true;
}

void* VirtualAllocEx(void* hProcess, void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept {
    if (!hProcess || hProcess == GetCurrentProcess() || hProcess == reinterpret_cast<void*>(-1LL)) {
        return VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
    }
    SetLastError(5u); // ERROR_ACCESS_DENIED for remote process VM
    return nullptr;
}

bool VirtualFreeEx(void* hProcess, void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept {
    if (!hProcess || hProcess == GetCurrentProcess() || hProcess == reinterpret_cast<void*>(-1LL)) {
        return VirtualFree(lpAddress, dwSize, dwFreeType) != 0;
    }
    SetLastError(5u);
    return false;
}

void KBaseGetDllMainStats(micant::abi::MicaDllMainStats* outStats) noexcept {
    if (!outStats) return;
    *outStats = g_stats;
}

uint32_t KBaseAddOrdinal(uint32_t a, uint32_t b) noexcept {
    return a * 1000u + b + 54u;
}

} // extern "C"
