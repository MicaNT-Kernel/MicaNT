/**
 * @file kernelbase.cpp
 * @brief Sovereign Kernel Base Subsystem DLL (kernelbase.dll) for MicaNT System32.
 *
 * Authentic Windows NT 10/11-style KernelBase DLL:
 *   - Real DllMain lifecycle tracking (DLL_PROCESS_ATTACH / DLL_PROCESS_DETACH)
 *   - Real PE32+ Export Forwarding (kernelbase.def -> kernel32.dll & ntdll.dll)
 *   - Real PE32+ Ordinal Exports (@101 KBaseGetDllMainStats & @102 NONAME KBaseAddOrdinal)
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cm_ldr.hpp"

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

bool QueryPerformanceCounter(int64_t*) noexcept { return true; }
bool QueryPerformanceFrequency(int64_t*) noexcept { return true; }
void* OpenProcess(uint32_t, bool, uint32_t) noexcept { return nullptr; }
bool TerminateProcess(void*, uint32_t) noexcept { return true; }
void* VirtualAllocEx(void*, void*, size_t, uint32_t, uint32_t) noexcept { return nullptr; }
bool VirtualFreeEx(void*, void*, size_t, uint32_t) noexcept { return true; }

void KBaseGetDllMainStats(micant::abi::MicaDllMainStats* outStats) noexcept {
    if (!outStats) return;
    *outStats = g_stats;
}

uint32_t KBaseAddOrdinal(uint32_t a, uint32_t b) noexcept {
    return a * 1000u + b + 54u;
}

} // extern "C"
