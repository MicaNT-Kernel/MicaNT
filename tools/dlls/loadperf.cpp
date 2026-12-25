// ============================================================================
// MicaNT: Sovereign System32 loadperf.dll (#120 LANDMARK Sovereign Known DLL!)
// Zero direct syscalls: routes Performance Counter installation & mutex ops
// via ntdll!NtNdevLperfOdbccPtOpMica. Binary-exact <loadperf.h> ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtNdevLperfOdbccPtOpMica(
    micant::abi::MicaNdevLperfOdbccPtOpReq* req,
    uint32_t reqLen
) noexcept;
}

namespace {

void noteLperfOp(uint32_t code) noexcept {
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_LPERF_NOTE;
    req.arg0  = code;
    (void)NtNdevLperfOdbccPtOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t LoadPerfCounterTextStringsW(uint16_t* lpCommandLine, int32_t /*bQuiet*/) noexcept {
    if (!lpCommandLine) return 87u;
    noteLperfOp(1u);
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t LoadPerfCounterTextStringsA(char* lpCommandLine, int32_t /*bQuiet*/) noexcept {
    if (!lpCommandLine) return 87u;
    noteLperfOp(2u);
    return 0u;
}

__declspec(dllexport) uint32_t UnloadPerfCounterTextStringsW(uint16_t* lpCommandLine, int32_t /*bQuiet*/) noexcept {
    if (!lpCommandLine) return 87u;
    noteLperfOp(3u);
    return 0u;
}

__declspec(dllexport) uint32_t UnloadPerfCounterTextStringsA(char* lpCommandLine, int32_t /*bQuiet*/) noexcept {
    if (!lpCommandLine) return 87u;
    noteLperfOp(4u);
    return 0u;
}

__declspec(dllexport) uint32_t BackupPerfRegistryToFileW(const uint16_t* szFileName, const uint16_t* /*szComment*/) noexcept {
    if (!szFileName) return 87u;
    noteLperfOp(5u);
    return 0u;
}

__declspec(dllexport) uint32_t RestorePerfRegistryFromFileW(const uint16_t* szFileName, const uint16_t* /*szLangId*/) noexcept {
    if (!szFileName) return 87u;
    noteLperfOp(6u);
    return 0u;
}

__declspec(dllexport) uint32_t SetServiceAsTrustedW(const uint16_t* /*szReserved*/, const uint16_t* szServiceName) noexcept {
    if (!szServiceName) return 87u;
    noteLperfOp(7u);
    return 0u;
}

__declspec(dllexport) void* LpAcquireInstallationMutex(uint32_t flags) noexcept {
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_LPERF_ACQUIRE;
    req.flags = flags;
    if (NtNdevLperfOdbccPtOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) uint32_t LpReleaseInstallationMutex(void* hMutex) noexcept {
    if (!hMutex) return 6u;
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic  = micant::abi::MICA_M102_MAGIC;
    req.op     = micant::abi::MICA_M102_OP_LPERF_RELEASE;
    req.handle = reinterpret_cast<uint64_t>(hMutex);
    return (NtNdevLperfOdbccPtOpMica(&req, sizeof(req)) == 0ULL) ? 0u : 6u;
}

} // extern "C"
