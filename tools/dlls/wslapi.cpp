// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\wslapi.dll (212th Known DLL!)
// Windows Subsystem for Linux (WSL) Distribution Management & Launch API
// Disjoint Extended 16-Bit Handle Tag: 0xFF3E0000ULL (MICA_WSL_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx939WslXapoX3dOpMica(micant::abi::MicaDx939WslXapoX3dOpReq* req, uint32_t reqLen) noexcept;

namespace {

static volatile uint32_t g_wslRegistered = 0u;
static volatile uint32_t g_wslUid        = 1000u;
static volatile uint32_t g_wslFlags      = 7u;

static void noteWsl(uint32_t arg0) noexcept {
    micant::abi::MicaDx939WslXapoX3dOpReq req{};
    req.magic = micant::abi::MICA_M125_MAGIC;
    req.op    = micant::abi::MICA_M125_OP_WSL_NOTE;
    req.arg0  = arg0;
    (void)NtDx939WslXapoX3dOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t WslIsDistributionRegistered(const uint16_t* distributionName) noexcept {
    if (!distributionName || !distributionName[0]) return 0;
    noteWsl(1u);
    return (__atomic_load_n(&g_wslRegistered, __ATOMIC_ACQUIRE) != 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t WslRegisterDistribution(
    const uint16_t* distributionName, const uint16_t* tarGzFilename
) noexcept {
    if (!distributionName || !distributionName[0] || !tarGzFilename) return static_cast<int32_t>(0x80070057u);
    __atomic_store_n(&g_wslRegistered, 1u, __ATOMIC_RELEASE);
    noteWsl(2u);
    return 0;
}

__declspec(dllexport) int32_t WslUnregisterDistribution(const uint16_t* distributionName) noexcept {
    if (!distributionName || !distributionName[0]) return static_cast<int32_t>(0x80070057u);
    __atomic_store_n(&g_wslRegistered, 0u, __ATOMIC_RELEASE);
    noteWsl(3u);
    return 0;
}

__declspec(dllexport) int32_t WslConfigureDistribution(
    const uint16_t* distributionName, uint32_t defaultUID, uint32_t wslDistributionFlags
) noexcept {
    if (!distributionName || !distributionName[0]) return static_cast<int32_t>(0x80070057u);
    __atomic_store_n(&g_wslUid, defaultUID, __ATOMIC_RELEASE);
    __atomic_store_n(&g_wslFlags, wslDistributionFlags, __ATOMIC_RELEASE);
    noteWsl(4u);
    return 0;
}

__declspec(dllexport) int32_t WslGetDistributionConfiguration(
    const uint16_t* distributionName, uint32_t* distributionVersion, uint32_t* defaultUID,
    uint32_t* wslDistributionFlags, char*** defaultEnvVars, uint32_t* defaultEnvVarCount
) noexcept {
    if (!distributionName || !distributionName[0]) return static_cast<int32_t>(0x80070057u);
    noteWsl(5u);
    if (distributionVersion)  *distributionVersion  = 2u; // WSL 2
    if (defaultUID)           *defaultUID           = __atomic_load_n(&g_wslUid, __ATOMIC_ACQUIRE);
    if (wslDistributionFlags) *wslDistributionFlags = __atomic_load_n(&g_wslFlags, __ATOMIC_ACQUIRE);
    if (defaultEnvVars)       *defaultEnvVars       = nullptr;
    if (defaultEnvVarCount)   *defaultEnvVarCount   = 0u;
    return 0;
}

__declspec(dllexport) int32_t WslLaunchInteractive(
    const uint16_t* distributionName, const uint16_t* /*command*/, int32_t /*useCwd*/, uint32_t* exitCode
) noexcept {
    if (!distributionName || !distributionName[0]) return static_cast<int32_t>(0x80070057u);
    noteWsl(6u);
    if (exitCode) *exitCode = 0u;
    return 0;
}

__declspec(dllexport) int32_t WslLaunch(
    const uint16_t* distributionName, const uint16_t* /*command*/, int32_t /*useCwd*/,
    void* /*stdIn*/, void* /*stdOut*/, void* /*stdErr*/, void** process
) noexcept {
    if (!distributionName || !distributionName[0] || !process) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx939WslXapoX3dOpReq req{};
    req.magic = micant::abi::MICA_M125_MAGIC;
    req.op    = micant::abi::MICA_M125_OP_WSL_OPEN;
    req.val64 = 0x0057534CULL;
    uint64_t st = NtDx939WslXapoX3dOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);
    *process = reinterpret_cast<void*>(req.handle); // 0xFF3Exxxx -> closed by CloseHandle() -> NtClose!
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
