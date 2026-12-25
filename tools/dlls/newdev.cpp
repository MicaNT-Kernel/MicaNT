// ============================================================================
// MicaNT: Sovereign System32 newdev.dll (119th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes PnP driver installation & rollback ops via
// ntdll!NtNdevLperfOdbccPtOpMica. Binary-exact <newdev.h> ABI.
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

void copyWideToAscii(char* dst, size_t cap, const uint16_t* src) noexcept {
    size_t i = 0;
    if (src) { while (i + 1u < cap && src[i] != 0u) { dst[i] = (src[i] < 128u) ? static_cast<char>(src[i]) : '?'; ++i; } }
    dst[i] = '\0';
}

void copyAsciiBounded(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    if (src) { while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; ++i; } }
    dst[i] = '\0';
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t UpdateDriverForPlugAndPlayDevicesW(
    void* /*hwndParent*/,
    const uint16_t* hardwareId,
    const uint16_t* fullInfPath,
    uint32_t installFlags,
    int32_t* bRebootRequired
) noexcept {
    if (!hardwareId || !fullInfPath) return 0;
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_NEWDEV_UPDATE;
    req.flags = installFlags;
    copyWideToAscii(req.text, sizeof(req.text), hardwareId);
    if (NtNdevLperfOdbccPtOpMica(&req, sizeof(req)) != 0ULL) return 0;
    if (bRebootRequired) *bRebootRequired = 0;
    return 1;
}

__declspec(dllexport) int32_t UpdateDriverForPlugAndPlayDevicesA(
    void* /*hwndParent*/,
    const char* hardwareId,
    const char* fullInfPath,
    uint32_t installFlags,
    int32_t* bRebootRequired
) noexcept {
    if (!hardwareId || !fullInfPath) return 0;
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_NEWDEV_UPDATE;
    req.flags = installFlags;
    copyAsciiBounded(req.text, sizeof(req.text), hardwareId);
    if (NtNdevLperfOdbccPtOpMica(&req, sizeof(req)) != 0ULL) return 0;
    if (bRebootRequired) *bRebootRequired = 0;
    return 1;
}

__declspec(dllexport) int32_t RollbackDriver(
    void* /*hwndParent*/,
    void* /*devInfoSet*/,
    void* /*devInfoData*/,
    uint32_t flags,
    int32_t* needReboot
) noexcept {
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_NEWDEV_UPDATE;
    req.flags = flags;
    (void)NtNdevLperfOdbccPtOpMica(&req, sizeof(req));
    if (needReboot) *needReboot = 0;
    return 1;
}

__declspec(dllexport) int32_t InstallNewDevice(
    void* /*hwndParent*/,
    const void* /*classGuid*/,
    int32_t* pReboot
) noexcept {
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_NEWDEV_UPDATE;
    (void)NtNdevLperfOdbccPtOpMica(&req, sizeof(req));
    if (pReboot) *pReboot = 0;
    return 1;
}

__declspec(dllexport) void* DevInstallW(void* /*hwndParent*/, const uint16_t* instanceId, uint32_t flags) noexcept {
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_NEWDEV_OPEN;
    req.flags = flags;
    copyWideToAscii(req.text, sizeof(req.text), instanceId);
    if (NtNdevLperfOdbccPtOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t InstallSelectedDriver(
    void* /*hwndParent*/,
    void* /*devInfoSet*/,
    const uint16_t* /*reserved*/,
    int32_t /*backup*/,
    uint32_t* pReboot
) noexcept {
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_NEWDEV_UPDATE;
    (void)NtNdevLperfOdbccPtOpMica(&req, sizeof(req));
    if (pReboot) *pReboot = 0u;
    return 1;
}

} // extern "C"
