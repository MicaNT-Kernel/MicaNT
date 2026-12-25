// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\msdrm.dll (209th Known DLL!)
// Active Directory Rights Management Services (AD RMS / MSDRM) Client API
// Disjoint Extended 16-Bit Handle Tag: 0xFF3B0000ULL (MICA_MSDRM_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx940WhveDrmDismOpMica(micant::abi::MicaDx940WhveDrmDismOpReq* req, uint32_t reqLen) noexcept;

namespace {

struct DrmClientVersionInfo {
    uint32_t uStructVersion;
    uint32_t dwVersion[4];
    uint16_t wszHierarchy[256];
    uint16_t wszProductId[256];
    uint16_t wszProductDescription[256];
};

static void noteDrm(uint32_t arg0) noexcept {
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic = micant::abi::MICA_M124_MAGIC;
    req.op    = micant::abi::MICA_M124_OP_DRM_NOTE;
    req.arg0  = arg0;
    (void)NtDx940WhveDrmDismOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t DRMCreateClientSession(
    void* /*pfnCallback*/, uint32_t uCallbackVersion,
    const uint16_t* /*wszGroupIDProviderType*/, const uint16_t* /*wszGroupID*/,
    uint32_t* phClient
) noexcept {
    if (!phClient) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic = micant::abi::MICA_M124_MAGIC;
    req.op    = micant::abi::MICA_M124_OP_DRM_OPEN;
    req.val64 = static_cast<uint64_t>(uCallbackVersion) | 0x100u;
    uint64_t st = NtDx940WhveDrmDismOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);
    *phClient = static_cast<uint32_t>(req.handle); // 0xFF3B0001u fits cleanly in 32-bit DRMHSESSION!
    return 0;
}

__declspec(dllexport) int32_t DRMCloseSession(uint32_t hSession) noexcept {
    if (hSession == 0u) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic  = micant::abi::MICA_M124_MAGIC;
    req.op     = micant::abi::MICA_M124_OP_DRM_CLOSE;
    req.handle = static_cast<uint64_t>(hSession);
    return (NtDx940WhveDrmDismOpMica(&req, sizeof(req)) == 0ULL) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t DRMGetClientVersion(DrmClientVersionInfo* pInfo) noexcept {
    if (!pInfo) return static_cast<int32_t>(0x80070057u);
    noteDrm(1u);
    pInfo->dwVersion[0] = 6u;
    pInfo->dwVersion[1] = 1u;
    pInfo->dwVersion[2] = 7601u;
    pInfo->dwVersion[3] = 124u;
    return 0;
}

__declspec(dllexport) int32_t DRMInitEnvironment(
    uint32_t /*eSecurityProviderType*/, uint32_t /*eSpecification*/,
    const uint16_t* /*wszSecurityProvider*/, const uint16_t* /*wszManifestCredentials*/,
    const uint16_t* /*wszMachineCredentials*/, uint32_t* phEnv, uint32_t* phDefaultLibrary
) noexcept {
    if (!phEnv) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    req.magic = micant::abi::MICA_M124_MAGIC;
    req.op    = micant::abi::MICA_M124_OP_DRM_OPEN;
    req.val64 = 0x200u;
    uint64_t st = NtDx940WhveDrmDismOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);
    *phEnv = static_cast<uint32_t>(req.handle);
    if (phDefaultLibrary) *phDefaultLibrary = 0x12400001u;
    return 0;
}

__declspec(dllexport) int32_t DRMCloseEnvironmentHandle(uint32_t hEnv) noexcept {
    return DRMCloseSession(hEnv);
}

__declspec(dllexport) int32_t DRMIsActivated(uint32_t hClient, uint32_t /*uFlags*/, const void* /*pActServerInfo*/) noexcept {
    if (hClient == 0u) return static_cast<int32_t>(0x80070006u);
    noteDrm(2u);
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
