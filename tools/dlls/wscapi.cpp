// ============================================================================
// MicaNT: Sovereign System32 wscapi.dll (116th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes Windows Security Center health & notification
// handles via ntdll!NtTbsWscDavCscOpMica and URI alloc via kernel32!LocalAlloc.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtTbsWscDavCscOpMica(
    micant::abi::MicaTbsWscDavCscOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
}

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t WscGetSecurityProviderHealth(
    uint32_t providers,
    uint32_t* pHealth
) noexcept {
    if (!pHealth || providers == 0u) return static_cast<int32_t>(0x80070057u); // E_INVALIDARG
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_WSC_HEALTH;
    req.arg0  = providers;
    if (NtTbsWscDavCscOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(0x80004005u);
    *pHealth = req.result1; // 0 = WSC_SECURITY_PROVIDER_HEALTH_GOOD
    return 0; // S_OK
}

__declspec(dllexport) int32_t WscRegisterForChanges(
    void* /*reserved*/,
    void** phCallbackRegistration,
    void* /*lpCallbackAddress*/,
    void* /*pContext*/
) noexcept {
    if (!phCallbackRegistration) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_WSC_REG;
    req.flags = 1u;
    if (NtTbsWscDavCscOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu); // E_OUTOFMEMORY
    }
    *phCallbackRegistration = reinterpret_cast<void*>(req.handle);
    return 0;
}

__declspec(dllexport) int32_t WscUnRegisterChanges(void* hRegistrationHandle) noexcept {
    if (!hRegistrationHandle) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic  = micant::abi::MICA_M101_MAGIC;
    req.op     = micant::abi::MICA_M101_OP_WSC_UNREG;
    req.handle = reinterpret_cast<uint64_t>(hRegistrationHandle);
    return (NtTbsWscDavCscOpMica(&req, sizeof(req)) == 0ULL) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t WscRegisterForUserNotifications() noexcept {
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_WSC_HEALTH;
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t WscQueryAntiMalwareUri() noexcept {
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_WSC_HEALTH;
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t WscGetAntiMalwareUri(uint16_t** ppszUri) noexcept {
    if (!ppszUri) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_WSC_HEALTH;
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
    static constexpr char kUri[] = "https://security.micant.local/sentinel";
    auto* buf = static_cast<uint16_t*>(LocalAlloc(0u, sizeof(kUri) * 2u));
    if (!buf) return static_cast<int32_t>(0x8007000Eu);
    for (size_t i = 0; i < sizeof(kUri); ++i) buf[i] = static_cast<uint16_t>(static_cast<uint8_t>(kUri[i]));
    *ppszUri = buf;
    return 0;
}

} // extern "C"
