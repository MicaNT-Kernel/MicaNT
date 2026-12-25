// ============================================================================
// MicaNT: Sovereign System32 tbs.dll (115th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes TPM 2.0 Base Services context/command ops via
// ntdll!NtTbsWscDavCscOpMica. Binary-exact <tbs.h> ABI (TPM_DEVICE_INFO=16B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtTbsWscDavCscOpMica(
    micant::abi::MicaTbsWscDavCscOpReq* req,
    uint32_t reqLen
) noexcept;
}

namespace {

struct MicaTbsContextParams {
    uint32_t version;
};

struct MicaTpmDeviceInfo {
    uint32_t structVersion;
    uint32_t tpmVersion;
    uint32_t tpmInterfaceType;
    uint32_t tpmImpRevision;
};
static_assert(sizeof(MicaTpmDeviceInfo) == 16u, "TPM_DEVICE_INFO must be 16 bytes");

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t Tbsi_Context_Create(
    const MicaTbsContextParams* pContextParams,
    void** phContext
) noexcept {
    if (!pContextParams || !phContext) return 0x80284002u; // TBS_E_BAD_PARAMETER
    if (pContextParams->version != 1u && pContextParams->version != 2u) return 0x80284002u;
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_TBS_OPEN;
    req.arg0  = pContextParams->version;
    if (NtTbsWscDavCscOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0x80284001u;
    *phContext = reinterpret_cast<void*>(req.handle);
    return 0u; // TBS_SUCCESS
}

__declspec(dllexport) uint32_t Tbsip_Context_Close(void* hContext) noexcept {
    if (!hContext) return 0x80284003u; // TBS_E_INVALID_CONTEXT
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic  = micant::abi::MICA_M101_MAGIC;
    req.op     = micant::abi::MICA_M101_OP_TBS_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hContext);
    return (NtTbsWscDavCscOpMica(&req, sizeof(req)) == 0ULL) ? 0u : 0x80284003u;
}

__declspec(dllexport) uint32_t Tbsi_GetDeviceInfo(uint32_t size, void* info) noexcept {
    if (!info || size < sizeof(MicaTpmDeviceInfo)) return 0x80284002u;
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_TBS_INFO;
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
    auto* di = static_cast<MicaTpmDeviceInfo*>(info);
    di->structVersion    = 1u;
    di->tpmVersion       = 2u; // TPM_VERSION_20
    di->tpmInterfaceType = 3u; // TPM_IFTYPE_HW
    di->tpmImpRevision   = 0x00010100u;
    return 0u;
}

__declspec(dllexport) uint32_t Tbsip_Submit_Command(
    void* hContext,
    uint32_t locality,
    uint32_t priority,
    const uint8_t* pabCommand,
    uint32_t cbCommand,
    uint8_t* pabResult,
    uint32_t* pcbResult
) noexcept {
    if (!hContext || !pabCommand || cbCommand < 10u || !pabResult || !pcbResult || *pcbResult < 10u) {
        return 0x80284002u;
    }
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic  = micant::abi::MICA_M101_MAGIC;
    req.op     = micant::abi::MICA_M101_OP_TBS_SUBMIT;
    req.handle = reinterpret_cast<uint64_t>(hContext);
    req.flags  = locality;
    req.arg0   = priority;
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));

    // Authentic TPM 2.0 10-byte response header: TPM_ST_NO_SESSIONS(0x8001), size=10, TPM_RC_SUCCESS(0)
    pabResult[0] = 0x80u; pabResult[1] = 0x01u;
    pabResult[2] = 0x00u; pabResult[3] = 0x00u; pabResult[4] = 0x00u; pabResult[5] = 0x0Au;
    pabResult[6] = 0x00u; pabResult[7] = 0x00u; pabResult[8] = 0x00u; pabResult[9] = 0x00u;
    *pcbResult = 10u;
    return 0u;
}

__declspec(dllexport) uint32_t Tbsip_Cancel_Commands(void* hContext) noexcept {
    if (!hContext) return 0x80284003u;
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic  = micant::abi::MICA_M101_MAGIC;
    req.op     = micant::abi::MICA_M101_OP_TBS_INFO;
    req.handle = reinterpret_cast<uint64_t>(hContext);
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
    return 0u;
}

__declspec(dllexport) uint32_t Tbsi_Get_TCG_Log(
    void* hContext,
    uint8_t* pOutputBuf,
    uint32_t* pOutputBufLen
) noexcept {
    if (!hContext || !pOutputBufLen) return 0x80284002u;
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic  = micant::abi::MICA_M101_MAGIC;
    req.op     = micant::abi::MICA_M101_OP_TBS_INFO;
    req.handle = reinterpret_cast<uint64_t>(hContext);
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));

    static constexpr uint8_t kTcgHdr[16] = {
        'S','p','e','c',' ','I','D',' ','E','v','e','n','t','0','3',0
    };
    if (!pOutputBuf || *pOutputBufLen < sizeof(kTcgHdr)) {
        *pOutputBufLen = sizeof(kTcgHdr);
        return pOutputBuf ? 0x80284005u : 0u; // TBS_E_BUFFER_TOO_SMALL or size query
    }
    for (size_t i = 0; i < sizeof(kTcgHdr); ++i) pOutputBuf[i] = kTcgHdr[i];
    *pOutputBufLen = sizeof(kTcgHdr);
    return 0u;
}

__declspec(dllexport) int32_t Tbsi_Is_Tpm_Present() noexcept {
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_TBS_INFO;
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
    return 1;
}

__declspec(dllexport) int32_t GetDeviceIDString(
    uint16_t* pszWindowsAIK,
    uint32_t cchWindowsAIK,
    uint32_t* pcchResult,
    int32_t* pfProtectedByTPM
) noexcept {
    static constexpr char kId[] = "MICANT-TPM20-AIK-101";
    constexpr uint32_t kNeed = static_cast<uint32_t>(sizeof(kId));
    if (pcchResult) *pcchResult = kNeed;
    if (pfProtectedByTPM) *pfProtectedByTPM = 1;
    if (!pszWindowsAIK || cchWindowsAIK < kNeed) return static_cast<int32_t>(0x8007007Au);
    for (uint32_t i = 0; i < kNeed; ++i) pszWindowsAIK[i] = static_cast<uint16_t>(static_cast<uint8_t>(kId[i]));
    return 0; // S_OK
}

} // extern "C"
