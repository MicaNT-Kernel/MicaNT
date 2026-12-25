// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\webauthn.dll (206th Known DLL!)
// Windows 10/11 FIDO2 / Passkeys WebAuthN API
// Disjoint Extended 16-Bit Handle Tag: 0xFF390000ULL (MICA_WEBAUTHN_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx941HcsStWhpWebAuthnOpMica(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct MicaWebAuthnAttestation {
    uint32_t       dwVersion;
    uint32_t       pad0;
    const uint16_t* pwszFormatType;
    uint32_t       cbAuthenticatorData;
    uint32_t       pad1;
    uint8_t*       pbAuthenticatorData;
    uint32_t       cbAttestation;
    uint32_t       pad2;
    uint8_t*       pbAttestation;
    uint32_t       dwAttestationDecodeType;
    uint32_t       pad3;
    void*          pvAttestationDecode;
    uint32_t       cbAttestationObject;
    uint32_t       pad4;
    uint8_t*       pbAttestationObject;
    uint32_t       cbCredentialId;
    uint32_t       pad5;
    uint8_t*       pbCredentialId;
    uint64_t       kHandle;
    uint8_t        credBytes[32];
};

static void noteWebAuthn(uint32_t arg0) noexcept {
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_WEBAUTHN_NOTE;
    req.arg0  = arg0;
    (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) uint32_t WebAuthNGetApiVersionNumber() noexcept {
    noteWebAuthn(1u);
    return 4u; // WEBAUTHN_API_VERSION_4
}

__declspec(dllexport) int32_t WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(int32_t* pbAvailable) noexcept {
    if (!pbAvailable) return static_cast<int32_t>(0x80070057u);
    noteWebAuthn(2u);
    *pbAvailable = 1;
    return 0;
}

__declspec(dllexport) int32_t WebAuthNAuthenticatorMakeCredential(
    void* /*hWnd*/, const void* /*pRpInfo*/, const void* /*pUserInfo*/,
    const void* /*pPubKeyCredParams*/, const void* /*pClientData*/,
    const void* /*pMakeCredOpts*/, void** ppCredAttestation
) noexcept {
    if (!ppCredAttestation) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_WEBAUTHN_OPEN;
    req.val64 = 0xF1D00206ULL;
    uint64_t st = NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);

    auto* att = static_cast<MicaWebAuthnAttestation*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MicaWebAuthnAttestation)));
    if (!att) {
        req.op = micant::abi::MICA_M123_OP_WEBAUTHN_CLOSE;
        (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    static const uint16_t kFmt[] = { 'n','o','n','e',0 };
    att->dwVersion           = 4u;
    att->pwszFormatType      = kFmt;
    att->cbCredentialId      = 16u;
    att->pbCredentialId      = att->credBytes;
    att->cbAttestationObject = 32u;
    att->pbAttestationObject = att->credBytes;
    att->kHandle             = req.handle;
    for (uint32_t i = 0; i < 16u; ++i) att->credBytes[i] = static_cast<uint8_t>(0xA0u + i);
    *ppCredAttestation = att;
    return 0;
}

__declspec(dllexport) void WebAuthNFreeCredentialAttestation(void* pCredAttestation) noexcept {
    if (!pCredAttestation) return;
    auto* att = static_cast<MicaWebAuthnAttestation*>(pCredAttestation);
    if (att->kHandle != 0ULL) {
        micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
        req.magic  = micant::abi::MICA_M123_MAGIC;
        req.op     = micant::abi::MICA_M123_OP_WEBAUTHN_CLOSE;
        req.handle = att->kHandle;
        (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
        att->kHandle = 0ULL;
    }
    HeapFree(GetProcessHeap(), 0u, att);
}

__declspec(dllexport) int32_t WebAuthNGetCancellationId(void* pCancellationId) noexcept {
    if (!pCancellationId) return static_cast<int32_t>(0x80070057u);
    noteWebAuthn(3u);
    auto* g = static_cast<uint32_t*>(pCancellationId);
    g[0] = 0x1230CACEu; g[1] = 0x40001230u; g[2] = 0x80000001u; g[3] = 0x20600123u;
    return 0;
}

__declspec(dllexport) int32_t WebAuthNCancelCurrentOperation(const void* pCancellationId) noexcept {
    if (!pCancellationId) return static_cast<int32_t>(0x80070057u);
    noteWebAuthn(4u);
    return 0;
}

__declspec(dllexport) const uint16_t* WebAuthNGetErrorName(int32_t hr) noexcept {
    noteWebAuthn(static_cast<uint32_t>(hr));
    static const uint16_t kOk[]  = { 'S','u','c','c','e','s','s',0 };
    static const uint16_t kErr[] = { 'U','n','k','n','o','w','n','E','r','r','o','r',0 };
    return (hr == 0) ? kOk : kErr;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
