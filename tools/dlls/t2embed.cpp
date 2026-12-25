// ============================================================================
// MicaNT: Sovereign System32 Known DLL #109 — t2embed.dll
// (TrueType Font Embedding Engine, tools/dlls/t2embed.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtGdipCuiT2eFrepOpMica).
// Exact Win64 ABI parity with <t2embapi.h> (TTLOADINFO=16B, EMBED_INSTALLABLE=3).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtGdipCuiT2eFrepOpMica(
    micant::abi::MicaGdipCuiT2eFrepOpReq* req,
    uint32_t reqLen
) noexcept;

struct TTLOADINFO_ABI {
    uint16_t usStructSize;
    uint16_t usRefStrSize;
    uint32_t pad0;
    uint16_t* pusRefStr;
};
static_assert(sizeof(TTLOADINFO_ABI) == 16u, "TTLOADINFO must be 16 bytes");

using READEMBEDPROC_ABI = uint32_t (*)(void* lpvReadStream, void* lpvBuffer, uint32_t cbBuffer);

__declspec(dllexport) int32_t TTLoadEmbeddedFont(
    void**          phFontReference,
    uint32_t        ulFlags,
    uint32_t*       pulPrivStatus,
    uint32_t        /*ulPrivs*/,
    uint32_t*       pulStatus,
    READEMBEDPROC_ABI lpfnReadFromStream,
    void*           lpvReadStream,
    uint16_t*       /*szWinFamilyName*/,
    char*           szMacFamilyName,
    TTLOADINFO_ABI* /*pTTLoadInfo*/
) noexcept {
    if (!phFontReference || !pulPrivStatus || !pulStatus) return -1;
    uint8_t hdr[8]{};
    if (lpfnReadFromStream) {
        (void)lpfnReadFromStream(lpvReadStream, hdr, sizeof(hdr));
    }
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_T2E_LOAD;
    req.param1 = ulFlags;
    if (szMacFamilyName) {
        size_t i = 0;
        while (i + 1u < sizeof(req.text) && szMacFamilyName[i] != '\0') { req.text[i] = szMacFamilyName[i]; ++i; }
        req.text[i] = '\0';
    }
    if (NtGdipCuiT2eFrepOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return -1;
    *phFontReference = reinterpret_cast<void*>(req.handle);
    *pulPrivStatus   = 3u; // EMBED_INSTALLABLE
    *pulStatus       = 0u; // TTLOAD_FONT_SUBSETTED = 0
    return 0; // E_NONE
}

__declspec(dllexport) int32_t TTDeleteEmbeddedFont(
    void*     hFontReference,
    uint32_t  /*ulFlags*/,
    uint32_t* pulStatus
) noexcept {
    if (!hFontReference) return -1;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_T2E_DELETE;
    req.handle = reinterpret_cast<uint64_t>(hFontReference);
    if (NtGdipCuiT2eFrepOpMica(&req, sizeof(req)) != 0ULL) return -1;
    if (pulStatus) *pulStatus = 0u;
    return 0;
}

__declspec(dllexport) int32_t TTGetEmbeddingType(void* /*hDC*/, uint32_t* pulPrivStatus) noexcept {
    if (!pulPrivStatus) return -1;
    *pulPrivStatus = 3u; // EMBED_INSTALLABLE
    return 0;
}

__declspec(dllexport) int32_t TTIsEmbeddingEnabled(void* /*hDC*/, int32_t* pbEnabled) noexcept {
    if (!pbEnabled) return -1;
    *pbEnabled = 1;
    return 0;
}

__declspec(dllexport) int32_t TTIsEmbeddingEnabledForFacename(const char* facename, int32_t* pbEnabled) noexcept {
    if (!facename || !pbEnabled) return -1;
    *pbEnabled = 1;
    return 0;
}

__declspec(dllexport) int32_t TTEnableEmbeddingForFacename(const char* facename, int32_t /*bEnable*/) noexcept {
    return (facename && facename[0] != '\0') ? 0 : -1;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
