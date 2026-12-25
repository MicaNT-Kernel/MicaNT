// ============================================================================
// MicaNT: Sovereign System32\icm32.dll (128th Known DLL — Milestone 104)
// Zero direct syscalls! Routes all color transform handles (0xFC) & color
// management ops through ntdll.dll!NtHlinkIcmTxfGpOpMica (SSN 0x140).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtHlinkIcmTxfGpOpMica(micant::abi::MicaHlinkIcmTxfGpOpReq* req, uint32_t len) noexcept;
}

namespace {

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteIcmOp() noexcept {
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_ICM_NOTE;
    (void)NtHlinkIcmTxfGpOpMica(&req, sizeof(req));
}

inline void* openIcmTransform(uint32_t kind, uint32_t flags) noexcept {
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_ICM_OPEN;
    req.arg0  = kind;
    req.flags = flags;
    req.text[0] = 'i'; req.text[1] = 'c'; req.text[2] = 'm'; req.text[3] = '\0';
    if (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t CMGetInfo(uint32_t dwInfo) noexcept {
    noteIcmOp();
    switch (dwInfo) {
        case 0u: return 0x00040000u; // CMM_WIN_VERSION
        case 1u: return 0x4D494341u; // CMM_IDENT ('MICA')
        case 2u: return 0x00010000u; // CMM_DRIVER_LEVEL
        case 3u: return 0x00050000u; // CMM_DLL_VERSION
        case 4u: return 0x00050000u; // CMM_VERSION
        case 5u: return 1u;          // CMM_DESCRIPTION
        default: return 0u;
    }
}

__declspec(dllexport) void* CMCreateTransformW(void* /*lpColorSpace*/, void* /*lpDev*/, void* /*lpTarget*/) noexcept {
    return openIcmTransform(1u, 0u);
}

__declspec(dllexport) void* CMCreateTransform(void* /*lpColorSpace*/, void* /*lpDev*/, void* /*lpTarget*/) noexcept {
    return openIcmTransform(2u, 0u);
}

__declspec(dllexport) void* CMCreateMultiProfileTransform(
    void* /*pahProfiles*/, uint32_t nProfiles, uint32_t* /*padwIntents*/, uint32_t /*nIntents*/, uint32_t dwFlags
) noexcept {
    return openIcmTransform(nProfiles ? nProfiles : 1u, dwFlags);
}

__declspec(dllexport) int32_t CMDeleteTransform(void* hcmTransform) noexcept {
    if (!hcmTransform) return 0;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M104_MAGIC;
    req.op     = micant::abi::MICA_M104_OP_ICM_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hcmTransform);
    return (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t CMTranslateRGB(
    void* hcmTransform, uint32_t colorRef, uint32_t* lpColorRef, uint32_t /*dwFlags*/
) noexcept {
    noteIcmOp();
    if (!hcmTransform || !lpColorRef) return 0;
    *lpColorRef = colorRef & 0x00FFFFFFu;
    return 1;
}

__declspec(dllexport) int32_t CMIsProfileValid(void* hProfile, int32_t* lpbValid) noexcept {
    noteIcmOp();
    if (!lpbValid) return 0;
    *lpbValid = (hProfile != nullptr) ? 1 : 0;
    return 1;
}

__declspec(dllexport) int32_t CMCheckColorsInGamut(
    void* hcmTransform, const uint8_t* lpaRGBTriple, uint8_t* lpaResult, uint32_t nCount
) noexcept {
    noteIcmOp();
    if (!hcmTransform || !lpaRGBTriple || !lpaResult || nCount == 0u) return 0;
    // Per Windows ICM2 spec: 0 = in gamut, non-zero = out of gamut
    for (uint32_t i = 0; i < nCount; ++i) lpaResult[i] = 0u;
    return 1;
}

} // extern "C"
