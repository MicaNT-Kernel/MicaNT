// ============================================================================
// MicaNT: Sovereign System32\avicap32.dll (131st Known DLL — Milestone 105)
// Zero direct syscalls! First DLL on the extended 16-bit handle-tag subspace
// (MICA_AVICAP_HANDLE_TAG = 0xFF010000ULL) via ntdll!NtAviShfUrlRasOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAviShfUrlRasOpMica(micant::abi::MicaAviShfUrlRasOpReq* req, uint32_t len) noexcept;
}

namespace {

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void copyAsciiToWide(const char* src, uint16_t* dst, int32_t cap) noexcept {
    if (!dst || cap <= 0) return;
    int32_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = static_cast<uint8_t>(src[i]); ++i; }
    dst[i] = 0u;
}

inline void copyAscii(const char* src, char* dst, int32_t cap) noexcept {
    if (!dst || cap <= 0) return;
    int32_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

inline void noteAviCap() noexcept {
    micant::abi::MicaAviShfUrlRasOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M105_MAGIC;
    req.op    = micant::abi::MICA_M105_OP_AVICAP_NOTE;
    (void)NtAviShfUrlRasOpMica(&req, sizeof(req));
}

inline void* openCaptureWindow(uint32_t style, int32_t w, int32_t h) noexcept {
    micant::abi::MicaAviShfUrlRasOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M105_MAGIC;
    req.op    = micant::abi::MICA_M105_OP_AVICAP_OPEN;
    req.flags = style;
    req.arg0  = static_cast<uint32_t>((w & 0xFFFF) | ((h & 0xFFFF) << 16));
    req.text[0] = 'c'; req.text[1] = 'a'; req.text[2] = 'p'; req.text[3] = '\0';
    if (NtAviShfUrlRasOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) void* capCreateCaptureWindowW(
    const uint16_t* /*lpszWindowName*/, uint32_t dwStyle,
    int32_t /*x*/, int32_t /*y*/, int32_t nWidth, int32_t nHeight,
    void* /*hwndParent*/, int32_t /*nID*/
) noexcept {
    return openCaptureWindow(dwStyle, nWidth, nHeight);
}

__declspec(dllexport) void* capCreateCaptureWindowA(
    const char* /*lpszWindowName*/, uint32_t dwStyle,
    int32_t /*x*/, int32_t /*y*/, int32_t nWidth, int32_t nHeight,
    void* /*hwndParent*/, int32_t /*nID*/
) noexcept {
    return openCaptureWindow(dwStyle, nWidth, nHeight);
}

__declspec(dllexport) int32_t capGetDriverDescriptionW(
    uint32_t wDriverIndex, uint16_t* lpszName, int32_t cbName, uint16_t* lpszVer, int32_t cbVer
) noexcept {
    noteAviCap();
    if (wDriverIndex != 0u) return 0;
    copyAsciiToWide("MicaNT Sovereign VFW Capture", lpszName, cbName);
    copyAsciiToWide("10.0.26100.105", lpszVer, cbVer);
    return 1;
}

__declspec(dllexport) int32_t capGetDriverDescriptionA(
    uint32_t wDriverIndex, char* lpszName, int32_t cbName, char* lpszVer, int32_t cbVer
) noexcept {
    noteAviCap();
    if (wDriverIndex != 0u) return 0;
    copyAscii("MicaNT Sovereign VFW Capture", lpszName, cbName);
    copyAscii("10.0.26100.105", lpszVer, cbVer);
    return 1;
}

__declspec(dllexport) void AppCleanup(void* /*hinst*/) noexcept {
    noteAviCap();
}

__declspec(dllexport) uint32_t videoThunk32(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) noexcept {
    noteAviCap();
    return 0u;
}

} // extern "C"
