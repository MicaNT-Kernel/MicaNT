// ============================================================================
// MicaNT: Sovereign System32 dciman32.dll (126th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes Display Control Interface (DCI) 0xF8 provider &
// WinWatch handles via ntdll!NtDmoDdDcDciOpMica and surface alloc via LocalAlloc.
// Binary-exact <dciman.h> 88-byte DCISURFACEINFO ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtDmoDdDcDciOpMica(
    micant::abi::MicaDmoDdDcDciOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;
}

namespace {

struct DciSurfaceInfo {
    uint32_t dwSize;         // 0
    uint32_t dwDCICaps;      // 4
    uint32_t dwCompression;  // 8
    uint32_t dwMask[3];      // 12
    uint32_t dwWidth;        // 24
    uint32_t dwHeight;       // 28
    int32_t  lStride;        // 32
    uint32_t dwBitCount;     // 36
    uint64_t dwOffSurface;   // 40
    uint16_t wSelSurface;    // 48
    uint16_t wReserved1;     // 50
    uint32_t dwReserved2;    // 52
    uint32_t dwReserved3;    // 56
    uint32_t pad60;          // 60
    void*    BeginAccess;    // 64
    void*    EndAccess;      // 72
    void*    DestroySurface; // 80
};
static_assert(sizeof(DciSurfaceInfo) == 88u, "DCISURFACEINFO must be 88 bytes");

uint64_t openDciHandle(uint32_t kind, uint32_t flags, const char* lbl) noexcept {
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic = micant::abi::MICA_M103_MAGIC;
    req.op    = micant::abi::MICA_M103_OP_DCI_OPEN;
    req.arg0  = kind;
    req.flags = flags;
    if (lbl) {
        size_t i = 0;
        while (lbl[i] && i + 1u < sizeof(req.text)) { req.text[i] = lbl[i]; ++i; }
    }
    if (NtDmoDdDcDciOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

void closeDciHandle(uint64_t h) noexcept {
    if (!h) return;
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic  = micant::abi::MICA_M103_MAGIC;
    req.op     = micant::abi::MICA_M103_OP_DCI_CLOSE;
    req.handle = h;
    (void)NtDmoDdDcDciOpMica(&req, sizeof(req));
}

void noteDciOp(uint32_t code) noexcept {
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic = micant::abi::MICA_M103_MAGIC;
    req.op    = micant::abi::MICA_M103_OP_DCI_NOTE;
    req.arg0  = code;
    (void)NtDmoDdDcDciOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) void* DCIOpenProvider() noexcept {
    return reinterpret_cast<void*>(openDciHandle(1u, 0u, "DCIProvider"));
}

__declspec(dllexport) void DCICloseProvider(void* hdc) noexcept {
    closeDciHandle(reinterpret_cast<uint64_t>(hdc));
}

__declspec(dllexport) int32_t DCICreatePrimary(void* hdc, DciSurfaceInfo** lplpSurface) noexcept {
    if (!hdc || !lplpSurface) return -1;
    *lplpSurface = nullptr;
    auto* surf = static_cast<DciSurfaceInfo*>(LocalAlloc(0x0040u, sizeof(DciSurfaceInfo)));
    if (!surf) return -1;
    surf->dwSize       = sizeof(DciSurfaceInfo);
    surf->dwDCICaps    = 0x00000010u; // DCI_SURFACE
    surf->dwWidth      = 1920u;
    surf->dwHeight     = 1080u;
    surf->lStride      = 1920 * 4;
    surf->dwBitCount   = 32u;
    surf->dwOffSurface = 0x00000000E0000000ULL;
    *lplpSurface = surf;
    noteDciOp(1u);
    return 0; // DCI_OK
}

__declspec(dllexport) void DCIDestroy(DciSurfaceInfo* pdci) noexcept {
    if (pdci) LocalFree(pdci);
    noteDciOp(2u);
}

__declspec(dllexport) int32_t DCIBeginAccess(DciSurfaceInfo* pdci, int32_t /*x*/, int32_t /*y*/, int32_t /*dx*/, int32_t /*dy*/) noexcept {
    if (!pdci) return -1;
    noteDciOp(3u);
    return 0; // DCI_OK
}

__declspec(dllexport) void DCIEndAccess(DciSurfaceInfo* /*pdci*/) noexcept {
    noteDciOp(4u);
}

__declspec(dllexport) void* WinWatchOpen(void* /*hwnd*/) noexcept {
    return reinterpret_cast<void*>(openDciHandle(2u, 0u, "WinWatch"));
}

__declspec(dllexport) void WinWatchClose(void* hWW) noexcept {
    closeDciHandle(reinterpret_cast<uint64_t>(hWW));
}

__declspec(dllexport) int32_t WinWatchDidStatusChange(void* hWW) noexcept {
    if (!hWW) return 0;
    noteDciOp(5u);
    return 0; // FALSE (unchanged)
}

__declspec(dllexport) uint32_t GetDCRegionData(void* /*hdc*/, uint32_t /*size*/, void* /*prd*/) noexcept {
    noteDciOp(6u);
    return 0u;
}

} // extern "C"
