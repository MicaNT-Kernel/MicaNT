// ============================================================================
// MicaNT: Sovereign System32 Known DLL #107 — gdiplus.dll (GDI+ Flat API)
// (tools/dlls/gdiplus.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtGdipCuiT2eFrepOpMica
// & kernel32.dll LocalAlloc/LocalFree). Exact Win64 ABI parity with <gdiplus.h>
// (GdiplusStartupInput=24B, GdiplusStartupOutput=16B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtGdipCuiT2eFrepOpMica(
    micant::abi::MicaGdipCuiT2eFrepOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;

struct GdiplusStartupInputAbi {
    uint32_t GdiplusVersion;
    uint32_t pad0;
    void*    DebugEventCallback;
    int32_t  SuppressBackgroundThread;
    int32_t  SuppressExternalCodecs;
};
static_assert(sizeof(GdiplusStartupInputAbi) == 24u, "GdiplusStartupInput must be 24 bytes");

struct GdiplusStartupOutputAbi {
    void* NotificationHook;
    void* NotificationUnhook;
};
static_assert(sizeof(GdiplusStartupOutputAbi) == 16u, "GdiplusStartupOutput must be 16 bytes");

struct MicaGdipBitmap {
    uint32_t magic; // 0x4744424D 'GDBM'
    uint32_t width;
    uint32_t height;
    int32_t  stride;
    int32_t  pixelFormat;
    uint32_t ownPixels;
    uint32_t* pixels;
};

struct MicaGdipBrush {
    uint32_t magic; // 0x47444252 'GDBR'
    uint32_t color;
};

__declspec(dllexport) int32_t GdiplusStartup(
    uint64_t*                      token,
    const GdiplusStartupInputAbi*  input,
    GdiplusStartupOutputAbi*       output
) noexcept {
    if (!token || !input || input->GdiplusVersion == 0u) return 2; // InvalidParameter
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_GDIP_STARTUP;
    req.param1 = input->GdiplusVersion;
    if (NtGdipCuiT2eFrepOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 3; // OutOfMemory
    *token = req.handle;
    if (output) { output->NotificationHook = nullptr; output->NotificationUnhook = nullptr; }
    return 0; // Ok
}

__declspec(dllexport) void GdiplusShutdown(uint64_t token) noexcept {
    if (!token) return;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_GDIP_SHUTDOWN;
    req.handle = token;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
}

__declspec(dllexport) int32_t GdipCreateBitmapFromScan0(
    int32_t  width,
    int32_t  height,
    int32_t  stride,
    int32_t  format,
    uint8_t* scan0,
    void**   bitmap
) noexcept {
    if (!bitmap || width <= 0 || height <= 0 || width > 1024 || height > 1024) return 2;
    auto* bmp = static_cast<MicaGdipBitmap*>(LocalAlloc(0x0040u, sizeof(MicaGdipBitmap)));
    if (!bmp) return 3;
    size_t pxCount = static_cast<size_t>(width) * static_cast<size_t>(height);
    auto* px = static_cast<uint32_t*>(LocalAlloc(0x0040u, pxCount * sizeof(uint32_t)));
    if (!px) { LocalFree(bmp); return 3; }
    if (scan0 && stride >= width * 4) {
        for (int32_t y = 0; y < height; ++y) {
            const auto* row = reinterpret_cast<const uint32_t*>(scan0 + static_cast<size_t>(y) * static_cast<size_t>(stride));
            for (int32_t x = 0; x < width; ++x) px[static_cast<size_t>(y) * static_cast<size_t>(width) + static_cast<size_t>(x)] = row[x];
        }
    }
    bmp->magic       = 0x4744424Du;
    bmp->width       = static_cast<uint32_t>(width);
    bmp->height      = static_cast<uint32_t>(height);
    bmp->stride      = width * 4;
    bmp->pixelFormat = format;
    bmp->ownPixels   = 1u;
    bmp->pixels      = px;
    *bitmap          = bmp;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op = micant::abi::MICA_M99_OP_GDIP_NOTE_OP;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t GdipDisposeImage(void* image) noexcept {
    if (!image) return 2;
    auto* bmp = static_cast<MicaGdipBitmap*>(image);
    if (bmp->magic != 0x4744424Du) return 2;
    bmp->magic = 0u;
    if (bmp->ownPixels && bmp->pixels) LocalFree(bmp->pixels);
    LocalFree(bmp);
    return 0;
}

__declspec(dllexport) int32_t GdipGetImageWidth(void* image, uint32_t* width) noexcept {
    if (!image || !width) return 2;
    auto* bmp = static_cast<MicaGdipBitmap*>(image);
    if (bmp->magic != 0x4744424Du) return 2;
    *width = bmp->width;
    return 0;
}

__declspec(dllexport) int32_t GdipGetImageHeight(void* image, uint32_t* height) noexcept {
    if (!image || !height) return 2;
    auto* bmp = static_cast<MicaGdipBitmap*>(image);
    if (bmp->magic != 0x4744424Du) return 2;
    *height = bmp->height;
    return 0;
}

__declspec(dllexport) int32_t GdipBitmapSetPixel(void* bitmap, int32_t x, int32_t y, uint32_t color) noexcept {
    if (!bitmap) return 2;
    auto* bmp = static_cast<MicaGdipBitmap*>(bitmap);
    if (bmp->magic != 0x4744424Du || x < 0 || y < 0 ||
        static_cast<uint32_t>(x) >= bmp->width || static_cast<uint32_t>(y) >= bmp->height) return 2;
    bmp->pixels[static_cast<size_t>(y) * bmp->width + static_cast<size_t>(x)] = color;
    return 0;
}

__declspec(dllexport) int32_t GdipBitmapGetPixel(void* bitmap, int32_t x, int32_t y, uint32_t* color) noexcept {
    if (!bitmap || !color) return 2;
    auto* bmp = static_cast<MicaGdipBitmap*>(bitmap);
    if (bmp->magic != 0x4744424Du || x < 0 || y < 0 ||
        static_cast<uint32_t>(x) >= bmp->width || static_cast<uint32_t>(y) >= bmp->height) return 2;
    *color = bmp->pixels[static_cast<size_t>(y) * bmp->width + static_cast<size_t>(x)];
    return 0;
}

__declspec(dllexport) int32_t GdipCreateSolidFill(uint32_t color, void** brush) noexcept {
    if (!brush) return 2;
    auto* b = static_cast<MicaGdipBrush*>(LocalAlloc(0x0040u, sizeof(MicaGdipBrush)));
    if (!b) return 3;
    b->magic = 0x47444252u;
    b->color = color;
    *brush = b;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op = micant::abi::MICA_M99_OP_GDIP_NOTE_OP;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t GdipSetSolidFillColor(void* brush, uint32_t color) noexcept {
    if (!brush) return 2;
    auto* b = static_cast<MicaGdipBrush*>(brush);
    if (b->magic != 0x47444252u) return 2;
    b->color = color;
    return 0;
}

__declspec(dllexport) int32_t GdipGetSolidFillColor(void* brush, uint32_t* color) noexcept {
    if (!brush || !color) return 2;
    auto* b = static_cast<MicaGdipBrush*>(brush);
    if (b->magic != 0x47444252u) return 2;
    *color = b->color;
    return 0;
}

__declspec(dllexport) int32_t GdipDeleteBrush(void* brush) noexcept {
    if (!brush) return 2;
    auto* b = static_cast<MicaGdipBrush*>(brush);
    if (b->magic != 0x47444252u) return 2;
    b->magic = 0u;
    LocalFree(b);
    return 0;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
