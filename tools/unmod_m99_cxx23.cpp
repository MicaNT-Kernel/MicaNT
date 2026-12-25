// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Utility (Milestone 99)
// Compiled with stock LLVM-MinGW C++23 (-lgdiplus -lcryptui -lt2embed -lfaultrep),
// ZERO MicaNT headers! Exercises 110 Sovereign Known System32 DLLs:
//   107th: gdiplus.dll, 108th: cryptui.dll, 109th: t2embed.dll, 110th: faultrep.dll
// ============================================================================

#include <windows.h>
#include <gdiplus.h>
#include <cryptuiapi.h>
#include <t2embapi.h>
extern "C" {
#include <errorrep.h>
}
#include <cstdio>

namespace {
unsigned long CALLBACK FontReadCb(void* /*stream*/, void* buf, unsigned long cb) {
    auto* p = static_cast<BYTE*>(buf);
    for (unsigned long i = 0; i < cb; ++i) p[i] = static_cast<BYTE>(0x54u + i);
    return cb;
}
} // namespace

int main() {
    // 1. gdiplus.dll (107th): GdiplusStartup -> Bitmap -> Set/GetPixel -> SolidFill -> Shutdown
    ULONG_PTR gdipTok = 0;
    Gdiplus::GdiplusStartupInput si{};
    if (Gdiplus::GdiplusStartup(&gdipTok, &si, nullptr) != Gdiplus::Ok || gdipTok == 0) return 1;
    Gdiplus::GpBitmap* bmp = nullptr;
    if (Gdiplus::DllExports::GdipCreateBitmapFromScan0(8, 8, 32, PixelFormat32bppARGB, nullptr, &bmp) != Gdiplus::Ok || !bmp) return 2;
    UINT w = 0, h = 0;
    Gdiplus::ARGB px = 0;
    if (Gdiplus::DllExports::GdipGetImageWidth(bmp, &w) != Gdiplus::Ok || w != 8u) return 3;
    if (Gdiplus::DllExports::GdipGetImageHeight(bmp, &h) != Gdiplus::Ok || h != 8u) return 4;
    if (Gdiplus::DllExports::GdipBitmapSetPixel(bmp, 3, 5, 0xFF112299u) != Gdiplus::Ok) return 5;
    if (Gdiplus::DllExports::GdipBitmapGetPixel(bmp, 3, 5, &px) != Gdiplus::Ok || px != 0xFF112299u) return 6;
    Gdiplus::GpSolidFill* brush = nullptr;
    Gdiplus::ARGB bcol = 0;
    if (Gdiplus::DllExports::GdipCreateSolidFill(0xFF424099u, &brush) != Gdiplus::Ok || !brush) return 7;
    if (Gdiplus::DllExports::GdipGetSolidFillColor(brush, &bcol) != Gdiplus::Ok || bcol != 0xFF424099u) return 8;
    Gdiplus::DllExports::GdipDeleteBrush(brush);
    Gdiplus::DllExports::GdipDisposeImage(bmp);
    Gdiplus::GdiplusShutdown(gdipTok);

    // 2. cryptui.dll (108th): CryptUIWizImport + CryptUIDlgViewContext
    CRYPTUI_WIZ_IMPORT_SRC_INFO imp{};
    imp.dwSize          = sizeof(imp);
    imp.dwSubjectChoice = CRYPTUI_WIZ_IMPORT_SUBJECT_FILE;
    imp.pwszFileName    = L"C:\\Windows\\System32\\micant_root.cer";
    if (!CryptUIWizImport(CRYPTUI_WIZ_NO_UI, nullptr, L"MicaNT", &imp, nullptr)) return 20;
    DWORD dummyCtx = 1u;
    if (!CryptUIDlgViewContext(1u, &dummyCtx, nullptr, L"MicaCert", 0u, nullptr)) return 21;

    // 3. t2embed.dll (109th): TTIsEmbeddingEnabledForFacename + TTLoadEmbeddedFont + TTDeleteEmbeddedFont
    BOOL embOn = FALSE;
    if (TTIsEmbeddingEnabledForFacename("MicaSans", &embOn) != E_NONE || !embOn) return 30;
    HANDLE hFont = nullptr;
    ULONG priv = 0, st = 0;
    WCHAR winFam[32] = L"MicaSans";
    char macFam[32] = "MicaSans";
    if (TTLoadEmbeddedFont(&hFont, 0u, &priv, 0u, &st, &FontReadCb, nullptr, winFam, macFam, nullptr) != E_NONE ||
        !hFont || priv != EMBED_INSTALLABLE) return 31;
    if (TTDeleteEmbeddedFont(hFont, 0u, &st) != E_NONE) return 32;

    // 4. faultrep.dll (110th): AddERExcludedApplicationW/A + ReportFault
    if (!AddERExcludedApplicationW(L"unmod_m99_cxx23.exe")) return 40;
    if (!AddERExcludedApplicationA("mica_worker.exe")) return 41;
    EXCEPTION_RECORD er{};
    CONTEXT ctx{};
    EXCEPTION_POINTERS ep{ &er, &ctx };
    EFaultRepRetVal fr = ReportFault(&ep, 0u);
    if (fr != frrvOkHeadless && fr != frrvOk) return 42;

    std::printf("UNMOD_M99_OK gdip=%ux%u priv=%lu fr=%d", w, h, priv, static_cast<int>(fr));
    std::fflush(stdout);
    return 0x99;
}
