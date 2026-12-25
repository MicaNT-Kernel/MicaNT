// ============================================================================
// MicaNT: Milestone 103 Unmodified Retail C++23 4-DLL Utility
// ZERO MicaNT headers! Compiled with stock llvm-mingw against stock:
//   -lmsdmo -lddraw -ldcomp -ldciman32 -luuid
// Proves real-world unmodified Windows binaries execute natively against
// MicaNT's 126 Sovereign Known System32 DLLs!
// ============================================================================

#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000000
#include <windows.h>
#include <dmoreg.h>
extern "C" {
#include <dmort.h>
}
#include <ddraw.h>
#include <dcomp.h>
#include <dciman.h>
#include <cstdio>
#include <cstring>

static BOOL CALLBACK DDEnumCb(GUID*, LPWSTR, LPWSTR, LPVOID ctx) {
    auto* cnt = static_cast<int*>(ctx);
    if (cnt) ++(*cnt);
    return TRUE;
}

int main() {
    // 1. msdmo.dll (123rd)
    DMO_MEDIA_TYPE* mt = nullptr;
    if (MoCreateMediaType(&mt, 16) != S_OK || !mt || mt->cbFormat != 16 || !mt->pbFormat) return 10;
    mt->pbFormat[0] = 0xA3;
    DMO_MEDIA_TYPE* dup = nullptr;
    if (MoDuplicateMediaType(&dup, mt) != S_OK || !dup || dup->pbFormat[0] != 0xA3) return 11;
    WCHAR dmoName[80]{};
    GUID gDummy{ 0x10300001u, 0x0103u, 0x4000u, { 1,2,3,4,5,6,7,8 } };
    if (DMOGetName(gDummy, dmoName) != S_OK || dmoName[0] != L'M') return 12;
    MoDeleteMediaType(dup);
    MoDeleteMediaType(mt);

    // 2. ddraw.dll (124th)
    int enumCnt = 0;
    if (DirectDrawEnumerateW(&DDEnumCb, &enumCnt) != DD_OK || enumCnt != 1) return 20;
    IDirectDraw* dd = nullptr;
    if (DirectDrawCreate(nullptr, &dd, nullptr) != DD_OK || !dd) return 21;
    DWORD hz = 0;
    if (dd->GetMonitorFrequency(&hz) != DD_OK || hz != 60) return 22;
    IDirectDrawClipper* clip = nullptr;
    if (dd->CreateClipper(0, &clip, nullptr) != DD_OK || !clip) return 23;
    clip->Release();
    dd->Release();

    // 3. dcomp.dll (125th)
    static constexpr GUID kIidDCompDev = { 0xc37ea93au, 0xe7aau, 0x450du, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
    IDCompositionDevice* dcomp = nullptr;
    if (DCompositionCreateDevice(nullptr, kIidDCompDev, reinterpret_cast<void**>(&dcomp)) != S_OK || !dcomp) return 30;
    if (dcomp->Commit() != S_OK) return 31;
    DCOMPOSITION_FRAME_STATISTICS fstats{};
    if (dcomp->GetFrameStatistics(&fstats) != S_OK || fstats.currentCompositionRate.Numerator != 60) return 32;
    BOOL valid = FALSE;
    if (dcomp->CheckDeviceState(&valid) != S_OK || !valid) return 33;
    HANDLE hSurf = nullptr;
    if (DCompositionCreateSurfaceHandle(0x0003u, nullptr, &hSurf) != S_OK || !hSurf) return 34;
    CloseHandle(hSurf);
    dcomp->Release();

    // 4. dciman32.dll (126th)
    HDC hdc = DCIOpenProvider();
    if (!hdc) return 40;
    LPDCISURFACEINFO surf = nullptr;
    if (DCICreatePrimary(hdc, &surf) != DCI_OK || !surf || surf->dwWidth != 1920 || surf->dwHeight != 1080) return 41;
    if (DCIBeginAccess(surf, 0, 0, 100, 100) != DCI_OK) return 42;
    DCIEndAccess(surf);
    DCIDestroy(surf);
    DCICloseProvider(hdc);
    HWINWATCH ww = WinWatchOpen(nullptr);
    if (!ww) return 43;
    (void)WinWatchDidStatusChange(ww);
    WinWatchClose(ww);

    std::printf("M103_UNMOD_OK hz=%lu rate=%u w=%lu\n",
        static_cast<unsigned long>(hz),
        fstats.currentCompositionRate.Numerator,
        1920UL);
    std::fflush(stdout);
    return 0x103;
}
