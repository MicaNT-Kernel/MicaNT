// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Utility (Milestone 98)
// Compiled with stock LLVM-MinGW C++23 (-lesent -ltdh -ldxva2 -lwindowscodecs -luuid),
// ZERO MicaNT headers! Exercises 106 Sovereign Known System32 DLLs:
//   103rd: esent.dll, 104th: tdh.dll, 105th: dxva2.dll, 106th: windowscodecs.dll
// ============================================================================

#define CINTERFACE
#define COBJMACROS
#include <windows.h>
#include <esent.h>
#include <tdh.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <physicalmonitorenumerationapi.h>
#include <highlevelmonitorconfigurationapi.h>
#include <wincodec.h>
#include <cstdio>
#include <cstring>
#include <cwchar>

extern "C" HRESULT WINAPI WICCreateImagingFactory_Proxy(UINT SDKVersion, IWICImagingFactory** ppIImagingFactory);

int main() {
    // 1. esent.dll (103rd): Full Jet Blue DB Instance -> Session -> DB -> Table -> Put/Get Row -> Term
    JET_INSTANCE inst = 0;
    JET_SESID ses = 0;
    JET_DBID db = 0;
    JET_TABLEID tbl = 0;
    JET_COLUMNID col = 0;
    if (JetCreateInstanceW(&inst, L"MicaEse98") != JET_errSuccess || inst == 0) return 1;
    if (JetInit(&inst) != JET_errSuccess) return 2;
    if (JetBeginSessionW(inst, &ses, nullptr, nullptr) != JET_errSuccess) return 3;
    if (JetCreateDatabaseW(ses, L"C:\\mica98.edb", nullptr, &db, 0) != JET_errSuccess) return 4;
    if (JetCreateTableW(ses, db, L"KV", 1, 80, &tbl) != JET_errSuccess) return 5;
    JET_COLUMNDEF cdef{};
    cdef.cbStruct = sizeof(cdef);
    cdef.coltyp   = JET_coltypText;
    cdef.cbMax    = 64;
    if (JetAddColumnW(ses, tbl, L"Val", &cdef, nullptr, 0, &col) != JET_errSuccess) return 6;
    if (JetPrepareUpdate(ses, tbl, 0UL /*JET_prepInsert*/) != JET_errSuccess) return 7;
    const char payload[] = "ESENT_106DLLs_416WDK";
    if (JetSetColumn(ses, tbl, col, payload, static_cast<unsigned long>(sizeof(payload)), 0, nullptr) != JET_errSuccess) return 8;
    if (JetUpdate(ses, tbl, nullptr, 0, nullptr) != JET_errSuccess) return 9;
    char outRow[64]{};
    unsigned long actual = 0;
    if (JetRetrieveColumn(ses, tbl, col, outRow, sizeof(outRow), &actual, 0, nullptr) != JET_errSuccess ||
        std::strcmp(outRow, payload) != 0) return 10;
    JetCloseTable(ses, tbl);
    JetCloseDatabase(ses, db, 0);
    JetEndSession(ses, 0);
    if (JetTerm(inst) != JET_errSuccess) return 11;

    // 2. tdh.dll (104th): TdhEnumerateProviders 2-pass size/fill
    ULONG bufSz = 0;
    if (TdhEnumerateProviders(nullptr, &bufSz) != ERROR_INSUFFICIENT_BUFFER || bufSz < sizeof(PROVIDER_ENUMERATION_INFO)) return 20;
    BYTE tdhBuf[512]{};
    if (bufSz > sizeof(tdhBuf)) return 21;
    auto* pei = reinterpret_cast<PROVIDER_ENUMERATION_INFO*>(tdhBuf);
    if (TdhEnumerateProviders(pei, &bufSz) != ERROR_SUCCESS || pei->NumberOfProviders < 2u) return 22;
    const WCHAR* p0Name = reinterpret_cast<const WCHAR*>(tdhBuf + pei->TraceProviderInfoArray[0].ProviderNameOffset);
    if (std::wcsstr(p0Name, L"MicaNT") == nullptr) return 23;

    // 3. dxva2.dll (105th): IDirect3DDeviceManager9 + Physical Monitor Brightness/Contrast
    UINT resetTok = 0;
    IDirect3DDeviceManager9* mgr = nullptr;
    if (DXVA2CreateDirect3DDeviceManager9(&resetTok, &mgr) != S_OK || !mgr) return 30;
    HANDLE hDev = nullptr;
    if (IDirect3DDeviceManager9_OpenDeviceHandle(mgr, &hDev) != S_OK || !hDev) return 31;
    if (IDirect3DDeviceManager9_CloseDeviceHandle(mgr, hDev) != S_OK) return 32;
    IDirect3DDeviceManager9_Release(mgr);

    DWORD monCnt = 0;
    if (!GetNumberOfPhysicalMonitorsFromHMONITOR(reinterpret_cast<HMONITOR>(1), &monCnt) || monCnt != 1u) return 33;
    PHYSICAL_MONITOR pm{};
    if (!GetPhysicalMonitorsFromHMONITOR(reinterpret_cast<HMONITOR>(1), 1u, &pm)) return 34;
    DWORD bMin = 0, bCur = 0, bMax = 0;
    if (!SetMonitorBrightness(pm.hPhysicalMonitor, 88u) ||
        !GetMonitorBrightness(pm.hPhysicalMonitor, &bMin, &bCur, &bMax) || bCur != 88u) return 35;
    if (!DestroyPhysicalMonitors(1u, &pm)) return 36;

    // 4. windowscodecs.dll (106th): WIC GUID mapping + IWICImagingFactory + IWICBitmap
    WCHAR shortNm[16]{};
    UINT cchAct = 0;
    if (WICMapGuidToShortName(GUID_ContainerFormatPng, 16u, shortNm, &cchAct) != S_OK || std::wcscmp(shortNm, L"png") != 0) return 40;
    GUID mapped{};
    if (WICMapShortNameToGuid(L"png", &mapped) != S_OK || mapped.Data1 != GUID_ContainerFormatPng.Data1) return 41;
    IWICImagingFactory* wic = nullptr;
    if (WICCreateImagingFactory_Proxy(WINCODEC_SDK_VERSION, &wic) != S_OK || !wic) return 42;
    BYTE srcPx[16]{ 0x11,0x22,0x33,0xFF, 0x44,0x55,0x66,0xFF, 0x77,0x88,0x99,0xFF, 0xAA,0xBB,0xCC,0xFF };
    IWICBitmap* bmp = nullptr;
    if (IWICImagingFactory_CreateBitmapFromMemory(wic, 2u, 2u, GUID_WICPixelFormat32bppBGRA, 8u, 16u, srcPx, &bmp) != S_OK || !bmp) return 43;
    UINT bw = 0, bh = 0;
    BYTE dstPx[16]{};
    if (IWICBitmap_GetSize(bmp, &bw, &bh) != S_OK || bw != 2u || bh != 2u) return 44;
    if (IWICBitmap_CopyPixels(bmp, nullptr, 8u, 16u, dstPx) != S_OK || dstPx[0] != 0x11u || dstPx[15] != 0xFFu) return 45;
    IWICBitmap_Release(bmp);
    IWICImagingFactory_Release(wic);

    std::printf("UNMOD_M98_OK ese=OK tdh=%lu br=%lu wic=%ux%u",
                static_cast<unsigned long>(pei->NumberOfProviders), static_cast<unsigned long>(bCur), bw, bh);
    std::fflush(stdout);
    return 0x98;
}
