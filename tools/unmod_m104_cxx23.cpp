// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m104_cxx23.cpp)
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <windows.h>, <hlink.h>, <icm.h>, <txfw32.h>, <gpedit.h>
// Links standard MinGW-w64 -lhlink -licm32 -ltxfw32 -lgpedit -lole32 -luuid!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <prsht.h>
#include <hlink.h>
#include <icm.h>
#include <txfw32.h>
#include <gpedit.h>
#include <cstdio>
#include <cwchar>

int main() {
    // 1. hlink.dll (127th)
    HRESULT h1 = HlinkIsShortcut(L"C:\\Users\\MicaNT\\portal.url");
    LPWSTR trans = nullptr;
    HRESULT h2 = HlinkTranslateURL(L"micant.local/nt", 0u, &trans);
    bool hlOk = (h1 == S_OK && h2 == S_OK && trans && wcsncmp(trans, L"http://", 7) == 0);
    if (trans) CoTaskMemFree(trans);

    HRESULT h3 = HlinkSetSpecialReference(0u, L"https://micant.sovereign/home");
    LPWSTR refOut = nullptr;
    HRESULT h4 = HlinkGetSpecialReference(0u, &refOut);
    hlOk = hlOk && (h3 == S_OK && h4 == S_OK && refOut && wcscmp(refOut, L"https://micant.sovereign/home") == 0);
    if (refOut) CoTaskMemFree(refOut);

    LPWSTR valOut = nullptr;
    HRESULT h5 = HlinkGetValueFromParams(L"os=MicaNT;milestone=104;tests=501", L"milestone", &valOut);
    hlOk = hlOk && (h5 == S_OK && valOut && wcscmp(valOut, L"104") == 0);
    if (valOut) CoTaskMemFree(valOut);

    IHlinkBrowseContext* pbc = nullptr;
    HRESULT h6 = HlinkCreateBrowseContext(nullptr, IID_IHlinkBrowseContext, reinterpret_cast<void**>(&pbc));
    if (SUCCEEDED(h6) && pbc) {
        HLBWINFO bw{};
        bw.cbSize = sizeof(HLBWINFO);
        bw.grfHLBWIF = HLBWIF_HASFRAMEWNDINFO;
        bw.rcFramePos = { 0, 0, 1920, 1080 };
        HLBWINFO got{};
        ULONG hlid = 0u;
        hlOk = hlOk && SUCCEEDED(pbc->SetBrowseWindowInfo(&bw)) &&
               SUCCEEDED(pbc->GetBrowseWindowInfo(&got)) &&
               got.rcFramePos.right == 1920 &&
               SUCCEEDED(pbc->OnNavigateHlink(0u, nullptr, L"home", L"Home", &hlid)) && hlid == 1u;
        pbc->Release();
    } else {
        hlOk = false;
    }

    // 2. icm32.dll (128th)
    DWORD cmVer = CMGetInfo(CMM_VERSION);
    LOGCOLORSPACEW lcs{};
    lcs.lcsSize = sizeof(lcs);
    HCMTRANSFORM hxf = CMCreateTransformW(&lcs, nullptr, nullptr);
    COLORREF rgbOut = 0u;
    RGBTRIPLE trip{ 0x33u, 0x66u, 0x99u };
    BYTE gamOut = 0xFFu;
    bool icmOk = (cmVer == 0x00050000u && hxf != nullptr &&
                  CMTranslateRGB(hxf, RGB(0x11, 0x22, 0x33), &rgbOut, 0u) && rgbOut == RGB(0x11, 0x22, 0x33) &&
                  CMCheckColorsInGamut(hxf, &trip, &gamOut, 1u) && gamOut == 0u &&
                  CMDeleteTransform(hxf));

    // 3. txfw32.dll (129th)
    CLFS_LSN beg{}, end{};
    TXF_ID fid{};
    PVOID txfCtx = nullptr;
    TXF_LOG_RECORD_BASE rec{};
    ULONG used = 0u, rcnt = 0u;
    bool txfOk = (TxfLogCreateFileReadContext(L"C:\\$Extend\\$RmMetadata\\$TxfLog", beg, end, &fid, &txfCtx) &&
                  txfCtx != nullptr &&
                  TxfLogReadRecords(txfCtx, sizeof(rec), &rec, &used, &rcnt) &&
                  used == sizeof(rec) && rcnt == 1u && rec.RecordType == TXF_LOG_RECORD_TYPE_WRITE &&
                  TxfLogDestroyReadContext(txfCtx));

    // 4. gpedit.dll (130th LANDMARK!)
    wchar_t gpoBuf[]  = L"LDAP://CN={M104-GPO},CN=Policies";
    wchar_t contBuf[] = L"OU=Workstations,DC=micant,DC=local";
    wchar_t nsBuf[]   = L"root\\rsop\\computer";
    wchar_t fileBuf[] = L"C:\\Windows\\Temp\\rsop104.pol";
    wchar_t dsOut[64]{}, nameOut[64]{};
    GPOBROWSEINFO gbi{};
    gbi.dwSize = sizeof(gbi);
    gbi.lpDSPath = dsOut; gbi.dwDSPathSize = 64u;
    gbi.lpName = nameOut; gbi.dwNameSize = 64u;
    bool gpOk = (CreateGPOLink(gpoBuf, contBuf, TRUE) == S_OK &&
                 ExportRSoPData(nsBuf, fileBuf) == S_OK &&
                 ImportRSoPData(nsBuf, fileBuf) == S_OK &&
                 BrowseForGPO(&gbi) == S_OK && nameOut[0] == L'M' &&
                 DeleteGPOLink(gpoBuf, contBuf) == S_OK);

    if (hlOk && icmOk && txfOk && gpOk) {
        std::printf("M104_UNMOD_OK hl=1 icm=%lX txf=%lu gp=1\n", static_cast<unsigned long>(cmVer), static_cast<unsigned long>(rcnt));
        std::fflush(stdout);
        return 0x104;
    }
    std::printf("M104_UNMOD_FAIL hl=%d icm=%d txf=%d gp=%d\n", hlOk ? 1 : 0, icmOk ? 1 : 0, txfOk ? 1 : 0, gpOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
