// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m105_cxx23.cpp)
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <windows.h>, <vfw.h>, <shfolder.h>, <intshcut.h>, <rasdlg.h>
// Links standard MinGW-w64 -lavicap32 -lshfolder -lurl -lrasdlg!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <vfw.h>
#include <shfolder.h>
#include <intshcut.h>
#include <rasdlg.h>
#include <cstdio>
#include <cwchar>

int main() {
    // 1. avicap32.dll (131st)
    wchar_t capName[64]{}, capVer[32]{};
    BOOL gd = capGetDriverDescriptionW(0u, capName, 64, capVer, 32);
    HWND hCap = capCreateCaptureWindowW(L"MicaCap", 0u, 0, 0, 640, 480, nullptr, 1);
    bool capOk = (gd && capName[0] == L'M' && hCap != nullptr && CloseHandle(reinterpret_cast<HANDLE>(hCap)));

    // 2. shfolder.dll (132nd)
    wchar_t sysDir[260]{}, winDir[260]{};
    HRESULT sh1 = SHGetFolderPathW(nullptr, CSIDL_SYSTEM, nullptr, 0u, sysDir);
    HRESULT sh2 = SHGetFolderPathW(nullptr, CSIDL_WINDOWS, nullptr, 0u, winDir);
    bool shfOk = (sh1 == S_OK && wcscmp(sysDir, L"C:\\Windows\\System32") == 0 &&
                  sh2 == S_OK && wcscmp(winDir, L"C:\\Windows") == 0);

    // 3. url.dll (133rd)
    LPWSTR trUrl = nullptr;
    HRESULT u1 = TranslateURLW(L"micant.sovereign", TRANSLATEURL_FL_GUESS_PROTOCOL | TRANSLATEURL_FL_USE_DEFAULT_PROTOCOL, &trUrl);
    BOOL off = InetIsOffline(0u);
    wchar_t appBuf[128]{}, mimeBuf[128]{};
    HRESULT u2 = URLAssociationDialogW(nullptr, 0u, L"test.url", L"http://micant.local", appBuf, 128u);
    HRESULT u3 = MIMEAssociationDialogW(nullptr, 0u, L"readme.txt", L"text/plain", mimeBuf, 128u);
    bool urlOk = (u1 == S_OK && trUrl && wcsncmp(trUrl, L"http://", 7) == 0 && !off &&
                  u2 == S_OK && appBuf[0] == L'C' && u3 == S_OK && mimeBuf[0] == L'C');
    if (trUrl) LocalFree(trUrl);

    // 4. rasdlg.dll (134th)
    RASPBDLGW pb{}; pb.dwSize = sizeof(pb);
    RASENTRYDLGW ent{}; ent.dwSize = sizeof(ent);
    RASDIALDLG dl{}; dl.dwSize = sizeof(dl);
    wchar_t entryNm[] = L"MicaNT-M105-Dial";
    bool rasOk = (RasPhonebookDlgW(nullptr, entryNm, &pb) && pb.dwError == 0u &&
                  RasEntryDlgW(nullptr, entryNm, &ent) && ent.dwError == 0u && wcscmp(ent.szEntry, entryNm) == 0 &&
                  RasDialDlgW(nullptr, entryNm, nullptr, &dl) && dl.dwError == 0u);

    if (capOk && shfOk && urlOk && rasOk) {
        std::printf("M105_UNMOD_OK cap=1 shf=1 url=1 ras=1\n");
        std::fflush(stdout);
        return 0x105;
    }
    std::printf("M105_UNMOD_FAIL cap=%d shf=%d url=%d ras=%d\n", capOk ? 1 : 0, shfOk ? 1 : 0, urlOk ? 1 : 0, rasOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
