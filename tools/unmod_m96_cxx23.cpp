// Unmodified retail C++23 4-DLL utility exercising stock Windows SDK headers:
//   <usp10.h> (usp10.dll 95th), <vfw.h> (msvfw32.dll 96th),
//   <ntdsapi.h> (ntdsapi.dll 97th), <lzexpand.h> (lz32.dll 98th)
// ZERO MicaNT headers. Linked strictly against stock llvm-mingw import libs.

#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <windows.h>
#include <usp10.h>
#include <vfw.h>
#include <ntdsapi.h>
#include <lzexpand.h>

int main() {
    // 1. usp10.dll (95th): ScriptItemize + ScriptShape + ScriptPlace + ScriptFreeCache
    bool uspOk = false;
    const wchar_t* text = L"MicaNT96";
    SCRIPT_ITEM items[8]{};
    int nItems = 0;
    SCRIPT_CACHE sc = nullptr;
    if (SUCCEEDED(ScriptItemize(text, 8, 8, nullptr, nullptr, items, &nItems)) && nItems == 1) {
        WORD glyphs[16]{}, logClust[16]{};
        SCRIPT_VISATTR sva[16]{};
        int nGlyphs = 0;
        int adv[16]{};
        GOFFSET goff[16]{};
        ABC abc{};
        if (SUCCEEDED(ScriptShape(nullptr, &sc, text, 8, 16, &items[0].a, glyphs, logClust, sva, &nGlyphs)) &&
            SUCCEEDED(ScriptPlace(nullptr, &sc, glyphs, nGlyphs, sva, &items[0].a, adv, goff, &abc))) {
            uspOk = (nGlyphs == 8 && glyphs[0] == L'M' && abc.abcB == 64u);
        }
        ScriptFreeCache(&sc);
    }

    // 2. msvfw32.dll (96th): VideoForWindowsVersion + DrawDibOpen/Begin/End/Close + ICInfo + ICOpen/ICClose
    bool vfwOk = false;
    DWORD vfwVer = VideoForWindowsVersion();
    HDRAWDIB hdd = DrawDibOpen();
    ICINFO ici{};
    HIC hic = ICOpen(ICTYPE_VIDEO, 0x4143494Du, ICMODE_DECOMPRESS);
    if (hdd && hic) {
        BOOL b1 = DrawDibBegin(hdd, nullptr, 640, 480, nullptr, 640, 480, 0);
        BOOL b2 = DrawDibEnd(hdd);
        BOOL b3 = ICInfo(ICTYPE_VIDEO, 0x4143494Du, &ici);
        BOOL b4 = DrawDibClose(hdd);
        LRESULT r5 = ICClose(hic);
        vfwOk = (vfwVer >= 0x00010A00u && b1 && b2 && b3 && b4 && r5 == ICERR_OK &&
                 ici.dwSize == sizeof(ICINFO) && std::wcscmp(ici.szName, L"MicaVFW") == 0);
    } else {
        if (hdd) DrawDibClose(hdd);
        if (hic) ICClose(hic);
    }

    // 3. ntdsapi.dll (97th): DsBindW + DsCrackNamesW + DsFreeNameResultW + DsMakeSpnW + DsUnBindW
    bool ntdsOk = false;
    HANDLE hDs = nullptr;
    if (DsBindW(L"dc1.micant.local", L"micant.local", &hDs) == ERROR_SUCCESS && hDs) {
        LPCWSTR names[1] = { L"MICANT\\Daniel" };
        PDS_NAME_RESULTW res = nullptr;
        wchar_t spn[128]{};
        DWORD spnLen = 128;
        DWORD st1 = DsCrackNamesW(hDs, DS_NAME_NO_FLAGS, DS_NT4_ACCOUNT_NAME, DS_FQDN_1779_NAME, 1, names, &res);
        DWORD st2 = DsMakeSpnW(L"HTTP", L"dc1.micant.local", nullptr, 8443, nullptr, &spnLen, spn);
        if (st1 == ERROR_SUCCESS && res && res->cItems == 1 && st2 == ERROR_SUCCESS) {
            ntdsOk = (res->rItems[0].status == DS_NAME_NO_ERROR &&
                      res->rItems[0].pName && std::wcsstr(res->rItems[0].pName, L"CN=Daniel") != nullptr &&
                      std::wcscmp(spn, L"HTTP/dc1.micant.local:8443") == 0);
        }
        if (res) DsFreeNameResultW(res);
        DsUnBindW(&hDs);
    }

    // 4. lz32.dll (98th): GetExpandedNameW + LZOpenFileW + LZRead + LZSeek + LZRead + LZClose
    bool lzOk = false;
    wchar_t srcPath[] = L"C:\\Windows\\System32\\mica96.dl_";
    wchar_t expPath[128]{};
    OFSTRUCT ofs{};
    INT hf = LZOpenFileW(srcPath, &ofs, OF_READ);
    if (hf > 0) {
        char b1[16]{}, b2[16]{};
        INT r1 = LZRead(hf, b1, 11);
        LONG p1 = LZSeek(hf, 16, 0);
        INT r2 = LZRead(hf, b2, 6);
        LZClose(hf);
        INT ge = GetExpandedNameW(srcPath, expPath);
        lzOk = (ge == 1 && std::wcsstr(expPath, L"mica96.dll") != nullptr &&
                r1 == 11 && std::memcmp(b1, "MicaNT-M96-", 11) == 0 &&
                p1 == 16 && r2 == 6 && std::memcmp(b2, "400WDK", 6) == 0);
    }

    std::printf("[unmod_m96_cxx23] usp=%d vfw=%d ntds=%d lz=%d\n",
                uspOk ? 1 : 0, vfwOk ? 1 : 0, ntdsOk ? 1 : 0, lzOk ? 1 : 0);
    std::fflush(stdout);
    return (uspOk && vfwOk && ntdsOk && lzOk) ? 0x96 : 1;
}
