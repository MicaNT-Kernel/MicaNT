// ============================================================================
// unmod_m89_cxx23.cpp — Unmodified Retail C++23 4-DLL Utility (Milestone 89)
// ZERO MicaNT headers! Pure standard Win32 SDK + ISO C++23:
//   <http.h>     (httpapi.dll 67th)
//   <urlmon.h>   (urlmon.dll 68th)
//   <wincred.h>  (credui.dll 69th)
//   <winscard.h> (winscard.dll 70th — Landmark 70 Known DLLs!)
// Compiled with standard llvm-mingw clang++ -std=c++23 -O2
// -lhttpapi -lurlmon -lcredui -lwinscard -lole32
// Exits with 0x89 on full verification!
// ============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <windows.h>
#include <http.h>
#include <urlmon.h>
#include <wincred.h>
#include <winscard.h>

#include <cstdio>
#include <cstring>
#include <cwchar>

int main() {
    // 1. httpapi.dll (67th Known DLL): HTTP.SYS v2.0 Session + URL Group + URL Registration
    HTTPAPI_VERSION hv = HTTPAPI_VERSION_2;
    if (HttpInitialize(hv, HTTP_INITIALIZE_SERVER, nullptr) != NO_ERROR) return 1;
    HTTP_SERVER_SESSION_ID sid = 0;
    if (HttpCreateServerSession(hv, &sid, 0) != NO_ERROR || sid == 0) return 2;
    HTTP_URL_GROUP_ID ugid = 0;
    if (HttpCreateUrlGroup(sid, &ugid, 0) != NO_ERROR || ugid == 0) return 3;
    if (HttpAddUrlToUrlGroup(ugid, L"http://localhost:8089/m89/", 0, 0) != NO_ERROR) return 4;
    if (HttpRemoveUrlFromUrlGroup(ugid, L"http://localhost:8089/m89/", 0) != NO_ERROR) return 5;
    if (HttpCloseUrlGroup(ugid) != NO_ERROR) return 6;
    if (HttpCloseServerSession(sid) != NO_ERROR) return 7;
    if (HttpTerminate(HTTP_INITIALIZE_SERVER, nullptr) != NO_ERROR) return 8;

    // 2. urlmon.dll (68th Known DLL): IsValidURL + FindMimeFromData + CoTaskMemFree
    if (IsValidURL(nullptr, L"https://micant.local/v89/status.json", 0) != S_OK) return 9;
    if (IsValidURL(nullptr, L"not_a_valid_url", 0) == S_OK) return 10;
    LPWSTR mime = nullptr;
    if (FindMimeFromData(nullptr, L"status.json", nullptr, 0, nullptr, 0, &mime, 0) != S_OK || !mime) return 11;
    bool mimeOk = (std::wcscmp(mime, L"application/json") == 0);
    CoTaskMemFree(mime);
    if (!mimeOk) return 12;

    // 3. credui.dll (69th Known DLL): CredUIParseUserNameW + CredPack/UnPackAuthenticationBufferW
    WCHAR uBuf[64]{}, dBuf[64]{};
    if (CredUIParseUserNameW(L"MICANT\\daniel", uBuf, 64, dBuf, 64) != NO_ERROR) return 13;
    if (std::wcscmp(uBuf, L"daniel") != 0 || std::wcscmp(dBuf, L"MICANT") != 0) return 14;
    BYTE pack[256]{};
    DWORD packSz = sizeof(pack);
    WCHAR inUser[] = L"MICANT\\daniel";
    WCHAR inPass[] = L"Sovereign89!";
    if (!CredPackAuthenticationBufferW(0, inUser, inPass, pack, &packSz)) return 15;
    WCHAR u2[64]{}, d2[64]{}, p2[64]{};
    DWORD u2c = 64, d2c = 64, p2c = 64;
    if (!CredUnPackAuthenticationBufferW(0, pack, packSz, u2, &u2c, d2, &d2c, p2, &p2c)) return 16;
    if (std::wcscmp(u2, L"daniel") != 0 || std::wcscmp(d2, L"MICANT") != 0 || std::wcscmp(p2, L"Sovereign89!") != 0) return 17;

    // 4. winscard.dll (70th Known DLL — Landmark 70!): EstablishContext + ListReaders + Connect + Transmit APDU + Cleanup
    SCARDCONTEXT hCtx = 0;
    if (SCardEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, &hCtx) != SCARD_S_SUCCESS || hCtx == 0) return 18;
    WCHAR readers[256]{};
    DWORD rLen = 256;
    if (SCardListReadersW(hCtx, nullptr, readers, &rLen) != SCARD_S_SUCCESS || rLen < 5) return 19;
    SCARDHANDLE hCard = 0;
    DWORD activeProto = 0;
    if (SCardConnectW(hCtx, readers, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &hCard, &activeProto) != SCARD_S_SUCCESS || hCard == 0) return 20;
    BYTE getChal[5] = { 0x00, 0x84, 0x00, 0x00, 0x08 };
    BYTE resp[32]{};
    DWORD respLen = sizeof(resp);
    SCARD_IO_REQUEST pci{ activeProto, sizeof(SCARD_IO_REQUEST) };
    if (SCardTransmit(hCard, &pci, getChal, sizeof(getChal), nullptr, resp, &respLen) != SCARD_S_SUCCESS ||
        respLen != 10 || resp[8] != 0x90 || resp[9] != 0x00) return 21;
    if (SCardDisconnect(hCard, SCARD_LEAVE_CARD) != SCARD_S_SUCCESS) return 22;
    if (SCardReleaseContext(hCtx) != SCARD_S_SUCCESS) return 23;

    std::printf("[unmod_m89_cxx23] OK: httpapi+urlmon(json)+credui(pack=%lu)+winscard(SW=%02X%02X)\n",
                static_cast<unsigned long>(packSz), resp[8], resp[9]);
    return 0x89;
}
