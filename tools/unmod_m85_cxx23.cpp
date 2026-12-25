/**
 * @file unmod_m85_cxx23.cpp
 * @brief Unmodified Retail C++23 4-DLL Internet, MMCSS Audio, IME & GDI Image Blit Utility:
 *        wininet.dll (51st) + avrt.dll (52nd) + imm32.dll (53rd) + msimg32.dll (54th).
 *
 * ZERO MicaNT headers. Compiled with stock LLVM-MinGW C++23 linking ONLY retail Windows import libs
 * (-lwininet -lavrt -limm32 -lmsimg32). Executes live WinInet URL cracking/HTTP/cookies, MMCSS
 * Pro Audio thread scheduling, IMM32 UTF-16LE composition strings, and MSIMG32 AlphaBlend/
 * TransparentBlt/GradientFill on bare-metal MicaNT x86-64.
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <windows.h>
#include <wininet.h>
#include <avrt.h>
#include <imm.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwchar>

int main() {
    // 1. Sovereign wininet.dll (51st Known DLL)
    DWORD connFlags = 0;
    if (!InternetGetConnectedState(&connFlags, 0) || (connFlags & INTERNET_CONNECTION_LAN) == 0) {
        std::printf("[unmod85] FAIL InternetGetConnectedState\n");
        return 1;
    }
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t sch[16]{}, host[64]{}, path[64]{};
    uc.lpszScheme = sch; uc.dwSchemeLength = 16;
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
    if (!InternetCrackUrlW(L"http://localhost:8080/api/m85", 0, 0, &uc) ||
        uc.nScheme != INTERNET_SCHEME_HTTP || uc.nPort != 8080 ||
        std::wcscmp(host, L"localhost") != 0 || std::wcscmp(path, L"/api/m85") != 0) {
        std::printf("[unmod85] FAIL InternetCrackUrlW port=%u\n", static_cast<unsigned>(uc.nPort));
        return 2;
    }
    HINTERNET hInet = InternetOpenW(L"MicaNT-Retail85/1.0", INTERNET_OPEN_TYPE_DIRECT, nullptr, nullptr, 0);
    HINTERNET hConn = hInet ? InternetConnectW(hInet, host, uc.nPort, nullptr, nullptr, INTERNET_SERVICE_HTTP, 0, 0) : nullptr;
    HINTERNET hReq  = hConn ? HttpOpenRequestW(hConn, L"GET", path, nullptr, nullptr, nullptr, 0, 0) : nullptr;
    DWORD httpCode = 0, codeLen = sizeof(httpCode);
    char body[192]{};
    DWORD bodyRead = 0;
    bool httpOk = (hReq &&
                   HttpSendRequestW(hReq, nullptr, 0, nullptr, 0) &&
                   HttpQueryInfoW(hReq, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &httpCode, &codeLen, nullptr) &&
                   httpCode == 200 &&
                   InternetReadFile(hReq, body, sizeof(body) - 1, &bodyRead) &&
                   bodyRead > 10 && std::strstr(body, "MicaNT-10.0") != nullptr);
    if (hReq)  InternetCloseHandle(hReq);
    if (hConn) InternetCloseHandle(hConn);
    if (hInet) InternetCloseHandle(hInet);
    if (!httpOk) {
        std::printf("[unmod85] FAIL WinInet HTTP code=%lu read=%lu\n",
                    static_cast<unsigned long>(httpCode), static_cast<unsigned long>(bodyRead));
        return 3;
    }
    wchar_t cBuf[64]{};
    DWORD cSz = 64;
    if (!InternetSetCookieW(L"http://localhost/", L"token", L"m85valid") ||
        !InternetGetCookieW(L"http://localhost/", L"token", cBuf, &cSz) ||
        std::wcsstr(cBuf, L"m85valid") == nullptr) {
        std::printf("[unmod85] FAIL WinInet Cookie\n");
        return 4;
    }

    // 2. Sovereign avrt.dll (52nd Known DLL): MMCSS Pro Audio Task
    DWORD taskIdx = 0;
    HANDLE hAv = AvSetMmThreadCharacteristicsW(L"Pro Audio", &taskIdx);
    ULONG resp = 0;
    bool avOk = (hAv != nullptr && taskIdx != 0 &&
                 AvSetMmThreadPriority(hAv, AVRT_PRIORITY_HIGH) != 0 &&
                 AvQuerySystemResponsiveness(hAv, &resp) != 0 && resp == 10 &&
                 AvRevertMmThreadCharacteristics(hAv) != 0);
    if (!avOk) {
        std::printf("[unmod85] FAIL avrt.dll resp=%lu\n", static_cast<unsigned long>(resp));
        return 5;
    }

    // 3. Sovereign imm32.dll (53rd Known DLL): IME Context & UTF-16LE Composition
    HIMC himc = ImmCreateContext();
    DWORD conv = 0, sent = 0;
    wchar_t compOut[32]{};
    LONG compBytes = -1;
    bool immOk = (himc != nullptr &&
                  ImmSetOpenStatus(himc, TRUE) && ImmGetOpenStatus(himc) &&
                  ImmSetConversionStatus(himc, IME_CMODE_NATIVE, IME_SMODE_AUTOMATIC) &&
                  ImmGetConversionStatus(himc, &conv, &sent) &&
                  conv == IME_CMODE_NATIVE && sent == IME_SMODE_AUTOMATIC &&
                  ImmSetCompositionStringW(himc, SCS_SETSTR, const_cast<wchar_t*>(L"MicaNT"), 12, nullptr, 0) &&
                  (compBytes = ImmGetCompositionStringW(himc, GCS_COMPSTR, compOut, sizeof(compOut))) == 12 &&
                  std::memcmp(compOut, L"MicaNT", 12) == 0 &&
                  ImmDestroyContext(himc));
    if (!immOk) {
        std::printf("[unmod85] FAIL imm32.dll bytes=%ld\n", static_cast<long>(compBytes));
        return 6;
    }

    // 4. Sovereign msimg32.dll (54th Known DLL): AlphaBlend + TransparentBlt + GradientFill
    BLENDFUNCTION bf{ AC_SRC_OVER, 0, 192, AC_SRC_ALPHA };
    TRIVERTEX tv[2]{};
    tv[0].x = 0;  tv[0].y = 0;  tv[0].Red = 0x2000; tv[0].Green = 0x8000; tv[0].Blue = 0xFF00;
    tv[1].x = 64; tv[1].y = 32; tv[1].Red = 0x8000; tv[1].Green = 0xFF00; tv[1].Blue = 0x4000;
    GRADIENT_RECT gr{ 0, 1 };
    if (!AlphaBlend(nullptr, 0, 0, 32, 16, nullptr, 0, 0, 32, 16, bf) ||
        !TransparentBlt(nullptr, 0, 0, 16, 16, nullptr, 0, 0, 16, 16, 0x00FF00FFu) ||
        !GradientFill(nullptr, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H)) {
        std::printf("[unmod85] FAIL msimg32.dll\n");
        return 7;
    }

    std::printf("[unmod_m85_cxx23] ALL_OK http=%lu avrtResp=%lu immBytes=%ld blt=3\n",
                static_cast<unsigned long>(httpCode), static_cast<unsigned long>(resp), static_cast<long>(compBytes));
    return 0x85;
}
