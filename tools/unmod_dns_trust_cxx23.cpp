// ============================================================================
// Unmodified Retail C++23 Windows DNS Resolver & Authenticode Trust Utility
// (dnsapi.dll + wintrust.dll)
// Compiled with ZERO MicaNT headers, stock clang++ -std=c++23 -O2
// -static-libstdc++ -static-libgcc -Wl,-s -ldnsapi -lwintrust
// ============================================================================

#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>
#include <windns.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <iostream>
#include <string>
#include <vector>

static std::string toAscii(const wchar_t* ws) {
    std::string out;
    if (!ws) return out;
    while (*ws) {
        out.push_back((*ws < 128) ? static_cast<char>(*ws) : '?');
        ++ws;
    }
    return out;
}

int main() {
    bool ok = true;

    // 1. DNSAPI: Resolve A + SRV records, validate name, compare trailing dot, free list
    PDNS_RECORDW pRecA = nullptr;
    DWORD ipA = 0u;
    if (DnsQuery_W(L"micant.local", DNS_TYPE_A, DNS_QUERY_STANDARD, nullptr, &pRecA, nullptr) == ERROR_SUCCESS && pRecA) {
        ipA = pRecA->Data.A.IpAddress;
        DnsRecordListFree(pRecA, DnsFreeRecordList);
    } else {
        ok = false;
    }
    if (ipA != 0x0F02000Au) ok = false; // 10.0.2.15

    PDNS_RECORDW pRecSrv = nullptr;
    WORD srvPort = 0u;
    if (DnsQuery_W(L"_ldap._tcp.micant.local", DNS_TYPE_SRV, DNS_QUERY_STANDARD, nullptr, &pRecSrv, nullptr) == ERROR_SUCCESS && pRecSrv) {
        srvPort = pRecSrv->Data.SRV.wPort;
        DnsRecordListFree(pRecSrv, DnsFreeRecordList);
    } else {
        ok = false;
    }
    if (srvPort != 389u) ok = false;

    if (DnsValidateName_W(L"micant.local", DnsNameDomain) != ERROR_SUCCESS) ok = false;
    wchar_t cmp1[] = L"MICANT.LOCAL.";
    wchar_t cmp2[] = L"micant.local";
    if (!DnsNameCompare_W(cmp1, cmp2)) ok = false;

    // 2. WINTRUST: Live Authenticode WinVerifyTrust on signed ntoskrnl.exe & unsigned system.ini
    GUID actionId = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fiSigned{};
    fiSigned.cbStruct      = sizeof(fiSigned);
    fiSigned.pcwszFilePath = L"C:\\Windows\\System32\\ntoskrnl.exe";

    WINTRUST_DATA wtd{};
    wtd.cbStruct            = sizeof(wtd);
    wtd.dwUIChoice          = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice       = WTD_CHOICE_FILE;
    wtd.pFile               = &fiSigned;
    wtd.dwStateAction       = WTD_STATEACTION_VERIFY;

    LONG trustSigned = WinVerifyTrust(nullptr, &actionId, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &actionId, &wtd);
    if (trustSigned != ERROR_SUCCESS) ok = false;

    WINTRUST_FILE_INFO fiUnsigned{};
    fiUnsigned.cbStruct      = sizeof(fiUnsigned);
    fiUnsigned.pcwszFilePath = L"C:\\MicaNT\\system.ini";
    WINTRUST_DATA wtdU{};
    wtdU.cbStruct            = sizeof(wtdU);
    wtdU.dwUIChoice          = WTD_UI_NONE;
    wtdU.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtdU.dwUnionChoice       = WTD_CHOICE_FILE;
    wtdU.pFile               = &fiUnsigned;
    wtdU.dwStateAction       = WTD_STATEACTION_IGNORE;
    LONG trustUnsigned = WinVerifyTrust(nullptr, &actionId, &wtdU);
    if (static_cast<DWORD>(trustUnsigned) != static_cast<DWORD>(TRUST_E_NOSIGNATURE)) ok = false;

    // 3. WINTRUST: CryptCATAdminAcquireContext + CalcHashFromFileHandle + EnumCatalogFromHash
    HCATADMIN hCatAdmin = nullptr;
    std::string catPath;
    DWORD hashLen = 0u;
    if (CryptCATAdminAcquireContext(&hCatAdmin, nullptr, 0u) && hCatAdmin) {
        HANDLE hFile = CreateFileW(L"C:\\Windows\\System32\\ntoskrnl.exe", GENERIC_READ,
                                   FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0u, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, nullptr, 0u);
            if (hashLen == 32u) {
                std::vector<BYTE> digest(hashLen, 0);
                if (CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, digest.data(), 0u)) {
                    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, digest.data(), hashLen, 0u, nullptr);
                    if (hCatInfo) {
                        CATALOG_INFO ci{};
                        ci.cbStruct = sizeof(ci);
                        if (CryptCATCatalogInfoFromContext(hCatInfo, &ci, 0u)) {
                            catPath = toAscii(ci.wszCatalogFile);
                        }
                        CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0u);
                    }
                }
            }
            CloseHandle(hFile);
        }
        if (!CryptCATAdminReleaseContext(hCatAdmin, 0u)) ok = false;
    } else {
        ok = false;
    }
    if (hashLen != 32u || catPath.find("micant_core.cat") == std::string::npos) ok = false;

    std::cout << "M77_UNMOD_CXX23: ip=" << (ipA & 0xFFu) << "." << ((ipA >> 8) & 0xFFu) << "."
              << ((ipA >> 16) & 0xFFu) << "." << ((ipA >> 24) & 0xFFu)
              << " srv=" << srvPort
              << " trust=" << trustSigned
              << " hash=" << hashLen
              << " cat=micant_core.cat\n";
    return ok ? 0x77 : 1;
}
