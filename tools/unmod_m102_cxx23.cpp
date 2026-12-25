// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Utility (Milestone 102 — LANDMARK 122 DLLs!)
// Compiled with stock LLVM-MinGW C++23 (-lnewdev -lloadperf -lodbccp32 -lprntvpt),
// ZERO MicaNT headers! Exercises 122 Sovereign Known System32 DLLs:
//   119th: newdev.dll, #120 LANDMARK: loadperf.dll, 121st: odbccp32.dll, 122nd: prntvpt.dll
// ============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <newdev.h>
#include <loadperf.h>
#include <odbcinst.h>
#include <prntvpt.h>
#include <cstdio>

int main() {
    // 1. newdev.dll (119th): UpdateDriverForPlugAndPlayDevicesW
    BOOL reboot = TRUE;
    if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, L"PCI\\VEN_10DE&DEV_2684", L"C:\\Windows\\INF\\mica.inf", INSTALLFLAG_NONINTERACTIVE, &reboot) || reboot != FALSE) {
        return 1;
    }

    // 2. loadperf.dll (#120 LANDMARK!): LoadPerfCounterTextStringsW + UnloadPerfCounterTextStringsW + BackupPerfRegistryToFileW
    WCHAR cmdLine[] = L"lodctr C:\\Windows\\System32\\mica.ini";
    if (LoadPerfCounterTextStringsW(cmdLine, TRUE) != ERROR_SUCCESS) return 2;
    if (BackupPerfRegistryToFileW(L"C:\\perf.bak", L"M102") != ERROR_SUCCESS) return 3;
    if (UnloadPerfCounterTextStringsW(cmdLine, TRUE) != ERROR_SUCCESS) return 4;

    // 3. odbccp32.dll (121st): SQLValidDSNW (valid + invalid char check) + SQLGetInstalledDriversW + SQLConfigDataSourceW
    if (!SQLValidDSNW(L"MicaNT_DSN_102")) return 5;
    if (SQLValidDSNW(L"Bad[DSN]")) return 6;
    WCHAR drvs[128]{};
    WORD outChars = 0u;
    if (!SQLGetInstalledDriversW(drvs, 128u, &outChars) || outChars == 0u || drvs[0] != L'M') return 7;
    if (!SQLConfigDataSourceW(nullptr, ODBC_ADD_DSN, L"MicaNT ODBC Driver", L"DSN=MicaNT_DSN_102\0")) return 8;

    // 4. prntvpt.dll (122nd): PTQuerySchemaVersionSupport + PTOpenProviderEx + PTGetPrintCapabilities + PTCloseProvider
    DWORD maxVer = 0u, usedVer = 0u;
    if (PTQuerySchemaVersionSupport(L"MicaXPS", &maxVer) != S_OK || maxVer != 1u) return 9;
    HPTPROVIDER hPt = nullptr;
    if (PTOpenProviderEx(L"MicaXPS", 1u, 1u, &hPt, &usedVer) != S_OK || !hPt || usedVer != 1u) return 10;
    if (PTGetPrintCapabilities(hPt, nullptr, nullptr, nullptr) != S_OK) { PTCloseProvider(hPt); return 11; }
    if (PTCloseProvider(hPt) != S_OK) return 12;

    std::printf("M102_UNMOD_OK drvCh=%u ptVer=%u\n", static_cast<unsigned>(outChars), static_cast<unsigned>(usedVer));
    return 0x102;
}
