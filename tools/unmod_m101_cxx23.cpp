// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Utility (Milestone 101)
// Compiled with stock LLVM-MinGW C++23 (-ltbs -lwscapi -ldavclnt -lcscapi),
// ZERO MicaNT headers! Exercises 118 Sovereign Known System32 DLLs:
//   115th: tbs.dll, 116th: wscapi.dll, 117th: davclnt.dll, 118th: cscapi.dll
// ============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000000
#endif
#include <windows.h>
#include <tbs.h>
#include <wscapi.h>
#include <davclnt.h>
#include <cscapi.h>
#include <cstdio>

namespace {
DWORD CALLBACK DummyWscCb(PVOID) { return 0; }
DWORD DummyDavAuthCb(LPWSTR, LPWSTR, DWORD, DWORD, PDAV_CALLBACK_CRED, AUTHNEXTSTEP*, PFNDAVAUTHCALLBACK_FREECRED*) { return 0; }
} // namespace

int main() {
    // 1. tbs.dll (115th): TPM 2.0 DeviceInfo + Context Create + Submit Command + TCG Log + Close
    TPM_DEVICE_INFO di{};
    if (Tbsi_GetDeviceInfo(sizeof(di), &di) != TBS_SUCCESS || di.tpmVersion != TPM_VERSION_20) return 1;
    TBS_CONTEXT_PARAMS2 cp{};
    cp.version = TBS_CONTEXT_VERSION_TWO;
    cp.includeTpm20 = 1;
    TBS_HCONTEXT hTbs = nullptr;
    if (Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&cp), &hTbs) != TBS_SUCCESS || !hTbs) return 2;
    BYTE tpmCmd[10] = { 0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x44 };
    BYTE tpmRes[32]{};
    UINT32 resLen = sizeof(tpmRes);
    if (Tbsip_Submit_Command(hTbs, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, tpmCmd, sizeof(tpmCmd), tpmRes, &resLen) != TBS_SUCCESS ||
        resLen != 10u || tpmRes[0] != 0x80u || tpmRes[1] != 0x01u) {
        Tbsip_Context_Close(hTbs);
        return 3;
    }
    BYTE logBuf[32]{};
    UINT32 logLen = sizeof(logBuf);
    if (Tbsi_Get_TCG_Log(hTbs, logBuf, &logLen) != TBS_SUCCESS || logLen < 16u) { Tbsip_Context_Close(hTbs); return 4; }
    if (Tbsip_Context_Close(hTbs) != TBS_SUCCESS) return 5;

    // 2. wscapi.dll (116th): WscGetSecurityProviderHealth + WscRegisterForChanges + WscUnRegisterChanges
    WSC_SECURITY_PROVIDER_HEALTH health = WSC_SECURITY_PROVIDER_HEALTH_POOR;
    if (WscGetSecurityProviderHealth(WSC_SECURITY_PROVIDER_ANTIVIRUS | WSC_SECURITY_PROVIDER_FIREWALL, &health) != S_OK ||
        health != WSC_SECURITY_PROVIDER_HEALTH_GOOD) return 6;
    HANDLE hWsc = nullptr;
    if (WscRegisterForChanges(nullptr, &hWsc, &DummyWscCb, nullptr) != S_OK || !hWsc) return 7;
    if (WscUnRegisterChanges(hWsc) != S_OK) return 8;
    if (WscQueryAntiMalwareUri() != S_OK) return 9;

    // 3. davclnt.dll (117th): DavRegisterAuthCallback + DavInvalidateCache + DavGetTheLockOwnerOfTheFile + Unregister
    OPAQUE_HANDLE hDav = DavRegisterAuthCallback(&DummyDavAuthCb, 1u);
    if (hDav == 0u) return 10;
    WCHAR url[] = L"https://dav.micant.local/share";
    if (DavInvalidateCache(url) != ERROR_SUCCESS) { DavUnregisterAuthCallback(hDav); return 11; }
    WCHAR owner[64]{};
    ULONG ownerBytes = sizeof(owner);
    if (DavGetTheLockOwnerOfTheFile(L"\\\\dav.micant.local\\share\\doc.txt", owner, &ownerBytes) != ERROR_SUCCESS || owner[0] != L'M') {
        DavUnregisterAuthCallback(hDav);
        return 12;
    }
    DavUnregisterAuthCallback(hDav);

    // 4. cscapi.dll (118th): OfflineFilesEnable + OfflineFilesQueryStatus
    WINBOOL reboot = TRUE, active = FALSE, enabled = FALSE;
    if (OfflineFilesEnable(TRUE, &reboot) != ERROR_SUCCESS || reboot != FALSE) return 13;
    if (OfflineFilesQueryStatus(&active, &enabled) != ERROR_SUCCESS || !active || !enabled) return 14;

    std::printf("M101_UNMOD_OK tpm=%u log=%u csc=%d\n", di.tpmVersion, logLen, enabled);
    return 0x101;
}
