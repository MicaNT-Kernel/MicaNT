// ============================================================================
// MicaNT: Unmodified Retail C++23 4-DLL Utility (Milestone 97)
// Compiled with stock LLVM-MinGW C++23 (-lrstrtmgr -lslc -lsfc -lsensapi),
// ZERO MicaNT headers! Exercises LANDMARK 102 Sovereign Known System32 DLLs:
//   99th: rstrtmgr.dll, 100th LANDMARK: slc.dll, 101st: sfc.dll, 102nd: sensapi.dll
// ============================================================================

#include <windows.h>
#include <restartmanager.h>
#include <slpublic.h>
#include <sfc.h>
#include <sensapi.h>
#include <cstdio>
#include <cwchar>

namespace {
UINT g_rmPercent = 0u;
void RmStatusCb(UINT pct) { g_rmPercent = pct; }
} // namespace

int main() {
    // 1. rstrtmgr.dll (99th): Start -> Register -> GetList -> Shutdown -> Restart -> End
    DWORD rmHandle = 0u;
    WCHAR rmKey[CCH_RM_SESSION_KEY + 1]{};
    if (RmStartSession(&rmHandle, 0u, rmKey) != ERROR_SUCCESS || rmHandle == 0u || wcslen(rmKey) != 32u) {
        return 1;
    }
    LPCWSTR files[1] = { L"C:\\Windows\\System32\\slc.dll" };
    if (RmRegisterResources(rmHandle, 1u, files, 0u, nullptr, 0u, nullptr) != ERROR_SUCCESS) {
        RmEndSession(rmHandle);
        return 2;
    }
    UINT needed = 0u, count = 1u;
    RM_PROCESS_INFO procs[1]{};
    DWORD rebootReasons = 0xFFFFFFFFu;
    if (RmGetList(rmHandle, &needed, &count, procs, &rebootReasons) != ERROR_SUCCESS ||
        needed != 1u || count != 1u || rebootReasons != RmRebootReasonNone) {
        RmEndSession(rmHandle);
        return 3;
    }
    if (RmShutdown(rmHandle, 0u, &RmStatusCb) != ERROR_SUCCESS || g_rmPercent != 100u) {
        RmEndSession(rmHandle);
        return 4;
    }
    g_rmPercent = 0u;
    if (RmRestart(rmHandle, 0u, &RmStatusCb) != ERROR_SUCCESS || g_rmPercent != 100u) {
        RmEndSession(rmHandle);
        return 5;
    }
    if (RmEndSession(rmHandle) != ERROR_SUCCESS) return 6;

    // 2. slc.dll (100th LANDMARK!): SLGetWindowsInformationDWORD + SLSet/GetGenuineInformation
    DWORD dllCount = 0u;
    if (SLGetWindowsInformationDWORD(L"Kernel-MicaNT-KnownDllCount", &dllCount) != S_OK || dllCount != 102u) {
        return 10;
    }
    DWORD customVal = 0x00970102u;
    GUID appId{ 0x55C92734u, 0xD682u, 0x4D71u, { 0x98u, 0x3Eu, 0xD6u, 0xECu, 0x3Fu, 0x16u, 0x05u, 0x9Fu } };
    if (SLSetGenuineInformation(&appId, L"MicaNT-Unmod-Tag", SL_DATA_DWORD, sizeof(customVal),
                                reinterpret_cast<const BYTE*>(&customVal)) != S_OK) {
        return 11;
    }
    SLDATATYPE dt = SL_DATA_NONE;
    UINT cb = 0u;
    BYTE* pb = nullptr;
    if (SLGetGenuineInformation(&appId, L"MicaNT-Unmod-Tag", &dt, &cb, &pb) != S_OK ||
        dt != SL_DATA_DWORD || cb != 4u || !pb) {
        return 12;
    }
    DWORD readBack = *reinterpret_cast<const DWORD*>(pb);
    LocalFree(pb);
    if (readBack != customVal) return 13;

    // 3. sfc.dll (101st): SfcIsFileProtected + SfcGetNextProtectedFile + SfpVerifyFile
    if (!SfcIsFileProtected(nullptr, L"C:\\Windows\\System32\\slc.dll")) return 20;
    if (SfcIsFileProtected(nullptr, L"C:\\Temp\\not_a_system_file.tmp")) return 21;
    PROTECTED_FILE_DATA pfd{};
    UINT enumCnt = 0u;
    while (SfcGetNextProtectedFile(nullptr, &pfd)) {
        ++enumCnt;
        if (enumCnt > 32u) return 22;
    }
    if (enumCnt != 6u) return 23;
    char errBuf[64]{};
    if (!SfpVerifyFile("C:\\Windows\\System32\\ntoskrnl.exe", errBuf, sizeof(errBuf))) return 24;

    // 4. sensapi.dll (102nd): IsNetworkAlive + IsDestinationReachableW/A
    DWORD netFlags = 0u;
    if (!IsNetworkAlive(&netFlags) || (netFlags & NETWORK_ALIVE_LAN) == 0u) return 30;
    QOCINFO qoc{};
    qoc.dwSize = sizeof(QOCINFO);
    if (!IsDestinationReachableW(L"micant.local", &qoc) || qoc.dwInSpeed < 1000000000u) return 31;
    QOCINFO qocA{};
    qocA.dwSize = sizeof(QOCINFO);
    if (!IsDestinationReachableA("127.0.0.1", &qocA) || qocA.dwOutSpeed < 1000000000u) return 32;

    std::printf("UNMOD_M97_OK dlls=%lu sfc=%u lan=0x%lx",
                static_cast<unsigned long>(dllCount), enumCnt, static_cast<unsigned long>(netFlags));
    std::fflush(stdout);
    return 0x97;
}
