// ============================================================================
// Unmodified Retail C++23 Windows Admin Binary (netapi32.dll + wtsapi32.dll)
// Compiled with ZERO MicaNT headers, stock clang++ -std=c++23 -O2
// -static-libstdc++ -static-libgcc -Wl,-s -lnetapi32 -lwtsapi32
// ============================================================================

#include <windows.h>
#include <lm.h>
#include <wtsapi32.h>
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

    // 1. Terminal Services: Active Console Session, PID->Session, Enumerate Sessions & Processes, Query Session Info
    DWORD activeSess = WTSGetActiveConsoleSessionId();
    DWORD mySess = 999u;
    BOOL pidSessOk = ProcessIdToSessionId(GetCurrentProcessId(), &mySess);
    if (activeSess != 1u || !pidSessOk || mySess > 1u) ok = false;

    PWTS_SESSION_INFOW pSess = nullptr;
    DWORD sessCnt = 0u;
    bool sawConsole = false;
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0u, 1u, &pSess, &sessCnt) && pSess) {
        for (DWORD i = 0u; i < sessCnt; ++i) {
            if (pSess[i].SessionId == 1u && pSess[i].State == WTSActive &&
                toAscii(pSess[i].pWinStationName) == "Console") {
                sawConsole = true;
            }
        }
        WTSFreeMemory(pSess);
    }
    if (!sawConsole || sessCnt < 3u) ok = false;

    PWTS_PROCESS_INFOW pProcs = nullptr;
    DWORD procCnt = 0u;
    bool sawSelf = false;
    DWORD selfPid = GetCurrentProcessId();
    if (WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0u, 1u, &pProcs, &procCnt) && pProcs) {
        for (DWORD i = 0u; i < procCnt; ++i) {
            if (pProcs[i].ProcessId == selfPid && pProcs[i].SessionId == 1u && pProcs[i].pUserSid != nullptr) {
                sawSelf = true;
            }
        }
        WTSFreeMemory(pProcs);
    }
    if (!sawSelf || procCnt < 2u) ok = false;

    LPWSTR userBuf = nullptr;
    DWORD userBytes = 0u;
    std::string wtsUser;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSUserName, &userBuf, &userBytes) && userBuf) {
        wtsUser = toAscii(userBuf);
        WTSFreeMemory(userBuf);
    }
    if (wtsUser != "Daniel") ok = false;

    // 2. LAN Manager: NetServerGetInfo, NetWkstaGetInfo, NetUserEnum, NetLocalGroupEnum, NetShareEnum, NetGetJoinInformation
    SERVER_INFO_101* pSrv = nullptr;
    std::string srvName;
    if (NetServerGetInfo(nullptr, 101u, reinterpret_cast<LPBYTE*>(&pSrv)) == NERR_Success && pSrv) {
        srvName = toAscii(pSrv->sv101_name);
        if (pSrv->sv101_platform_id != PLATFORM_ID_NT || pSrv->sv101_version_major != 10u) ok = false;
        NetApiBufferFree(pSrv);
    } else {
        ok = false;
    }

    WKSTA_INFO_100* pWksta = nullptr;
    std::string lanGrp;
    if (NetWkstaGetInfo(nullptr, 100u, reinterpret_cast<LPBYTE*>(&pWksta)) == NERR_Success && pWksta) {
        lanGrp = toAscii(pWksta->wki100_langroup);
        NetApiBufferFree(pWksta);
    } else {
        ok = false;
    }

    USER_INFO_1* pUsers = nullptr;
    DWORD uRead = 0u, uTot = 0u;
    bool sawDanielUser = false;
    if (NetUserEnum(nullptr, 1u, 0u, reinterpret_cast<LPBYTE*>(&pUsers), MAX_PREFERRED_LENGTH, &uRead, &uTot, nullptr) == NERR_Success && pUsers) {
        for (DWORD i = 0u; i < uRead; ++i) {
            if (toAscii(pUsers[i].usri1_name) == "Daniel" && pUsers[i].usri1_priv == USER_PRIV_ADMIN) {
                sawDanielUser = true;
            }
        }
        NetApiBufferFree(pUsers);
    }
    if (!sawDanielUser || uRead < 3u) ok = false;

    LOCALGROUP_INFO_1* pGrps = nullptr;
    DWORD gRead = 0u, gTot = 0u;
    bool sawAdmins = false;
    if (NetLocalGroupEnum(nullptr, 1u, reinterpret_cast<LPBYTE*>(&pGrps), MAX_PREFERRED_LENGTH, &gRead, &gTot, nullptr) == NERR_Success && pGrps) {
        for (DWORD i = 0u; i < gRead; ++i) {
            if (toAscii(pGrps[i].lgrpi1_name) == "Administrators") sawAdmins = true;
        }
        NetApiBufferFree(pGrps);
    }
    if (!sawAdmins || gRead < 4u) ok = false;

    SHARE_INFO_2* pShares = nullptr;
    DWORD shRead = 0u, shTot = 0u;
    bool sawAdminShare = false;
    if (NetShareEnum(nullptr, 2u, reinterpret_cast<LPBYTE*>(&pShares), MAX_PREFERRED_LENGTH, &shRead, &shTot, nullptr) == NERR_Success && pShares) {
        for (DWORD i = 0u; i < shRead; ++i) {
            if (toAscii(pShares[i].shi2_netname) == "ADMIN$" && toAscii(pShares[i].shi2_path) == "C:\\Windows") {
                sawAdminShare = true;
            }
        }
        NetApiBufferFree(pShares);
    }
    if (!sawAdminShare || shRead < 4u) ok = false;

    LPWSTR joinName = nullptr;
    NETSETUP_JOIN_STATUS joinStatus = NetSetupUnknownStatus;
    if (NetGetJoinInformation(nullptr, &joinName, &joinStatus) == NERR_Success && joinName) {
        if (toAscii(joinName) != "WORKGROUP" || joinStatus != NetSetupWorkgroupName) ok = false;
        NetApiBufferFree(joinName);
    } else {
        ok = false;
    }

    std::cout << "[UNMOD_NET_WTS_CXX23] " << (ok ? "PASS" : "FAIL")
              << " srv=" << srvName << " grp=" << lanGrp << " user=" << wtsUser
              << " sess=" << sessCnt << " procs=" << procCnt
              << " lmU/G/S=" << uRead << "/" << gRead << "/" << shRead << "\n";
    std::cout.flush();
    return ok ? 0x75 : 1;
}
