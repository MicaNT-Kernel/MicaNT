// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m111_cxx23.cpp)
// 158 Sovereign Known System32 DLLs & LANDMARK 520 WDK!
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <winsock2.h>, <windows.h>, <p2p.h>, <mprapi.h>, <dpapi.h>, <dhcpv6csdk.h>
// Links standard MinGW-w64 -lp2pgraph -lmprapi -ldpapi -ldhcpcsvc6!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <p2p.h>
#include <mprapi.h>
#include <dpapi.h>
#include <dhcpv6csdk.h>
#include <cstdio>
#include <cstring>

int main() {
    // 1. p2pgraph.dll (155th)
    PEER_VERSION_DATA pv{};
    HRESULT g1 = PeerGraphStartup(PEER_GRAPH_VERSION, &pv);
    HGRAPH hGraph = nullptr;
    HRESULT g2 = PeerGraphCreate(nullptr, nullptr, nullptr, &hGraph);
    DWORD gSt = 0u;
    HRESULT g3 = hGraph ? PeerGraphGetStatus(hGraph, &gSt) : E_FAIL;
    HRESULT g4 = hGraph ? PeerGraphClose(hGraph) : E_FAIL;
    HRESULT g5 = PeerGraphShutdown();
    bool p2pgOk = (g1 == S_OK && pv.wHighestVersion >= 1u && g2 == S_OK && hGraph &&
                   g3 == S_OK && (gSt & 3u) == 3u && g4 == S_OK && g5 == S_OK);

    // 2. mprapi.dll (156th)
    MPR_SERVER_HANDLE hAdm = nullptr;
    HANDLE hCfg = nullptr;
    DWORD m1 = MprAdminServerConnect(nullptr, &hAdm);
    BOOL mRun = MprAdminIsServiceRunning(nullptr);
    LPBYTE pInfo = nullptr;
    DWORD m2 = hAdm ? MprAdminServerGetInfo(hAdm, 0u, &pInfo) : 1u;
    if (pInfo) MprAdminBufferFree(pInfo);
    if (hAdm) MprAdminServerDisconnect(hAdm);
    DWORD m3 = MprConfigServerConnect(nullptr, &hCfg);
    if (hCfg) MprConfigServerDisconnect(hCfg);
    bool mprOk = (m1 == NO_ERROR && hAdm != nullptr && mRun == TRUE &&
                  m2 == NO_ERROR && pInfo != nullptr && m3 == NO_ERROR && hCfg != nullptr);

    // 3. dpapi.dll (157th) — Real reversible 16-byte block CryptProtectMemory/UnprotectMemory
    BYTE sec[16] = { 'M','i','c','a','N','T','_','D','P','A','P','I','1','1','1','!' };
    BYTE orig[16];
    std::memcpy(orig, sec, 16);
    BOOL d1 = CryptProtectMemory(sec, 16u, CRYPTPROTECTMEMORY_SAME_PROCESS);
    bool encrypted = (std::memcmp(sec, orig, 16) != 0);
    BOOL d2 = CryptUnprotectMemory(sec, 16u, CRYPTPROTECTMEMORY_SAME_PROCESS);
    bool restored = (std::memcmp(sec, orig, 16) == 0);
    bool dpapiOk = (d1 == TRUE && encrypted && d2 == TRUE && restored);

    // 4. dhcpcsvc6.dll (158th)
    DWORD dhVer = 0u;
    Dhcpv6CApiInitialize(&dhVer);
    Dhcpv6CApiCleanup();
    bool dhcp6Ok = (dhVer == 2u);

    if (p2pgOk && mprOk && dpapiOk && dhcp6Ok) {
        std::printf("M111_UNMOD_OK p2pg=1 mpr=1 dpapi=1 dhcp6=%lu\n", static_cast<unsigned long>(dhVer));
        std::fflush(stdout);
        return 0x111;
    }
    std::printf("M111_UNMOD_FAIL p2pg=%d mpr=%d dpapi=%d dhcp6=%d\n", p2pgOk ? 1 : 0, mprOk ? 1 : 0, dpapiOk ? 1 : 0, dhcp6Ok ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
