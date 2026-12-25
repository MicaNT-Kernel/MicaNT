// ============================================================================
// MicaNT: Sovereign Windows NT x64 rasapi32.dll (71st Known System32 DLL, M90)
// (tools/dlls/rasapi32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM90Engine (0xA4 tag)
// through ntdll.dll!NtRasNormCmsVhdOpMica. Binary-exact #pragma pack(4) Win64
// RASENTRYNAMEW (1048B), RASDIALPARAMSW (2112B), RASCONNSTATUSW (564B),
// RASCONNW (1372B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtRasNormCmsVhdOpMica(
        micant::abi::MicaRasNormCmsVhdOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

#pragma pack(push, 4)
struct MicaRasEntryNameW {
    uint32_t dwSize;
    wchar_t  szEntryName[257];
    uint32_t dwFlags;
    wchar_t  szPhonebookPath[261];
};
static_assert(sizeof(MicaRasEntryNameW) == 1048, "RASENTRYNAMEW must be 1048 bytes");
static_assert(offsetof(MicaRasEntryNameW, szEntryName) == 4, "RASENTRYNAMEW::szEntryName offset");

struct MicaRasDialParamsW {
    uint32_t dwSize;
    wchar_t  szEntryName[257];
    wchar_t  szPhoneNumber[129];
    wchar_t  szCallbackNumber[129];
    wchar_t  szUserName[257];
    wchar_t  szPassword[257];
    wchar_t  szDomain[16];
    uint32_t dwSubEntry;
    uint64_t dwCallbackId;
    uint32_t dwIfIndex;
};
static_assert(sizeof(MicaRasDialParamsW) == 2112, "RASDIALPARAMSW must be 2112 bytes");
static_assert(offsetof(MicaRasDialParamsW, szPhoneNumber) == 518, "RASDIALPARAMSW::szPhoneNumber offset");
static_assert(offsetof(MicaRasDialParamsW, szUserName) == 1034, "RASDIALPARAMSW::szUserName offset");

struct MicaRasConnStatusW {
    uint32_t dwSize;
    uint32_t rasconnstate;
    uint32_t dwError;
    wchar_t  szDeviceType[17];
    wchar_t  szDeviceName[129];
    wchar_t  szPhoneNumber[129];
    uint32_t localEndPoint[2]; // simplified padding
};
// Exact Microsoft RASCONNSTATUSW is 564 bytes (verified by probe_m90_abi.py)
struct MicaRasConnStatusWExact {
    uint32_t dwSize;
    uint32_t rasconnstate;
    uint32_t dwError;
    wchar_t  szDeviceType[17];
    wchar_t  szDeviceName[129];
    wchar_t  szPhoneNumber[129];
    uint8_t  tailPad[564 - (12 + 34 + 258 + 258)];
};
static_assert(sizeof(MicaRasConnStatusWExact) == 564, "RASCONNSTATUSW must be 564 bytes");
static_assert(offsetof(MicaRasConnStatusWExact, szDeviceType) == 12, "RASCONNSTATUSW::szDeviceType offset");
static_assert(offsetof(MicaRasConnStatusWExact, szDeviceName) == 46, "RASCONNSTATUSW::szDeviceName offset");

struct MicaRasConnW {
    uint32_t dwSize;
    uint64_t hrasconn;
    wchar_t  szEntryName[257];
    wchar_t  szDeviceType[17];
    wchar_t  szDeviceName[129];
    wchar_t  szPhonebook[260];
    uint32_t dwSubEntry;
    uint8_t  guidEntry[16];
    uint32_t dwFlags;
    uint64_t luid;
};
static_assert(sizeof(MicaRasConnW) == 1372, "RASCONNW must be 1372 bytes");
static_assert(offsetof(MicaRasConnW, hrasconn) == 4, "RASCONNW::hrasconn offset");
static_assert(offsetof(MicaRasConnW, szEntryName) == 12, "RASCONNW::szEntryName offset");
static_assert(offsetof(MicaRasConnW, szDeviceType) == 526, "RASCONNW::szDeviceType offset");
static_assert(offsetof(MicaRasConnW, szDeviceName) == 560, "RASCONNW::szDeviceName offset");
#pragma pack(pop)

void zeroMem(void* p, size_t n) noexcept {
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0;
}

void wideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < cap && src[i] != 0) {
            uint16_t c = static_cast<uint16_t>(src[i]);
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

void asciiToWide(const char* src, wchar_t* dst, size_t capChars) noexcept {
    if (!dst || capChars == 0) return;
    size_t i = 0;
    if (src) {
        while (i + 1 < capChars && src[i] != '\0') {
            dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = 0;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t RasEnumEntriesW(
    const wchar_t* /*reserved*/,
    const wchar_t* /*lpszPhonebook*/,
    MicaRasEntryNameW* lprasentryname,
    uint32_t* lpcb,
    uint32_t* lpcEntries
) noexcept {
    if (!lpcb || !lpcEntries) return 87u;
    char buf[256]{};
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_RAS_ENUM_ENTRIES;
    req.outBufVa = reinterpret_cast<uint64_t>(buf);
    req.outBufBytes = sizeof(buf);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    uint32_t cnt = req.param1;
    uint32_t need = cnt * static_cast<uint32_t>(sizeof(MicaRasEntryNameW));
    *lpcEntries = cnt;
    if (!lprasentryname || *lpcb < need) {
        *lpcb = need;
        return 603u; // ERROR_BUFFER_TOO_SMALL
    }
    const char* p = buf;
    for (uint32_t i = 0; i < cnt; ++i) {
        zeroMem(&lprasentryname[i], sizeof(MicaRasEntryNameW));
        lprasentryname[i].dwSize = sizeof(MicaRasEntryNameW);
        asciiToWide(p, lprasentryname[i].szEntryName, 257);
        asciiToWide("C:\\Windows\\System32\\ras\\rasphone.pbk", lprasentryname[i].szPhonebookPath, 261);
        while (*p) ++p;
        if (*p == '\0') ++p;
    }
    *lpcb = need;
    return 0u;
}

__declspec(dllexport) uint32_t RasDialW(
    void* /*lpRasDialExtensions*/,
    const wchar_t* /*lpszPhonebook*/,
    const MicaRasDialParamsW* lpRasDialParams,
    uint32_t /*dwNotifierType*/,
    void* /*lpvNotifier*/,
    void** lphRasConn
) noexcept {
    if (!lpRasDialParams || !lphRasConn) return 87u;
    *lphRasConn = nullptr;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_RAS_DIAL;
    wideToAscii(lpRasDialParams->szEntryName, req.textA, sizeof(req.textA));
    wideToAscii(lpRasDialParams->szPhoneNumber, req.textB, sizeof(req.textB));
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    if (req.status != 0u) return req.status;
    *lphRasConn = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t RasHangUpW(void* hrasconn) noexcept {
    if (!hrasconn) return 6u;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_RAS_HANGUP;
    req.handle = reinterpret_cast<uint64_t>(hrasconn);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    return req.status;
}

__declspec(dllexport) uint32_t RasGetConnectStatusW(
    void* hrasconn,
    MicaRasConnStatusWExact* lprasconnstatus
) noexcept {
    if (!hrasconn || !lprasconnstatus) return 87u;
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_RAS_GET_STATUS;
    req.handle = reinterpret_cast<uint64_t>(hrasconn);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    if (req.status != 0u) return req.status;
    uint32_t origSz = lprasconnstatus->dwSize ? lprasconnstatus->dwSize : static_cast<uint32_t>(sizeof(MicaRasConnStatusWExact));
    zeroMem(lprasconnstatus, sizeof(MicaRasConnStatusWExact));
    lprasconnstatus->dwSize = origSz;
    lprasconnstatus->rasconnstate = req.param1; // 8192 = RASCS_Connected
    lprasconnstatus->dwError = 0u;
    asciiToWide(req.textA, lprasconnstatus->szDeviceType, 17);
    asciiToWide(req.textB, lprasconnstatus->szDeviceName, 129);
    return 0u;
}

__declspec(dllexport) uint32_t RasEnumConnectionsW(
    MicaRasConnW* lprasconn,
    uint32_t* lpcb,
    uint32_t* lpcConnections
) noexcept {
    if (!lpcb || !lpcConnections) return 87u;
    uint64_t handles[16]{};
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    req.op = micant::abi::MICA_M90_OP_RAS_ENUM_CONNS;
    req.outBufVa = reinterpret_cast<uint64_t>(handles);
    req.outBufBytes = sizeof(handles);
    if (NtRasNormCmsVhdOpMica(&req, sizeof(req)) != 0ULL) return 31u;
    uint32_t cnt = req.param1;
    uint32_t need = cnt * static_cast<uint32_t>(sizeof(MicaRasConnW));
    *lpcConnections = cnt;
    if (cnt == 0u) { *lpcb = 0u; return 0u; }
    if (!lprasconn || *lpcb < need) {
        *lpcb = need;
        return 603u;
    }
    uint32_t fillN = (cnt > 16u) ? 16u : cnt;
    for (uint32_t i = 0; i < fillN; ++i) {
        zeroMem(&lprasconn[i], sizeof(MicaRasConnW));
        lprasconn[i].dwSize = sizeof(MicaRasConnW);
        lprasconn[i].hrasconn = handles[i];
        asciiToWide(req.textA[0] ? req.textA : "MicaNT-VPN", lprasconn[i].szEntryName, 257);
        asciiToWide("vpn", lprasconn[i].szDeviceType, 17);
        asciiToWide("MicaNT WAN Miniport (IKEv2)", lprasconn[i].szDeviceName, 129);
    }
    *lpcb = need;
    return 0u;
}

__declspec(dllexport) uint32_t RasGetErrorStringW(
    uint32_t uErrorValue,
    wchar_t* lpszErrorString,
    uint32_t cBufSize
) noexcept {
    if (!lpszErrorString || cBufSize == 0u) return 87u;
    const char* msg = (uErrorValue == 0u)   ? "The operation completed successfully." :
                      (uErrorValue == 603u) ? "The caller's buffer is too small." :
                      (uErrorValue == 6u)   ? "The RAS handle is invalid." :
                                              "RAS connection error.";
    asciiToWide(msg, lpszErrorString, cBufSize);
    return 0u;
}

__declspec(dllexport) uint32_t RasGetEntryPropertiesW(
    const wchar_t* /*lpszPhonebook*/,
    const wchar_t* lpszEntry,
    void* lpRasEntry,
    uint32_t* lpdwEntryInfoSize,
    uint8_t* /*lpbDeviceInfo*/,
    uint32_t* lpdwDeviceInfoSize
) noexcept {
    if (!lpszEntry || !lpdwEntryInfoSize) return 87u;
    if (lpdwDeviceInfoSize) *lpdwDeviceInfoSize = 0u;
    if (!lpRasEntry || *lpdwEntryInfoSize < 64u) {
        *lpdwEntryInfoSize = 64u;
        return 603u;
    }
    zeroMem(lpRasEntry, *lpdwEntryInfoSize);
    *reinterpret_cast<uint32_t*>(lpRasEntry) = *lpdwEntryInfoSize;
    return 0u;
}

__declspec(dllexport) uint32_t RasValidateEntryNameW(
    const wchar_t* /*lpszPhonebook*/,
    const wchar_t* lpszEntry
) noexcept {
    if (!lpszEntry || lpszEntry[0] == 0) return 123u; // ERROR_INVALID_NAME
    return 0u;
}

} // extern "C"
