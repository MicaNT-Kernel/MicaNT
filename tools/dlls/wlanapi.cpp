/**
 * @file wlanapi.cpp
 * @brief Sovereign Windows Native Wi-Fi (802.11) Client DLL
 *        (C:\Windows\System32\wlanapi.dll, 65th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll only.
 *
 * Binary-exact Win64 WLAN structs verified against llvm-mingw <wlanapi.h>:
 *   - WLAN_INTERFACE_INFO (532 B): InterfaceGuid@0, strInterfaceDescription[256]@16, isState@528
 *   - WLAN_INTERFACE_INFO_LIST (8 + N*532 B): dwNumberOfItems@0, dwIndex@4, InterfaceInfo[]@8
 *   - WLAN_AVAILABLE_NETWORK (628 B): strProfileName[256]@0, dot11Ssid(36B)@512, dot11BssType@548,
 *                                     wlanSignalQuality@604, bSecurityEnabled@608, dwFlags@620
 *   - WLAN_AVAILABLE_NETWORK_LIST (8 + N*628 B)
 *
 * Exports (7):
 *   WlanOpenHandle, WlanCloseHandle, WlanEnumInterfaces,
 *   WlanGetAvailableNetworkList, WlanScan, WlanQueryInterface, WlanFreeMemory
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_wlan_bth88.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtNetWlanBthOpMica(micant::abi::MicaNetWlanBthOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    RtlGetProcessHeapMica() noexcept;
__declspec(dllimport) void*    RtlAllocateHeap(void* heap, uint32_t flags, size_t sz) noexcept;
__declspec(dllimport) int32_t  RtlFreeHeap(void* heap, uint32_t flags, void* ptr) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

namespace {

struct MicaWlanIfInfo {
    uint8_t  interfaceGuid[16];
    wchar_t  strInterfaceDescription[256];
    uint32_t isState;
};
static_assert(sizeof(MicaWlanIfInfo) == 532, "WLAN_INTERFACE_INFO must be 532 bytes");

struct MicaWlanIfList {
    uint32_t       dwNumberOfItems;
    uint32_t       dwIndex;
    MicaWlanIfInfo interfaceInfo[1];
};
static_assert(offsetof(MicaWlanIfList, interfaceInfo) == 8, "WLAN_INTERFACE_INFO_LIST header must be 8 bytes");

struct MicaDot11Ssid {
    uint32_t uSSIDLength;
    uint8_t  ucSSID[32];
};

struct MicaWlanAvailNet {
    wchar_t       strProfileName[256];
    MicaDot11Ssid dot11Ssid;
    uint32_t      dot11BssType;
    uint32_t      uNumberOfBssids;
    int32_t       bNetworkConnectable;
    uint32_t      wlanNotConnectableReason;
    uint32_t      uNumberOfPhyTypes;
    uint32_t      dot11PhyTypes[8];
    int32_t       bMorePhyTypes;
    uint32_t      wlanSignalQuality;
    int32_t       bSecurityEnabled;
    uint32_t      dot11DefaultAuthAlgorithm;
    uint32_t      dot11DefaultCipherAlgorithm;
    uint32_t      dwFlags;
    uint32_t      dwReserved;
};
static_assert(sizeof(MicaWlanAvailNet) == 628, "WLAN_AVAILABLE_NETWORK must be 628 bytes");
static_assert(offsetof(MicaWlanAvailNet, dot11Ssid) == 512, "dot11Ssid offset");
static_assert(offsetof(MicaWlanAvailNet, wlanSignalQuality) == 604, "wlanSignalQuality offset");
static_assert(offsetof(MicaWlanAvailNet, dwFlags) == 620, "dwFlags offset");

struct MicaWlanAvailNetList {
    uint32_t         dwNumberOfItems;
    uint32_t         dwIndex;
    MicaWlanAvailNet network[2];
};

static void AsciiToWide(const char* src, wchar_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = 0;
}

} // namespace

__declspec(dllexport) uint32_t WlanOpenHandle(
    uint32_t dwClientVersion,
    void* pReserved,
    uint32_t* pdwNegotiatedVersion,
    void** phClientHandle
) noexcept {
    if (pReserved != nullptr || !pdwNegotiatedVersion || !phClientHandle) return 87u;
    *phClientHandle = nullptr;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_WLAN_OPEN;
    req.param1 = dwClientVersion;
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return req.status ? req.status : 8u;
    }
    *pdwNegotiatedVersion = req.param2;
    *phClientHandle       = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t WlanCloseHandle(void* hClientHandle, void* pReserved) noexcept {
    if (pReserved != nullptr || !hClientHandle) return 87u;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_WLAN_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hClientHandle);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

__declspec(dllexport) uint32_t WlanEnumInterfaces(
    void* hClientHandle,
    void* pReserved,
    void** ppInterfaceList
) noexcept {
    if (!hClientHandle || pReserved != nullptr || !ppInterfaceList) return 87u;
    *ppInterfaceList = nullptr;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_WLAN_ENUM_IF;
    req.handle = reinterpret_cast<uint64_t>(hClientHandle);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    auto* list = static_cast<MicaWlanIfList*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, sizeof(MicaWlanIfList)));
    if (!list) return 8u;
    list->dwNumberOfItems = 1u;
    list->dwIndex         = 0u;
    for (size_t i = 0u; i < 16u; ++i) list->interfaceInfo[0].interfaceGuid[i] = req.guid[i];
    AsciiToWide(req.textA, list->interfaceInfo[0].strInterfaceDescription, 256u);
    list->interfaceInfo[0].isState = req.param3;
    *ppInterfaceList = list;
    return 0u;
}

__declspec(dllexport) uint32_t WlanGetAvailableNetworkList(
    void* hClientHandle,
    const void* pInterfaceGuid,
    uint32_t /*dwFlags*/,
    void* pReserved,
    void** ppAvailableNetworkList
) noexcept {
    if (!hClientHandle || !pInterfaceGuid || pReserved != nullptr || !ppAvailableNetworkList) return 87u;
    *ppAvailableNetworkList = nullptr;
    auto* list = static_cast<MicaWlanAvailNetList*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, sizeof(MicaWlanAvailNetList)));
    if (!list) return 8u;

    uint32_t filled = 0u;
    for (uint32_t idx = 0u; idx < 2u; ++idx) {
        micant::abi::MicaNetWlanBthOpReq req{};
        req.op     = micant::abi::MICA_M88_OP_WLAN_GET_NETS;
        req.handle = reinterpret_cast<uint64_t>(hClientHandle);
        req.param1 = idx;
        if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
            if (idx == 0u) {
                (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, list);
                return req.status ? req.status : 6u;
            }
            break;
        }
        auto& n = list->network[filled++];
        AsciiToWide(req.textA, n.strProfileName, 256u);
        uint32_t sLen = 0u;
        while (req.textB[sLen] && sLen < 32u) {
            n.dot11Ssid.ucSSID[sLen] = static_cast<uint8_t>(req.textB[sLen]);
            ++sLen;
        }
        n.dot11Ssid.uSSIDLength       = sLen;
        n.dot11BssType                = 1u; // dot11_BSS_type_infrastructure
        n.uNumberOfBssids             = 1u;
        n.bNetworkConnectable         = 1;
        n.uNumberOfPhyTypes           = 1u;
        n.dot11PhyTypes[0]            = 8u; // VHT/HE/EHT
        n.wlanSignalQuality           = req.param2;
        n.bSecurityEnabled            = 1;
        n.dot11DefaultAuthAlgorithm   = 9u; // WPA3-SAE
        n.dot11DefaultCipherAlgorithm = 4u; // CCMP
        n.dwFlags                     = req.param3;
    }
    list->dwNumberOfItems = filled;
    list->dwIndex         = 0u;
    *ppAvailableNetworkList = list;
    return 0u;
}

__declspec(dllexport) uint32_t WlanScan(
    void* hClientHandle,
    const void* pInterfaceGuid,
    const void* /*pDot11Ssid*/,
    const void* /*pIeData*/,
    void* pReserved
) noexcept {
    if (!hClientHandle || !pInterfaceGuid || pReserved != nullptr) return 87u;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_WLAN_SCAN;
    req.handle = reinterpret_cast<uint64_t>(hClientHandle);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

__declspec(dllexport) uint32_t WlanQueryInterface(
    void* hClientHandle,
    const void* pInterfaceGuid,
    uint32_t OpCode,
    void* pReserved,
    uint32_t* pdwDataSize,
    void** ppData,
    uint32_t* pWlanOpcodeValueType
) noexcept {
    if (!hClientHandle || !pInterfaceGuid || pReserved != nullptr || !pdwDataSize || !ppData) return 87u;
    *pdwDataSize = 0u;
    *ppData      = nullptr;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_WLAN_QUERY_IF;
    req.handle = reinterpret_cast<uint64_t>(hClientHandle);
    req.flags  = OpCode;
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 50u;
    }
    auto* val = static_cast<uint32_t*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, sizeof(uint32_t)));
    if (!val) return 8u;
    *val         = req.param2;
    *pdwDataSize = sizeof(uint32_t);
    *ppData      = val;
    if (pWlanOpcodeValueType) *pWlanOpcodeValueType = 0u;
    return 0u;
}

__declspec(dllexport) void WlanFreeMemory(void* pMemory) noexcept {
    if (pMemory) (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, pMemory);
}

} // extern "C"
