// ============================================================================
// MicaNT: Sovereign System32\clusapi.dll (141st Known DLL — Milestone 107)
// Zero direct syscalls! Routes Failover Cluster handles (0xFF080000ULL)
// through ntdll.dll!NtAclAdsClusTcOpMica (SSN 0x146).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAclAdsClusTcOpMica(micant::abi::MicaAclAdsClusTcOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t ERROR_SUCCESS_V       = 0u;
constexpr uint32_t ERROR_INVALID_PARAM_V = 87u;
constexpr uint32_t ERROR_MORE_DATA_V     = 234u;
constexpr uint32_t CLUSTER_STATE_RUNNING = 0x00000013u; // INSTALLED | CONFIGURED | RUNNING

struct ClusterVersionInfoW {
    uint32_t dwVersionInfoSize;
    uint16_t majorVersion;
    uint16_t minorVersion;
    uint16_t buildNumber;
    uint16_t szVendorId[64];
    uint16_t szCSDVersion[64];
    uint32_t dwClusterHighestVersion;
    uint32_t dwClusterLowestVersion;
    uint32_t dwFlags;
    uint32_t dwReserved;
};
static_assert(sizeof(ClusterVersionInfoW) == 284u, "CLUSTERVERSIONINFO must be 284 bytes on x64");
static_assert(offsetof(ClusterVersionInfoW, dwClusterHighestVersion) == 268u, "dwClusterHighestVersion offset must be 268");

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void wideToAscii(const uint16_t* src, char* dst, size_t cap) noexcept {
    size_t k = 0;
    if (src) {
        while (src[k] != 0u && k + 1u < cap) {
            dst[k] = (src[k] < 128u) ? static_cast<char>(src[k]) : '?';
            ++k;
        }
    }
    dst[k] = '\0';
}

inline void copyAsciiToWide(uint16_t* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    while (src && src[i] != '\0' && i + 1u < cap) { dst[i] = static_cast<uint8_t>(src[i]); ++i; }
    dst[i] = 0u;
}

inline uint32_t copyNameOut(uint16_t* buf, uint32_t* pcch, const char* src) noexcept {
    if (!pcch) return ERROR_INVALID_PARAM_V;
    uint32_t len = 0u; while (src[len] != '\0') ++len;
    if (!buf || *pcch < len + 1u) { *pcch = len; return ERROR_MORE_DATA_V; }
    for (uint32_t i = 0; i < len; ++i) buf[i] = static_cast<uint8_t>(src[i]);
    buf[len] = 0u;
    *pcch = len;
    return ERROR_SUCCESS_V;
}

inline void* openClusObj(uint32_t kind, const uint16_t* name) noexcept {
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M107_MAGIC;
    req.op    = micant::abi::MICA_M107_OP_CLUS_OPEN;
    req.arg0  = kind;
    wideToAscii(name, req.text, sizeof(req.text));
    if (NtAclAdsClusTcOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

inline int32_t closeClusObj(void* h) noexcept {
    if (!h) return 0;
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M107_MAGIC;
    req.op     = micant::abi::MICA_M107_OP_CLUS_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(h);
    return (NtAclAdsClusTcOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

inline void noteClus() noexcept {
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M107_MAGIC;
    req.op    = micant::abi::MICA_M107_OP_CLUS_NOTE;
    (void)NtAclAdsClusTcOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t GetNodeClusterState(const uint16_t* /*node*/, uint32_t* pdwClusterState) noexcept {
    noteClus();
    if (!pdwClusterState) return ERROR_INVALID_PARAM_V;
    *pdwClusterState = CLUSTER_STATE_RUNNING;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) void* OpenCluster(const uint16_t* lpszClusterName) noexcept {
    return openClusObj(1u, lpszClusterName);
}

__declspec(dllexport) int32_t CloseCluster(void* hCluster) noexcept {
    return closeClusObj(hCluster);
}

__declspec(dllexport) uint32_t GetClusterInformation(
    void* hCluster, uint16_t* lpszClusterName, uint32_t* lpcchClusterName, ClusterVersionInfoW* lpClusterInfo
) noexcept {
    noteClus();
    if (!hCluster || !lpcchClusterName) return ERROR_INVALID_PARAM_V;
    uint32_t rc = copyNameOut(lpszClusterName, lpcchClusterName, "MicaCluster01");
    if (rc != ERROR_SUCCESS_V) return rc;
    if (lpClusterInfo && lpClusterInfo->dwVersionInfoSize >= sizeof(ClusterVersionInfoW)) {
        lpClusterInfo->majorVersion = 10u;
        lpClusterInfo->minorVersion = 0u;
        lpClusterInfo->buildNumber  = 26100u;
        copyAsciiToWide(lpClusterInfo->szVendorId, 64u, "MicaNT Sovereign Cluster");
        copyAsciiToWide(lpClusterInfo->szCSDVersion, 64u, "Cutler Edition");
        lpClusterInfo->dwClusterHighestVersion = 0x000A0001u;
        lpClusterInfo->dwClusterLowestVersion  = 0x000A0000u;
        lpClusterInfo->dwFlags                 = 0u;
        lpClusterInfo->dwReserved              = 0u;
    }
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) void* OpenClusterNode(void* hCluster, const uint16_t* lpszNodeName) noexcept {
    if (!hCluster) return nullptr;
    return openClusObj(2u, lpszNodeName);
}

__declspec(dllexport) int32_t CloseClusterNode(void* hNode) noexcept {
    return closeClusObj(hNode);
}

__declspec(dllexport) int32_t GetClusterNodeState(void* hNode) noexcept {
    noteClus();
    return hNode ? 0 /*ClusterNodeUp*/ : -1 /*ClusterNodeStateUnknown*/;
}

__declspec(dllexport) void* OpenClusterGroup(void* hCluster, const uint16_t* lpszGroupName) noexcept {
    if (!hCluster) return nullptr;
    return openClusObj(3u, lpszGroupName);
}

__declspec(dllexport) int32_t CloseClusterGroup(void* hGroup) noexcept {
    return closeClusObj(hGroup);
}

__declspec(dllexport) int32_t GetClusterGroupState(void* hGroup, uint16_t* lpszNodeName, uint32_t* lpcchNodeName) noexcept {
    noteClus();
    if (!hGroup) return -1;
    if (lpszNodeName && lpcchNodeName) (void)copyNameOut(lpszNodeName, lpcchNodeName, "MicaNode01");
    return 0; // ClusterGroupOnline
}

__declspec(dllexport) void* OpenClusterResource(void* hCluster, const uint16_t* lpszResourceName) noexcept {
    if (!hCluster) return nullptr;
    return openClusObj(4u, lpszResourceName);
}

__declspec(dllexport) int32_t CloseClusterResource(void* hResource) noexcept {
    return closeClusObj(hResource);
}

__declspec(dllexport) int32_t GetClusterResourceState(
    void* hResource, uint16_t* lpszNodeName, uint32_t* lpcchNodeName, uint16_t* lpszGroupName, uint32_t* lpcchGroupName
) noexcept {
    noteClus();
    if (!hResource) return -1;
    if (lpszNodeName && lpcchNodeName) (void)copyNameOut(lpszNodeName, lpcchNodeName, "MicaNode01");
    if (lpszGroupName && lpcchGroupName) (void)copyNameOut(lpszGroupName, lpcchGroupName, "Cluster Group");
    return 2; // ClusterResourceOnline
}

__declspec(dllexport) void* GetClusterFromNode(void* hNode) noexcept {
    if (!hNode) return nullptr;
    return openClusObj(1u, nullptr);
}

} // extern "C"
