// ============================================================================
// MicaNT: Sovereign System32\traffic.dll (142nd Known DLL — Milestone 107)
// Zero direct syscalls! Routes Windows Traffic Control (TC) Client, Interface,
// Flow, and Filter handles (0xFF090000ULL) through ntdll!NtAclAdsClusTcOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAclAdsClusTcOpMica(micant::abi::MicaAclAdsClusTcOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t NO_ERROR_V            = 0u;
constexpr uint32_t ERROR_INVALID_PARAM_V = 87u;
constexpr uint32_t ERROR_INSUFF_BUF_V    = 122u;
constexpr uint32_t ERROR_INVALID_HANDLE  = 6u;

struct TcIfcDescriptor {
    uint32_t  length;
    uint32_t  pad0;
    uint16_t* pInterfaceName;
    uint16_t* pInterfaceID;
    uint32_t  mediaType;
    int32_t   addressCount;
    uint16_t  addressType;
    uint16_t  addrLen;
    uint16_t  addrType2;
    uint8_t   addrByte;
    uint8_t   pad1;
};
static_assert(sizeof(TcIfcDescriptor) == 40u, "TC_IFC_DESCRIPTOR must be 40 bytes on x64");
static_assert(offsetof(TcIfcDescriptor, pInterfaceName) == 8u, "pInterfaceName offset must be 8");
static_assert(offsetof(TcIfcDescriptor, pInterfaceID) == 16u, "pInterfaceID offset must be 16");

uint16_t g_tcIfcName[] = {
    '\\','D','e','v','i','c','e','\\','T','c','p','i','p','_','{','M','I','C','A','N','T','-','E','1','0','0','0','E','}',0
};
uint16_t g_tcIfcId[] = {
    '{','M','I','C','A','N','T','-','E','1','0','0','0','E','}',0
};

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

inline uint32_t openTcHandle(uint32_t kind, uint32_t flags, const uint16_t* name, void** outH) noexcept {
    if (!outH) return ERROR_INVALID_PARAM_V;
    *outH = nullptr;
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M107_MAGIC;
    req.op    = micant::abi::MICA_M107_OP_TC_OPEN;
    req.arg0  = kind;
    req.flags = flags;
    wideToAscii(name, req.text, sizeof(req.text));
    if (NtAclAdsClusTcOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 14u;
    *outH = reinterpret_cast<void*>(req.handle);
    return NO_ERROR_V;
}

inline uint32_t closeTcHandle(void* h) noexcept {
    if (!h) return ERROR_INVALID_HANDLE;
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M107_MAGIC;
    req.op     = micant::abi::MICA_M107_OP_TC_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(h);
    return (NtAclAdsClusTcOpMica(&req, sizeof(req)) == 0ULL) ? NO_ERROR_V : ERROR_INVALID_HANDLE;
}

inline void noteTc() noexcept {
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M107_MAGIC;
    req.op    = micant::abi::MICA_M107_OP_TC_NOTE;
    (void)NtAclAdsClusTcOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t TcRegisterClient(
    uint32_t tciVersion, void* /*clRegCtx*/, void* /*handlers*/, void** pClientHandle
) noexcept {
    if (tciVersion < 1u || !pClientHandle) return ERROR_INVALID_PARAM_V;
    return openTcHandle(1u, tciVersion, nullptr, pClientHandle);
}

__declspec(dllexport) uint32_t TcDeregisterClient(void* clientHandle) noexcept {
    return closeTcHandle(clientHandle);
}

__declspec(dllexport) uint32_t TcEnumerateInterfaces(
    void* clientHandle, uint32_t* pBufferSize, TcIfcDescriptor* interfaceBuffer
) noexcept {
    noteTc();
    if (!clientHandle || !pBufferSize) return ERROR_INVALID_PARAM_V;
    if (*pBufferSize < sizeof(TcIfcDescriptor) || !interfaceBuffer) {
        *pBufferSize = sizeof(TcIfcDescriptor);
        return ERROR_INSUFF_BUF_V;
    }
    zeroMem(interfaceBuffer, sizeof(TcIfcDescriptor));
    interfaceBuffer->length         = sizeof(TcIfcDescriptor);
    interfaceBuffer->pInterfaceName = g_tcIfcName;
    interfaceBuffer->pInterfaceID   = g_tcIfcId;
    interfaceBuffer->mediaType      = 0u; // NdisMedium802_3
    interfaceBuffer->addressCount   = 1;
    interfaceBuffer->addressType    = 2u; // NDIS_PROTOCOL_ID_TCP_IP
    *pBufferSize = sizeof(TcIfcDescriptor);
    return NO_ERROR_V;
}

__declspec(dllexport) uint32_t TcOpenInterfaceW(
    uint16_t* pInterfaceName, void* clientHandle, void* /*clIfcCtx*/, void** pIfcHandle
) noexcept {
    if (!pInterfaceName || !clientHandle || !pIfcHandle) return ERROR_INVALID_PARAM_V;
    return openTcHandle(2u, 0u, pInterfaceName, pIfcHandle);
}

__declspec(dllexport) uint32_t TcCloseInterface(void* ifcHandle) noexcept {
    return closeTcHandle(ifcHandle);
}

__declspec(dllexport) uint32_t TcAddFlow(
    void* ifcHandle, void* /*clFlowCtx*/, uint32_t flags, void* pGenericFlow, void** pFlowHandle
) noexcept {
    if (!ifcHandle || !pGenericFlow || !pFlowHandle) return ERROR_INVALID_PARAM_V;
    return openTcHandle(3u, flags, nullptr, pFlowHandle);
}

__declspec(dllexport) uint32_t TcDeleteFlow(void* flowHandle) noexcept {
    return closeTcHandle(flowHandle);
}

__declspec(dllexport) uint32_t TcAddFilter(
    void* flowHandle, void* pGenericFilter, void** pFilterHandle
) noexcept {
    if (!flowHandle || !pGenericFilter || !pFilterHandle) return ERROR_INVALID_PARAM_V;
    return openTcHandle(4u, 0u, nullptr, pFilterHandle);
}

__declspec(dllexport) uint32_t TcDeleteFilter(void* filterHandle) noexcept {
    return closeTcHandle(filterHandle);
}

__declspec(dllexport) uint32_t TcQueryInterface(
    void* ifcHandle, void* /*pGuidParam*/, uint8_t /*notifyChange*/, uint32_t* pBufferSize, void* buffer
) noexcept {
    noteTc();
    if (!ifcHandle || !pBufferSize) return ERROR_INVALID_PARAM_V;
    if (*pBufferSize < sizeof(uint32_t) || !buffer) {
        *pBufferSize = sizeof(uint32_t);
        return ERROR_INSUFF_BUF_V;
    }
    *static_cast<uint32_t*>(buffer) = 1000000000u; // 1 Gbps link speed
    *pBufferSize = sizeof(uint32_t);
    return NO_ERROR_V;
}

} // extern "C"
