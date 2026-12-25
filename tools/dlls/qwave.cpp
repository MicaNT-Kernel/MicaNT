// ============================================================================
// MicaNT: Sovereign System32\qwave.dll (137th Known DLL — Milestone 106)
// Zero direct syscalls! Routes Windows Quality of Service (qWAVE) handles
// (MICA_QOS_HANDLE_TAG = 0xFF050000ULL) through ntdll!NtScMqQosNdfOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtScMqQosNdfOpMica(micant::abi::MicaScMqQosNdfOpReq* req, uint32_t len) noexcept;
}

namespace {

struct QosVersion { uint16_t majorVersion; uint16_t minorVersion; };
struct QosFlowFundamentals {
    int32_t  bottleneckBandwidthSet;
    uint64_t bottleneckBandwidth;
    int32_t  availableBandwidthSet;
    uint64_t availableBandwidth;
    int32_t  rttSet;
    uint32_t rtt;
};
static_assert(sizeof(QosFlowFundamentals) == 40u, "QOS_FLOW_FUNDAMENTALS must be 40 bytes on x64");

struct QosPacketPriority {
    uint32_t conformantDscp;
    uint32_t nonConformantDscp;
    uint32_t conformantL2;
    uint32_t nonConformantL2;
};
static_assert(sizeof(QosPacketPriority) == 16u, "QOS_PACKET_PRIORITY must be 16 bytes");

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteQos() noexcept {
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M106_MAGIC;
    req.op    = micant::abi::MICA_M106_OP_QOS_NOTE;
    (void)NtScMqQosNdfOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t QOSCreateHandle(const QosVersion* version, void** qosHandle) noexcept {
    if (!version || !qosHandle || version->majorVersion != 1u) return 0;
    *qosHandle = nullptr;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M106_MAGIC;
    req.op    = micant::abi::MICA_M106_OP_QOS_OPEN;
    req.arg0  = version->majorVersion;
    req.text[0] = 'q'; req.text[1] = 'o'; req.text[2] = 's'; req.text[3] = '\0';
    if (NtScMqQosNdfOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0;
    *qosHandle = reinterpret_cast<void*>(req.handle);
    return 1;
}

__declspec(dllexport) int32_t QOSCloseHandle(void* qosHandle) noexcept {
    if (!qosHandle) return 0;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M106_MAGIC;
    req.op     = micant::abi::MICA_M106_OP_QOS_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(qosHandle);
    return (NtScMqQosNdfOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t QOSAddSocketToFlow(
    void* qosHandle, uint64_t /*sock*/, void* /*destAddr*/, uint32_t trafficType, uint32_t flags, uint32_t* flowId
) noexcept {
    if (!qosHandle || !flowId) return 0;
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M106_MAGIC;
    req.op     = micant::abi::MICA_M106_OP_QOS_ADD_FLOW;
    req.handle = reinterpret_cast<uint64_t>(qosHandle);
    req.arg0   = trafficType;
    req.flags  = flags;
    if (NtScMqQosNdfOpMica(&req, sizeof(req)) != 0ULL || req.outCount == 0u) return 0;
    *flowId = req.outCount;
    return 1;
}

__declspec(dllexport) int32_t QOSRemoveSocketFromFlow(void* qosHandle, uint64_t /*sock*/, uint32_t /*flowId*/, uint32_t /*flags*/) noexcept {
    noteQos();
    return qosHandle ? 1 : 0;
}

__declspec(dllexport) int32_t QOSQueryFlow(
    void* qosHandle, uint32_t /*flowId*/, uint32_t operation, uint32_t* size, void* buffer, uint32_t /*flags*/, void* /*ov*/
) noexcept {
    noteQos();
    if (!qosHandle || !size || !buffer) return 0;
    if (operation == 0u) { // QOSQueryFlowFundamentals
        if (*size < sizeof(QosFlowFundamentals)) { *size = sizeof(QosFlowFundamentals); return 0; }
        auto* f = static_cast<QosFlowFundamentals*>(buffer);
        f->bottleneckBandwidthSet = 1;
        f->bottleneckBandwidth    = 1000000000ULL; // 1 Gbps Intel e1000e
        f->availableBandwidthSet  = 1;
        f->availableBandwidth     = 940000000ULL;
        f->rttSet                 = 1;
        f->rtt                    = 1u;
        *size = sizeof(QosFlowFundamentals);
        return 1;
    }
    if (operation == 1u) { // QOSQueryPacketPriority
        if (*size < sizeof(QosPacketPriority)) { *size = sizeof(QosPacketPriority); return 0; }
        auto* p = static_cast<QosPacketPriority*>(buffer);
        p->conformantDscp    = 46u; // EF DSCP
        p->nonConformantDscp = 0u;
        p->conformantL2      = 5u;
        p->nonConformantL2   = 0u;
        *size = sizeof(QosPacketPriority);
        return 1;
    }
    return 0;
}

__declspec(dllexport) int32_t QOSSetFlow(
    void* qosHandle, uint32_t /*flowId*/, uint32_t /*op*/, uint32_t /*size*/, void* /*buf*/, uint32_t /*fl*/, void* /*ov*/
) noexcept {
    noteQos();
    return qosHandle ? 1 : 0;
}

__declspec(dllexport) int32_t QOSEnumerateFlows(void* qosHandle, uint32_t* size, void* buffer) noexcept {
    noteQos();
    if (!qosHandle || !size) return 0;
    if (*size < sizeof(uint32_t) || !buffer) { *size = sizeof(uint32_t); return 0; }
    *static_cast<uint32_t*>(buffer) = 101u;
    *size = sizeof(uint32_t);
    return 1;
}

__declspec(dllexport) int32_t QOSCancel(void* qosHandle, void* /*ov*/) noexcept {
    noteQos();
    return qosHandle ? 1 : 0;
}

} // extern "C"
