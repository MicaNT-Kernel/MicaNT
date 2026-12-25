// ============================================================================
// MicaNT: Sovereign wmi.dll (186th Known System32 DLL — Milestone 118)
// Windows Management Instrumentation / ETW Session Runtime (0xFF2A Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15C).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc41DpnetNtdsbWmiOpMica(void* req, uint32_t sz);
}

namespace {

void noteWmi(uint32_t code, uint64_t hTrace) {
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic  = micant::abi::MICA_M118_MAGIC;
    req.op     = micant::abi::MICA_M118_OP_WMITRACE_NOTE;
    req.arg0   = code;
    req.handle = hTrace;
    NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) uint32_t __stdcall StartTraceW(uint64_t* pSessionHandle, const uint16_t* /*instanceName*/, void* properties) {
    if (!pSessionHandle || !properties) return 87u;
    *pSessionHandle = 0ULL;
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic = micant::abi::MICA_M118_MAGIC;
    req.op    = micant::abi::MICA_M118_OP_WMITRACE_OPEN;
    req.val64 = 0x574D4954ULL; // 'WMIT'
    if (NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return 14u;
    }
    *pSessionHandle = req.handle;
    return 0u;
}

__declspec(dllexport) uint32_t __stdcall ControlTraceW(uint64_t sessionHandle, const uint16_t* /*instanceName*/, void* /*properties*/, uint32_t controlCode) {
    if (sessionHandle == 0ULL) return 6u;
    if (controlCode == 1u) { // EVENT_TRACE_CONTROL_STOP
        micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
        req.magic  = micant::abi::MICA_M118_MAGIC;
        req.op     = micant::abi::MICA_M118_OP_WMITRACE_CLOSE;
        req.handle = sessionHandle;
        return (NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req)) == 0u) ? 0u : 6u;
    }
    noteWmi(controlCode, sessionHandle);
    return 0u;
}

__declspec(dllexport) uint32_t __stdcall CloseTrace(uint64_t traceHandle) {
    if (traceHandle == 0ULL) return 6u;
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic  = micant::abi::MICA_M118_MAGIC;
    req.op     = micant::abi::MICA_M118_OP_WMITRACE_CLOSE;
    req.handle = traceHandle;
    return (NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req)) == 0u) ? 0u : 6u;
}

__declspec(dllexport) uint32_t __stdcall EnableTrace(uint32_t enable, uint32_t /*flags*/, uint32_t /*level*/, const void* /*guid*/, uint64_t traceHandle) {
    noteWmi(enable ? 10u : 11u, traceHandle);
    return traceHandle ? 0u : 6u;
}

__declspec(dllexport) uint32_t __stdcall CreateTraceInstanceId(void* /*regHandle*/, void* instInfo) {
    noteWmi(12u, 0ULL);
    if (!instInfo) return 87u;
    auto* d = static_cast<uint32_t*>(instInfo);
    d[0] = 0x118u;
    return 0u;
}

__declspec(dllexport) uint8_t __stdcall GetTraceEnableLevel(uint64_t traceHandle) {
    noteWmi(13u, traceHandle);
    return 4u; // TRACE_LEVEL_INFORMATION
}

__declspec(dllexport) uint32_t __stdcall GetTraceEnableFlags(uint64_t traceHandle) {
    noteWmi(14u, traceHandle);
    return 0x000000FFu;
}

__declspec(dllexport) uint32_t __stdcall QueryAllTracesW(void** /*propArray*/, uint32_t /*arrayCount*/, uint32_t* loggerCount) {
    noteWmi(15u, 0ULL);
    if (!loggerCount) return 87u;
    *loggerCount = 1u;
    return 0u;
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
