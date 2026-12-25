// ============================================================================
// MicaNT: Sovereign Windows NT x64 fwpuclnt.dll (86th Known System32 DLL, M93)
// (tools/dlls/fwpuclnt.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM93Engine (0xB8 tag)
// through ntdll.dll!NtD3dcXmlFltWfpOpMica. Binary-exact Win64 WFP User Client
// (72 B FWPM_SESSION0, 200 B FWPM_FILTER0 action@128 filterId@176).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtD3dcXmlFltWfpOpMica(
        micant::abi::MicaD3dcXmlFltWfpOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

static uint32_t ReadU32(const uint8_t* p, size_t off) noexcept {
    return static_cast<uint32_t>(p[off + 0]) |
           (static_cast<uint32_t>(p[off + 1]) << 8) |
           (static_cast<uint32_t>(p[off + 2]) << 16) |
           (static_cast<uint32_t>(p[off + 3]) << 24);
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t FwpmEngineOpen0(
    const wchar_t* /*serverName*/,
    uint32_t /*authnService*/,
    void* /*authIdentity*/,
    const void* session,
    void** engineHandle
) noexcept {
    if (!engineHandle) return 87u; // ERROR_INVALID_PARAMETER
    uint32_t flags = 0u;
    if (session) flags = ReadU32(static_cast<const uint8_t*>(session), 32u); // FWPM_SESSION0::flags @ 32
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_WFP_OPEN_ENGINE;
    req.param1 = flags;
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return 14u; // ERROR_OUTOFMEMORY
    }
    *engineHandle = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t FwpmEngineClose0(void* engineHandle) noexcept {
    if (!engineHandle) return 6u;
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_WFP_CLOSE_ENGINE;
    req.handle = reinterpret_cast<uint64_t>(engineHandle);
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 6u;
    return 0u;
}

__declspec(dllexport) uint32_t FwpmTransactionBegin0(void* engineHandle, uint32_t flags) noexcept {
    if (!engineHandle) return 6u;
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_WFP_TX_BEGIN;
    req.handle = reinterpret_cast<uint64_t>(engineHandle);
    req.param1 = flags;
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0x8032000Du; // FWP_E_TXN_IN_PROGRESS
    return 0u;
}

__declspec(dllexport) uint32_t FwpmTransactionCommit0(void* engineHandle) noexcept {
    if (!engineHandle) return 6u;
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_WFP_TX_COMMIT;
    req.handle = reinterpret_cast<uint64_t>(engineHandle);
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0x8032000Eu; // FWP_E_NO_TXN_IN_PROGRESS
    return 0u;
}

__declspec(dllexport) uint32_t FwpmTransactionAbort0(void* engineHandle) noexcept {
    if (!engineHandle) return 6u;
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_WFP_TX_ABORT;
    req.handle = reinterpret_cast<uint64_t>(engineHandle);
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0x8032000Eu;
    return 0u;
}

__declspec(dllexport) uint32_t FwpmFilterAdd0(
    void* engineHandle,
    const void* filter,
    void* /*sd*/,
    uint64_t* id
) noexcept {
    if (!engineHandle || !filter) return 87u;
    uint32_t action = ReadU32(static_cast<const uint8_t*>(filter), 128u); // FWPM_FILTER0::action.type @ 128
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_WFP_FILTER_ADD;
    req.handle = reinterpret_cast<uint64_t>(engineHandle);
    req.param1 = action;
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 6u;
    if (id) *id = req.val64;
    return 0u;
}

__declspec(dllexport) uint32_t FwpmFilterDeleteById0(void* engineHandle, uint64_t id) noexcept {
    if (!engineHandle || id == 0ULL) return 87u;
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_WFP_FILTER_DELETE;
    req.handle = reinterpret_cast<uint64_t>(engineHandle);
    req.val64 = id;
    if (NtD3dcXmlFltWfpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0x80320003u; // FWP_E_FILTER_NOT_FOUND
    return 0u;
}

} // extern "C"
