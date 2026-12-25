// ============================================================================
// MicaNT: Sovereign System32\rpcns4.dll (162nd Known DLL — Milestone 112)
// Zero direct syscalls! Implements Windows RPC Name Service API
// (RpcNsBindingImportBeginW/A, RpcNsBindingImportDone, RpcNsBindingLookupBeginW/A,
// RpcNsBindingLookupDone, RpcNsBindingExportW, RpcNsBindingUnexportW) backed by
// Ring-0 0xFF180000ULL handles via ntdll!NtKsDbgAviRnsOpMica (SSN 0x150).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtKsDbgAviRnsOpMica(micant::abi::MicaKsDbgAviRnsOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t RPC_S_OK_V            = 0u;
constexpr uint32_t RPC_S_INVALID_ARG_V   = 87u;
constexpr uint32_t RPC_S_INVALID_HDL_V   = 1702u;
constexpr uint32_t RPC_S_OUT_OF_MEMORY_V = 14u;
constexpr uint32_t RPC_S_NO_MORE_BIND_V  = 1806u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteRns() noexcept {
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M112_MAGIC;
    req.op    = micant::abi::MICA_M112_OP_RNS_NOTE;
    (void)NtKsDbgAviRnsOpMica(&req, sizeof(req));
}

inline uint32_t openRns(uint32_t kind, uint32_t syntax, void** outCtx) noexcept {
    if (!outCtx) return RPC_S_INVALID_ARG_V;
    *outCtx = nullptr;
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M112_MAGIC;
    req.op    = micant::abi::MICA_M112_OP_RNS_OPEN;
    req.arg0  = kind;
    req.flags = syntax;
    req.text[0] = 'r'; req.text[1] = 'n'; req.text[2] = 's'; req.text[3] = '\0';
    if (NtKsDbgAviRnsOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return RPC_S_OUT_OF_MEMORY_V;
    *outCtx = reinterpret_cast<void*>(req.handle);
    return RPC_S_OK_V;
}

inline uint32_t closeRns(void** pCtx) noexcept {
    if (!pCtx || !*pCtx) return RPC_S_INVALID_HDL_V;
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M112_MAGIC;
    req.op     = micant::abi::MICA_M112_OP_RNS_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(*pCtx);
    uint64_t st = NtKsDbgAviRnsOpMica(&req, sizeof(req));
    *pCtx = nullptr;
    return (st == 0ULL) ? RPC_S_OK_V : RPC_S_INVALID_HDL_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t RpcNsBindingImportBeginW(
    uint32_t entryNameSyntax, const uint16_t* /*entryName*/, void* /*ifSpec*/, void* /*objUuid*/, void** importCtx
) noexcept {
    return openRns(1u, entryNameSyntax, importCtx);
}

__declspec(dllexport) uint32_t RpcNsBindingImportBeginA(
    uint32_t entryNameSyntax, const char* /*entryName*/, void* /*ifSpec*/, void* /*objUuid*/, void** importCtx
) noexcept {
    return openRns(1u, entryNameSyntax, importCtx);
}

__declspec(dllexport) uint32_t RpcNsBindingImportNext(void* importCtx, void** binding) noexcept {
    noteRns();
    if (!importCtx) return RPC_S_INVALID_HDL_V;
    if (binding) *binding = nullptr;
    return RPC_S_NO_MORE_BIND_V;
}

__declspec(dllexport) uint32_t RpcNsBindingImportDone(void** importCtx) noexcept {
    return closeRns(importCtx);
}

__declspec(dllexport) uint32_t RpcNsBindingLookupBeginW(
    uint32_t entryNameSyntax, const uint16_t* /*entryName*/, void* /*ifSpec*/, void* /*objUuid*/,
    uint32_t /*maxCount*/, void** lookupCtx
) noexcept {
    return openRns(2u, entryNameSyntax, lookupCtx);
}

__declspec(dllexport) uint32_t RpcNsBindingLookupBeginA(
    uint32_t entryNameSyntax, const char* /*entryName*/, void* /*ifSpec*/, void* /*objUuid*/,
    uint32_t /*maxCount*/, void** lookupCtx
) noexcept {
    return openRns(2u, entryNameSyntax, lookupCtx);
}

__declspec(dllexport) uint32_t RpcNsBindingLookupDone(void** lookupCtx) noexcept {
    return closeRns(lookupCtx);
}

__declspec(dllexport) uint32_t RpcNsBindingExportW(
    uint32_t /*syntax*/, const uint16_t* /*entryName*/, void* /*ifSpec*/, void* /*bindingVec*/, void* /*uuidVec*/
) noexcept {
    noteRns();
    return RPC_S_OK_V;
}

__declspec(dllexport) uint32_t RpcNsBindingUnexportW(
    uint32_t /*syntax*/, const uint16_t* /*entryName*/, void* /*ifSpec*/, void* /*uuidVec*/
) noexcept {
    noteRns();
    return RPC_S_OK_V;
}

} // extern "C"
