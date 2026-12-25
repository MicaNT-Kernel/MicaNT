// ============================================================================
// MicaNT: Sovereign System32\ksuser.dll (159th Known DLL — Milestone 112)
// Zero direct syscalls! Implements Windows Kernel Streaming (WDM KS) user
// handle factories (KsCreateClock/KsCreatePin/KsCreateAllocator/
// KsCreateTopologyNode + v2 variants) backed by Ring-0 0xFF160000ULL handles
// via ntdll!NtKsDbgAviRnsOpMica (SSN 0x150), closed via Win32 CloseHandle!
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtKsDbgAviRnsOpMica(micant::abi::MicaKsDbgAviRnsOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t ERROR_SUCCESS_V     = 0u;
constexpr uint32_t ERROR_INVALID_PARAM = 87u;
constexpr uint32_t ERROR_OUTOFMEMORY_V = 14u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline uint32_t openKsObj(uint32_t kind, uint32_t access, void** outHandle) noexcept {
    if (!outHandle) return ERROR_INVALID_PARAM;
    *outHandle = nullptr;
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M112_MAGIC;
    req.op    = micant::abi::MICA_M112_OP_KS_OPEN;
    req.arg0  = kind;
    req.flags = access;
    req.text[0] = 'k'; req.text[1] = 's'; req.text[2] = '\0';
    if (NtKsDbgAviRnsOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return ERROR_OUTOFMEMORY_V;
    *outHandle = reinterpret_cast<void*>(req.handle);
    return ERROR_SUCCESS_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t KsCreateClock(void* /*connHandle*/, void* /*clockCreate*/, void** clockHandle) noexcept {
    return openKsObj(1u, 0u, clockHandle);
}

__declspec(dllexport) uint32_t KsCreateClock2(void* /*connHandle*/, void* /*clockCreate*/, void** clockHandle) noexcept {
    return openKsObj(1u, 2u, clockHandle);
}

__declspec(dllexport) uint32_t KsCreatePin(void* /*filterHandle*/, void* /*connect*/, uint32_t desiredAccess, void** connHandle) noexcept {
    return openKsObj(2u, desiredAccess, connHandle);
}

__declspec(dllexport) uint32_t KsCreatePin2(void* /*filterHandle*/, void* /*connect*/, uint32_t desiredAccess, void** connHandle) noexcept {
    return openKsObj(2u, desiredAccess | 2u, connHandle);
}

__declspec(dllexport) uint32_t KsCreateAllocator(void* /*connHandle*/, void* /*allocFraming*/, void** allocHandle) noexcept {
    return openKsObj(3u, 0u, allocHandle);
}

__declspec(dllexport) uint32_t KsCreateAllocator2(void* /*connHandle*/, void* /*allocFraming*/, void** allocHandle) noexcept {
    return openKsObj(3u, 2u, allocHandle);
}

__declspec(dllexport) uint32_t KsCreateTopologyNode(void* /*parentHandle*/, void* /*nodeCreate*/, uint32_t desiredAccess, void** nodeHandle) noexcept {
    return openKsObj(4u, desiredAccess, nodeHandle);
}

__declspec(dllexport) uint32_t KsCreateTopologyNode2(void* /*parentHandle*/, void* /*nodeCreate*/, uint32_t desiredAccess, void** nodeHandle) noexcept {
    return openKsObj(4u, desiredAccess | 2u, nodeHandle);
}

} // extern "C"
