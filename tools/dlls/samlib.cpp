// ============================================================================
// MicaNT: Sovereign System32\samlib.dll (154th Known DLL — Milestone 110)
// Zero direct syscalls! Implements Windows Security Accounts Manager (SAM)
// client API (SamConnect/SamOpenDomain/SamOpenUser/SamCloseHandle/
// SamGetCompatibilityMode/SamFreeMemory) backed by Ring-0 0xFF120000ULL
// handles via ntdll!NtMfLanStiSamOpMica (SSN 0x14C).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtMfLanStiSamOpMica(micant::abi::MicaMfLanStiSamOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t STATUS_SUCCESS_V       = 0;
constexpr int32_t STATUS_INVALID_PARAM_V = static_cast<int32_t>(0xC000000Du);
constexpr int32_t STATUS_INVALID_HDL_V   = static_cast<int32_t>(0xC0000008u);
constexpr int32_t STATUS_NO_MEMORY_V     = static_cast<int32_t>(0xC0000017u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline int32_t openSamHandle(uint32_t kind, uint32_t access, void** outH) noexcept {
    if (!outH) return STATUS_INVALID_PARAM_V;
    *outH = nullptr;
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M110_MAGIC;
    req.op    = micant::abi::MICA_M110_OP_SAM_OPEN;
    req.arg0  = kind;
    req.flags = access;
    req.text[0] = 's'; req.text[1] = 'a'; req.text[2] = 'm'; req.text[3] = '\0';
    if (NtMfLanStiSamOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return STATUS_NO_MEMORY_V;
    *outH = reinterpret_cast<void*>(req.handle);
    return STATUS_SUCCESS_V;
}

inline void noteSam() noexcept {
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M110_MAGIC;
    req.op    = micant::abi::MICA_M110_OP_SAM_NOTE;
    (void)NtMfLanStiSamOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t SamConnect(
    void* /*serverName*/, void** serverHandle, uint32_t desiredAccess, void* /*objAttrs*/
) noexcept {
    return openSamHandle(1u, desiredAccess, serverHandle);
}

__declspec(dllexport) int32_t SamCloseHandle(void* samHandle) noexcept {
    if (!samHandle) return STATUS_INVALID_HDL_V;
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M110_MAGIC;
    req.op     = micant::abi::MICA_M110_OP_SAM_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(samHandle);
    return (NtMfLanStiSamOpMica(&req, sizeof(req)) == 0ULL) ? STATUS_SUCCESS_V : STATUS_INVALID_HDL_V;
}

__declspec(dllexport) int32_t SamOpenDomain(
    void* serverHandle, uint32_t desiredAccess, void* /*domainId*/, void** domainHandle
) noexcept {
    if (!serverHandle) return STATUS_INVALID_HDL_V;
    return openSamHandle(2u, desiredAccess, domainHandle);
}

__declspec(dllexport) int32_t SamOpenUser(
    void* domainHandle, uint32_t desiredAccess, uint32_t userId, void** userHandle
) noexcept {
    if (!domainHandle) return STATUS_INVALID_HDL_V;
    return openSamHandle(3u, desiredAccess ^ userId, userHandle);
}

__declspec(dllexport) int32_t SamGetCompatibilityMode(void* objectHandle, uint32_t* mode) noexcept {
    noteSam();
    if (!objectHandle || !mode) return STATUS_INVALID_PARAM_V;
    *mode = 2u; // SAM_COMPATIBILITY_MODE_NT5_NATIVE
    return STATUS_SUCCESS_V;
}

__declspec(dllexport) int32_t SamEnumerateDomainsInSamServer(
    void* serverHandle, uint32_t* enumCtx, void** buffer, uint32_t /*prefMaxLen*/, uint32_t* countReturned
) noexcept {
    noteSam();
    if (!serverHandle || !buffer || !countReturned) return STATUS_INVALID_PARAM_V;
    if (enumCtx) *enumCtx = 1u;
    void* mem = HeapAlloc(GetProcessHeap(), 0x00000008u, 32u);
    if (!mem) return STATUS_NO_MEMORY_V;
    *buffer = mem;
    *countReturned = 1u;
    return STATUS_SUCCESS_V;
}

__declspec(dllexport) int32_t SamFreeMemory(void* buffer) noexcept {
    noteSam();
    if (buffer) (void)HeapFree(GetProcessHeap(), 0u, buffer);
    return STATUS_SUCCESS_V;
}

} // extern "C"
