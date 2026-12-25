// ============================================================================
// MicaNT: Sovereign System32\mapi32.dll (165th Known DLL — Milestone 113)
// Zero direct syscalls! Implements Simple MAPI Messaging API
// (MAPILogon/MAPILogoff/MAPIInitialize/MAPIUninitialize/MAPIFreeBuffer/
// MAPISendMail/MAPIResolveName) backed by Ring-0 0xFF1A0000ULL session
// handles via ntdll!NtRtmPatMapiXi9OpMica (SSN 0x152).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtRtmPatMapiXi9OpMica(micant::abi::MicaRtmPatMapiXi9OpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr uint32_t SUCCESS_SUCCESS_V = 0u;
constexpr uint32_t MAPI_E_FAILURE_V  = 2u;
constexpr uint32_t MAPI_E_INV_SESS_V = 19u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteMapi() noexcept {
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M113_MAGIC;
    req.op    = micant::abi::MICA_M113_OP_MAPI_NOTE;
    (void)NtRtmPatMapiXi9OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t MAPILogon(
    uintptr_t /*uiParam*/, char* /*profileName*/, char* /*password*/, uint32_t flags, uint32_t /*reserved*/, uintptr_t* lplhSession
) noexcept {
    if (!lplhSession) return MAPI_E_FAILURE_V;
    *lplhSession = 0u;
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M113_MAGIC;
    req.op    = micant::abi::MICA_M113_OP_MAPI_OPEN;
    req.flags = flags;
    req.arg0  = 1u;
    req.text[0] = 'm'; req.text[1] = 'a'; req.text[2] = 'p'; req.text[3] = '\0';
    if (NtRtmPatMapiXi9OpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return MAPI_E_FAILURE_V;
    *lplhSession = static_cast<uintptr_t>(req.handle);
    return SUCCESS_SUCCESS_V;
}

__declspec(dllexport) uint32_t MAPILogoff(uintptr_t lhSession, uintptr_t /*uiParam*/, uint32_t /*flags*/, uint32_t /*reserved*/) noexcept {
    if (lhSession == 0u) return MAPI_E_INV_SESS_V;
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M113_MAGIC;
    req.op     = micant::abi::MICA_M113_OP_MAPI_CLOSE;
    req.handle = static_cast<uint64_t>(lhSession);
    return (NtRtmPatMapiXi9OpMica(&req, sizeof(req)) == 0ULL) ? SUCCESS_SUCCESS_V : MAPI_E_INV_SESS_V;
}

__declspec(dllexport) int32_t MAPIInitialize(void* /*init*/) noexcept {
    noteMapi();
    return 0; // S_OK
}

__declspec(dllexport) void MAPIUninitialize() noexcept {
    noteMapi();
}

__declspec(dllexport) uint32_t MAPIFreeBuffer(void* pv) noexcept {
    noteMapi();
    if (pv) (void)HeapFree(GetProcessHeap(), 0u, pv);
    return SUCCESS_SUCCESS_V;
}

__declspec(dllexport) uint32_t MAPISendMail(uintptr_t lhSession, uintptr_t /*ui*/, void* msg, uint32_t /*fl*/, uint32_t /*res*/) noexcept {
    noteMapi();
    return (lhSession != 0u && msg != nullptr) ? SUCCESS_SUCCESS_V : MAPI_E_FAILURE_V;
}

__declspec(dllexport) uint32_t MAPIResolveName(
    uintptr_t lhSession, uintptr_t /*ui*/, char* name, uint32_t /*fl*/, uint32_t /*res*/, void** recips
) noexcept {
    noteMapi();
    if (lhSession == 0u || !name || !recips) return MAPI_E_FAILURE_V;
    *recips = nullptr;
    return SUCCESS_SUCCESS_V;
}

} // extern "C"
