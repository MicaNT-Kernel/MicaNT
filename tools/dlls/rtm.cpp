// ============================================================================
// MicaNT: Sovereign System32\rtm.dll (163rd Known DLL — Milestone 113)
// Zero direct syscalls! Implements Routing Table Manager v2 API
// (RtmRegisterEntity/RtmDeregisterEntity/RtmCreateDestEnum/RtmDeleteEnumHandle/
// RtmGetRegisteredEntities/RtmReleaseEntities) backed by Ring-0 0xFF19/0xFF1B
// handles via ntdll!NtRtmPatMapiXi9OpMica (SSN 0x152).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtRtmPatMapiXi9OpMica(micant::abi::MicaRtmPatMapiXi9OpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t NO_ERROR_V          = 0u;
constexpr uint32_t ERROR_INVALID_PARAM = 87u;
constexpr uint32_t ERROR_INVALID_HDL   = 6u;
constexpr uint32_t ERROR_OUTOFMEMORY_V = 14u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteRtm() noexcept {
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M113_MAGIC;
    req.op    = micant::abi::MICA_M113_OP_RTM_NOTE;
    (void)NtRtmPatMapiXi9OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t RtmRegisterEntity(
    void* entityInfo, void* /*exportMethods*/, void* /*eventCb*/, int32_t /*reserveOpaque*/,
    void* regnProfile, void** rtmRegHandle
) noexcept {
    if (!entityInfo || !rtmRegHandle) return ERROR_INVALID_PARAM;
    *rtmRegHandle = nullptr;
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M113_MAGIC;
    req.op    = micant::abi::MICA_M113_OP_RTM_OPEN;
    req.arg0  = 1u;
    req.text[0] = 'r'; req.text[1] = 't'; req.text[2] = 'm'; req.text[3] = '\0';
    if (NtRtmPatMapiXi9OpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return ERROR_OUTOFMEMORY_V;
    if (regnProfile) {
        auto* p = static_cast<uint32_t*>(regnProfile);
        p[0] = 64u; // MaxNextHopsInRoute
        p[1] = 16u; // MaxHandlesInEnum
        p[2] = 0x00000003u; // ViewsSupported
        p[3] = 2u;  // NumberOfViews
    }
    *rtmRegHandle = reinterpret_cast<void*>(req.handle);
    return NO_ERROR_V;
}

__declspec(dllexport) uint32_t RtmDeregisterEntity(void* rtmRegHandle) noexcept {
    if (!rtmRegHandle) return ERROR_INVALID_HDL;
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M113_MAGIC;
    req.op     = micant::abi::MICA_M113_OP_RTM_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(rtmRegHandle);
    return (NtRtmPatMapiXi9OpMica(&req, sizeof(req)) == 0ULL) ? NO_ERROR_V : ERROR_INVALID_HDL;
}

__declspec(dllexport) uint32_t RtmCreateDestEnum(
    void* rtmRegHandle, uint32_t targetViews, uint32_t enumFlags, void* /*netAddress*/,
    uint32_t /*protocolId*/, void** rtmEnumHandle
) noexcept {
    if (!rtmRegHandle || !rtmEnumHandle) return ERROR_INVALID_PARAM;
    *rtmEnumHandle = nullptr;
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M113_MAGIC;
    req.op    = micant::abi::MICA_M113_OP_RTME_OPEN;
    req.arg0  = targetViews;
    req.flags = enumFlags;
    req.text[0] = 'r'; req.text[1] = 'e'; req.text[2] = '\0';
    if (NtRtmPatMapiXi9OpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return ERROR_OUTOFMEMORY_V;
    *rtmEnumHandle = reinterpret_cast<void*>(req.handle);
    return NO_ERROR_V;
}

__declspec(dllexport) uint32_t RtmDeleteEnumHandle(void* rtmRegHandle, void* enumHandle) noexcept {
    if (!rtmRegHandle || !enumHandle) return ERROR_INVALID_HDL;
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M113_MAGIC;
    req.op     = micant::abi::MICA_M113_OP_RTME_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(enumHandle);
    return (NtRtmPatMapiXi9OpMica(&req, sizeof(req)) == 0ULL) ? NO_ERROR_V : ERROR_INVALID_HDL;
}

__declspec(dllexport) uint32_t RtmGetRegisteredEntities(
    void* rtmRegHandle, uint32_t /*maxHandles*/, uint32_t* numHandles, void** /*handles*/, void* /*infos*/
) noexcept {
    noteRtm();
    if (!rtmRegHandle || !numHandles) return ERROR_INVALID_PARAM;
    *numHandles = 0u;
    return NO_ERROR_V;
}

__declspec(dllexport) uint32_t RtmReleaseEntities(void* rtmRegHandle, uint32_t /*numHandles*/, void** /*handles*/) noexcept {
    noteRtm();
    return rtmRegHandle ? NO_ERROR_V : ERROR_INVALID_HDL;
}

} // extern "C"
