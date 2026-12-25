// ============================================================================
// MicaNT: Sovereign System32 davclnt.dll (117th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes WebDAV client auth registrations & cache ops
// via ntdll!NtTbsWscDavCscOpMica. Binary-exact <davclnt.h> ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtTbsWscDavCscOpMica(
    micant::abi::MicaTbsWscDavCscOpReq* req,
    uint32_t reqLen
) noexcept;
}

namespace {

void noteDavOp(uint32_t code) noexcept {
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_DAV_NOTE;
    req.arg0  = code;
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t DavRegisterAuthCallback(void* /*callback*/, uint32_t version) noexcept {
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic = micant::abi::MICA_M101_MAGIC;
    req.op    = micant::abi::MICA_M101_OP_DAV_REG;
    req.arg0  = version;
    if (NtTbsWscDavCscOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0u;
    return static_cast<uint32_t>(req.handle & 0xFFFFFFFFULL);
}

__declspec(dllexport) void DavUnregisterAuthCallback(uint32_t hCallback) noexcept {
    if (hCallback == 0u) return;
    micant::abi::MicaTbsWscDavCscOpReq req{};
    req.magic  = micant::abi::MICA_M101_MAGIC;
    req.op     = micant::abi::MICA_M101_OP_DAV_UNREG;
    req.handle = micant::abi::MICA_DAV_HANDLE_TAG | static_cast<uint64_t>(hCallback & 0x00FFFFFFu);
    (void)NtTbsWscDavCscOpMica(&req, sizeof(req));
}

__declspec(dllexport) uint32_t DavInvalidateCache(uint16_t* urlName) noexcept {
    if (!urlName) return 87u; // ERROR_INVALID_PARAMETER
    noteDavOp(1u);
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t DavCancelConnectionsToServer(uint16_t* lpName, int32_t /*fForce*/) noexcept {
    if (!lpName) return 87u;
    noteDavOp(2u);
    return 0u;
}

__declspec(dllexport) uint32_t DavGetTheLockOwnerOfTheFile(
    const uint16_t* fileName,
    uint16_t* lockOwnerName,
    uint32_t* lockOwnerNameLengthInBytes
) noexcept {
    if (!fileName || !lockOwnerNameLengthInBytes) return 87u;
    noteDavOp(3u);
    static constexpr char kOwner[] = "MicaNT\\Admin";
    constexpr uint32_t kBytes = static_cast<uint32_t>(sizeof(kOwner) * 2u);
    if (!lockOwnerName || *lockOwnerNameLengthInBytes < kBytes) {
        *lockOwnerNameLengthInBytes = kBytes;
        return 122u; // ERROR_INSUFFICIENT_BUFFER
    }
    for (size_t i = 0; i < sizeof(kOwner); ++i) {
        lockOwnerName[i] = static_cast<uint16_t>(static_cast<uint8_t>(kOwner[i]));
    }
    *lockOwnerNameLengthInBytes = kBytes;
    return 0u;
}

__declspec(dllexport) uint32_t DavSetCookieW(const uint16_t* serverName, const uint16_t* /*cookie*/) noexcept {
    if (!serverName) return 87u;
    noteDavOp(4u);
    return 0u;
}

} // extern "C"
