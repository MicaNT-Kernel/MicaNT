// ============================================================================
// MicaNT: Sovereign System32 srclient.dll (114th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes System Restore point & snapshot lifecycle ops
// via ntdll!NtOleRtMgmtSrOpMica. Binary-exact #pragma pack(1) <srrestoreptapi.h>.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtOleRtMgmtSrOpMica(
    micant::abi::MicaOleRtMgmtSrOpReq* req,
    uint32_t reqLen
) noexcept;
}

namespace {

#pragma pack(push, 1)
struct MicaRestorePointInfoA {
    uint32_t dwEventType;
    uint32_t dwRestorePtType;
    int64_t  llSequenceNumber;
    char     szDescription[64];
};

struct MicaRestorePointInfoW {
    uint32_t dwEventType;
    uint32_t dwRestorePtType;
    int64_t  llSequenceNumber;
    uint16_t szDescription[256];
};

struct MicaStateMgrStatus {
    uint32_t nStatus;
    int64_t  llSequenceNumber;
};
#pragma pack(pop)

static_assert(sizeof(MicaRestorePointInfoA) == 80u, "RESTOREPOINTINFOA must be 80 bytes");
static_assert(sizeof(MicaRestorePointInfoW) == 528u, "RESTOREPOINTINFOW must be 528 bytes");
static_assert(sizeof(MicaStateMgrStatus) == 12u, "STATEMGRSTATUS must be 12 bytes");

void copyWideToAscii(char* dst, size_t cap, const uint16_t* src) noexcept {
    size_t i = 0;
    if (src) {
        while (i + 1u < cap && src[i] != 0u) {
            uint16_t c = src[i];
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

void copyAsciiBounded(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    if (src) { while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; ++i; } }
    dst[i] = '\0';
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t SRSetRestorePointW(
    MicaRestorePointInfoW* pRestorePtSpec,
    MicaStateMgrStatus* pSMgrStatus
) noexcept {
    if (!pRestorePtSpec || !pSMgrStatus) return 0;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_SR_SET_RP;
    req.arg0  = pRestorePtSpec->dwEventType;
    req.flags = pRestorePtSpec->dwRestorePtType;
    copyWideToAscii(req.text, sizeof(req.text), pRestorePtSpec->szDescription);
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL) {
        pSMgrStatus->nStatus = 87u;
        return 0;
    }
    pSMgrStatus->nStatus          = req.statusOut;
    pSMgrStatus->llSequenceNumber = static_cast<int64_t>(req.result0);
    return (req.statusOut == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t SRSetRestorePointA(
    MicaRestorePointInfoA* pRestorePtSpec,
    MicaStateMgrStatus* pSMgrStatus
) noexcept {
    if (!pRestorePtSpec || !pSMgrStatus) return 0;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_SR_SET_RP;
    req.arg0  = pRestorePtSpec->dwEventType;
    req.flags = pRestorePtSpec->dwRestorePtType;
    copyAsciiBounded(req.text, sizeof(req.text), pRestorePtSpec->szDescription);
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL) {
        pSMgrStatus->nStatus = 87u;
        return 0;
    }
    pSMgrStatus->nStatus          = req.statusOut;
    pSMgrStatus->llSequenceNumber = static_cast<int64_t>(req.result0);
    return (req.statusOut == 0u) ? 1 : 0;
}

__declspec(dllexport) uint32_t SRRemoveRestorePoint(uint32_t dwRPNum) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_SR_REMOVE_RP;
    req.arg0  = dwRPNum;
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL) return 87u;
    return req.statusOut;
}

__declspec(dllexport) uint32_t EnableSR(const uint16_t* /*pszDrive*/) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_SR_SET_STATE;
    req.arg0  = 1u;
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));
    return 0u;
}

__declspec(dllexport) uint32_t DisableSR(const uint16_t* /*pszDrive*/) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_SR_SET_STATE;
    req.arg0  = 0u;
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));
    return 0u;
}

__declspec(dllexport) uint32_t CreateSnapshot(const uint16_t* pszDrive, uint32_t dwFlags) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_SR_OPEN_SNAP;
    req.flags = dwFlags;
    copyWideToAscii(req.text, sizeof(req.text), pszDrive);
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 14u;
    // Immediately release internal snapshot handle after recording snapshot creation
    micant::abi::MicaOleRtMgmtSrOpReq creq{};
    creq.magic  = micant::abi::MICA_M100_MAGIC;
    creq.op     = micant::abi::MICA_M100_OP_SR_CLOSE_SNAP;
    creq.handle = req.handle;
    (void)NtOleRtMgmtSrOpMica(&creq, sizeof(creq));
    return 0u;
}

__declspec(dllexport) void* SRRegisterSnapshotCallback(const uint16_t* pszDrive) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_SR_OPEN_SNAP;
    copyWideToAscii(req.text, sizeof(req.text), pszDrive);
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) uint32_t SRUnregisterSnapshotCallback(void* hCallback) noexcept {
    if (!hCallback) return 6u;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic  = micant::abi::MICA_M100_MAGIC;
    req.op     = micant::abi::MICA_M100_OP_SR_CLOSE_SNAP;
    req.handle = reinterpret_cast<uint64_t>(hCallback);
    return (NtOleRtMgmtSrOpMica(&req, sizeof(req)) == 0ULL) ? 0u : 6u;
}

} // extern "C"
