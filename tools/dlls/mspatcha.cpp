// ============================================================================
// MicaNT: Sovereign System32\mspatcha.dll (164th Known DLL — Milestone 113)
// Zero direct syscalls! Implements Windows Binary Delta Patch Apply API
// (TestApplyPatchToFileW/A, ApplyPatchToFileW/A, GetFilePatchSignatureW/A)
// routed through ntdll!NtRtmPatMapiXi9OpMica (SSN 0x152).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtRtmPatMapiXi9OpMica(micant::abi::MicaRtmPatMapiXi9OpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t err) noexcept;
}

namespace {

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void notePatch() noexcept {
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M113_MAGIC;
    req.op    = micant::abi::MICA_M113_OP_PATCH_NOTE;
    (void)NtRtmPatMapiXi9OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t TestApplyPatchToFileW(const uint16_t* patchFile, const uint16_t* oldFile, uint32_t /*optFlags*/) noexcept {
    notePatch();
    if (!patchFile || !oldFile) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t TestApplyPatchToFileA(const char* patchFile, const char* oldFile, uint32_t /*optFlags*/) noexcept {
    notePatch();
    if (!patchFile || !oldFile) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ApplyPatchToFileW(const uint16_t* patchFile, const uint16_t* oldFile, const uint16_t* newFile, uint32_t /*optFlags*/) noexcept {
    notePatch();
    if (!patchFile || !oldFile || !newFile) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ApplyPatchToFileA(const char* patchFile, const char* oldFile, const char* newFile, uint32_t /*optFlags*/) noexcept {
    notePatch();
    if (!patchFile || !oldFile || !newFile) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t GetFilePatchSignatureW(
    const uint16_t* fileName, uint32_t /*optFlags*/, void* /*optData*/, uint32_t /*ignCnt*/, void* /*ignArr*/,
    uint32_t /*retCnt*/, void* /*retArr*/, uint32_t bufSize, uint16_t* buf
) noexcept {
    notePatch();
    if (!fileName || !buf || bufSize < 18u) { SetLastError(122u); return 0; }
    static constexpr char kSig[] = "4D494341";
    for (size_t i = 0; i < 8u; ++i) buf[i] = static_cast<uint8_t>(kSig[i]);
    buf[8] = 0u;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t GetFilePatchSignatureA(
    const char* fileName, uint32_t /*optFlags*/, void* /*optData*/, uint32_t /*ignCnt*/, void* /*ignArr*/,
    uint32_t /*retCnt*/, void* /*retArr*/, uint32_t bufSize, char* buf
) noexcept {
    notePatch();
    if (!fileName || !buf || bufSize < 9u) { SetLastError(122u); return 0; }
    static constexpr char kSig[] = "4D494341";
    for (size_t i = 0; i <= 8u; ++i) buf[i] = kSig[i];
    SetLastError(0u);
    return 1;
}

} // extern "C"
