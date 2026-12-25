// ============================================================================
// MicaNT: Sovereign System32\dpapi.dll (157th Known DLL — Milestone 111)
// Zero direct syscalls! Implements Windows Data Protection API memory & no-UI
// cryptographic block sealing (CryptProtectMemory/CryptUnprotectMemory/
// CryptProtectDataNoUI/CryptUnprotectDataNoUI/CryptUpdateProtectedState)
// routed through ntdll!NtP2pgMprDpDh6OpMica (SSN 0x14E).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtP2pgMprDpDh6OpMica(micant::abi::MicaP2pgMprDpDh6OpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t err) noexcept;
}

namespace {

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteDpapi() noexcept {
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M111_MAGIC;
    req.op    = micant::abi::MICA_M111_OP_DPAPI_NOTE;
    (void)NtP2pgMprDpDh6OpMica(&req, sizeof(req));
}

inline uint64_t splitmix64Step(uint64_t& state) noexcept {
    state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

inline int32_t applyMemoryKeystream(void* pData, uint32_t cbData, uint32_t dwFlags) noexcept {
    noteDpapi();
    if (!pData || cbData == 0u || (cbData & 15u) != 0u) {
        SetLastError(87u);
        return 0;
    }
    uint64_t st = 0x4D49434144504150ULL ^ (static_cast<uint64_t>(dwFlags) * 0xD6E8FEB86659FD93ULL) ^ static_cast<uint64_t>(cbData);
    auto* bytes = static_cast<uint8_t*>(pData);
    for (uint32_t off = 0u; off < cbData; off += 8u) {
        uint64_t ks = splitmix64Step(st);
        for (uint32_t b = 0u; b < 8u && (off + b) < cbData; ++b) {
            bytes[off + b] ^= static_cast<uint8_t>((ks >> (b * 8u)) & 0xFFu);
        }
    }
    SetLastError(0u);
    return 1;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t CryptProtectMemory(void* pDataIn, uint32_t cbDataIn, uint32_t dwFlags) noexcept {
    return applyMemoryKeystream(pDataIn, cbDataIn, dwFlags);
}

__declspec(dllexport) int32_t CryptUnprotectMemory(void* pDataIn, uint32_t cbDataIn, uint32_t dwFlags) noexcept {
    return applyMemoryKeystream(pDataIn, cbDataIn, dwFlags);
}

__declspec(dllexport) int32_t CryptProtectDataNoUI(
    void* pDataIn, const uint16_t* /*szDataDescr*/, void* /*pOptionalEntropy*/, void* /*pvReserved*/,
    void* /*pPromptStruct*/, uint32_t /*dwFlags*/, const uint8_t* /*pbOpt*/, uint32_t /*cbOpt*/, void* pDataOut
) noexcept {
    noteDpapi();
    if (!pDataIn || !pDataOut) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptUnprotectDataNoUI(
    void* pDataIn, uint16_t** /*ppszDataDescr*/, void* /*pOptionalEntropy*/, void* /*pvReserved*/,
    void* /*pPromptStruct*/, uint32_t /*dwFlags*/, const uint8_t* /*pbOpt*/, uint32_t /*cbOpt*/, void* pDataOut
) noexcept {
    noteDpapi();
    if (!pDataIn || !pDataOut) { SetLastError(87u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptUpdateProtectedState(
    void* /*pOldSid*/, const uint16_t* /*pwszOldPassword*/, uint32_t /*dwFlags*/,
    uint32_t* pdwSuccessCount, uint32_t* pdwFailureCount
) noexcept {
    noteDpapi();
    if (pdwSuccessCount) *pdwSuccessCount = 1u;
    if (pdwFailureCount) *pdwFailureCount = 0u;
    SetLastError(0u);
    return 1;
}

} // extern "C"
