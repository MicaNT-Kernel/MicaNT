// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\bcryptprimitives.dll (217th Known DLL!)
// Windows CNG Cryptographic Primitives Library (ProcessPrng + Provider Interfaces)
// Disjoint Extended 16-Bit Handle Tag: 0xFF420000ULL (MICA_BCPRIM_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx938MfpBcprimXiuapOpMica(micant::abi::MicaDx938MfpBcprimXiuapOpReq* req, uint32_t reqLen) noexcept;

namespace {

static volatile uint64_t g_prngState = 0x9E3779B97F4A7C15ULL;

static uint64_t nextPrng64() noexcept {
    uint64_t x = __atomic_add_fetch(&g_prngState, 0x9E3779B97F4A7C15ULL, __ATOMIC_RELAXED);
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

} // namespace

__declspec(dllexport) int32_t ProcessPrng(uint8_t* pbData, size_t cbData) noexcept {
    if (!pbData && cbData > 0u) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_BCPRIM_NOTE;
    req.arg0  = static_cast<uint32_t>(cbData);
    (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
    size_t i = 0u;
    while (i < cbData) {
        uint64_t w = nextPrng64();
        if (w == 0ULL) w = 0xA5A55A5A12600217ULL;
        for (size_t b = 0u; b < 8u && i < cbData; ++b, ++i) {
            pbData[i] = static_cast<uint8_t>((w >> (b * 8u)) & 0xFFu);
        }
    }
    return 1; // TRUE (ProcessPrng returns BOOL=TRUE on Windows!)
}

__declspec(dllexport) int32_t GetHashInterface(
    const uint16_t* /*pszProviderName*/, const uint16_t* /*pszImplementation*/,
    void** ppFunctionTable, uint32_t dwFlags
) noexcept {
    if (!ppFunctionTable) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_BCPRIM_OPEN;
    req.val64 = 0x00010000ULL | dwFlags;
    uint64_t st = NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0xC000009Au);
    *ppFunctionTable = reinterpret_cast<void*>(req.handle);
    return 0;
}

__declspec(dllexport) int32_t GetCipherInterface(
    const uint16_t* /*pszProviderName*/, const uint16_t* /*pszImplementation*/,
    void** ppFunctionTable, uint32_t dwFlags
) noexcept {
    if (!ppFunctionTable) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_BCPRIM_OPEN;
    req.val64 = 0x00020000ULL | dwFlags;
    uint64_t st = NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0xC000009Au);
    *ppFunctionTable = reinterpret_cast<void*>(req.handle);
    return 0;
}

__declspec(dllexport) int32_t ClosePrimitiveHandleMica(void* hPrim) noexcept {
    if (!hPrim) return static_cast<int32_t>(0xC0000008u);
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic  = micant::abi::MICA_M126_MAGIC;
    req.op     = micant::abi::MICA_M126_OP_BCPRIM_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hPrim);
    return (NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req)) == 0ULL) ? 0 : static_cast<int32_t>(0xC0000008u);
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
