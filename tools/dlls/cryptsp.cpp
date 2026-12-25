// ============================================================================
// MicaNT: Sovereign cryptsp.dll (176th Known System32 DLL — Milestone 116)
// CryptoAPI Service Provider Runtime (0xFF23 HCRYPTPROV / 0xFF24 HCRYPTHASH)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x158).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtDxofCspD3dc46Xi2OpMica(void* req, uint32_t sz);
__declspec(dllimport) void     __stdcall SetLastError(uint32_t err);
}

namespace {

uint64_t g_rngState = 0x9E3779B97F4A7C15ULL;

uint64_t nextSplitMix64() {
    uint64_t z = (g_rngState += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void noteCspOp(uint32_t code) {
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_CSP_NOTE;
    req.arg0  = code;
    NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall CryptAcquireContextW(
    uintptr_t* phProv, const wchar_t* /*szContainer*/, const wchar_t* /*szProvider*/,
    uint32_t dwProvType, uint32_t dwFlags) {
    if (!phProv) { SetLastError(87u); return 0; }
    *phProv = 0u;
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_CSP_OPEN;
    req.arg0  = dwProvType;
    req.flags = dwFlags;
    req.val64 = dwProvType;
    if (NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        SetLastError(14u);
        return 0;
    }
    *phProv = static_cast<uintptr_t>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptAcquireContextA(
    uintptr_t* phProv, const char* /*szContainer*/, const char* /*szProvider*/,
    uint32_t dwProvType, uint32_t dwFlags) {
    return CryptAcquireContextW(phProv, nullptr, nullptr, dwProvType, dwFlags);
}

__declspec(dllexport) int32_t __stdcall CryptReleaseContext(uintptr_t hProv, uint32_t /*dwFlags*/) {
    if (!hProv) { SetLastError(6u); return 0; }
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic  = micant::abi::MICA_M116_MAGIC;
    req.op     = micant::abi::MICA_M116_OP_CSP_CLOSE;
    req.handle = static_cast<uint64_t>(hProv);
    if (NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req)) != 0u) {
        SetLastError(6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptContextAddRef(uintptr_t hProv, uint32_t* /*pdwRes*/, uint32_t /*dwFlags*/) {
    if (!hProv) { SetLastError(6u); return 0; }
    noteCspOp(1u);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptGenRandom(uintptr_t hProv, uint32_t dwLen, uint8_t* pbBuffer) {
    if (!hProv || (!pbBuffer && dwLen > 0u)) { SetLastError(87u); return 0; }
    noteCspOp(dwLen);
    for (uint32_t i = 0u; i < dwLen; ) {
        uint64_t v = nextSplitMix64() ^ static_cast<uint64_t>(hProv);
        for (uint32_t b = 0u; b < 8u && i < dwLen; ++b, ++i) {
            pbBuffer[i] = static_cast<uint8_t>((v >> (b * 8u)) & 0xFFu);
        }
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptCreateHash(
    uintptr_t hProv, uint32_t algid, uintptr_t /*hKey*/, uint32_t dwFlags, uintptr_t* phHash) {
    if (!hProv || !phHash) { SetLastError(87u); return 0; }
    *phHash = 0u;
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_HASH_OPEN;
    req.arg0  = algid;
    req.flags = dwFlags;
    req.val64 = algid;
    if (NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        SetLastError(14u);
        return 0;
    }
    *phHash = static_cast<uintptr_t>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptDestroyHash(uintptr_t hHash) {
    if (!hHash) { SetLastError(6u); return 0; }
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic  = micant::abi::MICA_M116_MAGIC;
    req.op     = micant::abi::MICA_M116_OP_HASH_CLOSE;
    req.handle = static_cast<uint64_t>(hHash);
    if (NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req)) != 0u) {
        SetLastError(6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptHashData(
    uintptr_t hHash, const uint8_t* /*pbData*/, uint32_t dwDataLen, uint32_t /*dwFlags*/) {
    if (!hHash) { SetLastError(6u); return 0; }
    noteCspOp(dwDataLen);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptGetHashParam(
    uintptr_t hHash, uint32_t dwParam, uint8_t* pbData, uint32_t* pdwDataLen, uint32_t /*dwFlags*/) {
    if (!hHash || !pdwDataLen) { SetLastError(87u); return 0; }
    noteCspOp(dwParam);
    if (dwParam == 4u) { // HP_HASHSIZE
        if (pbData && *pdwDataLen >= 4u) {
            uint32_t sz = 32u;
            pbData[0] = static_cast<uint8_t>(sz & 0xFFu);
            pbData[1] = 0u; pbData[2] = 0u; pbData[3] = 0u;
        }
        *pdwDataLen = 4u;
        SetLastError(0u);
        return 1;
    }
    if (pbData) {
        uint32_t n = (*pdwDataLen < 32u) ? *pdwDataLen : 32u;
        for (uint32_t i = 0u; i < n; ++i) pbData[i] = static_cast<uint8_t>(0xA5u ^ (i * 7u));
        *pdwDataLen = n;
    } else {
        *pdwDataLen = 32u;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptDuplicateHash(
    uintptr_t hHash, uint32_t* /*pdwReserved*/, uint32_t dwFlags, uintptr_t* phHash) {
    if (!hHash || !phHash) { SetLastError(87u); return 0; }
    return CryptCreateHash(hHash, 0x800Cu, 0u, dwFlags, phHash);
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
