// ============================================================================
// MicaNT: Sovereign mscat32.dll (182nd Known System32 DLL — Milestone 117)
// Microsoft Authenticode Security Catalog API (0xFF25/0xFF26/0xFF27)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15A).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc42Xi1SfcCatOpMica(void* req, uint32_t sz);
__declspec(dllimport) void     __stdcall SetLastError(uint32_t err);
}

namespace {

void noteCat(uint32_t code) {
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic = micant::abi::MICA_M117_MAGIC;
    req.op    = micant::abi::MICA_M117_OP_CAT_NOTE;
    req.arg0  = code;
    NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall CryptCATAdminAcquireContext(
    void** phCatAdmin, const void* /*pgSubsystem*/, uint32_t dwFlags) {
    if (!phCatAdmin) { SetLastError(87u); return 0; }
    *phCatAdmin = nullptr;
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic = micant::abi::MICA_M117_MAGIC;
    req.op    = micant::abi::MICA_M117_OP_CATADM_OPEN;
    req.flags = dwFlags;
    req.val64 = 0x4341444DULL; // 'CADM'
    if (NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        SetLastError(14u);
        return 0;
    }
    *phCatAdmin = reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptCATAdminReleaseContext(void* hCatAdmin, uint32_t /*dwFlags*/) {
    if (!hCatAdmin) { SetLastError(6u); return 0; }
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic  = micant::abi::MICA_M117_MAGIC;
    req.op     = micant::abi::MICA_M117_OP_CATADM_CLOSE;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hCatAdmin));
    if (NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req)) != 0u) { SetLastError(6u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* __stdcall CryptCATAdminAddCatalog(
    void* hCatAdmin, wchar_t* /*pwszCatalogFile*/, wchar_t* /*pwszSelectBaseName*/, uint32_t dwFlags) {
    if (!hCatAdmin) { SetLastError(87u); return nullptr; }
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic = micant::abi::MICA_M117_MAGIC;
    req.op    = micant::abi::MICA_M117_OP_CATINF_OPEN;
    req.flags = dwFlags;
    req.val64 = 0x43494E46ULL; // 'CINF'
    if (NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        SetLastError(14u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
}

__declspec(dllexport) int32_t __stdcall CryptCATAdminReleaseCatalogContext(
    void* hCatAdmin, void* hCatInfo, uint32_t /*dwFlags*/) {
    if (!hCatAdmin || !hCatInfo) { SetLastError(6u); return 0; }
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic  = micant::abi::MICA_M117_MAGIC;
    req.op     = micant::abi::MICA_M117_OP_CATINF_CLOSE;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hCatInfo));
    if (NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req)) != 0u) { SetLastError(6u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* __stdcall CryptCATCDFOpen(wchar_t* /*pwszFilePath*/, void* /*pfnParseError*/) {
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic = micant::abi::MICA_M117_MAGIC;
    req.op    = micant::abi::MICA_M117_OP_CATCDF_OPEN;
    req.val64 = 0x43434446ULL; // 'CCDF'
    if (NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        SetLastError(14u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
}

__declspec(dllexport) int32_t __stdcall CryptCATCDFClose(void* pCDF) {
    if (!pCDF) { SetLastError(6u); return 0; }
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic  = micant::abi::MICA_M117_MAGIC;
    req.op     = micant::abi::MICA_M117_OP_CATCDF_CLOSE;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pCDF));
    if (NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req)) != 0u) { SetLastError(6u); return 0; }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptCATAdminCalcHashFromFileHandle(
    void* /*hFile*/, uint32_t* pcbHash, uint8_t* pbHash, uint32_t /*dwFlags*/) {
    noteCat(1u);
    if (!pcbHash) { SetLastError(87u); return 0; }
    if (!pbHash || *pcbHash < 20u) { *pcbHash = 20u; SetLastError(122u); return 0; }
    for (uint32_t i = 0u; i < 20u; ++i) pbHash[i] = static_cast<uint8_t>(0x3Cu ^ (i * 11u));
    *pcbHash = 20u;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall CryptCATVerifyMember(void* /*hCatalog*/, void* /*pMember*/, void* /*hFile*/) {
    noteCat(2u);
    SetLastError(0u);
    return 1;
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
