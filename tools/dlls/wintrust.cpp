/**
 * @file wintrust.cpp
 * @brief Sovereign Windows NT x64 Authenticode & Catalog Verification DLL
 *        (C:\Windows\System32\wintrust.dll, 34th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, backed by Ring-0
 * BareMetalDnsTrust77Engine (SSN 0x10A) + live Ring-0 SHA-256 / RFC 8032 Ed25519 Code Integrity.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dns_trust77.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll & kernel32.dll (0 Direct Syscalls!) ---
__declspec(dllimport) uint64_t NtDnsTrustOpMica(micant::abi::MicaDnsTrustOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) uint32_t SetFilePointer(void* hFile, int32_t lDistLow, int32_t* lpDistHigh, uint32_t dwMoveMethod) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuffer, uint32_t nBytes, uint32_t* lpRead, void* lpOverlapped) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t err) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

// ============================================================================
// Binary-Exact Win64 WinTrust / CryptCAT ABI Structs (Verified Against wintrust.h/mscat.h)
// ============================================================================

struct Win64Guid { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; };

struct Win64WintrustFileInfo {
    uint32_t       cbStruct;      // +0
    uint32_t       pad0;
    const wchar_t* pcwszFilePath; // +8
    void*          hFile;         // +16
    void*          pgKnownSubject;// +24
};
static_assert(sizeof(Win64WintrustFileInfo) == 32);

struct Win64WintrustData {
    uint32_t              cbStruct;            // +0
    uint32_t              pad0;
    void*                 pPolicyCallbackData; // +8
    void*                 pSIPClientData;      // +16
    uint32_t              dwUIChoice;          // +24
    uint32_t              fdwRevocationChecks; // +28
    uint32_t              dwUnionChoice;       // +32
    uint32_t              pad1;
    Win64WintrustFileInfo* pFile;              // +40
    uint32_t              dwStateAction;       // +48
    uint32_t              pad2;
    void*                 hWVTStateData;       // +56
    const wchar_t*        pwszURLReference;    // +64
    uint32_t              dwProvFlags;         // +72
    uint32_t              dwUIContext;         // +76
};
static_assert(sizeof(Win64WintrustData) == 80);

struct Win64CatalogInfo {
    uint32_t cbStruct;          // +0 (524)
    wchar_t  wszCatalogFile[260];// +4
};
static_assert(sizeof(Win64CatalogInfo) == 524);

struct Win64CryptProviderSigner {
    uint32_t cbStruct;
    uint32_t pad0;
    uint32_t trustStatus;
    uint32_t pad1;
    uint8_t  imageSha256[32];
    wchar_t  subjectName[64];
};

struct Win64CryptProviderData {
    uint32_t                 cbStruct;
    uint32_t                 trustStatus;
    Win64CryptProviderSigner signer;
};

struct Win64CatInfoHandle {
    uint32_t magic;
    char     catalogPath[128];
};

namespace {

static constexpr uint32_t HEAP_ZERO_MEM = 0x00000008u;
static constexpr uint32_t CATINFO_MAGIC = 0x43415437u; // 'CAT7'

// Pure Freestanding FIPS 180-4 SHA-256 (Bit-Exact Match with Ring-0 BareMetalCngCiEngine)
struct Sha256Ctx {
    uint32_t h[8];
    uint64_t totalBits;
    uint8_t  buf[64];
    size_t   bufLen;

    static constexpr uint32_t kK[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };

    static inline uint32_t rotr(uint32_t x, uint32_t n) noexcept { return (x >> n) | (x << (32u - n)); }

    void init() noexcept {
        h[0] = 0x6a09e667u; h[1] = 0xbb67ae85u; h[2] = 0x3c6ef372u; h[3] = 0xa54ff53au;
        h[4] = 0x510e527fu; h[5] = 0x9b05688cu; h[6] = 0x1f83d9abu; h[7] = 0x5be0cd19u;
        totalBits = 0ULL;
        bufLen    = 0u;
    }

    void compress(const uint8_t blk[64]) noexcept {
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(blk[i*4]) << 24) | (static_cast<uint32_t>(blk[i*4+1]) << 16) |
                   (static_cast<uint32_t>(blk[i*4+2]) << 8) | static_cast<uint32_t>(blk[i*4+3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15], 7u) ^ rotr(w[i-15], 18u) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2], 17u) ^ rotr(w[i-2], 19u)  ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1  = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            uint32_t ch  = (e & f) ^ ((~e) & g);
            uint32_t t1  = hh + S1 + ch + kK[i] + w[i];
            uint32_t S0  = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2  = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    void update(const uint8_t* data, size_t len) noexcept {
        totalBits += static_cast<uint64_t>(len) * 8ULL;
        size_t off = 0u;
        if (bufLen > 0u) {
            while (bufLen < 64u && off < len) buf[bufLen++] = data[off++];
            if (bufLen == 64u) { compress(buf); bufLen = 0u; }
        }
        while (off + 64u <= len) { compress(data + off); off += 64u; }
        while (off < len) buf[bufLen++] = data[off++];
    }

    void finalize(uint8_t out[32]) noexcept {
        buf[bufLen++] = 0x80u;
        if (bufLen > 56u) {
            while (bufLen < 64u) buf[bufLen++] = 0u;
            compress(buf);
            bufLen = 0u;
        }
        while (bufLen < 56u) buf[bufLen++] = 0u;
        for (int i = 7; i >= 0; --i) buf[bufLen++] = static_cast<uint8_t>((totalBits >> (i * 8)) & 0xFFu);
        compress(buf);
        for (int i = 0; i < 8; ++i) {
            out[i*4]   = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
            out[i*4+1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
            out[i*4+2] = static_cast<uint8_t>((h[i] >> 8)  & 0xFFu);
            out[i*4+3] = static_cast<uint8_t>(h[i] & 0xFFu);
        }
    }
};

static void WideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

static void AsciiToWide(const char* src, wchar_t* dst, size_t capChars) noexcept {
    if (!dst || capChars == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < capChars) {
            dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = L'\0';
}

static uint32_t CallRing0Status(micant::abi::MicaDnsTrustOpReq& req) noexcept {
    uint64_t st = NtDnsTrustOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) return 87u;
    return req.status;
}

} // namespace

// ============================================================================
// 1. Authenticode Verification (WinVerifyTrust, WinVerifyTrustEx, WTHelper*)
// ============================================================================

__declspec(dllexport) int32_t WinVerifyTrust(
    void* /*hwnd*/,
    const Win64Guid* pgActionID,
    Win64WintrustData* pWVTData
) noexcept {
    if (!pgActionID || !pWVTData || pWVTData->cbStruct < 64u) return static_cast<int32_t>(0x80070057u);

    // WTD_STATEACTION_CLOSE (2): release allocated state data cleanly
    if (pWVTData->dwStateAction == 2u) {
        if (pWVTData->hWVTStateData) {
            HeapFree(GetProcessHeap(), 0u, pWVTData->hWVTStateData);
            pWVTData->hWVTStateData = nullptr;
        }
        return 0;
    }

    if (pWVTData->dwUnionChoice != 1u /*WTD_CHOICE_FILE*/ || !pWVTData->pFile || !pWVTData->pFile->pcwszFilePath) {
        return static_cast<int32_t>(0x80070057u);
    }

    micant::abi::MicaDnsTrustOpReq req{};
    req.op = micant::abi::MICA_DT_OP_WIN_VERIFY_FILE;
    WideToAscii(pWVTData->pFile->pcwszFilePath, req.name, sizeof(req.name));
    uint32_t trustSt = CallRing0Status(req);

    if (pWVTData->dwStateAction == 1u /*WTD_STATEACTION_VERIFY*/) {
        auto* pd = static_cast<Win64CryptProviderData*>(
            HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(Win64CryptProviderData))
        );
        if (pd) {
            pd->cbStruct           = sizeof(Win64CryptProviderData);
            pd->trustStatus        = trustSt;
            pd->signer.cbStruct    = sizeof(Win64CryptProviderSigner);
            pd->signer.trustStatus = trustSt;
            memcpy(pd->signer.imageSha256, req.hash32, 32u);
            AsciiToWide((trustSt == 0u) ? "MicaNT Sovereign Kernel Root CA" : "Unsigned",
                        pd->signer.subjectName, 64u);
            pWVTData->hWVTStateData = pd;
        }
    }
    return static_cast<int32_t>(trustSt);
}

__declspec(dllexport) int32_t WinVerifyTrustEx(
    void* hwnd, const Win64Guid* pgActionID, Win64WintrustData* pWVTData
) noexcept {
    return WinVerifyTrust(hwnd, pgActionID, pWVTData);
}

__declspec(dllexport) Win64CryptProviderData* WTHelperProvDataFromStateData(void* hStateData) noexcept {
    return static_cast<Win64CryptProviderData*>(hStateData);
}

__declspec(dllexport) Win64CryptProviderSigner* WTHelperGetProvSignerFromChain(
    Win64CryptProviderData* pProvData, uint32_t idxSigner, int32_t /*fCounterSigner*/, uint32_t /*idxCounterSigner*/
) noexcept {
    if (!pProvData || idxSigner != 0u) return nullptr;
    return &pProvData->signer;
}

// ============================================================================
// 2. CryptCATAdmin* & Catalog Info APIs (Disjoint Ring-0 Handle Tag 0x68)
// ============================================================================

__declspec(dllexport) int32_t CryptCATAdminAcquireContext(
    void** phCatAdmin, const Win64Guid* /*pgSubsystem*/, uint32_t /*dwFlags*/
) noexcept {
    if (!phCatAdmin) { SetLastError(87u); return 0; }
    *phCatAdmin = nullptr;
    micant::abi::MicaDnsTrustOpReq req{};
    req.op = micant::abi::MICA_DT_OP_CAT_ACQUIRE;
    uint32_t err = CallRing0Status(req);
    if (err != 0u) { SetLastError(err); return 0; }
    *phCatAdmin = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptCATAdminAcquireContext2(
    void** phCatAdmin, const Win64Guid* pgSubsystem, const wchar_t* /*pwszHashAlgorithm*/,
    const void* /*pStrongHashPolicy*/, uint32_t dwFlags
) noexcept {
    return CryptCATAdminAcquireContext(phCatAdmin, pgSubsystem, dwFlags);
}

__declspec(dllexport) int32_t CryptCATAdminReleaseContext(void* hCatAdmin, uint32_t /*dwFlags*/) noexcept {
    if (!hCatAdmin) { SetLastError(6u); return 0; }
    micant::abi::MicaDnsTrustOpReq req{};
    req.op     = micant::abi::MICA_DT_OP_CAT_RELEASE;
    req.handle = reinterpret_cast<uint64_t>(hCatAdmin);
    uint32_t err = CallRing0Status(req);
    SetLastError(err);
    return (err == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t CryptCATAdminCalcHashFromFileHandle(
    void* hFile, uint32_t* pcbHash, uint8_t* pbHash, uint32_t /*dwFlags*/
) noexcept {
    if (!hFile || !pcbHash) { SetLastError(87u); return 0; }
    if (!pbHash || *pcbHash < 32u) {
        *pcbHash = 32u;
        SetLastError(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }

    auto* chunk = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 0u, 65536u));
    if (!chunk) { SetLastError(8u); return 0; }

    SetFilePointer(hFile, 0, nullptr, 0u /*FILE_BEGIN*/);
    Sha256Ctx sha{};
    sha.init();
    uint32_t totalBytes = 0u;
    for (;;) {
        uint32_t got = 0u;
        if (!ReadFile(hFile, chunk, 65536u, &got, nullptr) || got == 0u) break;
        sha.update(chunk, got);
        totalBytes += got;
    }
    HeapFree(GetProcessHeap(), 0u, chunk);
    if (totalBytes == 0u) { SetLastError(1006u); return 0; }

    sha.finalize(pbHash);
    *pcbHash = 32u;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptCATAdminCalcHashFromFileHandle2(
    void* /*hCatAdmin*/, void* hFile, uint32_t* pcbHash, uint8_t* pbHash, uint32_t dwFlags
) noexcept {
    return CryptCATAdminCalcHashFromFileHandle(hFile, pcbHash, pbHash, dwFlags);
}

__declspec(dllexport) void* CryptCATAdminEnumCatalogFromHash(
    void* hCatAdmin, const uint8_t* pbHash, uint32_t cbHash, uint32_t /*dwFlags*/, void** phPrevCatInfo
) noexcept {
    if (phPrevCatInfo && *phPrevCatInfo) {
        HeapFree(GetProcessHeap(), 0u, *phPrevCatInfo);
        *phPrevCatInfo = nullptr;
        SetLastError(1168u); // ERROR_NOT_FOUND (single catalog match)
        return nullptr;
    }
    if (!hCatAdmin || !pbHash || cbHash != 32u) { SetLastError(87u); return nullptr; }

    char catPath[128]{};
    micant::abi::MicaDnsTrustOpReq req{};
    req.op          = micant::abi::MICA_DT_OP_CAT_ENUM_BY_HASH;
    req.handle      = reinterpret_cast<uint64_t>(hCatAdmin);
    req.hashLen     = cbHash;
    memcpy(req.hash32, pbHash, 32u);
    req.outBufVa    = reinterpret_cast<uint64_t>(catPath);
    req.outBufBytes = sizeof(catPath);
    uint32_t err = CallRing0Status(req);
    if (err != 0u) { SetLastError(err); return nullptr; }

    auto* info = static_cast<Win64CatInfoHandle*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(Win64CatInfoHandle)));
    if (!info) { SetLastError(8u); return nullptr; }
    info->magic = CATINFO_MAGIC;
    memcpy(info->catalogPath, catPath, sizeof(info->catalogPath));
    SetLastError(0u);
    return info;
}

__declspec(dllexport) int32_t CryptCATAdminReleaseCatalogContext(
    void* /*hCatAdmin*/, void* hCatInfo, uint32_t /*dwFlags*/
) noexcept {
    if (!hCatInfo) { SetLastError(6u); return 0; }
    HeapFree(GetProcessHeap(), 0u, hCatInfo);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptCATCatalogInfoFromContext(
    void* hCatInfo, Win64CatalogInfo* psCatInfo, uint32_t /*dwFlags*/
) noexcept {
    if (!hCatInfo || !psCatInfo || psCatInfo->cbStruct < sizeof(Win64CatalogInfo)) {
        SetLastError(87u);
        return 0;
    }
    auto* info = static_cast<Win64CatInfoHandle*>(hCatInfo);
    if (info->magic != CATINFO_MAGIC) { SetLastError(6u); return 0; }
    AsciiToWide(info->catalogPath, psCatInfo->wszCatalogFile, 260u);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* CryptCATOpen(
    const wchar_t* pwszFileName, uint32_t /*fdwOpenFlags*/, void* /*hProv*/, uint32_t /*dwPublicVersion*/, uint32_t /*dwEncodingType*/
) noexcept {
    if (!pwszFileName) { SetLastError(87u); return reinterpret_cast<void*>(~static_cast<uintptr_t>(0u)); }
    auto* info = static_cast<Win64CatInfoHandle*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(Win64CatInfoHandle)));
    if (!info) { SetLastError(8u); return reinterpret_cast<void*>(~static_cast<uintptr_t>(0u)); }
    info->magic = CATINFO_MAGIC;
    WideToAscii(pwszFileName, info->catalogPath, sizeof(info->catalogPath));
    SetLastError(0u);
    return info;
}

__declspec(dllexport) int32_t CryptCATClose(void* hCatalog) noexcept {
    if (!hCatalog || hCatalog == reinterpret_cast<void*>(~static_cast<uintptr_t>(0u))) { SetLastError(6u); return 0; }
    HeapFree(GetProcessHeap(), 0u, hCatalog);
    SetLastError(0u);
    return 1;
}

} // extern "C"
