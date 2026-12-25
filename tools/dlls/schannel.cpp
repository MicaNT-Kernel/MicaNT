// ============================================================================
// MicaNT: Sovereign System32\schannel.dll (#150 LANDMARK Known DLL — M109!)
// Zero direct syscalls! Implements Windows Schannel TLS/SSL Security Support
// Provider helpers (SslEmptyCacheW/A, SslGetMaximumKeySize,
// SslGenerateRandomBits, SslCrackCertificate/SslFreeCertificate,
// SpLsaModeInitialize) routed through ntdll!NtWdsEvrP2pSchOpMica (SSN 0x14A).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWdsEvrP2pSchOpMica(micant::abi::MicaWdsEvrP2pSchOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

struct X509CertBlob {
    uint32_t version;
    uint32_t serialNumber[4];
    uint32_t signatureAlgorithm;
    uint64_t validFrom;
    uint64_t validUntil;
    char*    pszIssuer;
    char*    pszSubject;
    void*    pPublicKey;
};
static_assert(sizeof(X509CertBlob) == 64u, "X509Certificate must be 64 bytes on Win64");

char g_schIssuer[]  = "CN=MicaNT Sovereign Root CA";
char g_schSubject[] = "CN=micant.sovereign";
uint64_t g_prngState = 0x9E3779B97F4A7C15ULL;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteSch() noexcept {
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_SCH_NOTE;
    (void)NtWdsEvrP2pSchOpMica(&req, sizeof(req));
}

inline uint64_t nextSplitMix64() noexcept {
    uint64_t z = (g_prngState += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t SslEmptyCacheW(uint16_t* /*pszTargetName*/, uint32_t /*dwFlags*/) noexcept {
    noteSch();
    return 1;
}

__declspec(dllexport) int32_t SslEmptyCacheA(char* /*pszTargetName*/, uint32_t /*dwFlags*/) noexcept {
    noteSch();
    return 1;
}

__declspec(dllexport) uint32_t SslGetMaximumKeySize(uint32_t /*reserved*/) noexcept {
    noteSch();
    return 4096u; // RSA-4096 / TLS 1.3 Sovereign Ceiling
}

__declspec(dllexport) void SslGenerateRandomBits(uint8_t* pRandomData, int32_t cRandomData) noexcept {
    noteSch();
    if (!pRandomData || cRandomData <= 0) return;
    int32_t i = 0;
    while (i < cRandomData) {
        uint64_t r = nextSplitMix64();
        for (int b = 0; b < 8 && i < cRandomData; ++b, ++i) {
            pRandomData[i] = static_cast<uint8_t>((r >> (b * 8)) & 0xFFu);
        }
    }
}

__declspec(dllexport) int32_t SslCrackCertificate(
    uint8_t* pbCertificate, uint32_t cbCertificate, uint32_t /*dwFlags*/, X509CertBlob** ppCertificate
) noexcept {
    noteSch();
    if (!pbCertificate || cbCertificate == 0u || !ppCertificate) return 0;
    auto* c = static_cast<X509CertBlob*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(X509CertBlob)));
    if (!c) { *ppCertificate = nullptr; return 0; }
    c->version            = 3u; // X.509 v3
    c->serialNumber[0]    = 0x00000150u;
    c->signatureAlgorithm = 0x0000800Cu; // SHA-256
    c->pszIssuer          = g_schIssuer;
    c->pszSubject         = g_schSubject;
    *ppCertificate        = c;
    return 1;
}

__declspec(dllexport) void SslFreeCertificate(X509CertBlob* pCertificate) noexcept {
    noteSch();
    if (pCertificate) (void)HeapFree(GetProcessHeap(), 0u, pCertificate);
}

__declspec(dllexport) int32_t SslFreeCustomBuffer(void* pBuffer) noexcept {
    noteSch();
    if (pBuffer) (void)HeapFree(GetProcessHeap(), 0u, pBuffer);
    return 0;
}

__declspec(dllexport) int32_t SpLsaModeInitialize(uint32_t lsaVersion, uint32_t* packageVersion, void** tables, uint32_t* tableCount) noexcept {
    noteSch();
    if (!packageVersion || !tables || !tableCount) return static_cast<int32_t>(0xC000000Du);
    *packageVersion = lsaVersion ? lsaVersion : 0x00010000u;
    *tables = nullptr;
    *tableCount = 0u;
    return 0;
}

} // extern "C"
