/**
 * @file crypt32.cpp
 * @brief Sovereign Freestanding Windows NT x64 CryptoAPI, SID-Bound DPAPI,
 *        Certificate Store, Base64/Hex & Code Integrity DLL
 *        (C:\Windows\System32\crypt32.dll).
 *
 * Milestone 63:
 *   Zero direct syscalls! Imports ONLY `ntdll.dll` (`NtDpapiCertOpMica` 0xF2,
 *   `NtCodeIntegrityOpMica` 0xF3) and `kernel32.dll` (`LocalAlloc`, `LocalFree`,
 *   `SetLastError`).
 *   Exports authentic Windows CryptoAPI / DPAPI / CertStore / CI APIs:
 *     - CryptProtectData / CryptUnprotectData (LocalAlloc-owned DATA_BLOB)
 *     - CertOpenSystemStoreA / CertOpenSystemStoreW / CertCloseStore
 *     - CertEnumCertificatesInStore / CertFindCertificateInStore
 *     - CertVerifyCertificateChainPolicy / CertAddCertificateContextToStoreMica
 *     - CryptBinaryToStringA / CryptStringToBinaryA (RFC 4648 Base64 + Hex)
 *     - CiValidateImageFileMica / CiValidateImageBufferMica / CiQueryPolicyMica / CiSetPolicyMica
 *
 * Clean-Room ISO C++23. Zero host STL, zero external dependencies.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cng_ci.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtDpapiCertOpMica(micant::abi::MicaDpapiCertOpReq* req) noexcept;
__declspec(dllimport) uint64_t NtCodeIntegrityOpMica(micant::abi::MicaCiOpReq* req) noexcept;
__declspec(dllimport) void*    LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void*    LocalFree(void* hMem) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
}

namespace {

struct DataBlob {
    uint32_t cbData;
    uint8_t* pbData;
};

inline constexpr uint32_t LMEM_ZEROINIT             = 0x0040u;
inline constexpr uint32_t CRYPT_STRING_BASE64       = 0x00000001u;
inline constexpr uint32_t CRYPT_STRING_HEXRAW       = 0x0000000Cu;
inline constexpr uint32_t CERT_FIND_SHA1_OR_SHA256  = 0x00010000u;
inline constexpr uint32_t CERT_FIND_SUBJECT_STR_A   = 0x00070007u;

static constexpr char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static constexpr char kHex[] = "0123456789abcdef";

int b64Val(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int hexVal(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void copyStr(char* dst, const char* src, size_t maxLen) noexcept {
    size_t i = 0;
    if (src) {
        while (i + 1 < maxLen && src[i] != '\0') { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

void wideToAscii(char* dst, const wchar_t* src, size_t maxLen) noexcept {
    size_t i = 0;
    if (src) {
        while (i + 1 < maxLen && src[i] != 0) {
            dst[i] = static_cast<char>(src[i] & 0x7Fu);
            ++i;
        }
    }
    dst[i] = '\0';
}

uint32_t ntStatusToWin32(int32_t st) noexcept {
    uint32_t u = static_cast<uint32_t>(st);
    if (u == 0u) return 0u;
    if (u == 0xC000000Du) return 87u;    // ERROR_INVALID_PARAMETER
    if (u == 0xC0000008u) return 6u;     // ERROR_INVALID_HANDLE
    if (u == 0xC0000022u) return 5u;     // ERROR_ACCESS_DENIED
    if (u == 0xC0000061u) return 1314u;  // ERROR_PRIVILEGE_NOT_HELD
    if (u == 0xC0000023u) return 122u;   // ERROR_INSUFFICIENT_BUFFER
    if (u == 0xC000028Bu || u == 0xC000A002u) return 13u; // ERROR_INVALID_DATA
    if (u == 0xC0000428u) return 577u;   // ERROR_INVALID_IMAGE_HASH
    if (u == 0xC0000225u || u == 0xC0000034u) return 2u;  // ERROR_FILE_NOT_FOUND
    return 13u;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t CryptProtectData(
    const DataBlob* pDataIn,
    const wchar_t* /*szDataDescr*/,
    const DataBlob* pOptionalEntropy,
    void* /*pvReserved*/,
    void* /*pPromptStruct*/,
    uint32_t dwFlags,
    DataBlob* pDataOut
) noexcept {
    if (!pDataIn || !pDataIn->pbData || pDataIn->cbData == 0u || !pDataOut) {
        SetLastError(87u);
        return 0;
    }
    pDataOut->cbData = 0u;
    pDataOut->pbData = nullptr;

    uint32_t need = static_cast<uint32_t>(sizeof(micant::abi::MicaDpapiBlobHeader)) + pDataIn->cbData;
    auto* outBuf = static_cast<uint8_t*>(LocalAlloc(LMEM_ZEROINIT, need));
    if (!outBuf) {
        SetLastError(8u);
        return 0;
    }

    micant::abi::MicaDpapiCertOpReq req{};
    req.op         = micant::abi::MICA_DPAPI_OP_PROTECT;
    req.flags      = dwFlags;
    req.inPtr      = reinterpret_cast<uint64_t>(pDataIn->pbData);
    req.inLen      = pDataIn->cbData;
    req.entropyPtr = (pOptionalEntropy && pOptionalEntropy->pbData) ? reinterpret_cast<uint64_t>(pOptionalEntropy->pbData) : 0ULL;
    req.entropyLen = (pOptionalEntropy && pOptionalEntropy->pbData) ? pOptionalEntropy->cbData : 0u;
    req.outPtr     = reinterpret_cast<uint64_t>(outBuf);
    req.outCap     = need;

    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    if (st != 0) {
        LocalFree(outBuf);
        SetLastError(ntStatusToWin32(st));
        return 0;
    }
    pDataOut->cbData = req.outLen;
    pDataOut->pbData = outBuf;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptUnprotectData(
    const DataBlob* pDataIn,
    wchar_t** ppszDataDescr,
    const DataBlob* pOptionalEntropy,
    void* /*pvReserved*/,
    void* /*pPromptStruct*/,
    uint32_t dwFlags,
    DataBlob* pDataOut
) noexcept {
    if (ppszDataDescr) *ppszDataDescr = nullptr;
    if (!pDataIn || !pDataIn->pbData || pDataIn->cbData <= sizeof(micant::abi::MicaDpapiBlobHeader) || !pDataOut) {
        SetLastError(13u);
        return 0;
    }
    pDataOut->cbData = 0u;
    pDataOut->pbData = nullptr;

    uint32_t cap = pDataIn->cbData - static_cast<uint32_t>(sizeof(micant::abi::MicaDpapiBlobHeader));
    auto* outBuf = static_cast<uint8_t*>(LocalAlloc(LMEM_ZEROINIT, cap + 1u));
    if (!outBuf) {
        SetLastError(8u);
        return 0;
    }

    micant::abi::MicaDpapiCertOpReq req{};
    req.op         = micant::abi::MICA_DPAPI_OP_UNPROTECT;
    req.flags      = dwFlags;
    req.inPtr      = reinterpret_cast<uint64_t>(pDataIn->pbData);
    req.inLen      = pDataIn->cbData;
    req.entropyPtr = (pOptionalEntropy && pOptionalEntropy->pbData) ? reinterpret_cast<uint64_t>(pOptionalEntropy->pbData) : 0ULL;
    req.entropyLen = (pOptionalEntropy && pOptionalEntropy->pbData) ? pOptionalEntropy->cbData : 0u;
    req.outPtr     = reinterpret_cast<uint64_t>(outBuf);
    req.outCap     = cap;

    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    if (st != 0) {
        LocalFree(outBuf);
        SetLastError(ntStatusToWin32(st));
        return 0;
    }
    pDataOut->cbData = req.outLen;
    pDataOut->pbData = outBuf;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* CertOpenSystemStoreA(uint64_t /*hProv*/, const char* szSubsystemProtocol) noexcept {
    micant::abi::MicaDpapiCertOpReq req{};
    req.op = micant::abi::MICA_CERT_OP_OPEN_STORE;
    copyStr(req.storeName, szSubsystemProtocol ? szSubsystemProtocol : "ROOT", sizeof(req.storeName));
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    if (st != 0) {
        SetLastError(ntStatusToWin32(st));
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* CertOpenSystemStoreW(uint64_t hProv, const wchar_t* szSubsystemProtocol) noexcept {
    char ascii[32]{};
    wideToAscii(ascii, szSubsystemProtocol ? szSubsystemProtocol : L"ROOT", sizeof(ascii));
    return CertOpenSystemStoreA(hProv, ascii);
}

__declspec(dllexport) int32_t CertCloseStore(void* hCertStore, uint32_t dwFlags) noexcept {
    micant::abi::MicaDpapiCertOpReq req{};
    req.op     = micant::abi::MICA_CERT_OP_CLOSE_STORE;
    req.handle = reinterpret_cast<uint64_t>(hCertStore);
    req.flags  = dwFlags;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    SetLastError(ntStatusToWin32(st));
    return (st == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t CertEnumCertificatesInStoreMica(
    void* hCertStore,
    uint32_t index,
    micant::abi::MicaCertInfo* outCert
) noexcept {
    if (!outCert) { SetLastError(87u); return 0; }
    micant::abi::MicaDpapiCertOpReq req{};
    req.op     = micant::abi::MICA_CERT_OP_ENUM;
    req.handle = reinterpret_cast<uint64_t>(hCertStore);
    req.index  = index;
    req.outPtr = reinterpret_cast<uint64_t>(outCert);
    req.outCap = sizeof(*outCert);
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    SetLastError(ntStatusToWin32(st));
    return (st == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t CertFindCertificateInStoreMica(
    void* hCertStore,
    uint32_t dwFindType,
    const void* pvFindPara,
    micant::abi::MicaCertInfo* outCert
) noexcept {
    if (!pvFindPara || !outCert) { SetLastError(87u); return 0; }
    micant::abi::MicaDpapiCertOpReq req{};
    req.handle = reinterpret_cast<uint64_t>(hCertStore);
    req.outPtr = reinterpret_cast<uint64_t>(outCert);
    req.outCap = sizeof(*outCert);
    if (dwFindType == CERT_FIND_SHA1_OR_SHA256) {
        req.op    = micant::abi::MICA_CERT_OP_FIND_THUMBPRINT;
        req.inPtr = reinterpret_cast<uint64_t>(pvFindPara);
        req.inLen = 32u;
    } else if (dwFindType == CERT_FIND_SUBJECT_STR_A) {
        const char* s = static_cast<const char*>(pvFindPara);
        uint32_t n = 0u;
        while (s[n] != '\0' && n < 63u) ++n;
        req.op    = micant::abi::MICA_CERT_OP_FIND_SUBJECT;
        req.inPtr = reinterpret_cast<uint64_t>(s);
        req.inLen = n;
    } else {
        SetLastError(87u);
        return 0;
    }
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    SetLastError(ntStatusToWin32(st));
    return (st == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t CertVerifyCertificateChainPolicy(
    uint32_t certId,
    uint32_t* outVerified
) noexcept {
    micant::abi::MicaDpapiCertOpReq req{};
    req.op    = micant::abi::MICA_CERT_OP_VERIFY_CHAIN;
    req.index = certId;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    if (outVerified) *outVerified = req.verifiedOut;
    SetLastError(ntStatusToWin32(st));
    return (st == 0 && req.verifiedOut == 1u) ? 1 : 0;
}

__declspec(dllexport) int32_t CertAddCertificateContextToStoreMica(
    void* hCertStore,
    const micant::abi::MicaCertInfo* inCert,
    uint32_t* outCertId
) noexcept {
    if (!inCert) { SetLastError(87u); return 0; }
    micant::abi::MicaDpapiCertOpReq req{};
    req.op     = micant::abi::MICA_CERT_OP_ADD_CERT;
    req.handle = reinterpret_cast<uint64_t>(hCertStore);
    req.inPtr  = reinterpret_cast<uint64_t>(inCert);
    req.inLen  = sizeof(*inCert);
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtDpapiCertOpMica(&req)));
    if (outCertId) *outCertId = req.index;
    SetLastError(ntStatusToWin32(st));
    return (st == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t CryptBinaryToStringA(
    const uint8_t* pbBinary,
    uint32_t cbBinary,
    uint32_t dwFlags,
    char* pszString,
    uint32_t* pcchString
) noexcept {
    if (!pbBinary || !pcchString) { SetLastError(87u); return 0; }
    uint32_t mode = dwFlags & 0x0000FFFFu;
    if (mode == CRYPT_STRING_HEXRAW) {
        uint32_t need = cbBinary * 2u + 1u;
        if (!pszString) { *pcchString = need; return 1; }
        if (*pcchString < need) { *pcchString = need; SetLastError(122u); return 0; }
        for (uint32_t i = 0; i < cbBinary; ++i) {
            pszString[i * 2u + 0u] = kHex[(pbBinary[i] >> 4) & 0xFu];
            pszString[i * 2u + 1u] = kHex[pbBinary[i] & 0xFu];
        }
        pszString[cbBinary * 2u] = '\0';
        *pcchString = cbBinary * 2u;
        return 1;
    }
    if (mode == CRYPT_STRING_BASE64) {
        uint32_t outChars = ((cbBinary + 2u) / 3u) * 4u;
        uint32_t need = outChars + 1u;
        if (!pszString) { *pcchString = need; return 1; }
        if (*pcchString < need) { *pcchString = need; SetLastError(122u); return 0; }
        uint32_t o = 0u;
        for (uint32_t i = 0u; i < cbBinary; i += 3u) {
            uint32_t b0 = pbBinary[i];
            uint32_t b1 = (i + 1u < cbBinary) ? pbBinary[i + 1u] : 0u;
            uint32_t b2 = (i + 2u < cbBinary) ? pbBinary[i + 2u] : 0u;
            uint32_t tri = (b0 << 16) | (b1 << 8) | b2;
            pszString[o++] = kB64[(tri >> 18) & 0x3Fu];
            pszString[o++] = kB64[(tri >> 12) & 0x3Fu];
            pszString[o++] = (i + 1u < cbBinary) ? kB64[(tri >> 6) & 0x3Fu] : '=';
            pszString[o++] = (i + 2u < cbBinary) ? kB64[tri & 0x3Fu]        : '=';
        }
        pszString[o] = '\0';
        *pcchString = o;
        return 1;
    }
    SetLastError(87u);
    return 0;
}

__declspec(dllexport) int32_t CryptStringToBinaryA(
    const char* pszString,
    uint32_t cchString,
    uint32_t dwFlags,
    uint8_t* pbBinary,
    uint32_t* pcbBinary,
    uint32_t* pdwSkip,
    uint32_t* pdwFlags
) noexcept {
    if (!pszString || !pcbBinary) { SetLastError(87u); return 0; }
    if (pdwSkip)  *pdwSkip  = 0u;
    if (pdwFlags) *pdwFlags = dwFlags;
    if (cchString == 0u) {
        while (pszString[cchString] != '\0') ++cchString;
    }
    uint32_t mode = dwFlags & 0x0000FFFFu;
    if (mode == CRYPT_STRING_HEXRAW) {
        if ((cchString & 1u) != 0u) { SetLastError(13u); return 0; }
        uint32_t outLen = cchString / 2u;
        if (!pbBinary) { *pcbBinary = outLen; return 1; }
        if (*pcbBinary < outLen) { *pcbBinary = outLen; SetLastError(122u); return 0; }
        for (uint32_t i = 0; i < outLen; ++i) {
            int hi = hexVal(pszString[i * 2u]);
            int lo = hexVal(pszString[i * 2u + 1u]);
            if (hi < 0 || lo < 0) { SetLastError(13u); return 0; }
            pbBinary[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        *pcbBinary = outLen;
        return 1;
    }
    if (mode == CRYPT_STRING_BASE64) {
        uint32_t outIdx = 0u;
        uint32_t buf = 0u;
        uint32_t bits = 0u;
        for (uint32_t i = 0u; i < cchString; ++i) {
            char c = pszString[i];
            if (c == ' ' || c == '\r' || c == '\n' || c == '\t') continue;
            if (c == '=') break;
            int v = b64Val(c);
            if (v < 0) { SetLastError(13u); return 0; }
            buf = (buf << 6) | static_cast<uint32_t>(v);
            bits += 6u;
            if (bits >= 8u) {
                bits -= 8u;
                if (pbBinary) {
                    if (outIdx >= *pcbBinary) { SetLastError(122u); return 0; }
                    pbBinary[outIdx] = static_cast<uint8_t>((buf >> bits) & 0xFFu);
                }
                outIdx++;
            }
        }
        *pcbBinary = outIdx;
        return 1;
    }
    SetLastError(87u);
    return 0;
}

__declspec(dllexport) int32_t CiValidateImageFileMica(
    const char* imagePath,
    const char* sigPath,
    micant::abi::MicaCiValidateResult* outResult
) noexcept {
    if (!imagePath || !outResult) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaCiOpReq req{};
    req.op     = micant::abi::MICA_CI_OP_VALIDATE_FILE;
    req.outPtr = reinterpret_cast<uint64_t>(outResult);
    req.outCap = sizeof(*outResult);
    copyStr(req.imagePath, imagePath, sizeof(req.imagePath));
    if (sigPath) copyStr(req.sigPath, sigPath, sizeof(req.sigPath));
    return static_cast<int32_t>(static_cast<uint32_t>(NtCodeIntegrityOpMica(&req)));
}

__declspec(dllexport) int32_t CiValidateImageBufferMica(
    const uint8_t* imageBytes,
    uint32_t imageLen,
    const uint8_t* manifestBytes,
    uint32_t manifestLen,
    micant::abi::MicaCiValidateResult* outResult
) noexcept {
    if (!imageBytes || !outResult) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaCiOpReq req{};
    req.op     = micant::abi::MICA_CI_OP_VALIDATE_BUFFER;
    req.inPtr  = reinterpret_cast<uint64_t>(imageBytes);
    req.inLen  = imageLen;
    req.sigPtr = reinterpret_cast<uint64_t>(manifestBytes);
    req.sigLen = manifestLen;
    req.outPtr = reinterpret_cast<uint64_t>(outResult);
    req.outCap = sizeof(*outResult);
    return static_cast<int32_t>(static_cast<uint32_t>(NtCodeIntegrityOpMica(&req)));
}

__declspec(dllexport) int32_t CiQueryPolicyMica(uint32_t* outPolicy) noexcept {
    if (!outPolicy) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaCiOpReq req{};
    req.op = micant::abi::MICA_CI_OP_GET_POLICY;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtCodeIntegrityOpMica(&req)));
    if (st == 0) *outPolicy = req.policyOut;
    return st;
}

__declspec(dllexport) int32_t CiSetPolicyMica(uint32_t newPolicy) noexcept {
    micant::abi::MicaCiOpReq req{};
    req.op    = micant::abi::MICA_CI_OP_SET_POLICY;
    req.flags = newPolicy;
    return static_cast<int32_t>(static_cast<uint32_t>(NtCodeIntegrityOpMica(&req)));
}

} // extern "C"
