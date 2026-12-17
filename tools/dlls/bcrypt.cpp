/**
 * @file bcrypt.cpp
 * @brief Sovereign Freestanding Windows NT x64 CNG Cryptographic Primitives DLL
 *        (C:\Windows\System32\bcrypt.dll).
 *
 * Milestone 63:
 *   Zero direct syscalls! Imports ONLY `ntdll.dll` (`NtCngCryptoOpMica`, SSN 0xF1).
 *   Implements authentic Windows CNG exports:
 *     - BCryptOpenAlgorithmProvider / BCryptCloseAlgorithmProvider
 *     - BCryptCreateHash / BCryptHashData / BCryptFinishHash / BCryptDestroyHash / BCryptHash
 *     - BCryptGenerateSymmetricKey / BCryptDestroyKey / BCryptEncrypt / BCryptDecrypt
 *     - BCryptDeriveKeyPBKDF2 / BCryptDeriveKeyHkdfMica
 *     - BCryptVerifyEd25519Mica / BCryptGenRandom / BCryptQueryTelemetryMica
 *
 * Clean-Room ISO C++23. Zero host STL, zero external dependencies.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cng_ci.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtCngCryptoOpMica(micant::abi::MicaCngOpReq* req) noexcept;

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

// Canonical Windows BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO (GCM AEAD descriptor)
struct BcryptAeadInfo {
    uint32_t cbSize;
    uint32_t dwInfoVersion;
    uint8_t* pbNonce;
    uint32_t cbNonce;
    uint8_t* pbAuthData;
    uint32_t cbAuthData;
    uint8_t* pbTag;
    uint32_t cbTag;
    uint8_t* pbMacContext;
    uint32_t cbMacContext;
    uint32_t cbAAD;
    uint64_t cbData;
    uint32_t dwFlags;
};

wchar_t toUpperW(wchar_t c) noexcept {
    return (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - L'a' + L'A') : c;
}

bool eqW(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (toUpperW(*a) != toUpperW(*b)) return false;
        ++a; ++b;
    }
    return *a == 0 && *b == 0;
}

uint32_t parseAlgNameW(const wchar_t* name, uint32_t flags) noexcept {
    if (!name) return micant::abi::MICA_CNG_ALG_NONE;
    if (eqW(name, L"SHA256") || eqW(name, L"SHA-256")) {
        return (flags & micant::abi::MICA_BCRYPT_ALG_HANDLE_HMAC_FLAG)
            ? micant::abi::MICA_CNG_ALG_HMAC_SHA256
            : micant::abi::MICA_CNG_ALG_SHA256;
    }
    if (eqW(name, L"SHA512") || eqW(name, L"SHA-512")) return micant::abi::MICA_CNG_ALG_SHA512;
    if (eqW(name, L"HMAC-SHA256"))                     return micant::abi::MICA_CNG_ALG_HMAC_SHA256;
    if (eqW(name, L"AES") || eqW(name, L"AES-GCM"))    return micant::abi::MICA_CNG_ALG_AES_GCM;
    if (eqW(name, L"PBKDF2"))                          return micant::abi::MICA_CNG_ALG_PBKDF2;
    if (eqW(name, L"HKDF"))                            return micant::abi::MICA_CNG_ALG_HKDF;
    if (eqW(name, L"ED25519"))                         return micant::abi::MICA_CNG_ALG_ED25519;
    if (eqW(name, L"RNG"))                             return micant::abi::MICA_CNG_ALG_RNG;
    return micant::abi::MICA_CNG_ALG_NONE;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t BCryptOpenAlgorithmProvider(
    void** phAlgorithm,
    const wchar_t* pszAlgId,
    const wchar_t* /*pszImplementation*/,
    uint32_t dwFlags
) noexcept {
    if (!phAlgorithm || !pszAlgId) return static_cast<int32_t>(0xC000000Du);
    *phAlgorithm = nullptr;
    uint32_t algId = parseAlgNameW(pszAlgId, dwFlags);
    if (algId == micant::abi::MICA_CNG_ALG_NONE) return micant::abi::MICA_STATUS_CRYPTO_NOT_FOUND;

    micant::abi::MicaCngOpReq req{};
    req.op    = micant::abi::MICA_CNG_OP_OPEN_ALG;
    req.algId = algId;
    req.flags = dwFlags;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
    if (st == 0) *phAlgorithm = reinterpret_cast<void*>(req.handle);
    return st;
}

__declspec(dllexport) int32_t BCryptCloseAlgorithmProvider(void* hAlgorithm, uint32_t dwFlags) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op     = micant::abi::MICA_CNG_OP_CLOSE_ALG;
    req.handle = reinterpret_cast<uint64_t>(hAlgorithm);
    req.flags  = dwFlags;
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptCreateHash(
    void* hAlgorithm,
    void** phHash,
    uint8_t* /*pbHashObject*/,
    uint32_t /*cbHashObject*/,
    const uint8_t* pbSecret,
    uint32_t cbSecret,
    uint32_t dwFlags
) noexcept {
    if (!phHash) return static_cast<int32_t>(0xC000000Du);
    *phHash = nullptr;
    micant::abi::MicaCngOpReq req{};
    req.op           = micant::abi::MICA_CNG_OP_CREATE_HASH;
    req.handle       = reinterpret_cast<uint64_t>(hAlgorithm);
    req.flags        = dwFlags;
    req.keyOrSaltPtr = reinterpret_cast<uint64_t>(pbSecret);
    req.keyOrSaltLen = cbSecret;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
    if (st == 0) *phHash = reinterpret_cast<void*>(req.handle);
    return st;
}

__declspec(dllexport) int32_t BCryptHashData(
    void* hHash,
    const uint8_t* pbInput,
    uint32_t cbInput,
    uint32_t dwFlags
) noexcept {
    // Support arbitrarily large inputs by chunking in 4096-byte kernel frames!
    if (cbInput == 0u) return 0;
    if (!pbInput) return static_cast<int32_t>(0xC000000Du);
    uint32_t pos = 0u;
    while (pos < cbInput) {
        uint32_t chunk = (cbInput - pos < 4096u) ? (cbInput - pos) : 4096u;
        micant::abi::MicaCngOpReq req{};
        req.op     = micant::abi::MICA_CNG_OP_HASH_DATA;
        req.handle = reinterpret_cast<uint64_t>(hHash);
        req.flags  = dwFlags;
        req.inPtr  = reinterpret_cast<uint64_t>(pbInput + pos);
        req.inLen  = chunk;
        int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
        if (st != 0) return st;
        pos += chunk;
    }
    return 0;
}

__declspec(dllexport) int32_t BCryptFinishHash(
    void* hHash,
    uint8_t* pbOutput,
    uint32_t cbOutput,
    uint32_t dwFlags
) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op     = micant::abi::MICA_CNG_OP_FINISH_HASH;
    req.handle = reinterpret_cast<uint64_t>(hHash);
    req.flags  = dwFlags;
    req.outPtr = reinterpret_cast<uint64_t>(pbOutput);
    req.outCap = cbOutput;
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptDestroyHash(void* hHash) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op     = micant::abi::MICA_CNG_OP_DESTROY_HASH;
    req.handle = reinterpret_cast<uint64_t>(hHash);
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptHash(
    void* hAlgorithm,
    const uint8_t* pbSecret,
    uint32_t cbSecret,
    const uint8_t* pbInput,
    uint32_t cbInput,
    uint8_t* pbOutput,
    uint32_t cbOutput
) noexcept {
    void* hHash = nullptr;
    int32_t st = BCryptCreateHash(hAlgorithm, &hHash, nullptr, 0u, pbSecret, cbSecret, 0u);
    if (st != 0) return st;
    if (cbInput > 0u) {
        st = BCryptHashData(hHash, pbInput, cbInput, 0u);
        if (st != 0) { BCryptDestroyHash(hHash); return st; }
    }
    st = BCryptFinishHash(hHash, pbOutput, cbOutput, 0u);
    BCryptDestroyHash(hHash);
    return st;
}

__declspec(dllexport) int32_t BCryptGenerateSymmetricKey(
    void* hAlgorithm,
    void** phKey,
    uint8_t* /*pbKeyObject*/,
    uint32_t /*cbKeyObject*/,
    const uint8_t* pbSecret,
    uint32_t cbSecret,
    uint32_t dwFlags
) noexcept {
    if (!phKey) return static_cast<int32_t>(0xC000000Du);
    *phKey = nullptr;
    micant::abi::MicaCngOpReq req{};
    req.op           = micant::abi::MICA_CNG_OP_GEN_SYM_KEY;
    req.handle       = reinterpret_cast<uint64_t>(hAlgorithm);
    req.flags        = dwFlags;
    req.keyOrSaltPtr = reinterpret_cast<uint64_t>(pbSecret);
    req.keyOrSaltLen = cbSecret;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
    if (st == 0) *phKey = reinterpret_cast<void*>(req.handle);
    return st;
}

__declspec(dllexport) int32_t BCryptDestroyKey(void* hKey) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op     = micant::abi::MICA_CNG_OP_DESTROY_KEY;
    req.handle = reinterpret_cast<uint64_t>(hKey);
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptEncrypt(
    void* hKey,
    const uint8_t* pbInput,
    uint32_t cbInput,
    void* pPaddingInfo,
    uint8_t* /*pbIV*/,
    uint32_t /*cbIV*/,
    uint8_t* pbOutput,
    uint32_t cbOutput,
    uint32_t* pcbResult,
    uint32_t dwFlags
) noexcept {
    const auto* aead = static_cast<const BcryptAeadInfo*>(pPaddingInfo);
    if (!aead || !aead->pbNonce || !aead->pbTag) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaCngOpReq req{};
    req.op          = micant::abi::MICA_CNG_OP_ENCRYPT_AEAD;
    req.handle      = reinterpret_cast<uint64_t>(hKey);
    req.flags       = dwFlags;
    req.inPtr       = reinterpret_cast<uint64_t>(pbInput);
    req.inLen       = cbInput;
    req.outPtr      = reinterpret_cast<uint64_t>(pbOutput);
    req.outCap      = cbOutput;
    req.ivOrInfoPtr = reinterpret_cast<uint64_t>(aead->pbNonce);
    req.ivOrInfoLen = aead->cbNonce;
    req.aadPtr      = reinterpret_cast<uint64_t>(aead->pbAuthData);
    req.aadLen      = aead->cbAuthData;
    req.tagPtr      = reinterpret_cast<uint64_t>(aead->pbTag);
    req.tagLen      = aead->cbTag;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
    if (pcbResult) *pcbResult = req.outBytes;
    return st;
}

__declspec(dllexport) int32_t BCryptDecrypt(
    void* hKey,
    const uint8_t* pbInput,
    uint32_t cbInput,
    void* pPaddingInfo,
    uint8_t* /*pbIV*/,
    uint32_t /*cbIV*/,
    uint8_t* pbOutput,
    uint32_t cbOutput,
    uint32_t* pcbResult,
    uint32_t dwFlags
) noexcept {
    const auto* aead = static_cast<const BcryptAeadInfo*>(pPaddingInfo);
    if (!aead || !aead->pbNonce || !aead->pbTag) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaCngOpReq req{};
    req.op          = micant::abi::MICA_CNG_OP_DECRYPT_AEAD;
    req.handle      = reinterpret_cast<uint64_t>(hKey);
    req.flags       = dwFlags;
    req.inPtr       = reinterpret_cast<uint64_t>(pbInput);
    req.inLen       = cbInput;
    req.outPtr      = reinterpret_cast<uint64_t>(pbOutput);
    req.outCap      = cbOutput;
    req.ivOrInfoPtr = reinterpret_cast<uint64_t>(aead->pbNonce);
    req.ivOrInfoLen = aead->cbNonce;
    req.aadPtr      = reinterpret_cast<uint64_t>(aead->pbAuthData);
    req.aadLen      = aead->cbAuthData;
    req.tagPtr      = reinterpret_cast<uint64_t>(aead->pbTag);
    req.tagLen      = aead->cbTag;
    int32_t st = static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
    if (pcbResult) *pcbResult = req.outBytes;
    return st;
}

__declspec(dllexport) int32_t BCryptDeriveKeyPBKDF2(
    void* /*hPrf*/,
    const uint8_t* pbPassword,
    uint32_t cbPassword,
    const uint8_t* pbSalt,
    uint32_t cbSalt,
    uint64_t cIterations,
    uint8_t* pbDerivedKey,
    uint32_t cbDerivedKey,
    uint32_t dwFlags
) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op           = micant::abi::MICA_CNG_OP_PBKDF2;
    req.flags        = dwFlags;
    req.auxParam     = static_cast<uint32_t>(cIterations);
    req.inPtr        = reinterpret_cast<uint64_t>(pbPassword);
    req.inLen        = cbPassword;
    req.keyOrSaltPtr = reinterpret_cast<uint64_t>(pbSalt);
    req.keyOrSaltLen = cbSalt;
    req.outPtr       = reinterpret_cast<uint64_t>(pbDerivedKey);
    req.outCap       = cbDerivedKey;
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptDeriveKeyHkdfMica(
    const uint8_t* pbSalt,
    uint32_t cbSalt,
    const uint8_t* pbIkm,
    uint32_t cbIkm,
    const uint8_t* pbInfo,
    uint32_t cbInfo,
    uint8_t* pbOkm,
    uint32_t cbOkm
) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op           = micant::abi::MICA_CNG_OP_HKDF;
    req.inPtr        = reinterpret_cast<uint64_t>(pbIkm);
    req.inLen        = cbIkm;
    req.keyOrSaltPtr = reinterpret_cast<uint64_t>(pbSalt);
    req.keyOrSaltLen = cbSalt;
    req.ivOrInfoPtr  = reinterpret_cast<uint64_t>(pbInfo);
    req.ivOrInfoLen  = cbInfo;
    req.outPtr       = reinterpret_cast<uint64_t>(pbOkm);
    req.outCap       = cbOkm;
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptVerifyEd25519Mica(
    const uint8_t* pbSig64,
    const uint8_t* pbMsg,
    uint32_t cbMsg,
    const uint8_t* pbPubKey32
) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op           = micant::abi::MICA_CNG_OP_VERIFY_ED25519;
    req.inPtr        = reinterpret_cast<uint64_t>(pbMsg);
    req.inLen        = cbMsg;
    req.keyOrSaltPtr = reinterpret_cast<uint64_t>(pbPubKey32);
    req.keyOrSaltLen = 32u;
    req.ivOrInfoPtr  = reinterpret_cast<uint64_t>(pbSig64);
    req.ivOrInfoLen  = 64u;
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptGenRandom(
    void* /*hAlgorithm*/,
    uint8_t* pbBuffer,
    uint32_t cbBuffer,
    uint32_t dwFlags
) noexcept {
    micant::abi::MicaCngOpReq req{};
    req.op     = micant::abi::MICA_CNG_OP_GEN_RANDOM;
    req.flags  = dwFlags;
    req.outPtr = reinterpret_cast<uint64_t>(pbBuffer);
    req.outCap = cbBuffer;
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

__declspec(dllexport) int32_t BCryptQueryTelemetryMica(micant::abi::MicaCngCiTelemetry* outTel) noexcept {
    if (!outTel) return static_cast<int32_t>(0xC000000Du);
    micant::abi::MicaCngOpReq req{};
    req.op     = micant::abi::MICA_CNG_OP_QUERY_TELEMETRY;
    req.outPtr = reinterpret_cast<uint64_t>(outTel);
    req.outCap = sizeof(*outTel);
    return static_cast<int32_t>(static_cast<uint32_t>(NtCngCryptoOpMica(&req)));
}

} // extern "C"
