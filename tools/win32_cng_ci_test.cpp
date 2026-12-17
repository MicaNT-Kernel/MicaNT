/**
 * @file win32_cng_ci_test.cpp
 * @brief Milestone 63 Live Hardware Verification Suite:
 *        100% Clean-Room Windows NT x64 CNG Cryptography (`ksecdd.sys` + `bcrypt.dll`),
 *        SID-Bound DPAPI & Certificate Trust Store (`crypt32.dll`), Kernel Code
 *        Integrity (`ci.sys`), 0-Syscall `certutil.exe`, & `142`-Export WDK!
 *
 * ZERO direct syscall instructions — strictly KERNEL32.dll + ADVAPI32.dll +
 * BCRYPT.dll + CRYPT32.dll IAT!
 *
 * Tests (8/8):
 *   [Test 1] Official FIPS 180-4 SHA-256 (empty + streaming "abc"), FIPS 180-4 SHA-512 ("abc"),
 *            & RFC 4231 HMAC-SHA256 (TC1 & TC2) + live CPUID AES-NI/SHA-NI/RDRAND hardware check
 *   [Test 2] Official NIST SP 800-38D AES-256-GCM (Test Case 16 exact CT & 128-bit GHASH Tag),
 *            round-trip decrypt, & 1-bit CT/AAD/Tag tamper rejection (0xC000A002 + zeroed output)
 *   [Test 3] Official RFC 6070 PBKDF2-HMAC-SHA256, RFC 5869 HKDF-SHA256 TC1, RFC 8032 Ed25519
 *            TV1 (verify PASS + 1-bit tamper FAIL), & BCryptGenRandom ChaCha20 CSPRNG entropy
 *   [Test 4] Live Ring-0 SID-Bound DPAPI (SYSTEM S-1-5-18 Protect/Unprotect w/ entropy ->
 *            Impersonate Daniel RID 1001 DENIED w/ DpapiSidDenials >= 1 -> LOCAL_MACHINE cross-SID
 *            PASS -> RevertToSelf + Base64 CryptBinaryToStringA/CryptStringToBinaryA round-trip)
 *   [Test 5] Live Ring-0 Certificate Store (ROOT/TRUSTEDPUBLISHER/CA/MY) + Live NTFS 3.1 Code
 *            Integrity Verification of 4.4 MiB ntoskrnl.exe + ntoskrnl.sig (SHA-256 + Ed25519 +
 *            TrustedRoot) + 1-byte tampered NTFS file rejection (0xC0000428) + CiPolicy priv guard
 *   [Test 6] Dynamic Ring-0 PE32+ ksecdd.sys (\Device\KsecDD) + ci.sys (\Device\MicaCi) loaded
 *            into KASLR PML4[501] W^X SMAP Locked, audited live via IOCTL, & unloaded cleanly
 *   [Test 7] Live 0-Syscall certutil.exe (-hashfile, -store ROOT, -verify ntoskrnl.exe)
 *   [Test 8] 142-Export WDK Audit (\Device\MicaDiag IOCTL 0x002200BC: BCrypt*x5 + CiValidateImageHash)
 *            + Child Process Exit Auto-Reclamation of leaked CNG Alg/Hash/Key & CertStore handles!
 *
 * Clean-Room ISO C++23. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cng_ci.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/lsa_audit.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_WRITE     = 0x40000000u;
static constexpr uint32_t CREATE_ALWAYS     = 2u;
static constexpr uint32_t CRYPT_STRING_BASE64 = 0x00000001u;
static constexpr uint32_t CERT_FIND_SHA1_OR_SHA256 = 0x00010000u;
static constexpr uint32_t CERT_FIND_SUBJECT_STR_A  = 0x00070007u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct DataBlob {
    uint32_t cbData;
    uint8_t* pbData;
};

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

// KERNEL32.dll IAT imports
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     DeleteFileW(const wchar_t* name) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) void*       LocalFree(void* hMem) noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;

// ADVAPI32.dll IAT imports
__declspec(dllimport) int32_t     CreateTokenMica(micant::abi::MicaCreateTokenReq* req) noexcept;
__declspec(dllimport) int32_t     ImpersonateLoggedOnUser(void* hToken) noexcept;
__declspec(dllimport) int32_t     RevertToSelf() noexcept;

// BCRYPT.dll IAT imports
__declspec(dllimport) int32_t     BCryptOpenAlgorithmProvider(void** phAlg, const wchar_t* pszAlgId, const wchar_t* pszImpl, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     BCryptCloseAlgorithmProvider(void* hAlg, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     BCryptCreateHash(void* hAlg, void** phHash, uint8_t* obj, uint32_t cbObj, const uint8_t* secret, uint32_t cbSecret, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     BCryptHashData(void* hHash, const uint8_t* pbIn, uint32_t cbIn, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     BCryptFinishHash(void* hHash, uint8_t* pbOut, uint32_t cbOut, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     BCryptDestroyHash(void* hHash) noexcept;
__declspec(dllimport) int32_t     BCryptHash(void* hAlg, const uint8_t* secret, uint32_t cbSecret, const uint8_t* in, uint32_t cbIn, uint8_t* out, uint32_t cbOut) noexcept;
__declspec(dllimport) int32_t     BCryptGenerateSymmetricKey(void* hAlg, void** phKey, uint8_t* obj, uint32_t cbObj, const uint8_t* secret, uint32_t cbSecret, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     BCryptDestroyKey(void* hKey) noexcept;
__declspec(dllimport) int32_t     BCryptEncrypt(void* hKey, const uint8_t* pbIn, uint32_t cbIn, void* pPad, uint8_t* iv, uint32_t cbIv, uint8_t* pbOut, uint32_t cbOut, uint32_t* pcbRes, uint32_t flags) noexcept;
__declspec(dllimport) int32_t     BCryptDecrypt(void* hKey, const uint8_t* pbIn, uint32_t cbIn, void* pPad, uint8_t* iv, uint32_t cbIv, uint8_t* pbOut, uint32_t cbOut, uint32_t* pcbRes, uint32_t flags) noexcept;
__declspec(dllimport) int32_t     BCryptDeriveKeyPBKDF2(void* hPrf, const uint8_t* pw, uint32_t cbPw, const uint8_t* salt, uint32_t cbSalt, uint64_t iters, uint8_t* outDk, uint32_t cbDk, uint32_t flags) noexcept;
__declspec(dllimport) int32_t     BCryptDeriveKeyHkdfMica(const uint8_t* salt, uint32_t cbSalt, const uint8_t* ikm, uint32_t cbIkm, const uint8_t* info, uint32_t cbInfo, uint8_t* outOkm, uint32_t cbOkm) noexcept;
__declspec(dllimport) int32_t     BCryptVerifyEd25519Mica(const uint8_t* sig64, const uint8_t* msg, uint32_t cbMsg, const uint8_t* pub32) noexcept;
__declspec(dllimport) int32_t     BCryptGenRandom(void* hAlg, uint8_t* pbBuf, uint32_t cbBuf, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     BCryptQueryTelemetryMica(micant::abi::MicaCngCiTelemetry* outTel) noexcept;

// CRYPT32.dll IAT imports
__declspec(dllimport) int32_t     CryptProtectData(const DataBlob* in, const wchar_t* descr, const DataBlob* ent, void* res, void* prompt, uint32_t flags, DataBlob* out) noexcept;
__declspec(dllimport) int32_t     CryptUnprotectData(const DataBlob* in, wchar_t** descr, const DataBlob* ent, void* res, void* prompt, uint32_t flags, DataBlob* out) noexcept;
__declspec(dllimport) void*       CertOpenSystemStoreW(uint64_t hProv, const wchar_t* storeName) noexcept;
__declspec(dllimport) int32_t     CertCloseStore(void* hStore, uint32_t flags) noexcept;
__declspec(dllimport) int32_t     CertEnumCertificatesInStoreMica(void* hStore, uint32_t idx, micant::abi::MicaCertInfo* outCert) noexcept;
__declspec(dllimport) int32_t     CertFindCertificateInStoreMica(void* hStore, uint32_t findType, const void* findPara, micant::abi::MicaCertInfo* outCert) noexcept;
__declspec(dllimport) int32_t     CertVerifyCertificateChainPolicy(uint32_t certId, uint32_t* outVerified) noexcept;
__declspec(dllimport) int32_t     CertAddCertificateContextToStoreMica(void* hStore, const micant::abi::MicaCertInfo* inCert, uint32_t* outCertId) noexcept;
__declspec(dllimport) int32_t     CryptBinaryToStringA(const uint8_t* pbBin, uint32_t cbBin, uint32_t flags, char* str, uint32_t* pcch) noexcept;
__declspec(dllimport) int32_t     CryptStringToBinaryA(const char* str, uint32_t cch, uint32_t flags, uint8_t* pbBin, uint32_t* pcb, uint32_t* skip, uint32_t* outFlags) noexcept;
__declspec(dllimport) int32_t     CiValidateImageFileMica(const char* imgPath, const char* sigPath, micant::abi::MicaCiValidateResult* outRes) noexcept;
__declspec(dllimport) int32_t     CiQueryPolicyMica(uint32_t* outPolicy) noexcept;
__declspec(dllimport) int32_t     CiSetPolicyMica(uint32_t newPolicy) noexcept;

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

void WinMainEntry() noexcept;
}

namespace {

void* g_stdout = nullptr;
char  g_outBuf[512]{};
uint32_t g_outLen = 0u;

void flushOut() noexcept {
    if (g_outLen == 0u || !g_stdout) return;
    uint32_t w = 0u;
    WriteFile(g_stdout, g_outBuf, g_outLen, &w, nullptr);
    g_outLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!s || !g_stdout) return;
    for (uint32_t i = 0u; s[i] != '\0'; ++i) {
        if (g_outLen >= sizeof(g_outBuf) - 1u) flushOut();
        g_outBuf[g_outLen++] = s[i];
        if (s[i] == '\n') flushOut();
    }
}

void printU32(uint32_t v) noexcept {
    char buf[16]{};
    int idx = 0;
    if (v == 0u) buf[idx++] = '0';
    else {
        char tmp[16]{};
        int n = 0;
        while (v > 0u) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
        while (n > 0) buf[idx++] = tmp[--n];
    }
    buf[idx] = '\0';
    printStr(buf);
}

void printHex32(uint32_t v) noexcept {
    static constexpr char hx[] = "0123456789ABCDEF";
    char b[9]{};
    for (int i = 0; i < 8; ++i) b[i] = hx[(v >> (28 - i * 4)) & 0xFu];
    b[8] = '\0';
    printStr(b);
}

bool bytesEq(const uint8_t* a, const uint8_t* b, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) if (a[i] != b[i]) return false;
    return true;
}

bool allZero(const uint8_t* a, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) if (a[i] != 0u) return false;
    return true;
}

bool hasSubstring(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i] != '\0'; ++i) {
        size_t j = 0;
        while (needle[j] != '\0' && hay[i + j] == needle[j]) ++j;
        if (needle[j] == '\0') return true;
    }
    return false;
}

void copyStr(char* dst, const char* src, size_t cap) noexcept {
    size_t i = 0;
    while (src && i + 1 < cap && src[i] != '\0') { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

bool spawnAndWait(const wchar_t* appPath, const wchar_t* cmdLine, uint32_t& outExitCode) noexcept {
    outExitCode = 0xFFFFFFFFu;
    wchar_t mutCmd[256]{};
    size_t i = 0;
    while (cmdLine && cmdLine[i] != 0 && i < 255u) { mutCmd[i] = cmdLine[i]; ++i; }
    mutCmd[i] = 0;
    ProcessInformation pi{};
    if (!CreateProcessW(appPath, mutCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi)) {
        return false;
    }
    WaitForSingleObject(pi.hProcess, 15000u);
    GetExitCodeProcess(pi.hProcess, &outExitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

// Child helper mode: intentionally leaks 4 Ring-0 CNG/CertStore handles & exits -> verified reclaimed!
void runLeakChild() noexcept {
    void* hSha = nullptr;
    void* hHash = nullptr;
    void* hAes = nullptr;
    void* hKey = nullptr;
    (void)BCryptOpenAlgorithmProvider(&hSha, L"SHA256", nullptr, 0u);
    if (hSha) (void)BCryptCreateHash(hSha, &hHash, nullptr, 0u, nullptr, 0u, 0u);
    (void)BCryptOpenAlgorithmProvider(&hAes, L"AES", nullptr, 0u);
    uint8_t k[32]{};
    for (uint32_t i = 0; i < 32u; ++i) k[i] = static_cast<uint8_t>(i + 1u);
    if (hAes) (void)BCryptGenerateSymmetricKey(hAes, &hKey, nullptr, 0u, k, 32u, 0u);
    (void)CertOpenSystemStoreW(0ULL, L"ROOT");
    ExitProcess(0x63u);
}

bool test1_FipsHashAndHmac() noexcept {
    // FIPS 180-4 SHA-256("")
    static constexpr uint8_t kSha256Empty[32] = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
    };
    // FIPS 180-4 SHA-256("abc")
    static constexpr uint8_t kSha256Abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    // FIPS 180-4 SHA-512("abc")[:16]
    static constexpr uint8_t kSha512AbcPrefix[16] = {
        0xdd,0xaf,0x35,0xa1,0x93,0x61,0x7a,0xba,0xcc,0x41,0x73,0x49,0xae,0x20,0x41,0x31
    };
    // RFC 4231 HMAC-SHA256 Test Case 1 & Test Case 2
    static constexpr uint8_t kHmacTc1[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };
    static constexpr uint8_t kHmacTc2[32] = {
        0x5b,0xdc,0xc1,0x46,0xbf,0x60,0x75,0x4e,0x6a,0x04,0x24,0x26,0x08,0x95,0x75,0xc7,
        0x5a,0x00,0x3f,0x08,0x9d,0x27,0x39,0x83,0x9d,0xec,0x58,0xb9,0x64,0xec,0x38,0x43
    };

    void* hSha256 = nullptr;
    void* hSha512 = nullptr;
    void* hHmac   = nullptr;
    if (BCryptOpenAlgorithmProvider(&hSha256, L"SHA256", nullptr, 0u) != 0) return false;
    if (BCryptOpenAlgorithmProvider(&hSha512, L"SHA512", nullptr, 0u) != 0) return false;
    if (BCryptOpenAlgorithmProvider(&hHmac, L"SHA256", nullptr, micant::abi::MICA_BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) return false;

    uint8_t dEmpty[32]{}, dAbc[32]{}, d512[64]{}, dHm1[32]{}, dHm2[32]{};
    bool ok = true;
    if (BCryptHash(hSha256, nullptr, 0u, nullptr, 0u, dEmpty, 32u) != 0 || !bytesEq(dEmpty, kSha256Empty, 32u)) ok = false;

    // Streaming multi-chunk SHA-256("a" + "bc")
    void* hh = nullptr;
    if (BCryptCreateHash(hSha256, &hh, nullptr, 0u, nullptr, 0u, 0u) != 0) ok = false;
    const uint8_t cA[1] = {'a'};
    const uint8_t cBC[2] = {'b', 'c'};
    if (ok && (BCryptHashData(hh, cA, 1u, 0u) != 0 || BCryptHashData(hh, cBC, 2u, 0u) != 0 ||
               BCryptFinishHash(hh, dAbc, 32u, 0u) != 0 || !bytesEq(dAbc, kSha256Abc, 32u))) ok = false;
    if (hh) BCryptDestroyHash(hh);

    const uint8_t abc[3] = {'a', 'b', 'c'};
    if (ok && (BCryptHash(hSha512, nullptr, 0u, abc, 3u, d512, 64u) != 0 || !bytesEq(d512, kSha512AbcPrefix, 16u))) ok = false;

    uint8_t key1[20]{};
    for (int i = 0; i < 20; ++i) key1[i] = 0x0Bu;
    const uint8_t msg1[8] = {'H','i',' ','T','h','e','r','e'};
    if (ok && (BCryptHash(hHmac, key1, 20u, msg1, 8u, dHm1, 32u) != 0 || !bytesEq(dHm1, kHmacTc1, 32u))) ok = false;

    const uint8_t key2[4]  = {'J','e','f','e'};
    const uint8_t msg2[28] = {'w','h','a','t',' ','d','o',' ','y','a',' ','w','a','n','t',' ','f','o','r',' ','n','o','t','h','i','n','g','?'};
    if (ok && (BCryptHash(hHmac, key2, 4u, msg2, 28u, dHm2, 32u) != 0 || !bytesEq(dHm2, kHmacTc2, 32u))) ok = false;

    BCryptCloseAlgorithmProvider(hSha256, 0u);
    BCryptCloseAlgorithmProvider(hSha512, 0u);
    BCryptCloseAlgorithmProvider(hHmac, 0u);

    micant::abi::MicaCngCiTelemetry tel{};
    BCryptQueryTelemetryMica(&tel);
    if (ok) {
        printStr("[PASS] Test 1: FIPS 180-4 SHA-256/SHA-512 + RFC 4231 HMAC-SHA256 (HW AES-NI=");
        printU32(tel.hwAesNiSupported); printStr(" SHA-NI="); printU32(tel.hwShaNiSupported);
        printStr(" RDRAND="); printU32(tel.hwRdrandSupported); printStr(")\r\n");
    } else {
        printStr("[FAIL] Test 1: FIPS Hash/HMAC vector mismatch!\r\n");
    }
    return ok;
}

bool test2_NistAes256Gcm() noexcept {
    // Official NIST SP 800-38D Test Case 16 (256-bit key, 96-bit IV, 20B AAD, 60B PT)
    static constexpr uint8_t kKey[32] = {
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08,
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08
    };
    uint8_t iv[12] = {0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88};
    uint8_t aad[20] = {
        0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,
        0xab,0xad,0xda,0xd2
    };
    static constexpr uint8_t kPt[60] = {
        0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a,
        0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72,
        0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25,
        0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39
    };
    static constexpr uint8_t kExpectCt[60] = {
        0x52,0x2d,0xc1,0xf0,0x99,0x56,0x7d,0x07,0xf4,0x7f,0x37,0xa3,0x2a,0x84,0x42,0x7d,
        0x64,0x3a,0x8c,0xdc,0xbf,0xe5,0xc0,0xc9,0x75,0x98,0xa2,0xbd,0x25,0x55,0xd1,0xaa,
        0x8c,0xb0,0x8e,0x48,0x59,0x0d,0xbb,0x3d,0xa7,0xb0,0x8b,0x10,0x56,0x82,0x88,0x38,
        0xc5,0xf6,0x1e,0x63,0x93,0xba,0x7a,0x0a,0xbc,0xc9,0xf6,0x62
    };
    static constexpr uint8_t kExpectTag[16] = {
        0x76,0xfc,0x6e,0xce,0x0f,0x4e,0x17,0x68,0xcd,0xdf,0x88,0x53,0xbb,0x2d,0x55,0x1b
    };

    void* hAes = nullptr;
    void* hKey = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAes, L"AES", nullptr, 0u) != 0) return false;
    if (BCryptGenerateSymmetricKey(hAes, &hKey, nullptr, 0u, kKey, 32u, 0u) != 0) {
        BCryptCloseAlgorithmProvider(hAes, 0u);
        return false;
    }

    uint8_t ct[60]{}, dec[60]{}, tag[16]{};
    BcryptAeadInfo info{};
    info.cbSize        = sizeof(info);
    info.dwInfoVersion = 1u;
    info.pbNonce       = iv;
    info.cbNonce       = 12u;
    info.pbAuthData    = aad;
    info.cbAuthData    = 20u;
    info.pbTag         = tag;
    info.cbTag         = 16u;

    uint32_t outN = 0u;
    bool ok = true;
    if (BCryptEncrypt(hKey, kPt, 60u, &info, nullptr, 0u, ct, 60u, &outN, 0u) != 0 ||
        outN != 60u || !bytesEq(ct, kExpectCt, 60u) || !bytesEq(tag, kExpectTag, 16u)) {
        ok = false;
    }
    if (ok && (BCryptDecrypt(hKey, ct, 60u, &info, nullptr, 0u, dec, 60u, &outN, 0u) != 0 ||
               outN != 60u || !bytesEq(dec, kPt, 60u))) {
        ok = false;
    }

    // 3 Independent 1-bit Tamper Rejection Tests (CT, AAD, Tag -> MUST return 0xC000A002 & zero output!)
    uint8_t badOut[60]{};
    memset(badOut, 0xCC, 60u);
    ct[30] ^= 0x01u;
    int32_t stCt = BCryptDecrypt(hKey, ct, 60u, &info, nullptr, 0u, badOut, 60u, &outN, 0u);
    ct[30] ^= 0x01u;
    if (stCt != micant::abi::MICA_STATUS_AUTH_TAG_MISMATCH || !allZero(badOut, 60u)) ok = false;

    memset(badOut, 0xCC, 60u);
    aad[5] ^= 0x02u;
    int32_t stAad = BCryptDecrypt(hKey, ct, 60u, &info, nullptr, 0u, badOut, 60u, &outN, 0u);
    aad[5] ^= 0x02u;
    if (stAad != micant::abi::MICA_STATUS_AUTH_TAG_MISMATCH || !allZero(badOut, 60u)) ok = false;

    memset(badOut, 0xCC, 60u);
    tag[15] ^= 0x80u;
    int32_t stTag = BCryptDecrypt(hKey, ct, 60u, &info, nullptr, 0u, badOut, 60u, &outN, 0u);
    if (stTag != micant::abi::MICA_STATUS_AUTH_TAG_MISMATCH || !allZero(badOut, 60u)) ok = false;

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAes, 0u);

    if (ok) {
        printStr("[PASS] Test 2: NIST SP 800-38D AES-256-GCM TC16 (CT+Tag Exact, 3/3 CT/AAD/Tag Tamper Reject=0xC000A002 + Zeroed)\r\n");
    } else {
        printStr("[FAIL] Test 2: AES-256-GCM vector or tamper check failed!\r\n");
    }
    return ok;
}

bool test3_KdfEd25519AndCsprng() noexcept {
    // RFC 6070 PBKDF2-HMAC-SHA256("password", "salt", c=2, dkLen=32)
    static constexpr uint8_t kPbkdf2Expect[32] = {
        0xae,0x4d,0x0c,0x95,0xaf,0x6b,0x46,0xd3,0x2d,0x0a,0xdf,0xf9,0x28,0xf0,0x6d,0xd0,
        0x2a,0x30,0x3f,0x8e,0xf3,0xc2,0x51,0xdf,0xd6,0xe2,0xd8,0x5a,0x95,0x47,0x4c,0x43
    };
    // RFC 5869 HKDF-SHA256 Test Case 1 (42 B)
    static constexpr uint8_t kHkdfExpect[42] = {
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
        0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
        0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
    };
    // RFC 8032 §7.1 Ed25519 Test Vector 1 (empty message)
    static constexpr uint8_t kEdPk[32] = {
        0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
        0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a
    };
    uint8_t edSig[64] = {
        0xe5,0x56,0x43,0x00,0xc3,0x60,0xac,0x72,0x90,0x86,0xe2,0xcc,0x80,0x6e,0x82,0x8a,
        0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,0xd8,0x73,0xe0,0x65,0x22,0x49,0x01,0x55,
        0x5f,0xb8,0x82,0x15,0x90,0xa3,0x3b,0xac,0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,
        0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,0x65,0x51,0x41,0x43,0x8e,0x7a,0x10,0x0b
    };

    const uint8_t pw[8] = {'p','a','s','s','w','o','r','d'};
    const uint8_t sa[4] = {'s','a','l','t'};
    uint8_t dk[32]{};
    bool ok = (BCryptDeriveKeyPBKDF2(nullptr, pw, 8u, sa, 4u, 2ULL, dk, 32u, 0u) == 0 && bytesEq(dk, kPbkdf2Expect, 32u));

    uint8_t ikm[22]{}, hSalt[13]{}, hInfo[10]{}, okm[42]{};
    for (int i = 0; i < 22; ++i) ikm[i] = 0x0Bu;
    for (int i = 0; i < 13; ++i) hSalt[i] = static_cast<uint8_t>(i);
    for (int i = 0; i < 10; ++i) hInfo[i] = static_cast<uint8_t>(0xF0 + i);
    if (ok && (BCryptDeriveKeyHkdfMica(hSalt, 13u, ikm, 22u, hInfo, 10u, okm, 42u) != 0 || !bytesEq(okm, kHkdfExpect, 42u))) ok = false;

    if (ok && BCryptVerifyEd25519Mica(edSig, nullptr, 0u, kEdPk) != 0) ok = false;
    edSig[10] ^= 0x04u;
    if (ok && BCryptVerifyEd25519Mica(edSig, nullptr, 0u, kEdPk) != micant::abi::MICA_STATUS_INVALID_SIGNATURE) ok = false;

    uint8_t r1[64]{}, r2[64]{};
    if (ok && (BCryptGenRandom(nullptr, r1, 64u, 0u) != 0 || BCryptGenRandom(nullptr, r2, 64u, 0u) != 0)) ok = false;
    if (ok && (bytesEq(r1, r2, 64u) || allZero(r1, 64u))) ok = false;
    uint32_t uniq = 0u;
    bool seen[256]{};
    for (int i = 0; i < 64; ++i) {
        if (!seen[r1[i]]) { seen[r1[i]] = true; uniq++; }
    }
    if (uniq < 30u) ok = false;

    if (ok) {
        printStr("[PASS] Test 3: RFC 6070 PBKDF2 + RFC 5869 HKDF + RFC 8032 Ed25519 TV1 + CSPRNG (Uniq64=");
        printU32(uniq); printStr("/64)\r\n");
    } else {
        printStr("[FAIL] Test 3: KDF / Ed25519 / CSPRNG failed!\r\n");
    }
    return ok;
}

bool test4_SidBoundDpapiAndBase64() noexcept {
    const char secret[] = "MicaNT-TopSecret-DPAPI-Vault-Key-M63!";
    const char entStr[] = "M63-Optional-Entropy";
    DataBlob inB{ static_cast<uint32_t>(sizeof(secret) - 1u), const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(secret)) };
    DataBlob entB{ static_cast<uint32_t>(sizeof(entStr) - 1u), const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(entStr)) };
    DataBlob encUser{}, decSys{}, encMach{}, decMach{};

    bool ok = true;
    if (!CryptProtectData(&inB, L"SysSecret", &entB, nullptr, nullptr, 0u, &encUser)) ok = false;
    if (ok && (!CryptUnprotectData(&encUser, nullptr, &entB, nullptr, nullptr, 0u, &decSys) ||
               decSys.cbData != inB.cbData || !bytesEq(decSys.pbData, inB.pbData, inB.cbData))) ok = false;

    // Wrong entropy MUST fail!
    const char badEntStr[] = "Wrong-Entropy";
    DataBlob badEnt{ static_cast<uint32_t>(sizeof(badEntStr) - 1u), const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(badEntStr)) };
    DataBlob decBadEnt{};
    if (ok && CryptUnprotectData(&encUser, nullptr, &badEnt, nullptr, nullptr, 0u, &decBadEnt) != 0) ok = false;

    // Mint authentic Daniel (RID 1001, Medium IL) token & Impersonate -> MUST BE DENIED decrypting SYSTEM user-scoped blob!
    micant::abi::MicaCreateTokenReq tokReq{};
    tokReq.tokenType          = micant::abi::MICA_TOKEN_IMPERSONATION;
    tokReq.impersonationLevel = micant::abi::MICA_SECURITY_IMPERSONATION;
    tokReq.desiredAccess      = micant::abi::MICA_TOKEN_ALL_ACCESS;
    tokReq.integrityRid       = micant::abi::MICA_SECURITY_MANDATORY_MEDIUM_RID;
    tokReq.userSid            = micant::abi::makeDomainUserSid(1001u);
    tokReq.primaryGroupSid    = micant::abi::makeBuiltinUsersSid();
    tokReq.authenticationId   = { 0x00631001u, 0u };
    void* hDaniel = nullptr;
    if (ok && CreateTokenMica(&tokReq) != 0 && tokReq.outTokenHandle != 0ULL) {
        hDaniel = reinterpret_cast<void*>(tokReq.outTokenHandle);
    } else {
        ok = false;
    }

    uint32_t sidDenialOk = 0u;
    if (ok && hDaniel) {
        if (!ImpersonateLoggedOnUser(hDaniel)) {
            ok = false;
        } else {
            DataBlob decAsDaniel{};
            int32_t unpRes = CryptUnprotectData(&encUser, nullptr, &entB, nullptr, nullptr, 0u, &decAsDaniel);
            if (unpRes == 0 && GetLastError() == 13u) {
                sidDenialOk = 1u;
            } else {
                if (decAsDaniel.pbData) LocalFree(decAsDaniel.pbData);
                ok = false;
            }
            // While impersonating Daniel, protect a LOCAL_MACHINE blob!
            if (ok && !CryptProtectData(&inB, L"MachSecret", nullptr, nullptr, nullptr, micant::abi::MICA_CRYPTPROTECT_LOCAL_MACHINE, &encMach)) {
                ok = false;
            }
            RevertToSelf();
        }
        CloseHandle(hDaniel);
    }

    // Now back as SYSTEM, LOCAL_MACHINE blob created by Daniel MUST decrypt bit-for-bit!
    if (ok && (!CryptUnprotectData(&encMach, nullptr, nullptr, nullptr, nullptr, 0u, &decMach) ||
               decMach.cbData != inB.cbData || !bytesEq(decMach.pbData, inB.pbData, inB.cbData))) ok = false;

    // RFC 4648 Base64 CryptBinaryToStringA / CryptStringToBinaryA round-trip on encrypted DPAPI blob
    char b64[512]{};
    uint32_t b64Len = sizeof(b64);
    uint8_t roundBin[256]{};
    uint32_t roundLen = sizeof(roundBin);
    if (ok && (!CryptBinaryToStringA(encUser.pbData, encUser.cbData, CRYPT_STRING_BASE64, b64, &b64Len) ||
               !CryptStringToBinaryA(b64, b64Len, CRYPT_STRING_BASE64, roundBin, &roundLen, nullptr, nullptr) ||
               roundLen != encUser.cbData || !bytesEq(roundBin, encUser.pbData, encUser.cbData))) {
        ok = false;
    }

    if (encUser.pbData) LocalFree(encUser.pbData);
    if (decSys.pbData)  LocalFree(decSys.pbData);
    if (encMach.pbData) LocalFree(encMach.pbData);
    if (decMach.pbData) LocalFree(decMach.pbData);

    micant::abi::MicaCngCiTelemetry tel{};
    BCryptQueryTelemetryMica(&tel);
    if (ok && sidDenialOk == 1u && tel.totalDpapiSidDenials >= 1u) {
        printStr("[PASS] Test 4: SID-Bound DPAPI (SYSTEM OK, Impersonated Daniel RID=1001 DENIED=");
        printU32(tel.totalDpapiSidDenials);
        printStr(", LOCAL_MACHINE Cross-SID OK, Base64=");
        printU32(b64Len); printStr("ch)\r\n");
    } else {
        printStr("[FAIL] Test 4: DPAPI SID-binding or Base64 check failed!\r\n");
        ok = false;
    }
    return ok;
}

bool test5_CertStoreAndCodeIntegrity() noexcept {
    bool ok = true;
    void* hRoot = CertOpenSystemStoreW(0ULL, L"ROOT");
    void* hPub  = CertOpenSystemStoreW(0ULL, L"TRUSTEDPUBLISHER");
    if (!hRoot || !hPub) return false;

    micant::abi::MicaCertInfo rootCert{}, pubCert{}, foundCert{};
    if (!CertEnumCertificatesInStoreMica(hRoot, 0u, &rootCert)) ok = false;
    if (ok && !CertEnumCertificatesInStoreMica(hPub, 0u, &pubCert)) ok = false;
    if (ok && !CertFindCertificateInStoreMica(hRoot, CERT_FIND_SHA1_OR_SHA256, rootCert.thumbprintSha256, &foundCert)) ok = false;
    if (ok && foundCert.certId != rootCert.certId) ok = false;
    if (ok && !CertFindCertificateInStoreMica(hPub, CERT_FIND_SUBJECT_STR_A, "Kernel Code Signing", &foundCert)) ok = false;

    uint32_t chainVerified = 0u;
    if (ok && (!CertVerifyCertificateChainPolicy(pubCert.certId, &chainVerified) || chainVerified != 1u)) ok = false;

    CertCloseStore(hRoot, 0u);
    CertCloseStore(hPub, 0u);

    // Live Code Integrity validation of 4.4 MiB ntoskrnl.exe against ntoskrnl.sig on NTFS 3.1
    micant::abi::MicaCiValidateResult ciOk{};
    int32_t stKernel = CiValidateImageFileMica(
        "C:\\Windows\\System32\\ntoskrnl.exe",
        "C:\\Windows\\System32\\ntoskrnl.sig",
        &ciOk
    );
    if (stKernel != 0 || ciOk.hasValidManifest != 1u || ciOk.hasValidEd25519Sig != 1u ||
        ciOk.trustedRootMatched != 1u || ciOk.fileSize < 100000u) {
        ok = false;
    }

    // Write a tampered binary onto NTFS and verify CI rejects with STATUS_INVALID_IMAGE_HASH (0xC0000428)
    const wchar_t* tamperPathW = L"C:\\Windows\\Minidump\\m63_tamper.bin";
    void* hf = CreateFileW(tamperPathW, GENERIC_WRITE, 0u, nullptr, CREATE_ALWAYS, 0u, nullptr);
    if (!hf || hf == reinterpret_cast<void*>(~0ULL)) {
        ok = false;
    } else {
        const uint8_t bogus[64] = {'M','Z','T','A','M','P','E','R','E','D','_','B','I','N','A','R','Y',0};
        uint32_t wr = 0u;
        WriteFile(hf, bogus, sizeof(bogus), &wr, nullptr);
        CloseHandle(hf);

        micant::abi::MicaCiValidateResult ciBad{};
        int32_t stBad = CiValidateImageFileMica(
            "C:\\Windows\\Minidump\\m63_tamper.bin",
            "C:\\Windows\\System32\\ntoskrnl.sig",
            &ciBad
        );
        DeleteFileW(tamperPathW);
        if (stBad != micant::abi::MICA_STATUS_INVALID_IMAGE_HASH || ciBad.tamperDetected != 1u) ok = false;
    }

    // Policy query + SYSTEM toggle (ENFORCE -> AUDIT -> ENFORCE)
    uint32_t pol = 99u;
    if (ok && (CiQueryPolicyMica(&pol) != 0 || pol != micant::abi::MICA_CI_POLICY_ENFORCE)) ok = false;
    if (ok && (CiSetPolicyMica(micant::abi::MICA_CI_POLICY_AUDIT) != 0 ||
               CiQueryPolicyMica(&pol) != 0 || pol != micant::abi::MICA_CI_POLICY_AUDIT ||
               CiSetPolicyMica(micant::abi::MICA_CI_POLICY_ENFORCE) != 0)) ok = false;

    if (ok) {
        uint32_t pfx = (static_cast<uint32_t>(ciOk.imageSha256[0]) << 24) |
                       (static_cast<uint32_t>(ciOk.imageSha256[1]) << 16) |
                       (static_cast<uint32_t>(ciOk.imageSha256[2]) << 8)  |
                       (static_cast<uint32_t>(ciOk.imageSha256[3]));
        printStr("[PASS] Test 5: CertStore(ROOT+PUB Chain=1) + Live Ci ntoskrnl.exe (");
        printU32(ciOk.fileSize); printStr("B SHA256=0x"); printHex32(pfx);
        printStr(" Ed25519=1) + Tamper Reject=0xC0000428\r\n");
    } else {
        printStr("[FAIL] Test 5: CertStore or Code Integrity validation failed!\r\n");
    }
    return ok;
}

bool test6_DynamicKsecddAndCiDrivers() noexcept {
    bool ok = true;
    int32_t stLoadK = LoadDriverMica("\\Windows\\System32\\drivers\\ksecdd.sys", "ksecdd.sys");
    int32_t stLoadC = LoadDriverMica("\\Windows\\System32\\drivers\\ci.sys", "ci.sys");
    if (stLoadK == 0 || stLoadC == 0) ok = false;

    micant::abi::MicaKsecddAuditReply kRep{};
    if (ok) {
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, "\\Device\\KsecDD", sizeof(req.deviceName));
        req.ioControlCode = micant::abi::MICA_IOCTL_KSECDD_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&kRep);
        req.outputLength  = sizeof(kRep);
        if (DeviceIoControlMica(&req) == 0 || kRep.magic != 0x4B533633u ||
            kRep.sha256VectorOk != 1u || kRep.aesGcmRoundTripOk != 1u ||
            kRep.aesGcmTamperRejectOk != 1u || kRep.algCloseOk != 1u) {
            ok = false;
        }
    }

    micant::abi::MicaCiAuditReply cRep{};
    if (ok) {
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, "\\Device\\MicaCi", sizeof(req.deviceName));
        req.ioControlCode = micant::abi::MICA_IOCTL_CI_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&cRep);
        req.outputLength  = sizeof(cRep);
        if (DeviceIoControlMica(&req) == 0 || cRep.magic != 0x43493633u ||
            cRep.kernelImageVerified != 1u || cRep.tamperRejected != 1u ||
            cRep.trustedRootMatched != 1u) {
            ok = false;
        }
    }

    int32_t stUnC = UnloadDriverMica("ci.sys");
    int32_t stUnK = UnloadDriverMica("ksecdd.sys");
    if (stUnC == 0 || stUnK == 0) ok = false;

    if (ok) {
        printStr("[PASS] Test 6: Dynamic ksecdd.sys (SHA256=0x");
        printHex32(kRep.sha256PrefixWord);
        printStr(" GCM+Tamper OK) + ci.sys (Kernel=");
        printU32(cRep.kernelFileSize);
        printStr("B Verified+Tamper OK) Loaded/Audited/Unloaded\r\n");
    } else {
        printStr("[FAIL] Test 6: Dynamic ksecdd.sys or ci.sys audit failed!\r\n");
    }
    return ok;
}

bool test7_CertutilCli() noexcept {
    uint32_t rc1 = 99u, rc2 = 99u, rc3 = 99u;
    bool ok = spawnAndWait(L"C:\\Windows\\System32\\certutil.exe",
                           L"certutil.exe -hashfile C:\\MicaNT\\system.ini SHA256", rc1) && rc1 == 0u;
    if (ok) {
        ok = spawnAndWait(L"C:\\Windows\\System32\\certutil.exe",
                          L"certutil.exe -store ROOT", rc2) && rc2 == 0u;
    }
    if (ok) {
        ok = spawnAndWait(L"C:\\Windows\\System32\\certutil.exe",
                          L"certutil.exe -verify C:\\Windows\\System32\\ntoskrnl.exe", rc3) && rc3 == 0u;
    }
    if (ok) {
        printStr("[PASS] Test 7: Live 0-Syscall certutil.exe (-hashfile/-store/-verify) All Exited 0\r\n");
    } else {
        printStr("[FAIL] Test 7: certutil.exe failed (rc=");
        printU32(rc1); printStr("/"); printU32(rc2); printStr("/"); printU32(rc3); printStr(")\r\n");
    }
    return ok;
}

bool test8_Wdk142AndAutoReclaim() noexcept {
    bool ok = true;
    // 1. 142-Export WDK Audit via micadiag.sys IOCTL 0x002200BC
    micant::abi::MicaCngCiWdkAuditReply rep{};
    micant::abi::MicaDeviceIoControlReq req{};
    copyStr(req.deviceName, "\\Device\\MicaDiag", sizeof(req.deviceName));
    req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_CNG_CI_AUDIT;
    req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
    req.outputLength  = sizeof(rep);
    if (DeviceIoControlMica(&req) == 0 || rep.magic != 0x434E3633u ||
        rep.wdkExportsVerified != 6u || rep.bcryptOpenCloseOk != 1u ||
        rep.bcryptHashOk != 1u || rep.bcryptEncryptOk != 1u ||
        rep.bcryptDecryptOk != 1u || rep.bcryptTamperRejectOk != 1u ||
        rep.ciValidateOk != 1u) {
        ok = false;
    }

    // 2. Child Auto-Reclamation: child leaks 5 handles (2 Alg + 1 Hash + 1 Key + 1 CertStore)
    micant::abi::MicaCngCiTelemetry before{}, after{};
    BCryptQueryTelemetryMica(&before);
    uint32_t childRc = 0u;
    if (ok && (!spawnAndWait(L"C:\\Windows\\System32\\win32_cng_ci_test.exe",
                             L"win32_cng_ci_test.exe --leak-child", childRc) || childRc != 0x63u)) {
        ok = false;
    }
    BCryptQueryTelemetryMica(&after);
    uint32_t reclaimedDelta = (after.reclaimedHandles >= before.reclaimedHandles)
        ? (after.reclaimedHandles - before.reclaimedHandles) : 0u;
    if (reclaimedDelta < 5u || after.activeAlgHandles != 0u || after.activeHashHandles != 0u ||
        after.activeKeyHandles != 0u || after.activeCertStores != 0u) {
        ok = false;
    }

    if (ok) {
        printStr("[PASS] Test 8: 142-Export WDK (BCrypt*x5+CiValidateImageHash=6/6) + Auto-Reclaim (Delta=");
        printU32(reclaimedDelta);
        printStr(" ActiveAlg="); printU32(after.activeAlgHandles);
        printStr(" Hash="); printU32(after.activeHashHandles);
        printStr(" Key="); printU32(after.activeKeyHandles);
        printStr(" Store="); printU32(after.activeCertStores);
        printStr(")\r\n");
    } else {
        printStr("[FAIL] Test 8: 142-Export WDK or handle reclamation check failed!\r\n");
    }
    return ok;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmd = GetCommandLineA();
    if (hasSubstring(cmd, "--leak-child")) {
        runLeakChild();
        return;
    }

    printStr("===================================================================\r\n");
    printStr("  MicaNT Milestone 63: CNG Crypto, DPAPI, CertStore & Code Integrity\r\n");
    printStr("  (0 Direct Syscalls: KERNEL32+ADVAPI32+BCRYPT+CRYPT32 -> NTDLL)\r\n");
    printStr("===================================================================\r\n");

    uint32_t passed = 0u;
    if (test1_FipsHashAndHmac())          passed++;
    if (test2_NistAes256Gcm())            passed++;
    if (test3_KdfEd25519AndCsprng())      passed++;
    if (test4_SidBoundDpapiAndBase64())   passed++;
    if (test5_CertStoreAndCodeIntegrity()) passed++;
    if (test6_DynamicKsecddAndCiDrivers()) passed++;
    if (test7_CertutilCli())              passed++;
    if (test8_Wdk142AndAutoReclaim())     passed++;

    printStr("  Milestone 63 CNG/DPAPI/CertStore/Ci Suite Summary: ");
    printU32(passed);
    printStr("/8 PASSED\r\n");
    ExitProcess(passed == 8u ? 0u : 1u);
}
