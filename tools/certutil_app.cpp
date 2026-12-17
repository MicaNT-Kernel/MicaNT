/**
 * @file certutil_app.cpp
 * @brief Sovereign Clean-Room 0-Syscall Windows NT `certutil.exe` Utility
 *        (C:\Windows\System32\certutil.exe).
 *
 * Milestone 63:
 *   Zero direct syscalls! Imports ONLY `kernel32.dll`, `bcrypt.dll`, & `crypt32.dll`.
 *   Supported commands:
 *     - certutil -hashfile <path> [SHA256|SHA512]
 *     - certutil -store [ROOT|TRUSTEDPUBLISHER|CA|MY]
 *     - certutil -verify <imagePath> [<sigPath>]
 *
 * Clean-Room ISO C++23. Zero host STL, zero external dependencies.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cng_ci.hpp"

extern "C" {
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) void*       CreateFileA(const char* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;

__declspec(dllimport) int32_t BCryptOpenAlgorithmProvider(void** phAlg, const wchar_t* pszAlgId, const wchar_t* pszImpl, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t BCryptCloseAlgorithmProvider(void* hAlg, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t BCryptCreateHash(void* hAlg, void** phHash, uint8_t* obj, uint32_t cbObj, const uint8_t* secret, uint32_t cbSecret, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t BCryptHashData(void* hHash, const uint8_t* pbIn, uint32_t cbIn, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t BCryptFinishHash(void* hHash, uint8_t* pbOut, uint32_t cbOut, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t BCryptDestroyHash(void* hHash) noexcept;

__declspec(dllimport) void*   CertOpenSystemStoreA(uint64_t hProv, const char* storeName) noexcept;
__declspec(dllimport) int32_t CertCloseStore(void* hStore, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t CertEnumCertificatesInStoreMica(void* hStore, uint32_t idx, micant::abi::MicaCertInfo* outCert) noexcept;
__declspec(dllimport) int32_t CertVerifyCertificateChainPolicy(uint32_t certId, uint32_t* outVerified) noexcept;
__declspec(dllimport) int32_t CryptBinaryToStringA(const uint8_t* pbBin, uint32_t cbBin, uint32_t dwFlags, char* pszStr, uint32_t* pcchStr) noexcept;
__declspec(dllimport) int32_t CiValidateImageFileMica(const char* imagePath, const char* sigPath, micant::abi::MicaCiValidateResult* outRes) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void WinMainEntry() noexcept;
}

namespace {

inline constexpr uint32_t STD_OUTPUT_HANDLE = 0xFFFFFFF5u;
inline constexpr uint32_t GENERIC_READ      = 0x80000000u;
inline constexpr uint32_t FILE_SHARE_READ   = 0x00000001u;
inline constexpr uint32_t OPEN_EXISTING     = 3u;
inline constexpr uint32_t CRYPT_STRING_HEXRAW = 0x0000000Cu;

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
    if (v == 0u) { buf[idx++] = '0'; }
    else {
        char tmp[16]{};
        int n = 0;
        while (v > 0u) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
        while (n > 0) buf[idx++] = tmp[--n];
    }
    buf[idx] = '\0';
    printStr(buf);
}

char toLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool eqI(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (toLowerAscii(*a) != toLowerAscii(*b)) return false;
        ++a; ++b;
    }
    return *a == '\0' && *b == '\0';
}

int parseArgs(const char* cmdLine, char argv[6][128]) noexcept {
    int argc = 0;
    if (!cmdLine) return 0;
    size_t i = 0;
    while (cmdLine[i] != '\0' && argc < 6) {
        while (cmdLine[i] == ' ' || cmdLine[i] == '\t') ++i;
        if (cmdLine[i] == '\0') break;
        size_t o = 0;
        if (cmdLine[i] == '"') {
            ++i;
            while (cmdLine[i] != '\0' && cmdLine[i] != '"' && o < 127u) argv[argc][o++] = cmdLine[i++];
            if (cmdLine[i] == '"') ++i;
        } else {
            while (cmdLine[i] != '\0' && cmdLine[i] != ' ' && cmdLine[i] != '\t' && o < 127u) argv[argc][o++] = cmdLine[i++];
        }
        argv[argc][o] = '\0';
        argc++;
    }
    return argc;
}

int cmdHashFile(const char* path, const char* algStr) noexcept {
    bool use512 = (algStr && eqI(algStr, "SHA512"));
    void* hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0u, nullptr);
    if (!hFile || hFile == reinterpret_cast<void*>(~0ULL)) {
        printStr("CertUtil: -hashfile FAILED: cannot open ");
        printStr(path);
        printStr("\r\n");
        return 2;
    }
    void* hAlg = nullptr;
    void* hHash = nullptr;
    int32_t st = BCryptOpenAlgorithmProvider(&hAlg, use512 ? L"SHA512" : L"SHA256", nullptr, 0u);
    if (st == 0) st = BCryptCreateHash(hAlg, &hHash, nullptr, 0u, nullptr, 0u, 0u);
    if (st != 0) {
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0u);
        CloseHandle(hFile);
        return 3;
    }

    static uint8_t s_ioBuf[4096]{};
    uint32_t totalBytes = 0u;
    for (;;) {
        uint32_t got = 0u;
        int32_t ok = ReadFile(hFile, s_ioBuf, sizeof(s_ioBuf), &got, nullptr);
        if (!ok || got == 0u) break;
        totalBytes += got;
        if (BCryptHashData(hHash, s_ioBuf, got, 0u) != 0) { st = -1; break; }
    }
    uint8_t digest[64]{};
    uint32_t dLen = use512 ? 64u : 32u;
    if (st == 0) st = BCryptFinishHash(hHash, digest, dLen, 0u);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0u);
    CloseHandle(hFile);
    if (st != 0) return 4;

    char hex[132]{};
    uint32_t hexCap = sizeof(hex);
    CryptBinaryToStringA(digest, dLen, CRYPT_STRING_HEXRAW, hex, &hexCap);
    printStr(use512 ? "SHA512 hash of " : "SHA256 hash of ");
    printStr(path);
    printStr(" (");
    printU32(totalBytes);
    printStr(" B):\r\n");
    printStr(hex);
    printStr("\r\nCertUtil: -hashfile command completed successfully.\r\n");
    return 0;
}

int cmdStore(const char* storeName) noexcept {
    const char* name = (storeName && storeName[0] != '\0') ? storeName : "ROOT";
    void* hStore = CertOpenSystemStoreA(0ULL, name);
    if (!hStore) {
        printStr("CertUtil: -store FAILED opening store ");
        printStr(name);
        printStr("\r\n");
        return 2;
    }
    printStr("================ Certificate Store: ");
    printStr(name);
    printStr(" ================\r\n");
    uint32_t idx = 0u;
    micant::abi::MicaCertInfo ci{};
    while (CertEnumCertificatesInStoreMica(hStore, idx, &ci)) {
        uint32_t chainOk = 0u;
        CertVerifyCertificateChainPolicy(ci.certId, &chainOk);
        char thumbHex[68]{};
        uint32_t cap = sizeof(thumbHex);
        CryptBinaryToStringA(ci.thumbprintSha256, 32u, CRYPT_STRING_HEXRAW, thumbHex, &cap);
        printStr("  Cert #"); printU32(ci.certId);
        printStr(": "); printStr(ci.subject);
        printStr("\r\n    Issuer: "); printStr(ci.issuer);
        printStr(" | Chain="); printStr(chainOk ? "TRUSTED" : "UNTRUSTED");
        printStr("\r\n    SHA256: "); printStr(thumbHex);
        printStr("\r\n");
        idx++;
    }
    CertCloseStore(hStore, 0u);
    printStr("CertUtil: -store command completed successfully (");
    printU32(idx);
    printStr(" cert(s)).\r\n");
    return 0;
}

int cmdVerify(const char* imagePath, const char* sigPath) noexcept {
    micant::abi::MicaCiValidateResult res{};
    int32_t st = CiValidateImageFileMica(imagePath, sigPath, &res);
    char hex[68]{};
    uint32_t cap = sizeof(hex);
    CryptBinaryToStringA(res.imageSha256, 32u, CRYPT_STRING_HEXRAW, hex, &cap);
    printStr("Code Integrity Verify: ");
    printStr(imagePath);
    printStr(" ("); printU32(res.fileSize); printStr(" B)\r\n");
    printStr("  SHA256: "); printStr(hex); printStr("\r\n");
    printStr("  Manifest="); printU32(res.hasValidManifest);
    printStr(" Ed25519="); printU32(res.hasValidEd25519Sig);
    printStr(" TrustedRoot="); printU32(res.trustedRootMatched);
    printStr(" Signer="); printStr(res.signerSubject);
    printStr("\r\n");
    if (st == 0) {
        printStr("CertUtil: -verify command completed successfully (VERIFIED).\r\n");
        return 0;
    }
    printStr("CertUtil: -verify FAILED (STATUS_INVALID_IMAGE_HASH / UNTRUSTED).\r\n");
    return 1;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    char argv[6][128]{};
    int argc = parseArgs(GetCommandLineA(), argv);

    int rc = 0;
    if (argc >= 3 && eqI(argv[1], "-hashfile")) {
        rc = cmdHashFile(argv[2], (argc >= 4) ? argv[3] : "SHA256");
    } else if (argc >= 2 && eqI(argv[1], "-store")) {
        rc = cmdStore((argc >= 3) ? argv[2] : "ROOT");
    } else if (argc >= 3 && eqI(argv[1], "-verify")) {
        rc = cmdVerify(argv[2], (argc >= 4) ? argv[3] : nullptr);
    } else {
        rc = cmdStore("ROOT");
    }
    ExitProcess(static_cast<uint32_t>(rc));
}
