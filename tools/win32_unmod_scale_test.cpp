/**
 * @file win32_unmod_scale_test.cpp
 * @brief Milestone 64 8-Test Live Hardware Suite:
 *        Unmodified Retail C++23 STL + try/catch EH, Windows 10/11 API-Set Schema v6,
 *        Binary-Exact 1,232 B Win64 CONTEXT + XMM6..XMM15, Scaled 32-Proc / 8 MiB DLL Arena /
 *        32-Mod PEB.Ldr, vcruntime140.dll, LSW 180 Unmodified UCRT C off E:\ Ext4,
 *        UTF-8/Environment Win32 APIs, & 150-Export WDK (PsCreateSystemThread/Lookaside/MDL).
 *
 * Freestanding ISO C++23. ZERO direct syscalls (dynamic KERNEL32 + ADVAPI32 IAT only).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/seh.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/shared/abi/ddk.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    unsigned char v = static_cast<unsigned char>(c);
    for (size_t i = 0; i < n; ++i) p[i] = v;
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

struct StartupInfoW {
    uint32_t cb;
    uint32_t pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow, cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

struct ProcessInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct SecAttr {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* outW, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t len, uint32_t* outR, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) void*    LoadLibraryW(const wchar_t* name) noexcept;
__declspec(dllimport) int32_t  FreeLibrary(void* hMod) noexcept;
__declspec(dllimport) void*    GetModuleHandleW(const wchar_t* name) noexcept;
__declspec(dllimport) void*    GetProcAddress(void* hMod, const char* name) noexcept;
__declspec(dllimport) void     RtlCaptureContext(micant::abi::MicaContext64* ctx) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta, int32_t inheritHandles,
    uint32_t creationFlags, void* env, const wchar_t* curDir, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hObj, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProc, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t  CopyFileW(const wchar_t* existingFile, const wchar_t* newFile, int32_t failIfExists) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* fileName) noexcept;
__declspec(dllimport) uint32_t GetCurrentThreadId() noexcept;
__declspec(dllimport) uint32_t GetThreadId(void* hThread) noexcept;
__declspec(dllimport) int32_t  MultiByteToWideChar(uint32_t cp, uint32_t flags, const char* src, int32_t cbSrc, wchar_t* dst, int32_t cchDst) noexcept;
__declspec(dllimport) int32_t  WideCharToMultiByte(uint32_t cp, uint32_t flags, const wchar_t* src, int32_t cchSrc, char* dst, int32_t cbDst, const char* defCh, int32_t* usedDef) noexcept;
__declspec(dllimport) uint32_t GetEnvironmentVariableA(const char* name, char* buf, uint32_t cap) noexcept;
__declspec(dllimport) int32_t  SetEnvironmentVariableA(const char* name, const char* val) noexcept;
__declspec(dllimport) wchar_t* GetEnvironmentStringsW() noexcept;
__declspec(dllimport) int32_t  FreeEnvironmentStringsW(wchar_t* block) noexcept;
__declspec(dllimport) int32_t  ResolveApiSetNameMica(const char* contractName, char* outHostDll, uint32_t outCap) noexcept;
__declspec(dllimport) int32_t  QueryScalingCompatTelemetryMica(micant::abi::MicaScalingCompatTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;

} // extern "C"

namespace {

static char s_lineBuf[512]{};
static uint32_t s_linePos = 0u;

void FlushLine(void* hOut) noexcept {
    if (s_linePos > 0u) {
        uint32_t w = 0u;
        WriteFile(hOut, s_lineBuf, s_linePos, &w, nullptr);
        s_linePos = 0u;
    }
}

void AppendStr(const char* s) noexcept {
    while (s && *s && s_linePos + 1u < sizeof(s_lineBuf)) {
        s_lineBuf[s_linePos++] = *s++;
    }
}

void AppendDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0ULL) tmp[n++] = '0';
    else { while (v > 0ULL) { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } }
    while (n > 0 && s_linePos + 1u < sizeof(s_lineBuf)) s_lineBuf[s_linePos++] = tmp[--n];
}

void AppendHex(uint64_t v, int digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppendStr("0x");
    for (int i = digits - 1; i >= 0 && s_linePos + 1u < sizeof(s_lineBuf); --i) {
        s_lineBuf[s_linePos++] = kHex[(v >> (i * 4)) & 0xFu];
    }
}

void PrintLine(void* hOut, const char* s) noexcept {
    AppendStr(s);
    AppendStr("\r\n");
    FlushLine(hOut);
}

bool StrEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b && *a == *b) { ++a; ++b; }
    return *a == '\0' && *b == '\0';
}

bool StrContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !needle[0]) return false;
    for (const char* p = hay; *p; ++p) {
        size_t k = 0;
        while (needle[k] && p[k] == needle[k]) ++k;
        if (needle[k] == '\0') return true;
    }
    return false;
}

bool SpawnAndCaptureStdout(
    const wchar_t* appPath,
    wchar_t* cmdLine,
    char* outBuf,
    uint32_t outCap,
    uint32_t& outLen,
    uint32_t& outExitCode
) noexcept {
    outLen = 0u;
    outExitCode = 0xFFFFFFFFu;
    if (outBuf && outCap > 0u) outBuf[0] = '\0';

    SecAttr sa{sizeof(SecAttr), nullptr, 1};
    void* hRd = nullptr;
    void* hWr = nullptr;
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(StartupInfoW);
    si.dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
    si.hStdInput  = GetStdHandle(0xFFFFFFF6u);
    si.hStdOutput = hWr;
    si.hStdError  = hWr;

    ProcessInfo pi{};
    int32_t ok = CreateProcessW(appPath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    CloseHandle(hWr);
    if (!ok) {
        CloseHandle(hRd);
        return false;
    }

    (void)WaitForSingleObject(pi.hProcess, 15000u);
    (void)GetExitCodeProcess(pi.hProcess, &outExitCode);

    while (outLen + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + outLen, outCap - 1u - outLen, &got, nullptr) || got == 0u) break;
        outLen += got;
    }
    if (outBuf && outCap > 0u) outBuf[outLen] = '\0';

    CloseHandle(hRd);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

__attribute__((noinline)) bool VerifyZeroFrameCaptureAndXmm6(uint64_t& outRipDelta, uint64_t& outXmm6Lo) noexcept {
    micant::abi::MicaContext64 ctx{};
    uint64_t canary[2] = { 0xDEADBEEF64646464ULL, 0xCAFEBABE12345678ULL };
    uint64_t savedXmm6[2]{};
#if defined(__x86_64__)
    __asm__ __volatile__(
        "movdqu %%xmm6, (%0)\n\t"
        "movdqu (%1), %%xmm6\n\t"
        : : "r"(savedXmm6), "r"(canary) : "xmm6", "memory"
    );
#endif
    uint64_t fnStart = reinterpret_cast<uint64_t>(&VerifyZeroFrameCaptureAndXmm6);
    RtlCaptureContext(&ctx);
#if defined(__x86_64__)
    __asm__ __volatile__("movdqu (%0), %%xmm6\n\t" : : "r"(savedXmm6) : "xmm6", "memory");
#endif
    uint64_t capturedXmm6Lo = 0ULL;
    const auto* xmm6Ptr = reinterpret_cast<const uint64_t*>(ctx.fltSave + 0x100u);
    capturedXmm6Lo = xmm6Ptr[0];
    outXmm6Lo = capturedXmm6Lo;
    outRipDelta = (ctx.rip >= fnStart) ? (ctx.rip - fnStart) : 0xFFFFFFFFULL;
    return (sizeof(ctx) == 1232u) &&
           (outRipDelta > 0ULL && outRipDelta < 512ULL) &&
           (ctx.contextFlags == micant::abi::MICA_CONTEXT_FULL) &&
           (capturedXmm6Lo == 0xDEADBEEF64646464ULL);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(0xFFFFFFF5u);
    PrintLine(hOut, "=== Milestone 64: Unmodified C++23, API-Set v6, Scaling & 150-Export WDK Suite ===");
    int passed = 0;

    // ------------------------------------------------------------------------
    // Test 1: Binary Windows 10/11 API-Set Schema v6 (PEB+0x68 ApiSetMap)
    // ------------------------------------------------------------------------
    {
        uint64_t pebVa = 0ULL;
#if defined(__x86_64__)
        __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(pebVa));
#endif
        uint64_t apiSetPtr = pebVa ? *reinterpret_cast<const uint64_t*>(pebVa + micant::abi::MICA_PEB_APISET_PTR_OFFSET) : 0ULL;
        const auto* ns = reinterpret_cast<const micant::abi::MicaApiSetNamespaceV6*>(apiSetPtr);

        char h1[64]{}, h2[64]{}, h3[64]{}, h4[64]{};
        bool r1 = ResolveApiSetNameMica("api-ms-win-crt-stdio-l1-1-0.dll", h1, sizeof(h1)) != 0;
        bool r2 = ResolveApiSetNameMica("api-ms-win-core-processthreads-l1-1-0.dll", h2, sizeof(h2)) != 0;
        bool r3 = ResolveApiSetNameMica("api-ms-win-core-rtlsupport-l1-1-0.dll", h3, sizeof(h3)) != 0;
        bool r4 = ResolveApiSetNameMica("api-ms-win-security-base-l1-1-0.dll", h4, sizeof(h4)) != 0;

        void* hApiUcrt = LoadLibraryW(L"api-ms-win-crt-runtime-l1-1-0.dll");
        void* hRealUcrt = GetModuleHandleW(L"ucrtbase.dll");
        bool loadMatch = (hApiUcrt != nullptr && hApiUcrt == hRealUcrt);
        if (hApiUcrt) FreeLibrary(hApiUcrt);

        bool ok = (ns != nullptr && ns->version == 6u && ns->count == micant::abi::MICA_APISET_CONTRACT_COUNT) &&
                  r1 && StrEq(h1, "ucrtbase.dll") &&
                  r2 && StrEq(h2, "kernel32.dll") &&
                  r3 && StrEq(h3, "ntdll.dll") &&
                  r4 && StrEq(h4, "advapi32.dll") &&
                  loadMatch;
        if (ok) {
            passed++;
            AppendStr("[PASS] Test 1: Windows 10/11 API-Set Schema v6 (PEB+0x68 Ver=");
            AppendDec(ns->version);
            AppendStr(" Contracts=");
            AppendDec(ns->count);
            AppendStr(" CRT->ucrtbase Core->kernel32 Rtl->ntdll Sec->advapi32 LoadLibMatch=1)\r\n");
            FlushLine(hOut);
        } else {
            PrintLine(hOut, "[FAIL] Test 1: API-Set Schema v6 verification failed");
        }
    }

    // ------------------------------------------------------------------------
    // Test 2: Binary-Exact 1,232-Byte Win64 CONTEXT + Zero-Frame RtlCaptureContext + XMM6
    // ------------------------------------------------------------------------
    {
        uint64_t ripDelta = 0ULL;
        uint64_t xmm6Lo   = 0ULL;
        bool ok = VerifyZeroFrameCaptureAndXmm6(ripDelta, xmm6Lo);
        if (ok) {
            passed++;
            AppendStr("[PASS] Test 2: Binary-Exact 1232B Win64 CONTEXT (0x4D0) + Zero-Frame RtlCaptureContext (dRIP=");
            AppendDec(ripDelta);
            AppendStr(" XMM6=");
            AppendHex(xmm6Lo, 16);
            AppendStr(")\r\n");
            FlushLine(hOut);
        } else {
            PrintLine(hOut, "[FAIL] Test 2: Win64 CONTEXT / XMM6 capture failed");
        }
    }

    // ------------------------------------------------------------------------
    // Test 3: Scaled 8 MiB On-Demand DLL Arena, 32-Mod PEB.Ldr, & Live vcruntime140.dll
    // ------------------------------------------------------------------------
    {
        static constexpr const wchar_t* kDlls[] = {
            L"vcruntime140.dll", L"ucrtbase.dll", L"ole32.dll", L"shell32.dll",
            L"comctl32.dll", L"winmm.dll", L"ws2_32.dll", L"bcrypt.dll",
            L"crypt32.dll", L"user32.dll", L"gdi32.dll", L"shlwapi.dll"
        };
        void* handles[12]{};
        uint32_t loadedCount = 0u;
        bool allIn8MbArena = true;
        for (size_t i = 0; i < 12; ++i) {
            handles[i] = LoadLibraryW(kDlls[i]);
            if (handles[i]) {
                loadedCount++;
                uint64_t base = reinterpret_cast<uint64_t>(handles[i]);
                if (base < 0x0000008010000000ULL || base >= 0x0000008010800000ULL) {
                    allIn8MbArena = false;
                }
            }
        }

        // Verify live vcruntime140.dll exports (__std_type_info_compare & strstr)
        bool vcOk = false;
        if (handles[0]) {
            using StrStrFn = const char* (*)(const char*, const char*);
            auto pStrStr = reinterpret_cast<StrStrFn>(GetProcAddress(handles[0], "strstr"));
            auto pSpec   = GetProcAddress(handles[0], "__C_specific_handler");
            auto pHash   = GetProcAddress(handles[0], "__std_type_info_hash");
            if (pStrStr && pSpec && pHash) {
                const char* found = pStrStr("MicaNT_VCRuntime140_OK", "VCRuntime140");
                vcOk = (found != nullptr && found[0] == 'V');
            }
        }

        uint64_t pebVa = 0ULL;
#if defined(__x86_64__)
        __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(pebVa));
#endif
        const auto* ldr = reinterpret_cast<const micant::abi::MicaPebLdrTable*>(
            pebVa + micant::abi::MICA_PEB_LDR_TABLE_OFFSET
        );
        uint32_t peakMods = (ldr && ldr->magic == micant::abi::MICA_PEB_LDR_MAGIC) ? ldr->count : 0u;

        for (size_t i = 0; i < 12; ++i) {
            if (handles[i]) FreeLibrary(handles[i]);
        }

        bool ok = (loadedCount == 12u) && allIn8MbArena && vcOk && (peakMods >= 15u);
        if (ok) {
            passed++;
            AppendStr("[PASS] Test 3: Scaled 8MiB On-Demand DLL Arena + 32-Mod PEB.Ldr (PeakMods=");
            AppendDec(peakMods);
            AppendStr(" Loaded=12/12 incl. vcruntime140.dll OK)\r\n");
            FlushLine(hOut);
        } else {
            AppendStr("[FAIL] Test 3: Loaded="); AppendDec(loadedCount);
            AppendStr(" PeakMods="); AppendDec(peakMods);
            AppendStr(" vcOk="); AppendDec(vcOk ? 1 : 0);
            AppendStr("\r\n"); FlushLine(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 4: Unmodified Retail C++23 STL + try/catch EH (~845 KiB!) Off C:\ NTFS 3.1
    // ------------------------------------------------------------------------
    {
        static char capBuf[1024]{};
        uint32_t capLen = 0u, exitCode = 0u;
        wchar_t cmd[] = L"unmod_cxx23_app.exe --verify-m64";
        bool ran = SpawnAndCaptureStdout(
            L"C:\\Windows\\System32\\unmod_cxx23_app.exe",
            cmd, capBuf, sizeof(capBuf), capLen, exitCode
        );
        bool ok = ran && (exitCode == 0x64u) &&
                  StrContains(capBuf, "Unmodified C++23 STL on MicaNT!") &&
                  StrContains(capBuf, "sorted=[1,7,13,42,64,99]") &&
                  StrContains(capBuf, "sqrt(4096)=64.0") &&
                  StrContains(capBuf, "Caught C++ exception: MicaNT_Live_Cxx23_EH_OK") &&
                  StrContains(capBuf, "[dtor] GlobalCtorGuard OK");
        if (ok) {
            passed++;
            PrintLine(hOut, "[PASS] Test 4: Unmodified Retail C++23 STL + try/catch EH + Static Ctor/Dtor Off C:\\ NTFS (Exit=0x64)");
        } else {
            AppendStr("[FAIL] Test 4: Unmodified C++23 App ran="); AppendDec(ran ? 1 : 0);
            AppendStr(" Exit="); AppendHex(exitCode, 8);
            AppendStr(" Out='"); AppendStr(capBuf); AppendStr("'\r\n");
            FlushLine(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 5: LSW 180 — Unmodified Retail UCRT C App Live Off E:\ Linux Ext4!
    // ------------------------------------------------------------------------
    {
        int32_t copied = CopyFileW(L"C:\\Windows\\System32\\unmod_c_app.exe", L"E:\\unmod_c_app.exe", 0);
        static char capBuf[512]{};
        uint32_t capLen = 0u, exitCode = 0u;
        wchar_t cmd[] = L"E:\\unmod_c_app.exe --lsw180-ext4";
        bool ran = (copied != 0) && SpawnAndCaptureStdout(
            L"E:\\unmod_c_app.exe", cmd, capBuf, sizeof(capBuf), capLen, exitCode
        );
        int32_t deleted = DeleteFileW(L"E:\\unmod_c_app.exe");
        bool ok = (copied != 0) && ran && (exitCode == 0x65u) &&
                  StrContains(capBuf, "LSW180_UNMOD_C_EXT4_OK") &&
                  StrContains(capBuf, "[atexit] unmod_c_app cleanup OK") &&
                  (deleted != 0);
        if (ok) {
            passed++;
            PrintLine(hOut, "[PASS] Test 5: LSW 180 Unmodified Retail UCRT C App Live Off E:\\ Linux Ext4 (Exit=0x65 + Zero-Leak Cleanup)");
        } else {
            AppendStr("[FAIL] Test 5: LSW180 Ext4 cp="); AppendDec(copied ? 1 : 0);
            AppendStr(" ran="); AppendDec(ran ? 1 : 0);
            AppendStr(" Exit="); AppendHex(exitCode, 8);
            AppendStr(" del="); AppendDec(deleted ? 1 : 0);
            AppendStr("\r\n"); FlushLine(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 6: UTF-8/UTF-16 Codec (incl. Surrogate Pair) + Process Env + GetThreadId
    // ------------------------------------------------------------------------
    {
        // "Mica\xC3\xA9\xF0\x9F\x9A\x80" = "Mica" + U+00E9 + U+1F680 (rocket emoji surrogate pair!)
        const char utf8In[] = { 'M','i','c','a', static_cast<char>(0xC3), static_cast<char>(0xA9),
                                static_cast<char>(0xF0), static_cast<char>(0x9F), static_cast<char>(0x9A), static_cast<char>(0x80), '\0' };
        wchar_t wOut[32]{};
        char    u8Round[32]{};
        int32_t wLen = MultiByteToWideChar(65001u, 0u, utf8In, -1, wOut, 32);
        int32_t uLen = WideCharToMultiByte(65001u, 0u, wOut, -1, u8Round, 32, nullptr, nullptr);
        bool codecOk = (wLen == 8) && (wOut[4] == 0x00E9u) && (wOut[5] == 0xD83Du) && (wOut[6] == 0xDE80u) &&
                       (uLen == 11) && StrEq(utf8In, u8Round);

        char osBuf[64]{};
        uint32_t osLen = GetEnvironmentVariableA("OS", osBuf, sizeof(osBuf));
        int32_t setOk  = SetEnvironmentVariableA("MICANT_M64", "UNMODIFIED_WIN32");
        char m64Buf[64]{};
        uint32_t m64Len = GetEnvironmentVariableA("MICANT_M64", m64Buf, sizeof(m64Buf));
        wchar_t* envBlk = GetEnvironmentStringsW();
        bool freeEnvOk  = (envBlk != nullptr) && (FreeEnvironmentStringsW(envBlk) != 0);
        (void)SetEnvironmentVariableA("MICANT_M64", nullptr);

        uint32_t curTid = GetCurrentThreadId();
        uint32_t qTid   = GetThreadId(reinterpret_cast<void*>(~1ULL));
        bool ok = codecOk && (osLen == 6u && StrEq(osBuf, "MicaNT")) &&
                  (setOk != 0 && m64Len == 16u && StrEq(m64Buf, "UNMODIFIED_WIN32")) &&
                  freeEnvOk && (curTid != 0u && qTid == curTid);
        if (ok) {
            passed++;
            AppendStr("[PASS] Test 6: UTF-8<->UTF-16 Surrogate Codec + Win32 EnvVars (OS=MicaNT) + GetThreadId (TID=");
            AppendDec(curTid);
            AppendStr(")\r\n");
            FlushLine(hOut);
        } else {
            PrintLine(hOut, "[FAIL] Test 6: UTF-8/Env/GetThreadId check failed");
        }
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 150-Export WDK Audit (micadiag.sys 146 IAT, IOCTL 0x002200C8)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaScaleWdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* devName = "\\Device\\MicaDiag";
        for (size_t i = 0; devName[i] && i + 1 < sizeof(req.deviceName); ++i) req.deviceName[i] = devName[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_SCALE_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t okIoctl = DeviceIoControlMica(&req);
        uint32_t retBytes = req.outBytesReturned;
        bool ok = (okIoctl != 0) && (retBytes == sizeof(rep)) &&
                  (rep.magic == 0x53433634u) &&
                  (rep.exportsTested == 8u) &&
                  (rep.sysThreadOk == 1u) &&
                  (rep.sysThreadApicId >= 1u) &&
                  (rep.sysThreadResult == 0x64C0DE55u) &&
                  (rep.lookasideOk == 1u) &&
                  (rep.lookasideHits >= 2u) &&
                  (rep.lookasideReusedAddr == 1u) &&
                  (rep.mdlOk == 1u) &&
                  (rep.mdlPageCount == 2u) &&
                  (rep.mdlFirstPhys != 0ULL);
        if (ok) {
            passed++;
            AppendStr("[PASS] Test 7: 150-Export WDK (PsCreateSystemThread APIC=");
            AppendDec(rep.sysThreadApicId);
            AppendStr(" Magic=");
            AppendHex(rep.sysThreadResult, 8);
            AppendStr(" LookasideHits=");
            AppendDec(rep.lookasideHits);
            AppendStr(" MDL=");
            AppendDec(rep.mdlPageCount);
            AppendStr("p PA=");
            AppendHex(rep.mdlFirstPhys, 8);
            AppendStr(")\r\n");
            FlushLine(hOut);
        } else {
            AppendStr("[FAIL] Test 7: 150-Export WDK ioctl="); AppendDec(okIoctl ? 1 : 0);
            AppendStr(" sys="); AppendDec(rep.sysThreadOk);
            AppendStr(" apic="); AppendDec(rep.sysThreadApicId);
            AppendStr(" la="); AppendDec(rep.lookasideOk);
            AppendStr(" mdl="); AppendDec(rep.mdlOk);
            AppendStr("\r\n"); FlushLine(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 8: Scaled Kernel Telemetry & Zero-Leak Verification (SSN 0xF4)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaScalingCompatTelemetry tel{};
        int32_t qOk = QueryScalingCompatTelemetryMica(&tel);
        bool ok = (qOk != 0) &&
                  (tel.maxProcs == 32u) &&
                  (tel.maxPebLdrModules == 32u) &&
                  (tel.maxDllArenaBytes == 8u * 1024u * 1024u) &&
                  (tel.maxLargeExeBytes == 16u * 1024u * 1024u) &&
                  (tel.apiSetVersion == 6u) &&
                  (tel.apiSetContractCount == micant::abi::MICA_APISET_CONTRACT_COUNT) &&
                  (tel.apiSetResolvesTotal >= 10u) &&
                  (tel.largeExeLoadsTotal >= 1u) &&
                  (tel.sysThreadsCreated >= 1u) &&
                  (tel.sysThreadsCompleted == tel.sysThreadsCreated) &&
                  (tel.sysThreadsActive == 0u) &&
                  (tel.lookasideAllocs >= 4u) &&
                  (tel.lookasideAllocs == tel.lookasideFrees) &&
                  (tel.mdlsAllocated >= 1u) &&
                  (tel.mdlsAllocated == tel.mdlsFreed) &&
                  (tel.wdkExportCount >= 150u) &&
                  (tel.contextStructSize == 1232u);
        if (ok) {
            passed++;
            AppendStr("[PASS] Test 8: Scaled Kernel Telemetry (MaxProcs=");
            AppendDec(tel.maxProcs);
            AppendStr(" LdrMods=");
            AppendDec(tel.maxPebLdrModules);
            AppendStr(" DllArena=8MiB LargeExe=");
            AppendDec(tel.largeExeLoadsTotal);
            AppendStr(" ApiSetRes=");
            AppendDec(tel.apiSetResolvesTotal);
            AppendStr(" SysThActive=0 WDK=");
            AppendDec(tel.wdkExportCount);
            AppendStr(" Ctx=");
            AppendDec(tel.contextStructSize);
            AppendStr("B)\r\n");
            FlushLine(hOut);
        } else {
            AppendStr("[FAIL] Test 8: Telemetry qOk="); AppendDec(qOk ? 1 : 0);
            AppendStr(" maxP="); AppendDec(tel.maxProcs);
            AppendStr(" apiRes="); AppendDec(tel.apiSetResolvesTotal);
            AppendStr(" lgExe="); AppendDec(tel.largeExeLoadsTotal);
            AppendStr(" sysAct="); AppendDec(tel.sysThreadsActive);
            AppendStr("\r\n"); FlushLine(hOut);
        }
    }

    AppendStr("Milestone 64 Unmodified C++23/API-Set/Scaling/150-WDK Suite Summary: ");
    AppendDec(static_cast<uint64_t>(passed));
    AppendStr("/8 PASSED\r\n");
    FlushLine(hOut);
    ExitProcess((passed == 8) ? 0u : 1u);
}
