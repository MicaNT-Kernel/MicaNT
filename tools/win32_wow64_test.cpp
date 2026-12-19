/**
 * @file win32_wow64_test.cpp
 * @brief Milestone 65 8-Test Live Hardware Suite:
 *        Clean-Room Windows NT x64 Hardware WoW64 (32-Bit x86 Compatibility Mode CS=0x0023,
 *        Heaven's Gate CS=0x23 <-> CS=0x33 wow64cpu.dll, C:\Windows\SysWOW64\ DLL Suite,
 *        Private <4 GiB KPTI uPml4[0], Dual PEB64/PEB32 & TEB64/TEB32 via IA32_FS_BASE,
 *        Authentic File System Redirector System32->SysWOW64 & Sysnative, Unmodified Retail
 *        32-Bit C++23 STL + try/catch EH, LSW 180 32-Bit Ext4 Execution, Faulting 32-Bit
 *        #PF Crash Isolation) & 158-Export WDK (IoIs32bitProcess / IoWorkItem / KTIMER).
 *
 * Freestanding ISO C++23. ZERO direct syscalls (dynamic KERNEL32.dll IAT only!).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wow64.hpp"
#include "micant/shared/abi/ddk.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(c);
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

struct NativeSysInfo64 {
    uint16_t wProcessorArchitecture;
    uint16_t wReserved;
    uint32_t dwPageSize;
    uint64_t lpMinApp;
    uint64_t lpMaxApp;
    uint64_t dwActiveMask;
    uint32_t dwNumProcs;
    uint32_t dwProcType;
    uint32_t dwAllocGran;
    uint16_t wProcLevel;
    uint16_t wProcRev;
};

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* outW, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t len, uint32_t* outR, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta, int32_t inheritHandles,
    uint32_t creationFlags, void* env, const wchar_t* curDir, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hObj, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProc, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t  CopyFileW(const wchar_t* existingFile, const wchar_t* newFile, int32_t failIfExists) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* fileName) noexcept;
__declspec(dllimport) int32_t  IsWow64Process(void* hProcess, int32_t* wow64Process) noexcept;
__declspec(dllimport) int32_t  IsWow64Process2(void* hProcess, uint16_t* processMachine, uint16_t* nativeMachine) noexcept;
__declspec(dllimport) uint32_t GetSystemWow64DirectoryW(wchar_t* lpBuffer, uint32_t uSize) noexcept;
__declspec(dllimport) void     GetNativeSystemInfo(void* lpSystemInfo) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryWow64TelemetryMica(micant::abi::MicaWow64Telemetry* outTel) noexcept;

} // extern "C"

namespace {

static char s_line[512]{};
static uint32_t s_pos = 0u;

void Flush(void* hOut) noexcept {
    if (s_pos > 0u) {
        uint32_t w = 0u;
        WriteFile(hOut, s_line, s_pos, &w, nullptr);
        s_pos = 0u;
    }
}

void AppStr(const char* s) noexcept {
    while (s && *s && s_pos + 1u < sizeof(s_line)) s_line[s_pos++] = *s++;
}

void AppDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0ULL) tmp[n++] = '0';
    else while (v > 0ULL) { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
    while (n > 0 && s_pos + 1u < sizeof(s_line)) s_line[s_pos++] = tmp[--n];
}

void AppHex(uint64_t v, int digits) noexcept {
    static constexpr char kH[] = "0123456789ABCDEF";
    AppStr("0x");
    for (int i = digits - 1; i >= 0 && s_pos + 1u < sizeof(s_line); --i) {
        s_line[s_pos++] = kH[(v >> (i * 4)) & 0xFu];
    }
}

void PrintLn(void* hOut, const char* s) noexcept {
    AppStr(s);
    AppStr("\r\n");
    Flush(hOut);
}

bool StrContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool WcsEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b && *a == *b) { ++a; ++b; }
    return *a == L'\0' && *b == L'\0';
}

bool RunChildCapture(
    const wchar_t* appPath,
    const wchar_t* cmdLine,
    uint32_t& outExitCode,
    char* outBuf,
    uint32_t outCap
) noexcept {
    outExitCode = 0xFFFFFFFFu;
    if (outBuf && outCap > 0u) outBuf[0] = '\0';

    void* hRead = nullptr;
    void* hWrite = nullptr;
    SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
    if (!CreatePipe(&hRead, &hWrite, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb = sizeof(si);
    si.dwFlags = 0x00000100u; // STARTF_USESTDHANDLES
    si.hStdInput  = GetStdHandle(0xFFFFFFF6u);
    si.hStdOutput = hWrite;
    si.hStdError  = hWrite;

    wchar_t cmdMut[260]{};
    if (cmdLine) {
        size_t i = 0;
        while (cmdLine[i] && i + 1 < 260) { cmdMut[i] = cmdLine[i]; ++i; }
        cmdMut[i] = L'\0';
    }

    ProcessInfo pi{};
    int32_t ok = CreateProcessW(
        appPath, cmdLine ? cmdMut : nullptr, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi
    );
    CloseHandle(hWrite);
    if (!ok) {
        CloseHandle(hRead);
        return false;
    }

    (void)WaitForSingleObject(pi.hProcess, 15000u);
    (void)GetExitCodeProcess(pi.hProcess, &outExitCode);

    uint32_t total = 0u;
    if (outBuf && outCap > 1u) {
        for (int tries = 0; tries < 8 && total + 1u < outCap; ++tries) {
            uint32_t got = 0u;
            if (!ReadFile(hRead, outBuf + total, outCap - 1u - total, &got, nullptr) || got == 0u) break;
            total += got;
        }
        outBuf[total] = '\0';
    }

    CloseHandle(hRead);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(0xFFFFFFF5u);
    uint32_t passed = 0u;

    PrintLn(hOut, "==========================================================================");
    PrintLn(hOut, "  MicaNT Milestone 65: Hardware WoW64 (32-Bit CS=0x23) & 158-Export WDK  ");
    PrintLn(hOut, "==========================================================================");

    // ------------------------------------------------------------------------
    // Test 1: Native x64 Host WoW64 Query APIs
    // ------------------------------------------------------------------------
    {
        int32_t isWow = 99;
        uint16_t procMach = 0xFFFFu, natMach = 0u;
        wchar_t wowDir[64]{};
        NativeSysInfo64 nsi{};
        int32_t ok1 = IsWow64Process(GetCurrentProcess(), &isWow);
        int32_t ok2 = IsWow64Process2(GetCurrentProcess(), &procMach, &natMach);
        uint32_t dirLen = GetSystemWow64DirectoryW(wowDir, 64u);
        GetNativeSystemInfo(&nsi);

        bool pass = ok1 && isWow == 0 &&
                    ok2 && procMach == micant::abi::MICA_IMAGE_FILE_MACHINE_UNKNOWN &&
                    natMach == micant::abi::MICA_IMAGE_FILE_MACHINE_AMD64 &&
                    dirLen == 19u && WcsEq(wowDir, L"C:\\Windows\\SysWOW64") &&
                    nsi.wProcessorArchitecture == 9u && nsi.dwNumProcs == 4u;
        if (pass) {
            ++passed;
            AppStr("[M65-T1] PASS: Native x64 IsWow64=0 IsWow64Process2=(0x0000,0x8664) Dir=C:\\Windows\\SysWOW64 CPUs=");
            AppDec(nsi.dwNumProcs);
            AppStr("\r\n");
            Flush(hOut);
        } else {
            PrintLn(hOut, "[M65-T1] FAIL: Native x64 WoW64 host APIs");
        }
    }

    // ------------------------------------------------------------------------
    // Test 2 & Test 3: Live 32-Bit CS=0x23 Hardware Probe + File System Redirector
    // ------------------------------------------------------------------------
    char probeOut[1024]{};
    uint32_t probeExit = 0u;
    bool probeRan = RunChildCapture(
        L"C:\\Windows\\SysWOW64\\wow32_probe.exe",
        L"C:\\Windows\\SysWOW64\\wow32_probe.exe",
        probeExit, probeOut, sizeof(probeOut)
    );
    {
        bool t2Pass = probeRan && probeExit == 0x65u &&
                      StrContains(probeOut, "CS=0x00000023") &&
                      StrContains(probeOut, "DS=0x0000002B") &&
                      StrContains(probeOut, "TEB32=0x7EF00000") &&
                      StrContains(probeOut, "PEB32=0x7EF02000") &&
                      StrContains(probeOut, "Gate=0x78FE0000");
        if (t2Pass) {
            ++passed;
            PrintLn(hOut, "[M65-T2] PASS: HW 32-Bit CS=0x23/DS=0x2B TEB32=0x7EF00000 PEB32=0x7EF02000 Gate=0x78FE0000 <4GiB+ApiSetV6");
        } else {
            AppStr("[M65-T2] FAIL: wow32_probe exit="); AppHex(probeExit, 8);
            AppStr(" out="); AppStr(probeOut); AppStr("\r\n"); Flush(hOut);
        }

        bool t3Pass = probeRan && probeExit == 0x65u &&
                      StrContains(probeOut, "Sys32->PE32(0x010B) Sysnative->PE32+(0x020B)");
        if (t3Pass) {
            ++passed;
            PrintLn(hOut, "[M65-T3] PASS: Authentic WoW64 FS Redirector (System32->SysWOW64 0x010B, Sysnative->0x020B, Disable/Revert OK)");
        } else {
            PrintLn(hOut, "[M65-T3] FAIL: WoW64 FS Redirector check");
        }
    }

    // ------------------------------------------------------------------------
    // Test 4: Unmodified Retail 32-Bit x86 C++23 STL + try/catch EH + NTFS I/O
    // ------------------------------------------------------------------------
    {
        char cxxOut[1024]{};
        uint32_t cxxExit = 0u;
        bool ok = RunChildCapture(
            L"C:\\Windows\\SysWOW64\\unmod_wow32_cxx.exe",
            L"C:\\Windows\\SysWOW64\\unmod_wow32_cxx.exe",
            cxxExit, cxxOut, sizeof(cxxOut)
        );
        bool pass = ok && cxxExit == 0x65u &&
                    StrContains(cxxOut, "ptrSize=4") &&
                    StrContains(cxxOut, "MicaNT_WoW64_32Bit_EH_OK") &&
                    StrContains(cxxOut, "MicaNT_WoW64_32Bit_CXX23_NTFS_OK") &&
                    StrContains(cxxOut, "Static C++ destructor ran cleanly");
        if (pass) {
            ++passed;
            PrintLn(hOut, "[M65-T4] PASS: Unmodified Retail 32-Bit C++23 STL + try/catch EH + Static Ctor/Dtor + NTFS I/O (Exit=0x65)");
        } else {
            AppStr("[M65-T4] FAIL: unmod_wow32_cxx exit="); AppHex(cxxExit, 8);
            AppStr(" out="); AppStr(cxxOut); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 5: LSW 180 32-Bit — Unmodified Retail 32-Bit UCRT C Executed Off E:\ Linux Ext4!
    // ------------------------------------------------------------------------
    {
        int32_t cpOk = CopyFileW(L"C:\\Windows\\SysWOW64\\unmod_wow32_c.exe", L"E:\\wow32_lsw.exe", 0);
        char lswOut[1024]{};
        uint32_t lswExit = 0u;
        bool runOk = cpOk && RunChildCapture(
            L"E:\\wow32_lsw.exe",
            L"E:\\wow32_lsw.exe --lsw180-32bit",
            lswExit, lswOut, sizeof(lswOut)
        );
        int32_t delOk = DeleteFileW(L"E:\\wow32_lsw.exe");
        bool pass = cpOk && runOk && delOk && lswExit == 0x32u &&
                    StrContains(lswOut, "LSW180_WOW64_32BIT_EXT4_OK") &&
                    StrContains(lswOut, "ptrSize=4") &&
                    StrContains(lswOut, "OS=MicaNT") &&
                    StrContains(lswOut, "atexit() cleanly invoked");
        if (pass) {
            ++passed;
            PrintLn(hOut, "[M65-T5] PASS: LSW 180 32-Bit! Unmodified Retail 32-Bit PE32 Executed Live Off E:\\ Linux Ext4 (Exit=0x32)");
        } else {
            AppStr("[M65-T5] FAIL: LSW 180 32-Bit cp="); AppDec(static_cast<uint64_t>(cpOk));
            AppStr(" exit="); AppHex(lswExit, 8); AppStr(" out="); AppStr(lswOut); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 6: Hardware #PF Crash Isolation of Faulting 32-Bit WoW64 Child
    // ------------------------------------------------------------------------
    {
        char crashOut[512]{};
        uint32_t crashExit = 0u;
        bool ran = RunChildCapture(
            L"C:\\Windows\\SysWOW64\\wow32_probe.exe",
            L"C:\\Windows\\SysWOW64\\wow32_probe.exe --crash",
            crashExit, crashOut, sizeof(crashOut)
        );
        bool pass = ran && crashExit == 0xC0000005u;
        if (pass) {
            ++passed;
            PrintLn(hOut, "[M65-T6] PASS: 32-Bit WoW64 #PF Crash Isolation (0xDEAD0000 -> Exit=0xC0000005, Host Unharmed)");
        } else {
            AppStr("[M65-T6] FAIL: crash exit="); AppHex(crashExit, 8); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 7: 158-Export WDK Audit (micadiag.sys 154 IAT, IOCTL 0x002200CC)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaWow64WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_WOW64_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ok = DeviceIoControlMica(&req);
        bool wowSaw32 = probeRan && StrContains(probeOut, "IoIs32bit=1");
        bool pass = ok && req.outBytesReturned == sizeof(rep) &&
                    rep.magic == 0x57363544u &&
                    rep.callerIs32Bit == 0u &&
                    wowSaw32 &&
                    rep.workItemOk == 1u &&
                    rep.workItemMagic == 0x65C0DE55u &&
                    rep.timerFireOk == 1u &&
                    rep.timerDpcFired == 1u &&
                    rep.timerCancelOk == 1u &&
                    rep.wdkTotalExports == 158u;
        if (pass) {
            ++passed;
            AppStr("[M65-T7] PASS: 158-WDK micadiag.sys IOCTL 0x002200CC IoIs32bit(x64=0,WoW64=1) WorkItem(AP=");
            AppDec(rep.workItemApicId);
            AppStr(") KTIMER(Expired=1 DPC=1 Cancelled=1)\r\n");
            Flush(hOut);
        } else {
            AppStr("[M65-T7] FAIL: WDK audit ok="); AppDec(static_cast<uint64_t>(ok));
            AppStr(" is32="); AppDec(rep.callerIs32Bit);
            AppStr(" wi="); AppDec(rep.workItemOk);
            AppStr(" tm="); AppDec(rep.timerFireOk);
            AppStr(" cn="); AppDec(rep.timerCancelOk);
            AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak WoW64 & WDK Ring-0 Telemetry (SSN 0xF5)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaWow64Telemetry tel{};
        int32_t ok = QueryWow64TelemetryMica(&tel);
        bool pass = ok &&
                    tel.magic == 0x574F5736u &&
                    tel.wow64Enabled == 1u &&
                    tel.wow64ProcsCreated >= 4u &&
                    tel.wow64ProcsActive == 0u &&
                    tel.wow64Pe32Loads >= 10u &&
                    tel.wow64HeavensGateCalls >= 30u &&
                    tel.wow64FsRedirects >= 2u &&
                    tel.wow64SysnativeBypasses >= 1u &&
                    tel.wow64LowPagesMapped > 0u &&
                    tel.wow64LowPagesMapped == tel.wow64LowPagesReclaimed &&
                    tel.ioWorkItemsQueued >= 2u &&
                    tel.ioWorkItemsCompleted == tel.ioWorkItemsQueued &&
                    tel.ioWorkItemsActive == 0u &&
                    tel.kTimersArmed >= 2u &&
                    tel.kTimersExpired >= 2u &&
                    tel.kTimersCancelled >= 2u &&
                    tel.ioIs32bitTrueCount >= 1u &&
                    tel.ioIs32bitFalseCount >= 1u &&
                    tel.wdkExportCount == 158u;
        if (pass) {
            ++passed;
            AppStr("[M65-T8] PASS: Zero-Leak Telemetry Procs="); AppDec(tel.wow64ProcsCreated);
            AppStr(" Active=0 PE32Loads="); AppDec(tel.wow64Pe32Loads);
            AppStr(" GateCalls="); AppDec(tel.wow64HeavensGateCalls);
            AppStr(" FsRedir="); AppDec(tel.wow64FsRedirects);
            AppStr(" Sysnat="); AppDec(tel.wow64SysnativeBypasses);
            AppStr(" LowPFN="); AppDec(tel.wow64LowPagesMapped);
            AppStr("/"); AppDec(tel.wow64LowPagesReclaimed);
            AppStr(" WDK="); AppDec(tel.wdkExportCount);
            AppStr("\r\n");
            Flush(hOut);
        } else {
            AppStr("[M65-T8] FAIL: Tel procs="); AppDec(tel.wow64ProcsCreated);
            AppStr(" act="); AppDec(tel.wow64ProcsActive);
            AppStr(" gate="); AppDec(tel.wow64HeavensGateCalls);
            AppStr(" redir="); AppDec(tel.wow64FsRedirects);
            AppStr(" sysnat="); AppDec(tel.wow64SysnativeBypasses);
            AppStr(" low="); AppDec(tel.wow64LowPagesMapped);
            AppStr("/"); AppDec(tel.wow64LowPagesReclaimed);
            AppStr(" wi="); AppDec(tel.ioWorkItemsQueued);
            AppStr("/"); AppDec(tel.ioWorkItemsCompleted);
            AppStr(" wdk="); AppDec(tel.wdkExportCount);
            AppStr("\r\n"); Flush(hOut);
        }
    }

    AppStr("==========================================================================\r\n");
    AppStr("[M65-WOW64] SUMMARY: "); AppDec(passed); AppStr("/8 PASSED\r\n");
    AppStr("==========================================================================\r\n");
    Flush(hOut);

    ExitProcess((passed == 8u) ? 0u : 1u);
}
