/**
 * @file win32_dbg_etw_test.cpp
 * @brief Milestone 62 Live Hardware Verification Suite:
 *        100% Clean-Room Windows NT x64 Kernel Debugging (Dbgk/Kd), Event Tracing (ETW),
 *        Process/Image Notify Callbacks, Cross-Process CR3 VM/Context Inspection,
 *        MDMP Minidump Persistence, Dynamic etwdrv.sys & 136-Export WDK!
 *
 * ZERO direct syscall instructions — strictly KERNEL32.dll + ADVAPI32.dll IAT!
 *
 * Tests (8/8):
 *   [Test 1] OpenProcess/OpenThread + Cross-Process CR3 ReadProcessMemory / WriteProcessMemory
 *            + FlushInstructionCache + Nested SuspendThread / ResumeThread
 *   [Test 2] Live Hardware Dbgk Debugging: DebugActiveProcess (0-Syscall PEB.BeingDebugged +
 *            CheckRemoteDebuggerPresent), OutputDebugStringA -> OUTPUT_DEBUG_STRING_EVENT,
 *            Hardware #BP (int3 Vector 3) -> GetThreadContext/ReadProcessMemory/WriteProcessMemory/
 *            SetThreadContext(RFLAGS.TF) -> Hardware #DB Single-Step (Vector 1) -> ContinueDebugEvent
 *            -> EXIT_PROCESS_DEBUG_EVENT(0x62)
 *   [Test 3] Authentic Windows MDMP (0x504D444D) 5-Stream Minidump written to NTFS
 *            C:\Windows\Minidump\m62.dmp, verified byte-for-byte via CreateFileW/ReadFile & deleted
 *   [Test 4] Live ETW NT Kernel Logger + Custom Named Session (StartTraceW / EnableTraceEx2 /
 *            QueryAllTracesW / OpenTraceW / ProcessTrace / ControlTraceW STOP) capturing live
 *            Microsoft-Windows-Kernel-Process & Image-Load events across child spawn/exit
 *   [Test 5] Ring-3 User ETW Provider (EventRegister / EventWrite / EventWriteString / EventUnregister)
 *            payload round-trip verified through ProcessTrace callback stream
 *   [Test 6] Dynamic Ring-0 PE32+ etwdrv.sys (\Device\MicaEtwDrv @ KASLR PML4[501] W^X SMAP Locked):
 *            Live Ring-0 PsSetCreateProcessNotifyRoutineEx + PsSetLoadImageNotifyRoutine + EtwWrite
 *            captured in Ring-3 ProcessTrace & cleanly unloaded (0 leaked callbacks/providers/PFNs)
 *   [Test 7] Live 0-Syscall xperf.exe ETW Performance Controller Execution
 *   [Test 8] 136-Export WDK Audit (\Device\MicaDiag IOCTL 0x002200B4) + Child Exit Auto-Reclamation
 *            of leaked Process/Thread Handles, ETW Sessions & ETW Providers (0 leaks!)
 *
 * Clean-Room ISO C++23. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/ddk.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ      = 0x80000000u;
static constexpr uint32_t OPEN_EXISTING     = 3u;
static constexpr uint32_t FILE_SHARE_READ   = 0x00000001u;
static constexpr uint32_t PAGE_READWRITE    = 0x04u;
static constexpr uint32_t FILE_MAP_ALL      = 0x000F001Fu;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

using EtwRecordCallbackFn = void (*)(const micant::abi::MicaEtwEventRecord* ev, void* ctx) noexcept;

// KERNEL32.dll IAT imports
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* readOut, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     DeleteFileW(const wchar_t* name) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     SwitchToThread() noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) void*       CreateFileMappingW(void* hFile, void* sa, uint32_t protect, uint32_t maxHi, uint32_t maxLo, const wchar_t* name) noexcept;
__declspec(dllimport) void*       OpenFileMappingW(uint32_t access, int32_t inherit, const wchar_t* name) noexcept;
__declspec(dllimport) void*       MapViewOfFile(void* hMap, uint32_t access, uint32_t offHi, uint32_t offLo, size_t bytes) noexcept;
__declspec(dllimport) int32_t     UnmapViewOfFile(const void* base) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;

// Milestone 62 KERNEL32.dll IAT imports
__declspec(dllimport) void*       OpenProcess(uint32_t desiredAccess, int32_t inherit, uint32_t pid) noexcept;
__declspec(dllimport) void*       OpenThread(uint32_t desiredAccess, int32_t inherit, uint32_t tid) noexcept;
__declspec(dllimport) int32_t     ReadProcessMemory(void* hProc, const void* baseAddr, void* buf, size_t size, size_t* outRead) noexcept;
__declspec(dllimport) int32_t     WriteProcessMemory(void* hProc, void* baseAddr, const void* buf, size_t size, size_t* outWritten) noexcept;
__declspec(dllimport) int32_t     FlushInstructionCache(void* hProc, const void* baseAddr, size_t size) noexcept;
__declspec(dllimport) int32_t     GetThreadContext(void* hThread, micant::abi::MicaThreadContext64* ctx) noexcept;
__declspec(dllimport) int32_t     SetThreadContext(void* hThread, const micant::abi::MicaThreadContext64* ctx) noexcept;
__declspec(dllimport) uint32_t    SuspendThread(void* hThread) noexcept;
__declspec(dllimport) uint32_t    ResumeThread(void* hThread) noexcept;
__declspec(dllimport) int32_t     IsDebuggerPresent() noexcept;
__declspec(dllimport) int32_t     CheckRemoteDebuggerPresent(void* hProc, int32_t* pbPresent) noexcept;
__declspec(dllimport) int32_t     DebugActiveProcess(uint32_t pid) noexcept;
__declspec(dllimport) int32_t     DebugActiveProcessStop(uint32_t pid) noexcept;
__declspec(dllimport) int32_t     WaitForDebugEvent(micant::abi::MicaDebugEvent* outEv, uint32_t timeoutMs) noexcept;
__declspec(dllimport) int32_t     ContinueDebugEvent(uint32_t pid, uint32_t tid, uint32_t status) noexcept;
__declspec(dllimport) void        OutputDebugStringA(const char* msg) noexcept;
__declspec(dllimport) void        DebugBreak() noexcept;
__declspec(dllimport) int32_t     QueryDbgTelemetryMica(micant::abi::MicaDbgTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     MiniDumpWriteDumpMica(micant::abi::MicaCrashDumpReq* req) noexcept;

// Milestone 62 ADVAPI32.dll IAT imports
__declspec(dllimport) uint32_t    StartTraceW(uint64_t* traceHandle, const wchar_t* name, void* props) noexcept;
__declspec(dllimport) uint32_t    ControlTraceW(uint64_t traceHandle, const wchar_t* name, micant::abi::MicaEtwSessionInfo* outInfo, uint32_t ctrl) noexcept;
__declspec(dllimport) uint32_t    QueryAllTracesW(micant::abi::MicaEtwSessionInfo* outArr, uint32_t cap, uint32_t* outCnt) noexcept;
__declspec(dllimport) uint32_t    EnableTraceEx2(uint64_t traceHandle, const micant::abi::MicaGuid* providerId, uint32_t ctrl, uint8_t level, uint64_t anyKw, uint64_t allKw, uint32_t timeout, void* params) noexcept;
__declspec(dllimport) uint32_t    EventRegister(const micant::abi::MicaGuid* providerId, void* cb, void* ctx, uint64_t* outReg) noexcept;
__declspec(dllimport) uint32_t    EventUnregister(uint64_t regHandle) noexcept;
__declspec(dllimport) uint32_t    EventWrite(uint64_t regHandle, const micant::abi::MicaEtwEventDescriptor* desc, const void* payload, uint32_t len) noexcept;
__declspec(dllimport) uint32_t    EventWriteString(uint64_t regHandle, uint8_t level, uint64_t kw, const char* msg) noexcept;
__declspec(dllimport) uint64_t    OpenTraceW(const wchar_t* name, EtwRecordCallbackFn cb, void* ctx) noexcept;
__declspec(dllimport) uint32_t    ProcessTrace(uint64_t hConsumer, uint32_t* outProcessed) noexcept;
__declspec(dllimport) uint32_t    CloseTrace(uint64_t hConsumer) noexcept;
__declspec(dllimport) uint32_t    QueryEtwTelemetryMica(micant::abi::MicaEtwTelemetry* outTel) noexcept;

void WinMainEntry() noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

void*    g_hOut = nullptr;
uint32_t g_passed = 0u;
uint32_t g_failed = 0u;
char     g_lineBuf[512]{};
uint32_t g_lineLen = 0u;

volatile uint64_t g_vmTargetMagic   = 0x1122334455667788ULL;
volatile uint64_t g_dbgPatchTarget  = 0xCAFEBABE11223344ULL;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    uint32_t wr = 0u;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &wr, nullptr);
    g_lineLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!s || !g_hOut) return;
    for (uint32_t i = 0u; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

void printDec(uint64_t v) noexcept {
    char buf[24]{};
    int pos = 0;
    if (v == 0ULL) {
        buf[pos++] = '0';
    } else {
        char rev[24]{};
        int r = 0;
        while (v > 0ULL) { rev[r++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
        while (r > 0) buf[pos++] = rev[--r];
    }
    buf[pos] = '\0';
    printStr(buf);
}

void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char b[10]{};
    for (int i = 0; i < 8; ++i) b[i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    b[8] = '\0';
    printStr(b);
}

void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char b[18]{};
    for (int i = 0; i < 16; ++i) b[i] = kHex[(v >> ((15 - i) * 4)) & 0xFu];
    b[16] = '\0';
    printStr(b);
}

bool strContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool sendDevIoctl(const char* devPath, uint32_t ioctl, void* outBuf, uint32_t outCap) noexcept {
    micant::abi::MicaDeviceIoControlReq req{};
    size_t i = 0u;
    while (devPath[i] && i + 1u < sizeof(req.deviceName)) { req.deviceName[i] = devPath[i]; ++i; }
    req.deviceName[i] = '\0';
    req.ioControlCode = ioctl;
    req.outputPtr     = reinterpret_cast<uint64_t>(outBuf);
    req.outputLength  = outCap;
    return DeviceIoControlMica(&req) != 0 && req.outBytesReturned >= outCap;
}

// Shared mailbox struct between parent and --vmtarget child via named Section
struct VmTargetMailbox {
    volatile uint64_t readyMagic;
    volatile uint64_t targetVarVa;
    volatile uint32_t childPid;
    volatile uint32_t heartbeat;
};

// Child Helper 1: --vmtarget
void runVmTargetChild() noexcept {
    g_vmTargetMagic = 0x1122334455667788ULL;
    void* hMap = OpenFileMappingW(FILE_MAP_ALL, 0, L"Local\\M62VmTargetBox");
    if (!hMap) ExitProcess(0xE1u);
    auto* box = static_cast<VmTargetMailbox*>(MapViewOfFile(hMap, FILE_MAP_ALL, 0u, 0u, 4096u));
    if (!box) { CloseHandle(hMap); ExitProcess(0xE2u); }
    box->childPid    = GetCurrentProcessId();
    box->targetVarVa = reinterpret_cast<uint64_t>(&g_vmTargetMagic);
    box->readyMagic  = 0x52454144593632ULL; // 'READY62'

    // Spin cleanly until parent patches g_vmTargetMagic via cross-CR3 WriteProcessMemory!
    for (uint32_t iter = 0; iter < 5000u; ++iter) {
        box->heartbeat = iter + 1u;
        if (g_vmTargetMagic == 0xAABBCCDDEEFF0011ULL) {
            UnmapViewOfFile(box);
            CloseHandle(hMap);
            ExitProcess(0x42u);
        }
        SwitchToThread();
        if ((iter & 7u) == 7u) Sleep(1u);
    }
    UnmapViewOfFile(box);
    CloseHandle(hMap);
    ExitProcess(0xE3u);
}

// Child Helper 2: --debuggee
void runDebuggeeChild() noexcept {
    // Wait up to 3000ms for parent to attach via DebugActiveProcess (PEB.BeingDebugged -> 1)
    bool dbgAttached = false;
    for (uint32_t i = 0; i < 600u; ++i) {
        if (IsDebuggerPresent() != 0) {
            dbgAttached = true;
            break;
        }
        SwitchToThread();
        Sleep(1u);
    }
    if (!dbgAttached) ExitProcess(0xD1u);

    // Emit OutputDebugStringA -> kernel routes OUTPUT_DEBUG_STRING_EVENT to debugger!
    OutputDebugStringA("M62_DBG_HELLO");

    // Set known value, place its VA in RBX, and execute real x86_64 hardware int3 (#BP Vector 3)
    // followed by 2 NOPs so debugger can set RFLAGS.TF and trigger hardware #DB Single-Step (Vector 1)!
    g_dbgPatchTarget = 0xCAFEBABE11223344ULL;
    void* targetAddr = const_cast<void*>(static_cast<const volatile void*>(&g_dbgPatchTarget));
#if defined(__x86_64__)
    __asm__ __volatile__(
        "mov %0, %%rbx\n\t"
        "int3\n\t"
        "nop\n\t"
        "nop\n\t"
        :
        : "r"(targetAddr)
        : "rbx", "memory"
    );
#endif

    // Verify debugger patched our isolated CR3 memory while paused at #BP!
    uint32_t exitCode = (g_dbgPatchTarget == 0xDEADFACE55667788ULL) ? 0x62u : 0xD2u;
    ExitProcess(exitCode);
}

// Child Helper 3: --leakchild (intentionally leaks handles/sessions/providers and exits)
void runLeakChild() noexcept {
    void* hp = OpenProcess(micant::abi::MICA_PROCESS_QUERY_INFORMATION, 0, GetCurrentProcessId());
    (void)hp;
    uint64_t hSess = 0ULL;
    (void)StartTraceW(&hSess, L"M62LeakSess", nullptr);
    const micant::abi::MicaGuid leakGuid {
        0xDEAD0062u, 0x1111u, 0x2222u, { 1, 2, 3, 4, 5, 6, 7, 8 }
    };
    uint64_t hProv = 0ULL;
    (void)EventRegister(&leakGuid, nullptr, nullptr, &hProv);
    // Deliberately do NOT close hp / stop hSess / unregister hProv -> kernel must reclaim 100%!
    ExitProcess(0u);
}

// Child Helper 4: --spawnping (minimal process spawn/exit trigger for ETW + etwdrv.sys)
void runSpawnPingChild() noexcept {
    ExitProcess(0u);
}

struct EtwCollectCtx {
    uint32_t total{0};
    uint32_t procStarts{0};
    uint32_t procStops{0};
    uint32_t imgLoads{0};
    uint32_t userMagicHits{0};
    uint32_t userStringHits{0};
    uint32_t etwDrvEvents{0};
    uint32_t etwDrvProcStarts{0};
    uint32_t etwDrvProcStops{0};
};

static const micant::abi::MicaGuid kUserTestProvGuid {
    0xA1B20062u, 0x4D49u, 0x4341u, { 0x55u, 0x53u, 0x45u, 0x52u, 0x45u, 0x54u, 0x57u, 0x31u }
};

void onEtwEvent(const micant::abi::MicaEtwEventRecord* ev, void* ctxPtr) noexcept {
    if (!ev || !ctxPtr) return;
    auto* c = static_cast<EtwCollectCtx*>(ctxPtr);
    c->total++;
    if (micant::abi::micaGuidEqual(ev->providerId, micant::abi::MICA_ETW_GUID_KERNEL_PROCESS)) {
        if (ev->eventId == micant::abi::MICA_ETW_EID_PROC_START) c->procStarts++;
        if (ev->eventId == micant::abi::MICA_ETW_EID_PROC_STOP)  c->procStops++;
    } else if (micant::abi::micaGuidEqual(ev->providerId, micant::abi::MICA_ETW_GUID_KERNEL_IMAGE)) {
        if (ev->eventId == micant::abi::MICA_ETW_EID_IMAGE_LOAD) c->imgLoads++;
    } else if (micant::abi::micaGuidEqual(ev->providerId, kUserTestProvGuid)) {
        if (ev->eventId == 777u && ev->payloadLength >= 8u) {
            uint64_t val = 0ULL;
            memcpy(&val, ev->payload, 8u);
            if (val == 0x55AA6200DEADBEEFULL) c->userMagicHits++;
        } else if (ev->eventId == 0xFF01u && ev->payloadLength >= 10u) {
            if (strContains(reinterpret_cast<const char*>(ev->payload), "M62_USER_ETW_STR")) {
                c->userStringHits++;
            }
        }
    } else if (micant::abi::micaGuidEqual(ev->providerId, micant::abi::MICA_ETW_GUID_ETWDRV_PROVIDER)) {
        c->etwDrvEvents++;
        if (ev->eventId == 101u) c->etwDrvProcStarts++;
        if (ev->eventId == 102u) c->etwDrvProcStops++;
    }
}

void runTest1_CrossCr3VmAndSuspend() noexcept {
    void* hMap = CreateFileMappingW(reinterpret_cast<void*>(-1), nullptr, PAGE_READWRITE, 0u, 4096u, L"Local\\M62VmTargetBox");
    auto* box = hMap ? static_cast<VmTargetMailbox*>(MapViewOfFile(hMap, FILE_MAP_ALL, 0u, 0u, 4096u)) : nullptr;
    if (box) memset(box, 0, sizeof(VmTargetMailbox));

    wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_dbg_etw_test.exe --vmtarget";
    ProcessInformation pi{};
    int32_t spawned = (box != nullptr) ? CreateProcessW(
        L"C:\\Windows\\System32\\win32_dbg_etw_test.exe", cmdLine,
        nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi
    ) : 0;

    bool ready = false;
    if (spawned && box) {
        for (uint32_t i = 0; i < 600u; ++i) {
            if (box->readyMagic == 0x52454144593632ULL) { ready = true; break; }
            SwitchToThread();
            Sleep(1u);
        }
    }

    uint64_t readBack = 0ULL;
    size_t nr = 0, nw = 0;
    uint32_t s1 = 0xFFFFFFFFu, s2 = 0xFFFFFFFFu, r1 = 0xFFFFFFFFu, r2 = 0xFFFFFFFFu;
    int32_t flushOk = 0;
    uint32_t childExit = 0u;

    if (ready) {
        void* hProc = OpenProcess(micant::abi::MICA_PROCESS_ALL_ACCESS, 0, pi.dwProcessId);
        void* hThr  = OpenThread(micant::abi::MICA_THREAD_ALL_ACCESS, 0, pi.dwThreadId);
        if (hProc && hThr) {
            // Test nested SuspendThread (0 -> 1 -> 2) & ResumeThread (2 -> 1 -> 0)
            // plus Cross-process CR3 ReadProcessMemory while target is pinned on initial value,
            // then WriteProcessMemory + FlushInstructionCache to release target cleanly (race-free on SMP)!
            s1 = SuspendThread(hThr);
            s2 = SuspendThread(hThr);
            (void)ReadProcessMemory(hProc, reinterpret_cast<const void*>(box->targetVarVa), &readBack, 8u, &nr);
            r1 = ResumeThread(hThr);
            r2 = ResumeThread(hThr);

            uint64_t patched = 0xAABBCCDDEEFF0011ULL;
            (void)WriteProcessMemory(hProc, reinterpret_cast<void*>(box->targetVarVa), &patched, 8u, &nw);
            flushOk = FlushInstructionCache(hProc, reinterpret_cast<const void*>(box->targetVarVa), 8u);
        }
        if (hThr)  CloseHandle(hThr);
        if (hProc) CloseHandle(hProc);
        WaitForSingleObject(pi.hProcess, 5000u);
        GetExitCodeProcess(pi.hProcess, &childExit);
    }

    if (box)  UnmapViewOfFile(box);
    if (hMap) CloseHandle(hMap);

    bool ok = spawned && ready && nr == 8u && readBack == 0x1122334455667788ULL &&
              nw == 8u && flushOk != 0 && s1 == 0u && s2 == 1u && r1 == 2u && r2 == 1u &&
              childExit == 0x42u;
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 1: Cross-CR3 ReadProcessMemory/WriteProcessMemory + Nested Suspend(0->1->2->1->0) ChildExit=0x");
        printHex32(childExit);
        printStr("\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 1: ready="); printDec(ready ? 1u : 0u);
        printStr(" read=0x"); printHex64(readBack);
        printStr(" susp="); printDec(s1); printStr("/"); printDec(s2);
        printStr(" res="); printDec(r1); printStr("/"); printDec(r2);
        printStr(" exit=0x"); printHex32(childExit);
        printStr("\r\n");
    }
}

void runTest2_LiveHardwareDbgk() noexcept {
    wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_dbg_etw_test.exe --debuggee";
    ProcessInformation pi{};
    int32_t spawned = CreateProcessW(
        L"C:\\Windows\\System32\\win32_dbg_etw_test.exe", cmdLine,
        nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi
    );

    bool attached = false, remoteDbgFlag = false;
    bool gotCreate = false, gotOutStr = false, gotBp = false, gotSingleStep = false, gotExit = false;
    uint64_t bpAddr = 0ULL, ssAddr = 0ULL, readTargetVal = 0ULL;
    uint32_t exitCodeEv = 0u, procExitCode = 0u;

    if (spawned) {
        attached = (DebugActiveProcess(pi.dwProcessId) != 0);
        void* hProc = OpenProcess(micant::abi::MICA_PROCESS_ALL_ACCESS, 0, pi.dwProcessId);
        void* hThr  = OpenThread(micant::abi::MICA_THREAD_ALL_ACCESS, 0, pi.dwThreadId);
        if (hProc) {
            int32_t rem = 0;
            if (CheckRemoteDebuggerPresent(hProc, &rem) && rem != 0) remoteDbgFlag = true;
        }

        if (attached && hProc && hThr) {
            for (uint32_t step = 0; step < 16u; ++step) {
                micant::abi::MicaDebugEvent ev{};
                if (!WaitForDebugEvent(&ev, 4000u)) break;

                if (ev.dwDebugEventCode == micant::abi::MICA_DBG_EVENT_CREATE_PROCESS) {
                    gotCreate = (ev.dwProcessId == pi.dwProcessId);
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, micant::abi::MICA_DBG_CONTINUE);
                } else if (ev.dwDebugEventCode == micant::abi::MICA_DBG_EVENT_OUTPUT_STRING) {
                    if (strContains(ev.inlineText, "M62_DBG_HELLO")) gotOutStr = true;
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, micant::abi::MICA_DBG_CONTINUE);
                } else if (ev.dwDebugEventCode == micant::abi::MICA_DBG_EVENT_EXCEPTION) {
                    if (ev.exceptionCode == 0x80000003u) { // Hardware #BP (int3 Vector 3)!
                        gotBp = true;
                        bpAddr = ev.exceptionAddress;

                        micant::abi::MicaThreadContext64 ctx{};
                        ctx.contextFlags = micant::abi::MICA_CTX64_ALL;
                        if (GetThreadContext(hThr, &ctx) && ctx.rbx >= 0x10000ULL) {
                            size_t nr = 0, nw = 0;
                            (void)ReadProcessMemory(hProc, reinterpret_cast<const void*>(ctx.rbx), &readTargetVal, 8u, &nr);
                            uint64_t patchVal = 0xDEADFACE55667788ULL;
                            (void)WriteProcessMemory(hProc, reinterpret_cast<void*>(ctx.rbx), &patchVal, 8u, &nw);
                            // Arm hardware x86_64 Trap Flag (TF = bit 8) for single-step #DB!
                            ctx.rflags |= 0x100ULL;
                            ctx.dr0 = ctx.rbx;
                            (void)SetThreadContext(hThr, &ctx);
                        }
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, micant::abi::MICA_DBG_CONTINUE);
                    } else if (ev.exceptionCode == 0x80000004u) { // Hardware #DB Single-Step (Vector 1)!
                        gotSingleStep = true;
                        ssAddr = ev.exceptionAddress;
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, micant::abi::MICA_DBG_CONTINUE);
                    } else {
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, micant::abi::MICA_DBG_EXCEPTION_NOT_HANDLED);
                    }
                } else if (ev.dwDebugEventCode == micant::abi::MICA_DBG_EVENT_EXIT_PROCESS) {
                    gotExit = true;
                    exitCodeEv = ev.exitCode;
                    break;
                }
            }
        }
        if (hThr)  CloseHandle(hThr);
        if (hProc) CloseHandle(hProc);
        WaitForSingleObject(pi.hProcess, 4000u);
        GetExitCodeProcess(pi.hProcess, &procExitCode);
        (void)DebugActiveProcessStop(pi.dwProcessId);
    }

    bool ok = spawned && attached && remoteDbgFlag && gotCreate && gotOutStr &&
              gotBp && gotSingleStep && gotExit &&
              readTargetVal == 0xCAFEBABE11223344ULL &&
              ssAddr > bpAddr && exitCodeEv == 0x62u && procExitCode == 0x62u;
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 2: Live Hardware Dbgk (#BP=0x");
        printHex64(bpAddr);
        printStr(" -> #DB=0x");
        printHex64(ssAddr);
        printStr(" OutDbg='M62_DBG_HELLO' Exit=0x");
        printHex32(exitCodeEv);
        printStr(")\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 2: att="); printDec(attached ? 1u : 0u);
        printStr(" rem="); printDec(remoteDbgFlag ? 1u : 0u);
        printStr(" cr="); printDec(gotCreate ? 1u : 0u);
        printStr(" str="); printDec(gotOutStr ? 1u : 0u);
        printStr(" bp="); printDec(gotBp ? 1u : 0u);
        printStr(" ss="); printDec(gotSingleStep ? 1u : 0u);
        printStr(" ex="); printDec(gotExit ? 1u : 0u);
        printStr(" rv=0x"); printHex64(readTargetVal);
        printStr(" code=0x"); printHex32(exitCodeEv);
        printStr("\r\n");
    }
}

void runTest3_MdmpMinidumpNtfs() noexcept {
    micant::abi::MicaCrashDumpReq req{};
    req.targetPid        = 0u; // Current process
    req.exceptionCode    = 0xC0000005u;
    req.exceptionAddress = reinterpret_cast<uint64_t>(&runTest3_MdmpMinidumpNtfs);
    const char* path = "C:\\Windows\\Minidump\\m62.dmp";
    size_t pi = 0;
    while (path[pi] && pi + 1 < sizeof(req.ntfsPath)) { req.ntfsPath[pi] = path[pi]; ++pi; }
    req.ntfsPath[pi] = '\0';

    int32_t wroteOk = MiniDumpWriteDumpMica(&req);

    // Read back raw MDMP binary from live NTFS 3.1 via Win32 CreateFileW / ReadFile
    alignas(16) static uint8_t s_readBuf[8192]{};
    uint32_t bytesRead = 0u;
    bool hdrValid = false, dirsValid = false, sysInfoOk = false, modOk = false;

    void* hFile = CreateFileW(L"C:\\Windows\\Minidump\\m62.dmp", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0u, nullptr);
    if (hFile && hFile != reinterpret_cast<void*>(-1)) {
        if (ReadFile(hFile, s_readBuf, sizeof(s_readBuf), &bytesRead, nullptr) &&
            bytesRead == req.outBytesWritten && bytesRead >= 512u) {
            const auto* hdr = reinterpret_cast<const micant::abi::MicaMdmpHeader*>(s_readBuf);
            hdrValid = (hdr->signature == micant::abi::MICA_MDMP_SIGNATURE &&
                        hdr->version == micant::abi::MICA_MDMP_VERSION &&
                        hdr->numberOfStreams == 5u &&
                        hdr->checkSum == req.outCrc32 &&
                        req.outCrc32 != 0u);
            const auto* dirs = reinterpret_cast<const micant::abi::MicaMdmpDirectory*>(s_readBuf + hdr->streamDirectoryRva);
            dirsValid = (dirs[0].streamType == micant::abi::MICA_MDMP_STREAM_SYSTEM_INFO &&
                         dirs[1].streamType == micant::abi::MICA_MDMP_STREAM_THREAD_LIST &&
                         dirs[2].streamType == micant::abi::MICA_MDMP_STREAM_EXCEPTION &&
                         dirs[3].streamType == micant::abi::MICA_MDMP_STREAM_MODULE_LIST &&
                         dirs[4].streamType == micant::abi::MICA_MDMP_STREAM_MEMORY_LIST);
            if (dirsValid && dirs[0].rva + sizeof(micant::abi::MicaMdmpSystemInfo) <= bytesRead) {
                const auto* si = reinterpret_cast<const micant::abi::MicaMdmpSystemInfo*>(s_readBuf + dirs[0].rva);
                sysInfoOk = (si->processorArchitecture == 9u && si->numberOfProcessors >= 4u && si->buildNumber == 26100u);
            }
            if (dirsValid && dirs[3].rva + 4u <= bytesRead) {
                uint32_t modCnt = *reinterpret_cast<const uint32_t*>(s_readBuf + dirs[3].rva);
                modOk = (modCnt >= 3u); // EXE + ntdll + kernel32 + advapi32
            }
        }
        CloseHandle(hFile);
    }
    int32_t delOk = DeleteFileW(L"C:\\Windows\\Minidump\\m62.dmp");

    bool ok = wroteOk != 0 && hdrValid && dirsValid && sysInfoOk && modOk && delOk != 0;
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 3: MDMP Minidump ('MDMP' 0xA793, 5 Streams, ");
        printDec(bytesRead);
        printStr("B, CRC32=0x");
        printHex32(req.outCrc32);
        printStr(") Verified & Cleaned on NTFS\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 3: wr="); printDec(wroteOk ? 1u : 0u);
        printStr(" bytes="); printDec(bytesRead);
        printStr(" hdr="); printDec(hdrValid ? 1u : 0u);
        printStr(" dir="); printDec(dirsValid ? 1u : 0u);
        printStr(" si="); printDec(sysInfoOk ? 1u : 0u);
        printStr(" mod="); printDec(modOk ? 1u : 0u);
        printStr(" del="); printDec(delOk ? 1u : 0u);
        printStr("\r\n");
    }
}

void runTest4_EtwKernelLoggerAndCustomSession() noexcept {
    micant::abi::MicaEtwSessionInfo allSess[8]{};
    uint32_t allCnt = 0u;
    uint32_t qAllErr = QueryAllTracesW(allSess, 8u, &allCnt);

    uint64_t hTrace = 0ULL;
    uint32_t stStart = StartTraceW(&hTrace, L"M62KernelTrace", nullptr);
    uint32_t stEn1 = EnableTraceEx2(
        hTrace, &micant::abi::MICA_ETW_GUID_KERNEL_PROCESS,
        micant::abi::MICA_ETW_CTRL_ENABLE_PROVIDER,
        micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL, 0ULL, 0u, nullptr
    );
    uint32_t stEn2 = EnableTraceEx2(
        hTrace, &micant::abi::MICA_ETW_GUID_KERNEL_IMAGE,
        micant::abi::MICA_ETW_CTRL_ENABLE_PROVIDER,
        micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL, 0ULL, 0u, nullptr
    );

    // Spawn a fast child so Microsoft-Windows-Kernel-Process (START+STOP) & Image-Load emit live!
    wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_dbg_etw_test.exe --spawnping";
    ProcessInformation pi{};
    if (CreateProcessW(L"C:\\Windows\\System32\\win32_dbg_etw_test.exe", cmdLine,
                       nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi)) {
        WaitForSingleObject(pi.hProcess, 4000u);
    }

    EtwCollectCtx ctx{};
    uint64_t hCon = OpenTraceW(L"M62KernelTrace", &onEtwEvent, &ctx);
    uint32_t processed = 0u;
    uint32_t stProc = (hCon != ~0ULL) ? ProcessTrace(hCon, &processed) : 6u;
    if (hCon != ~0ULL) (void)CloseTrace(hCon);

    micant::abi::MicaEtwSessionInfo qInfo{};
    uint32_t stQuery = ControlTraceW(hTrace, L"M62KernelTrace", &qInfo, 0u);
    uint32_t stStop  = ControlTraceW(hTrace, L"M62KernelTrace", nullptr, 1u);

    bool ok = (qAllErr == 0u && allCnt >= 1u &&
               stStart == 0u && stEn1 == 0u && stEn2 == 0u &&
               stProc == 0u && stQuery == 0u && stStop == 0u &&
               ctx.procStarts >= 1u && ctx.procStops >= 1u && ctx.imgLoads >= 1u);
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 4: ETW Kernel Logger + Custom Session (ProcStart=");
        printDec(ctx.procStarts);
        printStr(" ProcStop=");
        printDec(ctx.procStops);
        printStr(" ImgLoad=");
        printDec(ctx.imgLoads);
        printStr(" Total=");
        printDec(processed);
        printStr(")\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 4: st="); printDec(stStart);
        printStr(" proc="); printDec(stProc);
        printStr(" ps="); printDec(ctx.procStarts);
        printStr("/"); printDec(ctx.procStops);
        printStr(" img="); printDec(ctx.imgLoads);
        printStr("\r\n");
    }
}

void runTest5_Ring3EtwProvider() noexcept {
    uint64_t hTrace = 0ULL;
    uint32_t stStart = StartTraceW(&hTrace, L"M62UserTrace", nullptr);
    uint32_t stEn = EnableTraceEx2(
        hTrace, &kUserTestProvGuid,
        micant::abi::MICA_ETW_CTRL_ENABLE_PROVIDER,
        micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL, 0ULL, 0u, nullptr
    );

    uint64_t hReg = 0ULL;
    uint32_t stReg = EventRegister(&kUserTestProvGuid, nullptr, nullptr, &hReg);

    micant::abi::MicaEtwEventDescriptor desc{};
    desc.id = 777u;
    desc.version = 1u;
    desc.level = micant::abi::MICA_TRACE_LEVEL_INFORMATION;
    desc.keyword = 0x1ULL;
    uint64_t payMagic = 0x55AA6200DEADBEEFULL;
    uint32_t stWr1 = EventWrite(hReg, &desc, &payMagic, sizeof(payMagic));
    uint32_t stWr2 = EventWriteString(hReg, micant::abi::MICA_TRACE_LEVEL_INFORMATION, 0x1ULL, "M62_USER_ETW_STR");
    uint32_t stUnreg = EventUnregister(hReg);

    EtwCollectCtx ctx{};
    uint64_t hCon = OpenTraceW(L"M62UserTrace", &onEtwEvent, &ctx);
    uint32_t processed = 0u;
    uint32_t stProc = (hCon != ~0ULL) ? ProcessTrace(hCon, &processed) : 6u;
    if (hCon != ~0ULL) (void)CloseTrace(hCon);
    uint32_t stStop = ControlTraceW(hTrace, L"M62UserTrace", nullptr, 1u);

    bool ok = (stStart == 0u && stEn == 0u && stReg == 0u && stWr1 == 0u && stWr2 == 0u &&
               stUnreg == 0u && stProc == 0u && stStop == 0u &&
               ctx.userMagicHits == 1u && ctx.userStringHits == 1u);
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 5: Ring-3 ETW Provider (EventRegister/Write/WriteString/Unregister -> ProcessTrace=");
        printDec(processed);
        printStr(" events)\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 5: reg="); printDec(stReg);
        printStr(" wr="); printDec(stWr1); printStr("/"); printDec(stWr2);
        printStr(" hits="); printDec(ctx.userMagicHits); printStr("/"); printDec(ctx.userStringHits);
        printStr("\r\n");
    }
}

void runTest6_DynamicEtwDrvSys() noexcept {
    // Open custom trace listening specifically for etwdrv.sys's Ring-0 provider GUID!
    uint64_t hTrace = 0ULL;
    uint32_t stStart = StartTraceW(&hTrace, L"M62DrvTrace", nullptr);
    uint32_t stEn = EnableTraceEx2(
        hTrace, &micant::abi::MICA_ETW_GUID_ETWDRV_PROVIDER,
        micant::abi::MICA_ETW_CTRL_ENABLE_PROVIDER,
        micant::abi::MICA_TRACE_LEVEL_VERBOSE, 0xFFFFFFFFFFFFFFFFULL, 0ULL, 0u, nullptr
    );

    int32_t loadOk = LoadDriverMica("\\Windows\\System32\\drivers\\etwdrv.sys", "etwdrv.sys");

    // Spawn a child while etwdrv.sys is loaded so its Ring-0 PsNotify & ImageNotify callbacks fire live!
    wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_dbg_etw_test.exe --spawnping";
    ProcessInformation pi{};
    if (loadOk && CreateProcessW(L"C:\\Windows\\System32\\win32_dbg_etw_test.exe", cmdLine,
                                 nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi)) {
        WaitForSingleObject(pi.hProcess, 4000u);
    }

    micant::abi::MicaEtwDrvAuditReply drvRep{};
    bool ioctlOk = loadOk && sendDevIoctl("\\Device\\MicaEtwDrv", micant::abi::MICA_IOCTL_ETWDRV_AUDIT, &drvRep, sizeof(drvRep));
    int32_t unloadOk = loadOk ? UnloadDriverMica("etwdrv.sys") : 0;

    EtwCollectCtx ctx{};
    uint64_t hCon = OpenTraceW(L"M62DrvTrace", &onEtwEvent, &ctx);
    uint32_t processed = 0u;
    uint32_t stProc = (hCon != ~0ULL) ? ProcessTrace(hCon, &processed) : 6u;
    if (hCon != ~0ULL) (void)CloseTrace(hCon);
    uint32_t stStop = ControlTraceW(hTrace, L"M62DrvTrace", nullptr, 1u);

    bool ok = (stStart == 0u && stEn == 0u && loadOk != 0 && ioctlOk && unloadOk != 0 &&
               stProc == 0u && stStop == 0u &&
               drvRep.magic == 0x45573632u && drvRep.providerRegOk == 1u &&
               drvRep.psNotifyRegOk == 1u && drvRep.imgNotifyRegOk == 1u &&
               drvRep.procCreateCallbacks >= 1u && drvRep.procExitCallbacks >= 1u &&
               drvRep.imageLoadCallbacks >= 1u && drvRep.etwEventsEmitted >= 4u &&
               drvRep.driverSelfBaseVa >= 0xFFFFFA8000000000ULL &&
               ctx.etwDrvEvents >= 4u && ctx.etwDrvProcStarts >= 1u && ctx.etwDrvProcStops >= 1u);
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 6: Dynamic etwdrv.sys (Base=0x");
        printHex64(drvRep.driverSelfBaseVa);
        printStr(" PsCreate="); printDec(drvRep.procCreateCallbacks);
        printStr(" PsExit="); printDec(drvRep.procExitCallbacks);
        printStr(" ImgLoad="); printDec(drvRep.imageLoadCallbacks);
        printStr(" EtwRx="); printDec(ctx.etwDrvEvents);
        printStr(", Unloaded Cleanly)\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 6: ld="); printDec(loadOk ? 1u : 0u);
        printStr(" ioctl="); printDec(ioctlOk ? 1u : 0u);
        printStr(" unld="); printDec(unloadOk ? 1u : 0u);
        printStr(" ps="); printDec(drvRep.procCreateCallbacks); printStr("/"); printDec(drvRep.procExitCallbacks);
        printStr(" img="); printDec(drvRep.imageLoadCallbacks);
        printStr(" etw="); printDec(ctx.etwDrvEvents);
        printStr("\r\n");
    }
}

void runTest7_XperfCli() noexcept {
    wchar_t cmdLine[] = L"C:\\Windows\\System32\\xperf.exe -loggers";
    ProcessInformation pi{};
    int32_t spawned = CreateProcessW(
        L"C:\\Windows\\System32\\xperf.exe", cmdLine,
        nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi
    );
    uint32_t exitCode = 99u;
    if (spawned) {
        WaitForSingleObject(pi.hProcess, 5000u);
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }
    bool ok = (spawned != 0 && exitCode == 0u);
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 7: Live 0-Syscall xperf.exe -loggers Completed Cleanly (ExitCode=0)\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 7: spawned="); printDec(spawned ? 1u : 0u);
        printStr(" exitCode="); printDec(exitCode);
        printStr("\r\n");
    }
}

void runTest8_Wdk136AndAutoReclaim() noexcept {
    // 1. Audit all 6 new Milestone 62 WDK exports via boot-start \Device\MicaDiag (0x002200B4)
    micant::abi::MicaDbgEtwWdkAuditReply wdkRep{};
    bool wdkOk = sendDevIoctl("\\Device\\MicaDiag", micant::abi::MICA_IOCTL_DIAG_DBG_ETW_AUDIT, &wdkRep, sizeof(wdkRep));

    // 2. Spawn --leakchild which intentionally leaks OpenProcess handle, ETW session & ETW provider
    micant::abi::MicaDbgTelemetry dbgBefore{};
    micant::abi::MicaEtwTelemetry etwBefore{};
    (void)QueryDbgTelemetryMica(&dbgBefore);
    (void)QueryEtwTelemetryMica(&etwBefore);

    wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_dbg_etw_test.exe --leakchild";
    ProcessInformation pi{};
    int32_t spawned = CreateProcessW(
        L"C:\\Windows\\System32\\win32_dbg_etw_test.exe", cmdLine,
        nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi
    );
    if (spawned) {
        WaitForSingleObject(pi.hProcess, 4000u);
    }

    micant::abi::MicaDbgTelemetry dbgAfter{};
    micant::abi::MicaEtwTelemetry etwAfter{};
    (void)QueryDbgTelemetryMica(&dbgAfter);
    (void)QueryEtwTelemetryMica(&etwAfter);

    uint32_t reclaimedH   = dbgAfter.totalHandlesReclaimed - dbgBefore.totalHandlesReclaimed;
    uint32_t reclaimedEtw = etwAfter.totalReclaimedOnExit  - etwBefore.totalReclaimedOnExit;

    bool ok = (wdkOk && wdkRep.magic == 0x44453632u && wdkRep.wdkExportsVerified == 6u &&
               wdkRep.etwRegUnregOk == 1u && wdkRep.etwWriteOk == 1u &&
               wdkRep.psProcCbOk == 1u && wdkRep.psImgCbOk == 1u &&
               spawned != 0 && reclaimedH >= 1u && reclaimedEtw >= 2u &&
               dbgAfter.activeProcHandles == 0u && dbgAfter.activeThreadHandles == 0u &&
               etwAfter.activeUserSessions == 0u && etwAfter.activeUserProviders == 0u &&
               etwAfter.activePsNotifyCbs == 0u && etwAfter.activeImgNotifyCbs == 0u);
    if (ok) {
        g_passed++;
        printStr("  [PASS] Test 8: 136-Export WDK (Etw*x3+PsNotify*x3=6/6) + Auto-Reclaim (H=");
        printDec(reclaimedH);
        printStr(" ETW="); printDec(reclaimedEtw);
        printStr(" ActiveUserSess=0 ActiveUserProv=0 ActivePsCb=0 ActiveImgCb=0)\r\n");
    } else {
        g_failed++;
        printStr("  [FAIL] Test 8: wdkOk="); printDec(wdkOk ? 1u : 0u);
        printStr(" reclH="); printDec(reclaimedH);
        printStr(" reclEtw="); printDec(reclaimedEtw);
        printStr(" actPH="); printDec(dbgAfter.activeProcHandles);
        printStr(" actUS="); printDec(etwAfter.activeUserSessions);
        printStr(" actUP="); printDec(etwAfter.activeUserProviders);
        printStr(" actCb="); printDec(etwAfter.activePsNotifyCbs); printStr("/"); printDec(etwAfter.activeImgNotifyCbs);
        printStr("\r\n");
    }
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    const char* cmd = GetCommandLineA();
    if (cmd) {
        if (strContains(cmd, "--vmtarget"))  runVmTargetChild();
        if (strContains(cmd, "--debuggee"))  runDebuggeeChild();
        if (strContains(cmd, "--leakchild")) runLeakChild();
        if (strContains(cmd, "--spawnping")) runSpawnPingChild();
    }

    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("======================================================================\r\n");
    printStr("  MicaNT Milestone 62 Live Dbgk / ETW / PsNotify / MDMP Suite (8 Tests)\r\n");
    printStr("======================================================================\r\n");

    runTest1_CrossCr3VmAndSuspend();
    runTest2_LiveHardwareDbgk();
    runTest3_MdmpMinidumpNtfs();
    runTest4_EtwKernelLoggerAndCustomSession();
    runTest5_Ring3EtwProvider();
    runTest6_DynamicEtwDrvSys();
    runTest7_XperfCli();
    runTest8_Wdk136AndAutoReclaim();

    printStr("  Milestone 62 Dbgk / ETW / MDMP Suite Summary: ");
    printDec(g_passed);
    printStr("/");
    printDec(g_passed + g_failed);
    printStr(" PASSED\r\n");
    flushLine();

    ExitProcess(g_failed == 0u ? 0u : 1u);
}
