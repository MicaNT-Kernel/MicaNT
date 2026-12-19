/**
 * @file win32_mt_threadpool_test.cpp
 * @brief Milestone 66 8-Test Live Hardware Suite:
 *        Clean-Room Windows NT x64 Multi-Core Threading (32-Slot ReadyQueued SMP Engine,
 *        Per-Thread Static .tls TEB+0x58 & DLL_THREAD_ATTACH/DETACH, Nested AP-Core
 *        CreateThread/Wait/VirtualAlloc/Pipe, Authentic Vista/10/11 Thread Pool
 *        TP_WORK & TP_TIMER), Unmodified Retail Multi-Threaded C++23 (<iostream>,
 *        6x std::thread, std::mutex, std::condition_variable, thread_local,
 *        std::async/std::future Cross-Thread EH), & 166-Export WDK Audit (micadiag.sys).
 *
 * Freestanding ISO C++23. ZERO direct syscalls (dynamic KERNEL32.dll IAT only!).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/threadpool.hpp"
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

// ============================================================================
// Authentic PE32+ Static TLS Directory (IMAGE_DIRECTORY_ENTRY_TLS = 9)
// Proves per-thread static .tls template cloning (TEB+0x58) + DLL_THREAD_ATTACH
// (reason=2) and DLL_THREAD_DETACH (reason=3) across physical AP Cores 1..3!
// ============================================================================
volatile uint32_t g_tlsProcAttach   = 0u;
volatile uint32_t g_tlsThreadAttach = 0u;
volatile uint32_t g_tlsThreadDetach = 0u;

void M66StaticTlsCallback(void* /*dllHandle*/, uint32_t reason, void* /*reserved*/) noexcept {
    if (reason == 1u) {
        __atomic_fetch_add(&g_tlsProcAttach, 1u, __ATOMIC_RELAXED);
    } else if (reason == 2u) {
        __atomic_fetch_add(&g_tlsThreadAttach, 1u, __ATOMIC_RELAXED);
    } else if (reason == 3u) {
        __atomic_fetch_add(&g_tlsThreadDetach, 1u, __ATOMIC_RELAXED);
    }
}

using PeTlsCallbackFn = void (*)(void*, uint32_t, void*) noexcept;

uint32_t g_tlsIndexStorage = 0u;
// Initial template bytes: u32[0] = 0x0036364D ('M66\0'), u32[1] = 0x44556677
uint8_t  g_tlsRawData[32] = {
    0x4Du, 0x36u, 0x36u, 0x00u, 0x77u, 0x66u, 0x55u, 0x44u,
    0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u,
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
};

const PeTlsCallbackFn g_tlsCallbackArray[2] = {
    &M66StaticTlsCallback,
    nullptr
};

struct PeImageTlsDirectory64 {
    const void* startAddressOfRawData;
    const void* endAddressOfRawData;
    const void* addressOfIndex;
    const void* addressOfCallBacks;
    uint32_t    sizeOfZeroFill;
    uint32_t    characteristics;
};
static_assert(sizeof(PeImageTlsDirectory64) == 40);

__attribute__((used))
extern const PeImageTlsDirectory64 _tls_used = {
    &g_tlsRawData[0],
    &g_tlsRawData[32],
    &g_tlsIndexStorage,
    &g_tlsCallbackArray[0],
    0u,
    0u
};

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

using TpWorkCallbackFn   = void (*)(void* instance, void* context, void* work);
using TpSimpleCallbackFn = void (*)(void* instance, void* context);
using TpTimerCallbackFn  = void (*)(void* instance, void* context, void* timer);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* outW, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t len, uint32_t* outR, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t GetCurrentThreadId() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t sz, uint32_t allocType, uint32_t prot) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t sz, uint32_t freeType) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* outTid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hObj, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeThread(void* hThread, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProc, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta, int32_t inheritHandles,
    uint32_t creationFlags, void* env, const wchar_t* curDir, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t FormatMessageA(
    uint32_t dwFlags, const void* lpSource, uint32_t dwMessageId, uint32_t dwLanguageId,
    char* lpBuffer, uint32_t nSize, void* arguments
) noexcept;
__declspec(dllimport) void*    CreateThreadpoolWork(TpWorkCallbackFn pfnwk, void* pv, void* pcbe) noexcept;
__declspec(dllimport) void     SubmitThreadpoolWork(void* pwk) noexcept;
__declspec(dllimport) void     WaitForThreadpoolWorkCallbacks(void* pwk, int32_t fCancelPending) noexcept;
__declspec(dllimport) void     CloseThreadpoolWork(void* pwk) noexcept;
__declspec(dllimport) int32_t  TrySubmitThreadpoolCallback(TpSimpleCallbackFn pfns, void* pv, void* pcbe) noexcept;
__declspec(dllimport) void*    CreateThreadpoolTimer(TpTimerCallbackFn pfnti, void* pv, void* pcbe) noexcept;
__declspec(dllimport) void     SetThreadpoolTimer(void* pti, const int64_t* pftDueTime, uint32_t msPeriod, uint32_t msWindow) noexcept;
__declspec(dllimport) int32_t  IsThreadpoolTimerSet(void* pti) noexcept;
__declspec(dllimport) void     WaitForThreadpoolTimerCallbacks(void* pti, int32_t fCancelPending) noexcept;
__declspec(dllimport) void     CloseThreadpoolTimer(void* pti) noexcept;
__declspec(dllimport) void     ShutdownThreadpoolMica() noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryMtThreadTelemetryMica(micant::abi::MicaMtThreadTelemetry* outTel) noexcept;

} // extern "C"

namespace {

static char     s_line[512]{};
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

bool RunChildCapture(
    const wchar_t* appPath,
    const wchar_t* cmdLine,
    uint32_t& outExitCode,
    char* outBuf,
    uint32_t outCap
) noexcept {
    outExitCode = 0xFFFFFFFFu;
    if (outBuf && outCap > 0u) outBuf[0] = '\0';

    void* hPipeRd = nullptr;
    void* hPipeWr = nullptr;
    SecAttr sa{sizeof(SecAttr), nullptr, 1};
    if (!CreatePipe(&hPipeRd, &hPipeWr, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(StartupInfoW);
    si.dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
    si.hStdInput  = GetStdHandle(0xFFFFFFF6u);
    si.hStdOutput = hPipeWr;
    si.hStdError  = hPipeWr;

    wchar_t cmdMut[260]{};
    if (cmdLine) {
        size_t i = 0;
        while (cmdLine[i] && i + 1 < 260) { cmdMut[i] = cmdLine[i]; ++i; }
        cmdMut[i] = L'\0';
    }

    ProcessInfo pi{};
    int32_t ok = CreateProcessW(appPath, cmdLine ? cmdMut : nullptr, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    CloseHandle(hPipeWr);
    if (!ok) {
        CloseHandle(hPipeRd);
        return false;
    }

    uint32_t total = 0u;
    while (outBuf && total + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hPipeRd, outBuf + total, outCap - 1u - total, &got, nullptr) || got == 0u) break;
        total += got;
    }
    if (outBuf && outCap > 0u) outBuf[total] = '\0';

    WaitForSingleObject(pi.hProcess, 15000u);
    GetExitCodeProcess(pi.hProcess, &outExitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hPipeRd);
    return true;
}

// ============================================================================
// T1: 8 Over-Subscribed Workers on 4-Core CPU (ReadyQueued + AP VirtualAlloc)
// ============================================================================
volatile uint32_t s_t1ApicMask  = 0u;
volatile uint32_t s_t1VmOkCount = 0u;
volatile uint32_t s_t1DoneCount = 0u;

uint32_t T1OversubWorker(void* param) noexcept {
    uint32_t idx  = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(param));
    uint32_t apic = GetCurrentProcessorNumber();
    if (apic < 32u) __atomic_fetch_or(&s_t1ApicMask, (1u << apic), __ATOMIC_RELAXED);

    // Exercise SMP-locked AP-core VirtualAlloc + read/write + VirtualFree
    auto* page = static_cast<uint32_t*>(VirtualAlloc(nullptr, 4096u, 0x3000u /*MEM_COMMIT|MEM_RESERVE*/, 0x04u /*PAGE_READWRITE*/));
    if (page) {
        page[0] = 0x51000000u | idx;
        page[1023] = 0xA5000000u | apic;
        Sleep(15u);
        if (page[0] == (0x51000000u | idx) && page[1023] == (0xA5000000u | apic)) {
            __atomic_fetch_add(&s_t1VmOkCount, 1u, __ATOMIC_RELAXED);
        }
        (void)VirtualFree(page, 0u, 0x8000u /*MEM_RELEASE*/);
    }
    __atomic_fetch_add(&s_t1DoneCount, 1u, __ATOMIC_RELAXED);
    return 0x6600u + idx;
}

// ============================================================================
// T2: Per-Thread Static .tls Template Isolation (TEB+0x58) + Thread Attach/Detach
// ============================================================================
volatile uint64_t s_t2TlsAddrs[4]{};
volatile uint32_t s_t2IsoOkCount = 0u;

uint32_t T2StaticTlsWorker(void* param) noexcept {
    uint32_t idx = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(param));
    uint64_t tlsArrPtr = 0ULL;
#if defined(__x86_64__)
    __asm__ __volatile__("movq %%gs:0x58, %0" : "=r"(tlsArrPtr));
#endif
    if (tlsArrPtr >= 0x10000ULL) {
        uint64_t tlsDataVa = *reinterpret_cast<const uint64_t*>(tlsArrPtr);
        if (tlsDataVa >= 0x10000ULL) {
            s_t2TlsAddrs[idx] = tlsDataVa;
            auto* u32 = reinterpret_cast<volatile uint32_t*>(tlsDataVa);
            bool templateOk = (u32[0] == 0x0036364Du && u32[1] == 0x44556677u);
            uint32_t stamp = 0xAA660000u | idx;
            u32[0] = stamp;
            Sleep(3u);
            if (templateOk && u32[0] == stamp && u32[1] == 0x44556677u) {
                __atomic_fetch_add(&s_t2IsoOkCount, 1u, __ATOMIC_RELAXED);
            }
        }
    }
    return 0x22u + idx;
}

// ============================================================================
// T3: Nested AP-Core CreateThread + AP-Core WaitForSingleObject(hChild)
// ============================================================================
volatile uint32_t s_t3ParentApic = 0u;
volatile uint32_t s_t3ChildApic  = 0u;
volatile uint32_t s_t3ChildExit  = 0u;
volatile uint32_t s_t3NestedOk   = 0u;

uint32_t T3GrandchildWorker(void* param) noexcept {
    uint32_t seed = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(param));
    __atomic_store_n(&s_t3ChildApic, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    Sleep(2u);
    return seed + 0x330u;
}

uint32_t T3ParentApWorker(void* /*param*/) noexcept {
    __atomic_store_n(&s_t3ParentApic, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    uint32_t childTid = 0u;
    void* hChild = CreateThread(nullptr, 0u, &T3GrandchildWorker, reinterpret_cast<void*>(0x1000ULL), 0u, &childTid);
    if (hChild) {
        uint32_t wrc = WaitForSingleObject(hChild, 5000u);
        uint32_t ec  = 0u;
        int32_t  gok = GetExitCodeThread(hChild, &ec);
        (void)CloseHandle(hChild);
        __atomic_store_n(&s_t3ChildExit, ec, __ATOMIC_RELEASE);
        if (wrc == 0u && gok && ec == 0x1330u && childTid != 0u) {
            __atomic_store_n(&s_t3NestedOk, 1u, __ATOMIC_RELEASE);
        }
    }
    return 0x33u;
}

// ============================================================================
// T4 & T5: Authentic Windows Vista/10/11 Thread Pool (TP_WORK & TP_TIMER)
// ============================================================================
volatile uint32_t s_tpWorkCount  = 0u;
volatile uint32_t s_tpWorkMask   = 0u;
volatile uint32_t s_tpSimpleDone = 0u;
volatile uint32_t s_tpTimerFires = 0u;
volatile uint32_t s_tpTimerMask  = 0u;

void T4WorkCallback(void* /*inst*/, void* ctx, void* /*work*/) {
    uint32_t addVal = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ctx));
    uint32_t apic   = GetCurrentProcessorNumber();
    if (apic < 32u) __atomic_fetch_or(&s_tpWorkMask, (1u << apic), __ATOMIC_RELAXED);
    Sleep(1u);
    __atomic_fetch_add(&s_tpWorkCount, addVal, __ATOMIC_RELAXED);
}

void T4SimpleCallback(void* /*inst*/, void* ctx) {
    uint32_t magic = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ctx));
    __atomic_store_n(&s_tpSimpleDone, magic, __ATOMIC_RELEASE);
}

void T5TimerCallback(void* /*inst*/, void* /*ctx*/, void* /*timer*/) {
    uint32_t apic = GetCurrentProcessorNumber();
    if (apic < 32u) __atomic_fetch_or(&s_tpTimerMask, (1u << apic), __ATOMIC_RELAXED);
    __atomic_fetch_add(&s_tpTimerFires, 1u, __ATOMIC_RELAXED);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(0xFFFFFFF5u);
    PrintLn(hOut, "======================================================================");
    PrintLn(hOut, "  MicaNT Milestone 66: Clean-Room Multi-Core Threading, Static .tls,");
    PrintLn(hOut, "  NT Thread Pool (TP_WORK/TP_TIMER), Retail MT C++23 & 166-Export WDK");
    PrintLn(hOut, "======================================================================");

    uint32_t passed = 0u;
    constexpr uint32_t TOTAL_TESTS = 8u;

    // ------------------------------------------------------------------------
    // Test 1: 8 Over-Subscribed CreateThread Workers on 4-Core CPU (ReadyQueued + AP VirtualAlloc)
    // ------------------------------------------------------------------------
    {
        void*    handles[8]{};
        uint32_t tids[8]{};
        bool     createdAll = true;
        for (uint32_t i = 0u; i < 8u; ++i) {
            handles[i] = CreateThread(nullptr, 0u, &T1OversubWorker, reinterpret_cast<void*>(static_cast<uintptr_t>(i)), 0u, &tids[i]);
            if (!handles[i]) createdAll = false;
        }
        bool exitCodesOk = true;
        for (uint32_t i = 0u; i < 8u; ++i) {
            if (handles[i]) {
                (void)WaitForSingleObject(handles[i], 10000u);
                uint32_t ec = 0u;
                if (!GetExitCodeThread(handles[i], &ec) || ec != (0x6600u + i)) exitCodesOk = false;
                (void)CloseHandle(handles[i]);
            }
        }
        uint32_t mask  = __atomic_load_n(&s_t1ApicMask, __ATOMIC_ACQUIRE);
        uint32_t vmOk  = __atomic_load_n(&s_t1VmOkCount, __ATOMIC_ACQUIRE);
        uint32_t done  = __atomic_load_n(&s_t1DoneCount, __ATOMIC_ACQUIRE);
        bool ok = createdAll && exitCodesOk && done == 8u && vmOk == 8u && (mask & 0x0Eu) != 0u;
        if (ok) {
            passed++;
            AppStr("[M66 Test 1] PASS: 8x Over-Subscribed SMP Workers (ReadyQueued) Done=");
            AppDec(done); AppStr(" ApVmOk="); AppDec(vmOk); AppStr(" ApicMask="); AppHex(mask, 2);
            AppStr("\r\n"); Flush(hOut);
        } else {
            AppStr("[M66 Test 1] FAIL: created="); AppDec(createdAll ? 1 : 0);
            AppStr(" ecOk="); AppDec(exitCodesOk ? 1 : 0);
            AppStr(" done="); AppDec(done); AppStr(" vmOk="); AppDec(vmOk);
            AppStr(" mask="); AppHex(mask, 2); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 2: Per-Thread Static .tls Template Cloning (TEB+0x58) + DLL_THREAD_ATTACH/DETACH
    // ------------------------------------------------------------------------
    {
        uint32_t attBefore = __atomic_load_n(&g_tlsThreadAttach, __ATOMIC_ACQUIRE);
        uint32_t detBefore = __atomic_load_n(&g_tlsThreadDetach, __ATOMIC_ACQUIRE);
        void* handles[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            handles[i] = CreateThread(nullptr, 0u, &T2StaticTlsWorker, reinterpret_cast<void*>(static_cast<uintptr_t>(i)), 0u, nullptr);
        }
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (handles[i]) {
                (void)WaitForSingleObject(handles[i], 10000u);
                (void)CloseHandle(handles[i]);
            }
        }
        uint32_t attDelta = __atomic_load_n(&g_tlsThreadAttach, __ATOMIC_ACQUIRE) - attBefore;
        uint32_t detDelta = __atomic_load_n(&g_tlsThreadDetach, __ATOMIC_ACQUIRE) - detBefore;
        uint32_t isoOk    = __atomic_load_n(&s_t2IsoOkCount, __ATOMIC_ACQUIRE);
        uint32_t procAtt  = __atomic_load_n(&g_tlsProcAttach, __ATOMIC_ACQUIRE);
        bool distinctVa = true;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (s_t2TlsAddrs[i] == 0ULL) distinctVa = false;
            for (uint32_t j = i + 1u; j < 4u; ++j) {
                if (s_t2TlsAddrs[i] == s_t2TlsAddrs[j]) distinctVa = false;
            }
        }
        bool ok = (procAtt >= 1u) && (attDelta == 4u) && (detDelta == 4u) && (isoOk == 4u) && distinctVa;
        if (ok) {
            passed++;
            AppStr("[M66 Test 2] PASS: Per-Thread Static .tls (TEB+0x58) Iso=");
            AppDec(isoOk); AppStr("/4 ProcAtt="); AppDec(procAtt);
            AppStr(" ThrAtt="); AppDec(attDelta); AppStr(" ThrDet="); AppDec(detDelta);
            AppStr("\r\n"); Flush(hOut);
        } else {
            AppStr("[M66 Test 2] FAIL: procAtt="); AppDec(procAtt);
            AppStr(" att="); AppDec(attDelta); AppStr(" det="); AppDec(detDelta);
            AppStr(" iso="); AppDec(isoOk); AppStr(" dist="); AppDec(distinctVa ? 1 : 0);
            AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 3: Nested AP-Core CreateThread + AP-Core WaitForSingleObject + FormatMessageA
    // ------------------------------------------------------------------------
    {
        void* hParent = CreateThread(nullptr, 0u, &T3ParentApWorker, nullptr, 0u, nullptr);
        if (hParent) {
            (void)WaitForSingleObject(hParent, 10000u);
            (void)CloseHandle(hParent);
        }
        char fmtBuf[96]{};
        uint32_t fmtLen = FormatMessageA(0x1200u /*FROM_SYSTEM|IGNORE_INSERTS*/, nullptr, 5u /*ERROR_ACCESS_DENIED*/, 0u, fmtBuf, sizeof(fmtBuf), nullptr);
        bool nestedOk = (__atomic_load_n(&s_t3NestedOk, __ATOMIC_ACQUIRE) == 1u);
        uint32_t pApic = __atomic_load_n(&s_t3ParentApic, __ATOMIC_ACQUIRE);
        uint32_t cApic = __atomic_load_n(&s_t3ChildApic, __ATOMIC_ACQUIRE);
        uint32_t cExit = __atomic_load_n(&s_t3ChildExit, __ATOMIC_ACQUIRE);
        bool ok = nestedOk && (pApic >= 1u) && (cApic >= 1u) && (cExit == 0x1330u) && (fmtLen > 0u) && StrContains(fmtBuf, "denied");
        if (ok) {
            passed++;
            AppStr("[M66 Test 3] PASS: Nested AP CreateThread+Wait (ParentAPIC=");
            AppDec(pApic); AppStr(" ChildAPIC="); AppDec(cApic);
            AppStr(" Exit="); AppHex(cExit, 4); AppStr(") + FormatMessageA('");
            AppStr(fmtBuf); AppStr("')\r\n"); Flush(hOut);
        } else {
            AppStr("[M66 Test 3] FAIL: nested="); AppDec(nestedOk ? 1 : 0);
            AppStr(" pApic="); AppDec(pApic); AppStr(" cApic="); AppDec(cApic);
            AppStr(" cExit="); AppHex(cExit, 4); AppStr(" fmtLen="); AppDec(fmtLen);
            AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 4: Authentic Windows NT Thread Pool TP_WORK + TrySubmitThreadpoolCallback
    // ------------------------------------------------------------------------
    {
        void* wk = CreateThreadpoolWork(&T4WorkCallback, reinterpret_cast<void*>(10ULL), nullptr);
        if (wk) {
            for (uint32_t i = 0u; i < 12u; ++i) SubmitThreadpoolWork(wk);
        }
        int32_t simpOk = TrySubmitThreadpoolCallback(&T4SimpleCallback, reinterpret_cast<void*>(0xC0DE66ULL), nullptr);
        if (wk) {
            WaitForThreadpoolWorkCallbacks(wk, 0);
            CloseThreadpoolWork(wk);
        }
        for (uint32_t spin = 0u; spin < 200u && __atomic_load_n(&s_tpSimpleDone, __ATOMIC_ACQUIRE) != 0xC0DE66u; ++spin) {
            Sleep(1u);
        }
        uint32_t wCnt = __atomic_load_n(&s_tpWorkCount, __ATOMIC_ACQUIRE);
        uint32_t wMsk = __atomic_load_n(&s_tpWorkMask, __ATOMIC_ACQUIRE);
        uint32_t sVal = __atomic_load_n(&s_tpSimpleDone, __ATOMIC_ACQUIRE);
        bool ok = (wk != nullptr) && (wCnt == 120u) && (simpOk == 1) && (sVal == 0xC0DE66u) && ((wMsk & 0x0Eu) != 0u);
        if (ok) {
            passed++;
            AppStr("[M66 Test 4] PASS: NT ThreadPool TP_WORK (12x Submit Sum=");
            AppDec(wCnt); AppStr(" ApicMask="); AppHex(wMsk, 2);
            AppStr(") + TrySubmitSimple="); AppHex(sVal, 6); AppStr("\r\n"); Flush(hOut);
        } else {
            AppStr("[M66 Test 4] FAIL: wCnt="); AppDec(wCnt);
            AppStr(" wMsk="); AppHex(wMsk, 2); AppStr(" sVal="); AppHex(sVal, 6);
            AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 5: Authentic Windows NT Thread Pool TP_TIMER (Periodic 5ms x 3 + Clean Pool Shutdown)
    // ------------------------------------------------------------------------
    {
        void* tm = CreateThreadpoolTimer(&T5TimerCallback, nullptr, nullptr);
        int32_t setBefore = tm ? IsThreadpoolTimerSet(tm) : -1;
        int64_t relDue = -50000LL; // -5 ms relative FILETIME (100-ns units)
        if (tm) SetThreadpoolTimer(tm, &relDue, 5u, 0u);
        int32_t setDuring = tm ? IsThreadpoolTimerSet(tm) : 0;
        for (uint32_t wait = 0u; wait < 200u && __atomic_load_n(&s_tpTimerFires, __ATOMIC_ACQUIRE) < 3u; ++wait) {
            Sleep(2u);
        }
        if (tm) {
            SetThreadpoolTimer(tm, nullptr, 0u, 0u);
            WaitForThreadpoolTimerCallbacks(tm, 1);
            int32_t setAfter = IsThreadpoolTimerSet(tm);
            CloseThreadpoolTimer(tm);
            ShutdownThreadpoolMica();

            uint32_t fires = __atomic_load_n(&s_tpTimerFires, __ATOMIC_ACQUIRE);
            uint32_t tMask = __atomic_load_n(&s_tpTimerMask, __ATOMIC_ACQUIRE);
            bool ok = (setBefore == 0) && (setDuring == 1) && (setAfter == 0) && (fires >= 3u) && ((tMask & 0x0Eu) != 0u);
            if (ok) {
                passed++;
                AppStr("[M66 Test 5] PASS: NT ThreadPool TP_TIMER Periodic Fires=");
                AppDec(fires); AppStr(" ApicMask="); AppHex(tMask, 2);
                AppStr(" SetState=0->1->0 + Clean Shutdown\r\n"); Flush(hOut);
            } else {
                AppStr("[M66 Test 5] FAIL: fires="); AppDec(fires);
                AppStr(" b/d/a="); AppDec(setBefore); AppStr("/"); AppDec(setDuring); AppStr("/"); AppDec(setAfter);
                AppStr(" mask="); AppHex(tMask, 2); AppStr("\r\n"); Flush(hOut);
            }
        } else {
            PrintLn(hOut, "[M66 Test 5] FAIL: CreateThreadpoolTimer returned NULL");
        }
    }

    // ------------------------------------------------------------------------
    // Test 6: Unmodified Retail Multi-Threaded C++23 Binary (unmod_mt_cxx23.exe)
    //         <iostream> + 6x std::thread + std::mutex + std::condition_variable +
    //         thread_local + std::async/std::future Cross-Thread EH across 4 Cores!
    // ------------------------------------------------------------------------
    {
        uint32_t exitCode = 0u;
        char cap[2048]{};
        bool ran = RunChildCapture(
            L"C:\\Windows\\System32\\unmod_mt_cxx23.exe",
            L"C:\\Windows\\System32\\unmod_mt_cxx23.exe",
            exitCode, cap, sizeof(cap)
        );
        bool ok = ran && exitCode == 0x66u &&
                  StrContains(cap, "[UNMOD_MT_CXX23] PASS") &&
                  StrContains(cap, "threads=6") &&
                  StrContains(cap, "sum=13056") &&
                  StrContains(cap, "tlsOk=6") &&
                  StrContains(cap, "tlsDtor=6") &&
                  StrContains(cap, "asyncVal=4266") &&
                  StrContains(cap, "futureEh=OK");
        if (ok) {
            passed++;
            PrintLn(hOut, "[M66 Test 6] PASS: Unmodified Retail MT C++23 (<iostream> 6x std::thread + CV + thread_local dtor=6 + std::async/future EH Exit=0x66)");
        } else {
            AppStr("[M66 Test 6] FAIL: ran="); AppDec(ran ? 1 : 0);
            AppStr(" exit="); AppHex(exitCode, 4); AppStr(" out='"); AppStr(cap); AppStr("'\r\n");
            Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 7: 166-Export WDK Live Audit (micadiag.sys 162 IAT, IOCTL 0x002200D0)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMtWdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioctl{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0; kDev[i]; ++i) ioctl.deviceName[i] = kDev[i];
        ioctl.ioControlCode = micant::abi::MICA_IOCTL_DIAG_MT_WDK_AUDIT;
        ioctl.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        ioctl.outputLength  = sizeof(rep);
        int32_t iok = DeviceIoControlMica(&ioctl);
        uint32_t myPid = GetCurrentProcessId();
        uint32_t myTid = GetCurrentThreadId();
        bool ok = iok && ioctl.outBytesReturned == sizeof(rep) &&
                  rep.magic == micant::abi::MICA_MT_TELEMETRY_MAGIC &&
                  rep.exportsTested == 8u &&
                  rep.spinLockOk == 1u &&
                  rep.dpcInitAndFireOk == 1u &&
                  rep.dpcFiredApicId >= 1u &&
                  rep.callerPidObserved == myPid &&
                  rep.callerTidObserved == myTid &&
                  rep.currentProcNonNull == 1u &&
                  rep.rtlUnicodeOk == 1u &&
                  rep.rtlEqualMemoryOk == 1u &&
                  rep.wdkTotalExports >= 166u;
        if (ok) {
            passed++;
            AppStr("[M66 Test 7] PASS: 166-Export WDK Audit (micadiag.sys 162 IAT | SpinLock/DpcAPIC=");
            AppDec(rep.dpcFiredApicId); AppStr(" Pid="); AppDec(rep.callerPidObserved);
            AppStr(" Tid="); AppDec(rep.callerTidObserved); AppStr(" RtlUni/EqMem=1 WDK=");
            AppDec(rep.wdkTotalExports); AppStr(")\r\n"); Flush(hOut);
        } else {
            AppStr("[M66 Test 7] FAIL: iok="); AppDec(iok);
            AppStr(" ret="); AppDec(ioctl.outBytesReturned);
            AppStr(" magic="); AppHex(rep.magic, 8);
            AppStr(" spin/dpc/uni/eq="); AppDec(rep.spinLockOk); AppStr("/"); AppDec(rep.dpcInitAndFireOk);
            AppStr("/"); AppDec(rep.rtlUnicodeOk); AppStr("/"); AppDec(rep.rtlEqualMemoryOk);
            AppStr(" pid="); AppDec(rep.callerPidObserved); AppStr("/"); AppDec(myPid);
            AppStr(" tid="); AppDec(rep.callerTidObserved); AppStr("/"); AppDec(myTid);
            AppStr(" wdk="); AppDec(rep.wdkTotalExports); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak Multi-Core Threading Telemetry (SSN 0xF8)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaMtThreadTelemetry tel{};
        int32_t qok = QueryMtThreadTelemetryMica(&tel);
        bool ok = qok &&
                  tel.magic == micant::abi::MICA_MT_TELEMETRY_MAGIC &&
                  tel.maxSmpThreadSlots == 32u &&
                  tel.totalThreadsDispatched >= 20u &&
                  tel.totalThreadsQueued >= 3u &&
                  tel.totalThreadsCompleted >= 20u &&
                  tel.activeThreadsNow == 0u &&
                  tel.perThreadTlsClones >= 10u &&
                  tel.apVmAllocs >= 8u &&
                  tel.apVmFrees >= 8u &&
                  tel.apPipeWrites >= 1u &&
                  tel.apNestedThreadCreates >= 1u &&
                  tel.wdkExportCount >= 166u;
        if (ok) {
            passed++;
            AppStr("[M66 Test 8] PASS: MT Telemetry (Slots="); AppDec(tel.maxSmpThreadSlots);
            AppStr(" Disp="); AppDec(tel.totalThreadsDispatched);
            AppStr(" Queued="); AppDec(tel.totalThreadsQueued);
            AppStr(" Active="); AppDec(tel.activeThreadsNow);
            AppStr(" TlsClones="); AppDec(tel.perThreadTlsClones);
            AppStr(" ApVm="); AppDec(tel.apVmAllocs); AppStr("/"); AppDec(tel.apVmFrees);
            AppStr(" ApPipe="); AppDec(tel.apPipeWrites);
            AppStr(" Nested="); AppDec(tel.apNestedThreadCreates);
            AppStr(" WDK="); AppDec(tel.wdkExportCount); AppStr(")\r\n"); Flush(hOut);
        } else {
            AppStr("[M66 Test 8] FAIL: qok="); AppDec(qok);
            AppStr(" slots="); AppDec(tel.maxSmpThreadSlots);
            AppStr(" disp="); AppDec(tel.totalThreadsDispatched);
            AppStr(" q="); AppDec(tel.totalThreadsQueued);
            AppStr(" act="); AppDec(tel.activeThreadsNow);
            AppStr(" tls="); AppDec(tel.perThreadTlsClones);
            AppStr(" vm="); AppDec(tel.apVmAllocs); AppStr("/"); AppDec(tel.apVmFrees);
            AppStr(" pipe="); AppDec(tel.apPipeWrites);
            AppStr(" nest="); AppDec(tel.apNestedThreadCreates);
            AppStr(" wdk="); AppDec(tel.wdkExportCount); AppStr("\r\n"); Flush(hOut);
        }
    }

    AppStr("======================================================================\r\n");
    AppStr("  M66 MT_THREADPOOL SUMMARY: ");
    AppDec(passed); AppStr("/"); AppDec(TOTAL_TESTS);
    AppStr(passed == TOTAL_TESTS ? " PASSED (100% GREEN)\r\n" : " FAILED\r\n");
    AppStr("======================================================================\r\n");
    Flush(hOut);
    ExitProcess(passed == TOTAL_TESTS ? 0u : 1u);
}
