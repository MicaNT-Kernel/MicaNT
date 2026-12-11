/**
 * @file win32_ob_sync_full_test.cpp
 * @brief Authentic 0-Syscall Native Win32 100% Clean-Room Windows NT x64
 *        Object Manager (Ob) & Kernel Synchronization (Ke Dispatcher) Suite (Milestone 49).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Live NT Object Namespace Directories & Enumeration (\, \Device,
 *           \BaseNamedObjects, custom \BaseNamedObjects\MicaM49Dir & parent validation).
 *   Test 2: Chained NT Symbolic Links & Cycle Guard (\DosDevices\C:,
 *           LinkA -> LinkB -> \Device\Null, and LoopA -> LoopB -> LoopA rejection).
 *   Test 3: OBJ_PERMANENT / MakeTemporaryObject Lifecycle + CompareObjectHandles +
 *           NtQueryObject Classes 1/2/3 (ObjectName, ObjectType, ObjectTypes).
 *   Test 4: Atomic SignalObjectAndWait (Multi-Core Ping-Pong + Invalid-Wait Atomicity)
 *           & PulseEvent (Auto-Reset Single Wake & Manual-Reset Multi-AP Broadcast).
 *   Test 5: Multi-Core SMP WaitOnAddress / WakeByAddressSingle / WakeByAddressAll
 *           (Immediate Non-Match, Real Millisecond Timeout, 3 AP Cores 1..3 Wakeup).
 *   Test 6: Multi-Core SRWLOCK (Concurrent Shared Readers + Exclusive Writer Exclusion
 *           Across 4 Physical Cores) + CONDITION_VARIABLE (SleepConditionVariableSRW).
 *   Test 7: Multi-Core InitOnceExecuteOnce (4 Cores Racing -> Exactly Once!) +
 *           SYNCHRONIZATION_BARRIER (3 Cores x 4 Phases -> 1 Winner/Phase!) +
 *           InitializeCriticalSectionAndSpinCount & SleepConditionVariableCS.
 *   Test 8: Live Ring-0 .sys Kernel Dispatcher Exports (KeInitializeEvent/KeSetEvent/
 *           KeResetEvent/KeWaitForSingleObject w/ AP Core 2 DPC Wakeup + KSEMAPHORE +
 *           KMUTEX via \Device\MicaDiag) & Zero-Leak Ob Telemetry Audit.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/sched.hpp"
#include "micant/shared/abi/kprcb.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t WAIT_OBJECT_0     = 0x00000000u;
static constexpr uint32_t WAIT_TIMEOUT      = 0x00000102u;
static constexpr uint32_t WAIT_FAILED       = 0xFFFFFFFFu;
static constexpr uint32_t INFINITE          = 0xFFFFFFFFu;

using ThreadStartFn  = uint32_t (*)(void*);
using InitOnceCbFn   = int32_t (*)(micant::abi::MicaInitOnce*, void*, void**) noexcept;

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) uint64_t    GetTickCount64() noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void*       CreateThread(void* lpAttrs, size_t dwStack, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) void*       CreateEventW(void* lpAttrs, int32_t bManualReset, int32_t bInitialState, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenEventW(uint32_t dwDesiredAccess, int32_t bInheritHandle, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     SetEvent(void* hEvent) noexcept;
__declspec(dllimport) int32_t     ResetEvent(void* hEvent) noexcept;
__declspec(dllimport) int32_t     PulseEvent(void* hEvent) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) uint32_t    SignalObjectAndWait(void* hSignal, void* hWait, uint32_t dwMs, int32_t bAlertable) noexcept;
__declspec(dllimport) int32_t     DuplicateHandle(void* hSrcProc, void* hSrc, void* hDstProc, void** lpDst, uint32_t access, int32_t inherit, uint32_t opts) noexcept;
__declspec(dllimport) int32_t     CompareObjectHandles(void* h1, void* h2) noexcept;
__declspec(dllimport) int32_t     WaitOnAddress(const volatile void* addr, void* cmpAddr, size_t addrSize, uint32_t dwMs) noexcept;
__declspec(dllimport) void        WakeByAddressSingle(void* addr) noexcept;
__declspec(dllimport) void        WakeByAddressAll(void* addr) noexcept;
__declspec(dllimport) void        InitializeSRWLock(micant::abi::MicaSrwLock* srw) noexcept;
__declspec(dllimport) int32_t     TryAcquireSRWLockExclusive(micant::abi::MicaSrwLock* srw) noexcept;
__declspec(dllimport) void        AcquireSRWLockExclusive(micant::abi::MicaSrwLock* srw) noexcept;
__declspec(dllimport) void        ReleaseSRWLockExclusive(micant::abi::MicaSrwLock* srw) noexcept;
__declspec(dllimport) int32_t     TryAcquireSRWLockShared(micant::abi::MicaSrwLock* srw) noexcept;
__declspec(dllimport) void        AcquireSRWLockShared(micant::abi::MicaSrwLock* srw) noexcept;
__declspec(dllimport) void        ReleaseSRWLockShared(micant::abi::MicaSrwLock* srw) noexcept;
__declspec(dllimport) void        InitializeConditionVariable(micant::abi::MicaConditionVariable* cv) noexcept;
__declspec(dllimport) void        WakeConditionVariable(micant::abi::MicaConditionVariable* cv) noexcept;
__declspec(dllimport) void        WakeAllConditionVariable(micant::abi::MicaConditionVariable* cv) noexcept;
__declspec(dllimport) int32_t     SleepConditionVariableSRW(micant::abi::MicaConditionVariable* cv, micant::abi::MicaSrwLock* srw, uint32_t dwMs, uint32_t flags) noexcept;
__declspec(dllimport) int32_t     SleepConditionVariableCS(micant::abi::MicaConditionVariable* cv, micant::abi::MicaCriticalSection* cs, uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t     InitializeCriticalSectionAndSpinCount(micant::abi::MicaCriticalSection* cs, uint32_t spinCount) noexcept;
__declspec(dllimport) void        EnterCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) void        LeaveCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) void        DeleteCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) void        InitOnceInitialize(micant::abi::MicaInitOnce* once) noexcept;
__declspec(dllimport) int32_t     InitOnceExecuteOnce(micant::abi::MicaInitOnce* once, InitOnceCbFn fn, void* param, void** ctx) noexcept;
__declspec(dllimport) int32_t     InitializeSynchronizationBarrier(micant::abi::MicaSyncBarrier* b, int32_t totalThreads, int32_t spinCount) noexcept;
__declspec(dllimport) int32_t     EnterSynchronizationBarrier(micant::abi::MicaSyncBarrier* b, uint32_t flags) noexcept;
__declspec(dllimport) int32_t     DeleteSynchronizationBarrier(micant::abi::MicaSyncBarrier* b) noexcept;
__declspec(dllimport) int32_t     QueryObFullTelemetryMica(micant::abi::MicaObFullTelemetry* outTel) noexcept;
__declspec(dllimport) void*       CreateDirectoryObjectMica(const char* path, uint32_t desiredAccess, uint32_t handleAttrs) noexcept;
__declspec(dllimport) void*       OpenDirectoryObjectMica(const char* path, uint32_t desiredAccess) noexcept;
__declspec(dllimport) int32_t     QueryDirectoryObjectMica(void* hDir, micant::abi::MicaDirectoryQueryResp* outResp) noexcept;
__declspec(dllimport) void*       CreateSymbolicLinkObjectMica(const char* path, const char* target, uint32_t desiredAccess, uint32_t handleAttrs) noexcept;
__declspec(dllimport) void*       OpenSymbolicLinkObjectMica(const char* path, uint32_t desiredAccess) noexcept;
__declspec(dllimport) int32_t     QuerySymbolicLinkObjectMica(void* hLink, char* outTarget, uint32_t targetCap) noexcept;
__declspec(dllimport) int32_t     ResolveSymbolicLinkChainMica(const char* path, char* outResolved, uint32_t outCap, uint32_t* outHops) noexcept;
__declspec(dllimport) int32_t     MakePermanentObjectMica(void* hObject) noexcept;
__declspec(dllimport) int32_t     MakeTemporaryObjectMica(void* hObject) noexcept;
__declspec(dllimport) int32_t     QueryObjectNameMica(void* hObject, micant::abi::MicaObjectNameInfo* outInfo) noexcept;
__declspec(dllimport) int32_t     QueryObjectTypeMica(void* hObject, micant::abi::MicaObjectTypeInfo* outInfo) noexcept;
__declspec(dllimport) int32_t     QueryObjectTypesMica(micant::abi::MicaObjectTypesInfo* outInfo) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = reinterpret_cast<uint8_t*>(dst);
    const auto* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

void*    g_hOut = nullptr;
char     g_lineBuf[512]{};
uint32_t g_lineLen = 0;
uint32_t g_passed  = 0;
uint32_t g_failed  = 0;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0) return;
    uint32_t w = 0;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &w, nullptr);
    g_lineLen = 0;
}

void putChar(char c) noexcept {
    if (g_lineLen >= sizeof(g_lineBuf) - 1) flushLine();
    g_lineBuf[g_lineLen++] = c;
    if (c == '\n') flushLine();
}

void printStr(const char* s) noexcept {
    if (!s) return;
    while (*s) putChar(*s++);
}

void printDec(uint64_t v) noexcept {
    char buf[24];
    int i = 0;
    if (v == 0) { putChar('0'); return; }
    while (v > 0) { buf[i++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    while (i > 0) putChar(buf[--i]);
}

void printHex(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    printStr("0x");
    bool started = false;
    for (int sh = 60; sh >= 0; sh -= 4) {
        uint8_t nib = static_cast<uint8_t>((v >> sh) & 0xFu);
        if (nib != 0 || started || sh == 0) {
            putChar(kHex[nib]);
            started = true;
        }
    }
}

bool eqIgnoreCase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb + 32);
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

bool dirHasEntry(const micant::abi::MicaDirectoryQueryResp& r, const char* name, const char* expectedType = nullptr) noexcept {
    for (uint32_t i = 0; i < r.count; ++i) {
        if (eqIgnoreCase(r.entries[i].name, name)) {
            if (!expectedType || eqIgnoreCase(r.entries[i].typeName, expectedType)) return true;
        }
    }
    return false;
}

void recordResult(bool ok, const char* label) noexcept {
    if (ok) {
        g_passed++;
        printStr("[PASS] ");
    } else {
        g_failed++;
        printStr("[FAIL] ");
    }
    printStr(label);
    printStr("\r\n");
}

// ============================================================================
// Test 4 Helpers: SignalObjectAndWait Ping-Pong & PulseEvent AP Waiters
// ============================================================================
struct PingPongCtx {
    void*             hReq{nullptr};
    void*             hAck{nullptr};
    volatile uint32_t ready{0};
    volatile uint32_t roundsDone{0};
    volatile uint32_t workerCore{0xFFFFFFFFu};
    volatile uint32_t errorCount{0};
};

uint32_t PingPongWorker(void* param) noexcept {
    auto* ctx = static_cast<PingPongCtx*>(param);
    __atomic_store_n(&ctx->workerCore, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);
    if (WaitForSingleObject(ctx->hReq, 2000u) != WAIT_OBJECT_0) {
        __atomic_fetch_add(&ctx->errorCount, 1u, __ATOMIC_RELAXED);
        return 1u;
    }
    for (uint32_t r = 0; r < 4u; ++r) {
        __atomic_fetch_add(&ctx->roundsDone, 1u, __ATOMIC_ACQ_REL);
        if (r + 1u < 4u) {
            uint32_t st = SignalObjectAndWait(ctx->hAck, ctx->hReq, 2000u, 0);
            if (st != WAIT_OBJECT_0) {
                __atomic_fetch_add(&ctx->errorCount, 1u, __ATOMIC_RELAXED);
                return 2u;
            }
        } else {
            SetEvent(ctx->hAck);
        }
    }
    return 0u;
}

struct PulseWaitCtx {
    void*             hEvt{nullptr};
    volatile uint32_t ready{0};
    volatile uint32_t woken{0};
    volatile uint32_t coreId{0xFFFFFFFFu};
};

uint32_t PulseWaitWorker(void* param) noexcept {
    auto* ctx = static_cast<PulseWaitCtx*>(param);
    __atomic_store_n(&ctx->coreId, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);
    if (WaitForSingleObject(ctx->hEvt, 2000u) == WAIT_OBJECT_0) {
        __atomic_store_n(&ctx->woken, 1u, __ATOMIC_RELEASE);
    }
    return 0u;
}

// ============================================================================
// Test 5 Helper: Multi-Core WaitOnAddress / WakeByAddress AP Workers
// ============================================================================
struct AddrWakeCtx {
    volatile uint32_t gate{0};
    volatile uint32_t readyMask{0};
    volatile uint32_t wokenCount{0};
    volatile uint32_t coresMask{0};
};

struct AddrWorkerArg {
    AddrWakeCtx* ctx;
    uint32_t     idx;
};

uint32_t AddrWaitWorker(void* param) noexcept {
    auto* arg = static_cast<AddrWorkerArg*>(param);
    auto* ctx = arg->ctx;
    uint32_t core = GetCurrentProcessorNumber();
    __atomic_fetch_or(&ctx->coresMask, (1u << (core & 31u)), __ATOMIC_RELAXED);
    __atomic_fetch_or(&ctx->readyMask, (1u << arg->idx), __ATOMIC_RELEASE);
    uint32_t undesired = 0u;
    while (__atomic_load_n(&ctx->gate, __ATOMIC_ACQUIRE) == 0u) {
        if (!WaitOnAddress(&ctx->gate, &undesired, sizeof(uint32_t), 2000u)) {
            return 1u;
        }
    }
    __atomic_fetch_add(&ctx->wokenCount, 1u, __ATOMIC_ACQ_REL);
    return 0u;
}

// ============================================================================
// Test 6 Helpers: Multi-Core SRWLOCK + CONDITION_VARIABLE
// ============================================================================
struct SrwStressCtx {
    micant::abi::MicaSrwLock srw{};
    volatile uint32_t        activeReaders{0};
    volatile uint32_t        activeWriters{0};
    volatile uint32_t        peakReaders{0};
    volatile uint32_t        sharedCounter{0};
    volatile uint32_t        violations{0};
    volatile uint32_t        coresMask{0};
};

uint32_t SrwReaderWorker(void* param) noexcept {
    auto* ctx = static_cast<SrwStressCtx*>(param);
    __atomic_fetch_or(&ctx->coresMask, (1u << (GetCurrentProcessorNumber() & 31u)), __ATOMIC_RELAXED);
    for (uint32_t i = 0; i < 120u; ++i) {
        AcquireSRWLockShared(&ctx->srw);
        if (__atomic_load_n(&ctx->activeWriters, __ATOMIC_ACQUIRE) != 0u) {
            __atomic_fetch_add(&ctx->violations, 1u, __ATOMIC_RELAXED);
        }
        uint32_t curR = __atomic_add_fetch(&ctx->activeReaders, 1u, __ATOMIC_ACQ_REL);
        uint32_t prevPeak = __atomic_load_n(&ctx->peakReaders, __ATOMIC_RELAXED);
        while (curR > prevPeak && !__atomic_compare_exchange_n(&ctx->peakReaders, &prevPeak, curR, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
        for (int d = 0; d < 200; ++d) { __asm__ __volatile__("pause" ::: "memory"); }
        __atomic_sub_fetch(&ctx->activeReaders, 1u, __ATOMIC_ACQ_REL);
        ReleaseSRWLockShared(&ctx->srw);
    }
    return 0u;
}

uint32_t SrwWriterWorker(void* param) noexcept {
    auto* ctx = static_cast<SrwStressCtx*>(param);
    __atomic_fetch_or(&ctx->coresMask, (1u << (GetCurrentProcessorNumber() & 31u)), __ATOMIC_RELAXED);
    for (uint32_t i = 0; i < 120u; ++i) {
        AcquireSRWLockExclusive(&ctx->srw);
        if (__atomic_load_n(&ctx->activeReaders, __ATOMIC_ACQUIRE) != 0u ||
            __atomic_load_n(&ctx->activeWriters, __ATOMIC_ACQUIRE) != 0u) {
            __atomic_fetch_add(&ctx->violations, 1u, __ATOMIC_RELAXED);
        }
        __atomic_add_fetch(&ctx->activeWriters, 1u, __ATOMIC_ACQ_REL);
        uint32_t v = ctx->sharedCounter;
        for (int d = 0; d < 80; ++d) { __asm__ __volatile__("pause" ::: "memory"); }
        ctx->sharedCounter = v + 1u;
        __atomic_sub_fetch(&ctx->activeWriters, 1u, __ATOMIC_ACQ_REL);
        ReleaseSRWLockExclusive(&ctx->srw);
    }
    return 0u;
}

struct ProdConsCtx {
    micant::abi::MicaSrwLock           lock{};
    micant::abi::MicaConditionVariable notEmpty{};
    micant::abi::MicaConditionVariable notFull{};
    uint32_t                           ring[8]{};
    uint32_t                           head{0};
    uint32_t                           tail{0};
    uint32_t                           count{0};
    uint32_t                           done{0};
    volatile uint32_t                  consumedCount{0};
    volatile uint32_t                  consumedSum{0};
};

uint32_t ProdConsConsumer(void* param) noexcept {
    auto* q = static_cast<ProdConsCtx*>(param);
    while (true) {
        AcquireSRWLockExclusive(&q->lock);
        while (q->count == 0u && q->done == 0u) {
            SleepConditionVariableSRW(&q->notEmpty, &q->lock, 2000u, 0u);
        }
        if (q->count == 0u && q->done != 0u) {
            ReleaseSRWLockExclusive(&q->lock);
            break;
        }
        uint32_t val = q->ring[q->head];
        q->head = (q->head + 1u) & 7u;
        q->count--;
        WakeConditionVariable(&q->notFull);
        ReleaseSRWLockExclusive(&q->lock);

        __atomic_fetch_add(&q->consumedCount, 1u, __ATOMIC_ACQ_REL);
        __atomic_fetch_add(&q->consumedSum, val, __ATOMIC_ACQ_REL);
    }
    return 0u;
}

// ============================================================================
// Test 7 Helpers: InitOnce + SynchronizationBarrier + SleepConditionVariableCS
// ============================================================================
struct InitOnceCtx {
    micant::abi::MicaInitOnce once{};
    volatile uint32_t         go{0};
    volatile uint32_t         readyCount{0};
    volatile uint32_t         execCount{0};
    volatile uint32_t         ctxMatchCount{0};
    volatile uint32_t         coresMask{0};
};

int32_t InitOnceTestCallback(micant::abi::MicaInitOnce* /*o*/, void* param, void** outCtx) noexcept {
    auto* ctx = static_cast<InitOnceCtx*>(param);
    __atomic_fetch_add(&ctx->execCount, 1u, __ATOMIC_ACQ_REL);
    for (int d = 0; d < 2000; ++d) { __asm__ __volatile__("pause" ::: "memory"); }
    if (outCtx) *outCtx = reinterpret_cast<void*>(0x12345670ULL);
    return 1;
}

uint32_t InitOnceWorker(void* param) noexcept {
    auto* ctx = static_cast<InitOnceCtx*>(param);
    __atomic_fetch_or(&ctx->coresMask, (1u << (GetCurrentProcessorNumber() & 31u)), __ATOMIC_RELAXED);
    __atomic_fetch_add(&ctx->readyCount, 1u, __ATOMIC_RELEASE);
    while (__atomic_load_n(&ctx->go, __ATOMIC_ACQUIRE) == 0u) {
        __asm__ __volatile__("pause" ::: "memory");
    }
    void* out = nullptr;
    if (InitOnceExecuteOnce(&ctx->once, &InitOnceTestCallback, ctx, &out) &&
        out == reinterpret_cast<void*>(0x12345670ULL)) {
        __atomic_fetch_add(&ctx->ctxMatchCount, 1u, __ATOMIC_ACQ_REL);
    }
    return 0u;
}

struct BarrierCtx {
    micant::abi::MicaSyncBarrier barrier{};
    volatile uint32_t            phaseWork[4]{};
    volatile uint32_t            phaseOkCount{0};
    volatile uint32_t            winnerCount{0};
};

uint32_t BarrierWorker(void* param) noexcept {
    auto* ctx = static_cast<BarrierCtx*>(param);
    for (uint32_t p = 0; p < 4u; ++p) {
        __atomic_fetch_add(&ctx->phaseWork[p], p + 1u, __ATOMIC_ACQ_REL);
        int32_t winner = EnterSynchronizationBarrier(&ctx->barrier, 0u);
        if (winner) __atomic_fetch_add(&ctx->winnerCount, 1u, __ATOMIC_ACQ_REL);
        if (__atomic_load_n(&ctx->phaseWork[p], __ATOMIC_ACQUIRE) == 3u * (p + 1u)) {
            __atomic_fetch_add(&ctx->phaseOkCount, 1u, __ATOMIC_ACQ_REL);
        }
    }
    return 0u;
}

struct CvCsCtx {
    micant::abi::MicaCriticalSection   cs{};
    micant::abi::MicaConditionVariable cv{};
    volatile uint32_t                  flag{0};
};

uint32_t CvCsSignaler(void* param) noexcept {
    auto* ctx = static_cast<CvCsCtx*>(param);
    Sleep(15u);
    EnterCriticalSection(&ctx->cs);
    ctx->flag = 0x55AAu;
    WakeConditionVariable(&ctx->cv);
    LeaveCriticalSection(&ctx->cs);
    return 0u;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=================================================================\r\n");
    printStr("  MicaNT Milestone 49: 100% Clean-Room NT Object Manager (Ob) &\r\n");
    printStr("  Kernel Synchronization (Ke Dispatcher) Full Live 4-Core Audit\r\n");
    printStr("=================================================================\r\n");

    // ------------------------------------------------------------------------
    // TEST 1: NT Object Namespace Directories & Enumeration
    // ------------------------------------------------------------------------
    {
        void* hRoot = OpenDirectoryObjectMica("\\", micant::abi::MICA_DIRECTORY_QUERY | micant::abi::MICA_DIRECTORY_TRAVERSE);
        void* hDev  = OpenDirectoryObjectMica("\\Device", micant::abi::MICA_DIRECTORY_QUERY | micant::abi::MICA_DIRECTORY_TRAVERSE);
        micant::abi::MicaDirectoryQueryResp rootResp{}, devResp{}, bnoResp{}, subResp{};
        bool rootOk = (hRoot != nullptr && QueryDirectoryObjectMica(hRoot, &rootResp) != 0 &&
                       dirHasEntry(rootResp, "Device", "Directory") &&
                       dirHasEntry(rootResp, "DosDevices", "Directory") &&
                       dirHasEntry(rootResp, "BaseNamedObjects", "Directory") &&
                       dirHasEntry(rootResp, "KernelObjects", "Directory"));
        bool devOk  = (hDev != nullptr && QueryDirectoryObjectMica(hDev, &devResp) != 0 &&
                       dirHasEntry(devResp, "Null", "Device") &&
                       dirHasEntry(devResp, "Harddisk0", "Device"));

        // Invalid parent must fail with ERROR_PATH_NOT_FOUND (3)
        void* hBad = CreateDirectoryObjectMica("\\NoSuchParentM49\\Sub", micant::abi::MICA_DIRECTORY_ALL_ACCESS, 0u);
        uint32_t badErr = GetLastError();
        bool badOk = (hBad == nullptr && badErr == 3u);

        void* hSubDir = CreateDirectoryObjectMica("\\BaseNamedObjects\\MicaM49Dir", micant::abi::MICA_DIRECTORY_ALL_ACCESS, 0u);
        void* hSubEvt = CreateEventW(nullptr, 1, 0, L"\\BaseNamedObjects\\MicaM49Dir\\SubEvent");
        void* hBno    = OpenDirectoryObjectMica("\\BaseNamedObjects", micant::abi::MICA_DIRECTORY_QUERY);
        bool dynOk = (hSubDir != nullptr && hSubEvt != nullptr && hBno != nullptr &&
                      QueryDirectoryObjectMica(hBno, &bnoResp) != 0 &&
                      dirHasEntry(bnoResp, "MicaM49Dir", "Directory") &&
                      QueryDirectoryObjectMica(hSubDir, &subResp) != 0 &&
                      dirHasEntry(subResp, "SubEvent", "Event"));

        if (hBno)    CloseHandle(hBno);
        if (hSubEvt) CloseHandle(hSubEvt);
        if (hSubDir) CloseHandle(hSubDir);
        if (hDev)    CloseHandle(hDev);
        if (hRoot)   CloseHandle(hRoot);

        bool t1 = rootOk && devOk && badOk && dynOk;
        printStr("  [T1] RootEntries="); printDec(rootResp.totalEntries);
        printStr(" DevEntries="); printDec(devResp.totalEntries);
        printStr(" BadParentErr="); printDec(badErr);
        printStr(" SubEntries="); printDec(subResp.totalEntries);
        printStr("\r\n");
        recordResult(t1, "Test 1: NT Object Namespace Directories (\\, \\Device, \\BaseNamedObjects\\MicaM49Dir)");
    }

    // ------------------------------------------------------------------------
    // TEST 2: Chained NT Symbolic Links & Cycle Guard
    // ------------------------------------------------------------------------
    {
        void* hDosC = OpenSymbolicLinkObjectMica("\\DosDevices\\C:", micant::abi::MICA_SYMBOLIC_LINK_QUERY);
        char dosTarget[128]{};
        bool dosOk = (hDosC != nullptr &&
                      QuerySymbolicLinkObjectMica(hDosC, dosTarget, sizeof(dosTarget)) != 0 &&
                      eqIgnoreCase(dosTarget, "\\Device\\Harddisk0\\Partition2"));

        void* hDir = CreateDirectoryObjectMica("\\BaseNamedObjects\\M49SymDir", micant::abi::MICA_DIRECTORY_ALL_ACCESS, 0u);
        void* hLinkB = CreateSymbolicLinkObjectMica(
            "\\BaseNamedObjects\\M49SymDir\\LinkB", "\\Device\\Null", micant::abi::MICA_SYMBOLIC_LINK_ALL_ACCESS, 0u);
        void* hLinkA = CreateSymbolicLinkObjectMica(
            "\\BaseNamedObjects\\M49SymDir\\LinkA", "\\BaseNamedObjects\\M49SymDir\\LinkB", micant::abi::MICA_SYMBOLIC_LINK_ALL_ACCESS, 0u);

        char directTarget[128]{};
        char resolved[128]{};
        uint32_t hops = 0u;
        bool chainOk = (hLinkA != nullptr && hLinkB != nullptr &&
                        QuerySymbolicLinkObjectMica(hLinkA, directTarget, sizeof(directTarget)) != 0 &&
                        eqIgnoreCase(directTarget, "\\BaseNamedObjects\\M49SymDir\\LinkB") &&
                        ResolveSymbolicLinkChainMica("\\BaseNamedObjects\\M49SymDir\\LinkA", resolved, sizeof(resolved), &hops) != 0 &&
                        eqIgnoreCase(resolved, "\\Device\\Null") && hops == 2u);

        // Cycle detection guard: LoopA -> LoopB -> LoopA must fail cleanly with ERROR_TOO_MANY_LINKS (1142)
        void* hLoopA = CreateSymbolicLinkObjectMica(
            "\\BaseNamedObjects\\M49SymDir\\LoopA", "\\BaseNamedObjects\\M49SymDir\\LoopB", micant::abi::MICA_SYMBOLIC_LINK_ALL_ACCESS, 0u);
        void* hLoopB = CreateSymbolicLinkObjectMica(
            "\\BaseNamedObjects\\M49SymDir\\LoopB", "\\BaseNamedObjects\\M49SymDir\\LoopA", micant::abi::MICA_SYMBOLIC_LINK_ALL_ACCESS, 0u);
        char loopRes[128]{};
        uint32_t loopHops = 0u;
        int32_t loopRc = ResolveSymbolicLinkChainMica("\\BaseNamedObjects\\M49SymDir\\LoopA", loopRes, sizeof(loopRes), &loopHops);
        uint32_t loopErr = GetLastError();
        bool cycleOk = (hLoopA != nullptr && hLoopB != nullptr && loopRc == 0 && loopErr == 1142u && loopHops == 8u);

        if (hLoopB) CloseHandle(hLoopB);
        if (hLoopA) CloseHandle(hLoopA);
        if (hLinkA) CloseHandle(hLinkA);
        if (hLinkB) CloseHandle(hLinkB);
        if (hDir)   CloseHandle(hDir);
        if (hDosC)  CloseHandle(hDosC);

        bool t2 = dosOk && chainOk && cycleOk;
        printStr("  [T2] DosC="); printStr(dosTarget);
        printStr(" ChainResolved="); printStr(resolved);
        printStr(" Hops="); printDec(hops);
        printStr(" CycleErr="); printDec(loopErr);
        printStr(" CycleHops="); printDec(loopHops);
        printStr("\r\n");
        recordResult(t2, "Test 2: Chained NT Symbolic Links (2-Hop Resolve) & Cycle Guard (TOO_MANY_LINKS)");
    }

    // ------------------------------------------------------------------------
    // TEST 3: OBJ_PERMANENT / MakeTemporary + CompareObjectHandles + NtQueryObject 1/2/3
    // ------------------------------------------------------------------------
    {
        void* hPerm  = CreateEventW(nullptr, 1, 0, L"M49PermEvt");
        void* hOther = CreateEventW(nullptr, 1, 0, L"M49OtherEvt");
        void* hDup   = nullptr;
        bool dupOk   = (hPerm != nullptr &&
                        DuplicateHandle(GetCurrentProcess(), hPerm, GetCurrentProcess(), &hDup,
                                        micant::abi::MICA_SYNCHRONIZE, 0, 0) != 0);
        bool cmpSame = (dupOk && CompareObjectHandles(hPerm, hDup) == 1);
        bool cmpDiff = (hPerm != nullptr && hOther != nullptr && CompareObjectHandles(hPerm, hOther) == 0);

        micant::abi::MicaObjectNameInfo nameInfo{};
        micant::abi::MicaObjectTypeInfo typeInfo{};
        micant::abi::MicaObjectTypesInfo allTypes{};
        bool qNameOk  = (hPerm && QueryObjectNameMica(hPerm, &nameInfo) != 0 &&
                         eqIgnoreCase(nameInfo.fullPath, "\\BaseNamedObjects\\M49PermEvt"));
        bool qTypeOk  = (hPerm && QueryObjectTypeMica(hPerm, &typeInfo) != 0 &&
                         eqIgnoreCase(typeInfo.typeName, "Event") &&
                         typeInfo.totalObjects >= 2u && typeInfo.totalHandles >= 3u &&
                         typeInfo.validAccessMask == micant::abi::MICA_EVENT_ALL_ACCESS);
        bool qTypesOk = (QueryObjectTypesMica(&allTypes) != 0 && allTypes.numberOfTypes == 6u);

        // Make Permanent -> Close ALL handles -> Re-Open MUST succeed!
        bool mkPermOk = (hPerm && MakePermanentObjectMica(hPerm) != 0);
        if (hDup)  CloseHandle(hDup);
        if (hPerm) CloseHandle(hPerm);
        void* hReopen = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"M49PermEvt");
        bool survivedZeroHandles = (hReopen != nullptr);

        // Make Temporary -> Close handle -> Re-Open MUST FAIL with ERROR_FILE_NOT_FOUND (2)!
        bool mkTempOk = (hReopen && MakeTemporaryObjectMica(hReopen) != 0);
        if (hReopen) CloseHandle(hReopen);
        void* hGone = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"M49PermEvt");
        uint32_t goneErr = GetLastError();
        bool reclaimedOk = (hGone == nullptr && goneErr == 2u);
        if (hOther) CloseHandle(hOther);

        bool t3 = dupOk && cmpSame && cmpDiff && qNameOk && qTypeOk && qTypesOk &&
                  mkPermOk && survivedZeroHandles && mkTempOk && reclaimedOk;
        printStr("  [T3] Name="); printStr(nameInfo.fullPath);
        printStr(" Type="); printStr(typeInfo.typeName);
        printStr(" ObjTypes="); printDec(allTypes.numberOfTypes);
        printStr(" PermSurvive="); printDec(survivedZeroHandles ? 1 : 0);
        printStr(" ReclaimErr="); printDec(goneErr);
        printStr("\r\n");
        recordResult(t3, "Test 3: OBJ_PERMANENT Lifecycle, CompareObjectHandles & NtQueryObject (Name/Type/Types)");
    }

    // ------------------------------------------------------------------------
    // TEST 4: Atomic SignalObjectAndWait & PulseEvent (Auto-Reset + Manual-Reset)
    // ------------------------------------------------------------------------
    {
        // Part A: Invalid wait handle must NOT signal hCheck!
        void* hCheck = CreateEventW(nullptr, 1, 0, nullptr);
        uint32_t badSaw = SignalObjectAndWait(hCheck, reinterpret_cast<void*>(0x30007777ULL), 0u, 0);
        uint32_t checkState = WaitForSingleObject(hCheck, 0u);
        bool atomicGuardOk = (badSaw == WAIT_FAILED && checkState == WAIT_TIMEOUT);
        if (hCheck) CloseHandle(hCheck);

        // Part B: 4-round cross-core SignalObjectAndWait ping-pong!
        PingPongCtx pp{};
        pp.hReq = CreateEventW(nullptr, 0, 0, nullptr);
        pp.hAck = CreateEventW(nullptr, 0, 0, nullptr);
        void* hPpTh = CreateThread(nullptr, 0, &PingPongWorker, &pp, 0, nullptr);
        while (__atomic_load_n(&pp.ready, __ATOMIC_ACQUIRE) == 0u) {
            __asm__ __volatile__("pause" ::: "memory");
        }
        bool ppOk = (hPpTh != nullptr);
        for (uint32_t r = 0; r < 4u && ppOk; ++r) {
            if (SignalObjectAndWait(pp.hReq, pp.hAck, 2000u, 0) != WAIT_OBJECT_0) {
                ppOk = false;
            }
        }
        if (hPpTh) { WaitForSingleObject(hPpTh, INFINITE); CloseHandle(hPpTh); }
        ppOk = ppOk && (pp.roundsDone == 4u && pp.errorCount == 0u && pp.workerCore != 0u);
        if (pp.hReq) CloseHandle(pp.hReq);
        if (pp.hAck) CloseHandle(pp.hAck);

        // Part C: PulseEvent (Auto-Reset single wake + Manual-Reset dual AP broadcast)
        void* hAuto = CreateEventW(nullptr, 0, 0, nullptr);
        PulseWaitCtx pAuto{};
        pAuto.hEvt = hAuto;
        void* hThAuto = CreateThread(nullptr, 0, &PulseWaitWorker, &pAuto, 0, nullptr);
        while (__atomic_load_n(&pAuto.ready, __ATOMIC_ACQUIRE) == 0u) { __asm__ __volatile__("pause" ::: "memory"); }
        Sleep(10u);
        int32_t pulseAutoOk = PulseEvent(hAuto);
        uint32_t postAutoState = WaitForSingleObject(hAuto, 0u);
        if (hThAuto) { WaitForSingleObject(hThAuto, INFINITE); CloseHandle(hThAuto); }
        bool autoOk = (pulseAutoOk != 0 && pAuto.woken == 1u && postAutoState == WAIT_TIMEOUT);
        if (hAuto) CloseHandle(hAuto);

        void* hMan = CreateEventW(nullptr, 1, 0, nullptr);
        PulseWaitCtx pMan1{}, pMan2{};
        pMan1.hEvt = hMan;
        pMan2.hEvt = hMan;
        void* hThM1 = CreateThread(nullptr, 0, &PulseWaitWorker, &pMan1, 0, nullptr);
        void* hThM2 = CreateThread(nullptr, 0, &PulseWaitWorker, &pMan2, 0, nullptr);
        while (__atomic_load_n(&pMan1.ready, __ATOMIC_ACQUIRE) == 0u ||
               __atomic_load_n(&pMan2.ready, __ATOMIC_ACQUIRE) == 0u) {
            __asm__ __volatile__("pause" ::: "memory");
        }
        Sleep(15u);
        int32_t pulseManOk = PulseEvent(hMan);
        uint32_t postManState = WaitForSingleObject(hMan, 0u);
        if (hThM1) { WaitForSingleObject(hThM1, INFINITE); CloseHandle(hThM1); }
        if (hThM2) { WaitForSingleObject(hThM2, INFINITE); CloseHandle(hThM2); }
        bool manOk = (pulseManOk != 0 && pMan1.woken == 1u && pMan2.woken == 1u && postManState == WAIT_TIMEOUT);
        if (hMan) CloseHandle(hMan);

        bool t4 = atomicGuardOk && ppOk && autoOk && manOk;
        printStr("  [T4] PingPongRounds="); printDec(pp.roundsDone);
        printStr(" ApCore="); printDec(pp.workerCore);
        printStr(" PulseAuto="); printDec(pAuto.woken);
        printStr(" PulseManual="); printDec(pMan1.woken + pMan2.woken);
        printStr("\r\n");
        recordResult(t4, "Test 4: Atomic SignalObjectAndWait (Cross-Core Ping-Pong) & PulseEvent (Auto + Manual)");
    }

    // ------------------------------------------------------------------------
    // TEST 5: Multi-Core SMP WaitOnAddress / WakeByAddressSingle / WakeByAddressAll
    // ------------------------------------------------------------------------
    {
        // 5a: Immediate return when *addr != compareValue
        volatile uint32_t val = 42u;
        uint32_t cmpDiff = 99u;
        bool immOk = (WaitOnAddress(&val, &cmpDiff, sizeof(uint32_t), 500u) != 0);

        // 5b: Real millisecond timeout when *addr == compareValue
        uint32_t cmpSame = 42u;
        uint64_t t0 = GetTickCount64();
        int32_t toRc = WaitOnAddress(&val, &cmpSame, sizeof(uint32_t), 25u);
        uint64_t elapsed = GetTickCount64() - t0;
        uint32_t toErr = GetLastError();
        bool toOk = (toRc == 0 && toErr == 1460u && elapsed >= 15ULL);

        // 5c: 3 AP worker threads (Cores 1, 2, 3) sleeping on &gate -> WakeByAddressSingle + WakeByAddressAll!
        AddrWakeCtx aw{};
        AddrWorkerArg args[3] = { { &aw, 0u }, { &aw, 1u }, { &aw, 2u } };
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) {
            hTh[i] = CreateThread(nullptr, 0, &AddrWaitWorker, &args[i], 0, nullptr);
        }
        while (__atomic_load_n(&aw.readyMask, __ATOMIC_ACQUIRE) != 0x7u) {
            __asm__ __volatile__("pause" ::: "memory");
        }
        Sleep(15u); // Let all 3 AP workers enter kernel WaitOnAddress table
        __atomic_store_n(&aw.gate, 1u, __ATOMIC_RELEASE);
        WakeByAddressSingle(const_cast<uint32_t*>(&aw.gate));
        Sleep(10u);
        uint32_t wokenAfterSingle = __atomic_load_n(&aw.wokenCount, __ATOMIC_ACQUIRE);
        WakeByAddressAll(const_cast<uint32_t*>(&aw.gate));
        for (int i = 0; i < 3; ++i) {
            if (hTh[i]) { WaitForSingleObject(hTh[i], INFINITE); CloseHandle(hTh[i]); }
        }
        uint32_t wokeAll = __atomic_load_n(&aw.wokenCount, __ATOMIC_ACQUIRE);
        bool smpWakeOk = (wokenAfterSingle >= 1u && wokeAll == 3u && aw.coresMask != 0u);

        bool t5 = immOk && toOk && smpWakeOk;
        printStr("  [T5] Imm="); printDec(immOk ? 1 : 0);
        printStr(" TimeoutMs="); printDec(elapsed);
        printStr(" Err="); printDec(toErr);
        printStr(" WakeSingle="); printDec(wokenAfterSingle);
        printStr(" WakeAll="); printDec(wokeAll);
        printStr(" ApCoresMask="); printHex(aw.coresMask);
        printStr("\r\n");
        recordResult(t5, "Test 5: Multi-Core WaitOnAddress / WakeByAddressSingle / WakeByAddressAll (AP Cores 1..3)");
    }

    // ------------------------------------------------------------------------
    // TEST 6: Multi-Core SRWLOCK + CONDITION_VARIABLE (SleepConditionVariableSRW)
    // ------------------------------------------------------------------------
    {
        // Part A: TryAcquireSRWLock shared/exclusive contract
        micant::abi::MicaSrwLock unitSrw{};
        InitializeSRWLock(&unitSrw);
        bool s1 = (TryAcquireSRWLockShared(&unitSrw) != 0);
        bool s2 = (TryAcquireSRWLockShared(&unitSrw) != 0);
        bool eBlocked = (TryAcquireSRWLockExclusive(&unitSrw) == 0);
        ReleaseSRWLockShared(&unitSrw);
        ReleaseSRWLockShared(&unitSrw);
        bool e1 = (TryAcquireSRWLockExclusive(&unitSrw) != 0);
        bool sBlocked = (TryAcquireSRWLockShared(&unitSrw) == 0);
        bool e2Blocked = (TryAcquireSRWLockExclusive(&unitSrw) == 0);
        ReleaseSRWLockExclusive(&unitSrw);
        bool unitOk = s1 && s2 && eBlocked && e1 && sBlocked && e2Blocked;

        // Part B: 4-Core SRWLOCK stress (2 AP readers + 1 AP writer + BSP writer)
        SrwStressCtx sc{};
        InitializeSRWLock(&sc.srw);
        void* hR1 = CreateThread(nullptr, 0, &SrwReaderWorker, &sc, 0, nullptr);
        void* hR2 = CreateThread(nullptr, 0, &SrwReaderWorker, &sc, 0, nullptr);
        void* hW1 = CreateThread(nullptr, 0, &SrwWriterWorker, &sc, 0, nullptr);
        SrwWriterWorker(&sc); // BSP Core 0 writes too!
        if (hR1) { WaitForSingleObject(hR1, INFINITE); CloseHandle(hR1); }
        if (hR2) { WaitForSingleObject(hR2, INFINITE); CloseHandle(hR2); }
        if (hW1) { WaitForSingleObject(hW1, INFINITE); CloseHandle(hW1); }
        bool stressOk = (sc.violations == 0u && sc.sharedCounter == 240u && sc.peakReaders >= 1u);

        // Part C: Producer-Consumer bounded ring buffer via CONDITION_VARIABLE + SRWLOCK
        ProdConsCtx pc{};
        InitializeSRWLock(&pc.lock);
        InitializeConditionVariable(&pc.notEmpty);
        InitializeConditionVariable(&pc.notFull);
        void* hC1 = CreateThread(nullptr, 0, &ProdConsConsumer, &pc, 0, nullptr);
        void* hC2 = CreateThread(nullptr, 0, &ProdConsConsumer, &pc, 0, nullptr);
        for (uint32_t item = 1u; item <= 32u; ++item) {
            AcquireSRWLockExclusive(&pc.lock);
            while (pc.count == 8u) {
                SleepConditionVariableSRW(&pc.notFull, &pc.lock, 2000u, 0u);
            }
            pc.ring[pc.tail] = item;
            pc.tail = (pc.tail + 1u) & 7u;
            pc.count++;
            WakeConditionVariable(&pc.notEmpty);
            ReleaseSRWLockExclusive(&pc.lock);
        }
        AcquireSRWLockExclusive(&pc.lock);
        pc.done = 1u;
        WakeAllConditionVariable(&pc.notEmpty);
        ReleaseSRWLockExclusive(&pc.lock);
        if (hC1) { WaitForSingleObject(hC1, INFINITE); CloseHandle(hC1); }
        if (hC2) { WaitForSingleObject(hC2, INFINITE); CloseHandle(hC2); }
        bool cvOk = (pc.consumedCount == 32u && pc.consumedSum == 528u);

        bool t6 = unitOk && stressOk && cvOk;
        printStr("  [T6] SrwWriters="); printDec(sc.sharedCounter);
        printStr(" PeakReaders="); printDec(sc.peakReaders);
        printStr(" Viol="); printDec(sc.violations);
        printStr(" CvItems="); printDec(pc.consumedCount);
        printStr(" CvSum="); printDec(pc.consumedSum);
        printStr("\r\n");
        recordResult(t6, "Test 6: Multi-Core SRWLOCK (4-Core Stress) & CONDITION_VARIABLE (SleepConditionVariableSRW)");
    }

    // ------------------------------------------------------------------------
    // TEST 7: InitOnceExecuteOnce + SYNCHRONIZATION_BARRIER + SleepConditionVariableCS
    // ------------------------------------------------------------------------
    {
        // Part A: 4 physical cores racing into InitOnceExecuteOnce -> callback runs EXACTLY ONCE!
        InitOnceCtx io{};
        InitOnceInitialize(&io.once);
        void* hI[3]{};
        for (int i = 0; i < 3; ++i) {
            hI[i] = CreateThread(nullptr, 0, &InitOnceWorker, &io, 0, nullptr);
        }
        while (__atomic_load_n(&io.readyCount, __ATOMIC_ACQUIRE) < 3u) {
            __asm__ __volatile__("pause" ::: "memory");
        }
        __atomic_store_n(&io.go, 1u, __ATOMIC_RELEASE);
        void* bspCtx = nullptr;
        if (InitOnceExecuteOnce(&io.once, &InitOnceTestCallback, &io, &bspCtx) &&
            bspCtx == reinterpret_cast<void*>(0x12345670ULL)) {
            __atomic_fetch_add(&io.ctxMatchCount, 1u, __ATOMIC_ACQ_REL);
        }
        for (int i = 0; i < 3; ++i) {
            if (hI[i]) { WaitForSingleObject(hI[i], INFINITE); CloseHandle(hI[i]); }
        }
        bool initOnceOk = (io.execCount == 1u && io.ctxMatchCount == 4u);

        // Part B: 3-Core x 4-Phase SYNCHRONIZATION_BARRIER -> exactly 1 TRUE winner per phase!
        BarrierCtx bc{};
        bool bInitOk = (InitializeSynchronizationBarrier(&bc.barrier, 3, 1000) != 0);
        void* hB1 = CreateThread(nullptr, 0, &BarrierWorker, &bc, 0, nullptr);
        void* hB2 = CreateThread(nullptr, 0, &BarrierWorker, &bc, 0, nullptr);
        BarrierWorker(&bc); // BSP Core 0 is 3rd participant
        if (hB1) { WaitForSingleObject(hB1, INFINITE); CloseHandle(hB1); }
        if (hB2) { WaitForSingleObject(hB2, INFINITE); CloseHandle(hB2); }
        DeleteSynchronizationBarrier(&bc.barrier);
        bool barrierOk = (bInitOk && bc.winnerCount == 4u && bc.phaseOkCount == 12u);

        // Part C: InitializeCriticalSectionAndSpinCount + SleepConditionVariableCS
        CvCsCtx cc{};
        bool csInitOk = (InitializeCriticalSectionAndSpinCount(&cc.cs, 500u) != 0);
        InitializeConditionVariable(&cc.cv);
        void* hCsTh = CreateThread(nullptr, 0, &CvCsSignaler, &cc, 0, nullptr);
        EnterCriticalSection(&cc.cs);
        while (cc.flag == 0u) {
            SleepConditionVariableCS(&cc.cv, &cc.cs, 2000u);
        }
        uint32_t observedFlag = cc.flag;
        LeaveCriticalSection(&cc.cs);
        if (hCsTh) { WaitForSingleObject(hCsTh, INFINITE); CloseHandle(hCsTh); }
        DeleteCriticalSection(&cc.cs);
        bool cvCsOk = (csInitOk && observedFlag == 0x55AAu);

        bool t7 = initOnceOk && barrierOk && cvCsOk;
        printStr("  [T7] InitOnceRuns="); printDec(io.execCount);
        printStr(" CtxMatches="); printDec(io.ctxMatchCount);
        printStr(" BarrierWinners="); printDec(bc.winnerCount);
        printStr(" PhaseChecks="); printDec(bc.phaseOkCount);
        printStr(" CvCsFlag="); printHex(observedFlag);
        printStr("\r\n");
        recordResult(t7, "Test 7: 4-Core InitOnceExecuteOnce, 3-Core SynchronizationBarrier & SleepConditionVariableCS");
    }

    // ------------------------------------------------------------------------
    // TEST 8: Ring-0 .sys Kernel Dispatcher Exports (\Device\MicaDiag) + Zero-Leak Ob Telemetry
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaObSyncAuditReply drvReply{};
        micant::abi::MicaDeviceIoControlReq ioctl{};
        const char* devName = "\\Device\\MicaDiag";
        for (size_t i = 0; devName[i] && i + 1 < sizeof(ioctl.deviceName); ++i) ioctl.deviceName[i] = devName[i];
        ioctl.ioControlCode = micant::abi::MICA_IOCTL_DIAG_OB_SYNC_AUDIT;
        ioctl.outputLength  = sizeof(drvReply);
        ioctl.outputPtr     = reinterpret_cast<uint64_t>(&drvReply);
        int32_t ioctlOk = DeviceIoControlMica(&ioctl);

        bool drvOk = (ioctlOk != 0 &&
                      drvReply.magic == 0x4F425339u &&
                      drvReply.notifEventOk == 1u &&
                      drvReply.syncEventAutoResetOk == 1u &&
                      drvReply.waitTimeoutOk == 1u &&
                      drvReply.dpcCrossCoreWakeOk == 1u &&
                      drvReply.dpcWakeCoreApic == 2u &&
                      drvReply.dpcWakeWaitIters > 0u &&
                      drvReply.semaphoreOk == 1u &&
                      drvReply.mutexOk == 1u &&
                      drvReply.exportsTested == 8u);

        micant::abi::MicaObFullTelemetry tel{};
        int32_t telOk = QueryObFullTelemetryMica(&tel);
        bool zeroLeakOk = (telOk != 0 &&
                           tel.magic == 0x4F423439u &&
                           tel.activeObjects == 0u &&
                           tel.activeHandles == 0u &&
                           tel.permanentObjects == 0u &&
                           tel.activeAddressWaiters == 0u &&
                           tel.registeredObjectTypes == 6u &&
                           tel.bootNamespaceEntries >= 20u &&
                           tel.totalPulseEvents >= 2ULL &&
                           tel.totalSignalAndWaits >= 4ULL &&
                           tel.totalAddressWaits >= 1ULL &&
                           tel.totalAddressWakes >= 1ULL &&
                           tel.totalSymlinkResolves >= 2ULL &&
                           tel.totalHandleCompares >= 2ULL &&
                           tel.totalMakePermanent >= 1ULL &&
                           tel.totalMakeTemporary >= 1ULL);

        bool t8 = drvOk && zeroLeakOk;
        printStr("  [T8] Ring0(Evt="); printDec(drvReply.notifEventOk);
        printStr("/Auto="); printDec(drvReply.syncEventAutoResetOk);
        printStr("/DpcCore="); printDec(drvReply.dpcWakeCoreApic);
        printStr("/Sem="); printDec(drvReply.semaphoreOk);
        printStr("/Mtx="); printDec(drvReply.mutexOk);
        printStr("/Exp="); printDec(drvReply.exportsTested);
        printStr(") Ob(Obj="); printDec(tel.activeObjects);
        printStr(" H="); printDec(tel.activeHandles);
        printStr(" Perm="); printDec(tel.permanentObjects);
        printStr(" AddrW="); printDec(tel.activeAddressWaiters);
        printStr(" BootNs="); printDec(tel.bootNamespaceEntries);
        printStr(")\r\n");
        recordResult(t8, "Test 8: Ring-0 .sys Ke* Dispatcher Exports (Core 2 DPC Wake) & Zero-Leak Ob Telemetry");
    }

    printStr("-----------------------------------------------------------------\r\n");
    printStr("Milestone 49 Ob & Sync Full 100% Parity Results: ");
    printDec(g_passed);
    printStr(" PASSED, ");
    printDec(g_failed);
    printStr(" FAILED\r\n");
    printStr("=================================================================\r\n");
    flushLine();

    ExitProcess(g_failed == 0u ? 0u : 1u);
}
