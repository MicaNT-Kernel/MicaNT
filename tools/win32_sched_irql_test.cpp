/**
 * @file win32_sched_irql_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Multi-Thread, TLS, CRITICAL_SECTION,
 *        Affinity, Priority, Suspend/Resume, Hardware CR8 IRQL & KDPC Suite (M36).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Live Hardware x86_64 CR8 IRQL Transitions (PASSIVE->APC->DISPATCH->HIGH)
 *           + KDPC Deferral & Automatic KiRetireDpcList Retirement + 100Hz Clock DPCs.
 *   Test 2: CREATE_SUSPENDED, SetThreadPriority, SetThreadAffinityMask (pinned to
 *           Physical APIC Core 2), SuspendThread/ResumeThread refcounting & IPI 0x3E.
 *   Test 3: 4-Core Parallel Zero-Syscall Per-Thread TLS (PEB/TEB GS:) + Contended
 *           Win32 CRITICAL_SECTION (4 x 2,000 = 8,000 exact increments, 0 lost updates).
 *   Test 4: Cross-Core Intra-Process M35 Ob/Ke Sync Directly from Physical AP Cores
 *           (Per-TID Mutex exclusion, AP->BSP Event/Semaphore wakeups, & AP Thread
 *            Exit Abandoned Mutex WAIT_ABANDONED_0 = 0x80!).
 *   Test 5: Current-Thread Priority Control & Zero-Leak Ob/Scheduler Audit.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/sched.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t INFINITE_MS       = 0xFFFFFFFFu;
static constexpr uint32_t WAIT_OBJECT_0     = 0x00000000u;
static constexpr uint32_t WAIT_ABANDONED_0  = 0x00000080u;
static constexpr uint32_t WAIT_TIMEOUT_VAL  = 0x00000102u;

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOverlapped) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t GetCurrentThreadId() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void     ExitThread(uint32_t dwExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*    CreateThread(
    void* lpSec, size_t stackSize, uint32_t (*startAddr)(void*), void* param, uint32_t flags, uint32_t* outTid
) noexcept;
__declspec(dllimport) uint32_t SuspendThread(void* hThread) noexcept;
__declspec(dllimport) uint32_t ResumeThread(void* hThread) noexcept;
__declspec(dllimport) int32_t  SetThreadPriority(void* hThread, int32_t nPriority) noexcept;
__declspec(dllimport) int32_t  GetThreadPriority(void* hThread) noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) int32_t  GetExitCodeThread(void* hThread, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t  QueryThreadBasicInfoMica(void* hThread, void* outBasicInfo) noexcept;
__declspec(dllimport) int32_t  QuerySchedulerIrqlInfoMica(void* outInfo, uint32_t runSelfTest) noexcept;
__declspec(dllimport) uint32_t TlsAlloc() noexcept;
__declspec(dllimport) int32_t  TlsFree(uint32_t idx) noexcept;
__declspec(dllimport) int32_t  TlsSetValue(uint32_t idx, void* val) noexcept;
__declspec(dllimport) void*    TlsGetValue(uint32_t idx) noexcept;
__declspec(dllimport) void     InitializeCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) void     DeleteCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) int32_t  TryEnterCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) void     EnterCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) void     LeaveCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void*    CreateEventW(void* lpAttrs, int32_t bManualReset, int32_t bInitialState, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t  SetEvent(void* hEvent) noexcept;
__declspec(dllimport) void*    CreateMutexW(void* lpAttrs, int32_t bInitialOwner, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t  ReleaseMutex(void* hMutex) noexcept;
__declspec(dllimport) void*    CreateSemaphoreW(void* lpAttrs, int32_t lInitialCount, int32_t lMaximumCount, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t  ReleaseSemaphore(void* hSemaphore, int32_t lReleaseCount, int32_t* lpPreviousCount) noexcept;
__declspec(dllimport) int32_t  QueryObTelemetryMica(void* outTelemetry) noexcept;

} // extern "C"

namespace {

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static void AppendStr(char* dst, size_t cap, const char* s) noexcept {
    if (!dst || !s || cap == 0) return;
    size_t len = StrLen(dst);
    for (size_t i = 0; s[i] && len + 1 < cap; ++i) dst[len++] = s[i];
    dst[len] = '\0';
}

static void AppendDec(char* dst, size_t cap, uint64_t v) noexcept {
    char tmp[24]{};
    int t = 0;
    if (v == 0) tmp[t++] = '0';
    else while (v > 0) { tmp[t++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    char buf[24]{};
    int p = 0;
    while (t > 0) buf[p++] = tmp[--t];
    buf[p] = '\0';
    AppendStr(dst, cap, buf);
}

static void PrintLine(const char* s) noexcept {
    if (!s) return;
    uint32_t written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, static_cast<uint32_t>(StrLen(s)), &written, nullptr);
}

// ============================================================================
// Test 2 Worker: Suspended -> Affinity-Pinned to Core 2 -> Resumed via IPI
// ============================================================================

struct AffinityWorkerCtx {
    volatile uint32_t ran{0};
    volatile uint32_t observedCore{0xFFFFFFFFu};
    volatile uint32_t observedTid{0};
};

static uint32_t AffinityWorkerEntry(void* raw) noexcept {
    auto* ctx = static_cast<AffinityWorkerCtx*>(raw);
    uint32_t core = GetCurrentProcessorNumber();
    uint32_t tid  = GetCurrentThreadId();
    ctx->observedCore = core;
    ctx->observedTid  = tid;
    __atomic_store_n(&ctx->ran, 1u, __ATOMIC_RELEASE);
    return 0x36020000u | (core & 0xFFu);
}

// ============================================================================
// Test 3 Workers: 4-Core Parallel TLS + Contended CRITICAL_SECTION Race
// ============================================================================

struct TlsCsRaceCtx {
    uint32_t tlsSlotA{0};
    uint32_t tlsSlotB{0};
    alignas(64) micant::abi::MicaCriticalSection cs{};
    alignas(64) volatile uint32_t barrierCount{0};
    alignas(64) volatile uint64_t protectedCounter{0};
    alignas(64) volatile uint32_t workerPassMask{0};
    alignas(64) volatile uint32_t workerCores[4]{};
};

static constexpr uint32_t CS_ITERS_PER_CORE = 2000u;

static void RunTlsCsSlice(TlsCsRaceCtx* ctx, uint32_t slotIdx) noexcept {
    uint32_t core = GetCurrentProcessorNumber();
    uint32_t tid  = GetCurrentThreadId();
    ctx->workerCores[slotIdx] = core;

    uint64_t sigA = (static_cast<uint64_t>(core + 1u) << 32) | static_cast<uint64_t>(tid);
    uint64_t sigB = static_cast<uint64_t>(slotIdx + 1u) * 0x111122223333ULL ^ static_cast<uint64_t>(tid);
    if (!TlsSetValue(ctx->tlsSlotA, reinterpret_cast<void*>(sigA))) return;
    if (!TlsSetValue(ctx->tlsSlotB, reinterpret_cast<void*>(sigB))) return;

    // 4-core barrier so all 4 physical cores contend simultaneously!
    __atomic_fetch_add(&ctx->barrierCount, 1u, __ATOMIC_ACQ_REL);
    for (uint32_t spin = 0; spin < 40000000u; ++spin) {
        if (__atomic_load_n(&ctx->barrierCount, __ATOMIC_ACQUIRE) >= 4u) break;
#if defined(__x86_64__)
        __asm__ __volatile__("pause" ::: "memory");
#endif
    }

    for (uint32_t i = 0; i < CS_ITERS_PER_CORE; ++i) {
        EnterCriticalSection(&ctx->cs);
        // Non-atomic read-modify-write strictly protected by CRITICAL_SECTION!
        uint64_t cur = ctx->protectedCounter;
        ctx->protectedCounter = cur + 1ULL;
        LeaveCriticalSection(&ctx->cs);
    }

    // Verify per-thread GS: TLS remained 100% uncorrupted across all 4 racing cores!
    uint64_t readA = reinterpret_cast<uint64_t>(TlsGetValue(ctx->tlsSlotA));
    uint64_t readB = reinterpret_cast<uint64_t>(TlsGetValue(ctx->tlsSlotB));
    if (readA == sigA && readB == sigB) {
        __atomic_fetch_or(&ctx->workerPassMask, (1u << slotIdx), __ATOMIC_ACQ_REL);
    }
}

struct TlsWorkerArg {
    TlsCsRaceCtx* ctx;
    uint32_t      idx;
};

static uint32_t TlsCsWorkerEntry(void* raw) noexcept {
    auto* a = static_cast<TlsWorkerArg*>(raw);
    RunTlsCsSlice(a->ctx, a->idx);
    return 0x36030000u | a->idx;
}

// ============================================================================
// Test 4 Workers: Cross-Core Intra-Process M35 Mutex/Event/Semaphore + Abandon
// ============================================================================

struct ApSyncCtx {
    void*    hMutex{nullptr};
    void*    hSem{nullptr};
    void*    hAbandonMutex{nullptr};
    void*    hAbandonHeld{nullptr};
    void*    hAbandonGo{nullptr};
    alignas(64) volatile uint64_t mutexProtectedSum{0};
};

static uint32_t ApMutexSemWorker(void* raw) noexcept {
    auto* c = static_cast<ApSyncCtx*>(raw);
    for (uint32_t i = 0; i < 64u; ++i) {
        if (WaitForSingleObject(c->hMutex, 5000u) != WAIT_OBJECT_0) return 41u;
        uint64_t v = c->mutexProtectedSum;
        c->mutexProtectedSum = v + 1ULL;
        if (!ReleaseMutex(c->hMutex)) return 42u;
    }
    int32_t prev = 0;
    if (!ReleaseSemaphore(c->hSem, 1, &prev)) return 43u;
    return 0x36040001u;
}

static uint32_t ApAbandonWorker(void* raw) noexcept {
    auto* c = static_cast<ApSyncCtx*>(raw);
    // Acquire intra-process mutex on AP Core
    if (WaitForSingleObject(c->hAbandonMutex, 5000u) != WAIT_OBJECT_0) return 51u;
    // Notify BSP main thread we hold it, wait for green light, then exit WITHOUT ReleaseMutex!
    if (!SetEvent(c->hAbandonHeld)) return 52u;
    if (WaitForSingleObject(c->hAbandonGo, 5000u) != WAIT_OBJECT_0) return 53u;
    ExitThread(0xAB36u);
    return 0xAB36u;
}

// ============================================================================
// Parent Test Drivers (Tests 1-5)
// ============================================================================

static bool RunTest1HardwareIrqlAndDpc() noexcept {
    micant::abi::MicaSchedulerIrqlInfo info{};
    if (!QuerySchedulerIrqlInfoMica(&info, 1u)) {
        PrintLine("[Test 1] FAIL: QuerySchedulerIrqlInfoMica\r\n");
        return false;
    }
    if (info.hwCr8Verified != 1u || info.dpcSelfTestPassed != 1u ||
        info.currentIrql != 0u || info.onlineCores < 4u ||
        info.totalIrqlRaises == 0 || info.totalIrqlLowers == 0 ||
        info.totalDpcsRetired == 0) {
        PrintLine("[Test 1] FAIL: Hardware CR8 IRQL / KDPC verification failed!\r\n");
        return false;
    }
    char line[192]{};
    AppendStr(line, sizeof(line), "[Test 1] HW CR8 IRQL (0->1->2->15->0) + KDPC Defer/Retire PASS! (Cores=");
    AppendDec(line, sizeof(line), info.onlineCores);
    AppendStr(line, sizeof(line), " DPCs=");
    AppendDec(line, sizeof(line), info.totalDpcsRetired);
    AppendStr(line, sizeof(line), " ClkDPC=");
    AppendDec(line, sizeof(line), info.totalClockDpcs);
    AppendStr(line, sizeof(line), ")\r\n");
    PrintLine(line);
    return true;
}

static bool RunTest2SuspendedAffinityAndPriority() noexcept {
    AffinityWorkerCtx wctx{};
    uint32_t tid = 0;
    void* hT = CreateThread(nullptr, 0, &AffinityWorkerEntry, &wctx, micant::abi::MICA_CREATE_SUSPENDED, &tid);
    if (!hT || tid == 0) {
        PrintLine("[Test 2] FAIL: CreateThread(CREATE_SUSPENDED)\r\n");
        return false;
    }

    // Confirm thread is suspended and has NOT executed yet
    micant::abi::MicaThreadBasicInfo bi{};
    if (!QueryThreadBasicInfoMica(hT, &bi) || bi.suspendCount != 1u || bi.state != 4u || wctx.ran != 0u) {
        PrintLine("[Test 2] FAIL: Thread did not start suspended!\r\n");
        return false;
    }

    // Set priority (+2 = HIGHEST -> NT 10) & pin affinity strictly to Physical Core 2 (bit 2 = 0x4)
    if (!SetThreadPriority(hT, micant::abi::MICA_THREAD_PRIORITY_HIGHEST) ||
        GetThreadPriority(hT) != micant::abi::MICA_THREAD_PRIORITY_HIGHEST) {
        PrintLine("[Test 2] FAIL: Set/GetThreadPriority\r\n");
        return false;
    }
    uint64_t prevMask = SetThreadAffinityMask(hT, 1ULL << 2);
    if (prevMask == 0) {
        PrintLine("[Test 2] FAIL: SetThreadAffinityMask\r\n");
        return false;
    }

    // Nested SuspendThread (1->2), first ResumeThread (2->1 still suspended), second ResumeThread (1->0 fires IPI!)
    if (SuspendThread(hT) != 1u) { PrintLine("[Test 2] FAIL: SuspendThread 1->2\r\n"); return false; }
    if (ResumeThread(hT) != 2u || wctx.ran != 0u) { PrintLine("[Test 2] FAIL: ResumeThread 2->1 ran early!\r\n"); return false; }
    if (ResumeThread(hT) != 1u) { PrintLine("[Test 2] FAIL: ResumeThread 1->0\r\n"); return false; }

    if (WaitForSingleObject(hT, INFINITE_MS) != WAIT_OBJECT_0) {
        PrintLine("[Test 2] FAIL: WaitForSingleObject(hT)\r\n");
        return false;
    }
    uint32_t exitCode = 0;
    if (!GetExitCodeThread(hT, &exitCode) || exitCode != 0x36020002u || wctx.observedCore != 2u || wctx.observedTid != tid) {
        PrintLine("[Test 2] FAIL: Affinity/ExitCode mismatch!\r\n");
        return false;
    }
    CloseHandle(hT);

    char line[192]{};
    AppendStr(line, sizeof(line), "[Test 2] CREATE_SUSPENDED + Priority(+2) + Affinity(APIC=");
    AppendDec(line, sizeof(line), wctx.observedCore);
    AppendStr(line, sizeof(line), ") + Suspend/Resume PASS!\r\n");
    PrintLine(line);
    return true;
}

static bool RunTest3FourCoreTlsAndCriticalSection() noexcept {
    alignas(64) static TlsCsRaceCtx raceCtx{};
    raceCtx.barrierCount = 0;
    raceCtx.protectedCounter = 0;
    raceCtx.workerPassMask = 0;

    raceCtx.tlsSlotA = TlsAlloc();
    raceCtx.tlsSlotB = TlsAlloc();
    if (raceCtx.tlsSlotA == micant::abi::MICA_TLS_OUT_OF_INDEXES ||
        raceCtx.tlsSlotB == micant::abi::MICA_TLS_OUT_OF_INDEXES ||
        raceCtx.tlsSlotA == raceCtx.tlsSlotB) {
        PrintLine("[Test 3] FAIL: TlsAlloc\r\n");
        return false;
    }

    InitializeCriticalSection(&raceCtx.cs);
    // Verify zero-syscall recursive EnterCriticalSection + TryEnterCriticalSection on BSP
    EnterCriticalSection(&raceCtx.cs);
    if (!TryEnterCriticalSection(&raceCtx.cs) || raceCtx.cs.recursionCount != 2u) {
        PrintLine("[Test 3] FAIL: Recursive CRITICAL_SECTION\r\n");
        return false;
    }
    LeaveCriticalSection(&raceCtx.cs);
    LeaveCriticalSection(&raceCtx.cs);

    TlsWorkerArg args[3] = {{&raceCtx, 1u}, {&raceCtx, 2u}, {&raceCtx, 3u}};
    void* handles[3]{};
    for (int i = 0; i < 3; ++i) {
        handles[i] = CreateThread(nullptr, 0, &TlsCsWorkerEntry, &args[i], 0, nullptr);
        if (!handles[i]) {
            PrintLine("[Test 3] FAIL: CreateThread worker\r\n");
            return false;
        }
    }

    // BSP participates concurrently on Physical Core 0!
    RunTlsCsSlice(&raceCtx, 0u);

    for (int i = 0; i < 3; ++i) {
        WaitForSingleObject(handles[i], INFINITE_MS);
        CloseHandle(handles[i]);
    }

    uint32_t contended = raceCtx.cs.contendedWaits;
    DeleteCriticalSection(&raceCtx.cs);
    TlsFree(raceCtx.tlsSlotA);
    TlsFree(raceCtx.tlsSlotB);
    // Confirm TlsAlloc reclaims freed slot index 0!
    uint32_t reused = TlsAlloc();
    if (reused != 0u) { PrintLine("[Test 3] FAIL: TlsFree bitmap reclaim\r\n"); return false; }
    TlsFree(reused);

    uint64_t expected = 4ULL * CS_ITERS_PER_CORE;
    if (raceCtx.protectedCounter != expected || raceCtx.workerPassMask != 0x0Fu) {
        PrintLine("[Test 3] FAIL: TLS or CRITICAL_SECTION race mismatch!\r\n");
        return false;
    }

    char line[192]{};
    AppendStr(line, sizeof(line), "[Test 3] 4-Core GS: TLS (4/4) + CRITICAL_SECTION (");
    AppendDec(line, sizeof(line), raceCtx.protectedCounter);
    AppendStr(line, sizeof(line), "/");
    AppendDec(line, sizeof(line), expected);
    AppendStr(line, sizeof(line), " Contend=");
    AppendDec(line, sizeof(line), contended);
    AppendStr(line, sizeof(line), ") PASS!\r\n");
    PrintLine(line);
    return true;
}

static bool RunTest4CrossCoreObSyncAndThreadAbandon() noexcept {
    alignas(64) static ApSyncCtx sctx{};
    sctx.mutexProtectedSum = 0;
    sctx.hMutex        = CreateMutexW(nullptr, 0, nullptr);
    sctx.hSem          = CreateSemaphoreW(nullptr, 0, 4, nullptr);
    sctx.hAbandonMutex = CreateMutexW(nullptr, 0, nullptr);
    sctx.hAbandonHeld  = CreateEventW(nullptr, 1, 0, nullptr);
    sctx.hAbandonGo    = CreateEventW(nullptr, 1, 0, nullptr);
    if (!sctx.hMutex || !sctx.hSem || !sctx.hAbandonMutex || !sctx.hAbandonHeld || !sctx.hAbandonGo) {
        PrintLine("[Test 4] FAIL: Create sync objects\r\n");
        return false;
    }

    // Spawn 2 AP workers racing on the SAME intra-process Mutex + signaling Semaphore,
    // plus 1 AP worker that acquires hAbandonMutex and exits without releasing it!
    void* hW1 = CreateThread(nullptr, 0, &ApMutexSemWorker, &sctx, 0, nullptr);
    void* hW2 = CreateThread(nullptr, 0, &ApMutexSemWorker, &sctx, 0, nullptr);
    void* hW3 = CreateThread(nullptr, 0, &ApAbandonWorker,  &sctx, 0, nullptr);
    if (!hW1 || !hW2 || !hW3) {
        PrintLine("[Test 4] FAIL: CreateThread sync workers\r\n");
        return false;
    }

    // BSP waits for AP Worker 3 to acquire hAbandonMutex!
    if (WaitForSingleObject(sctx.hAbandonHeld, 5000u) != WAIT_OBJECT_0) {
        PrintLine("[Test 4] FAIL: AP worker did not signal hAbandonHeld\r\n");
        return false;
    }
    // Verify true per-TID intra-process exclusion: BSP CANNOT acquire or release AP thread's Mutex!
    if (WaitForSingleObject(sctx.hAbandonMutex, 0u) != WAIT_TIMEOUT_VAL ||
        ReleaseMutex(sctx.hAbandonMutex) != 0 || GetLastError() != 288u) {
        PrintLine("[Test 4] FAIL: Intra-process TID Mutex exclusion violated!\r\n");
        return false;
    }

    // Signal AP Worker 3 to ExitThread(0xAB36) while holding hAbandonMutex -> BSP MUST get WAIT_ABANDONED_0 (0x80)!
    SetEvent(sctx.hAbandonGo);
    uint32_t abSt = WaitForSingleObject(sctx.hAbandonMutex, 5000u);
    if (abSt != WAIT_ABANDONED_0) {
        PrintLine("[Test 4] FAIL: Expected WAIT_ABANDONED_0 (0x80) from AP thread exit!\r\n");
        return false;
    }
    if (!ReleaseMutex(sctx.hAbandonMutex)) {
        PrintLine("[Test 4] FAIL: ReleaseMutex after AP thread abandonment\r\n");
        return false;
    }

    // BSP also acquires 2 semaphore permits posted by AP Workers 1 & 2!
    if (WaitForSingleObject(sctx.hSem, 5000u) != WAIT_OBJECT_0 ||
        WaitForSingleObject(sctx.hSem, 5000u) != WAIT_OBJECT_0) {
        PrintLine("[Test 4] FAIL: Semaphore wakeups from AP cores\r\n");
        return false;
    }

    WaitForSingleObject(hW1, INFINITE_MS);
    WaitForSingleObject(hW2, INFINITE_MS);
    WaitForSingleObject(hW3, INFINITE_MS);
    uint32_t ec3 = 0;
    GetExitCodeThread(hW3, &ec3);
    CloseHandle(hW1);
    CloseHandle(hW2);
    CloseHandle(hW3);
    CloseHandle(sctx.hMutex);
    CloseHandle(sctx.hSem);
    CloseHandle(sctx.hAbandonMutex);
    CloseHandle(sctx.hAbandonHeld);
    CloseHandle(sctx.hAbandonGo);

    if (sctx.mutexProtectedSum != 128ULL || ec3 != 0xAB36u) {
        PrintLine("[Test 4] FAIL: AP Mutex sum or abandon exit code mismatch!\r\n");
        return false;
    }

    PrintLine("[Test 4] AP-Core Ob/Ke Sync (Per-TID Mutex 128/128 + Sem + AP WAIT_ABANDONED_0) PASS!\r\n");
    return true;
}

static bool RunTest5PriorityAndZeroLeakAudit() noexcept {
    if (!SetThreadPriority(GetCurrentThread(), micant::abi::MICA_THREAD_PRIORITY_ABOVE_NORMAL) ||
        GetThreadPriority(GetCurrentThread()) != micant::abi::MICA_THREAD_PRIORITY_ABOVE_NORMAL) {
        PrintLine("[Test 5] FAIL: CurrentThread Priority\r\n");
        return false;
    }
    SetThreadPriority(GetCurrentThread(), micant::abi::MICA_THREAD_PRIORITY_NORMAL);

    micant::abi::MicaObTelemetry obt{};
    micant::abi::MicaSchedulerIrqlInfo si{};
    if (!QueryObTelemetryMica(&obt) || !QuerySchedulerIrqlInfoMica(&si, 0u)) {
        PrintLine("[Test 5] FAIL: Telemetry query\r\n");
        return false;
    }
    if (obt.activeObjects != 0u || obt.activeHandles != 0u ||
        obt.totalCreated != obt.totalDestroyed ||
        si.totalThreadsSuspended < 2ULL || si.totalThreadsResumed < 2ULL) {
        PrintLine("[Test 5] FAIL: Zero-leak Ob/Thread audit failed!\r\n");
        return false;
    }

    char line[192]{};
    AppendStr(line, sizeof(line), "[Test 5] Priority + Zero-Leak Audit PASS! (Ob=");
    AppendDec(line, sizeof(line), obt.totalDestroyed);
    AppendStr(line, sizeof(line), "/");
    AppendDec(line, sizeof(line), obt.totalCreated);
    AppendStr(line, sizeof(line), " Thr=");
    AppendDec(line, sizeof(line), si.totalThreadsCreated);
    AppendStr(line, sizeof(line), " Susp=");
    AppendDec(line, sizeof(line), si.totalThreadsSuspended);
    AppendStr(line, sizeof(line), " Res=");
    AppendDec(line, sizeof(line), si.totalThreadsResumed);
    AppendStr(line, sizeof(line), ")\r\n");
    PrintLine(line);
    return true;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    PrintLine("=== MicaNT Milestone 36: Multi-Thread KTHREAD/TLS/CS/Affinity + HW CR8 IRQL/DPC Suite ===\r\n");
    bool ok1 = RunTest1HardwareIrqlAndDpc();
    bool ok2 = ok1 && RunTest2SuspendedAffinityAndPriority();
    bool ok3 = ok2 && RunTest3FourCoreTlsAndCriticalSection();
    bool ok4 = ok3 && RunTest4CrossCoreObSyncAndThreadAbandon();
    bool ok5 = ok4 && RunTest5PriorityAndZeroLeakAudit();

    if (ok1 && ok2 && ok3 && ok4 && ok5) {
        PrintLine("[win32_sched_irql_test] ALL MILESTONE 36 SCHEDULER/TLS/IRQL/DPC TESTS PASSED!\r\n");
        ExitProcess(0);
    }
    PrintLine("[win32_sched_irql_test] FAILED!\r\n");
    ExitProcess(1);
}
