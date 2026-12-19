/**
 * @file kernel32_32.cpp
 * @brief Sovereign Clean-Room 32-Bit x86 WoW64 Win32 Base API DLL
 *        (C:\Windows\SysWOW64\kernel32.dll, Milestone 65).
 *
 * Compiled as genuine 32-bit x86 PE32 (i686-w64-mingw32-clang++) with -Wl,--kill-at
 * so every __stdcall Win32 export matches Microsoft Windows' undecorated KERNEL32.dll
 * export names while preserving exact x86 stdcall callee-cleanup stack semantics.
 *
 * ZERO direct syscalls: 100% routed through SysWOW64/ntdll.dll::Wow64Invoke64
 * (Heaven's Gate CS=0x23 -> CS=0x33 -> wow64cpu.dll -> 64-bit ntdll.dll) or in-process
 * TEB32/PEB32/KUSER_SHARED_DATA reads!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wow64.hpp"

extern "C" {

void* __cdecl memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

void* __cdecl memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

__declspec(dllimport) uint64_t __cdecl Wow64Invoke64(micant::abi::MicaWow64CallFrame* frame) noexcept;
__declspec(dllimport) uint32_t __cdecl RtlGetLastError32() noexcept;
__declspec(dllimport) void     __cdecl RtlSetLastError32(uint32_t err) noexcept;

// ============================================================================
// Internal TEB32 / PEB32 / String Helpers
// ============================================================================
static inline uint32_t k32ReadFs32(uint32_t off) noexcept {
    uint32_t v = 0u;
#if defined(__i386__)
    __asm__ __volatile__("movl %%fs:(%1), %0" : "=r"(v) : "r"(off) : "memory");
#else
    (void)off;
#endif
    return v;
}

static inline uint32_t k32GetTeb32() noexcept { return k32ReadFs32(micant::abi::TEB32_SELF_OFF); }
static inline uint32_t k32GetPeb32() noexcept { return k32ReadFs32(micant::abi::TEB32_PEB_OFF); }

static inline void k32MemCopy(void* dst, const void* src, uint32_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (uint32_t i = 0u; i < n; ++i) d[i] = s[i];
}

static inline void k32MemZero(void* dst, uint32_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    for (uint32_t i = 0u; i < n; ++i) d[i] = 0u;
}

static inline char k32ToLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

static inline bool k32StrEqI(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (k32ToLower(*a) != k32ToLower(*b)) return false;
        ++a; ++b;
    }
    return *a == '\0' && *b == '\0';
}

static inline bool k32StrEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != *b) return false;
        ++a; ++b;
    }
    return *a == '\0' && *b == '\0';
}

static inline uint32_t k32StrLen(const char* s) noexcept {
    uint32_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}

static inline uint32_t k32WcsLen(const uint16_t* s) noexcept {
    uint32_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}

static inline uint64_t k32Call64(micant::abi::MicaWow64CallFrame& f) noexcept {
    uint64_t r = Wow64Invoke64(&f);
    RtlSetLastError32(f.lastError);
    return r;
}

// ============================================================================
// 1. Virtual Memory (Backed by Private <4 GiB KPTI uPml4[0] via Heaven's Gate)
// ============================================================================
__declspec(dllexport) void* __attribute__((stdcall)) VirtualAlloc(
    void* lpAddress, uint32_t dwSize, uint32_t flAllocationType, uint32_t flProtect
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_VIRTUAL_ALLOC;
    f.arg0 = reinterpret_cast<uintptr_t>(lpAddress);
    f.arg1 = dwSize ? dwSize : 4096u;
    f.arg2 = flAllocationType;
    f.arg3 = flProtect;
    uint32_t va = static_cast<uint32_t>(k32Call64(f));
    return reinterpret_cast<void*>(static_cast<uintptr_t>(va));
}

__declspec(dllexport) int32_t __attribute__((stdcall)) VirtualFree(
    void* lpAddress, uint32_t dwSize, uint32_t dwFreeType
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_VIRTUAL_FREE;
    f.arg0 = reinterpret_cast<uintptr_t>(lpAddress);
    f.arg1 = dwSize;
    f.arg2 = dwFreeType;
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) VirtualProtect(
    void* lpAddress, uint32_t dwSize, uint32_t flNewProtect, uint32_t* lpflOldProtect
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_VIRTUAL_PROTECT;
    f.arg0 = reinterpret_cast<uintptr_t>(lpAddress);
    f.arg1 = dwSize;
    f.arg2 = flNewProtect;
    f.arg3 = reinterpret_cast<uintptr_t>(lpflOldProtect);
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) VirtualQuery(
    const void* lpAddress, micant::abi::MicaMemoryBasicInfo32* lpBuffer, uint32_t dwLength
) noexcept {
    if (!lpBuffer || dwLength < sizeof(micant::abi::MicaMemoryBasicInfo32)) return 0u;
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_VIRTUAL_QUERY;
    f.arg0 = reinterpret_cast<uintptr_t>(lpAddress);
    f.arg1 = reinterpret_cast<uintptr_t>(lpBuffer);
    return static_cast<uint32_t>(k32Call64(f));
}

// ============================================================================
// 2. Coalescing 32-Bit Process Heap (Multi-Segment Over <4 GiB VirtualAlloc)
// ============================================================================
struct HeapBlock32 {
    uint32_t     magic;   // 0x48333242 ('H32B')
    uint32_t     size;    // Payload size in bytes (16-byte aligned)
    uint32_t     isFree;
    uint32_t     pad;
    HeapBlock32* prev;
    HeapBlock32* next;
};

struct HeapSegment32 {
    uint32_t       baseVa;
    uint32_t       totalBytes;
    HeapBlock32*   firstBlock;
    HeapSegment32* nextSeg;
};

static constexpr uint32_t HEAP32_MAGIC = 0x48333242u;
static HeapSegment32* g_heap32Head = nullptr;
static volatile uint32_t g_heap32Lock = 0u;

static inline void heap32LockAcquire() noexcept {
    while (__atomic_exchange_n(&g_heap32Lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ __volatile__("pause");
    }
}

static inline void heap32LockRelease() noexcept {
    __atomic_store_n(&g_heap32Lock, 0u, __ATOMIC_RELEASE);
}

static HeapSegment32* heap32Grow(uint32_t minPayload) noexcept {
    uint32_t need = minPayload + sizeof(HeapSegment32) + sizeof(HeapBlock32) + 64u;
    uint32_t segSize = 256u * 1024u; // 256 KiB default segment
    if (need > segSize) segSize = (need + 0xFFFFu) & ~0xFFFFu;
    void* mem = VirtualAlloc(nullptr, segSize, 0x3000u, 0x04u);
    if (!mem) return nullptr;

    auto* seg = static_cast<HeapSegment32*>(mem);
    seg->baseVa     = reinterpret_cast<uint32_t>(mem);
    seg->totalBytes = segSize;
    seg->nextSeg    = g_heap32Head;

    uint32_t blkVa = (seg->baseVa + static_cast<uint32_t>(sizeof(HeapSegment32)) + 15u) & ~15u;
    auto* blk = reinterpret_cast<HeapBlock32*>(static_cast<uintptr_t>(blkVa));
    blk->magic  = HEAP32_MAGIC;
    blk->size   = (seg->baseVa + segSize) - blkVa - static_cast<uint32_t>(sizeof(HeapBlock32));
    blk->isFree = 1u;
    blk->pad    = 0u;
    blk->prev   = nullptr;
    blk->next   = nullptr;

    seg->firstBlock = blk;
    g_heap32Head    = seg;
    return seg;
}

__declspec(dllexport) void* __attribute__((stdcall)) GetProcessHeap() noexcept {
    return reinterpret_cast<void*>(0x00320001u);
}

__declspec(dllexport) void* __attribute__((stdcall)) HeapAlloc(
    void* /*hHeap*/, uint32_t dwFlags, uint32_t dwBytes
) noexcept {
    uint32_t req = (dwBytes == 0u) ? 16u : ((dwBytes + 15u) & ~15u);
    heap32LockAcquire();
    HeapBlock32* chosen = nullptr;

    for (HeapSegment32* seg = g_heap32Head; seg && !chosen; seg = seg->nextSeg) {
        for (HeapBlock32* b = seg->firstBlock; b; b = b->next) {
            if (b->magic == HEAP32_MAGIC && b->isFree && b->size >= req) {
                chosen = b;
                break;
            }
        }
    }
    if (!chosen) {
        HeapSegment32* seg = heap32Grow(req);
        if (seg) chosen = seg->firstBlock;
    }
    if (!chosen) {
        heap32LockRelease();
        RtlSetLastError32(8u);
        return nullptr;
    }

    // Split if sufficient remainder
    if (chosen->size >= req + sizeof(HeapBlock32) + 32u) {
        uint32_t splitVa = reinterpret_cast<uint32_t>(chosen) + static_cast<uint32_t>(sizeof(HeapBlock32)) + req;
        auto* nb = reinterpret_cast<HeapBlock32*>(static_cast<uintptr_t>(splitVa));
        nb->magic  = HEAP32_MAGIC;
        nb->size   = chosen->size - req - static_cast<uint32_t>(sizeof(HeapBlock32));
        nb->isFree = 1u;
        nb->pad    = 0u;
        nb->prev   = chosen;
        nb->next   = chosen->next;
        if (chosen->next) chosen->next->prev = nb;
        chosen->next = nb;
        chosen->size = req;
    }
    chosen->isFree = 0u;
    void* ptr = reinterpret_cast<uint8_t*>(chosen) + sizeof(HeapBlock32);
    heap32LockRelease();

    if ((dwFlags & 0x00000008u) != 0u) { // HEAP_ZERO_MEMORY
        k32MemZero(ptr, req);
    }
    return ptr;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) HeapFree(
    void* /*hHeap*/, uint32_t /*dwFlags*/, void* lpMem
) noexcept {
    if (!lpMem) return 1;
    heap32LockAcquire();
    auto* b = reinterpret_cast<HeapBlock32*>(static_cast<uint8_t*>(lpMem) - sizeof(HeapBlock32));
    if (b->magic != HEAP32_MAGIC) {
        heap32LockRelease();
        return 0;
    }
    b->isFree = 1u;
    // Coalesce forward
    if (b->next && b->next->magic == HEAP32_MAGIC && b->next->isFree) {
        HeapBlock32* nxt = b->next;
        b->size += static_cast<uint32_t>(sizeof(HeapBlock32)) + nxt->size;
        b->next = nxt->next;
        if (nxt->next) nxt->next->prev = b;
    }
    // Coalesce backward
    if (b->prev && b->prev->magic == HEAP32_MAGIC && b->prev->isFree) {
        HeapBlock32* prv = b->prev;
        prv->size += static_cast<uint32_t>(sizeof(HeapBlock32)) + b->size;
        prv->next = b->next;
        if (b->next) b->next->prev = prv;
    }
    heap32LockRelease();
    return 1;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) HeapSize(
    void* /*hHeap*/, uint32_t /*dwFlags*/, const void* lpMem
) noexcept {
    if (!lpMem) return 0xFFFFFFFFu;
    const auto* b = reinterpret_cast<const HeapBlock32*>(static_cast<const uint8_t*>(lpMem) - sizeof(HeapBlock32));
    return (b->magic == HEAP32_MAGIC) ? b->size : 0xFFFFFFFFu;
}

__declspec(dllexport) void* __attribute__((stdcall)) HeapReAlloc(
    void* hHeap, uint32_t dwFlags, void* lpMem, uint32_t dwBytes
) noexcept {
    if (!lpMem) return HeapAlloc(hHeap, dwFlags, dwBytes);
    uint32_t oldSz = HeapSize(hHeap, 0u, lpMem);
    if (oldSz == 0xFFFFFFFFu) return nullptr;
    if (dwBytes <= oldSz) return lpMem;
    void* np = HeapAlloc(hHeap, dwFlags, dwBytes);
    if (!np) return nullptr;
    k32MemCopy(np, lpMem, oldSz);
    HeapFree(hHeap, 0u, lpMem);
    return np;
}

__declspec(dllexport) void* __attribute__((stdcall)) LocalAlloc(uint32_t uFlags, uint32_t uBytes) noexcept {
    return HeapAlloc(GetProcessHeap(), (uFlags & 0x0040u) ? 0x00000008u : 0u, uBytes);
}

__declspec(dllexport) void* __attribute__((stdcall)) LocalFree(void* hMem) noexcept {
    return HeapFree(GetProcessHeap(), 0u, hMem) ? nullptr : hMem;
}

// ============================================================================
// 3. Process / Thread / Error / Sync / Locks / TLS / FLS
// ============================================================================
__declspec(dllexport) void __attribute__((stdcall)) ExitProcess(uint32_t uExitCode) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_TERMINATE_PROCESS;
    f.arg0 = uExitCode;
    (void)Wow64Invoke64(&f);
    for (;;) {}
}

__declspec(dllexport) int32_t __attribute__((stdcall)) TerminateProcess(void* /*hProc*/, uint32_t uExitCode) noexcept {
    ExitProcess(uExitCode);
    return 1;
}

__declspec(dllexport) void* __attribute__((stdcall)) GetCurrentProcess() noexcept {
    return reinterpret_cast<void*>(0xFFFFFFFFu);
}

__declspec(dllexport) void* __attribute__((stdcall)) GetCurrentThread() noexcept {
    return reinterpret_cast<void*>(0xFFFFFFFEu);
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetCurrentProcessId() noexcept {
    return k32ReadFs32(micant::abi::TEB32_PID_OFF);
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetCurrentThreadId() noexcept {
    return k32ReadFs32(micant::abi::TEB32_TID_OFF);
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetThreadId(void* /*hThread*/) noexcept {
    return k32ReadFs32(micant::abi::TEB32_TID_OFF);
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetLastError() noexcept {
    return RtlGetLastError32();
}

__declspec(dllexport) void __attribute__((stdcall)) SetLastError(uint32_t dwErrCode) noexcept {
    RtlSetLastError32(dwErrCode);
}

__declspec(dllexport) void __attribute__((stdcall)) Sleep(uint32_t dwMilliseconds) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_SLEEP_EX;
    f.arg0 = dwMilliseconds;
    f.arg1 = 0u;
    (void)k32Call64(f);
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) SleepEx(uint32_t dwMilliseconds, int32_t bAlertable) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_SLEEP_EX;
    f.arg0 = dwMilliseconds;
    f.arg1 = bAlertable ? 1u : 0u;
    return static_cast<uint32_t>(k32Call64(f));
}

__declspec(dllexport) int32_t __attribute__((stdcall)) SwitchToThread() noexcept {
    Sleep(0u);
    return 1;
}

__declspec(dllexport) void* __attribute__((stdcall)) CreateEventW(
    void* /*sa*/, int32_t bManualReset, int32_t bInitialState, const uint16_t* /*lpName*/
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_CREATE_EVENT_W;
    f.arg0 = bManualReset ? 1u : 0u;
    f.arg1 = bInitialState ? 1u : 0u;
    return reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(k32Call64(f))));
}

__declspec(dllexport) int32_t __attribute__((stdcall)) SetEvent(void* hEvent) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_SET_EVENT;
    f.arg0 = reinterpret_cast<uintptr_t>(hEvent);
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) WaitForSingleObjectEx(
    void* hHandle, uint32_t dwMilliseconds, int32_t /*bAlertable*/
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_WAIT_SINGLE;
    f.arg0 = reinterpret_cast<uintptr_t>(hHandle);
    f.arg1 = dwMilliseconds;
    return static_cast<uint32_t>(k32Call64(f));
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) WaitForSingleObject(
    void* hHandle, uint32_t dwMilliseconds
) noexcept {
    return WaitForSingleObjectEx(hHandle, dwMilliseconds, 0);
}

// Critical Sections & SRW Locks (In-process recursive / lock-free atomics)
struct CritSec32 {
    void*    debugInfo;
    int32_t  lockCount;
    int32_t  recursionCount;
    uint32_t owningThread;
    void*    lockSemaphore;
    uint32_t spinCount;
};

__declspec(dllexport) void __attribute__((stdcall)) InitializeCriticalSection(CritSec32* cs) noexcept {
    if (!cs) return;
    k32MemZero(cs, sizeof(*cs));
    cs->lockCount = -1;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) InitializeCriticalSectionAndSpinCount(CritSec32* cs, uint32_t spin) noexcept {
    InitializeCriticalSection(cs);
    if (cs) cs->spinCount = spin;
    return 1;
}

__declspec(dllexport) void __attribute__((stdcall)) DeleteCriticalSection(CritSec32* cs) noexcept {
    if (cs) k32MemZero(cs, sizeof(*cs));
}

__declspec(dllexport) int32_t __attribute__((stdcall)) TryEnterCriticalSection(CritSec32* cs) noexcept {
    if (!cs) return 0;
    uint32_t tid = GetCurrentThreadId();
    if (cs->owningThread == tid) {
        ++cs->recursionCount;
        return 1;
    }
    uint32_t expected = 0u;
    if (__atomic_compare_exchange_n(&cs->owningThread, &expected, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        cs->recursionCount = 1;
        cs->lockCount = 0;
        return 1;
    }
    return 0;
}

__declspec(dllexport) void __attribute__((stdcall)) EnterCriticalSection(CritSec32* cs) noexcept {
    if (!cs) return;
    while (!TryEnterCriticalSection(cs)) {
        __asm__ __volatile__("pause");
    }
}

__declspec(dllexport) void __attribute__((stdcall)) LeaveCriticalSection(CritSec32* cs) noexcept {
    if (!cs) return;
    if (--cs->recursionCount <= 0) {
        cs->recursionCount = 0;
        cs->lockCount = -1;
        __atomic_store_n(&cs->owningThread, 0u, __ATOMIC_RELEASE);
    }
}

__declspec(dllexport) void __attribute__((stdcall)) InitializeSRWLock(uint32_t* srw) noexcept {
    if (srw) __atomic_store_n(srw, 0u, __ATOMIC_RELAXED);
}

__declspec(dllexport) int32_t __attribute__((stdcall)) TryAcquireSRWLockExclusive(uint32_t* srw) noexcept {
    if (!srw) return 0;
    uint32_t exp = 0u;
    return __atomic_compare_exchange_n(srw, &exp, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED) ? 1 : 0;
}

__declspec(dllexport) void __attribute__((stdcall)) AcquireSRWLockExclusive(uint32_t* srw) noexcept {
    if (!srw) return;
    while (!TryAcquireSRWLockExclusive(srw)) { __asm__ __volatile__("pause"); }
}

__declspec(dllexport) void __attribute__((stdcall)) ReleaseSRWLockExclusive(uint32_t* srw) noexcept {
    if (srw) __atomic_store_n(srw, 0u, __ATOMIC_RELEASE);
}

__declspec(dllexport) int32_t __attribute__((stdcall)) TryAcquireSRWLockShared(uint32_t* srw) noexcept {
    return TryAcquireSRWLockExclusive(srw);
}

__declspec(dllexport) void __attribute__((stdcall)) AcquireSRWLockShared(uint32_t* srw) noexcept {
    AcquireSRWLockExclusive(srw);
}

__declspec(dllexport) void __attribute__((stdcall)) ReleaseSRWLockShared(uint32_t* srw) noexcept {
    ReleaseSRWLockExclusive(srw);
}

__declspec(dllexport) void __attribute__((stdcall)) InitializeConditionVariable(uint32_t* cv) noexcept {
    if (cv) __atomic_store_n(cv, 0u, __ATOMIC_RELAXED);
}

__declspec(dllexport) int32_t __attribute__((stdcall)) SleepConditionVariableSRW(
    uint32_t* cv, uint32_t* srw, uint32_t dwMilliseconds, uint32_t /*flags*/
) noexcept {
    if (!cv || !srw) return 0;
    uint32_t before = __atomic_load_n(cv, __ATOMIC_ACQUIRE);
    ReleaseSRWLockExclusive(srw);
    if (dwMilliseconds > 0u) Sleep((dwMilliseconds > 10u) ? 10u : dwMilliseconds);
    else SwitchToThread();
    AcquireSRWLockExclusive(srw);
    return (__atomic_load_n(cv, __ATOMIC_ACQUIRE) != before) ? 1 : 0;
}

__declspec(dllexport) void __attribute__((stdcall)) WakeConditionVariable(uint32_t* cv) noexcept {
    if (cv) __atomic_add_fetch(cv, 1u, __ATOMIC_RELEASE);
}

__declspec(dllexport) void __attribute__((stdcall)) WakeAllConditionVariable(uint32_t* cv) noexcept {
    if (cv) __atomic_add_fetch(cv, 1u, __ATOMIC_RELEASE);
}

using InitOnceFn32 = int32_t(__attribute__((stdcall))*)(void*, void*, void**);

__declspec(dllexport) int32_t __attribute__((stdcall)) InitOnceExecuteOnce(
    uint32_t* initOnce, InitOnceFn32 fn, void* param, void** ctx
) noexcept {
    if (!initOnce || !fn) return 0;
    uint32_t st = __atomic_load_n(initOnce, __ATOMIC_ACQUIRE);
    if (st == 2u) return 1;
    uint32_t exp = 0u;
    if (__atomic_compare_exchange_n(initOnce, &exp, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        int32_t ok = fn(initOnce, param, ctx);
        __atomic_store_n(initOnce, ok ? 2u : 0u, __ATOMIC_RELEASE);
        return ok;
    }
    while (__atomic_load_n(initOnce, __ATOMIC_ACQUIRE) == 1u) { __asm__ __volatile__("pause"); }
    return (__atomic_load_n(initOnce, __ATOMIC_ACQUIRE) == 2u) ? 1 : 0;
}

// TLS (64 slots directly inside TEB32+0xE10) & FLS (64 process slots)
static uint64_t g_tlsBitmap32 = 0ULL;
static uint64_t g_flsBitmap32 = 0ULL;
static void*    g_flsSlots32[64]{};
static void*    g_unhandledFilter32 = nullptr;

__declspec(dllexport) uint32_t __attribute__((stdcall)) TlsAlloc() noexcept {
    for (uint32_t i = 0u; i < 64u; ++i) {
        if ((g_tlsBitmap32 & (1ULL << i)) == 0ULL) {
            g_tlsBitmap32 |= (1ULL << i);
            uint32_t teb = k32GetTeb32();
            if (teb) reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(teb + micant::abi::TEB32_TLS_SLOTS_OFF))[i] = 0u;
            return i;
        }
    }
    RtlSetLastError32(8u);
    return 0xFFFFFFFFu;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) TlsFree(uint32_t idx) noexcept {
    if (idx >= 64u) return 0;
    g_tlsBitmap32 &= ~(1ULL << idx);
    return 1;
}

__declspec(dllexport) void* __attribute__((stdcall)) TlsGetValue(uint32_t idx) noexcept {
    RtlSetLastError32(0u);
    if (idx >= 64u) return nullptr;
    uint32_t teb = k32GetTeb32();
    if (!teb) return nullptr;
    uint32_t v = reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(teb + micant::abi::TEB32_TLS_SLOTS_OFF))[idx];
    return reinterpret_cast<void*>(static_cast<uintptr_t>(v));
}

__declspec(dllexport) int32_t __attribute__((stdcall)) TlsSetValue(uint32_t idx, void* val) noexcept {
    if (idx >= 64u) return 0;
    uint32_t teb = k32GetTeb32();
    if (!teb) return 0;
    reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(teb + micant::abi::TEB32_TLS_SLOTS_OFF))[idx] =
        reinterpret_cast<uint32_t>(val);
    return 1;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) FlsAlloc(void* /*cb*/) noexcept {
    for (uint32_t i = 0u; i < 64u; ++i) {
        if ((g_flsBitmap32 & (1ULL << i)) == 0ULL) {
            g_flsBitmap32 |= (1ULL << i);
            g_flsSlots32[i] = nullptr;
            return i;
        }
    }
    return 0xFFFFFFFFu;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) FlsFree(uint32_t idx) noexcept {
    if (idx >= 64u) return 0;
    g_flsBitmap32 &= ~(1ULL << idx);
    g_flsSlots32[idx] = nullptr;
    return 1;
}

__declspec(dllexport) void* __attribute__((stdcall)) FlsGetValue(uint32_t idx) noexcept {
    RtlSetLastError32(0u);
    return (idx < 64u) ? g_flsSlots32[idx] : nullptr;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) FlsSetValue(uint32_t idx, void* val) noexcept {
    if (idx >= 64u) return 0;
    g_flsSlots32[idx] = val;
    return 1;
}

__declspec(dllexport) void* __attribute__((stdcall)) SetUnhandledExceptionFilter(void* fn) noexcept {
    void* prev = g_unhandledFilter32;
    g_unhandledFilter32 = fn;
    return prev;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) UnhandledExceptionFilter(void*) noexcept {
    return 0;
}

__declspec(dllexport) void* __attribute__((stdcall)) EncodePointer(void* p) noexcept { return p; }
__declspec(dllexport) void* __attribute__((stdcall)) DecodePointer(void* p) noexcept { return p; }

// ============================================================================
// 4. File / Console I/O (Routed Through Heaven's Gate -> Kernel FS Redirector!)
// ============================================================================
__declspec(dllexport) void* __attribute__((stdcall)) GetStdHandle(uint32_t nStdHandle) noexcept {
    uint32_t peb = k32GetPeb32();
    uint32_t h = 0u;
    switch (nStdHandle) {
        case 0xFFFFFFF6u: h = peb ? *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_STD_IN_OFF))  : 0u; return reinterpret_cast<void*>(static_cast<uintptr_t>(h ? h : 0x10u));
        case 0xFFFFFFF5u: h = peb ? *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_STD_OUT_OFF)) : 0u; return reinterpret_cast<void*>(static_cast<uintptr_t>(h ? h : 0x14u));
        case 0xFFFFFFF4u: h = peb ? *reinterpret_cast<const uint32_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_STD_ERR_OFF)) : 0u; return reinterpret_cast<void*>(static_cast<uintptr_t>(h ? h : 0x18u));
        default: return reinterpret_cast<void*>(0xFFFFFFFFu);
    }
}

__declspec(dllexport) int32_t __attribute__((stdcall)) SetStdHandle(uint32_t nStdHandle, void* hHandle) noexcept {
    uint32_t peb = k32GetPeb32();
    if (!peb) return 0;
    uint32_t v = reinterpret_cast<uint32_t>(hHandle);
    switch (nStdHandle) {
        case 0xFFFFFFF6u: *reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_STD_IN_OFF))  = v; return 1;
        case 0xFFFFFFF5u: *reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_STD_OUT_OFF)) = v; return 1;
        case 0xFFFFFFF4u: *reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_STD_ERR_OFF)) = v; return 1;
        default: return 0;
    }
}

__declspec(dllexport) void* __attribute__((stdcall)) CreateFileW(
    const uint16_t* lpFileName, uint32_t dwDesiredAccess, uint32_t /*dwShareMode*/,
    void* /*lpSec*/, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void* /*hTmpl*/
) noexcept {
    if (!lpFileName) { RtlSetLastError32(87u); return reinterpret_cast<void*>(0xFFFFFFFFu); }
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_CREATE_FILE_W;
    f.arg0 = reinterpret_cast<uintptr_t>(lpFileName);
    f.arg1 = dwDesiredAccess;
    f.arg2 = dwCreationDisposition;
    f.arg3 = dwFlagsAndAttributes;
    uint32_t h = static_cast<uint32_t>(k32Call64(f));
    return reinterpret_cast<void*>(static_cast<uintptr_t>(h));
}

__declspec(dllexport) void* __attribute__((stdcall)) CreateFileA(
    const char* lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode,
    void* lpSec, uint32_t dwCreationDisposition, uint32_t dwFlagsAndAttributes, void* hTmpl
) noexcept {
    if (!lpFileName) { RtlSetLastError32(87u); return reinterpret_cast<void*>(0xFFFFFFFFu); }
    uint16_t wBuf[260]{};
    uint32_t i = 0u;
    while (lpFileName[i] && i + 1u < 260u) {
        wBuf[i] = static_cast<uint8_t>(lpFileName[i]);
        ++i;
    }
    wBuf[i] = 0u;
    return CreateFileW(wBuf, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisposition, dwFlagsAndAttributes, hTmpl);
}

__declspec(dllexport) int32_t __attribute__((stdcall)) WriteFile(
    void* hFile, const void* lpBuffer, uint32_t nNumberOfBytesToWrite,
    uint32_t* lpNumberOfBytesWritten, void* /*lpOverlapped*/
) noexcept {
    uint32_t localW = 0u;
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_WRITE_FILE;
    f.arg0 = reinterpret_cast<uintptr_t>(hFile);
    f.arg1 = reinterpret_cast<uintptr_t>(lpBuffer);
    f.arg2 = nNumberOfBytesToWrite;
    f.arg3 = reinterpret_cast<uintptr_t>(lpNumberOfBytesWritten ? lpNumberOfBytesWritten : &localW);
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) ReadFile(
    void* hFile, void* lpBuffer, uint32_t nNumberOfBytesToRead,
    uint32_t* lpNumberOfBytesRead, void* /*lpOverlapped*/
) noexcept {
    uint32_t localR = 0u;
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_READ_FILE;
    f.arg0 = reinterpret_cast<uintptr_t>(hFile);
    f.arg1 = reinterpret_cast<uintptr_t>(lpBuffer);
    f.arg2 = nNumberOfBytesToRead;
    f.arg3 = reinterpret_cast<uintptr_t>(lpNumberOfBytesRead ? lpNumberOfBytesRead : &localR);
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) CloseHandle(void* hObject) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_CLOSE_HANDLE;
    f.arg0 = reinterpret_cast<uintptr_t>(hObject);
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) DeleteFileW(const uint16_t* lpFileName) noexcept {
    if (!lpFileName) { RtlSetLastError32(87u); return 0; }
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_DELETE_FILE_W;
    f.arg0 = reinterpret_cast<uintptr_t>(lpFileName);
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) DeleteFileA(const char* lpFileName) noexcept {
    if (!lpFileName) { RtlSetLastError32(87u); return 0; }
    uint16_t wBuf[260]{};
    uint32_t i = 0u;
    while (lpFileName[i] && i + 1u < 260u) {
        wBuf[i] = static_cast<uint8_t>(lpFileName[i]);
        ++i;
    }
    wBuf[i] = 0u;
    return DeleteFileW(wBuf);
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) SetFilePointer(
    void* hFile, int32_t lDistanceToMove, int32_t* lpDistanceToMoveHigh, uint32_t dwMoveMethod
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_SET_FILE_POINTER;
    f.arg0 = reinterpret_cast<uintptr_t>(hFile);
    f.arg1 = static_cast<uint32_t>(lDistanceToMove);
    f.arg2 = dwMoveMethod;
    uint64_t pos = k32Call64(f);
    if (pos == 0xFFFFFFFFULL) return 0xFFFFFFFFu;
    if (lpDistanceToMoveHigh) *lpDistanceToMoveHigh = static_cast<int32_t>(pos >> 32);
    return static_cast<uint32_t>(pos);
}

__declspec(dllexport) int32_t __attribute__((stdcall)) FlushFileBuffers(void* hFile) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_FLUSH_FILE;
    f.arg0 = reinterpret_cast<uintptr_t>(hFile);
    return k32Call64(f) ? 1 : 0;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetFileType(void* hFile) noexcept {
    uint32_t h = reinterpret_cast<uint32_t>(hFile);
    if (h == 0x10u || h == 0x14u || h == 0x18u) return 2u; // FILE_TYPE_CHAR
    return 1u; // FILE_TYPE_DISK
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetFileSize(void* hFile, uint32_t* lpHigh) noexcept {
    uint32_t cur = SetFilePointer(hFile, 0, nullptr, 1u);
    uint32_t end = SetFilePointer(hFile, 0, nullptr, 2u);
    if (cur != 0xFFFFFFFFu) (void)SetFilePointer(hFile, static_cast<int32_t>(cur), nullptr, 0u);
    if (lpHigh) *lpHigh = 0u;
    return end;
}

// ============================================================================
// 5. Timing & KUSER_SHARED_DATA (Zero-Syscall Shared Page @ 0x7FFE0000!)
// ============================================================================
__declspec(dllexport) int32_t __attribute__((stdcall)) QueryPerformanceCounter(int64_t* lpCounter) noexcept {
    if (!lpCounter) return 0;
    uint64_t ctr = 0ULL;
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_QPC;
    f.arg0 = reinterpret_cast<uintptr_t>(&ctr);
    f.arg1 = 0ULL;
    int32_t ok = k32Call64(f) ? 1 : 0;
    *lpCounter = static_cast<int64_t>(ctr);
    return ok;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) QueryPerformanceFrequency(int64_t* lpFreq) noexcept {
    if (!lpFreq) return 0;
    uint64_t freq = 0ULL;
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_QPC;
    f.arg0 = 0ULL;
    f.arg1 = reinterpret_cast<uintptr_t>(&freq);
    int32_t ok = k32Call64(f) ? 1 : 0;
    *lpFreq = static_cast<int64_t>(freq ? freq : 10000000ULL);
    return ok;
}

struct FileTime32 { uint32_t dwLowDateTime; uint32_t dwHighDateTime; };

__declspec(dllexport) void __attribute__((stdcall)) GetSystemTimeAsFileTime(FileTime32* ft) noexcept {
    if (!ft) return;
    // Direct zero-syscall read from Windows NT KUSER_SHARED_DATA @ 0x7FFE0000 + 0x14 (SystemTime)
    const volatile uint32_t* kusd = reinterpret_cast<const volatile uint32_t*>(0x7FFE0014u);
    ft->dwLowDateTime  = kusd[0];
    ft->dwHighDateTime = kusd[1];
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetTickCount() noexcept {
    const volatile uint32_t* kusd = reinterpret_cast<const volatile uint32_t*>(0x7FFE0320u);
    return kusd[0];
}

__declspec(dllexport) uint64_t __attribute__((stdcall)) GetTickCount64() noexcept {
    const volatile uint64_t* kusd = reinterpret_cast<const volatile uint64_t*>(0x7FFE0320u);
    return *kusd;
}

// ============================================================================
// 6. Modules, PE32 Export Lookup, Command Line, Environment, UTF-8/UTF-16
// ============================================================================
static const micant::abi::MicaPeb32LdrTable* k32GetLdrTable() noexcept {
    uint32_t peb = k32GetPeb32();
    if (!peb) return nullptr;
    const auto* t = reinterpret_cast<const micant::abi::MicaPeb32LdrTable*>(
        static_cast<uintptr_t>(peb + micant::abi::PEB32_LDR_TABLE_OFF)
    );
    return (t->magic == micant::abi::WOW64_PEB32_LDR_MAGIC) ? t : nullptr;
}

__declspec(dllexport) void* __attribute__((stdcall)) GetModuleHandleA(const char* lpModuleName) noexcept {
    const auto* ldr = k32GetLdrTable();
    if (!ldr || ldr->count == 0u) return nullptr;
    if (!lpModuleName) return reinterpret_cast<void*>(static_cast<uintptr_t>(ldr->entries[0].imageBase));

    // Strip path prefix if any
    const char* base = lpModuleName;
    for (const char* p = lpModuleName; *p; ++p) {
        if (*p == '\\' || *p == '/') base = p + 1;
    }

    uint32_t count = (ldr->count <= micant::abi::WOW64_PEB32_LDR_MAX_MODS) ? ldr->count : micant::abi::WOW64_PEB32_LDR_MAX_MODS;
    for (uint32_t i = 0u; i < count; ++i) {
        if (k32StrEqI(ldr->entries[i].name, base)) {
            return reinterpret_cast<void*>(static_cast<uintptr_t>(ldr->entries[i].imageBase));
        }
    }
    // Check with ".dll" appended
    char withExt[64]{};
    uint32_t n = k32StrLen(base);
    if (n + 5u < sizeof(withExt)) {
        k32MemCopy(withExt, base, n);
        withExt[n] = '.'; withExt[n + 1] = 'd'; withExt[n + 2] = 'l'; withExt[n + 3] = 'l'; withExt[n + 4] = '\0';
        for (uint32_t i = 0u; i < count; ++i) {
            if (k32StrEqI(ldr->entries[i].name, withExt)) {
                return reinterpret_cast<void*>(static_cast<uintptr_t>(ldr->entries[i].imageBase));
            }
        }
    }
    return nullptr;
}

__declspec(dllexport) void* __attribute__((stdcall)) GetModuleHandleW(const uint16_t* lpModuleName) noexcept {
    if (!lpModuleName) return GetModuleHandleA(nullptr);
    char aBuf[128]{};
    uint32_t i = 0u;
    while (lpModuleName[i] && i + 1u < sizeof(aBuf)) {
        aBuf[i] = (lpModuleName[i] < 128u) ? static_cast<char>(lpModuleName[i]) : '?';
        ++i;
    }
    aBuf[i] = '\0';
    return GetModuleHandleA(aBuf);
}

__declspec(dllexport) void* __attribute__((stdcall)) LoadLibraryW(const uint16_t* lpLibFileName) noexcept {
    if (!lpLibFileName) return nullptr;
    if (void* existing = GetModuleHandleW(lpLibFileName)) return existing;
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_LOAD_LIBRARY_W;
    f.arg0 = reinterpret_cast<uintptr_t>(lpLibFileName);
    uint32_t base = static_cast<uint32_t>(k32Call64(f));
    return reinterpret_cast<void*>(static_cast<uintptr_t>(base));
}

__declspec(dllexport) void* __attribute__((stdcall)) LoadLibraryA(const char* lpLibFileName) noexcept {
    if (!lpLibFileName) return nullptr;
    uint16_t wBuf[128]{};
    uint32_t i = 0u;
    while (lpLibFileName[i] && i + 1u < 128u) { wBuf[i] = static_cast<uint8_t>(lpLibFileName[i]); ++i; }
    wBuf[i] = 0u;
    return LoadLibraryW(wBuf);
}

__declspec(dllexport) int32_t __attribute__((stdcall)) FreeLibrary(void*) noexcept { return 1; }

__declspec(dllexport) void* __attribute__((stdcall)) GetProcAddress(void* hModule, const char* lpProcName) noexcept {
    if (!hModule || !lpProcName) return nullptr;
    const auto* base = static_cast<const uint8_t*>(hModule);
    if (base[0] != 'M' || base[1] != 'Z') return nullptr;
    uint32_t lfanew = *reinterpret_cast<const uint32_t*>(base + 0x3Cu);
    const uint8_t* nt = base + lfanew;
    if (nt[0] != 'P' || nt[1] != 'E') return nullptr;
    uint16_t magic = *reinterpret_cast<const uint16_t*>(nt + 24u);
    if (magic != 0x010Bu) return nullptr; // Must be PE32

    uint32_t expRva  = *reinterpret_cast<const uint32_t*>(nt + 24u + 96u);
    uint32_t expSize = *reinterpret_cast<const uint32_t*>(nt + 24u + 100u);
    if (!expRva) return nullptr;

    const uint8_t* exp = base + expRva;
    uint32_t ordBase   = *reinterpret_cast<const uint32_t*>(exp + 16u);
    uint32_t numFuncs  = *reinterpret_cast<const uint32_t*>(exp + 20u);
    uint32_t numNames  = *reinterpret_cast<const uint32_t*>(exp + 24u);
    const auto* funcs  = reinterpret_cast<const uint32_t*>(base + *reinterpret_cast<const uint32_t*>(exp + 28u));
    const auto* names  = reinterpret_cast<const uint32_t*>(base + *reinterpret_cast<const uint32_t*>(exp + 32u));
    const auto* ords   = reinterpret_cast<const uint16_t*>(base + *reinterpret_cast<const uint32_t*>(exp + 36u));

    uint32_t funcRva = 0u;
    uintptr_t nameVal = reinterpret_cast<uintptr_t>(lpProcName);
    if (nameVal <= 0xFFFFu) {
        uint32_t ord = static_cast<uint32_t>(nameVal);
        if (ord >= ordBase && (ord - ordBase) < numFuncs) funcRva = funcs[ord - ordBase];
    } else {
        for (uint32_t i = 0u; i < numNames; ++i) {
            const char* en = reinterpret_cast<const char*>(base + names[i]);
            if (k32StrEq(en, lpProcName)) {
                uint16_t idx = ords[i];
                if (idx < numFuncs) funcRva = funcs[idx];
                break;
            }
        }
    }
    if (!funcRva) return nullptr;

    // Handle forwarded export "DLL.Func"
    if (funcRva >= expRva && funcRva < expRva + expSize) {
        const char* fwd = reinterpret_cast<const char*>(base + funcRva);
        char dllName[64]{};
        uint32_t d = 0u;
        while (fwd[d] && fwd[d] != '.' && d + 5u < sizeof(dllName)) { dllName[d] = fwd[d]; ++d; }
        if (fwd[d] == '.') {
            dllName[d] = '.'; dllName[d + 1] = 'd'; dllName[d + 2] = 'l'; dllName[d + 3] = 'l'; dllName[d + 4] = '\0';
            void* targetMod = LoadLibraryA(dllName);
            if (targetMod) return GetProcAddress(targetMod, fwd + d + 1u);
        }
        return nullptr;
    }
    return const_cast<uint8_t*>(base + funcRva);
}

__declspec(dllexport) int32_t __attribute__((stdcall)) K32EnumProcessModules(
    void* /*hProcess*/, void** lphModule, uint32_t cb, uint32_t* lpcbNeeded
) noexcept {
    const auto* ldr = k32GetLdrTable();
    if (!ldr) return 0;
    uint32_t count = (ldr->count <= micant::abi::WOW64_PEB32_LDR_MAX_MODS) ? ldr->count : micant::abi::WOW64_PEB32_LDR_MAX_MODS;
    if (lpcbNeeded) *lpcbNeeded = count * sizeof(void*);
    if (lphModule && cb >= sizeof(void*)) {
        uint32_t cap = cb / sizeof(void*);
        uint32_t n = (count < cap) ? count : cap;
        for (uint32_t i = 0u; i < n; ++i) {
            lphModule[i] = reinterpret_cast<void*>(static_cast<uintptr_t>(ldr->entries[i].imageBase));
        }
    }
    return 1;
}

static char g_cmdLineA32[512]{};
static bool g_cmdLineInit32 = false;

__declspec(dllexport) const uint16_t* __attribute__((stdcall)) GetCommandLineW() noexcept {
    uint32_t peb = k32GetPeb32();
    if (!peb) return nullptr;
    return reinterpret_cast<const uint16_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_CMDLINE_OFF));
}

__declspec(dllexport) const char* __attribute__((stdcall)) GetCommandLineA() noexcept {
    if (!g_cmdLineInit32) {
        const uint16_t* w = GetCommandLineW();
        uint32_t i = 0u;
        if (w) {
            while (w[i] && i + 1u < sizeof(g_cmdLineA32)) {
                g_cmdLineA32[i] = (w[i] < 128u) ? static_cast<char>(w[i]) : '?';
                ++i;
            }
        }
        g_cmdLineA32[i] = '\0';
        g_cmdLineInit32 = true;
    }
    return g_cmdLineA32;
}

__declspec(dllexport) uint16_t* __attribute__((stdcall)) GetEnvironmentStringsW() noexcept {
    uint32_t peb = k32GetPeb32();
    if (!peb) return nullptr;
    return reinterpret_cast<uint16_t*>(static_cast<uintptr_t>(peb + micant::abi::PEB32_ENV_OFF));
}

__declspec(dllexport) int32_t __attribute__((stdcall)) FreeEnvironmentStringsW(uint16_t*) noexcept { return 1; }

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetEnvironmentVariableW(
    const uint16_t* lpName, uint16_t* lpBuffer, uint32_t nSize
) noexcept {
    if (!lpName || !lpName[0]) return 0u;
    const uint16_t* env = GetEnvironmentStringsW();
    if (!env) return 0u;
    uint32_t nameLen = k32WcsLen(lpName);
    const uint16_t* p = env;
    while (*p != 0u) {
        uint32_t entryLen = k32WcsLen(p);
        uint32_t eq = 0u;
        while (eq < entryLen && p[eq] != static_cast<uint16_t>('=')) ++eq;
        if (eq == nameLen) {
            bool match = true;
            for (uint32_t i = 0u; i < nameLen; ++i) {
                char a = (p[i] < 128u) ? k32ToLower(static_cast<char>(p[i])) : static_cast<char>(p[i]);
                char b = (lpName[i] < 128u) ? k32ToLower(static_cast<char>(lpName[i])) : static_cast<char>(lpName[i]);
                if (a != b) { match = false; break; }
            }
            if (match) {
                const uint16_t* val = p + eq + 1u;
                uint32_t vLen = k32WcsLen(val);
                if (!lpBuffer || nSize == 0u) return vLen + 1u;
                if (nSize <= vLen) return vLen + 1u;
                for (uint32_t i = 0u; i <= vLen; ++i) lpBuffer[i] = val[i];
                return vLen;
            }
        }
        p += entryLen + 1u;
    }
    RtlSetLastError32(203u); // ERROR_ENVVAR_NOT_FOUND
    return 0u;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetEnvironmentVariableA(
    const char* lpName, char* lpBuffer, uint32_t nSize
) noexcept {
    if (!lpName) return 0u;
    uint16_t wName[128]{};
    uint32_t i = 0u;
    while (lpName[i] && i + 1u < 128u) { wName[i] = static_cast<uint8_t>(lpName[i]); ++i; }
    uint16_t wVal[512]{};
    uint32_t r = GetEnvironmentVariableW(wName, wVal, 512u);
    if (r == 0u) return 0u;
    if (!lpBuffer || nSize == 0u) return r + 1u;
    uint32_t cp = (r < nSize) ? r : (nSize - 1u);
    for (uint32_t k = 0u; k < cp; ++k) lpBuffer[k] = (wVal[k] < 128u) ? static_cast<char>(wVal[k]) : '?';
    lpBuffer[cp] = '\0';
    return cp;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) MultiByteToWideChar(
    uint32_t /*CodePage*/, uint32_t /*dwFlags*/, const char* lpMultiByteStr, int32_t cbMultiByte,
    uint16_t* lpWideCharStr, int32_t cchWideChar
) noexcept {
    if (!lpMultiByteStr) return 0;
    int32_t inLen = (cbMultiByte < 0) ? (static_cast<int32_t>(k32StrLen(lpMultiByteStr)) + 1) : cbMultiByte;
    int32_t out = 0;
    for (int32_t i = 0; i < inLen; ) {
        uint8_t c = static_cast<uint8_t>(lpMultiByteStr[i]);
        uint32_t cp = c;
        if (c < 0x80u) {
            ++i;
        } else if ((c & 0xE0u) == 0xC0u && i + 1 < inLen) {
            cp = ((c & 0x1Fu) << 6) | (static_cast<uint8_t>(lpMultiByteStr[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u && i + 2 < inLen) {
            cp = ((c & 0x0Fu) << 12) | ((static_cast<uint8_t>(lpMultiByteStr[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(lpMultiByteStr[i + 2]) & 0x3Fu);
            i += 3;
        } else {
            ++i;
        }
        if (lpWideCharStr && cchWideChar > 0) {
            if (out >= cchWideChar) { RtlSetLastError32(122u); return 0; }
            lpWideCharStr[out] = static_cast<uint16_t>(cp & 0xFFFFu);
        }
        ++out;
    }
    return out;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) WideCharToMultiByte(
    uint32_t /*CodePage*/, uint32_t /*dwFlags*/, const uint16_t* lpWideCharStr, int32_t cchWideChar,
    char* lpMultiByteStr, int32_t cbMultiByte, const char* /*lpDef*/, int32_t* /*lpUsedDef*/
) noexcept {
    if (!lpWideCharStr) return 0;
    int32_t inLen = (cchWideChar < 0) ? (static_cast<int32_t>(k32WcsLen(lpWideCharStr)) + 1) : cchWideChar;
    int32_t out = 0;
    for (int32_t i = 0; i < inLen; ++i) {
        uint16_t wc = lpWideCharStr[i];
        if (wc < 0x80u) {
            if (lpMultiByteStr && cbMultiByte > 0) {
                if (out >= cbMultiByte) { RtlSetLastError32(122u); return 0; }
                lpMultiByteStr[out] = static_cast<char>(wc);
            }
            ++out;
        } else if (wc < 0x800u) {
            if (lpMultiByteStr && cbMultiByte > 0) {
                if (out + 1 >= cbMultiByte) { RtlSetLastError32(122u); return 0; }
                lpMultiByteStr[out]     = static_cast<char>(0xC0u | (wc >> 6));
                lpMultiByteStr[out + 1] = static_cast<char>(0x80u | (wc & 0x3Fu));
            }
            out += 2;
        } else {
            if (lpMultiByteStr && cbMultiByte > 0) {
                if (out + 2 >= cbMultiByte) { RtlSetLastError32(122u); return 0; }
                lpMultiByteStr[out]     = static_cast<char>(0xE0u | (wc >> 12));
                lpMultiByteStr[out + 1] = static_cast<char>(0x80u | ((wc >> 6) & 0x3Fu));
                lpMultiByteStr[out + 2] = static_cast<char>(0x80u | (wc & 0x3Fu));
            }
            out += 3;
        }
    }
    return out;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetACP() noexcept { return 65001u; }
__declspec(dllexport) uint32_t __attribute__((stdcall)) GetConsoleOutputCP() noexcept { return 65001u; }
__declspec(dllexport) int32_t  __attribute__((stdcall)) IsDBCSLeadByteEx(uint32_t, uint8_t) noexcept { return 0; }

// ============================================================================
// 7. Authentic Windows NT WoW64 APIs & MicaNT Hardware Bridge
// ============================================================================
__declspec(dllexport) int32_t __attribute__((stdcall)) IsWow64Process(void* hProcess, int32_t* wow64Process) noexcept {
    if (!wow64Process) { RtlSetLastError32(87u); return 0; }
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_IS_WOW64_PROC;
    f.arg0 = reinterpret_cast<uintptr_t>(hProcess);
    uint64_t peb32 = k32Call64(f);
    *wow64Process = (peb32 != 0ULL) ? 1 : 0;
    return 1;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) IsWow64Process2(
    void* hProcess, uint16_t* pProcessMachine, uint16_t* pNativeMachine
) noexcept {
    int32_t isWow = 0;
    if (!IsWow64Process(hProcess, &isWow)) return 0;
    if (pProcessMachine) {
        *pProcessMachine = isWow ? micant::abi::MICA_IMAGE_FILE_MACHINE_I386
                                 : micant::abi::MICA_IMAGE_FILE_MACHINE_UNKNOWN;
    }
    if (pNativeMachine) *pNativeMachine = micant::abi::MICA_IMAGE_FILE_MACHINE_AMD64;
    return 1;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) Wow64DisableWow64FsRedirection(void** oldValue) noexcept {
    if (!oldValue) { RtlSetLastError32(87u); return 0; }
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_FS_REDIR_CTRL;
    f.arg0 = 1u; // disable
    f.arg1 = 0ULL;
    uint64_t prev = k32Call64(f);
    if (prev == ~0ULL) return 0;
    *oldValue = reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(prev)));
    return 1;
}

__declspec(dllexport) int32_t __attribute__((stdcall)) Wow64RevertWow64FsRedirection(void* oldValue) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_FS_REDIR_CTRL;
    f.arg0 = 2u; // revert
    f.arg1 = reinterpret_cast<uintptr_t>(oldValue);
    return (k32Call64(f) != ~0ULL) ? 1 : 0;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetSystemWow64DirectoryA(char* lpBuffer, uint32_t uSize) noexcept {
    static constexpr const char* kDir = "C:\\Windows\\SysWOW64";
    uint32_t len = 19u;
    if (!lpBuffer || uSize <= len) return len + 1u;
    k32MemCopy(lpBuffer, kDir, len + 1u);
    return len;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetSystemWow64DirectoryW(uint16_t* lpBuffer, uint32_t uSize) noexcept {
    static constexpr const char* kDir = "C:\\Windows\\SysWOW64";
    uint32_t len = 19u;
    if (!lpBuffer || uSize <= len) return len + 1u;
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = static_cast<uint8_t>(kDir[i]);
    return len;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetSystemDirectoryA(char* lpBuffer, uint32_t uSize) noexcept {
    static constexpr const char* kDir = "C:\\Windows\\System32";
    uint32_t len = 19u;
    if (!lpBuffer || uSize <= len) return len + 1u;
    k32MemCopy(lpBuffer, kDir, len + 1u);
    return len;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) GetSystemDirectoryW(uint16_t* lpBuffer, uint32_t uSize) noexcept {
    static constexpr const char* kDir = "C:\\Windows\\System32";
    uint32_t len = 19u;
    if (!lpBuffer || uSize <= len) return len + 1u;
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = static_cast<uint8_t>(kDir[i]);
    return len;
}

struct SystemInfo32 {
    uint16_t wProcessorArchitecture;
    uint16_t wReserved;
    uint32_t dwPageSize;
    void*    lpMinimumApplicationAddress;
    void*    lpMaximumApplicationAddress;
    uint32_t dwActiveProcessorMask;
    uint32_t dwNumberOfProcessors;
    uint32_t dwProcessorType;
    uint32_t dwAllocationGranularity;
    uint16_t wProcessorLevel;
    uint16_t wProcessorRevision;
};

__declspec(dllexport) void __attribute__((stdcall)) GetSystemInfo(SystemInfo32* si) noexcept {
    if (!si) return;
    k32MemZero(si, sizeof(*si));
    si->wProcessorArchitecture      = 0u; // PROCESSOR_ARCHITECTURE_INTEL (x86 inside WoW64!)
    si->dwPageSize                  = 4096u;
    si->lpMinimumApplicationAddress = reinterpret_cast<void*>(0x00010000u);
    si->lpMaximumApplicationAddress = reinterpret_cast<void*>(0x7FFEFFFFu);
    si->dwActiveProcessorMask       = 0x0Fu;
    si->dwNumberOfProcessors        = 4u;
    si->dwProcessorType             = 586u;
    si->dwAllocationGranularity     = 65536u;
    si->wProcessorLevel             = 6u;
}

__declspec(dllexport) void __attribute__((stdcall)) GetNativeSystemInfo(SystemInfo32* si) noexcept {
    GetSystemInfo(si);
    if (si) si->wProcessorArchitecture = 9u; // PROCESSOR_ARCHITECTURE_AMD64!
}

__declspec(dllexport) int32_t __attribute__((stdcall)) DeviceIoControlMica(
    const char* deviceName, uint32_t ioctlCode,
    const void* inBuf, uint32_t inLen,
    void* outBuf, uint32_t outLen,
    uint32_t* outBytesReturned
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_DEVICE_IO_CONTROL;
    f.arg0 = reinterpret_cast<uintptr_t>(deviceName);
    f.arg1 = ioctlCode;
    f.arg2 = reinterpret_cast<uintptr_t>(inBuf);
    f.arg3 = inLen;
    f.arg4 = reinterpret_cast<uintptr_t>(outBuf);
    f.arg5 = outLen;
    uint64_t r = k32Call64(f);
    if (r == ~0ULL) return 0;
    if (outBytesReturned) *outBytesReturned = static_cast<uint32_t>(r);
    return 1;
}

__declspec(dllexport) uint32_t __attribute__((stdcall)) ResolveApiSetNameMica(
    const char* contractName, char* outHostDll, uint32_t outCap
) noexcept {
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_RESOLVE_APISET;
    f.arg0 = reinterpret_cast<uintptr_t>(contractName);
    f.arg1 = reinterpret_cast<uintptr_t>(outHostDll);
    f.arg2 = outCap;
    return static_cast<uint32_t>(k32Call64(f));
}

__declspec(dllexport) int32_t __attribute__((stdcall)) QueryWow64TelemetryMica(
    micant::abi::MicaWow64Telemetry* outTel
) noexcept {
    if (!outTel) return 0;
    micant::abi::MicaWow64CallFrame f{};
    f.op   = micant::abi::WOW64_OP_QUERY_TELEMETRY;
    f.arg0 = reinterpret_cast<uintptr_t>(outTel);
    return k32Call64(f) ? 1 : 0;
}

uint32_t __attribute__((stdcall)) DllMain(void*, uint32_t, void*) noexcept {
    return 1u;
}

} // extern "C"
