/**
 * @file win32_iocp_io_test.cpp
 * @brief Authentic 0-Syscall Native Win32 I/O Manager (Io), I/O Completion Ports (IOCP),
 *        Async OVERLAPPED I/O & Expanded 17-Export WDK .sys Audit Suite (Milestone 39).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: 3-Core Physical AP Worker Thread Pool on Shared IOCP (CreateIoCompletionPort,
 *           25ms HPET WAIT_TIMEOUT, 12 concurrent packets drained across AP Cores 1..3).
 *   Test 2: Offset-Addressed Async OVERLAPPED ReadFile on Dual FS (NVMe NTFS C:\ &
 *           AHCI Linux Ext4 E:\) + hEvent Signaling + Win32 Bit-0 IOCP Suppression.
 *   Test 3: Genuinely Pending Cross-CR3 Async OVERLAPPED Pipe Read (ERROR_IO_PENDING 997,
 *           ERROR_IO_INCOMPLETE 996 -> Child Pipe Write -> IOCP + Event Completion)
 *           + CancelIoEx (ERROR_OPERATION_ABORTED 995 + IOCP Cancelled Packet).
 *   Test 4: Live Ring-0 17-Export WDK .sys IAT Audit (\Device\MicaDiag MICA_IOCTL_DIAG_WDK_AUDIT:
 *           ExAllocatePool2, HW CR8 KeRaiseIrql/KeLowerIrql, Driver KDPC Auto-Retirement,
 *           & SeSinglePrivilegeCheck).
 *   Test 5: Zero-Leak IOCP & Async IRP Telemetry Audit (Iocps=0 Handles=0 Assocs=0 Pending=0).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/shared/abi/ddk.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE            = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ                 = 0x80000000u;
static constexpr uint32_t OPEN_EXISTING                = 3u;
static constexpr uint32_t INFINITE_MS                  = 0xFFFFFFFFu;
static constexpr uint32_t WAIT_OBJECT_0                = 0x00000000u;
static constexpr uint32_t WAIT_TIMEOUT_ERR             = 258u;
static constexpr uint32_t ERROR_OPERATION_ABORTED_VAL  = 995u;
static constexpr uint32_t ERROR_IO_INCOMPLETE_VAL      = 996u;
static constexpr uint32_t ERROR_IO_PENDING_VAL         = 997u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct SecurityAttributes {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

struct StartupInfoW {
    uint32_t cb;
    uint32_t pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* lpName, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) int32_t     QueryPerformanceCounter(int64_t* lpCount) noexcept;
__declspec(dllimport) int32_t     QueryPerformanceFrequency(int64_t* lpFreq) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void        ExitThread(uint32_t dwExitCode) noexcept;
__declspec(dllimport) void*       CreateThread(void* lpSec, size_t stackSize, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* outTid) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) void*       CreateEventW(void* lpSec, int32_t bManual, int32_t bInit, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     CreatePipe(void** hReadPipe, void** hWritePipe, void* lpPipeAttributes, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) void*       CreateIoCompletionPort(void* FileHandle, void* ExistingCompletionPort, uint64_t CompletionKey, uint32_t NumberOfConcurrentThreads) noexcept;
__declspec(dllimport) int32_t     PostQueuedCompletionStatus(void* CompletionPort, uint32_t dwBytes, uint64_t dwKey, micant::abi::MicaOverlapped* lpOv) noexcept;
__declspec(dllimport) int32_t     GetQueuedCompletionStatus(void* CompletionPort, uint32_t* lpBytes, uint64_t* lpKey, micant::abi::MicaOverlapped** lpOv, uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t     GetOverlappedResult(void* hFile, micant::abi::MicaOverlapped* lpOv, uint32_t* lpBytes, int32_t bWait) noexcept;
__declspec(dllimport) int32_t     CancelIoEx(void* hFile, micant::abi::MicaOverlapped* lpOv) noexcept;
__declspec(dllimport) int32_t     QueryIoTelemetryMica(micant::abi::MicaIoTelemetry* outTel) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = reinterpret_cast<volatile uint8_t*>(dst);
    const uint8_t* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool ContainsSubstr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    size_t nlen = StrLen(needle);
    if (nlen == 0) return true;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) ++j;
        if (j == nlen) return true;
    }
    return false;
}

static void AppendStr(char* buf, size_t cap, const char* s) noexcept {
    size_t len = StrLen(buf);
    size_t i = 0;
    while (s && s[i] && len + 1 < cap) buf[len++] = s[i++];
    buf[len] = '\0';
}

static void AppendU32(char* buf, size_t cap, uint32_t v) noexcept {
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else { while (v > 0 && n < 15) { tmp[n++] = static_cast<char>('0' + (v % 10)); v /= 10; } }
    size_t len = StrLen(buf);
    while (n > 0 && len + 1 < cap) buf[len++] = tmp[--n];
    buf[len] = '\0';
}

static void AppendHex32(char* buf, size_t cap, uint32_t v) noexcept {
    static const char* H = "0123456789ABCDEF";
    AppendStr(buf, cap, "0x");
    size_t len = StrLen(buf);
    for (int i = 7; i >= 0 && len + 1 < cap; --i) {
        buf[len++] = H[(v >> (i * 4)) & 0xFu];
    }
    buf[len] = '\0';
}

static void PrintLine(const char* msg) noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    char line[224]{};
    AppendStr(line, sizeof(line), msg);
    AppendStr(line, sizeof(line), "\r\n");
    uint32_t wr = 0;
    WriteFile(hOut, line, static_cast<uint32_t>(StrLen(line)), &wr, nullptr);
}

// ============================================================================
// Shared State for 3-Core Physical AP IOCP Thread Pool (Test 1)
// ============================================================================
struct IocpPoolState {
    void*             hIocp{nullptr};
    volatile uint32_t workersReady{0};
    volatile uint32_t itemsProcessed{0};
    volatile uint64_t sumKeys{0};
    volatile uint64_t sumBytes{0};
    volatile uint32_t apicMask{0};
    volatile uint32_t badPackets{0};
};
static IocpPoolState g_pool{};

static constexpr uint64_t IOCP_SHUTDOWN_KEY = 0xDEAD3900ULL;

static uint32_t IocpApWorkerThread(void* /*param*/) noexcept {
    uint32_t apic = GetCurrentProcessorNumber();
    __atomic_fetch_or(&g_pool.apicMask, (1u << (apic & 31u)), __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_pool.workersReady, 1u, __ATOMIC_RELEASE);

    while (true) {
        uint32_t bytes = 0;
        uint64_t key = 0;
        micant::abi::MicaOverlapped* ov = nullptr;
        int32_t ok = GetQueuedCompletionStatus(g_pool.hIocp, &bytes, &key, &ov, INFINITE_MS);
        if (!ok) {
            __atomic_fetch_add(&g_pool.badPackets, 1u, __ATOMIC_RELAXED);
            break;
        }
        if (key == IOCP_SHUTDOWN_KEY) {
            break;
        }
        uint64_t expectedOv = 0x10000ULL + (key - 0x3900ULL);
        if (reinterpret_cast<uint64_t>(ov) != expectedOv) {
            __atomic_fetch_add(&g_pool.badPackets, 1u, __ATOMIC_RELAXED);
        }
        __atomic_fetch_add(&g_pool.sumKeys, key, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_pool.sumBytes, static_cast<uint64_t>(bytes), __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_pool.itemsProcessed, 1u, __ATOMIC_RELEASE);
    }
    ExitThread(0x3900u | apic);
    return 0;
}

// ============================================================================
// Child Mode: /pipe-async-writer
// Writes 25 bytes to its redirected STD_OUTPUT_HANDLE pipe to wake Parent's
// pending OVERLAPPED ReadFile + IOCP + hEvent across isolated hardware CR3s!
// ============================================================================
static void RunAsyncPipeWriterChild() noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const char payload[] = "MICA-M39-ASYNC-PIPE-IOCP!";
    uint32_t written = 0;
    int32_t ok = WriteFile(hOut, payload, 25u, &written, nullptr);
    ExitProcess((ok && written == 25u) ? 0u : 91u);
}

} // anonymous namespace

extern "C" void WinMainEntry() {
    using namespace micant::abi;

    const char* cmd = GetCommandLineA();
    if (ContainsSubstr(cmd, "/pipe-async-writer")) {
        RunAsyncPipeWriterChild();
        return;
    }

    PrintLine("=== MicaNT Milestone 39: Io Manager, IOCP Thread Pool, Async OVERLAPPED & 17-Export WDK .sys ===");

    // ------------------------------------------------------------------------
    // Test 1: Standalone IOCP + HPET Timeout + 3-Core Physical AP Worker Pool
    // ------------------------------------------------------------------------
    void* hIocp = CreateIoCompletionPort(reinterpret_cast<void*>(-1), nullptr, 0ULL, 3u);
    if (!hIocp) {
        PrintLine("[Test 1] FAIL: CreateIoCompletionPort failed!");
        ExitProcess(10);
    }

    // 1a. Verify accurate HPET finite timeout on empty IOCP (25 ms -> WAIT_TIMEOUT 258)
    int64_t freq = 0, t0 = 0, t1 = 0;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    uint32_t toBytes = 0;
    uint64_t toKey = 0;
    MicaOverlapped* toOv = nullptr;
    int32_t toOk = GetQueuedCompletionStatus(hIocp, &toBytes, &toKey, &toOv, 25u);
    uint32_t toErr = GetLastError();
    QueryPerformanceCounter(&t1);
    uint32_t elapsedMs = (freq > 0) ? static_cast<uint32_t>(((t1 - t0) * 1000LL) / freq) : 0u;
    if (toOk != 0 || toErr != WAIT_TIMEOUT_ERR || elapsedMs < 20u) {
        char emsg[128]{};
        AppendStr(emsg, sizeof(emsg), "[Test 1] FAIL: Timeout err=");
        AppendU32(emsg, sizeof(emsg), toErr);
        AppendStr(emsg, sizeof(emsg), " ms=");
        AppendU32(emsg, sizeof(emsg), elapsedMs);
        PrintLine(emsg);
        CloseHandle(hIocp);
        ExitProcess(11);
    }

    // 1b. Launch 3 Physical AP Worker Threads all draining hIocp concurrently!
    g_pool = IocpPoolState{};
    g_pool.hIocp = hIocp;
    void* workers[3]{};
    for (int i = 0; i < 3; ++i) {
        workers[i] = CreateThread(nullptr, 0, &IocpApWorkerThread, nullptr, 0u, nullptr);
        if (!workers[i]) {
            PrintLine("[Test 1] FAIL: CreateThread for AP IOCP worker failed!");
            CloseHandle(hIocp);
            ExitProcess(12);
        }
    }
    while (__atomic_load_n(&g_pool.workersReady, __ATOMIC_ACQUIRE) < 3u) {
        __asm__ __volatile__("pause" ::: "memory");
    }

    uint64_t expectedSumKeys = 0, expectedSumBytes = 0;
    for (uint32_t i = 0; i < 12u; ++i) {
        uint64_t k = 0x3900ULL + i;
        uint32_t b = 100u + i;
        auto* fakeOv = reinterpret_cast<MicaOverlapped*>(static_cast<uintptr_t>(0x10000ULL + i));
        expectedSumKeys  += k;
        expectedSumBytes += b;
        if (!PostQueuedCompletionStatus(hIocp, b, k, fakeOv)) {
            PrintLine("[Test 1] FAIL: PostQueuedCompletionStatus failed!");
            ExitProcess(13);
        }
    }
    for (int i = 0; i < 3; ++i) {
        PostQueuedCompletionStatus(hIocp, 0u, IOCP_SHUTDOWN_KEY, nullptr);
    }
    for (int i = 0; i < 3; ++i) {
        WaitForSingleObject(workers[i], INFINITE_MS);
        CloseHandle(workers[i]);
    }

    if (g_pool.itemsProcessed != 12u || g_pool.sumKeys != expectedSumKeys ||
        g_pool.sumBytes != expectedSumBytes || g_pool.badPackets != 0u ||
        (g_pool.apicMask & 0x0Eu) == 0u) {
        char emsg[160]{};
        AppendStr(emsg, sizeof(emsg), "[Test 1] FAIL: items=");
        AppendU32(emsg, sizeof(emsg), g_pool.itemsProcessed);
        AppendStr(emsg, sizeof(emsg), " bad=");
        AppendU32(emsg, sizeof(emsg), g_pool.badPackets);
        AppendStr(emsg, sizeof(emsg), " mask=");
        AppendHex32(emsg, sizeof(emsg), g_pool.apicMask);
        PrintLine(emsg);
        CloseHandle(hIocp);
        ExitProcess(14);
    }

    {
        char ok1[160]{};
        AppendStr(ok1, sizeof(ok1), "[Test 1] 3-Core AP IOCP Thread Pool (12/12 Pkts APIC=");
        AppendHex32(ok1, sizeof(ok1), g_pool.apicMask);
        AppendStr(ok1, sizeof(ok1), " Timeout=");
        AppendU32(ok1, sizeof(ok1), elapsedMs);
        AppendStr(ok1, sizeof(ok1), "ms) PASS!");
        PrintLine(ok1);
    }

    // ------------------------------------------------------------------------
    // Test 2: Offset Async OVERLAPPED Dual-FS (NTFS + Ext4) + Bit-0 Suppress
    // ------------------------------------------------------------------------
    void* hNtfs = CreateFileW(L"C:\\MicaNT\\system.ini", GENERIC_READ, 1u, nullptr, OPEN_EXISTING, 0x40000000u, nullptr);
    void* hExt4 = CreateFileW(L"E:\\hello_ext4.txt",     GENERIC_READ, 1u, nullptr, OPEN_EXISTING, 0x40000000u, nullptr);
    if (hNtfs == reinterpret_cast<void*>(-1) || hExt4 == reinterpret_cast<void*>(-1)) {
        PrintLine("[Test 2] FAIL: Open Dual-FS NTFS/Ext4 files failed!");
        CloseHandle(hIocp);
        ExitProcess(20);
    }

    static constexpr uint64_t KEY_NTFS = 0x4E544653ULL;
    static constexpr uint64_t KEY_EXT4 = 0x45585434ULL;
    if (CreateIoCompletionPort(hNtfs, hIocp, KEY_NTFS, 0u) != hIocp ||
        CreateIoCompletionPort(hExt4, hIocp, KEY_EXT4, 0u) != hIocp) {
        PrintLine("[Test 2] FAIL: Associate NTFS/Ext4 handles with IOCP failed!");
        CloseHandle(hNtfs); CloseHandle(hExt4); CloseHandle(hIocp);
        ExitProcess(21);
    }

    void* hEvNtfs = CreateEventW(nullptr, 1, 0, nullptr);
    void* hEvExt4 = CreateEventW(nullptr, 1, 0, nullptr);
    if (!hEvNtfs || !hEvExt4) {
        PrintLine("[Test 2] FAIL: CreateEventW failed!");
        ExitProcess(22);
    }

    // 2a. NTFS offset=10 async OVERLAPPED read -> MUST signal hEvNtfs AND post KEY_NTFS to IOCP!
    char ntfsBuf[64]{};
    MicaOverlapped ovNtfs{};
    ovNtfs.offset = 10u; // Skips "[MicaNT]\r\n" -> reads "OS=MicaNT Cutler Edition..."!
    ovNtfs.hEvent = reinterpret_cast<uint64_t>(hEvNtfs);
    uint32_t nb = 0;
    if (!ReadFile(hNtfs, ntfsBuf, 32u, &nb, &ovNtfs) && GetLastError() != ERROR_IO_PENDING_VAL) {
        PrintLine("[Test 2] FAIL: Async NTFS ReadFile failed!");
        ExitProcess(23);
    }
    uint32_t resBytes = 0;
    if (!GetOverlappedResult(hNtfs, &ovNtfs, &resBytes, 1) || resBytes != 32u ||
        WaitForSingleObject(hEvNtfs, 0u) != WAIT_OBJECT_0 || !ContainsSubstr(ntfsBuf, "OS=MicaNT")) {
        PrintLine("[Test 2] FAIL: NTFS OVERLAPPED result/event/offset content mismatch!");
        ExitProcess(24);
    }
    uint32_t qBytes = 0;
    uint64_t qKey = 0;
    MicaOverlapped* qOv = nullptr;
    if (!GetQueuedCompletionStatus(hIocp, &qBytes, &qKey, &qOv, 0u) ||
        qKey != KEY_NTFS || qOv != &ovNtfs || qBytes != 32u) {
        PrintLine("[Test 2] FAIL: NTFS IOCP completion packet mismatch!");
        ExitProcess(25);
    }

    // 2b. Ext4 async OVERLAPPED read at offset=32 with bit-0 set on hEvent -> MUST signal hEvExt4 WITHOUT queuing to IOCP!
    char ext4Buf[64]{};
    MicaOverlapped ovExt4{};
    ovExt4.offset = 32u; // Reads "isk 1 (Ext4) mounted by MicaNT R"
    ovExt4.hEvent = reinterpret_cast<uint64_t>(hEvExt4) | 1ULL; // Authentic Win32 IOCP suppression bit!
    if (!ReadFile(hExt4, ext4Buf, 32u, &nb, &ovExt4) && GetLastError() != ERROR_IO_PENDING_VAL) {
        PrintLine("[Test 2] FAIL: Async Ext4 ReadFile failed!");
        ExitProcess(26);
    }
    if (!GetOverlappedResult(hExt4, &ovExt4, &resBytes, 1) || resBytes != 32u ||
        WaitForSingleObject(hEvExt4, 0u) != WAIT_OBJECT_0 || !ContainsSubstr(ext4Buf, "(Ext4)")) {
        PrintLine("[Test 2] FAIL: Ext4 OVERLAPPED result/event mismatch!");
        ExitProcess(27);
    }
    if (GetQueuedCompletionStatus(hIocp, &qBytes, &qKey, &qOv, 0u) != 0 || GetLastError() != WAIT_TIMEOUT_ERR) {
        PrintLine("[Test 2] FAIL: hEvent bit-0 did not suppress IOCP packet!");
        ExitProcess(28);
    }

    CloseHandle(hEvNtfs);
    CloseHandle(hEvExt4);
    CloseHandle(hNtfs);
    CloseHandle(hExt4);
    PrintLine("[Test 2] Dual-FS Offset Async OVERLAPPED (NTFS Off=10 + Ext4 + Bit0 Suppress) PASS!");

    // ------------------------------------------------------------------------
    // Test 3: Genuinely Pending Cross-CR3 Async Pipe Read + CancelIoEx
    // ------------------------------------------------------------------------
    SecurityAttributes sa{};
    sa.nLength        = sizeof(sa);
    sa.bInheritHandle = 1;
    void* hPipeRd = nullptr;
    void* hPipeWr = nullptr;
    if (!CreatePipe(&hPipeRd, &hPipeWr, &sa, 0u)) {
        PrintLine("[Test 3] FAIL: CreatePipe failed!");
        ExitProcess(30);
    }
    static constexpr uint64_t KEY_PIPE = 0x50495045ULL;
    if (CreateIoCompletionPort(hPipeRd, hIocp, KEY_PIPE, 0u) != hIocp) {
        PrintLine("[Test 3] FAIL: Associate Pipe with IOCP failed!");
        ExitProcess(31);
    }

    // 3a. Issue pending ReadFile on EMPTY pipe -> MUST return ERROR_IO_PENDING (997)!
    void* hPipeEv = CreateEventW(nullptr, 1, 0, nullptr);
    char pipeRx[64]{};
    MicaOverlapped ovPipe{};
    ovPipe.hEvent = reinterpret_cast<uint64_t>(hPipeEv);
    if (ReadFile(hPipeRd, pipeRx, 64u, &nb, &ovPipe) != 0 || GetLastError() != ERROR_IO_PENDING_VAL) {
        PrintLine("[Test 3] FAIL: Empty pipe async ReadFile did not return ERROR_IO_PENDING (997)!");
        ExitProcess(32);
    }
    if (GetOverlappedResult(hPipeRd, &ovPipe, &resBytes, 0) != 0 || GetLastError() != ERROR_IO_INCOMPLETE_VAL) {
        PrintLine("[Test 3] FAIL: Non-blocking GetOverlappedResult did not return ERROR_IO_INCOMPLETE (996)!");
        ExitProcess(33);
    }

    // Spawn isolated CR3 child inheriting hPipeWr as STD_OUTPUT_HANDLE to write 25 bytes!
    StartupInfoW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = MICA_STARTF_USESTDHANDLES;
    si.hStdOutput = hPipeWr;
    si.hStdError  = hPipeWr;
    wchar_t writerCmd[] = L"win32_iocp_io_test.exe /pipe-async-writer";
    ProcessInformation wpi{};
    if (!CreateProcessW(
            L"C:\\Windows\\System32\\win32_iocp_io_test.exe", writerCmd,
            nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &wpi)) {
        PrintLine("[Test 3] FAIL: Spawn /pipe-async-writer child failed!");
        ExitProcess(34);
    }

    // Block on IOCP until cross-CR3 child writes and kernel completes pending IRP!
    if (!GetQueuedCompletionStatus(hIocp, &qBytes, &qKey, &qOv, 5000u) ||
        qKey != KEY_PIPE || qOv != &ovPipe || qBytes != 25u ||
        WaitForSingleObject(hPipeEv, 0u) != WAIT_OBJECT_0 ||
        !ContainsSubstr(pipeRx, "MICA-M39-ASYNC-PIPE-IOCP!")) {
        PrintLine("[Test 3] FAIL: Cross-CR3 pending async pipe completion mismatch!");
        ExitProcess(35);
    }
    WaitForSingleObject(wpi.hProcess, INFINITE_MS);
    uint32_t wExit = 99u;
    GetExitCodeProcess(wpi.hProcess, &wExit);
    CloseHandle(wpi.hProcess);
    CloseHandle(wpi.hThread);
    if (wExit != 0u) {
        PrintLine("[Test 3] FAIL: Async pipe writer child non-zero exit!");
        ExitProcess(36);
    }

    // 3b. Issue second pending async ReadFile -> cancel with CancelIoEx -> ERROR_OPERATION_ABORTED (995)!
    void* hCancelEv = CreateEventW(nullptr, 1, 0, nullptr);
    char cancelRx[64]{};
    MicaOverlapped ovCancel{};
    ovCancel.hEvent = reinterpret_cast<uint64_t>(hCancelEv);
    if (ReadFile(hPipeRd, cancelRx, 64u, &nb, &ovCancel) != 0 || GetLastError() != ERROR_IO_PENDING_VAL) {
        PrintLine("[Test 3] FAIL: Second pending pipe read did not return 997!");
        ExitProcess(37);
    }
    if (!CancelIoEx(hPipeRd, &ovCancel)) {
        PrintLine("[Test 3] FAIL: CancelIoEx failed!");
        ExitProcess(38);
    }
    if (WaitForSingleObject(hCancelEv, 0u) != WAIT_OBJECT_0 ||
        GetOverlappedResult(hPipeRd, &ovCancel, &resBytes, 0) != 0 ||
        GetLastError() != ERROR_OPERATION_ABORTED_VAL) {
        PrintLine("[Test 3] FAIL: Cancelled OVERLAPPED did not report ERROR_OPERATION_ABORTED (995)!");
        ExitProcess(39);
    }
    if (GetQueuedCompletionStatus(hIocp, &qBytes, &qKey, &qOv, 0u) != 0 ||
        GetLastError() != ERROR_OPERATION_ABORTED_VAL ||
        qKey != KEY_PIPE || qOv != &ovCancel) {
        PrintLine("[Test 3] FAIL: IOCP did not deliver cancelled completion packet (995)!");
        ExitProcess(40);
    }

    CloseHandle(hPipeEv);
    CloseHandle(hCancelEv);
    CloseHandle(hPipeRd);
    CloseHandle(hPipeWr);
    PrintLine("[Test 3] Cross-CR3 Pending OVERLAPPED Pipe (997->25B IOCP) + CancelIoEx (995) PASS!");

    // ------------------------------------------------------------------------
    // Test 4: Live Ring-0 17-Export WDK .sys Audit (\Device\MicaDiag)
    // ------------------------------------------------------------------------
    MicaWdkAuditReply wdkReply{};
    MicaDeviceIoControlReq ioctl{};
    const char devName[] = "\\Device\\MicaDiag";
    for (size_t i = 0; i < sizeof(devName); ++i) ioctl.deviceName[i] = devName[i];
    ioctl.ioControlCode = MICA_IOCTL_DIAG_WDK_AUDIT;
    ioctl.outputPtr     = reinterpret_cast<uint64_t>(&wdkReply);
    ioctl.outputLength  = static_cast<uint32_t>(sizeof(wdkReply));
    if (!DeviceIoControlMica(&ioctl) ||
        wdkReply.magic != 0x57444B39u ||
        wdkReply.pool2Ok != 1u ||
        wdkReply.irqlBefore != 0u ||
        wdkReply.irqlRaised != 2u ||
        wdkReply.irqlRestored != 0u ||
        wdkReply.dpcExecuted != 1u ||
        wdkReply.dpcIrqlObserved != 2u ||
        wdkReply.dpcMagicArg != 0xD0C39001u ||
        wdkReply.privCheckAllowed != 1u) {
        char emsg[192]{};
        AppendStr(emsg, sizeof(emsg), "[Test 4] FAIL: WDK Audit magic=");
        AppendHex32(emsg, sizeof(emsg), wdkReply.magic);
        AppendStr(emsg, sizeof(emsg), " dpc=");
        AppendU32(emsg, sizeof(emsg), wdkReply.dpcExecuted);
        AppendStr(emsg, sizeof(emsg), " irql=");
        AppendU32(emsg, sizeof(emsg), wdkReply.dpcIrqlObserved);
        AppendStr(emsg, sizeof(emsg), " priv=");
        AppendU32(emsg, sizeof(emsg), wdkReply.privCheckAllowed);
        PrintLine(emsg);
        CloseHandle(hIocp);
        ExitProcess(45);
    }

    PrintLine("[Test 4] 17-Export WDK .sys Ring-0 Audit (ExAllocPool2 + CR8 IRQL 0->2->0 + Driver KDPC + SePriv) PASS!");

    // ------------------------------------------------------------------------
    // Test 5: Zero-Leak IOCP & Async IRP Telemetry Audit
    // ------------------------------------------------------------------------
    CloseHandle(hIocp);

    MicaIoTelemetry tel{};
    if (!QueryIoTelemetryMica(&tel)) {
        PrintLine("[Test 5] FAIL: QueryIoTelemetryMica failed!");
        ExitProcess(50);
    }
    if (tel.activeIocps != 0u || tel.activeIocpHandles != 0u ||
        tel.activeHandleAssocs != 0u || tel.pendingAsyncIrps != 0u ||
        tel.totalPacketsPosted != tel.totalPacketsDequeued ||
        tel.totalPacketsPosted < 18u || tel.totalAsyncIosCompleted < 3u ||
        tel.totalAsyncIosCancelled < 1u || tel.totalOverlappedEventsSignaled < 4u) {
        char emsg[192]{};
        AppendStr(emsg, sizeof(emsg), "[Test 5] FAIL: IoLeak Iocp=");
        AppendU32(emsg, sizeof(emsg), tel.activeIocps);
        AppendStr(emsg, sizeof(emsg), " H=");
        AppendU32(emsg, sizeof(emsg), tel.activeIocpHandles);
        AppendStr(emsg, sizeof(emsg), " A=");
        AppendU32(emsg, sizeof(emsg), tel.activeHandleAssocs);
        AppendStr(emsg, sizeof(emsg), " P=");
        AppendU32(emsg, sizeof(emsg), tel.pendingAsyncIrps);
        AppendStr(emsg, sizeof(emsg), " Pkts=");
        AppendU32(emsg, sizeof(emsg), static_cast<uint32_t>(tel.totalPacketsPosted));
        AppendStr(emsg, sizeof(emsg), "/");
        AppendU32(emsg, sizeof(emsg), static_cast<uint32_t>(tel.totalPacketsDequeued));
        PrintLine(emsg);
        ExitProcess(51);
    }

    {
        char ok5[192]{};
        AppendStr(ok5, sizeof(ok5), "[Test 5] Zero-Leak Io/IOCP Audit PASS! (Iocp=0/0 Pkts=");
        AppendU32(ok5, sizeof(ok5), static_cast<uint32_t>(tel.totalPacketsPosted));
        AppendStr(ok5, sizeof(ok5), "/");
        AppendU32(ok5, sizeof(ok5), static_cast<uint32_t>(tel.totalPacketsDequeued));
        AppendStr(ok5, sizeof(ok5), " Async=");
        AppendU32(ok5, sizeof(ok5), static_cast<uint32_t>(tel.totalAsyncIosCompleted));
        AppendStr(ok5, sizeof(ok5), " Cancel=");
        AppendU32(ok5, sizeof(ok5), static_cast<uint32_t>(tel.totalAsyncIosCancelled));
        AppendStr(ok5, sizeof(ok5), " Ev=");
        AppendU32(ok5, sizeof(ok5), static_cast<uint32_t>(tel.totalOverlappedEventsSignaled));
        AppendStr(ok5, sizeof(ok5), ")");
        PrintLine(ok5);
    }

    PrintLine("[win32_iocp_io_test] ALL MILESTONE 39 IO MANAGER / IOCP / OVERLAPPED / WDK TESTS PASSED!");
    ExitProcess(0);
}
