/**
 * @file win32_scale74_test.cpp
 * @brief Milestone 74 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        ntoskrnl.exe 7-TU Multi-TU Modularization & Singleton Parity,
 *        Dynamic PFN-Backed Overflow VAD Slabs (>64 VADs + Process-Exit Auto-Reclaim),
 *        Scaled Section Objects (128 KiB / 24 Concurrent Sections),
 *        Scaled Kernel File Handles (80 Simultaneous Handles),
 *        Multi-Core AP Parallel Dynamic VAD Burst,
 *        Landmark 224-Export WDK & 512 KiB Big-Pool Audit, & Zero-Leak Telemetry!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/kernel_scale74.hpp"

extern "C" {

struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

// --- Dynamic Imports: kernel32.dll ONLY (0 Direct Syscalls!) ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t sz, uint32_t allocType, uint32_t protect) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t sz, uint32_t freeType) noexcept;
__declspec(dllimport) void*    CreateFileMappingW(void* hFile, void* attrs, uint32_t protect, uint32_t maxHi, uint32_t maxLo, const wchar_t* name) noexcept;
__declspec(dllimport) void*    MapViewOfFile(void* hMap, uint32_t desiredAccess, uint32_t offHi, uint32_t offLo, size_t bytes) noexcept;
__declspec(dllimport) int32_t  UnmapViewOfFile(const void* baseAddr) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags,
    void* env, const wchar_t* cwd, void* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryKernelScale74TelemetryMica(micant::abi::MicaKernelScale74Telemetry* outTel) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

namespace {

static constexpr uint32_t STD_OUTPUT_HANDLE    = 0xFFFFFFF5u;
static constexpr uint32_t GENERIC_READ         = 0x80000000u;
static constexpr uint32_t FILE_SHARE_READ      = 0x00000001u;
static constexpr uint32_t OPEN_EXISTING        = 3u;
static constexpr uint32_t FILE_ATTR_NORMAL     = 0x00000080u;
static constexpr uint32_t MEM_COMMIT_RESERVE   = 0x00003000u;
static constexpr uint32_t MEM_RELEASE          = 0x00008000u;
static constexpr uint32_t PAGE_READWRITE       = 0x00000004u;
static constexpr uint32_t FILE_MAP_ALL_ACCESS  = 0x000F001Fu;

static inline void* InvalidHandle() noexcept {
    return reinterpret_cast<void*>(static_cast<uintptr_t>(-1));
}

static char   s_outBuf[512]{};
static size_t s_outLen = 0u;
static void AppCh(char c) noexcept { if (s_outLen + 1u < sizeof(s_outBuf)) s_outBuf[s_outLen++] = c; }
static void AppStr(const char* s) noexcept { while (*s) AppCh(*s++); }
static void Flush(void* hOut) noexcept {
    if (s_outLen > 0u) {
        uint32_t wr = 0u;
        WriteFile(hOut, s_outBuf, static_cast<uint32_t>(s_outLen), &wr, nullptr);
        s_outLen = 0u;
    }
}
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{}; size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u) AppCh(tmp[--n]);
}
static void AppHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (uint32_t i = 0u; i < digits; ++i) AppCh(kHex[(v >> ((digits - 1u - i) * 4u)) & 0xFu]);
}
static bool WContains(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == 0) return true;
    }
    return false;
}
static bool ContainsStr(const char* hay, size_t hayLen, const char* needle) noexcept {
    size_t nLen = 0u; while (needle[nLen]) ++nLen;
    if (nLen == 0u || hayLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hayLen; ++i) {
        bool m = true;
        for (size_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { m = false; break; }
        if (m) return true;
    }
    return false;
}

struct ApVadWorkerCtx {
    uint32_t workerTag;
    volatile uint32_t cpuId;
    volatile uint32_t allocCount;
    volatile uint32_t ok;
};

static uint32_t ApVadBurstWorker(void* param) noexcept {
    auto* ctx = static_cast<ApVadWorkerCtx*>(param);
    if (!ctx) return 1u;
    ctx->cpuId = GetCurrentProcessorNumber();

    static constexpr uint32_t kBurst = 40u;
    void* ptrs[kBurst]{};
    bool allOk = true;
    uint32_t count = 0u;

    for (uint32_t i = 0u; i < kBurst; ++i) {
        void* p = VirtualAlloc(nullptr, 4096u, MEM_COMMIT_RESERVE, PAGE_READWRITE);
        if (!p) { allOk = false; break; }
        ptrs[i] = p;
        ++count;
        uint64_t pat = (static_cast<uint64_t>(ctx->workerTag) << 32) | (static_cast<uint64_t>(i) * 0x9E3779B1ULL);
        auto* q = static_cast<volatile uint64_t*>(p);
        q[0] = pat;
        q[511] = ~pat;
    }

    for (uint32_t i = 0u; i < count; ++i) {
        uint64_t pat = (static_cast<uint64_t>(ctx->workerTag) << 32) | (static_cast<uint64_t>(i) * 0x9E3779B1ULL);
        auto* q = static_cast<volatile uint64_t*>(ptrs[i]);
        if (q[0] != pat || q[511] != ~pat) allOk = false;
    }

    for (uint32_t i = 0u; i < count; ++i) {
        if (VirtualFree(ptrs[i], 0u, MEM_RELEASE) == 0) allOk = false;
    }

    ctx->allocCount = count;
    ctx->ok = (allOk && count == kBurst) ? 1u : 0u;
    return ctx->ok ? 0u : 2u;
}

static void RunVadLeakChildMode() noexcept {
    // Allocate 96 distinct 4 KiB VADs (spilling into 2 PFN-backed overflow slabs!) and intentionally exit without freeing!
    static constexpr uint32_t kLeakVads = 96u;
    uint32_t okCount = 0u;
    for (uint32_t i = 0u; i < kLeakVads; ++i) {
        void* p = VirtualAlloc(nullptr, 4096u, MEM_COMMIT_RESERVE, PAGE_READWRITE);
        if (!p) break;
        *static_cast<volatile uint64_t*>(p) = 0x74BAD00000000000ULL | i;
        ++okCount;
    }
    ExitProcess(okCount == kLeakVads ? 0x74u : 0xEEu);
}

} // namespace

void mainCRTStartup() noexcept {
    const wchar_t* cmdLine = GetCommandLineW();
    if (WContains(cmdLine, L"/vad-leak")) {
        RunVadLeakChildMode();
        return;
    }

    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    AppStr("=== [MILESTONE 74] Multi-TU Kernel (7 TUs) + Dynamic PFN VAD Slabs + Scaled Tables + 224-WDK ===\r\n");
    Flush(hOut);

    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Multi-TU Kernel Linkage & Singleton Parity (7 TUs, mask == 0x7F)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaKernelScale74Telemetry tel{};
        int32_t qOk = QueryKernelScale74TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_SCALE74_MAGIC &&
                   tel.kernelTuCount == micant::abi::MICA_KERNEL_MODULAR_TU_COUNT &&
                   tel.singletonParityMask == micant::abi::MICA_KERNEL_MODULAR_TU_MASK &&
                   tel.vadBaseCapacity == 64u &&
                   tel.vadMaxCapacity == 576u &&
                   tel.procMaxSlots == 64u &&
                   tel.fileHandleMaxSlots == 256u &&
                   tel.sectionMaxSlots == 64u &&
                   tel.sectionMaxPages == 64u &&
                   tel.sectionMaxHandles == 128u &&
                   tel.sectionMaxViews == 128u &&
                   tel.poolDynSlabsMax == 128u &&
                   tel.poolBigMaxBytes == 2097152u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Multi-TU Kernel Linkage & Singleton Parity (TUs=");
        AppDec(tel.kernelTuCount); AppStr(" parity="); AppHex(tel.singletonParityMask, 2u);
        AppStr(" vadMax="); AppDec(tel.vadMaxCapacity); AppStr(" procs="); AppDec(tel.procMaxSlots);
        AppStr(" files="); AppDec(tel.fileHandleMaxSlots); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 2: Dynamic PFN-Backed VAD Scaling (160 Simultaneous VADs > 64 Cap!)
    // ------------------------------------------------------------------------
    {
        static constexpr uint32_t kNumVads = 160u;
        void* vads[kNumVads]{};
        uint32_t allocated = 0u;
        bool rwOk = true;
        bool freeOk = true;

        for (uint32_t i = 0u; i < kNumVads; ++i) {
            void* p = VirtualAlloc(nullptr, 4096u, MEM_COMMIT_RESERVE, PAGE_READWRITE);
            if (!p) break;
            vads[i] = p;
            ++allocated;
            uint64_t sig = 0x7400000000000000ULL | (static_cast<uint64_t>(i) * 0x10001ULL + 0x55ULL);
            auto* q = static_cast<volatile uint64_t*>(p);
            q[0]   = sig;
            q[511] = sig ^ 0xA5A5A5A55A5A5A5AULL;
        }

        micant::abi::MicaKernelScale74Telemetry tMid{};
        QueryKernelScale74TelemetryMica(&tMid);

        for (uint32_t i = 0u; i < allocated; ++i) {
            uint64_t sig = 0x7400000000000000ULL | (static_cast<uint64_t>(i) * 0x10001ULL + 0x55ULL);
            auto* q = static_cast<volatile uint64_t*>(vads[i]);
            if (q[0] != sig || q[511] != (sig ^ 0xA5A5A5A55A5A5A5AULL)) rwOk = false;
        }
        for (uint32_t i = 0u; i < allocated; ++i) {
            if (VirtualFree(vads[i], 0u, MEM_RELEASE) == 0) freeOk = false;
        }

        micant::abi::MicaKernelScale74Telemetry tAfter{};
        QueryKernelScale74TelemetryMica(&tAfter);

        bool ok = (allocated == kNumVads && rwOk && freeOk &&
                   tMid.vadExtPagesActive >= 2u &&
                   tAfter.vadExtPagesActive == 0u &&
                   tAfter.vadExtPagesPeak >= 2u &&
                   tAfter.vadExtPagesAllocTotal >= 2u &&
                   tAfter.vadExtPagesFreedTotal == tAfter.vadExtPagesAllocTotal);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Dynamic PFN-Backed VAD Scaling (alloc=");
        AppDec(allocated); AppStr("/160 midExt="); AppDec(tMid.vadExtPagesActive);
        AppStr(" afterExt="); AppDec(tAfter.vadExtPagesActive);
        AppStr(" peak="); AppDec(tAfter.vadExtPagesPeak); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 3: Process-Exit Overflow VAD Auto-Reclaim (/vad-leak child -> 96 VADs)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaKernelScale74Telemetry tBefore{}, tAfter{};
        QueryKernelScale74TelemetryMica(&tBefore);

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        uint32_t exitCode = 0u;
        wchar_t childCmd[] = L"C:\\Windows\\System32\\win32_scale74_test.exe /vad-leak";
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_scale74_test.exe", childCmd,
                           nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
            WaitForSingleObject(pi.hProcess, 15000u);
            GetExitCodeProcess(pi.hProcess, &exitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        QueryKernelScale74TelemetryMica(&tAfter);
        uint32_t deltaAlloc = (tAfter.vadExtPagesAllocTotal >= tBefore.vadExtPagesAllocTotal)
            ? (tAfter.vadExtPagesAllocTotal - tBefore.vadExtPagesAllocTotal) : 0u;
        uint32_t deltaFreed = (tAfter.vadExtPagesFreedTotal >= tBefore.vadExtPagesFreedTotal)
            ? (tAfter.vadExtPagesFreedTotal - tBefore.vadExtPagesFreedTotal) : 0u;

        bool ok = (exitCode == 0x74u &&
                   deltaAlloc >= 1u &&
                   deltaFreed == deltaAlloc &&
                   tAfter.vadExtPagesActive == 0u &&
                   tAfter.vadExtPagesFreedTotal == tAfter.vadExtPagesAllocTotal);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Process-Exit Overflow VAD Auto-Reclaim (exit=");
        AppHex(exitCode, 2u); AppStr(" extAlloc=+"); AppDec(deltaAlloc);
        AppStr(" extFreed=+"); AppDec(deltaFreed);
        AppStr(" active="); AppDec(tAfter.vadExtPagesActive); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 4: Scaled Section Objects (128 KiB 32-Page Section & 24 Simultaneous!)
    // ------------------------------------------------------------------------
    {
        static constexpr uint32_t kNumSecs = 24u;
        void* hSecs[kNumSecs]{};
        void* views[kNumSecs]{};
        uint32_t created = 0u;
        bool dataOk = true;
        bool cleanOk = true;

        for (uint32_t i = 0u; i < kNumSecs; ++i) {
            wchar_t secName[32] = L"Global\\M74Sec00";
            secName[13] = static_cast<wchar_t>(L'0' + (i / 10u));
            secName[14] = static_cast<wchar_t>(L'0' + (i % 10u));
            uint32_t secBytes = (i == 0u) ? 131072u /* 128 KiB = 32 pages! */ : 4096u;
            void* hm = CreateFileMappingW(InvalidHandle(), nullptr, PAGE_READWRITE, 0u, secBytes, secName);
            if (!hm) break;
            void* v = MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0u, 0u, secBytes);
            if (!v) { CloseHandle(hm); break; }
            hSecs[i] = hm;
            views[i] = v;
            ++created;

            if (i == 0u) {
                auto* b = static_cast<volatile uint64_t*>(v);
                for (uint32_t pg = 0u; pg < 32u; ++pg) {
                    b[pg * 512u]       = 0x7412800000000000ULL | pg;
                    b[pg * 512u + 511] = 0xCAFE740000000000ULL | pg;
                }
            } else {
                *static_cast<volatile uint64_t*>(v) = 0x745EC00000000000ULL | i;
            }
        }

        if (created == kNumSecs) {
            auto* b0 = static_cast<volatile uint64_t*>(views[0]);
            for (uint32_t pg = 0u; pg < 32u; ++pg) {
                if (b0[pg * 512u] != (0x7412800000000000ULL | pg) ||
                    b0[pg * 512u + 511] != (0xCAFE740000000000ULL | pg)) {
                    dataOk = false;
                }
            }
            for (uint32_t i = 1u; i < kNumSecs; ++i) {
                if (*static_cast<volatile uint64_t*>(views[i]) != (0x745EC00000000000ULL | i)) {
                    dataOk = false;
                }
            }
        } else {
            dataOk = false;
        }

        for (uint32_t i = 0u; i < created; ++i) {
            if (UnmapViewOfFile(views[i]) == 0) cleanOk = false;
            if (CloseHandle(hSecs[i]) == 0) cleanOk = false;
        }

        bool ok = (created == kNumSecs && dataOk && cleanOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Scaled Section Objects (secs=");
        AppDec(created); AppStr("/24 bigSecKiB=128 dataOk=");
        AppDec(dataOk ? 1u : 0u); AppStr(" clean="); AppDec(cleanOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 5: Scaled Kernel File Handles (80 Simultaneous Handles > 64 Cap!)
    // ------------------------------------------------------------------------
    {
        static constexpr uint32_t kNumFiles = 80u;
        void* handles[kNumFiles]{};
        uint32_t opened = 0u;
        for (uint32_t i = 0u; i < kNumFiles; ++i) {
            void* h = CreateFileW(L"C:\\README.txt", GENERIC_READ, FILE_SHARE_READ,
                                  nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
            if (!h || h == InvalidHandle()) break;
            handles[i] = h;
            ++opened;
        }

        char buf0[128]{}, bufLast[128]{};
        uint32_t nr0 = 0u, nrLast = 0u;
        bool readOk = false;
        if (opened == kNumFiles) {
            int32_t r0 = ReadFile(handles[0], buf0, 64u, &nr0, nullptr);
            int32_t rL = ReadFile(handles[kNumFiles - 1u], bufLast, 64u, &nrLast, nullptr);
            readOk = (r0 != 0 && rL != 0 && nr0 >= 16u && nrLast == nr0 &&
                      ContainsStr(buf0, nr0, "MicaNT") &&
                      ContainsStr(bufLast, nrLast, "MicaNT"));
        }

        bool closeOk = true;
        for (uint32_t i = 0u; i < opened; ++i) {
            if (CloseHandle(handles[i]) == 0) closeOk = false;
        }

        bool ok = (opened == kNumFiles && readOk && closeOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Scaled Kernel File Handles (opened=");
        AppDec(opened); AppStr("/80 readBytes="); AppDec(nrLast);
        AppStr(" closeOk="); AppDec(closeOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 6: Multi-Core AP Parallel Dynamic VAD Burst (2 AP Workers + BSP)
    // ------------------------------------------------------------------------
    {
        ApVadWorkerCtx w1{ 0x7401u, 0u, 0u, 0u };
        ApVadWorkerCtx w2{ 0x7402u, 0u, 0u, 0u };
        uint32_t tid1 = 0u, tid2 = 0u;
        void* th1 = CreateThread(nullptr, 0u, &ApVadBurstWorker, &w1, 0u, &tid1);
        void* th2 = CreateThread(nullptr, 0u, &ApVadBurstWorker, &w2, 0u, &tid2);

        // Simultaneously hammer dynamic VAD table from BSP while AP workers run!
        ApVadWorkerCtx wBsp{ 0x7400u, 0u, 0u, 0u };
        ApVadBurstWorker(&wBsp);

        if (th1) { WaitForSingleObject(th1, 15000u); CloseHandle(th1); }
        if (th2) { WaitForSingleObject(th2, 15000u); CloseHandle(th2); }

        micant::abi::MicaKernelScale74Telemetry tAfter{};
        QueryKernelScale74TelemetryMica(&tAfter);

        bool apUsed = (w1.cpuId != 0u || w2.cpuId != 0u);
        bool ok = (th1 != nullptr && th2 != nullptr &&
                   w1.ok == 1u && w2.ok == 1u && wBsp.ok == 1u &&
                   apUsed && tAfter.vadExtPagesActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Multi-Core AP Parallel Dynamic VAD Burst (cpus=");
        AppDec(wBsp.cpuId); AppStr(","); AppDec(w1.cpuId); AppStr(","); AppDec(w2.cpuId);
        AppStr(" activeExt="); AppDec(tAfter.vadExtPagesActive); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 224-Export WDK & 512 KiB Big-Pool Audit (IOCTL 0x002200F0)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaScale74WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) io.deviceName[i] = kDev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_SCALE74_WDK_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&io);

        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_SCALE74_MAGIC &&
                   rep.exportsTested == 8u &&
                   rep.poolZero512kOk == 1u &&
                   rep.queryBlockSizeBytes >= 524288u &&
                   rep.mdlAllocPagesOk == 1u &&
                   rep.mdlFreePagesOk == 1u &&
                   rep.interruptTimeOk == 1u &&
                   rep.cycleTimeOk == 1u &&
                   rep.popcntResult == 32u &&
                   rep.wdkTotalExports >= 224u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 224-Export WDK & 512 KiB Pool Audit (exports=");
        AppDec(rep.wdkTotalExports); AppStr(" blkSz="); AppDec(rep.queryBlockSizeBytes);
        AppStr(" mdl="); AppDec(rep.mdlAllocPagesOk && rep.mdlFreePagesOk ? 1u : 0u);
        AppStr(" popcnt="); AppDec(rep.popcntResult); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M74 Scaling Telemetry (SSN 0x105)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaKernelScale74Telemetry tel{};
        int32_t tOk = QueryKernelScale74TelemetryMica(&tel);
        bool ok = (tOk != 0 &&
                   tel.magic == micant::abi::MICA_SCALE74_MAGIC &&
                   tel.kernelTuCount == 7u &&
                   tel.singletonParityMask == 0x7Fu &&
                   tel.vadExtPagesActive == 0u &&
                   tel.vadExtPagesPeak >= 2u &&
                   tel.vadExtPagesAllocTotal >= 3u &&
                   tel.vadExtPagesFreedTotal == tel.vadExtPagesAllocTotal &&
                   tel.wdkScaleCalls >= 8u &&
                   tel.wdkExportCount >= 224u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M74 Scaling Telemetry (TUs=");
        AppDec(tel.kernelTuCount); AppStr(" parity="); AppHex(tel.singletonParityMask, 2u);
        AppStr(" extAct="); AppDec(tel.vadExtPagesActive);
        AppStr(" extAlloc/Freed="); AppDec(tel.vadExtPagesAllocTotal); AppStr("/"); AppDec(tel.vadExtPagesFreedTotal);
        AppStr(" wdkCalls="); AppDec(tel.wdkScaleCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount); AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 74] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    Flush(hOut);
    ExitProcess(passed == 8u ? 0u : 1u);
}

} // extern "C"
