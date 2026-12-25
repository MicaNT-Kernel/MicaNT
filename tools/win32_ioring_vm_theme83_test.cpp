/**
 * @file win32_ioring_vm_theme83_test.cpp
 * @brief Milestone 83 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        Windows 11 Ring-0 IoRing (Async SQE/CQE Batch NTFS I/O + Ob Completion Event),
 *        Windows 10/11 Extended VM Placeholders (VirtualAlloc2 / MapViewOfFile3 Ring-Buffer Alias / Coalesce),
 *        OfferVirtualMemory / ReclaimVirtualMemory / DiscardVirtualMemory,
 *        Sovereign shcore.dll (45th Known DLL: DPI Awareness + Heap COM IStream),
 *        Sovereign uxtheme.dll (46th Known DLL: Visual Styles + DPI-Scaled Part Metrics),
 *        Unmodified Retail C++23 Utility (Exit=0x83),
 *        4-Core AP Concurrency & Dual 0x7C/0x7E Exit Auto-Reclaim,
 *        Landmark 296-Export Unique WDK Audit (micadiag.sys 292 IAT, IOCTL 0x00220114),
 *        and Zero-Leak M83 Ring-0 Telemetry (46 Known DLLs, 61 API-Sets, 296 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ioring_vm_theme83.hpp"

extern "C" {

static constexpr uint32_t STD_OUT_H      = static_cast<uint32_t>(-11);
static constexpr uint32_t STARTF_STDHAND = 0x00000100u;
static constexpr uint32_t WAIT_INF       = 0xFFFFFFFFu;

struct SecurityAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb; uint32_t pad0; wchar_t* lpReserved; wchar_t* lpDesktop; wchar_t* lpTitle;
    uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize;
    uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags;
    uint16_t wShowWindow; uint16_t cbReserved2; uint32_t pad1; uint8_t* lpReserved2;
    void* hStdInput; void* hStdOutput; void* hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct TestIoRingCreateFlags { uint32_t Required; uint32_t Advisory; };
struct TestIoRingHandleRef {
    uint32_t Kind; uint32_t Pad;
    union { void* Handle; uint32_t Index; } Handle;
};
struct TestIoRingBufferRef {
    uint32_t Kind; uint32_t Pad;
    union { void* Address; struct { uint32_t BufferIndex; uint32_t Offset; } IndexAndOffset; } Buffer;
};
struct TestIoRingBufferInfo { void* Address; uint32_t Length; uint32_t Pad; };
struct TestSize { int32_t cx; int32_t cy; };

struct TestStatStg {
    wchar_t* pwcsName; uint32_t type; uint32_t pad0; uint64_t cbSize;
    uint64_t mtime; uint64_t ctime; uint64_t atime;
    uint32_t grfMode; uint32_t grfLocksSupported; uint8_t clsid[16];
    uint32_t grfStateBits; uint32_t reserved;
};
struct TestIStream;
struct TestIStreamVtbl {
    int32_t  (*QueryInterface)(TestIStream*, const void*, void**) noexcept;
    uint32_t (*AddRef)(TestIStream*) noexcept;
    uint32_t (*Release)(TestIStream*) noexcept;
    int32_t  (*Read)(TestIStream*, void*, uint32_t, uint32_t*) noexcept;
    int32_t  (*Write)(TestIStream*, const void*, uint32_t, uint32_t*) noexcept;
    int32_t  (*Seek)(TestIStream*, int64_t, uint32_t, uint64_t*) noexcept;
    int32_t  (*SetSize)(TestIStream*, uint64_t) noexcept;
    int32_t  (*CopyTo)(TestIStream*, void*, uint64_t, uint64_t*, uint64_t*) noexcept;
    int32_t  (*Commit)(TestIStream*, uint32_t) noexcept;
    int32_t  (*Revert)(TestIStream*) noexcept;
    int32_t  (*LockRegion)(TestIStream*, uint64_t, uint64_t, uint32_t) noexcept;
    int32_t  (*UnlockRegion)(TestIStream*, uint64_t, uint64_t, uint32_t) noexcept;
    int32_t  (*Stat)(TestIStream*, TestStatStg*, uint32_t) noexcept;
    int32_t  (*Clone)(TestIStream*, void**) noexcept;
};
struct TestIStream { const TestIStreamVtbl* lpVtbl; };

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll imports
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) void*    CreateFileA(const char*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  DeleteFileA(const char*) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) void*    CreateEventW(void*, int32_t, int32_t, const wchar_t*) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecurityAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inherit,
    uint32_t flags, void* env, const wchar_t* cwd, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void*, size_t, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void*, size_t, uint32_t) noexcept;
__declspec(dllimport) void*    CreateFileMappingW(void*, void*, uint32_t, uint32_t, uint32_t, const wchar_t*) noexcept;
__declspec(dllimport) int32_t  UnmapViewOfFile(const void*) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryIoRingVmTheme83TelemetryMica(micant::abi::MicaIoRingVmTheme83Telemetry* outTel) noexcept;

// Windows 11 IoRing & Extended VM kernel32.dll exports
__declspec(dllimport) int32_t  QueryIoRingCapabilities(micant::abi::MicaIoRingCaps* caps) noexcept;
__declspec(dllimport) int32_t  IsIoRingOpSupported(void* ring, uint32_t op) noexcept;
__declspec(dllimport) int32_t  CreateIoRing(uint32_t ver, TestIoRingCreateFlags flags, uint32_t sq, uint32_t cq, void** h) noexcept;
__declspec(dllimport) int32_t  GetIoRingInfo(void* ring, micant::abi::MicaIoRingInfo* info) noexcept;
__declspec(dllimport) int32_t  CloseIoRing(void* ring) noexcept;
__declspec(dllimport) int32_t  SetIoRingCompletionEvent(void* ring, void* hEvent) noexcept;
__declspec(dllimport) int32_t  BuildIoRingRegisterFileHandles(void* ring, uint32_t count, void* const* handles, uintptr_t userData) noexcept;
__declspec(dllimport) int32_t  BuildIoRingRegisterBuffers(void* ring, uint32_t count, const void* bufs, uintptr_t userData) noexcept;
__declspec(dllimport) int32_t  BuildIoRingReadFile(void* ring, TestIoRingHandleRef f, TestIoRingBufferRef b, uint32_t len, uint64_t off, uintptr_t ud, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  BuildIoRingWriteFile(void* ring, TestIoRingHandleRef f, TestIoRingBufferRef b, uint32_t len, uint64_t off, uint32_t wf, uintptr_t ud, uint32_t sf) noexcept;
__declspec(dllimport) int32_t  BuildIoRingFlushFile(void* ring, TestIoRingHandleRef f, uint32_t fm, uintptr_t ud, uint32_t sf) noexcept;
__declspec(dllimport) int32_t  SubmitIoRing(void* ring, uint32_t waitOps, uint32_t ms, uint32_t* sub) noexcept;
__declspec(dllimport) int32_t  PopIoRingCompletion(void* ring, micant::abi::MicaIoRingCqe* cqe) noexcept;
__declspec(dllimport) void*    VirtualAlloc2(void* proc, void* base, size_t sz, uint32_t allocType, uint32_t prot, void* ext, uint32_t cnt) noexcept;
__declspec(dllimport) void*    MapViewOfFile3(void* hMap, void* proc, void* base, uint64_t off, size_t sz, uint32_t allocType, uint32_t prot, void* ext, uint32_t cnt) noexcept;
__declspec(dllimport) uint32_t OfferVirtualMemory(void* va, size_t sz, uint32_t prio) noexcept;
__declspec(dllimport) uint32_t ReclaimVirtualMemory(const void* va, size_t sz) noexcept;
__declspec(dllimport) uint32_t DiscardVirtualMemory(void* va, size_t sz) noexcept;

// Sovereign shcore.dll (45th Known DLL)
__declspec(dllimport) int32_t  SetProcessDpiAwareness(uint32_t value) noexcept;
__declspec(dllimport) int32_t  GetProcessDpiAwareness(void* hProc, uint32_t* value) noexcept;
__declspec(dllimport) int32_t  GetDpiForMonitor(void* hMon, uint32_t dpiType, uint32_t* dpiX, uint32_t* dpiY) noexcept;
__declspec(dllimport) int32_t  GetScaleFactorForMonitor(void* hMon, uint32_t* pScale) noexcept;
__declspec(dllimport) uint32_t GetScaleFactorForDevice(uint32_t devType) noexcept;
__declspec(dllimport) void*    SHCreateMemStream(const uint8_t* pInit, uint32_t cbInit) noexcept;

// Sovereign uxtheme.dll (46th Known DLL)
__declspec(dllimport) int32_t  IsThemeActive() noexcept;
__declspec(dllimport) int32_t  IsAppThemed() noexcept;
__declspec(dllimport) void*    OpenThemeData(void* hwnd, const wchar_t* cls) noexcept;
__declspec(dllimport) void*    OpenThemeDataForDpi(void* hwnd, const wchar_t* cls, uint32_t dpi) noexcept;
__declspec(dllimport) int32_t  CloseThemeData(void* hTheme) noexcept;
__declspec(dllimport) int32_t  GetCurrentThemeName(wchar_t* fn, int32_t fnCap, wchar_t* col, int32_t colCap, wchar_t* sz, int32_t szCap) noexcept;
__declspec(dllimport) int32_t  GetThemeColor(void* hTheme, int32_t part, int32_t state, int32_t prop, uint32_t* outCol) noexcept;
__declspec(dllimport) int32_t  GetThemeMetric(void* hTheme, void* hdc, int32_t part, int32_t state, int32_t prop, int32_t* outVal) noexcept;
__declspec(dllimport) int32_t  GetThemePartSize(void* hTheme, void* hdc, int32_t part, int32_t state, void* rc, uint32_t eSz, TestSize* outSz) noexcept;
__declspec(dllimport) int32_t  DrawThemeBackground(void* hTheme, void* hdc, int32_t part, int32_t state, const void* rc, const void* clip) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static inline void* InvHandle() noexcept { return reinterpret_cast<void*>(static_cast<uintptr_t>(-1)); }

static void FlushLine() noexcept {
    if (g_hOut && g_lineLen > 0u) {
        uint32_t wr = 0u;
        (void)WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
        g_lineLen = 0u;
    }
}
static void AppCh(char c) noexcept {
    if (g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = c;
    if (c == '\n') FlushLine();
}
static void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s) AppCh(*s++);
}
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0u) { AppCh('0'); return; }
    while (v > 0u && n < 23) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
    while (n > 0) AppCh(tmp[--n]);
}
static void AppHex32(uint32_t v) noexcept {
    static constexpr char kH[] = "0123456789ABCDEF";
    for (int s = 28; s >= 0; s -= 4) AppCh(kH[(v >> s) & 0xFu]);
}
static bool ContainsAscii(const char* hay, uint32_t hayLen, const char* needle) noexcept {
    uint32_t nLen = 0u;
    while (needle[nLen]) ++nLen;
    if (nLen == 0u || nLen > hayLen) return false;
    for (uint32_t i = 0u; i + nLen <= hayLen; ++i) {
        bool eq = true;
        for (uint32_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { eq = false; break; }
        if (eq) return true;
    }
    return false;
}
static bool ContainsWide(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}
static bool RunChildCapture(
    const wchar_t* appPath, wchar_t* cmdLine, uint32_t* outExit,
    char* outBuf, uint32_t outCap, uint32_t* outLen
) noexcept {
    *outExit = 0xFFFFFFFFu;
    *outLen = 0u;
    void* hRd = nullptr;
    void* hWr = nullptr;
    SecurityAttr sa{ sizeof(SecurityAttr), nullptr, 1 };
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = STARTF_STDHAND;
    si.hStdOutput = hWr;
    si.hStdError  = hWr;
    ProcessInfo pi{};
    int32_t ok = CreateProcessW(appPath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    (void)CloseHandle(hWr);
    if (!ok) {
        (void)CloseHandle(hRd);
        return false;
    }
    uint32_t tot = 0u;
    while (tot + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + tot, outCap - 1u - tot, &got, nullptr) || got == 0u) break;
        tot += got;
    }
    outBuf[tot] = '\0';
    *outLen = tot;
    (void)WaitForSingleObject(pi.hProcess, WAIT_INF);
    (void)GetExitCodeProcess(pi.hProcess, outExit);
    (void)CloseHandle(pi.hThread);
    (void)CloseHandle(pi.hProcess);
    (void)CloseHandle(hRd);
    return true;
}

struct ApWorker83Ctx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApM83Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorker83Ctx*>(param);
    void* ring = nullptr;
    TestIoRingCreateFlags fl{0u, 0u};
    int32_t hr1 = CreateIoRing(micant::abi::MICA_IORING_VERSION_3, fl, 8u, 16u, &ring);
    micant::abi::MicaIoRingInfo info{};
    int32_t hr2 = (hr1 == 0 && ring) ? GetIoRingInfo(ring, &info) : -1;
    uint32_t sub = 0u;
    int32_t hr3 = (hr1 == 0 && ring) ? SubmitIoRing(ring, 0u, 0u, &sub) : -1;
    int32_t hr4 = (hr1 == 0 && ring) ? CloseIoRing(ring) : -1;

    void* ht = OpenThemeDataForDpi(nullptr, L"BUTTON", 96u + ctx->id * 24u);
    uint32_t col = 0u;
    int32_t hr5 = ht ? GetThemeColor(ht, 1, 1, 3803, &col) : -1;
    int32_t hr6 = ht ? DrawThemeBackground(ht, nullptr, 1, 1, nullptr, nullptr) : -1;
    int32_t hr7 = ht ? CloseThemeData(ht) : -1;

    void* ph = VirtualAlloc2(nullptr, nullptr, 65536u, 0x00002000u | micant::abi::MICA_MEM_RESERVE_PLACEHOLDER, 0x01u, nullptr, 0u);
    int32_t fOk = ph ? VirtualFree(ph, 0u, 0x00008000u) : 0;

    bool good = (hr1 == 0 && hr2 == 0 && info.ioRingVersion == 300u && hr3 == 0 && hr4 == 0 &&
                 ht != nullptr && hr5 == 0 && col != 0u && hr6 == 0 && hr7 == 0 && ph != nullptr && fOk != 0);
    __atomic_store_n(&ctx->ok, good ? 1u : 0u, __ATOMIC_RELEASE);
    return good ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Child leak-reclamation helper mode: intentionally leaks 2 0x7C IoRings + 2 0x7E HTHEMEs!
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && ContainsWide(cmdLine, L"/m83-leak")) {
        void* r1 = nullptr;
        void* r2 = nullptr;
        TestIoRingCreateFlags fl{0u, 0u};
        (void)CreateIoRing(micant::abi::MICA_IORING_VERSION_3, fl, 8u, 16u, &r1);
        (void)CreateIoRing(micant::abi::MICA_IORING_VERSION_3, fl, 8u, 16u, &r2);
        (void)OpenThemeData(nullptr, L"BUTTON");
        (void)OpenThemeDataForDpi(nullptr, L"EDIT", 144u);
        ExitProcess(0x83u);
    }

    AppStr("=== [MILESTONE 83] Windows 11 IoRing + Extended VM Placeholders + shcore.dll (45) + uxtheme.dll (46) + 296-WDK Suite ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Windows 11 Ring-0 IoRing (Caps, Ob Completion Event, Registered File/Buf NTFS Write/Flush/Read)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaIoRingCaps caps{};
        int32_t hrCaps = QueryIoRingCapabilities(&caps);
        void* ring = nullptr;
        TestIoRingCreateFlags fl{0u, 0u};
        int32_t hrCr = CreateIoRing(micant::abi::MICA_IORING_VERSION_3, fl, 16u, 32u, &ring);
        micant::abi::MicaIoRingInfo info{};
        int32_t hrInfo = (hrCr == 0 && ring) ? GetIoRingInfo(ring, &info) : -1;
        int32_t opSup  = (ring != nullptr) ? IsIoRingOpSupported(ring, micant::abi::MICA_IORING_OP_WRITE) : 0;

        void* hEv = CreateEventW(nullptr, 1, 0, nullptr);
        int32_t hrEv = (ring && hEv) ? SetIoRingCompletionEvent(ring, hEv) : -1;

        void* hFile = CreateFileA("C:\\ioring83_test.bin", 0xC0000000u, 0u, nullptr, 2u, 0x80u, nullptr);
        alignas(64) uint8_t slab[512]{};
        static constexpr char kPayload[] = "MicaNT-M83-IoRing-Live-NTFS-DMA-Batch-OK!";
        static constexpr uint32_t kPayLen = sizeof(kPayload) - 1u;
        for (uint32_t i = 0u; i < kPayLen; ++i) slab[i] = static_cast<uint8_t>(kPayload[i]);

        void* regF[1] = { hFile };
        TestIoRingBufferInfo regB[1] = { { slab, sizeof(slab), 0u } };
        TestIoRingHandleRef fRef{}; fRef.Kind = micant::abi::MICA_IORING_REF_REGISTERED; fRef.Handle.Index = 0u;
        TestIoRingBufferRef wRef{}; wRef.Kind = micant::abi::MICA_IORING_REF_REGISTERED; wRef.Buffer.IndexAndOffset = {0u, 0u};
        TestIoRingBufferRef rRef{}; rRef.Kind = micant::abi::MICA_IORING_REF_REGISTERED; rRef.Buffer.IndexAndOffset = {0u, 256u};

        int32_t q1 = (ring && hFile != InvHandle()) ? BuildIoRingRegisterFileHandles(ring, 1u, regF, 0xA01u) : -1;
        int32_t q2 = (q1 == 0) ? BuildIoRingRegisterBuffers(ring, 1u, regB, 0xA02u) : -1;
        int32_t q3 = (q2 == 0) ? BuildIoRingWriteFile(ring, fRef, wRef, kPayLen, 0ULL, 0u, 0xA03u, 0u) : -1;
        int32_t q4 = (q3 == 0) ? BuildIoRingFlushFile(ring, fRef, 0u, 0xA04u, 0u) : -1;
        int32_t q5 = (q4 == 0) ? BuildIoRingReadFile(ring, fRef, rRef, kPayLen, 0ULL, 0xA05u, 0u) : -1;

        uint32_t sub = 0u;
        int32_t hrSub = (q5 == 0) ? SubmitIoRing(ring, 5u, WAIT_INF, &sub) : -1;
        uint32_t evWait = hEv ? WaitForSingleObject(hEv, 1000u) : 0xFFFFFFFFu;

        uint32_t cqeGood = 0u;
        uint64_t readBytes = 0ULL;
        for (uint32_t i = 0u; i < 5u; ++i) {
            micant::abi::MicaIoRingCqe cqe{};
            if (PopIoRingCompletion(ring, &cqe) == 0 && cqe.resultCode == 0 && cqe.userData == (0xA01u + i)) {
                ++cqeGood;
                if (i == 4u) readBytes = cqe.information;
            }
        }
        micant::abi::MicaIoRingCqe emptyCqe{};
        int32_t emptyHr = ring ? PopIoRingCompletion(ring, &emptyCqe) : -1; // Must return S_FALSE (1)!

        bool match = (readBytes == kPayLen);
        for (uint32_t i = 0u; match && i < kPayLen; ++i) {
            if (slab[256u + i] != static_cast<uint8_t>(kPayload[i])) match = false;
        }
        if (ring) (void)CloseIoRing(ring);
        if (hEv)  (void)CloseHandle(hEv);
        if (hFile != InvHandle()) (void)CloseHandle(hFile);
        (void)DeleteFileA("C:\\ioring83_test.bin");

        bool ok = (hrCaps == 0 && caps.maxVersion == 300u && caps.featureFlags == 2u &&
                   hrCr == 0 && hrInfo == 0 && info.ioRingVersion == 300u && opSup == 1 &&
                   hrEv == 0 && hrSub == 0 && sub == 5u && evWait == 0u &&
                   cqeGood == 5u && emptyHr == 1 && match);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Windows 11 Ring-0 IoRing Batch NTFS I/O & Ob Event (ver=");
        AppDec(caps.maxVersion); AppStr(" sub="); AppDec(sub); AppStr(" cqe=");
        AppDec(cqeGood); AppStr("/5 bytes="); AppDec(readBytes); AppStr(" evWait="); AppDec(evWait); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Extended VM Placeholders (VirtualAlloc2 Split + MapViewOfFile3 Ring Alias + Coalesce)
    // ------------------------------------------------------------------------
    {
        // Part A: 128 KiB placeholder -> split into 2x64 KiB -> MapViewOfFile3 double-map same 64 KiB section!
        void* ph = VirtualAlloc2(
            GetCurrentProcess(), nullptr, 131072u,
            0x00002000u | micant::abi::MICA_MEM_RESERVE_PLACEHOLDER, 0x01u, nullptr, 0u
        );
        int32_t splitOk = ph ? VirtualFree(ph, 65536u, 0x00008000u | micant::abi::MICA_MEM_PRESERVE_PLACEHOLDER) : 0;
        void* hSec = CreateFileMappingW(InvHandle(), nullptr, 0x04u, 0u, 65536u, nullptr);
        void* v1 = (splitOk && hSec) ? MapViewOfFile3(hSec, GetCurrentProcess(), ph, 0ULL, 65536u, micant::abi::MICA_MEM_REPLACE_PLACEHOLDER, 0x04u, nullptr, 0u) : nullptr;
        void* v2 = (v1 && hSec) ? MapViewOfFile3(hSec, GetCurrentProcess(), static_cast<uint8_t*>(ph) + 65536u, 0ULL, 65536u, micant::abi::MICA_MEM_REPLACE_PLACEHOLDER, 0x04u, nullptr, 0u) : nullptr;
        uint32_t aliasVal = 0u;
        if (v1 && v2) {
            *static_cast<volatile uint32_t*>(v1) = 0x8383C0DEu;
            aliasVal = *static_cast<volatile uint32_t*>(v2);
        }
        int32_t u1 = v1 ? UnmapViewOfFile(v1) : 0;
        int32_t u2 = v2 ? UnmapViewOfFile(v2) : 0;
        if (hSec) (void)CloseHandle(hSec);

        // Part B: 128 KiB placeholder -> split -> coalesce back to 128 KiB -> replace with private RW!
        void* ph2 = VirtualAlloc2(
            GetCurrentProcess(), nullptr, 131072u,
            0x00002000u | micant::abi::MICA_MEM_RESERVE_PLACEHOLDER, 0x01u, nullptr, 0u
        );
        int32_t sp2   = ph2 ? VirtualFree(ph2, 65536u, 0x00008000u | micant::abi::MICA_MEM_PRESERVE_PLACEHOLDER) : 0;
        int32_t coal2 = sp2 ? VirtualFree(ph2, 131072u, 0x00008000u | micant::abi::MICA_MEM_COALESCE_PLACEHOLDERS) : 0;
        void* priv2   = coal2 ? VirtualAlloc2(GetCurrentProcess(), ph2, 131072u, 0x00003000u | micant::abi::MICA_MEM_REPLACE_PLACEHOLDER, 0x04u, nullptr, 0u) : nullptr;
        uint32_t privRead = 0u;
        if (priv2) {
            static_cast<volatile uint32_t*>(priv2)[0]     = 0xAA830001u;
            static_cast<volatile uint32_t*>(priv2)[16384] = 0xBB830002u;
            privRead = static_cast<volatile uint32_t*>(priv2)[0] ^ static_cast<volatile uint32_t*>(priv2)[16384];
            (void)VirtualFree(priv2, 0u, 0x00008000u);
        }

        bool ok = (ph != nullptr && splitOk != 0 && v1 == ph && v2 == (static_cast<uint8_t*>(ph) + 65536u) &&
                   aliasVal == 0x8383C0DEu && u1 != 0 && u2 != 0 &&
                   coal2 != 0 && priv2 == ph2 && privRead == (0xAA830001u ^ 0xBB830002u));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Extended VM Placeholders Ring-Buffer Alias & Coalesce (alias=0x");
        AppHex32(aliasVal); AppStr(" coal="); AppDec(static_cast<uint64_t>(coal2)); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: OfferVirtualMemory / ReclaimVirtualMemory / DiscardVirtualMemory
    // ------------------------------------------------------------------------
    {
        void* mem = VirtualAlloc(nullptr, 8192u, 0x00003000u, 0x04u);
        uint32_t offRc = 99u, recRc = 99u, disRc = 99u;
        uint32_t vAfterRec = 0u, vAfterDis = 0xFFFFFFFFu;
        if (mem) {
            static_cast<volatile uint32_t*>(mem)[0]    = 0x835AFE01u;
            static_cast<volatile uint32_t*>(mem)[1024] = 0x835AFE02u;
            offRc = OfferVirtualMemory(mem, 8192u, 4u);
            recRc = ReclaimVirtualMemory(mem, 8192u);
            vAfterRec = static_cast<volatile uint32_t*>(mem)[0] ^ static_cast<volatile uint32_t*>(mem)[1024];
            disRc = DiscardVirtualMemory(mem, 8192u);
            vAfterDis = static_cast<volatile uint32_t*>(mem)[0] | static_cast<volatile uint32_t*>(mem)[1024];
            (void)VirtualFree(mem, 0u, 0x00008000u);
        }
        bool ok = (mem != nullptr && offRc == 0u && recRc == 0u &&
                   vAfterRec == (0x835AFE01u ^ 0x835AFE02u) &&
                   disRc == 0u && vAfterDis == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: OfferVirtualMemory / Reclaim / Discard Physical PFN Scrub (off=");
        AppDec(offRc); AppStr(" rec="); AppDec(recRc); AppStr(" dis="); AppDec(disRc);
        AppStr(" postDis="); AppDec(vAfterDis); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign shcore.dll (45th Known DLL: DPI Awareness + Heap COM IStream)
    // ------------------------------------------------------------------------
    {
        int32_t hrSet1 = SetProcessDpiAwareness(micant::abi::MICA_DPI_PER_MONITOR_AWARE);
        int32_t hrSet2 = SetProcessDpiAwareness(micant::abi::MICA_DPI_SYSTEM_AWARE); // Must fail E_ACCESSDENIED!
        uint32_t curDpi = 0u;
        int32_t hrGet  = GetProcessDpiAwareness(GetCurrentProcess(), &curDpi);
        uint32_t dx = 0u, dy = 0u, scale = 0u;
        int32_t hrMon  = GetDpiForMonitor(nullptr, 0u, &dx, &dy);
        int32_t hrSc   = GetScaleFactorForMonitor(nullptr, &scale);
        uint32_t devSc = GetScaleFactorForDevice(0u);

        static constexpr uint8_t kInit[8] = { 'M','i','c','a','N','T','8','3' };
        auto* stm = static_cast<TestIStream*>(SHCreateMemStream(kInit, sizeof(kInit)));
        uint8_t rd[16]{};
        uint32_t nWr = 0u, nRd = 0u;
        uint64_t newPos = 0ULL;
        TestStatStg stg{};
        bool stmOk = false;
        if (stm && stm->lpVtbl) {
            int32_t s1 = stm->lpVtbl->Seek(stm, 0, 2u, &newPos); // STREAM_SEEK_END -> 8
            static constexpr uint8_t kTail[4] = { '-','O','K','!' };
            int32_t w1 = stm->lpVtbl->Write(stm, kTail, 4u, &nWr);
            int32_t s2 = stm->lpVtbl->Seek(stm, 0, 0u, &newPos); // STREAM_SEEK_SET -> 0
            int32_t r1 = stm->lpVtbl->Read(stm, rd, 12u, &nRd);
            int32_t st = stm->lpVtbl->Stat(stm, &stg, 1u);
            uint32_t rc = stm->lpVtbl->Release(stm);
            stmOk = (s1 == 0 && w1 == 0 && nWr == 4u && s2 == 0 && r1 == 0 && nRd == 12u &&
                     st == 0 && stg.cbSize == 12ULL && rc == 0u &&
                     rd[0] == 'M' && rd[7] == '3' && rd[8] == '-' && rd[11] == '!');
        }

        bool ok = (hrSet1 == 0 && hrSet2 == static_cast<int32_t>(0x80070005u) &&
                   hrGet == 0 && curDpi == 2u && hrMon == 0 && dx == 96u && dy == 96u &&
                   hrSc == 0 && scale == 100u && devSc == 100u && stmOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign shcore.dll DPI Awareness & COM IStream (dpi=");
        AppDec(curDpi); AppStr(" scale="); AppDec(scale); AppStr(" stmSz="); AppDec(stg.cbSize); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Sovereign uxtheme.dll (46th Known DLL: Visual Styles & DPI-Scaled Metrics)
    // ------------------------------------------------------------------------
    {
        int32_t act = IsThemeActive();
        int32_t app = IsAppThemed();
        void* h96  = OpenThemeData(nullptr, L"BUTTON");
        void* h192 = OpenThemeDataForDpi(nullptr, L"BUTTON", 192u);
        uint32_t col = 0u;
        int32_t met = 0;
        TestSize sz96{}, sz192{};
        wchar_t tName[96]{};
        int32_t hrC  = h96  ? GetThemeColor(h96, 1, 1, 3803, &col) : -1;
        int32_t hrM  = h192 ? GetThemeMetric(h192, nullptr, 1, 1, 1205, &met) : -1; // 32 * 2 = 64!
        int32_t hrS1 = h96  ? GetThemePartSize(h96, nullptr, 1, 1, nullptr, 1u, &sz96) : -1;
        int32_t hrS2 = h192 ? GetThemePartSize(h192, nullptr, 1, 1, nullptr, 1u, &sz192) : -1;
        int32_t hrN  = GetCurrentThemeName(tName, 96, nullptr, 0, nullptr, 0);
        int32_t hrD  = h96  ? DrawThemeBackground(h96, nullptr, 1, 1, nullptr, nullptr) : -1;
        int32_t hrCl1 = h96  ? CloseThemeData(h96) : -1;
        int32_t hrCl2 = h192 ? CloseThemeData(h192) : -1;

        bool ok = (act == 1 && app == 1 && h96 != nullptr && h192 != nullptr &&
                   hrC == 0 && col == 0x001B1B1Bu && hrM == 0 && met == 64 &&
                   hrS1 == 0 && sz96.cx == 75 && sz96.cy == 23 &&
                   hrS2 == 0 && sz192.cx == 150 && sz192.cy == 46 &&
                   hrN == 0 && ContainsWide(tName, L"Aero.msstyles") &&
                   hrD == 0 && hrCl1 == 0 && hrCl2 == 0);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Sovereign uxtheme.dll Visual Styles & 2x DPI Scaling (sz96=");
        AppDec(static_cast<uint64_t>(sz96.cx)); AppStr("x"); AppDec(static_cast<uint64_t>(sz96.cy));
        AppStr(" sz192="); AppDec(static_cast<uint64_t>(sz192.cx)); AppStr("x"); AppDec(static_cast<uint64_t>(sz192.cy));
        AppStr(" cap="); AppDec(static_cast<uint64_t>(met)); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: Unmodified Retail C++23 IoRing + VM + ShCore + UxTheme Utility (Exit=0x83)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_ioring_vm_theme_cxx23.exe";
        uint32_t ec = 0u, outLen = 0u;
        char outBuf[512]{};
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_ioring_vm_theme_cxx23.exe", cmd, &ec, outBuf, sizeof(outBuf), &outLen);
        bool ok  = (ran && ec == 0x83u && ContainsAscii(outBuf, outLen, "ALL_OK") &&
                    ContainsAscii(outBuf, outLen, "ringAlias=0x83C0FFEE"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 IoRing/VM/ShCore/UxTheme Utility (exit=0x");
        AppHex32(ec); AppStr(" len="); AppDec(outLen); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: 4-Core AP Concurrency & Dual 0x7C/0x7E Exit Auto-Reclamation
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaIoRingVmTheme83Telemetry before{};
        (void)QueryIoRingVmTheme83TelemetryMica(&before);

        ApWorker83Ctx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].id = i + 1u;
            th[i] = CreateThread(nullptr, 0u, &ApM83Worker, &ctx[i], 0u, nullptr);
        }
        uint32_t workersOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], WAIT_INF);
                (void)CloseHandle(th[i]);
            }
            if (__atomic_load_n(&ctx[i].ok, __ATOMIC_ACQUIRE) != 0u) ++workersOk;
        }

        wchar_t leakCmd[] = L"win32_ioring_vm_theme83_test.exe /m83-leak";
        uint32_t leakEc = 0u, leakLen = 0u;
        char leakOut[64]{};
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_ioring_vm_theme83_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        micant::abi::MicaIoRingVmTheme83Telemetry after{};
        (void)QueryIoRingVmTheme83TelemetryMica(&after);

        uint32_t ringRecl  = after.ioRingsReclaimed - before.ioRingsReclaimed;
        uint32_t themeRecl = after.themesReclaimed - before.themesReclaimed;
        bool ok = (workersOk == 4u && ranLeak && leakEc == 0x83u &&
                   ringRecl == 2u && themeRecl == 2u &&
                   after.ioRingsActive == 0u && after.themesActive == 0u &&
                   after.apOpsTotal >= 8u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: 4-Core AP IoRing/VM/Theme & Exit Auto-Reclaim (workers=");
        AppDec(workersOk); AppStr("/4 ringRecl=+"); AppDec(ringRecl);
        AppStr(" themeRecl=+"); AppDec(themeRecl); AppStr(" apOps="); AppDec(after.apOpsTotal); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Landmark 296-Export WDK Audit (IOCTL 0x00220114) & Zero-Leak M83 Telemetry
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaIoRingVmTheme83WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_IORING83_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        micant::abi::MicaIoRingVmTheme83Telemetry tel{};
        int32_t qOk = QueryIoRingVmTheme83TelemetryMica(&tel);

        bool wdkOk = (ioOk != 0 &&
                      rep.magic == micant::abi::MICA_IORING_VM_THEME83_MAGIC &&
                      rep.wdkExportCount == 296u &&
                      rep.listHeadTailOk == 1u && rep.listPopCount == 3u &&
                      rep.slistPushPopOk == 1u && rep.slistPopCount == 3u &&
                      rep.sidValidOk == 1u && rep.sidLenBytes == 0x000C0010u &&
                      rep.sidEqualOk == 1u);
        bool telOk = (qOk != 0 &&
                      tel.magic == micant::abi::MICA_IORING_VM_THEME83_MAGIC &&
                      tel.ioRingsActive == 0u && tel.ioRingsReclaimed >= 2u &&
                      tel.ioRingSqesSubmitted >= 10u && tel.ioRingCqesCompleted >= 10u &&
                      tel.ioRingBytesTransferred >= 100u &&
                      tel.vmPlaceholdersCreated >= 7u && tel.vmPlaceholdersSplit >= 3u &&
                      tel.vmPlaceholdersCoalesced >= 1u && tel.vmPlaceholdersReplaced >= 5u &&
                      tel.vmMapView3Count >= 4u &&
                      tel.vmOfferedPages >= 3u && tel.vmReclaimedPages >= 3u && tel.vmDiscardedPages >= 3u &&
                      tel.themesActive == 0u && tel.themesReclaimed >= 2u &&
                      tel.themeDrawsTotal >= 6u && tel.apOpsTotal >= 8u &&
                      tel.wdkListSidCalls >= 20u &&
                      tel.wdkExportCount == 296u && tel.knownDllCount == 46u && tel.apiSetCount >= 61u);
        bool ok = (wdkOk && telOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Landmark 296-WDK Audit & Zero-Leak M83 Telemetry (wdk=");
        AppDec(tel.wdkExportCount); AppStr(" dlls="); AppDec(tel.knownDllCount);
        AppStr(" apisets="); AppDec(tel.apiSetCount); AppStr(" ringAct="); AppDec(tel.ioRingsActive);
        AppStr(" thAct="); AppDec(tel.themesActive); AppStr(" mv3="); AppDec(tel.vmMapView3Count);
        AppStr(" listSid="); AppDec(tel.wdkListSidCalls); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 83] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
