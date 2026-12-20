/**
 * @file win32_fs_tp_test.cpp
 * @brief Milestone 67 8-Test Live Hardware Suite:
 *        Clean-Room Windows NT x64 Real-Time Filesystem & Directory Ecosystem
 *        (Live Multi-Core ReadDirectoryChangesW / NtNotifyChangeDirectoryFile,
 *        Reparse-Point Symlinks & Hard Links, File Metadata / SetEndOfFile /
 *        FileDispositionInfo Delete-On-Close, Complete Vista/10/11 Thread Pool
 *        TP_WAIT & TP_IO over Overlapped NPFS Named Pipes, Unmodified Retail
 *        C++23 <filesystem>+<fstream>+<chrono>+<regex> across C:\ NTFS 3.1 &
 *        E:\ LSW 180 Linux Ext4, & 174-Export WDK Audit on micadiag.sys).
 *
 * Freestanding ISO C++23. ZERO direct syscalls (dynamic KERNEL32.dll IAT only!).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/fs_notify.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/io.hpp"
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

struct FileTimeWin {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
};

struct ByHandleFileInfoWin {
    uint32_t    dwFileAttributes;
    FileTimeWin ftCreationTime;
    FileTimeWin ftLastAccessTime;
    FileTimeWin ftLastWriteTime;
    uint32_t    dwVolumeSerialNumber;
    uint32_t    nFileSizeHigh;
    uint32_t    nFileSizeLow;
    uint32_t    nNumberOfLinks;
    uint32_t    nFileIndexHigh;
    uint32_t    nFileIndexLow;
};
static_assert(sizeof(ByHandleFileInfoWin) == 52);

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

using ThreadProcFn    = uint32_t (*)(void*);
using TpWaitCbFn      = void (*)(void* instance, void* context, void* wait, uint32_t waitResult);
using TpIoCbFn        = void (*)(void* instance, void* context, void* overlapped, uint32_t ioResult, uint64_t bytesXfer, void* io);

// Dynamic PE32+ IAT imports strictly from kernel32.dll (ZERO direct syscalls!)
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* path, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) int32_t  CreateDirectoryW(const wchar_t* path, void* sa) noexcept;
__declspec(dllimport) int32_t  RemoveDirectoryW(const wchar_t* path) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* path) noexcept;
__declspec(dllimport) int32_t  MoveFileW(const wchar_t* src, const wchar_t* dst) noexcept;
__declspec(dllimport) int32_t  SetFilePointerEx(void* hFile, int64_t dist, int64_t* newPos, uint32_t method) noexcept;
__declspec(dllimport) int32_t  GetFileSizeEx(void* hFile, int64_t* outSize) noexcept;
__declspec(dllimport) int32_t  SetEndOfFile(void* hFile) noexcept;
__declspec(dllimport) uint32_t GetFileAttributesW(const wchar_t* path) noexcept;
__declspec(dllimport) int32_t  SetFileAttributesW(const wchar_t* path, uint32_t attrs) noexcept;
__declspec(dllimport) int32_t  SetFileTime(void* hFile, const FileTimeWin* c, const FileTimeWin* a, const FileTimeWin* w) noexcept;
__declspec(dllimport) int32_t  GetFileInformationByHandle(void* hFile, ByHandleFileInfoWin* info) noexcept;
__declspec(dllimport) int32_t  GetFileInformationByHandleEx(void* hFile, uint32_t infoClass, void* buf, uint32_t bufSize) noexcept;
__declspec(dllimport) int32_t  SetFileInformationByHandle(void* hFile, uint32_t infoClass, void* buf, uint32_t bufSize) noexcept;
__declspec(dllimport) uint32_t GetFinalPathNameByHandleW(void* hFile, wchar_t* buf, uint32_t cch, uint32_t flags) noexcept;
__declspec(dllimport) uint8_t  CreateSymbolicLinkW(const wchar_t* link, const wchar_t* target, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  CreateHardLinkW(const wchar_t* link, const wchar_t* existing, void* sa) noexcept;
__declspec(dllimport) int32_t  DeviceIoControl(void* hDev, uint32_t code, void* inBuf, uint32_t inLen, void* outBuf, uint32_t outLen, uint32_t* retLen, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadDirectoryChangesW(void* hDir, void* buf, uint32_t bufLen, int32_t subtree, uint32_t filter, uint32_t* retLen, void* ov, void* comp) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadProcFn start, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void     Sleep(uint32_t ms) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) void*    CreateEventW(void* sa, int32_t manual, int32_t init, const wchar_t* name) noexcept;
__declspec(dllimport) int32_t  SetEvent(void* hEv) noexcept;
__declspec(dllimport) int32_t  ResetEvent(void* hEv) noexcept;
__declspec(dllimport) void*    CreateNamedPipeW(const wchar_t* name, uint32_t openMode, uint32_t pipeMode, uint32_t maxInst, uint32_t outBuf, uint32_t inBuf, uint32_t defTimeout, void* sa) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, void* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(const wchar_t* app, wchar_t* cmd, void* psa, void* tsa, int32_t inherit, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProc, uint32_t* exitCode) noexcept;
__declspec(dllimport) void*    CreateThreadpoolWait(TpWaitCbFn cb, void* pv, void* pcbe) noexcept;
__declspec(dllimport) void     SetThreadpoolWait(void* pwa, void* h, const int64_t* pftTimeout) noexcept;
__declspec(dllimport) void     WaitForThreadpoolWaitCallbacks(void* pwa, int32_t cancelPending) noexcept;
__declspec(dllimport) void     CloseThreadpoolWait(void* pwa) noexcept;
__declspec(dllimport) void*    CreateThreadpoolIo(void* fl, TpIoCbFn cb, void* pv, void* pcbe) noexcept;
__declspec(dllimport) void     StartThreadpoolIo(void* pio) noexcept;
__declspec(dllimport) void     CancelThreadpoolIo(void* pio) noexcept;
__declspec(dllimport) void     WaitForThreadpoolIoCallbacks(void* pio, int32_t cancelPending) noexcept;
__declspec(dllimport) void     CloseThreadpoolIo(void* pio) noexcept;
__declspec(dllimport) void     ShutdownThreadpoolMica() noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t  QueryFs67TelemetryMica(micant::abi::MicaFs67Telemetry* outTel) noexcept;
__declspec(dllimport) int32_t  QueryMtThreadTelemetryMica(micant::abi::MicaMtThreadTelemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;

} // extern "C"

namespace {

char g_lineBuf[1024]{};
size_t g_lineLen = 0u;

void Flush(void* hOut) noexcept {
    if (g_lineLen > 0u) {
        uint32_t nw = 0u;
        (void)WriteFile(hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &nw, nullptr);
        g_lineLen = 0u;
    }
}

void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s && g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = *s++;
}

void AppDec(uint64_t v) noexcept {
    char tmp[32]{};
    size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u && g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = tmp[--n];
}

void AppHex(uint64_t v, size_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (size_t i = digits; i > 0u; --i) {
        if (g_lineLen + 1u < sizeof(g_lineBuf)) {
            g_lineBuf[g_lineLen++] = kHex[(v >> ((i - 1u) * 4u)) & 0xFULL];
        }
    }
}

void PrintLn(void* hOut, const char* s) noexcept {
    AppStr(s);
    AppStr("\r\n");
    Flush(hOut);
}

bool StrContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool WideContainsAscii(const wchar_t* hay, size_t hayChars, const char* needle) noexcept {
    if (!hay || !needle) return false;
    size_t nLen = 0u;
    while (needle[nLen]) ++nLen;
    if (nLen == 0u || nLen > hayChars) return false;
    for (size_t i = 0u; i + nLen <= hayChars; ++i) {
        bool ok = true;
        for (size_t j = 0u; j < nLen; ++j) {
            wchar_t a = hay[i + j];
            wchar_t b = static_cast<wchar_t>(static_cast<unsigned char>(needle[j]));
            if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a + 32);
            if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b + 32);
            if (a != b) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

bool RunChildCapture(const wchar_t* exePath, const wchar_t* cmdLine, uint32_t& outExit, char* outBuf, size_t outCap) noexcept {
    outExit = 0xFFFFFFFFu;
    if (outBuf && outCap > 0u) outBuf[0] = '\0';

    void* hRead = nullptr;
    void* hWrite = nullptr;
    SecAttr sa{sizeof(SecAttr), nullptr, 1};
    if (!CreatePipe(&hRead, &hWrite, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(StartupInfoW);
    si.dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
    si.hStdOutput = hWrite;
    si.hStdError  = hWrite;

    wchar_t cmdMut[260]{};
    size_t ci = 0u;
    while (cmdLine[ci] && ci + 1u < 260u) { cmdMut[ci] = cmdLine[ci]; ++ci; }
    cmdMut[ci] = L'\0';

    ProcessInfo pi{};
    if (!CreateProcessW(exePath, cmdMut, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
        CloseHandle(hRead);
        CloseHandle(hWrite);
        return false;
    }
    CloseHandle(hWrite);

    size_t pos = 0u;
    if (outBuf && outCap > 1u) {
        while (pos + 1u < outCap) {
            uint32_t nr = 0u;
            if (!ReadFile(hRead, outBuf + pos, static_cast<uint32_t>(outCap - 1u - pos), &nr, nullptr) || nr == 0u) {
                break;
            }
            pos += nr;
        }
        outBuf[pos] = '\0';
    }
    CloseHandle(hRead);

    (void)WaitForSingleObject(pi.hProcess, 15000u);
    (void)GetExitCodeProcess(pi.hProcess, &outExit);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

// ============================================================================
// Test 1 State: Live Multi-Core AP Directory Watcher (ReadDirectoryChangesW)
// ============================================================================
struct WatchCtx {
    void*             hDir;
    volatile uint32_t ready;
    volatile uint32_t apicId;
    volatile uint32_t sawAdded;
    volatile uint32_t sawModified;
    volatile uint32_t sawRenamedOld;
    volatile uint32_t sawRenamedNew;
    volatile uint32_t sawRemoved;
    volatile uint32_t totalEvents;
};

uint32_t WatchWorkerProc(void* param) noexcept {
    auto* ctx = static_cast<WatchCtx*>(param);
    __atomic_store_n(&ctx->apicId, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);

    alignas(4) uint8_t buf[1024]{};
    for (uint32_t iter = 0u; iter < 8u; ++iter) {
        uint32_t bytesRet = 0u;
        int32_t ok = ReadDirectoryChangesW(ctx->hDir, buf, sizeof(buf), 1, 0x1Fu, &bytesRet, nullptr, nullptr);
        if (!ok || bytesRet < 12u) break;
        uint32_t off = 0u;
        while (off + 12u <= bytesRet) {
            uint32_t nextOff = *reinterpret_cast<const uint32_t*>(buf + off + 0u);
            uint32_t action  = *reinterpret_cast<const uint32_t*>(buf + off + 4u);
            uint32_t nameLen = *reinterpret_cast<const uint32_t*>(buf + off + 8u);
            const auto* wName = reinterpret_cast<const wchar_t*>(buf + off + 12u);
            size_t chars = nameLen / 2u;
            __atomic_fetch_add(&ctx->totalEvents, 1u, __ATOMIC_RELAXED);
            if (action == micant::abi::MICA_FILE_ACTION_ADDED && WideContainsAscii(wName, chars, "probe.txt")) {
                __atomic_store_n(&ctx->sawAdded, 1u, __ATOMIC_RELEASE);
            } else if (action == micant::abi::MICA_FILE_ACTION_MODIFIED && WideContainsAscii(wName, chars, "probe.txt")) {
                __atomic_store_n(&ctx->sawModified, 1u, __ATOMIC_RELEASE);
            } else if (action == micant::abi::MICA_FILE_ACTION_RENAMED_OLD_NAME && WideContainsAscii(wName, chars, "probe.txt")) {
                __atomic_store_n(&ctx->sawRenamedOld, 1u, __ATOMIC_RELEASE);
            } else if (action == micant::abi::MICA_FILE_ACTION_RENAMED_NEW_NAME && WideContainsAscii(wName, chars, "renamed.txt")) {
                __atomic_store_n(&ctx->sawRenamedNew, 1u, __ATOMIC_RELEASE);
            } else if (action == micant::abi::MICA_FILE_ACTION_REMOVED && WideContainsAscii(wName, chars, "renamed.txt")) {
                __atomic_store_n(&ctx->sawRemoved, 1u, __ATOMIC_RELEASE);
            }
            if (nextOff == 0u) break;
            off += nextOff;
        }
        if (__atomic_load_n(&ctx->sawRemoved, __ATOMIC_ACQUIRE) != 0u) break;
    }
    return 0u;
}

// ============================================================================
// Test 4 State: TP_WAIT Callback
// ============================================================================
struct TpWaitCtx {
    volatile uint32_t fired;
    volatile uint32_t lastResult;
    volatile uint32_t lastApic;
};

void TpWaitCallback(void* /*inst*/, void* context, void* /*wait*/, uint32_t waitResult) noexcept {
    auto* c = static_cast<TpWaitCtx*>(context);
    __atomic_store_n(&c->lastResult, waitResult, __ATOMIC_RELEASE);
    __atomic_store_n(&c->lastApic, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    __atomic_fetch_add(&c->fired, 1u, __ATOMIC_ACQ_REL);
}

// ============================================================================
// Test 5 State: TP_IO Callback
// ============================================================================
struct TpIoCtx {
    volatile uint32_t fired;
    volatile uint32_t ioResult;
    volatile uint32_t bytesXfer;
    volatile uint32_t apicId;
    void*             observedOv;
};

void TpIoCallback(void* /*inst*/, void* context, void* overlapped, uint32_t ioResult, uint64_t bytesXfer, void* /*io*/) noexcept {
    auto* c = static_cast<TpIoCtx*>(context);
    c->observedOv = overlapped;
    __atomic_store_n(&c->ioResult, ioResult, __ATOMIC_RELEASE);
    __atomic_store_n(&c->bytesXfer, static_cast<uint32_t>(bytesXfer), __ATOMIC_RELEASE);
    __atomic_store_n(&c->apicId, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    __atomic_fetch_add(&c->fired, 1u, __ATOMIC_ACQ_REL);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(0xFFFFFFF5u); // STD_OUTPUT_HANDLE
    uint32_t passed = 0u;
    constexpr uint32_t TOTAL = 8u;

    PrintLn(hOut, "=== Milestone 67: Real-Time FS, ReadDirChangesW, Symlinks, TP_WAIT/TP_IO, Retail <filesystem>, & 174-Export WDK ===");

    // ------------------------------------------------------------------------
    // Test 1: Live Multi-Core ReadDirectoryChangesW (AP Watcher + BSP NTFS Ops)
    // ------------------------------------------------------------------------
    {
        (void)DeleteFileW(L"C:\\M67Watch\\probe.txt");
        (void)DeleteFileW(L"C:\\M67Watch\\renamed.txt");
        (void)RemoveDirectoryW(L"C:\\M67Watch");
        int32_t dirOk = CreateDirectoryW(L"C:\\M67Watch", nullptr);
        void* hDir = CreateFileW(L"C:\\M67Watch", 0x00000001u, 7u, nullptr, 3u, 0x02000000u, nullptr);
        WatchCtx wctx{};
        wctx.hDir = hDir;
        uint32_t wTid = 0u;
        void* hWorker = (dirOk && hDir && hDir != reinterpret_cast<void*>(-1))
            ? CreateThread(nullptr, 0u, &WatchWorkerProc, &wctx, 0u, &wTid)
            : nullptr;

        if (hWorker) {
            for (uint32_t spin = 0u; spin < 200u && __atomic_load_n(&wctx.ready, __ATOMIC_ACQUIRE) == 0u; ++spin) {
                Sleep(2u);
            }
            Sleep(15u); // Let AP watcher arm NtNotifyChangeDirectoryFile on tail seq

            // 1) Create & Write -> ADDED + MODIFIED
            void* hf = CreateFileW(L"C:\\M67Watch\\probe.txt", 0x40000000u, 3u, nullptr, 2u, 0x80u, nullptr);
            if (hf && hf != reinterpret_cast<void*>(-1)) {
                uint32_t nw = 0u;
                (void)WriteFile(hf, "M67-Watch-Payload!", 18u, &nw, nullptr);
                CloseHandle(hf);
            }
            Sleep(15u);

            // 2) Rename -> RENAMED_OLD_NAME + RENAMED_NEW_NAME
            (void)MoveFileW(L"C:\\M67Watch\\probe.txt", L"C:\\M67Watch\\renamed.txt");
            Sleep(15u);

            // 3) Delete -> REMOVED
            (void)DeleteFileW(L"C:\\M67Watch\\renamed.txt");

            (void)WaitForSingleObject(hWorker, 5000u);
            CloseHandle(hWorker);
        }
        if (hDir && hDir != reinterpret_cast<void*>(-1)) CloseHandle(hDir);
        (void)RemoveDirectoryW(L"C:\\M67Watch");

        bool ok = (wctx.apicId >= 1u) && wctx.sawAdded && wctx.sawModified &&
                  wctx.sawRenamedOld && wctx.sawRenamedNew && wctx.sawRemoved;
        if (ok) {
            passed++;
            AppStr("[M67 Test 1] PASS: Multi-Core ReadDirectoryChangesW (APIC=");
            AppDec(wctx.apicId); AppStr(" Events="); AppDec(wctx.totalEvents);
            AppStr(" ADDED/MOD/REN_OLD/REN_NEW/REM=1/1/1/1/1)\r\n"); Flush(hOut);
        } else {
            AppStr("[M67 Test 1] FAIL: apic="); AppDec(wctx.apicId);
            AppStr(" ev="); AppDec(wctx.totalEvents);
            AppStr(" a/m/ro/rn/d="); AppDec(wctx.sawAdded); AppStr("/"); AppDec(wctx.sawModified);
            AppStr("/"); AppDec(wctx.sawRenamedOld); AppStr("/"); AppDec(wctx.sawRenamedNew);
            AppStr("/"); AppDec(wctx.sawRemoved); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 2: Reparse-Point Symbolic Link & Hard Link (0-Leak)
    // ------------------------------------------------------------------------
    {
        (void)DeleteFileW(L"C:\\m67_sym_link.txt");
        (void)DeleteFileW(L"C:\\m67_hard_alias.txt");
        (void)DeleteFileW(L"C:\\m67_sym_target.txt");

        static constexpr char kPayload[] = "SymlinkTarget67!";
        void* ht = CreateFileW(L"C:\\m67_sym_target.txt", 0x40000000u, 3u, nullptr, 2u, 0x80u, nullptr);
        uint32_t nw = 0u;
        bool wroteTgt = (ht && ht != reinterpret_cast<void*>(-1)) && WriteFile(ht, kPayload, 16u, &nw, nullptr) && nw == 16u;
        if (ht && ht != reinterpret_cast<void*>(-1)) CloseHandle(ht);

        uint8_t symCreated = CreateSymbolicLinkW(L"C:\\m67_sym_link.txt", L"C:\\m67_sym_target.txt", 0u);
        uint32_t symAttrs  = GetFileAttributesW(L"C:\\m67_sym_link.txt");
        bool hasReparseAttr = (symAttrs != 0xFFFFFFFFu) && ((symAttrs & micant::abi::MICA_FILE_ATTR_REPARSE_POINT) != 0u);

        // Transparent read through symlink
        char symReadBuf[32]{};
        uint32_t symNr = 0u;
        void* hs = CreateFileW(L"C:\\m67_sym_link.txt", 0x80000000u, 3u, nullptr, 3u, 0x80u, nullptr);
        bool symReadOk = (hs && hs != reinterpret_cast<void*>(-1)) &&
                         ReadFile(hs, symReadBuf, 16u, &symNr, nullptr) &&
                         symNr == 16u && StrContains(symReadBuf, "SymlinkTarget67!");
        if (hs && hs != reinterpret_cast<void*>(-1)) CloseHandle(hs);

        // Raw reparse-point query via FILE_FLAG_OPEN_REPARSE_POINT + DeviceIoControl(FSCTL_GET_REPARSE_POINT)
        bool fsctlOk = false;
        void* hr = CreateFileW(L"C:\\m67_sym_link.txt", 0x80000000u, 7u, nullptr, 3u, 0x00200000u, nullptr);
        if (hr && hr != reinterpret_cast<void*>(-1)) {
            uint8_t repBuf[512]{};
            uint32_t repRet = 0u;
            if (DeviceIoControl(hr, micant::abi::MICA_FSCTL_GET_REPARSE_POINT, nullptr, 0u, repBuf, sizeof(repBuf), &repRet, nullptr)) {
                uint32_t tag = *reinterpret_cast<const uint32_t*>(repBuf + 0u);
                uint16_t printOff = *reinterpret_cast<const uint16_t*>(repBuf + 12u);
                uint16_t printLen = *reinterpret_cast<const uint16_t*>(repBuf + 14u);
                const auto* wPrint = reinterpret_cast<const wchar_t*>(repBuf + 20u + printOff);
                fsctlOk = (tag == micant::abi::MICA_IO_REPARSE_TAG_SYMLINK) &&
                          WideContainsAscii(wPrint, printLen / 2u, "m67_sym_target.txt");
            }
            CloseHandle(hr);
        }
        (void)DeleteFileW(L"C:\\m67_sym_link.txt");

        // Hard link creation, link count == 2, delete original -> alias stays readable with link count == 1!
        int32_t hlCreated = CreateHardLinkW(L"C:\\m67_hard_alias.txt", L"C:\\m67_sym_target.txt", nullptr);
        uint32_t linksBefore = 0u, linksAfter = 0u;
        void* hOrig = CreateFileW(L"C:\\m67_sym_target.txt", 0x80000000u, 3u, nullptr, 3u, 0x80u, nullptr);
        if (hOrig && hOrig != reinterpret_cast<void*>(-1)) {
            ByHandleFileInfoWin bi{};
            if (GetFileInformationByHandle(hOrig, &bi)) linksBefore = bi.nNumberOfLinks;
            CloseHandle(hOrig);
        }
        int32_t delOrigOk = DeleteFileW(L"C:\\m67_sym_target.txt");
        char hlReadBuf[32]{};
        uint32_t hlNr = 0u;
        bool hlAliveOk = false;
        void* hAlias = CreateFileW(L"C:\\m67_hard_alias.txt", 0x80000000u, 3u, nullptr, 3u, 0x80u, nullptr);
        if (hAlias && hAlias != reinterpret_cast<void*>(-1)) {
            ByHandleFileInfoWin bi{};
            if (GetFileInformationByHandle(hAlias, &bi)) linksAfter = bi.nNumberOfLinks;
            hlAliveOk = ReadFile(hAlias, hlReadBuf, 16u, &hlNr, nullptr) &&
                        hlNr == 16u && StrContains(hlReadBuf, "SymlinkTarget67!");
            CloseHandle(hAlias);
        }
        (void)DeleteFileW(L"C:\\m67_hard_alias.txt");

        bool ok = wroteTgt && symCreated && hasReparseAttr && symReadOk && fsctlOk &&
                  hlCreated && linksBefore == 2u && delOrigOk && hlAliveOk && linksAfter == 1u;
        if (ok) {
            passed++;
            PrintLn(hOut, "[M67 Test 2] PASS: Reparse-Point Symlink (FSCTL_GET_REPARSE_POINT 0xA000000C) + HardLink (Links 2->1 Survived Delete)");
        } else {
            AppStr("[M67 Test 2] FAIL: sym="); AppDec(symCreated); AppStr("/"); AppDec(hasReparseAttr ? 1 : 0);
            AppStr("/"); AppDec(symReadOk ? 1 : 0); AppStr("/"); AppDec(fsctlOk ? 1 : 0);
            AppStr(" hl="); AppDec(hlCreated); AppStr(" links="); AppDec(linksBefore); AppStr("->"); AppDec(linksAfter);
            AppStr(" alive="); AppDec(hlAliveOk ? 1 : 0); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 3: Metadata (Basic/Standard/Name/Tag/FinalPath), SetEndOfFile, &
    //         SetFileInformationByHandle(FileDispositionInfo) Delete-On-Close
    // ------------------------------------------------------------------------
    {
        (void)DeleteFileW(L"C:\\m67_meta_test.txt");
        void* hm = CreateFileW(L"C:\\m67_meta_test.txt", 0xC0000000u, 3u, nullptr, 2u, 0x80u, nullptr);
        bool ok = false;
        int64_t truncSz = -1;
        uint32_t attrsGot = 0u;
        uint32_t afterCloseAttr = 0u;
        bool basicOk = false, stdOk = false, nameOk = false, finalOk = false;

        if (hm && hm != reinterpret_cast<void*>(-1)) {
            uint32_t nw = 0u;
            (void)WriteFile(hm, "0123456789ABCDEF0123456789ABCDEF", 32u, &nw, nullptr);
            int64_t newPos = 0;
            (void)SetFilePointerEx(hm, 12, &newPos, 0u);
            int32_t eofOk = SetEndOfFile(hm);
            (void)GetFileSizeEx(hm, &truncSz);

            (void)SetFileAttributesW(L"C:\\m67_meta_test.txt", 0x00000023u); // ARCHIVE | HIDDEN | READONLY
            attrsGot = GetFileAttributesW(L"C:\\m67_meta_test.txt");

            constexpr uint64_t kCustomFt = 134421120000000000ULL; // 2026-12-19 00:00:00 UTC
            FileTimeWin ft{static_cast<uint32_t>(kCustomFt & 0xFFFFFFFFULL), static_cast<uint32_t>(kCustomFt >> 32)};
            (void)SetFileTime(hm, &ft, &ft, &ft);

            uint8_t basicBuf[40]{};
            if (GetFileInformationByHandleEx(hm, 0u, basicBuf, sizeof(basicBuf))) {
                uint64_t wt = static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(basicBuf + 16));
                uint32_t at = *reinterpret_cast<const uint32_t*>(basicBuf + 32);
                basicOk = (wt == kCustomFt) && ((at & 0x23u) == 0x23u);
            }
            uint8_t stdBuf[24]{};
            if (GetFileInformationByHandleEx(hm, 1u, stdBuf, sizeof(stdBuf))) {
                int64_t eof = *reinterpret_cast<const int64_t*>(stdBuf + 8);
                stdOk = (eof == 12);
            }
            uint8_t nameBuf[128]{};
            if (GetFileInformationByHandleEx(hm, 2u, nameBuf, sizeof(nameBuf))) {
                uint32_t byteLen = *reinterpret_cast<const uint32_t*>(nameBuf + 0);
                nameOk = WideContainsAscii(reinterpret_cast<const wchar_t*>(nameBuf + 4), byteLen / 2u, "m67_meta_test.txt");
            }
            wchar_t finalBuf[160]{};
            uint32_t fLen = GetFinalPathNameByHandleW(hm, finalBuf, 160u, 0u);
            finalOk = (fLen > 10u) && WideContainsAscii(finalBuf, fLen, "m67_meta_test.txt");

            // Authentic FileDispositionInfo (Class 4) Delete-On-Close!
            uint8_t delFlag = 1u;
            int32_t dispOk = SetFileInformationByHandle(hm, 4u, &delFlag, sizeof(delFlag));
            CloseHandle(hm);

            afterCloseAttr = GetFileAttributesW(L"C:\\m67_meta_test.txt");
            ok = eofOk && truncSz == 12 && ((attrsGot & 0x23u) == 0x23u) &&
                 basicOk && stdOk && nameOk && finalOk && dispOk && (afterCloseAttr == 0xFFFFFFFFu);
        }
        if (ok) {
            passed++;
            PrintLn(hOut, "[M67 Test 3] PASS: SetEndOfFile (32->12B) + FileBasic/Std/Name/FinalPath + FileDispositionInfo Delete-On-Close");
        } else {
            AppStr("[M67 Test 3] FAIL: sz="); AppDec(static_cast<uint64_t>(truncSz));
            AppStr(" attr="); AppHex(attrsGot, 4);
            AppStr(" b/s/n/f="); AppDec(basicOk ? 1 : 0); AppStr("/"); AppDec(stdOk ? 1 : 0);
            AppStr("/"); AppDec(nameOk ? 1 : 0); AppStr("/"); AppDec(finalOk ? 1 : 0);
            AppStr(" afterDel="); AppHex(afterCloseAttr, 8); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 4: Complete NT Thread Pool TP_WAIT (WAIT_OBJECT_0 + WAIT_TIMEOUT)
    // ------------------------------------------------------------------------
    {
        void* hEv = CreateEventW(nullptr, 1, 0, nullptr);
        TpWaitCtx wCtx{};
        void* pwa = hEv ? CreateThreadpoolWait(&TpWaitCallback, &wCtx, nullptr) : nullptr;
        bool sigOk = false, timeoutOk = false;
        uint32_t sigApic = 0u, toApic = 0u;
        if (pwa) {
            // Phase A: Signal event from BSP -> AP fires WAIT_OBJECT_0 (0)
            SetThreadpoolWait(pwa, hEv, nullptr);
            Sleep(10u);
            SetEvent(hEv);
            WaitForThreadpoolWaitCallbacks(pwa, 0);
            sigApic = wCtx.lastApic;
            sigOk = (wCtx.fired == 1u && wCtx.lastResult == 0u && sigApic >= 1u);

            // Phase B: Unsignaled event + 20ms relative timeout -> AP fires WAIT_TIMEOUT (0x102)
            ResetEvent(hEv);
            int64_t rel20ms = -200000LL;
            SetThreadpoolWait(pwa, hEv, &rel20ms);
            WaitForThreadpoolWaitCallbacks(pwa, 0);
            toApic = wCtx.lastApic;
            timeoutOk = (wCtx.fired == 2u && wCtx.lastResult == 0x00000102u && toApic >= 1u);

            CloseThreadpoolWait(pwa);
        }
        if (hEv) CloseHandle(hEv);

        if (sigOk && timeoutOk) {
            passed++;
            AppStr("[M67 Test 4] PASS: Thread Pool TP_WAIT (WAIT_OBJECT_0 APIC=");
            AppDec(sigApic); AppStr(" + WAIT_TIMEOUT 0x102 APIC="); AppDec(toApic); AppStr(")\r\n"); Flush(hOut);
        } else {
            AppStr("[M67 Test 4] FAIL: sigOk="); AppDec(sigOk ? 1 : 0);
            AppStr(" toOk="); AppDec(timeoutOk ? 1 : 0);
            AppStr(" fired="); AppDec(wCtx.fired);
            AppStr(" lastRes="); AppHex(wCtx.lastResult, 4); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 5: Complete NT Thread Pool TP_IO over Overlapped NPFS Named Pipe
    // ------------------------------------------------------------------------
    {
        void* hSrv = CreateNamedPipeW(L"\\\\.\\pipe\\M67TpIoPipe", 0x40000003u, 0u, 1u, 1024u, 1024u, 0u, nullptr);
        void* hCli = (hSrv && hSrv != reinterpret_cast<void*>(-1))
            ? CreateFileW(L"\\\\.\\pipe\\M67TpIoPipe", 0xC0000000u, 0u, nullptr, 3u, 0u, nullptr)
            : reinterpret_cast<void*>(-1);
        TpIoCtx ioCtx{};
        void* pio = (hCli && hCli != reinterpret_cast<void*>(-1))
            ? CreateThreadpoolIo(hSrv, &TpIoCallback, &ioCtx, nullptr)
            : nullptr;

        char rxBuf[64]{};
        micant::abi::MicaOverlapped ov{};
        bool pendingOk = false;
        if (pio) {
            // Exercise Start + Cancel pairing first
            StartThreadpoolIo(pio);
            CancelThreadpoolIo(pio);

            // Real async overlapped pipe read -> ERROR_IO_PENDING (997), completed by client write!
            StartThreadpoolIo(pio);
            uint32_t nr = 0u;
            int32_t rOk = ReadFile(hSrv, rxBuf, 64u, &nr, &ov);
            uint32_t rErr = rOk ? 0u : GetLastError();
            pendingOk = (!rOk && rErr == 997u) || (rOk != 0);

            uint32_t nw = 0u;
            (void)WriteFile(hCli, "TP_IO-M67-Overlapped!", 21u, &nw, nullptr);
            WaitForThreadpoolIoCallbacks(pio, 0);
            CloseThreadpoolIo(pio);
        }
        if (hCli && hCli != reinterpret_cast<void*>(-1)) CloseHandle(hCli);
        if (hSrv && hSrv != reinterpret_cast<void*>(-1)) CloseHandle(hSrv);
        ShutdownThreadpoolMica();

        bool ok = pendingOk && ioCtx.fired == 1u && ioCtx.ioResult == 0u &&
                  ioCtx.bytesXfer == 21u && ioCtx.observedOv == &ov &&
                  ioCtx.apicId >= 1u && StrContains(rxBuf, "TP_IO-M67-Overlapped!");
        if (ok) {
            passed++;
            AppStr("[M67 Test 5] PASS: Thread Pool TP_IO Overlapped NPFS Pipe (21B APIC=");
            AppDec(ioCtx.apicId); AppStr(" IOCP Zero-Leak)\r\n"); Flush(hOut);
        } else {
            AppStr("[M67 Test 5] FAIL: pend="); AppDec(pendingOk ? 1 : 0);
            AppStr(" fired="); AppDec(ioCtx.fired); AppStr(" res="); AppDec(ioCtx.ioResult);
            AppStr(" bytes="); AppDec(ioCtx.bytesXfer); AppStr(" apic="); AppDec(ioCtx.apicId);
            AppStr(" rx='"); AppStr(rxBuf); AppStr("'\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 6: Unmodified Retail C++23 <filesystem>+<fstream>+<chrono>+<regex>
    //         across BOTH C:\ (NTFS 3.1) and E:\ (LSW 180 Linux Ext4)!
    // ------------------------------------------------------------------------
    {
        uint32_t exitCode = 0u;
        char cap[2048]{};
        bool ran = RunChildCapture(
            L"C:\\Windows\\System32\\unmod_fs_cxx23.exe",
            L"C:\\Windows\\System32\\unmod_fs_cxx23.exe",
            exitCode, cap, sizeof(cap)
        );
        bool ok = ran && exitCode == 0x67u &&
                  StrContains(cap, "[UNMOD_FS_CXX23] PASS") &&
                  StrContains(cap, "regex=67174") &&
                  StrContains(cap, "ntfsClean=1") &&
                  StrContains(cap, "ext4Bytes=22") &&
                  StrContains(cap, "ext4Clean=1");
        if (ok) {
            passed++;
            PrintLn(hOut, "[M67 Test 6] PASS: Unmodified Retail C++23 <filesystem>+<fstream>+<regex>+<chrono> (NTFS C:\\ + LSW 180 Ext4 E:\\ Exit=0x67)");
        } else {
            AppStr("[M67 Test 6] FAIL: ran="); AppDec(ran ? 1 : 0);
            AppStr(" exit="); AppHex(exitCode, 4); AppStr(" out='"); AppStr(cap); AppStr("'\r\n");
            Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 7: 174-Export WDK Live Audit (micadiag.sys 170 IAT, IOCTL 0x002200D4)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaFs67WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioctl{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) ioctl.deviceName[i] = kDev[i];
        ioctl.ioControlCode = micant::abi::MICA_IOCTL_DIAG_FS67_WDK_AUDIT;
        ioctl.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        ioctl.outputLength  = sizeof(rep);
        int32_t iok = DeviceIoControlMica(&ioctl);
        (void)DeleteFileW(L"C:\\m67_zw_wdk.txt"); // Clean up Ring-0 ZwCreateFile test artifact

        bool ok = iok && ioctl.outBytesReturned == sizeof(rep) &&
                  rep.magic == micant::abi::MICA_FS67_MAGIC &&
                  rep.exportsTested == 8u &&
                  rep.dosSymLinkOk == 1u &&
                  rep.zwFileRoundtripOk == 1u &&
                  rep.zwBytesVerified == 36u &&
                  rep.sysTimeNonZero == 1u &&
                  rep.timeFieldsOk == 1u &&
                  rep.timeFieldsYear >= 2026u &&
                  rep.wdkTotalExports >= 174u;
        if (ok) {
            passed++;
            AppStr("[M67 Test 7] PASS: 174-Export WDK Audit (micadiag.sys 170 IAT | IoSymLink=1 ZwFile=");
            AppDec(rep.zwBytesVerified); AppStr("B Time="); AppDec(rep.timeFieldsYear); AppStr("-");
            AppDec(rep.timeFieldsMonth); AppStr("-"); AppDec(rep.timeFieldsDay);
            AppStr(" WDK="); AppDec(rep.wdkTotalExports); AppStr(")\r\n"); Flush(hOut);
        } else {
            AppStr("[M67 Test 7] FAIL: iok="); AppDec(iok); AppStr(" ret="); AppDec(ioctl.outBytesReturned);
            AppStr(" magic="); AppHex(rep.magic, 8);
            AppStr(" dos/zw/sys/tf="); AppDec(rep.dosSymLinkOk); AppStr("/"); AppDec(rep.zwFileRoundtripOk);
            AppStr("/"); AppDec(rep.sysTimeNonZero); AppStr("/"); AppDec(rep.timeFieldsOk);
            AppStr(" zwB="); AppDec(rep.zwBytesVerified); AppStr(" yr="); AppDec(rep.timeFieldsYear);
            AppStr(" wdk="); AppDec(rep.wdkTotalExports); AppStr("\r\n"); Flush(hOut);
        }
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M67 Telemetry (SSN 0xFB + SSN 0xF8 activeThreadsNow==0)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaFs67Telemetry tel{};
        micant::abi::MicaMtThreadTelemetry mtTel{};
        int32_t q1 = QueryFs67TelemetryMica(&tel);
        int32_t q2 = QueryMtThreadTelemetryMica(&mtTel);
        bool ok = q1 && q2 &&
                  tel.magic == micant::abi::MICA_FS67_MAGIC &&
                  tel.dirWatchesServiced >= 1u &&
                  tel.dirEventsPublished >= 4u &&
                  tel.symlinksCreated >= 1u &&
                  tel.symlinksResolved >= 1u &&
                  tel.hardLinksCreated >= 1u &&
                  tel.metaQueriesServiced >= 4u &&
                  tel.setEndOfFileOps >= 1u &&
                  tel.deleteOnCloseOps >= 1u &&
                  tel.dosSymLinksActive == 0u &&
                  tel.zwFileOpsServiced >= 4u &&
                  tel.wdkExportCount >= 174u &&
                  mtTel.activeThreadsNow == 0u;
        if (ok) {
            passed++;
            AppStr("[M67 Test 8] PASS: Zero-Leak FS67 Telemetry (Watches=");
            AppDec(tel.dirWatchesServiced); AppStr(" Events="); AppDec(tel.dirEventsPublished);
            AppStr(" Sym="); AppDec(tel.symlinksCreated); AppStr("/"); AppDec(tel.symlinksResolved);
            AppStr(" Hard="); AppDec(tel.hardLinksCreated); AppStr(" EOF="); AppDec(tel.setEndOfFileOps);
            AppStr(" DelClose="); AppDec(tel.deleteOnCloseOps); AppStr(" DosSym="); AppDec(tel.dosSymLinksActive);
            AppStr(" ZwOps="); AppDec(tel.zwFileOpsServiced); AppStr(" Active="); AppDec(mtTel.activeThreadsNow);
            AppStr(" WDK="); AppDec(tel.wdkExportCount); AppStr(")\r\n"); Flush(hOut);
        } else {
            AppStr("[M67 Test 8] FAIL: q="); AppDec(q1); AppStr("/"); AppDec(q2);
            AppStr(" w="); AppDec(tel.dirWatchesServiced); AppStr(" ev="); AppDec(tel.dirEventsPublished);
            AppStr(" sym="); AppDec(tel.symlinksCreated); AppStr("/"); AppDec(tel.symlinksResolved);
            AppStr(" hl="); AppDec(tel.hardLinksCreated); AppStr(" meta="); AppDec(tel.metaQueriesServiced);
            AppStr(" eof="); AppDec(tel.setEndOfFileOps); AppStr(" dc="); AppDec(tel.deleteOnCloseOps);
            AppStr(" dos="); AppDec(tel.dosSymLinksActive); AppStr(" zw="); AppDec(tel.zwFileOpsServiced);
            AppStr(" act="); AppDec(mtTel.activeThreadsNow); AppStr(" wdk="); AppDec(tel.wdkExportCount);
            AppStr("\r\n"); Flush(hOut);
        }
    }

    AppStr("[M67] SUMMARY: "); AppDec(passed); AppStr("/"); AppDec(TOTAL);
    AppStr(passed == TOTAL ? " PASSED (100% CLEAN-ROOM REAL-TIME FS + SYMLINKS + TP_WAIT/TP_IO + RETAIL <filesystem> + 174-WDK!)\r\n" : " FAILED!\r\n");
    Flush(hOut);
    ExitProcess(passed == TOTAL ? 0u : 1u);
}
