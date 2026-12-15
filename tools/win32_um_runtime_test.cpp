/**
 * @file win32_um_runtime_test.cpp
 * @brief Milestone 60: Authentic User-Mode Runtime & Win32 Subsystem Parity Suite (8/8).
 *
 * Pure Ring-3 PE32+ executable with ZERO direct `syscall` instructions!
 * Dynamically links 6 real System32 DLLs via genuine PE32+ Import Address Tables:
 *   KERNEL32.dll + USER32.dll + UCRTBASE.dll + OLE32.dll + SHELL32.dll + COMCTL32.dll
 *   (transitively loading GDI32.dll + NTDLL.dll = 8 live System32 DLLs in private CR3!)
 *
 * Tests:
 *   1. Dynamic NT Process & Private Heap (HeapCreate/Alloc/ReAlloc in-place/Coalesce/128KiB VM/Validate/Destroy)
 *   2. Win32 x64 Fibers (ConvertThreadToFiber, 2 Coroutines x 6 rounds, GPR + XMM preservation, DeleteFiber)
 *   3. Fiber Local Storage (FlsAlloc w/ destructor callback, per-fiber isolation, DeleteFiber & FlsFree dtors)
 *   4. SetUnhandledExceptionFilter (hardware #PF demand-unprotect recovery + EXECUTE_HANDLER + Ring-0 crash isolation)
 *   5. Universal C Runtime ucrtbase.dll (malloc/calloc/realloc/_msize, snprintf, qsort/bsearch, _errno, NTFS FILE*, LIFO atexit)
 *   6. COM Runtime ole32.dll (CoInitializeEx STA/MTA/RPC_E_CHANGED_MODE, CoTaskMem*, CLSID round-trip, CoRegisterClassObject + CoCreateInstance)
 *   7. Shell API shell32.dll (CommandLineToArgvW quote/backslash rules, SHGetFolderPathW, SHGetKnownFolderPath, SHFileOperationW, ShellExecuteExW)
 *   8. Common Controls comctl32.dll (InitCommonControlsEx, dynamic ImageList, chained SetWindowSubclass/DefSubclassProc/RemoveWindowSubclass)
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/seh.hpp"

extern "C" {

// ============================================================================
// Dynamic Imports from KERNEL32.dll
// ============================================================================
struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

using FiberStartFn  = void (*)(void*);
using FlsCallbackFn = void (*)(void*);
using UefFilterFn   = int32_t (*)(micant::abi::MicaExceptionPointers*);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* name, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t attr, void* tmpl) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh,
    uint32_t flags, void* env, const wchar_t* dir, void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t sz, uint32_t type, uint32_t prot) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t sz, uint32_t freeType) noexcept;
__declspec(dllimport) int32_t  VirtualProtect(void* addr, size_t sz, uint32_t newProt, uint32_t* oldProt) noexcept;
__declspec(dllimport) void     RaiseException(uint32_t code, uint32_t flags, uint32_t nArgs, const uint64_t* args) noexcept;

__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapCreate(uint32_t flOptions, size_t dwInit, size_t dwMax) noexcept;
__declspec(dllimport) int32_t  HeapDestroy(void* hHeap) noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*    HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) size_t   HeapSize(void* hHeap, uint32_t dwFlags, const void* lpMem) noexcept;
__declspec(dllimport) int32_t  HeapValidate(void* hHeap, uint32_t dwFlags, const void* lpMem) noexcept;
__declspec(dllimport) int32_t  QueryHeapStatsMica(void* hHeap, uint32_t* a, uint32_t* f, uint32_t* c, uint32_t* s) noexcept;
__declspec(dllimport) void*    LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void*    LocalFree(void* hMem) noexcept;
__declspec(dllimport) void*    GlobalAlloc(uint32_t uFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*    GlobalFree(void* hMem) noexcept;
__declspec(dllimport) void*    SetUnhandledExceptionFilter(void* filter) noexcept;

__declspec(dllimport) void*    ConvertThreadToFiber(void* lpParam) noexcept;
__declspec(dllimport) int32_t  ConvertFiberToThread() noexcept;
__declspec(dllimport) void*    CreateFiber(size_t dwStackSize, FiberStartFn lpStart, void* lpParam) noexcept;
__declspec(dllimport) void     SwitchToFiber(void* lpFiber) noexcept;
__declspec(dllimport) void     DeleteFiber(void* lpFiber) noexcept;
__declspec(dllimport) void*    GetCurrentFiber() noexcept;
__declspec(dllimport) void*    GetFiberData() noexcept;
__declspec(dllimport) int32_t  IsThreadAFiber() noexcept;
__declspec(dllimport) uint32_t FlsAlloc(FlsCallbackFn lpCallback) noexcept;
__declspec(dllimport) int32_t  FlsFree(uint32_t dwFlsIndex) noexcept;
__declspec(dllimport) int32_t  FlsSetValue(uint32_t dwFlsIndex, void* lpFlsData) noexcept;
__declspec(dllimport) void*    FlsGetValue(uint32_t dwFlsIndex) noexcept;

// ============================================================================
// Dynamic Imports from UCRTBASE.dll
// ============================================================================
__declspec(dllimport) int*        _errno() noexcept;
__declspec(dllimport) void*       malloc(size_t size) noexcept;
__declspec(dllimport) void*       calloc(size_t num, size_t size) noexcept;
__declspec(dllimport) void*       realloc(void* ptr, size_t size) noexcept;
__declspec(dllimport) void        free(void* ptr) noexcept;
__declspec(dllimport) size_t      _msize(void* ptr) noexcept;
__declspec(dllimport) void*       memmove(void* dest, const void* src, size_t n) noexcept;
__declspec(dllimport) int         memcmp(const void* s1, const void* s2, size_t n) noexcept;
__declspec(dllimport) size_t      strlen(const char* s) noexcept;
__declspec(dllimport) int         strcmp(const char* s1, const char* s2) noexcept;
__declspec(dllimport) const char* strstr(const char* haystack, const char* needle) noexcept;
__declspec(dllimport) long        strtol(const char* nptr, char** endptr, int base) noexcept;
__declspec(dllimport) int         atoi(const char* s) noexcept;
__declspec(dllimport) int         snprintf(char* out, size_t cap, const char* fmt, ...) noexcept;
__declspec(dllimport) void*       fopen(const char* filename, const char* mode) noexcept;
__declspec(dllimport) int         fclose(void* stream) noexcept;
__declspec(dllimport) size_t      fread(void* ptr, size_t size, size_t nmemb, void* stream) noexcept;
__declspec(dllimport) size_t      fwrite(const void* ptr, size_t size, size_t nmemb, void* stream) noexcept;
__declspec(dllimport) int         fseek(void* stream, long offset, int origin) noexcept;
__declspec(dllimport) long        ftell(void* stream) noexcept;
__declspec(dllimport) void        qsort(void* base, size_t nmemb, size_t size, int (*compar)(const void*, const void*)) noexcept;
__declspec(dllimport) void*       bsearch(const void* key, const void* base, size_t nmemb, size_t size, int (*compar)(const void*, const void*)) noexcept;
__declspec(dllimport) int         atexit(void (*func)()) noexcept;
__declspec(dllimport) void        exit(int code) noexcept;

// ============================================================================
// Dynamic Imports from OLE32.dll
// ============================================================================
struct TestGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};

__declspec(dllimport) int32_t CoInitializeEx(void* pvReserved, unsigned long dwCoInit) noexcept;
__declspec(dllimport) void    CoUninitialize() noexcept;
__declspec(dllimport) void*   CoTaskMemAlloc(size_t cb) noexcept;
__declspec(dllimport) void*   CoTaskMemRealloc(void* pv, size_t cb) noexcept;
__declspec(dllimport) void    CoTaskMemFree(void* pv) noexcept;
__declspec(dllimport) int32_t IsEqualGUID(const void* g1, const void* g2) noexcept;
__declspec(dllimport) int32_t StringFromCLSID(const void* rclsid, wchar_t** lplpsz) noexcept;
__declspec(dllimport) int32_t CLSIDFromString(const wchar_t* lpsz, void* pclsid) noexcept;
__declspec(dllimport) int32_t CoRegisterClassObject(const void* rclsid, void* pUnk, unsigned long clsCtx, unsigned long flags, uint32_t* lpdwReg) noexcept;
__declspec(dllimport) int32_t CoRevokeClassObject(uint32_t dwRegister) noexcept;
__declspec(dllimport) int32_t CoCreateInstance(const void* rclsid, void* pOuter, unsigned long clsCtx, const void* riid, void** ppv) noexcept;

// ============================================================================
// Dynamic Imports from SHELL32.dll
// ============================================================================
struct ShellExecuteInfoW {
    uint32_t       cbSize;
    uint32_t       fMask;
    void*          hwnd;
    const wchar_t* lpVerb;
    const wchar_t* lpFile;
    const wchar_t* lpParameters;
    const wchar_t* lpDirectory;
    int32_t        nShow;
    uint32_t       pad0;
    void*          hInstApp;
    void*          lpIDList;
    const wchar_t* lpClass;
    void*          hkeyClass;
    uint32_t       dwHotKey;
    uint32_t       pad1;
    void*          hIconOrMonitor;
    void*          hProcess;
};

struct ShFileOpStructW {
    void*          hwnd;
    uint32_t       wFunc;
    uint32_t       pad0;
    const wchar_t* pFrom;
    const wchar_t* pTo;
    uint16_t       fFlags;
    uint16_t       pad1;
    int32_t        fAnyOperationsAborted;
    void*          hNameMappings;
    const wchar_t* lpszProgressTitle;
};

__declspec(dllimport) wchar_t** CommandLineToArgvW(const wchar_t* lpCmdLine, int* pNumArgs) noexcept;
__declspec(dllimport) int       SHGetFolderPathW(void* hwnd, int csidl, void* hToken, unsigned long flags, wchar_t* pszPath) noexcept;
__declspec(dllimport) int       SHGetKnownFolderPath(const void* rfid, unsigned long flags, void* hToken, wchar_t** ppszPath) noexcept;
__declspec(dllimport) bool      ShellExecuteExW(void* pExecInfo) noexcept;
__declspec(dllimport) int       SHFileOperationW(void* lpFileOp) noexcept;

// ============================================================================
// Dynamic Imports from USER32.dll & COMCTL32.dll
// ============================================================================
using WndProcFn      = int64_t (*)(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam);
using SubclassProcFn = int64_t (*)(void* hWnd, uint32_t uMsg, uint64_t wParam, int64_t lParam, uintptr_t uIdSubclass, uintptr_t dwRefData);

struct WndClassExW {
    uint32_t       cbSize;
    uint32_t       style;
    WndProcFn      lpfnWndProc;
    int32_t        cbClsExtra;
    int32_t        cbWndExtra;
    void*          hInstance;
    void*          hIcon;
    void*          hCursor;
    void*          hbrBackground;
    const wchar_t* lpszMenuName;
    const wchar_t* lpszClassName;
    void*          hIconSm;
};

struct InitCommonControlsExStruct {
    uint32_t dwSize;
    uint32_t dwICC;
};

__declspec(dllimport) uint16_t RegisterClassExW(const WndClassExW* wc) noexcept;
__declspec(dllimport) void*    CreateWindowExW(uint32_t ex, const wchar_t* cls, const wchar_t* title, uint32_t style, int x, int y, int w, int h, void* p, void* m, void* inst, void* lp) noexcept;
__declspec(dllimport) bool     DestroyWindow(void* hWnd) noexcept;
__declspec(dllimport) int64_t  SendMessageW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;
__declspec(dllimport) int64_t  DefWindowProcW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;

__declspec(dllimport) bool     InitCommonControlsEx(const void* lpInitCtrls) noexcept;
__declspec(dllimport) uint32_t GetInitCommonControlsMaskMica() noexcept;
__declspec(dllimport) void*    ImageList_Create(int32_t cx, int32_t cy, uint32_t flags, int32_t cInit, int32_t cGrow) noexcept;
__declspec(dllimport) int32_t  ImageList_Destroy(void* himl) noexcept;
__declspec(dllimport) int32_t  ImageList_Add(void* himl, void* hbm, void* mask) noexcept;
__declspec(dllimport) int32_t  ImageList_Remove(void* himl, int32_t i) noexcept;
__declspec(dllimport) int32_t  ImageList_GetImageCount(void* himl) noexcept;
__declspec(dllimport) int32_t  ImageList_GetIconSize(void* himl, int32_t* cx, int32_t* cy) noexcept;
__declspec(dllimport) int32_t  SetWindowSubclass(void* hWnd, SubclassProcFn pfn, uintptr_t id, uintptr_t ref) noexcept;
__declspec(dllimport) int32_t  GetWindowSubclass(void* hWnd, SubclassProcFn pfn, uintptr_t id, uintptr_t* outRef) noexcept;
__declspec(dllimport) int32_t  RemoveWindowSubclass(void* hWnd, SubclassProcFn pfn, uintptr_t id) noexcept;
__declspec(dllimport) int64_t  DefSubclassProc(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;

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

} // extern "C"

namespace {

static void* g_hOut = nullptr;

// Atomic 512-byte line printer to prevent UART interleaving
static void printLine(const char* s) noexcept {
    char buf[512];
    size_t n = 0u;
    while (s[n] && n + 2u < sizeof(buf)) { buf[n] = s[n]; ++n; }
    buf[n++] = '\r';
    buf[n++] = '\n';
    uint32_t wrote = 0u;
    (void)WriteFile(g_hOut, buf, static_cast<uint32_t>(n), &wrote, nullptr);
}

static bool wideStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0u;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

static bool spawnSelfChild(const wchar_t* arg, uint32_t* outExitCode) noexcept {
    wchar_t cmd[256]{};
    const wchar_t* base = L"C:\\Windows\\System32\\win32_um_runtime_test.exe ";
    size_t p = 0u;
    while (base[p] && p + 1u < 256u) { cmd[p] = base[p]; ++p; }
    size_t k = 0u;
    while (arg[k] && p + 1u < 256u) { cmd[p++] = arg[k++]; }
    cmd[p] = 0;

    ProcessInformation pi{};
    if (!CreateProcessW(L"C:\\Windows\\System32\\win32_um_runtime_test.exe", cmd,
                        nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi)) {
        return false;
    }
    (void)WaitForSingleObject(pi.hProcess, 10000u);
    uint32_t code = 0xFFFFFFFFu;
    (void)GetExitCodeProcess(pi.hProcess, &code);
    if (pi.hThread)  CloseHandle(pi.hThread);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    if (outExitCode) *outExitCode = code;
    return true;
}

// ============================================================================
// Child Sub-Mode Helpers (UEF Recovery, UEF Continue-Search, LIFO atexit)
// ============================================================================

static void*             g_uefProtectedPage = nullptr;
static volatile uint32_t g_uefPfRecovered   = 0u;

static int32_t uefRecoverHandler(micant::abi::MicaExceptionPointers* ep) noexcept {
    if (!ep || !ep->exceptionRecord) return 0;
    if (ep->exceptionRecord->exceptionCode == micant::abi::MICA_STATUS_ACCESS_VIOLATION &&
        g_uefProtectedPage != nullptr && g_uefPfRecovered == 0u) {
        uint32_t oldProt = 0u;
        if (VirtualProtect(g_uefProtectedPage, 4096u, 0x04u /*PAGE_READWRITE*/, &oldProt)) {
            g_uefPfRecovered = 1u;
            return micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION; // -1
        }
    }
    if (ep->exceptionRecord->exceptionCode == 0xE0006002u) {
        return 1; // EXCEPTION_EXECUTE_HANDLER -> clean exit with 0xE0006002!
    }
    return 0;
}

static int32_t uefDeclineHandler(micant::abi::MicaExceptionPointers* /*ep*/) noexcept {
    return 0; // EXCEPTION_CONTINUE_SEARCH -> Ring-0 crash isolation!
}

static void runChildUefRecover() noexcept {
    g_uefProtectedPage = VirtualAlloc(nullptr, 4096u, 0x3000u, 0x01u /*PAGE_NOACCESS*/);
    if (!g_uefProtectedPage) ExitProcess(0xEE01u);

    void* prev = SetUnhandledExceptionFilter(reinterpret_cast<void*>(&uefRecoverHandler));
    if (prev != nullptr) ExitProcess(0xEE02u);

    // Deliberate hardware #PF on PAGE_NOACCESS page -> UEF unprotects & resumes!
    auto* slot = static_cast<volatile uint32_t*>(g_uefProtectedPage);
    *slot = 0x6060CAFEu;
    uint32_t readBack = *slot;
    (void)VirtualFree(g_uefProtectedPage, 0u, 0x8000u);
    if (g_uefPfRecovered != 1u || readBack != 0x6060CAFEu) ExitProcess(0xEE03u);

    // Second check: RaiseException caught by UEF returning EXCEPTION_EXECUTE_HANDLER!
    RaiseException(0xE0006002u, 0u, 0u, nullptr);
    ExitProcess(0xEE04u); // Should never reach here!
}

static void runChildUefSearch() noexcept {
    (void)SetUnhandledExceptionFilter(reinterpret_cast<void*>(&uefDeclineHandler));
    // Unhandled null dereference -> UEF declines -> Ring-0 crash isolation!
    auto* bad = reinterpret_cast<volatile uint32_t*>(0x0000000000000040ULL);
    *bad = 0xDEADu;
    ExitProcess(0xEE05u);
}

static char   g_atExitSeq[8]{};
static size_t g_atExitLen = 0u;

static void atExitCb1() noexcept {
    if (g_atExitLen < 7u) g_atExitSeq[g_atExitLen++] = '1';
    // Last LIFO handler writes exact order to NTFS for parent verification!
    void* fp = fopen("C:\\MicaNT\\m60_atexit.txt", "wb");
    if (fp) {
        (void)fwrite(g_atExitSeq, 1u, g_atExitLen, fp);
        (void)fclose(fp);
    }
}
static void atExitCb2() noexcept { if (g_atExitLen < 7u) g_atExitSeq[g_atExitLen++] = '2'; }
static void atExitCb3() noexcept { if (g_atExitLen < 7u) g_atExitSeq[g_atExitLen++] = '3'; }

static void runChildAtExit() noexcept {
    (void)atexit(&atExitCb1);
    (void)atexit(&atExitCb2);
    (void)atexit(&atExitCb3);
    exit(0x60B2);
}

// ============================================================================
// Test 1: Dynamic NT Process & Private Heap
// ============================================================================
static bool runTest1Heap() noexcept {
    void* hProc = GetProcessHeap();
    if (!hProc || !HeapValidate(hProc, 0u, nullptr)) return false;

    void* hPriv = HeapCreate(0u, 65536u, 0u);
    if (!hPriv || !HeapValidate(hPriv, 0u, nullptr)) return false;

    auto* a = static_cast<uint8_t*>(HeapAlloc(hPriv, 0x08u /*HEAP_ZERO_MEMORY*/, 256u));
    auto* b = static_cast<uint8_t*>(HeapAlloc(hPriv, 0u, 512u));
    auto* c = static_cast<uint8_t*>(HeapAlloc(hPriv, 0u, 256u));
    auto* d = static_cast<uint8_t*>(HeapAlloc(hPriv, 0u, 1024u));
    if (!a || !b || !c || !d) return false;

    bool zeroOk = true;
    for (size_t i = 0u; i < 256u; ++i) {
        if (a[i] != 0u) { zeroOk = false; break; }
        a[i] = static_cast<uint8_t>((i ^ 0x5Au) & 0xFFu);
    }
    if (!zeroOk) return false;
    if (HeapSize(hPriv, 0u, a) != 256u || HeapSize(hPriv, 0u, b) != 512u || HeapSize(hPriv, 0u, d) != 1024u) {
        return false;
    }

    // Free adjacent blocks b & c -> must trigger real boundary-tag coalescing!
    if (!HeapFree(hPriv, 0u, b) || !HeapFree(hPriv, 0u, c)) return false;
    uint32_t allocs = 0u, frees = 0u, coalesces = 0u, segs = 0u;
    if (!QueryHeapStatsMica(hPriv, &allocs, &frees, &coalesces, &segs)) return false;
    if (coalesces < 1u) return false;

    // Grow `a` in-place into the coalesced free block right after `a`!
    auto* aGrown = static_cast<uint8_t*>(
        HeapReAlloc(hPriv, 0x08u | 0x10u /*HEAP_ZERO_MEMORY|HEAP_REALLOC_IN_PLACE_ONLY*/, a, 512u)
    );
    if (aGrown != a || HeapSize(hPriv, 0u, aGrown) != 512u) return false;
    for (size_t i = 0u; i < 256u; ++i) {
        if (aGrown[i] != static_cast<uint8_t>((i ^ 0x5Au) & 0xFFu)) return false;
    }
    for (size_t i = 256u; i < 512u; ++i) {
        if (aGrown[i] != 0u) return false;
    }

    // Direct-VM 128 KiB large allocation (double the legacy 64 KiB cap!)
    auto* big = static_cast<uint8_t*>(HeapAlloc(hPriv, 0x08u, 131072u));
    if (!big || HeapSize(hPriv, 0u, big) != 131072u || !HeapValidate(hPriv, 0u, big)) return false;
    big[0] = 0xABu;
    big[131071] = 0xCDu;
    if (big[0] != 0xABu || big[131071] != 0xCDu) return false;
    if (!HeapFree(hPriv, 0u, big)) return false;

    if (!HeapFree(hPriv, 0u, aGrown) || !HeapFree(hPriv, 0u, d)) return false;
    if (!HeapValidate(hPriv, 0u, nullptr)) return false;
    if (!HeapDestroy(hPriv)) return false;

    // LocalAlloc / GlobalAlloc round-trip on Process Heap
    auto* loc = static_cast<uint8_t*>(LocalAlloc(0x40u, 128u));
    auto* glb = static_cast<uint8_t*>(GlobalAlloc(0x40u, 128u));
    if (!loc || !glb || loc[0] != 0u || glb[127] != 0u) return false;
    if (LocalFree(loc) != nullptr || GlobalFree(glb) != nullptr) return false;
    return HeapValidate(hProc, 0u, nullptr) != 0;
}

// ============================================================================
// Test 2: Win32 x64 Fibers (Coroutine Ping-Pong + XMM6..XMM15 Preservation)
// ============================================================================
static void*    g_fibMain = nullptr;
static void*    g_fibA    = nullptr;
static void*    g_fibB    = nullptr;
static uint32_t g_fibTrace[16]{};
static uint32_t g_fibTraceLen = 0u;
static bool     g_fibRegsOk   = true;

static void fiberProcA(void* param) noexcept {
    volatile double dKeep = 3.141592653589793;
    uint64_t gprKeep = 0xA1B2C3D4E5F60718ULL;
    for (uint32_t round = 0u; round < 6u; ++round) {
        if (param != reinterpret_cast<void*>(0xAAAAULL) || GetFiberData() != param) g_fibRegsOk = false;
        if (gprKeep != 0xA1B2C3D4E5F60718ULL + round) g_fibRegsOk = false;
        double expected = 3.141592653589793 + static_cast<double>(round);
        double diff = dKeep - expected;
        if (diff < -1e-9 || diff > 1e-9) g_fibRegsOk = false;

        if (g_fibTraceLen < 16u) g_fibTrace[g_fibTraceLen++] = 0xA0u + round;
        gprKeep += 1ULL;
        dKeep = dKeep + 1.0;
        SwitchToFiber(g_fibB);
    }
    SwitchToFiber(g_fibMain);
}

static void fiberProcB(void* param) noexcept {
    volatile double dKeep = 2.718281828459045;
    uint64_t gprKeep = 0x5566778899AABBCCULL;
    for (uint32_t round = 0u; round < 6u; ++round) {
        if (param != reinterpret_cast<void*>(0xBBBBULL) || GetFiberData() != param) g_fibRegsOk = false;
        if (gprKeep != 0x5566778899AABBCCULL + round) g_fibRegsOk = false;
        double expected = 2.718281828459045 + static_cast<double>(round);
        double diff = dKeep - expected;
        if (diff < -1e-9 || diff > 1e-9) g_fibRegsOk = false;

        if (g_fibTraceLen < 16u) g_fibTrace[g_fibTraceLen++] = 0xB0u + round;
        gprKeep += 1ULL;
        dKeep = dKeep + 1.0;
        SwitchToFiber(g_fibMain);
    }
    SwitchToFiber(g_fibMain);
}

static bool runTest2Fibers() noexcept {
    if (IsThreadAFiber() != 0) return false;
    g_fibTraceLen = 0u;
    g_fibRegsOk = true;

    g_fibMain = ConvertThreadToFiber(reinterpret_cast<void*>(0x1111ULL));
    if (!g_fibMain || IsThreadAFiber() != 1 || GetCurrentFiber() != g_fibMain) return false;
    if (GetFiberData() != reinterpret_cast<void*>(0x1111ULL)) return false;

    g_fibA = CreateFiber(65536u, &fiberProcA, reinterpret_cast<void*>(0xAAAAULL));
    g_fibB = CreateFiber(65536u, &fiberProcB, reinterpret_cast<void*>(0xBBBBULL));
    if (!g_fibA || !g_fibB) return false;

    for (uint32_t round = 0u; round < 6u; ++round) {
        SwitchToFiber(g_fibA);
        if (GetFiberData() != reinterpret_cast<void*>(0x1111ULL)) g_fibRegsOk = false;
    }

    DeleteFiber(g_fibA);
    DeleteFiber(g_fibB);
    if (!ConvertFiberToThread() || IsThreadAFiber() != 0) return false;

    if (!g_fibRegsOk || g_fibTraceLen != 12u) return false;
    for (uint32_t r = 0u; r < 6u; ++r) {
        if (g_fibTrace[r * 2u] != (0xA0u + r) || g_fibTrace[r * 2u + 1u] != (0xB0u + r)) return false;
    }
    return true;
}

// ============================================================================
// Test 3: Fiber Local Storage (FLS) + Automatic Destructor Callbacks
// ============================================================================
static uint32_t  g_flsIdx       = 0xFFFFFFFFu;
static uint32_t  g_flsDtorCount = 0u;
static uintptr_t g_flsDtorSum   = 0u;
static void*     g_flsMainFib   = nullptr;
static bool      g_flsFiberOk   = true;

static void flsDtorCallback(void* val) noexcept {
    g_flsDtorCount++;
    g_flsDtorSum += reinterpret_cast<uintptr_t>(val);
}

static void flsWorkerFiber(void* param) noexcept {
    if (!FlsSetValue(g_flsIdx, param)) g_flsFiberOk = false;
    if (FlsGetValue(g_flsIdx) != param) g_flsFiberOk = false;
    SwitchToFiber(g_flsMainFib);
}

static bool runTest3Fls() noexcept {
    g_flsDtorCount = 0u;
    g_flsDtorSum   = 0u;
    g_flsFiberOk   = true;

    g_flsIdx = FlsAlloc(&flsDtorCallback);
    if (g_flsIdx == 0xFFFFFFFFu) return false;

    g_flsMainFib = ConvertThreadToFiber(nullptr);
    if (!g_flsMainFib) return false;
    if (!FlsSetValue(g_flsIdx, reinterpret_cast<void*>(0x100ULL))) return false;

    void* f1 = CreateFiber(65536u, &flsWorkerFiber, reinterpret_cast<void*>(0x200ULL));
    void* f2 = CreateFiber(65536u, &flsWorkerFiber, reinterpret_cast<void*>(0x300ULL));
    if (!f1 || !f2) return false;

    SwitchToFiber(f1);
    if (FlsGetValue(g_flsIdx) != reinterpret_cast<void*>(0x100ULL)) g_flsFiberOk = false;
    SwitchToFiber(f2);
    if (FlsGetValue(g_flsIdx) != reinterpret_cast<void*>(0x100ULL)) g_flsFiberOk = false;

    // DeleteFiber(f1) must invoke flsDtorCallback(0x200) immediately!
    DeleteFiber(f1);
    if (g_flsDtorCount != 1u || g_flsDtorSum != 0x200u) g_flsFiberOk = false;

    // FlsFree(g_flsIdx) must invoke flsDtorCallback for BOTH main (0x100) and f2 (0x300)!
    if (!FlsFree(g_flsIdx)) g_flsFiberOk = false;
    if (g_flsDtorCount != 3u || g_flsDtorSum != 0x600u) g_flsFiberOk = false;

    DeleteFiber(f2);
    if (!ConvertFiberToThread()) return false;
    return g_flsFiberOk;
}

// ============================================================================
// Test 4: SetUnhandledExceptionFilter (Recovery + ExecuteHandler + Crash Isolation)
// ============================================================================
static bool runTest4Uef() noexcept {
    uint32_t ec1 = 0u;
    if (!spawnSelfChild(L"--child-uef-recover", &ec1)) return false;
    if (ec1 != 0xE0006002u) return false;

    uint32_t ec2 = 0u;
    if (!spawnSelfChild(L"--child-uef-search", &ec2)) return false;
    if (ec2 != micant::abi::MICA_STATUS_ACCESS_VIOLATION) return false;
    return true;
}

// ============================================================================
// Test 5: Real ucrtbase.dll (Heap, snprintf, qsort/bsearch, _errno, FILE*, atexit)
// ============================================================================
static int cmpInt32(const void* a, const void* b) noexcept {
    int32_t va = *static_cast<const int32_t*>(a);
    int32_t vb = *static_cast<const int32_t*>(b);
    return (va < vb) ? -1 : ((va > vb) ? 1 : 0);
}

static bool runTest5Ucrt() noexcept {
    // 1. Dynamic malloc / calloc / realloc / _msize / free including 96 KiB block
    auto* p = static_cast<uint8_t*>(calloc(1u, 1024u));
    if (!p || _msize(p) != 1024u || p[0] != 0u || p[1023] != 0u) return false;
    for (size_t i = 0u; i < 1024u; ++i) p[i] = static_cast<uint8_t>(i & 0xFFu);
    auto* p2 = static_cast<uint8_t*>(realloc(p, 98304u)); // 96 KiB (> 64 KiB)
    if (!p2 || _msize(p2) != 98304u) return false;
    for (size_t i = 0u; i < 1024u; ++i) {
        if (p2[i] != static_cast<uint8_t>(i & 0xFFu)) { free(p2); return false; }
    }
    free(p2);

    // 2. memmove overlapping + snprintf + strstr + strtol + atoi
    char mm[16] = "ABCDEFGH";
    (void)memmove(mm + 2, mm, 6u);
    if (strcmp(mm, "ABABCDEF") != 0) return false;

    char fmtBuf[64]{};
    int n = snprintf(fmtBuf, sizeof(fmtBuf), "%s:%04d:0x%04X:%lld", "M60", 42, 0xBEEFu, -123456789LL);
    if (n <= 0 || strcmp(fmtBuf, "M60:0042:0xBEEF:-123456789") != 0) return false;
    if (!strstr(fmtBuf, "BEEF") || strtol("0x1A", nullptr, 0) != 26L || atoi("-77") != -77) return false;

    // 3. qsort + bsearch
    int32_t arr[10] = { 99, -5, 42, 0, 17, 1001, -42, 7, 17, 3 };
    qsort(arr, 10u, sizeof(int32_t), &cmpInt32);
    for (size_t i = 1u; i < 10u; ++i) {
        if (arr[i - 1u] > arr[i]) return false;
    }
    int32_t keyHit = 42, keyMiss = 55;
    if (!bsearch(&keyHit, arr, 10u, sizeof(int32_t), &cmpInt32)) return false;
    if (bsearch(&keyMiss, arr, 10u, sizeof(int32_t), &cmpInt32) != nullptr) return false;

    // 4. _errno() on missing file + real NVMe NTFS buffered FILE* round-trip
    *_errno() = 0;
    if (fopen("C:\\MicaNT\\no_such_m60_file.txt", "rb") != nullptr) return false;
    if (*_errno() != 2 /*ENOENT*/) return false;

    void* fp = fopen("C:\\MicaNT\\m60_crt.txt", "wb");
    if (!fp) return false;
    const char* msg1 = "MicaNT-UCRT-";
    const char* msg2 = "NTFS31-OK!";
    if (fwrite(msg1, 1u, 12u, fp) != 12u || fwrite(msg2, 1u, 10u, fp) != 10u) { (void)fclose(fp); return false; }
    if (ftell(fp) != 22L) { (void)fclose(fp); return false; }
    if (fclose(fp) != 0) return false;

    fp = fopen("C:\\MicaNT\\m60_crt.txt", "rb");
    if (!fp) return false;
    if (fseek(fp, 12L, 0 /*SEEK_SET*/) != 0) { (void)fclose(fp); return false; }
    char rbuf[32]{};
    if (fread(rbuf, 1u, 10u, fp) != 10u || strcmp(rbuf, "NTFS31-OK!") != 0) { (void)fclose(fp); return false; }
    if (fseek(fp, 0L, 2 /*SEEK_END*/) != 0 || ftell(fp) != 22L) { (void)fclose(fp); return false; }
    (void)fclose(fp);
    (void)DeleteFileW(L"C:\\MicaNT\\m60_crt.txt");

    // 5. LIFO atexit() verification in child process
    uint32_t atEc = 0u;
    if (!spawnSelfChild(L"--child-atexit", &atEc) || atEc != 0x60B2u) return false;
    fp = fopen("C:\\MicaNT\\m60_atexit.txt", "rb");
    if (!fp) return false;
    char seq[8]{};
    size_t got = fread(seq, 1u, 3u, fp);
    (void)fclose(fp);
    (void)DeleteFileW(L"C:\\MicaNT\\m60_atexit.txt");
    return got == 3u && strcmp(seq, "321") == 0;
}

// ============================================================================
// Test 6: Real ole32.dll COM Runtime (Authentic 3-slot IUnknown + IClassFactory)
// ============================================================================
static constexpr TestGuid IID_IUNKNOWN_TEST = {
    0x00000000u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}
};
static constexpr TestGuid IID_ICLASSFACTORY_TEST = {
    0x00000001u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}
};
static constexpr TestGuid IID_IMICA_CALC = {
    0x6060CAFEu, 0x1234u, 0x5678u, {0x9Au, 0xBCu, 0xDEu, 0xF0u, 0x11u, 0x22u, 0x33u, 0x44u}
};

struct IMicaCalcVtbl {
    int32_t  (*QueryInterface)(void* self, const TestGuid* riid, void** ppv);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
    int32_t  (*AddNumbers)(void* self, int32_t a, int32_t b);
};
struct MicaCalcObj {
    const IMicaCalcVtbl* lpVtbl;
    uint32_t             refCount;
};

static uint32_t g_comLiveObjs = 0u;

static int32_t calcQI(void* self, const TestGuid* riid, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    if (IsEqualGUID(riid, &IID_IUNKNOWN_TEST) || IsEqualGUID(riid, &IID_IMICA_CALC)) {
        auto* o = static_cast<MicaCalcObj*>(self);
        o->refCount++;
        *ppv = o;
        return 0;
    }
    *ppv = nullptr;
    return static_cast<int32_t>(0x80004002u);
}
static uint32_t calcAddRef(void* self) noexcept {
    return ++static_cast<MicaCalcObj*>(self)->refCount;
}
static uint32_t calcRelease(void* self) noexcept {
    auto* o = static_cast<MicaCalcObj*>(self);
    uint32_t r = --o->refCount;
    if (r == 0u) {
        g_comLiveObjs--;
        CoTaskMemFree(o);
    }
    return r;
}
static int32_t calcAdd(void* /*self*/, int32_t a, int32_t b) noexcept {
    return a + b;
}
static const IMicaCalcVtbl g_calcVtbl = { &calcQI, &calcAddRef, &calcRelease, &calcAdd };

struct IFactoryVtbl {
    int32_t  (*QueryInterface)(void* self, const TestGuid* riid, void** ppv);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
    int32_t  (*CreateInstance)(void* self, void* pOuter, const TestGuid* riid, void** ppv);
    int32_t  (*LockServer)(void* self, int32_t fLock);
};
struct MicaCalcFactory {
    const IFactoryVtbl* lpVtbl;
    uint32_t            refCount;
};

static int32_t facQI(void* self, const TestGuid* riid, void** ppv) noexcept {
    if (IsEqualGUID(riid, &IID_IUNKNOWN_TEST) || IsEqualGUID(riid, &IID_ICLASSFACTORY_TEST)) {
        static_cast<MicaCalcFactory*>(self)->refCount++;
        *ppv = self;
        return 0;
    }
    *ppv = nullptr;
    return static_cast<int32_t>(0x80004002u);
}
static uint32_t facAddRef(void* self) noexcept { return ++static_cast<MicaCalcFactory*>(self)->refCount; }
static uint32_t facRelease(void* self) noexcept { return --static_cast<MicaCalcFactory*>(self)->refCount; }
static int32_t facCreate(void* /*self*/, void* pOuter, const TestGuid* riid, void** ppv) noexcept {
    if (pOuter != nullptr) return static_cast<int32_t>(0x80040110u);
    auto* obj = static_cast<MicaCalcObj*>(CoTaskMemAlloc(sizeof(MicaCalcObj)));
    if (!obj) return static_cast<int32_t>(0x8007000Eu);
    obj->lpVtbl   = &g_calcVtbl;
    obj->refCount = 1u;
    g_comLiveObjs++;
    int32_t hr = obj->lpVtbl->QueryInterface(obj, riid, ppv);
    obj->lpVtbl->Release(obj);
    return hr;
}
static int32_t facLock(void* /*self*/, int32_t /*fLock*/) noexcept { return 0; }
static const IFactoryVtbl g_facVtbl = { &facQI, &facAddRef, &facRelease, &facCreate, &facLock };

static bool runTest6Ole32() noexcept {
    // 1. Apartment model refcounting & mismatch check
    if (CoInitializeEx(nullptr, 0x2u /*COINIT_APARTMENTTHREADED*/) != 0 /*S_OK*/) return false;
    if (CoInitializeEx(nullptr, 0x2u) != 1 /*S_FALSE*/) return false;
    if (CoInitializeEx(nullptr, 0x0u /*COINIT_MULTITHREADED*/) != static_cast<int32_t>(0x80010106u)) return false;

    // 2. CoTaskMemAlloc / Realloc / Free
    auto* mem = static_cast<uint8_t*>(CoTaskMemAlloc(64u));
    if (!mem) return false;
    for (size_t i = 0u; i < 64u; ++i) mem[i] = static_cast<uint8_t>(i + 1u);
    mem = static_cast<uint8_t*>(CoTaskMemRealloc(mem, 256u));
    if (!mem || mem[0] != 1u || mem[63] != 64u) return false;
    CoTaskMemFree(mem);

    // 3. CLSIDFromString <-> StringFromCLSID round-trip
    const wchar_t* wantStr = L"{12345678-9ABC-DEF0-1234-56789ABCDEF0}";
    TestGuid clsid{};
    if (CLSIDFromString(wantStr, &clsid) != 0) return false;
    wchar_t* rtStr = nullptr;
    if (StringFromCLSID(&clsid, &rtStr) != 0 || !rtStr) return false;
    bool rtOk = wideStrEq(rtStr, wantStr);
    CoTaskMemFree(rtStr);
    if (!rtOk) return false;

    // 4. Real CoRegisterClassObject -> CoCreateInstance -> IUnknown/IMicaCalc -> CoRevokeClassObject
    MicaCalcFactory factory{ &g_facVtbl, 1u };
    uint32_t cookie = 0u;
    if (CoRegisterClassObject(&clsid, &factory, 1u /*CLSCTX_INPROC_SERVER*/, 1u, &cookie) != 0 || cookie == 0u) {
        return false;
    }
    if (factory.refCount != 2u) return false;

    void* objRaw = nullptr;
    if (CoCreateInstance(&clsid, nullptr, 1u, &IID_IMICA_CALC, &objRaw) != 0 || !objRaw) return false;
    auto* calc = static_cast<MicaCalcObj*>(objRaw);
    bool calcOk = (g_comLiveObjs == 1u && calc->lpVtbl->AddNumbers(calc, 40, 2) == 42);
    if (calc->lpVtbl->Release(calc) != 0u || g_comLiveObjs != 0u) calcOk = false;

    if (CoRevokeClassObject(cookie) != 0 || factory.refCount != 1u) calcOk = false;
    CoUninitialize();
    CoUninitialize();
    return calcOk;
}

// ============================================================================
// Test 7: Real shell32.dll (CommandLineToArgvW, Folders, SHFileOperationW, ShellExecuteExW)
// ============================================================================
static constexpr TestGuid FOLDERID_WINDOWS_TEST = {
    0xF38BF404u, 0x1D43u, 0x42F2u, {0x93u, 0x05u, 0x67u, 0xDEu, 0x0Bu, 0x28u, 0xFCu, 0x23u}
};

static bool runTest7Shell32() noexcept {
    // 1. CommandLineToArgvW with quotes & backslash escaping
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(L"app.exe \"hello world\" a\\\"b c\\\\\"d e\"", &argc);
    if (!argv) return false;
    bool argvOk = (argc == 4 &&
                   wideStrEq(argv[0], L"app.exe") &&
                   wideStrEq(argv[1], L"hello world") &&
                   wideStrEq(argv[2], L"a\"b") &&
                   wideStrEq(argv[3], L"c\\d e"));
    if (LocalFree(argv) != nullptr || !argvOk) return false;

    // 2. SHGetFolderPathW & SHGetKnownFolderPath (CoTaskMemAlloc-backed!)
    wchar_t sysDir[260]{};
    if (SHGetFolderPathW(nullptr, 0x0025 /*CSIDL_SYSTEM*/, nullptr, 0u, sysDir) != 0) return false;
    if (!wideStrEq(sysDir, L"C:\\Windows\\System32")) return false;

    wchar_t* winDir = nullptr;
    if (SHGetKnownFolderPath(&FOLDERID_WINDOWS_TEST, 0u, nullptr, &winDir) != 0 || !winDir) return false;
    bool kfOk = wideStrEq(winDir, L"C:\\Windows");
    CoTaskMemFree(winDir);
    if (!kfOk) return false;

    // 3. SHFileOperationW FO_COPY + FO_DELETE on live NVMe NTFS 3.1
    ShFileOpStructW copyOp{};
    copyOp.wFunc = 2u; // FO_COPY
    copyOp.pFrom = L"C:\\MicaNT\\system.ini\0";
    copyOp.pTo   = L"C:\\MicaNT\\m60_shcopy.ini\0";
    if (SHFileOperationW(&copyOp) != 0) return false;

    void* hChk = CreateFileW(L"C:\\MicaNT\\m60_shcopy.ini", 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (!hChk || hChk == reinterpret_cast<void*>(-1)) return false;
    CloseHandle(hChk);

    ShFileOpStructW delOp{};
    delOp.wFunc = 3u; // FO_DELETE
    delOp.pFrom = L"C:\\MicaNT\\m60_shcopy.ini\0";
    if (SHFileOperationW(&delOp) != 0) return false;

    // 4. ShellExecuteExW spawning live PE32+ cksum.exe
    ShellExecuteInfoW sei{};
    sei.cbSize       = sizeof(ShellExecuteInfoW);
    sei.fMask        = 0x00000040u; // SEE_MASK_NOCLOSEPROCESS
    sei.lpFile       = L"cksum.exe";
    sei.lpParameters = L"C:\\README.txt";
    sei.nShow        = 1;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) return false;
    if (reinterpret_cast<uintptr_t>(sei.hInstApp) <= 32u) { CloseHandle(sei.hProcess); return false; }
    (void)WaitForSingleObject(sei.hProcess, 5000u);
    uint32_t shEc = 0xFFFFFFFFu;
    (void)GetExitCodeProcess(sei.hProcess, &shEc);
    CloseHandle(sei.hProcess);
    return shEc == 0u;
}

// ============================================================================
// Test 8: Real comctl32.dll (InitCommonControlsEx, ImageList, Chained Subclassing)
// ============================================================================
static constexpr uint32_t WM_M60_PING = 0x8001u;

static int64_t baseTestWndProc(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept {
    if (msg == WM_M60_PING) return static_cast<int64_t>(wParam) + 5;
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static int64_t subProc1(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam, uintptr_t /*id*/, uintptr_t ref) noexcept {
    int64_t base = DefSubclassProc(hWnd, msg, wParam, lParam);
    if (msg == WM_M60_PING) return base + static_cast<int64_t>(ref);
    return base;
}

static int64_t subProc2(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam, uintptr_t /*id*/, uintptr_t ref) noexcept {
    int64_t base = DefSubclassProc(hWnd, msg, wParam, lParam);
    if (msg == WM_M60_PING) return base + static_cast<int64_t>(ref);
    return base;
}

static bool runTest8ComCtl32() noexcept {
    // 1. InitCommonControlsEx bitmask tracking
    InitCommonControlsExStruct icc{ sizeof(InitCommonControlsExStruct), 0x00004021u /*STANDARD|PROGRESS|LISTVIEW*/ };
    if (!InitCommonControlsEx(&icc)) return false;
    if ((GetInitCommonControlsMaskMica() & 0x00004021u) != 0x00004021u) return false;

    // 2. Dynamic Heap-backed ImageList growth & removal
    void* himl = ImageList_Create(32, 32, 0x20u, 2, 2);
    if (!himl) return false;
    for (uintptr_t i = 0u; i < 4u; ++i) {
        if (ImageList_Add(himl, reinterpret_cast<void*>(0x1000u + i), nullptr) != static_cast<int32_t>(i)) {
            (void)ImageList_Destroy(himl);
            return false;
        }
    }
    int32_t cx = 0, cy = 0;
    if (ImageList_GetImageCount(himl) != 4 || !ImageList_GetIconSize(himl, &cx, &cy) || cx != 32 || cy != 32) {
        (void)ImageList_Destroy(himl);
        return false;
    }
    if (!ImageList_Remove(himl, 1) || ImageList_GetImageCount(himl) != 3) {
        (void)ImageList_Destroy(himl);
        return false;
    }
    if (!ImageList_Destroy(himl)) return false;

    // 3. Chained SetWindowSubclass / GetWindowSubclass / DefSubclassProc / RemoveWindowSubclass
    WndClassExW wc{};
    wc.cbSize        = sizeof(WndClassExW);
    wc.lpfnWndProc   = &baseTestWndProc;
    wc.lpszClassName = L"M60ComCtlHostClass";
    if (RegisterClassExW(&wc) == 0u) return false;

    void* hwnd = CreateWindowExW(0u, L"M60ComCtlHostClass", L"M60Host", 0u, 0, 0, 320, 200, nullptr, nullptr, nullptr, nullptr);
    if (!hwnd) return false;

    bool ok = true;
    if (SendMessageW(hwnd, WM_M60_PING, 7u, 0) != 12) ok = false;
    if (!SetWindowSubclass(hwnd, &subProc1, 1u, 100u)) ok = false;
    if (!SetWindowSubclass(hwnd, &subProc2, 2u, 20u)) ok = false;

    uintptr_t refOut = 0u;
    if (!GetWindowSubclass(hwnd, &subProc2, 2u, &refOut) || refOut != 20u) ok = false;
    // Dispatch traverses subProc2 (+20) -> subProc1 (+100) -> baseTestWndProc (7+5) = 132!
    if (SendMessageW(hwnd, WM_M60_PING, 7u, 0) != 132) ok = false;

    if (!RemoveWindowSubclass(hwnd, &subProc2, 2u)) ok = false;
    if (SendMessageW(hwnd, WM_M60_PING, 7u, 0) != 112) ok = false;

    if (!RemoveWindowSubclass(hwnd, &subProc1, 1u)) ok = false;
    if (SendMessageW(hwnd, WM_M60_PING, 7u, 0) != 12) ok = false;

    (void)DestroyWindow(hwnd);
    return ok;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(0xFFFFFFF5u);

    const char* cmd = GetCommandLineA();
    if (cmd && strstr(cmd, "--child-uef-recover")) runChildUefRecover();
    if (cmd && strstr(cmd, "--child-uef-search"))  runChildUefSearch();
    if (cmd && strstr(cmd, "--child-atexit"))      runChildAtExit();

    printLine("[M60] === User-Mode Runtime & Win32 Subsystem Parity Suite (8 Tests) ===");
    int passed = 0;

    auto runOne = [&](int idx, const char* label, bool (*fn)() noexcept) noexcept {
        bool ok = fn();
        if (ok) ++passed;
        char line[128]{};
        (void)snprintf(line, sizeof(line), "[M60] Test %d (%s): %s", idx, label, ok ? "PASS" : "FAIL");
        printLine(line);
    };

    runOne(1, "Dynamic NT Process/Private Heap + Coalesce + 128KiB VM", &runTest1Heap);
    runOne(2, "Win32 x64 Fibers (6-Round Coroutine + GPR/XMM)",        &runTest2Fibers);
    runOne(3, "Fiber Local Storage (FLS + Automatic Destructors)",      &runTest3Fls);
    runOne(4, "SetUnhandledExceptionFilter (#PF Recovery + Isolation)", &runTest4Uef);
    runOne(5, "ucrtbase.dll (Heap/snprintf/qsort/NTFS FILE*/atexit)",   &runTest5Ucrt);
    runOne(6, "ole32.dll (COM STA/MTA + CLSID + CoCreateInstance)",     &runTest6Ole32);
    runOne(7, "shell32.dll (ArgvW + KnownFolders + FileOp + ShellExec)",&runTest7Shell32);
    runOne(8, "comctl32.dll (ICC + ImageList + Chained Subclassing)",   &runTest8ComCtl32);

    char summary[128]{};
    (void)snprintf(summary, sizeof(summary), "[M60] SUMMARY: %d/8 PASSED", passed);
    printLine(summary);
    ExitProcess(passed == 8 ? 0u : 1u);
}
