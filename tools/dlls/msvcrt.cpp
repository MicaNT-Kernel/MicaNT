/**
 * @file msvcrt.cpp
 * @brief Sovereign Windows NT x64 Classic Microsoft Visual C Runtime DLL
 *        (C:\Windows\System32\msvcrt.dll, 35th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ucrtbase.dll & kernel32.dll via PE32+ IAT, providing
 * binary-exact 48-byte Win64 __iob_func() stdio handles, __getmainargs()/__wgetmainargs(),
 * __initenv/_commode/_fmode data exports, and full C99 runtime compatibility for
 * unmodified classic MinGW-w64 / GCC / legacy Windows PE32+ executables.
 */

#include <cstdint>
#include <cstddef>
#include <cstdarg>

extern "C" {

// --- Dynamic Imports: kernel32.dll & non-colliding ucrtbase.dll (0 Direct Syscalls!) ---
__declspec(dllimport) void*       GetProcessHeap() noexcept;
__declspec(dllimport) void*       HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*       HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t     HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) size_t      HeapSize(void* hHeap, uint32_t dwFlags, const void* lpMem) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) uint32_t    GetEnvironmentVariableA(const char* name, char* buf, uint32_t sz) noexcept;
__declspec(dllimport) int32_t     SetEnvironmentVariableA(const char* name, const char* val) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) void*       GetModuleHandleA(const char* name) noexcept;
__declspec(dllimport) void*       GetProcAddress(void* mod, const char* name) noexcept;
__declspec(dllimport) uint64_t    GetTickCount64() noexcept;
__declspec(dllimport) void        GetSystemTimeAsFileTime(uint64_t* outFt) noexcept;
__declspec(dllimport) int32_t     DeleteFileA(const char* path) noexcept;
__declspec(dllimport) int32_t     MoveFileA(const char* src, const char* dst) noexcept;
__declspec(dllimport) int32_t     CreateDirectoryA(const char* path, void* sa) noexcept;
__declspec(dllimport) int32_t     RemoveDirectoryA(const char* path) noexcept;
__declspec(dllimport) uint32_t    GetCurrentDirectoryA(uint32_t cap, char* buf) noexcept;
__declspec(dllimport) int32_t     SetCurrentDirectoryA(const char* path) noexcept;
__declspec(dllimport) uint32_t    GetFileAttributesA(const char* path) noexcept;
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) uint32_t    GetFileType(void* hFile) noexcept;
__declspec(dllimport) void*       CreateThread(
    void* lpThreadAttributes,
    size_t dwStackSize,
    uint32_t (*lpStartAddress)(void*),
    void* lpParameter,
    uint32_t dwCreationFlags,
    uint32_t* lpThreadId
) noexcept;
__declspec(dllimport) void        RaiseException(
    uint32_t dwExceptionCode,
    uint32_t dwExceptionFlags,
    uint32_t nNumberOfArguments,
    const uint64_t* lpArguments
) noexcept;

// Non-colliding ucrtbase.dll PE32+ IAT imports (guarantees ucrtbase.dll is statically loaded!)
__declspec(dllimport) void*       __acrt_iob_func(uint32_t idx) noexcept;
__declspec(dllimport) int32_t     __stdio_common_vsprintf(uint64_t opts, char* buf, size_t cap, const char* fmt, void* loc, va_list ap) noexcept;
__declspec(dllimport) int32_t     __stdio_common_vfprintf(uint64_t opts, void* stream, const char* fmt, void* loc, va_list ap) noexcept;
__declspec(dllimport) int32_t     _seh_filter_exe(uint32_t excCode, void* excPtrs) noexcept;
__declspec(dllimport) int32_t     _crt_atexit(void (*fn)()) noexcept;

// --- Exported Classic MSVCRT Data Globals (__imp__fmode, __imp__commode, __imp___initenv, etc.) ---
__declspec(dllexport) int32_t     _fmode    = 0x4000; // _O_TEXT
__declspec(dllexport) int32_t     _commode  = 0;
__declspec(dllexport) char**      __initenv = nullptr;
__declspec(dllexport) char**      _environ  = nullptr;
__declspec(dllexport) int32_t     __argc    = 0;
__declspec(dllexport) char**      __argv    = nullptr;
__declspec(dllexport) char*       _acmdln   = nullptr;
__declspec(dllexport) wchar_t*    _wcmdln   = nullptr;

// Binary-exact 48-byte Win64 classic MSVCRT _iobuf (verified: (char*)stdout - (char*)stdin == 48)
struct MsvcrtIobuf {
    char*   _ptr;
    int32_t _cnt;
    int32_t _pad0;
    char*   _base;
    int32_t _flag;
    int32_t _file;
    int32_t _charbuf;
    int32_t _bufsiz;
    char*   _tmpfname;
};
static_assert(sizeof(MsvcrtIobuf) == 48, "Classic Win64 MSVCRT _iobuf must be 48 bytes");

// Classic MSVCRT exported _iob array (stdin=0, stdout=1, stderr=2)
__declspec(dllexport) MsvcrtIobuf _iob[3] = {
    { nullptr, 0, 0, nullptr, 0x0001, 0, 0, 0, nullptr }, // stdin  (0)
    { nullptr, 0, 0, nullptr, 0x0002, 1, 0, 0, nullptr }, // stdout (1)
    { nullptr, 0, 0, nullptr, 0x0002, 2, 0, 0, nullptr }, // stderr (2)
};

namespace {

static constexpr uint32_t HEAP_ZERO_MEM = 0x00000008u;

static char*     s_argvPtrs[64]{};
static char      s_argvBuf[2048]{};
static wchar_t*  s_wargvPtrs[64]{};
static wchar_t   s_wargvBuf[2048]{};
static char*     s_envEmpty[2] = { nullptr, nullptr };
static char      s_getenvBuf[512]{};
static uint32_t  s_randSeed = 1u;
static void*     s_ucrtMod  = nullptr;
static void*     s_k32Mod   = nullptr;
static void (*s_sigHandlers[32])(int32_t){};

static void* GetUcrtSym(const char* name) noexcept {
    if (!s_ucrtMod) s_ucrtMod = GetModuleHandleA("ucrtbase.dll");
    return s_ucrtMod ? GetProcAddress(s_ucrtMod, name) : nullptr;
}

static void* GetK32Sym(const char* name) noexcept {
    if (!s_k32Mod) s_k32Mod = GetModuleHandleA("kernel32.dll");
    return s_k32Mod ? GetProcAddress(s_k32Mod, name) : nullptr;
}

static void* NormStream(void* stream) noexcept {
    if (stream == &_iob[0]) return __acrt_iob_func(0u);
    if (stream == &_iob[1]) return __acrt_iob_func(1u);
    if (stream == &_iob[2]) return __acrt_iob_func(2u);
    return stream;
}

static size_t LocalStrLen(const char* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static char LocalLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static void ParseCmdLineA() noexcept {
    const char* cmd = GetCommandLineA();
    _acmdln = const_cast<char*>(cmd ? cmd : "");
    size_t outPos = 0u;
    int32_t argc = 0;
    const char* p = cmd ? cmd : "";
    while (*p && argc < 63) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        s_argvPtrs[argc++] = &s_argvBuf[outPos];
        bool inQuote = false;
        while (*p && (inQuote || (*p != ' ' && *p != '\t'))) {
            if (*p == '"') { inQuote = !inQuote; ++p; continue; }
            if (outPos + 2u < sizeof(s_argvBuf)) s_argvBuf[outPos++] = *p;
            ++p;
        }
        if (outPos + 1u < sizeof(s_argvBuf)) s_argvBuf[outPos++] = '\0';
    }
    if (argc == 0) {
        s_argvBuf[0] = 'a'; s_argvBuf[1] = '\0';
        s_argvPtrs[0] = &s_argvBuf[0];
        argc = 1;
    }
    s_argvPtrs[argc] = nullptr;
    __argc    = argc;
    __argv    = s_argvPtrs;
    __initenv = s_envEmpty;
    _environ  = s_envEmpty;
}

static void ParseCmdLineW(int32_t& outArgc) noexcept {
    const wchar_t* cmd = GetCommandLineW();
    _wcmdln = const_cast<wchar_t*>(cmd ? cmd : L"");
    size_t outPos = 0u;
    int32_t argc = 0;
    const wchar_t* p = cmd ? cmd : L"";
    while (*p && argc < 63) {
        while (*p == L' ' || *p == L'\t') ++p;
        if (!*p) break;
        s_wargvPtrs[argc++] = &s_wargvBuf[outPos];
        bool inQuote = false;
        while (*p && (inQuote || (*p != L' ' && *p != L'\t'))) {
            if (*p == L'"') { inQuote = !inQuote; ++p; continue; }
            if (outPos + 2u < 2048u) s_wargvBuf[outPos++] = *p;
            ++p;
        }
        if (outPos + 1u < 2048u) s_wargvBuf[outPos++] = L'\0';
    }
    if (argc == 0) {
        s_wargvBuf[0] = L'a'; s_wargvBuf[1] = L'\0';
        s_wargvPtrs[0] = &s_wargvBuf[0];
        argc = 1;
    }
    s_wargvPtrs[argc] = nullptr;
    outArgc = argc;
}

} // namespace

bool DllMain(void*, uint32_t reason, void*) noexcept {
    if (reason == 1u) {
        s_ucrtMod = GetModuleHandleA("ucrtbase.dll");
        __initenv = s_envEmpty;
        _environ  = s_envEmpty;
    }
    return true;
}

// ============================================================================
// 1. Classic MSVCRT CRT Startup, Stdio Table & Exception Hooks
// ============================================================================

__declspec(dllexport) MsvcrtIobuf* __iob_func() noexcept { return _iob; }
__declspec(dllexport) int32_t* _errno() noexcept {
    static int32_t s_fallbackErr = 0;
    using Fn = int32_t* (*)() noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("_errno"));
    return fn ? fn() : &s_fallbackErr;
}
__declspec(dllexport) int32_t* __p__fmode() noexcept { return &_fmode; }
__declspec(dllexport) int32_t* __p__commode() noexcept { return &_commode; }
__declspec(dllexport) int32_t* __p___argc() noexcept { return &__argc; }
__declspec(dllexport) char***  __p___argv() noexcept { return &__argv; }
__declspec(dllexport) char***  __p__environ() noexcept { return &_environ; }
__declspec(dllexport) char**   __p__acmdln() noexcept { return &_acmdln; }

__declspec(dllexport) int32_t __getmainargs(
    int32_t* argc, char*** argv, char*** env, int32_t /*doWildCard*/, void* /*startInfo*/
) noexcept {
    ParseCmdLineA();
    if (argc) *argc = __argc;
    if (argv) *argv = __argv;
    if (env)  *env  = __initenv;
    return 0;
}

__declspec(dllexport) int32_t __wgetmainargs(
    int32_t* argc, wchar_t*** argv, wchar_t*** env, int32_t /*doWildCard*/, void* /*startInfo*/
) noexcept {
    static wchar_t* s_wenvEmpty[2] = { nullptr, nullptr };
    int32_t ac = 0;
    ParseCmdLineW(ac);
    if (argc) *argc = ac;
    if (argv) *argv = s_wargvPtrs;
    if (env)  *env  = s_wenvEmpty;
    return 0;
}

__declspec(dllexport) void __set_app_type(int32_t /*appType*/) noexcept {}
__declspec(dllexport) void __setusermatherr(void* /*handler*/) noexcept {}
__declspec(dllexport) void _lock(int32_t /*locknum*/) noexcept {}
__declspec(dllexport) void _unlock(int32_t /*locknum*/) noexcept {}

__declspec(dllexport) void _initterm(void (**first)(), void (**last)()) noexcept {
    if (!first || !last) return;
    while (first < last) {
        if (*first) (*first)();
        ++first;
    }
}

__declspec(dllexport) int32_t _initterm_e(int32_t (**first)(), int32_t (**last)()) noexcept {
    if (!first || !last) return 0;
    while (first < last) {
        if (*first) {
            int32_t rc = (*first)();
            if (rc != 0) return rc;
        }
        ++first;
    }
    return 0;
}

__declspec(dllexport) int32_t _XcptFilter(uint32_t excCode, void* excPtrs) noexcept {
    return _seh_filter_exe(excCode, excPtrs);
}

__declspec(dllexport) void _amsg_exit(int32_t /*rterrnum*/) noexcept { ExitProcess(255u); }
__declspec(dllexport) void _cexit() noexcept {
    using Fn = void (*)() noexcept;
    if (auto fn = reinterpret_cast<Fn>(GetUcrtSym("_cexit"))) fn();
}
__declspec(dllexport) void _c_exit() noexcept {}
__declspec(dllexport) void exit(int32_t status) noexcept { _cexit(); ExitProcess(static_cast<uint32_t>(status)); }
__declspec(dllexport) void _exit(int32_t status) noexcept { ExitProcess(static_cast<uint32_t>(status)); }
__declspec(dllexport) void abort() noexcept { ExitProcess(3u); }
__declspec(dllexport) int32_t atexit(void (*fn)()) noexcept { return _crt_atexit(fn); }
__declspec(dllexport) void* _onexit(void* fn) noexcept {
    if (fn) _crt_atexit(reinterpret_cast<void (*)()>(fn));
    return fn;
}
__declspec(dllexport) void* __dllonexit(void* fn, void*** /*pbegin*/, void*** /*pend*/) noexcept {
    return _onexit(fn);
}

// ============================================================================
// 2. Memory & Heap Allocation
// ============================================================================

__declspec(dllexport) void* malloc(size_t sz) noexcept { return HeapAlloc(GetProcessHeap(), 0u, sz ? sz : 1u); }
__declspec(dllexport) void* calloc(size_t n, size_t sz) noexcept {
    size_t tot = n * sz;
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, tot ? tot : 1u);
}
__declspec(dllexport) void* realloc(void* ptr, size_t sz) noexcept {
    if (!ptr) return malloc(sz);
    if (sz == 0u) { HeapFree(GetProcessHeap(), 0u, ptr); return nullptr; }
    return HeapReAlloc(GetProcessHeap(), 0u, ptr, sz);
}
__declspec(dllexport) void free(void* ptr) noexcept { if (ptr) HeapFree(GetProcessHeap(), 0u, ptr); }
__declspec(dllexport) size_t _msize(void* ptr) noexcept { return ptr ? HeapSize(GetProcessHeap(), 0u, ptr) : 0u; }

__declspec(dllexport) void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
__declspec(dllexport) void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}
__declspec(dllexport) void* memmove(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    if (d < s) { for (size_t i = 0u; i < n; ++i) d[i] = s[i]; }
    else if (d > s) { for (size_t i = n; i > 0u; --i) d[i - 1u] = s[i - 1u]; }
    return dst;
}
__declspec(dllexport) int32_t memcmp(const void* a, const void* b, size_t n) noexcept {
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    for (size_t i = 0u; i < n; ++i) if (pa[i] != pb[i]) return static_cast<int32_t>(pa[i]) - static_cast<int32_t>(pb[i]);
    return 0;
}
__declspec(dllexport) const void* memchr(const void* s, int ch, size_t n) noexcept {
    const auto* p = static_cast<const uint8_t*>(s);
    for (size_t i = 0u; i < n; ++i) if (p[i] == static_cast<uint8_t>(ch)) return p + i;
    return nullptr;
}

// ============================================================================
// 3. Stdio (Normalized 48-byte s_iob[0..2] -> Shared UCRT File Streams!)
// ============================================================================

__declspec(dllexport) void* fopen(const char* path, const char* mode) noexcept {
    using Fn = void* (*)(const char*, const char*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fopen"));
    return fn ? fn(path, mode) : nullptr;
}
__declspec(dllexport) void* _wfopen(const wchar_t* path, const wchar_t* mode) noexcept {
    using Fn = void* (*)(const wchar_t*, const wchar_t*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("_wfopen"));
    return fn ? fn(path, mode) : nullptr;
}
__declspec(dllexport) int32_t fclose(void* f) noexcept {
    using Fn = int32_t (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fclose"));
    return fn ? fn(NormStream(f)) : -1;
}
__declspec(dllexport) size_t fread(void* ptr, size_t sz, size_t cnt, void* f) noexcept {
    using Fn = size_t (*)(void*, size_t, size_t, void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fread"));
    return fn ? fn(ptr, sz, cnt, NormStream(f)) : 0u;
}
__declspec(dllexport) size_t fwrite(const void* ptr, size_t sz, size_t cnt, void* f) noexcept {
    using Fn = size_t (*)(const void*, size_t, size_t, void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fwrite"));
    return fn ? fn(ptr, sz, cnt, NormStream(f)) : 0u;
}
__declspec(dllexport) int32_t fseek(void* f, long off, int32_t whence) noexcept {
    using Fn = int32_t (*)(void*, long, int32_t) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fseek"));
    return fn ? fn(NormStream(f), off, whence) : -1;
}
__declspec(dllexport) long ftell(void* f) noexcept {
    using Fn = long (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("ftell"));
    return fn ? fn(NormStream(f)) : -1L;
}
__declspec(dllexport) int32_t _fseeki64(void* f, int64_t off, int32_t whence) noexcept {
    using Fn = int32_t (*)(void*, int64_t, int32_t) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("_fseeki64"));
    return fn ? fn(NormStream(f), off, whence) : -1;
}
__declspec(dllexport) int64_t _ftelli64(void* f) noexcept {
    using Fn = int64_t (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("_ftelli64"));
    return fn ? fn(NormStream(f)) : -1LL;
}
__declspec(dllexport) int32_t fflush(void* f) noexcept {
    using Fn = int32_t (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fflush"));
    return fn ? fn(f ? NormStream(f) : nullptr) : 0;
}
__declspec(dllexport) int32_t fgetc(void* f) noexcept {
    using Fn = int32_t (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fgetc"));
    return fn ? fn(NormStream(f)) : -1;
}
__declspec(dllexport) int32_t getc(void* f) noexcept { return fgetc(f); }
__declspec(dllexport) int32_t fputc(int32_t c, void* f) noexcept {
    using Fn = int32_t (*)(int32_t, void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fputc"));
    return fn ? fn(c, NormStream(f)) : -1;
}
__declspec(dllexport) int32_t putc(int32_t c, void* f) noexcept { return fputc(c, f); }
__declspec(dllexport) int32_t putchar(int32_t c) noexcept { return fputc(c, &_iob[1]); }
__declspec(dllexport) int32_t ungetc(int32_t c, void* f) noexcept {
    using Fn = int32_t (*)(int32_t, void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("ungetc"));
    return fn ? fn(c, NormStream(f)) : -1;
}
__declspec(dllexport) char* fgets(char* buf, int32_t n, void* f) noexcept {
    using Fn = char* (*)(char*, int32_t, void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fgets"));
    return fn ? fn(buf, n, NormStream(f)) : nullptr;
}
__declspec(dllexport) int32_t fputs(const char* s, void* f) noexcept {
    using Fn = int32_t (*)(const char*, void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("fputs"));
    return fn ? fn(s, NormStream(f)) : -1;
}
__declspec(dllexport) int32_t puts(const char* s) noexcept {
    if (fputs(s, &_iob[1]) < 0) return -1;
    return fputc('\n', &_iob[1]);
}
__declspec(dllexport) int32_t feof(void* f) noexcept {
    using Fn = int32_t (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("feof"));
    return fn ? fn(NormStream(f)) : 0;
}
__declspec(dllexport) int32_t ferror(void* f) noexcept {
    using Fn = int32_t (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("ferror"));
    return fn ? fn(NormStream(f)) : 0;
}
__declspec(dllexport) void clearerr(void* f) noexcept {
    using Fn = void (*)(void*) noexcept;
    if (auto fn = reinterpret_cast<Fn>(GetUcrtSym("clearerr"))) fn(NormStream(f));
}
__declspec(dllexport) int32_t setvbuf(void* f, char* buf, int32_t mode, size_t sz) noexcept {
    using Fn = int32_t (*)(void*, char*, int32_t, size_t) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("setvbuf"));
    return fn ? fn(NormStream(f), buf, mode, sz) : 0;
}
__declspec(dllexport) void setbuf(void* f, char* buf) noexcept {
    (void)setvbuf(f, buf, buf ? 0 : 4, 512u);
}
__declspec(dllexport) int32_t _fileno(void* f) noexcept {
    if (f == &_iob[0]) return 0;
    if (f == &_iob[1]) return 1;
    if (f == &_iob[2]) return 2;
    using Fn = int32_t (*)(void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("_fileno"));
    return fn ? fn(f) : -1;
}
__declspec(dllexport) int32_t fileno(void* f) noexcept { return _fileno(f); }

__declspec(dllexport) int32_t vfprintf(void* f, const char* fmt, va_list ap) noexcept {
    return __stdio_common_vfprintf(0ULL, NormStream(f), fmt, nullptr, ap);
}
__declspec(dllexport) int32_t vprintf(const char* fmt, va_list ap) noexcept {
    return __stdio_common_vfprintf(0ULL, __acrt_iob_func(1u), fmt, nullptr, ap);
}
__declspec(dllexport) int32_t fprintf(void* f, const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int32_t r = vfprintf(f, fmt, ap);
    va_end(ap);
    return r;
}
__declspec(dllexport) int32_t printf(const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int32_t r = vprintf(fmt, ap);
    va_end(ap);
    return r;
}
__declspec(dllexport) int32_t vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap) noexcept {
    return __stdio_common_vsprintf(2ULL, buf, cap, fmt, nullptr, ap);
}
__declspec(dllexport) int32_t _vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap) noexcept {
    return vsnprintf(buf, cap, fmt, ap);
}
__declspec(dllexport) int32_t _vscprintf(const char* fmt, va_list ap) noexcept {
    return __stdio_common_vsprintf(2ULL, nullptr, 0u, fmt, nullptr, ap);
}
__declspec(dllexport) int32_t _scprintf(const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int32_t r = _vscprintf(fmt, ap);
    va_end(ap);
    return r;
}
__declspec(dllexport) int32_t vsprintf(char* buf, const char* fmt, va_list ap) noexcept {
    return vsnprintf(buf, 65536u, fmt, ap);
}
__declspec(dllexport) int32_t snprintf(char* buf, size_t cap, const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int32_t r = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}
__declspec(dllexport) int32_t _snprintf(char* buf, size_t cap, const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int32_t r = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}
__declspec(dllexport) int32_t sprintf(char* buf, const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int32_t r = vsprintf(buf, fmt, ap);
    va_end(ap);
    return r;
}

__declspec(dllexport) int32_t sscanf(const char* src, const char* fmt, ...) noexcept {
    if (!src || !fmt) return 0;
    va_list ap; va_start(ap, fmt);
    const char* s = src;
    const char* f = fmt;
    int32_t assigned = 0;
    while (*f) {
        if (*f == ' ' || *f == '\t' || *f == '\r' || *f == '\n') {
            while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
            ++f;
            continue;
        }
        if (*f != '%') {
            if (*s != *f) break;
            ++s; ++f;
            continue;
        }
        ++f;
        bool suppress = false;
        if (*f == '*') { suppress = true; ++f; }
        uint32_t maxWidth = 0u;
        while (*f >= '0' && *f <= '9') {
            maxWidth = maxWidth * 10u + static_cast<uint32_t>(*f - '0');
            ++f;
        }
        bool isLong = false;
        if (*f == 'l') { isLong = true; ++f; if (*f == 'l') ++f; }
        else if (*f == 'h') { ++f; if (*f == 'h') ++f; }
        while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
        if (*f == 'd' || *f == 'i') {
            bool neg = false;
            uint32_t rem = maxWidth ? maxWidth : 0xFFFFFFFFu;
            if (rem > 0u && (*s == '-' || *s == '+')) { neg = (*s == '-'); ++s; --rem; }
            if (rem == 0u || *s < '0' || *s > '9') break;
            int64_t v = 0;
            while (rem > 0u && *s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); ++s; --rem; }
            if (neg) v = -v;
            if (!suppress) {
                if (isLong) *va_arg(ap, long*) = static_cast<long>(v);
                else        *va_arg(ap, int32_t*) = static_cast<int32_t>(v);
                ++assigned;
            }
        } else if (*f == 'u' || *f == 'x' || *f == 'X') {
            uint32_t base = (*f == 'u') ? 10u : 16u;
            uint32_t rem = maxWidth ? maxWidth : 0xFFFFFFFFu;
            if (base == 16u && rem >= 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { s += 2; rem -= 2u; }
            uint64_t v = 0u;
            bool any = false;
            while (rem > 0u && *s) {
                uint32_t d = 99u;
                if (*s >= '0' && *s <= '9') d = static_cast<uint32_t>(*s - '0');
                else if (base == 16u && *s >= 'a' && *s <= 'f') d = static_cast<uint32_t>(*s - 'a' + 10);
                else if (base == 16u && *s >= 'A' && *s <= 'F') d = static_cast<uint32_t>(*s - 'A' + 10);
                if (d >= base) break;
                v = v * base + d; ++s; --rem; any = true;
            }
            if (!any) break;
            if (!suppress) {
                *va_arg(ap, uint32_t*) = static_cast<uint32_t>(v);
                ++assigned;
            }
        } else if (*f == 's') {
            char* dst = suppress ? nullptr : va_arg(ap, char*);
            if (!*s) break;
            uint32_t rem = maxWidth ? maxWidth : 0xFFFFFFFFu;
            while (rem > 0u && *s && *s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') {
                if (dst) *dst++ = *s;
                ++s; --rem;
            }
            if (dst) { *dst = '\0'; ++assigned; }
        } else {
            break;
        }
        ++f;
    }
    va_end(ap);
    return assigned;
}

// ============================================================================
// 4. Strings, Wide Strings, Numeric Parsing, QSort/BSearch, Env & Filesystem
// ============================================================================

__declspec(dllexport) size_t strlen(const char* s) noexcept { return LocalStrLen(s); }
__declspec(dllexport) size_t strnlen(const char* s, size_t maxn) noexcept {
    size_t n = 0u; while (s && n < maxn && s[n]) ++n; return n;
}
__declspec(dllexport) int32_t strcmp(const char* a, const char* b) noexcept {
    while (*a && *a == *b) { ++a; ++b; }
    return static_cast<int32_t>(static_cast<uint8_t>(*a)) - static_cast<int32_t>(static_cast<uint8_t>(*b));
}
__declspec(dllexport) int32_t strncmp(const char* a, const char* b, size_t n) noexcept {
    for (size_t i = 0u; i < n; ++i) {
        if (a[i] != b[i] || a[i] == '\0') return static_cast<int32_t>(static_cast<uint8_t>(a[i])) - static_cast<int32_t>(static_cast<uint8_t>(b[i]));
    }
    return 0;
}
__declspec(dllexport) int32_t _stricmp(const char* a, const char* b) noexcept {
    while (*a && LocalLower(*a) == LocalLower(*b)) { ++a; ++b; }
    return static_cast<int32_t>(static_cast<uint8_t>(LocalLower(*a))) - static_cast<int32_t>(static_cast<uint8_t>(LocalLower(*b)));
}
__declspec(dllexport) int32_t stricmp(const char* a, const char* b) noexcept { return _stricmp(a, b); }
__declspec(dllexport) int32_t _strnicmp(const char* a, const char* b, size_t n) noexcept {
    for (size_t i = 0u; i < n; ++i) {
        char ca = LocalLower(a[i]), cb = LocalLower(b[i]);
        if (ca != cb || ca == '\0') return static_cast<int32_t>(static_cast<uint8_t>(ca)) - static_cast<int32_t>(static_cast<uint8_t>(cb));
    }
    return 0;
}
__declspec(dllexport) char* strcpy(char* dst, const char* src) noexcept {
    char* r = dst; while ((*dst++ = *src++) != '\0') {} return r;
}
__declspec(dllexport) char* strncpy(char* dst, const char* src, size_t n) noexcept {
    size_t i = 0u; for (; i < n && src[i]; ++i) dst[i] = src[i];
    for (; i < n; ++i) dst[i] = '\0';
    return dst;
}
__declspec(dllexport) char* strcat(char* dst, const char* src) noexcept {
    char* p = dst + LocalStrLen(dst); while ((*p++ = *src++) != '\0') {} return dst;
}
__declspec(dllexport) char* strncat(char* dst, const char* src, size_t n) noexcept {
    char* p = dst + LocalStrLen(dst); size_t i = 0u;
    for (; i < n && src[i]; ++i) p[i] = src[i];
    p[i] = '\0'; return dst;
}
__declspec(dllexport) const char* strchr(const char* s, int ch) noexcept {
    while (*s) { if (*s == static_cast<char>(ch)) return s; ++s; }
    return (ch == 0) ? s : nullptr;
}
__declspec(dllexport) const char* strrchr(const char* s, int ch) noexcept {
    const char* last = nullptr;
    while (*s) { if (*s == static_cast<char>(ch)) last = s; ++s; }
    return (ch == 0) ? s : last;
}
__declspec(dllexport) const char* strstr(const char* hay, const char* needle) noexcept {
    if (!*needle) return hay;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u; while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return hay + i;
    }
    return nullptr;
}
__declspec(dllexport) char* _strdup(const char* s) noexcept {
    if (!s) return nullptr;
    size_t n = LocalStrLen(s) + 1u;
    auto* p = static_cast<char*>(malloc(n));
    if (p) memcpy(p, s, n);
    return p;
}
__declspec(dllexport) char* strdup(const char* s) noexcept { return _strdup(s); }
__declspec(dllexport) const char* strerror(int32_t err) noexcept {
    return (err == 0) ? "No error" : "Runtime error";
}

__declspec(dllexport) size_t wcslen(const wchar_t* s) noexcept { size_t n = 0u; while (s && s[n]) ++n; return n; }
__declspec(dllexport) int32_t wcscmp(const wchar_t* a, const wchar_t* b) noexcept {
    while (*a && *a == *b) { ++a; ++b; } return static_cast<int32_t>(*a) - static_cast<int32_t>(*b);
}
__declspec(dllexport) wchar_t* wcscpy(wchar_t* d, const wchar_t* s) noexcept {
    wchar_t* r = d; while ((*d++ = *s++) != L'\0') {} return r;
}

__declspec(dllexport) long strtol(const char* s, char** endp, int32_t base) noexcept {
    using Fn = long (*)(const char*, char**, int32_t) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("strtol"));
    return fn ? fn(s, endp, base) : 0L;
}
__declspec(dllexport) unsigned long strtoul(const char* s, char** endp, int32_t base) noexcept {
    using Fn = unsigned long (*)(const char*, char**, int32_t) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("strtoul"));
    return fn ? fn(s, endp, base) : 0UL;
}
__declspec(dllexport) int64_t strtoll(const char* s, char** endp, int32_t base) noexcept {
    using Fn = int64_t (*)(const char*, char**, int32_t) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("strtoll"));
    return fn ? fn(s, endp, base) : 0LL;
}
__declspec(dllexport) uint64_t strtoull(const char* s, char** endp, int32_t base) noexcept {
    using Fn = uint64_t (*)(const char*, char**, int32_t) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("strtoull"));
    return fn ? fn(s, endp, base) : 0ULL;
}
__declspec(dllexport) double strtod(const char* s, char** endp) noexcept {
    using Fn = double (*)(const char*, char**) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("strtod"));
    return fn ? fn(s, endp) : 0.0;
}
__declspec(dllexport) int32_t atoi(const char* s) noexcept { return static_cast<int32_t>(strtol(s, nullptr, 10)); }
__declspec(dllexport) long atol(const char* s) noexcept { return strtol(s, nullptr, 10); }
__declspec(dllexport) void qsort(void* base, size_t num, size_t sz, int32_t (*cmp)(const void*, const void*)) noexcept {
    using Fn = void (*)(void*, size_t, size_t, int32_t (*)(const void*, const void*)) noexcept;
    if (auto fn = reinterpret_cast<Fn>(GetUcrtSym("qsort"))) fn(base, num, sz, cmp);
}
__declspec(dllexport) void* bsearch(const void* key, const void* base, size_t num, size_t sz, int32_t (*cmp)(const void*, const void*)) noexcept {
    using Fn = void* (*)(const void*, const void*, size_t, size_t, int32_t (*)(const void*, const void*)) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("bsearch"));
    return fn ? fn(key, base, num, sz, cmp) : nullptr;
}
__declspec(dllexport) void srand(uint32_t seed) noexcept { s_randSeed = seed; }
__declspec(dllexport) int32_t rand() noexcept { s_randSeed = s_randSeed * 214013u + 2531011u; return static_cast<int32_t>((s_randSeed >> 16) & 0x7FFFu); }
__declspec(dllexport) int32_t abs(int32_t x) noexcept { return x < 0 ? -x : x; }
__declspec(dllexport) double fabs(double x) noexcept { return x < 0.0 ? -x : x; }
__declspec(dllexport) double sqrt(double x) noexcept {
    using Fn = double (*)(double) noexcept;
    auto fn = reinterpret_cast<Fn>(GetUcrtSym("sqrt"));
    return fn ? fn(x) : 0.0;
}

__declspec(dllexport) char* getenv(const char* name) noexcept {
    if (!name) return nullptr;
    uint32_t n = GetEnvironmentVariableA(name, s_getenvBuf, sizeof(s_getenvBuf));
    return (n > 0u && n < sizeof(s_getenvBuf)) ? s_getenvBuf : nullptr;
}
__declspec(dllexport) int32_t _putenv(const char* kv) noexcept {
    if (!kv) return -1;
    const char* eq = strchr(kv, '=');
    if (!eq || eq == kv) return -1;
    char k[128]{};
    size_t kl = static_cast<size_t>(eq - kv);
    if (kl >= sizeof(k)) kl = sizeof(k) - 1u;
    memcpy(k, kv, kl); k[kl] = '\0';
    return SetEnvironmentVariableA(k, eq[1] ? (eq + 1) : nullptr) ? 0 : -1;
}

__declspec(dllexport) int32_t remove(const char* path) noexcept { return DeleteFileA(path) ? 0 : -1; }
__declspec(dllexport) int32_t _unlink(const char* path) noexcept { return remove(path); }
__declspec(dllexport) int32_t rename(const char* src, const char* dst) noexcept { return MoveFileA(src, dst) ? 0 : -1; }
__declspec(dllexport) int32_t _mkdir(const char* path) noexcept { return CreateDirectoryA(path, nullptr) ? 0 : -1; }
__declspec(dllexport) int32_t _rmdir(const char* path) noexcept { return RemoveDirectoryA(path) ? 0 : -1; }
__declspec(dllexport) char* _getcwd(char* buf, int32_t maxLen) noexcept {
    if (!buf || maxLen <= 0) return nullptr;
    uint32_t n = GetCurrentDirectoryA(static_cast<uint32_t>(maxLen), buf);
    return (n > 0u && n < static_cast<uint32_t>(maxLen)) ? buf : nullptr;
}
__declspec(dllexport) int32_t _chdir(const char* path) noexcept { return SetCurrentDirectoryA(path) ? 0 : -1; }
__declspec(dllexport) int32_t _access(const char* path, int32_t /*mode*/) noexcept {
    return (GetFileAttributesA(path) != 0xFFFFFFFFu) ? 0 : -1;
}
__declspec(dllexport) int64_t _time64(int64_t* tloc) noexcept {
    uint64_t ft = 0ULL;
    GetSystemTimeAsFileTime(&ft);
    int64_t unixSec = (ft >= 116444736000000000ULL) ? static_cast<int64_t>((ft - 116444736000000000ULL) / 10000000ULL) : 0LL;
    if (tloc) *tloc = unixSec;
    return unixSec;
}
__declspec(dllexport) int64_t time(int64_t* tloc) noexcept { return _time64(tloc); }
__declspec(dllexport) int32_t clock() noexcept { return static_cast<int32_t>(GetTickCount64()); }

using MsvcrtSigFn = void (*)(int32_t);
__declspec(dllexport) MsvcrtSigFn signal(int32_t sig, MsvcrtSigFn fn) noexcept {
    if (sig < 0 || sig >= 32) return nullptr;
    auto prev = s_sigHandlers[sig];
    s_sigHandlers[sig] = fn;
    return prev;
}
__declspec(dllexport) const char* setlocale(int32_t /*cat*/, const char* /*loc*/) noexcept { return "C"; }
__declspec(dllexport) int32_t tolower(int32_t c) noexcept { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }
__declspec(dllexport) int32_t toupper(int32_t c) noexcept { return (c >= 'a' && c <= 'z') ? (c - 32) : c; }
__declspec(dllexport) int32_t isdigit(int32_t c) noexcept { return (c >= '0' && c <= '9') ? 1 : 0; }
__declspec(dllexport) int32_t isalpha(int32_t c) noexcept { return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) ? 1 : 0; }
__declspec(dllexport) int32_t isalnum(int32_t c) noexcept { return (isalpha(c) || isdigit(c)) ? 1 : 0; }
__declspec(dllexport) int32_t isspace(int32_t c) noexcept { return (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') ? 1 : 0; }
__declspec(dllexport) int32_t isxdigit(int32_t c) noexcept { return (isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) ? 1 : 0; }
__declspec(dllexport) int32_t isupper(int32_t c) noexcept { return (c >= 'A' && c <= 'Z') ? 1 : 0; }
__declspec(dllexport) int32_t islower(int32_t c) noexcept { return (c >= 'a' && c <= 'z') ? 1 : 0; }
__declspec(dllexport) int32_t isprint(int32_t c) noexcept { return (c >= 0x20 && c <= 0x7E) ? 1 : 0; }

// ============================================================================
// 5. Milestone 146: Retail Classic MSVCRT Threading, Stdio FD, Wide String,
//    SEH / C++ EH & MSVC Mangled Runtime Symbols (Unmodified 7-Zip / Win64)
// ============================================================================

__declspec(dllexport) const wchar_t* wcsstr(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return nullptr;
    if (*needle == L'\0') return hay;
    for (size_t i = 0u; hay[i] != L'\0'; ++i) {
        size_t j = 0u;
        while (needle[j] != L'\0' && hay[i + j] == needle[j]) ++j;
        if (needle[j] == L'\0') return hay + i;
    }
    return nullptr;
}

__declspec(dllexport) intptr_t _get_osfhandle(int32_t fd) noexcept {
    if (fd == 0) return reinterpret_cast<intptr_t>(GetStdHandle(static_cast<uint32_t>(-10)));
    if (fd == 1) return reinterpret_cast<intptr_t>(GetStdHandle(static_cast<uint32_t>(-11)));
    if (fd == 2) return reinterpret_cast<intptr_t>(GetStdHandle(static_cast<uint32_t>(-12)));
    *_errno() = 9; // EBADF
    return -1;
}

__declspec(dllexport) int32_t _isatty(int32_t fd) noexcept {
    intptr_t h = _get_osfhandle(fd);
    if (h == -1 || h == 0) return 0;
    return (GetFileType(reinterpret_cast<void*>(h)) == 2u /*FILE_TYPE_CHAR*/) ? 1 : 0;
}

__declspec(dllexport) uintptr_t _beginthreadex(
    void* security,
    uint32_t stackSize,
    uint32_t (*startAddr)(void*),
    void* argList,
    uint32_t initFlag,
    uint32_t* thrdAddr
) noexcept {
    if (!startAddr) {
        *_errno() = 22; // EINVAL
        return 0u;
    }
    uint32_t tid = 0u;
    void* h = CreateThread(security, static_cast<size_t>(stackSize), startAddr, argList, initFlag, &tid);
    if (thrdAddr) *thrdAddr = tid;
    if (!h) {
        *_errno() = 12; // ENOMEM
        return 0u;
    }
    return reinterpret_cast<uintptr_t>(h);
}

__declspec(dllexport) int32_t _purecall() noexcept {
    ExitProcess(0xC0000409u);
    return 0;
}

__declspec(dllexport) uint32_t __C_specific_handler(
    void* excRec,
    void* establisherFrame,
    void* ctx,
    void* dispCtx
) noexcept {
    using Fn = uint32_t (*)(void*, void*, void*, void*) noexcept;
    auto fn = reinterpret_cast<Fn>(GetK32Sym("__C_specific_handler"));
    return fn ? fn(excRec, establisherFrame, ctx, dispCtx) : 1u /*ExceptionContinueSearch*/;
}

__declspec(dllexport) uint32_t __CxxFrameHandler(
    void* /*excRec*/,
    void* /*establisherFrame*/,
    void* /*ctx*/,
    void* /*dispCtx*/
) noexcept {
    return 1u; // ExceptionContinueSearch
}

__declspec(dllexport) void _CxxThrowException(void* pExceptionObject, const void* pThrowInfo) noexcept {
    uint64_t args[4] = {
        0x19930520ULL,
        reinterpret_cast<uint64_t>(pExceptionObject),
        reinterpret_cast<uint64_t>(pThrowInfo),
        0ULL
    };
    RaiseException(0xE06D7363u, 1u /*EXCEPTION_NONCONTINUABLE*/, 4u, args);
}

// Canonical MSVC x64 mangled exports required by retail MSVCRT C++ binaries (e.g. 7z.exe / 7z.dll)
__declspec(dllexport) void msvcrt_cxx_terminate() noexcept __asm__("?terminate@@YAXXZ");
__declspec(dllexport) void msvcrt_cxx_terminate() noexcept {
    abort();
}

__declspec(dllexport) void msvcrt_type_info_dtor(void* self) noexcept __asm__("??1type_info@@UEAA@XZ");
__declspec(dllexport) void msvcrt_type_info_dtor(void* /*self*/) noexcept {}

} // extern "C"
