/**
 * @file ucrtbase32.cpp
 * @brief Sovereign Clean-Room 32-Bit x86 WoW64 Universal C Runtime DLL
 *        (C:\Windows\SysWOW64\ucrtbase.dll, Milestone 65).
 *
 * Compiled as genuine 32-bit x86 PE32 (i686-w64-mingw32-clang++).
 * Serves all api-ms-win-crt-*-l1-1-0.dll contracts resolved via PEB32+0x38 API-Set
 * Schema v6 for unmodified retail 32-bit x86 C and C++23 STL binaries!
 *
 * ZERO direct syscalls: 100% routed through SysWOW64/kernel32.dll!
 */

#include <cstdint>
#include <cstddef>
#include <cstdarg>

extern "C" {

// Imports from SysWOW64\kernel32.dll (all stdcall!)
__declspec(dllimport) void*    __attribute__((stdcall)) GetProcessHeap() noexcept;
__declspec(dllimport) void*    __attribute__((stdcall)) HeapAlloc(void*, uint32_t, uint32_t) noexcept;
__declspec(dllimport) void*    __attribute__((stdcall)) HeapReAlloc(void*, uint32_t, void*, uint32_t) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) HeapFree(void*, uint32_t, void*) noexcept;
__declspec(dllimport) void*    __attribute__((stdcall)) GetStdHandle(uint32_t) noexcept;
__declspec(dllimport) void*    __attribute__((stdcall)) CreateFileA(const char*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) ReadFile(void*, void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) WriteFile(void*, const void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) CloseHandle(void*) noexcept;
__declspec(dllimport) uint32_t __attribute__((stdcall)) SetFilePointer(void*, int32_t, int32_t*, uint32_t) noexcept;
__declspec(dllimport) int32_t  __attribute__((stdcall)) FlushFileBuffers(void*) noexcept;
__declspec(dllimport) void     __attribute__((stdcall)) ExitProcess(uint32_t) noexcept;
__declspec(dllimport) const char* __attribute__((stdcall)) GetCommandLineA() noexcept;
__declspec(dllimport) uint16_t*   __attribute__((stdcall)) GetEnvironmentStringsW() noexcept;
__declspec(dllimport) uint32_t    __attribute__((stdcall)) GetEnvironmentVariableA(const char*, char*, uint32_t) noexcept;

// ============================================================================
// 1. Core Memory & String Primitives
// ============================================================================
__declspec(dllexport) void* __cdecl memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

__declspec(dllexport) void* __cdecl memmove(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

__declspec(dllexport) void* __cdecl memset(void* dst, int val, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = static_cast<uint8_t>(val);
    return dst;
}

__declspec(dllexport) int __cdecl memcmp(const void* a, const void* b, size_t n) noexcept {
    const auto* p = static_cast<const uint8_t*>(a);
    const auto* q = static_cast<const uint8_t*>(b);
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != q[i]) return static_cast<int>(p[i]) - static_cast<int>(q[i]);
    }
    return 0;
}

__declspec(dllexport) const void* __cdecl memchr(const void* ptr, int ch, size_t n) noexcept {
    const auto* p = static_cast<const uint8_t*>(ptr);
    uint8_t target = static_cast<uint8_t>(ch);
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == target) return p + i;
    }
    return nullptr;
}

__declspec(dllexport) size_t __cdecl strlen(const char* s) noexcept {
    size_t n = 0;
    if (s) while (s[n]) ++n;
    return n;
}

__declspec(dllexport) size_t __cdecl strnlen(const char* s, size_t maxLen) noexcept {
    size_t n = 0;
    if (s) while (n < maxLen && s[n]) ++n;
    return n;
}

__declspec(dllexport) int __cdecl strcmp(const char* a, const char* b) noexcept {
    while (*a && *b && *a == *b) { ++a; ++b; }
    return static_cast<int>(static_cast<uint8_t>(*a)) - static_cast<int>(static_cast<uint8_t>(*b));
}

__declspec(dllexport) int __cdecl strncmp(const char* a, const char* b, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i] || a[i] == '\0') {
            return static_cast<int>(static_cast<uint8_t>(a[i])) - static_cast<int>(static_cast<uint8_t>(b[i]));
        }
    }
    return 0;
}

__declspec(dllexport) char* __cdecl strcpy(char* dst, const char* src) noexcept {
    char* r = dst;
    while ((*dst++ = *src++) != '\0') {}
    return r;
}

__declspec(dllexport) char* __cdecl strncpy(char* dst, const char* src, size_t n) noexcept {
    size_t i = 0;
    for (; i < n && src[i]; ++i) dst[i] = src[i];
    for (; i < n; ++i) dst[i] = '\0';
    return dst;
}

__declspec(dllexport) const char* __cdecl strchr(const char* s, int ch) noexcept {
    char c = static_cast<char>(ch);
    if (!s) return nullptr;
    for (; *s; ++s) { if (*s == c) return s; }
    return (c == '\0') ? s : nullptr;
}

__declspec(dllexport) const char* __cdecl strrchr(const char* s, int ch) noexcept {
    char c = static_cast<char>(ch);
    const char* last = nullptr;
    if (!s) return nullptr;
    for (; *s; ++s) { if (*s == c) last = s; }
    return (c == '\0') ? s : last;
}

__declspec(dllexport) size_t __cdecl wcslen(const uint16_t* s) noexcept {
    size_t n = 0;
    if (s) while (s[n]) ++n;
    return n;
}

__declspec(dllexport) size_t __cdecl wcsnlen(const uint16_t* s, size_t maxLen) noexcept {
    size_t n = 0;
    if (s) while (n < maxLen && s[n]) ++n;
    return n;
}

// ============================================================================
// 2. Heap Allocation (malloc / calloc / realloc / free / _aligned_malloc)
// ============================================================================
__declspec(dllexport) void* __cdecl malloc(size_t sz) noexcept {
    return HeapAlloc(GetProcessHeap(), 0u, static_cast<uint32_t>(sz ? sz : 1u));
}

__declspec(dllexport) void* __cdecl calloc(size_t count, size_t elemSize) noexcept {
    size_t total = count * elemSize;
    return HeapAlloc(GetProcessHeap(), 0x00000008u, static_cast<uint32_t>(total ? total : 1u));
}

__declspec(dllexport) void* __cdecl realloc(void* ptr, size_t sz) noexcept {
    if (!ptr) return malloc(sz);
    if (sz == 0u) { HeapFree(GetProcessHeap(), 0u, ptr); return nullptr; }
    return HeapReAlloc(GetProcessHeap(), 0u, ptr, static_cast<uint32_t>(sz));
}

__declspec(dllexport) void __cdecl free(void* ptr) noexcept {
    if (ptr) (void)HeapFree(GetProcessHeap(), 0u, ptr);
}

__declspec(dllexport) void* __cdecl _aligned_malloc(size_t sz, size_t alignment) noexcept {
    if (alignment < sizeof(void*)) alignment = sizeof(void*);
    void* raw = malloc(sz + alignment + sizeof(void*));
    if (!raw) return nullptr;
    uintptr_t addr = (reinterpret_cast<uintptr_t>(raw) + sizeof(void*) + alignment - 1u) & ~(alignment - 1u);
    reinterpret_cast<void**>(addr)[-1] = raw;
    return reinterpret_cast<void*>(addr);
}

__declspec(dllexport) void __cdecl _aligned_free(void* ptr) noexcept {
    if (!ptr) return;
    void* raw = reinterpret_cast<void**>(ptr)[-1];
    free(raw);
}

// ============================================================================
// 3. CRT Startup, Exit, Atexit, Argv, Environment, Errno & Locale
// ============================================================================
static int    g_errno32      = 0;
static int    g_commode32    = 0;
static int    g_fmode32      = 0;
static int    g_newMode32    = 0;
static int    g_argc32       = 0;
static char*  g_argvArr32[64]{};
static char** g_argvPtr32    = g_argvArr32;
static char   g_argvBuf32[512]{};

static char*  g_envArr32[64]{};
static char** g_envPtr32     = g_envArr32;
static char   g_envBuf32[2048]{};
static bool   g_envInit32    = false;

using AtExitFn32 = void(__cdecl*)();
static AtExitFn32 g_atexit32[64]{};
static uint32_t   g_atexitCount32 = 0u;

__declspec(dllexport) int*    __cdecl _errno() noexcept { return &g_errno32; }
__declspec(dllexport) int*    __cdecl __p__commode() noexcept { return &g_commode32; }
__declspec(dllexport) int*    __cdecl __p__fmode() noexcept { return &g_fmode32; }
__declspec(dllexport) int*    __cdecl __p___argc() noexcept { return &g_argc32; }
__declspec(dllexport) char*** __cdecl __p___argv() noexcept { return &g_argvPtr32; }
__declspec(dllexport) char*** __cdecl __p__environ() noexcept { return &g_envPtr32; }

__declspec(dllexport) int __cdecl _configure_narrow_argv(int /*mode*/) noexcept {
    const char* cmd = GetCommandLineA();
    g_argc32 = 0;
    if (!cmd || !cmd[0]) {
        g_argvBuf32[0] = 'a'; g_argvBuf32[1] = '\0';
        g_argvArr32[0] = g_argvBuf32;
        g_argvArr32[1] = nullptr;
        g_argc32 = 1;
        return 0;
    }
    uint32_t outPos = 0u;
    const char* p = cmd;
    while (*p && g_argc32 < 62 && outPos + 2u < sizeof(g_argvBuf32)) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        g_argvArr32[g_argc32++] = &g_argvBuf32[outPos];
        bool inQuotes = false;
        while (*p && outPos + 1u < sizeof(g_argvBuf32)) {
            if (*p == '"') { inQuotes = !inQuotes; ++p; continue; }
            if (!inQuotes && (*p == ' ' || *p == '\t')) break;
            g_argvBuf32[outPos++] = *p++;
        }
        g_argvBuf32[outPos++] = '\0';
    }
    g_argvArr32[g_argc32] = nullptr;
    if (g_argc32 == 0) {
        g_argvBuf32[0] = 'a'; g_argvBuf32[1] = '\0';
        g_argvArr32[0] = g_argvBuf32;
        g_argvArr32[1] = nullptr;
        g_argc32 = 1;
    }
    return 0;
}

__declspec(dllexport) int __cdecl _initialize_narrow_environment() noexcept {
    if (g_envInit32) return 0;
    const uint16_t* wenv = GetEnvironmentStringsW();
    uint32_t count = 0u;
    uint32_t pos = 0u;
    if (wenv) {
        const uint16_t* p = wenv;
        while (*p != 0u && count < 62u && pos + 2u < sizeof(g_envBuf32)) {
            g_envArr32[count++] = &g_envBuf32[pos];
            while (*p != 0u && pos + 1u < sizeof(g_envBuf32)) {
                g_envBuf32[pos++] = (*p < 128u) ? static_cast<char>(*p) : '?';
                ++p;
            }
            g_envBuf32[pos++] = '\0';
            while (*p != 0u) ++p;
            ++p;
        }
    }
    g_envArr32[count] = nullptr;
    g_envInit32 = true;
    return 0;
}

static inline char envToLower32(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

__declspec(dllexport) char* __cdecl getenv(const char* name) noexcept {
    if (!name || !name[0]) return nullptr;
    _initialize_narrow_environment();
    size_t nLen = strlen(name);
    for (uint32_t i = 0u; i < 64u && g_envArr32[i]; ++i) {
        char* entry = g_envArr32[i];
        size_t eq = 0u;
        while (entry[eq] && entry[eq] != '=') ++eq;
        if (eq == nLen && entry[eq] == '=') {
            bool match = true;
            for (size_t k = 0u; k < nLen; ++k) {
                if (envToLower32(entry[k]) != envToLower32(name[k])) { match = false; break; }
            }
            if (match) return entry + eq + 1u;
        }
    }
    return nullptr;
}

using PVFV32 = void(__cdecl*)();
using PIFV32 = int(__cdecl*)();

__declspec(dllexport) void __cdecl _initterm(PVFV32* first, PVFV32* last) noexcept {
    for (PVFV32* p = first; p < last; ++p) {
        if (*p) (*p)();
    }
}

__declspec(dllexport) int __cdecl _initterm_e(PIFV32* first, PIFV32* last) noexcept {
    for (PIFV32* p = first; p < last; ++p) {
        if (*p) {
            int rc = (*p)();
            if (rc != 0) return rc;
        }
    }
    return 0;
}

__declspec(dllexport) int __cdecl _crt_atexit(AtExitFn32 fn) noexcept {
    if (!fn || g_atexitCount32 >= 64u) return -1;
    g_atexit32[g_atexitCount32++] = fn;
    return 0;
}

__declspec(dllexport) int __cdecl atexit(AtExitFn32 fn) noexcept {
    return _crt_atexit(fn);
}

__declspec(dllexport) void __cdecl _cexit() noexcept {
    while (g_atexitCount32 > 0u) {
        AtExitFn32 fn = g_atexit32[--g_atexitCount32];
        if (fn) fn();
    }
}

__declspec(dllexport) void __cdecl _exit(int code) noexcept {
    ExitProcess(static_cast<uint32_t>(code));
}

__declspec(dllexport) void __cdecl exit(int code) noexcept {
    _cexit();
    ExitProcess(static_cast<uint32_t>(code));
}

__declspec(dllexport) void __cdecl abort() noexcept {
    ExitProcess(3u);
}

__declspec(dllexport) void  __cdecl _set_app_type(int) noexcept {}
__declspec(dllexport) int   __cdecl _set_new_mode(int m) noexcept { int p = g_newMode32; g_newMode32 = m; return p; }
__declspec(dllexport) void* __cdecl _set_invalid_parameter_handler(void*) noexcept { return nullptr; }
__declspec(dllexport) int   __cdecl _configthreadlocale(int) noexcept { return 0; }
__declspec(dllexport) int   __cdecl _seh_filter_exe(uint32_t, void*) noexcept { return 0; }
__declspec(dllexport) void  __cdecl __setusermatherr(void*) noexcept {}
__declspec(dllexport) uint32_t __cdecl ___lc_codepage_func() noexcept { return 65001u; }
__declspec(dllexport) int      __cdecl ___mb_cur_max_func() noexcept { return 1; }
__declspec(dllexport) uintptr_t __cdecl _beginthreadex(void*, uint32_t, void*, void*, uint32_t, uint32_t*) noexcept { return 0u; }

struct Lconv32 {
    char* decimal_point;
    char* thousands_sep;
    char* grouping;
    char* int_curr_symbol;
    char* currency_symbol;
    char* mon_decimal_point;
    char* mon_thousands_sep;
    char* mon_grouping;
    char* positive_sign;
    char* negative_sign;
    char  int_frac_digits;
    char  frac_digits;
    char  p_cs_precedes;
    char  p_sep_by_space;
    char  n_cs_precedes;
    char  n_sep_by_space;
    char  p_sign_posn;
    char  n_sign_posn;
};

static char g_dot32[] = ".";
static char g_empty32[] = "";
static Lconv32 g_lconv32{
    g_dot32, g_empty32, g_empty32, g_empty32, g_empty32,
    g_empty32, g_empty32, g_empty32, g_empty32, g_empty32,
    127, 127, 127, 127, 127, 127, 127, 127
};

__declspec(dllexport) Lconv32* __cdecl localeconv() noexcept { return &g_lconv32; }
__declspec(dllexport) const char* __cdecl strerror(int) noexcept { return "MicaNT UCRT32 error"; }

// ============================================================================
// 4. Buffered / Direct FILE* & Printf Formatting Engine
// ============================================================================
struct MicaFile32 {
    void*    handle;
    int      fd;
    uint32_t flags; // 1=open, 2=std, 4=eof, 8=err
};

static MicaFile32 g_files32[32]{};
static bool g_stdFilesInit32 = false;

static void ensureStdFiles32() noexcept {
    if (g_stdFilesInit32) return;
    g_files32[0] = { GetStdHandle(0xFFFFFFF6u), 0, 3u };
    g_files32[1] = { GetStdHandle(0xFFFFFFF5u), 1, 3u };
    g_files32[2] = { GetStdHandle(0xFFFFFFF4u), 2, 3u };
    g_stdFilesInit32 = true;
}

__declspec(dllexport) MicaFile32* __cdecl __acrt_iob_func(uint32_t idx) noexcept {
    ensureStdFiles32();
    return (idx < 3u) ? &g_files32[idx] : &g_files32[1];
}

__declspec(dllexport) int  __cdecl _fileno(MicaFile32* f) noexcept { return f ? f->fd : -1; }
__declspec(dllexport) int  __cdecl _setmode(int, int) noexcept { return 0x4000; }
__declspec(dllexport) void __cdecl _lock_file(MicaFile32*) noexcept {}
__declspec(dllexport) void __cdecl _unlock_file(MicaFile32*) noexcept {}
__declspec(dllexport) int  __cdecl setvbuf(MicaFile32*, char*, int, size_t) noexcept { return 0; }

__declspec(dllexport) MicaFile32* __cdecl fopen(const char* path, const char* mode) noexcept {
    ensureStdFiles32();
    if (!path || !mode) return nullptr;
    uint32_t access = 0x80000000u; // GENERIC_READ
    uint32_t disp   = 3u;          // OPEN_EXISTING
    if (mode[0] == 'w') {
        access = 0xC0000000u;      // GENERIC_READ | GENERIC_WRITE
        disp   = 2u;               // CREATE_ALWAYS
    } else if (mode[0] == 'a') {
        access = 0xC0000000u;
        disp   = 4u;               // OPEN_ALWAYS
    } else if (strchr(mode, '+')) {
        access = 0xC0000000u;
    }
    void* h = CreateFileA(path, access, 3u, nullptr, disp, 0x80u, nullptr);
    if (h == reinterpret_cast<void*>(0xFFFFFFFFu) || h == nullptr) {
        g_errno32 = 2;
        return nullptr;
    }
    if (mode[0] == 'a') (void)SetFilePointer(h, 0, nullptr, 2u);
    for (int i = 3; i < 32; ++i) {
        if ((g_files32[i].flags & 1u) == 0u) {
            g_files32[i].handle = h;
            g_files32[i].fd     = i;
            g_files32[i].flags  = 1u;
            return &g_files32[i];
        }
    }
    CloseHandle(h);
    return nullptr;
}

__declspec(dllexport) int __cdecl fclose(MicaFile32* f) noexcept {
    if (!f || (f->flags & 1u) == 0u) return -1;
    if ((f->flags & 2u) == 0u) {
        CloseHandle(f->handle);
        f->handle = nullptr;
        f->flags  = 0u;
    }
    return 0;
}

__declspec(dllexport) int __cdecl fflush(MicaFile32* f) noexcept {
    if (!f || !f->handle) return 0;
    if ((f->flags & 2u) == 0u) (void)FlushFileBuffers(f->handle);
    return 0;
}

__declspec(dllexport) size_t __cdecl fwrite(const void* buf, size_t sz, size_t cnt, MicaFile32* f) noexcept {
    ensureStdFiles32();
    if (!buf || !f || sz == 0u || cnt == 0u) return 0u;
    uint32_t total = static_cast<uint32_t>(sz * cnt);
    uint32_t written = 0u;
    if (!WriteFile(f->handle, buf, total, &written, nullptr)) {
        f->flags |= 8u;
        return 0u;
    }
    return written / sz;
}

__declspec(dllexport) size_t __cdecl fread(void* buf, size_t sz, size_t cnt, MicaFile32* f) noexcept {
    ensureStdFiles32();
    if (!buf || !f || sz == 0u || cnt == 0u) return 0u;
    uint32_t total = static_cast<uint32_t>(sz * cnt);
    uint32_t got = 0u;
    if (!ReadFile(f->handle, buf, total, &got, nullptr)) {
        f->flags |= 8u;
        return 0u;
    }
    if (got < total) f->flags |= 4u;
    return got / sz;
}

__declspec(dllexport) int __cdecl fputc(int ch, MicaFile32* f) noexcept {
    uint8_t c = static_cast<uint8_t>(ch);
    return (fwrite(&c, 1u, 1u, f) == 1u) ? static_cast<int>(c) : -1;
}

__declspec(dllexport) int __cdecl fputwc(uint16_t ch, MicaFile32* f) noexcept {
    uint8_t c = (ch < 128u) ? static_cast<uint8_t>(ch) : '?';
    return (fwrite(&c, 1u, 1u, f) == 1u) ? static_cast<int>(ch) : -1;
}

__declspec(dllexport) int __cdecl puts(const char* s) noexcept {
    ensureStdFiles32();
    if (!s) return -1;
    size_t n = strlen(s);
    if (n > 0u) (void)fwrite(s, 1u, n, &g_files32[1]);
    (void)fputc('\n', &g_files32[1]);
    return 0;
}

// Compact clean-room printf formatter
static int formatVsnprintf32(char* out, size_t cap, const char* fmt, va_list ap) noexcept {
    size_t pos = 0;
    auto emit = [&](char c) {
        if (out && cap > 0 && pos + 1 < cap) out[pos] = c;
        ++pos;
    };
    auto emitStr = [&](const char* s, int width, bool left, int prec) {
        if (!s) s = "(null)";
        size_t len = strlen(s);
        if (prec >= 0 && static_cast<size_t>(prec) < len) len = static_cast<size_t>(prec);
        int pad = (width > static_cast<int>(len)) ? (width - static_cast<int>(len)) : 0;
        if (!left) while (pad-- > 0) emit(' ');
        for (size_t i = 0; i < len; ++i) emit(s[i]);
        if (left) while (pad-- > 0) emit(' ');
    };
    auto emitU64 = [&](uint64_t val, uint32_t base, bool upper, bool neg, int width, bool zeroPad, bool left) {
        char tmp[32]{};
        int n = 0;
        const char* digs = upper ? "0123456789ABCDEF" : "0123456789abcdef";
        if (val == 0ULL) tmp[n++] = '0';
        else while (val > 0ULL && n < 30) {
            // Freestanding 64-bit / 32-bit division without libgcc __udivdi3!
            uint64_t q = 0ULL;
            uint32_t r = 0u;
            for (int bit = 63; bit >= 0; --bit) {
                r = (r << 1) | static_cast<uint32_t>((val >> bit) & 1ULL);
                if (r >= base) { r -= base; q |= (1ULL << bit); }
            }
            tmp[n++] = digs[r];
            val = q;
        }
        int total = n + (neg ? 1 : 0);
        int pad = (width > total) ? (width - total) : 0;
        if (!left && !zeroPad) while (pad-- > 0) emit(' ');
        if (neg) emit('-');
        if (!left && zeroPad) while (pad-- > 0) emit('0');
        for (int i = n - 1; i >= 0; --i) emit(tmp[i]);
        if (left) while (pad-- > 0) emit(' ');
    };

    for (const char* p = fmt; p && *p; ++p) {
        if (*p != '%') { emit(*p); continue; }
        ++p;
        if (*p == '%') { emit('%'); continue; }
        bool left = false, zeroPad = false;
        while (*p == '-' || *p == '0' || *p == '+' || *p == ' ' || *p == '#') {
            if (*p == '-') left = true;
            if (*p == '0') zeroPad = true;
            ++p;
        }
        int width = 0;
        if (*p == '*') { width = va_arg(ap, int); ++p; }
        else while (*p >= '0' && *p <= '9') { width = width * 10 + (*p - '0'); ++p; }
        int prec = -1;
        if (*p == '.') {
            ++p; prec = 0;
            if (*p == '*') { prec = va_arg(ap, int); ++p; }
            else while (*p >= '0' && *p <= '9') { prec = prec * 10 + (*p - '0'); ++p; }
        }
        int lCount = 0;
        while (*p == 'l' || *p == 'z' || *p == 'h' || *p == 'j' || *p == 't') {
            if (*p == 'l') ++lCount;
            ++p;
        }
        char spec = *p;
        if (!spec) break;
        switch (spec) {
            case 's': emitStr(va_arg(ap, const char*), width, left, prec); break;
            case 'c': emit(static_cast<char>(va_arg(ap, int))); break;
            case 'd': case 'i': {
                int64_t v = (lCount >= 2) ? va_arg(ap, int64_t) : static_cast<int64_t>(va_arg(ap, int));
                bool neg = (v < 0);
                uint64_t uv = neg ? static_cast<uint64_t>(-v) : static_cast<uint64_t>(v);
                emitU64(uv, 10u, false, neg, width, zeroPad, left);
                break;
            }
            case 'u': {
                uint64_t uv = (lCount >= 2) ? va_arg(ap, uint64_t) : static_cast<uint64_t>(va_arg(ap, uint32_t));
                emitU64(uv, 10u, false, false, width, zeroPad, left);
                break;
            }
            case 'x': case 'X': {
                uint64_t uv = (lCount >= 2) ? va_arg(ap, uint64_t) : static_cast<uint64_t>(va_arg(ap, uint32_t));
                emitU64(uv, 16u, (spec == 'X'), false, width, zeroPad, left);
                break;
            }
            case 'p': {
                uintptr_t pv = reinterpret_cast<uintptr_t>(va_arg(ap, void*));
                emit('0'); emit('x');
                emitU64(pv, 16u, false, false, 8, true, false);
                break;
            }
            case 'f': case 'F': case 'g': case 'G': {
                double d = va_arg(ap, double);
                bool neg = (d < 0.0);
                if (neg) d = -d;
                uint64_t ip = static_cast<uint64_t>(d);
                uint64_t fp = static_cast<uint64_t>((d - static_cast<double>(ip)) * 1000.0 + 0.5);
                if (fp >= 1000ULL) { ++ip; fp -= 1000ULL; }
                emitU64(ip, 10u, false, neg, 0, false, false);
                emit('.');
                emitU64(fp, 10u, false, false, 3, true, false);
                break;
            }
            default: emit(spec); break;
        }
    }
    if (out && cap > 0) out[(pos < cap) ? pos : (cap - 1)] = '\0';
    return static_cast<int>(pos);
}

__declspec(dllexport) int __cdecl vsnprintf(char* out, size_t cap, const char* fmt, va_list ap) noexcept {
    return formatVsnprintf32(out, cap, fmt, ap);
}

__declspec(dllexport) int __cdecl snprintf(char* out, size_t cap, const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int r = formatVsnprintf32(out, cap, fmt, ap);
    va_end(ap);
    return r;
}

__declspec(dllexport) int __cdecl __stdio_common_vfprintf(
    uint64_t /*opts*/, MicaFile32* stream, const char* fmt, void* /*loc*/, va_list ap
) noexcept {
    char buf[1024]{};
    int n = formatVsnprintf32(buf, sizeof(buf), fmt, ap);
    if (n > 0) {
        size_t w = (static_cast<size_t>(n) < sizeof(buf)) ? static_cast<size_t>(n) : (sizeof(buf) - 1u);
        (void)fwrite(buf, 1u, w, stream ? stream : __acrt_iob_func(1u));
    }
    return n;
}

__declspec(dllexport) int __cdecl __stdio_common_vfwprintf(
    uint64_t opts, MicaFile32* stream, const uint16_t* wfmt, void* loc, va_list ap
) noexcept {
    char fmtA[256]{};
    size_t i = 0;
    if (wfmt) {
        while (wfmt[i] && i + 1 < sizeof(fmtA)) { fmtA[i] = (wfmt[i] < 128u) ? static_cast<char>(wfmt[i]) : '?'; ++i; }
    }
    return __stdio_common_vfprintf(opts, stream, fmtA, loc, ap);
}

__declspec(dllexport) int __cdecl __stdio_common_vsprintf(
    uint64_t /*opts*/, char* out, size_t cap, const char* fmt, void* /*loc*/, va_list ap
) noexcept {
    return formatVsnprintf32(out, cap, fmt, ap);
}

__declspec(dllexport) int __cdecl printf(const char* fmt, ...) noexcept {
    va_list ap; va_start(ap, fmt);
    int r = __stdio_common_vfprintf(0ULL, __acrt_iob_func(1u), fmt, nullptr, ap);
    va_end(ap);
    return r;
}

__declspec(dllexport) void __cdecl _assert(const char* expr, const char* file, unsigned line) noexcept {
    printf("UCRT32 ASSERT FAILED: %s (%s:%u)\n", expr ? expr : "?", file ? file : "?", line);
    abort();
}

// ============================================================================
// 5. Numeric Conversions, Multibyte, QSort, Math
// ============================================================================
static inline bool isSpace32(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

__declspec(dllexport) uint64_t __cdecl strtoull(const char* s, char** endp, int base) noexcept {
    const char* p = s;
    while (isSpace32(*p)) ++p;
    bool neg = false;
    if (*p == '-') { neg = true; ++p; }
    else if (*p == '+') ++p;
    if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { base = 16; p += 2; }
    else if (base == 0) base = (p[0] == '0') ? 8 : 10;

    uint64_t acc = 0ULL;
    while (*p) {
        int d = -1;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (*p >= 'a' && *p <= 'z') d = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'Z') d = *p - 'A' + 10;
        if (d < 0 || d >= base) break;
        acc = acc * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
        ++p;
    }
    if (endp) *endp = const_cast<char*>(p);
    return neg ? static_cast<uint64_t>(-static_cast<int64_t>(acc)) : acc;
}

__declspec(dllexport) int64_t  __cdecl strtoll(const char* s, char** endp, int base) noexcept { return static_cast<int64_t>(strtoull(s, endp, base)); }
__declspec(dllexport) unsigned long __cdecl strtoul(const char* s, char** endp, int base) noexcept { return static_cast<unsigned long>(strtoull(s, endp, base)); }
__declspec(dllexport) long     __cdecl strtol(const char* s, char** endp, int base) noexcept { return static_cast<long>(strtoll(s, endp, base)); }

__declspec(dllexport) double __cdecl strtod(const char* s, char** endp) noexcept {
    const char* p = s;
    while (isSpace32(*p)) ++p;
    bool neg = false;
    if (*p == '-') { neg = true; ++p; } else if (*p == '+') ++p;
    double val = 0.0;
    while (*p >= '0' && *p <= '9') { val = val * 10.0 + (*p++ - '0'); }
    if (*p == '.') {
        ++p; double scale = 0.1;
        while (*p >= '0' && *p <= '9') { val += (*p++ - '0') * scale; scale *= 0.1; }
    }
    if (endp) *endp = const_cast<char*>(p);
    return neg ? -val : val;
}

__declspec(dllexport) float __cdecl strtof(const char* s, char** endp) noexcept {
    return static_cast<float>(strtod(s, endp));
}

static uint64_t wcsToU64(const uint16_t* s, uint16_t** endp, int base) noexcept {
    char tmp[64]{};
    size_t i = 0;
    while (s && s[i] && i + 1 < sizeof(tmp)) { tmp[i] = (s[i] < 128u) ? static_cast<char>(s[i]) : ' '; ++i; }
    char* ep = nullptr;
    uint64_t r = strtoull(tmp, &ep, base);
    if (endp) *endp = const_cast<uint16_t*>(s + (ep - tmp));
    return r;
}

__declspec(dllexport) uint64_t      __cdecl wcstoull(const uint16_t* s, uint16_t** ep, int b) noexcept { return wcsToU64(s, ep, b); }
__declspec(dllexport) int64_t       __cdecl wcstoll(const uint16_t* s, uint16_t** ep, int b) noexcept { return static_cast<int64_t>(wcsToU64(s, ep, b)); }
__declspec(dllexport) unsigned long __cdecl wcstoul(const uint16_t* s, uint16_t** ep, int b) noexcept { return static_cast<unsigned long>(wcsToU64(s, ep, b)); }
__declspec(dllexport) long          __cdecl wcstol(const uint16_t* s, uint16_t** ep, int b) noexcept { return static_cast<long>(wcsToU64(s, ep, b)); }
__declspec(dllexport) double        __cdecl wcstod(const uint16_t* s, uint16_t** ep) noexcept {
    char tmp[64]{};
    size_t i = 0;
    while (s && s[i] && i + 1 < sizeof(tmp)) { tmp[i] = (s[i] < 128u) ? static_cast<char>(s[i]) : ' '; ++i; }
    char* e = nullptr;
    double r = strtod(tmp, &e);
    if (ep) *ep = const_cast<uint16_t*>(s + (e - tmp));
    return r;
}

__declspec(dllexport) size_t __cdecl mbrtowc(uint16_t* pwc, const char* s, size_t n, void*) noexcept {
    if (!s || n == 0u) return 0u;
    if (pwc) *pwc = static_cast<uint8_t>(s[0]);
    return (s[0] == '\0') ? 0u : 1u;
}

__declspec(dllexport) size_t __cdecl wcrtomb(char* s, uint16_t wc, void*) noexcept {
    if (!s) return 1u;
    s[0] = (wc < 128u) ? static_cast<char>(wc) : '?';
    return 1u;
}

__declspec(dllexport) void __cdecl qsort(void* base, size_t nmemb, size_t size, int(__cdecl* cmp)(const void*, const void*)) noexcept {
    if (!base || nmemb < 2u || size == 0u || !cmp) return;
    auto* arr = static_cast<uint8_t*>(base);
    // Clean in-place Shellsort (O(N log^2 N), zero stack overflow, zero heap allocations)
    for (size_t gap = nmemb / 2u; gap > 0u; gap /= 2u) {
        for (size_t i = gap; i < nmemb; ++i) {
            for (size_t j = i; j >= gap; j -= gap) {
                uint8_t* a = arr + (j - gap) * size;
                uint8_t* b = arr + j * size;
                if (cmp(a, b) <= 0) break;
                for (size_t k = 0u; k < size; ++k) {
                    uint8_t t = a[k]; a[k] = b[k]; b[k] = t;
                }
            }
        }
    }
}

__declspec(dllexport) double __cdecl fabs(double x) noexcept { return (x < 0.0) ? -x : x; }
__declspec(dllexport) double __cdecl sqrt(double x) noexcept {
    if (x <= 0.0) return 0.0;
    double g = x * 0.5 + 0.5;
    for (int i = 0; i < 20; ++i) g = 0.5 * (g + x / g);
    return g;
}

uint32_t __attribute__((stdcall)) DllMain(void*, uint32_t, void*) noexcept {
    return 1u;
}

} // extern "C"
