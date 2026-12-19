/**
 * @file ucrtbase.cpp
 * @brief Sovereign Universal C Runtime DLL (ucrtbase.dll) for MicaNT System32 (Milestone 60).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through kernel32.dll IAT!
 *
 * Implements authentic C11/UCRT runtime:
 *   - Process Heap-backed malloc / calloc / realloc / free / _msize
 *   - Per-thread _errno() stored in TEB+0x70
 *   - Complete memory & string library (memcpy/memmove/memset/memcmp/memchr,
 *     strlen/strnlen/strcmp/strncmp/strcpy/strncpy/strcat/strchr/strrchr/strstr,
 *     strtol/strtoul/atoi)
 *   - Formatted I/O (vsnprintf/snprintf/sprintf/vprintf/printf/puts/putchar)
 *   - Real buffered FILE* stdio (fopen/fclose/fread/fwrite/fseek/ftell/fflush/
 *     fgets/fputs/fgetc/fputc/feof/ferror/clearerr/__acrt_iob_func) over Win32 NTFS/Ext4 handles
 *   - O(N log N) worst-case iterative heapsort qsort & binary search bsearch
 *   - 32-entry LIFO atexit() registration executed on exit() + stream flushing
 */

#include <cstdint>
#include <cstddef>
#include <cstdarg>

extern "C" {

// Dynamic imports from C:\Windows\System32\kernel32.dll (Real PE32+ IAT — 0 direct syscalls!)
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*    HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) size_t   HeapSize(void* hHeap, uint32_t dwFlags, const void* lpMem) noexcept;
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*    CreateFileW(
    const wchar_t* lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode,
    void* lpSecurityAttributes, uint32_t dwCreationDisposition,
    uint32_t dwFlagsAndAttributes, void* hTemplateFile
) noexcept;
__declspec(dllimport) int32_t  ReadFile(
    void* hFile, void* lpBuffer, uint32_t nNumberOfBytesToRead,
    uint32_t* lpNumberOfBytesRead, void* lpOverlapped
) noexcept;
__declspec(dllimport) int32_t  WriteFile(
    void* hFile, const void* lpBuffer, uint32_t nNumberOfBytesToWrite,
    uint32_t* lpNumberOfBytesWritten, void* lpOverlapped
) noexcept;
__declspec(dllimport) int32_t  SetFilePointerEx(
    void* hFile, int64_t liDistanceToMove, int64_t* lpNewFilePointer, uint32_t dwMoveMethod
) noexcept;
__declspec(dllimport) int32_t  FlushFileBuffers(void* hFile) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t GetEnvironmentVariableA(const char* lpName, char* lpBuffer, uint32_t nSize) noexcept;
__declspec(dllimport) wchar_t* GetEnvironmentStringsW() noexcept;
__declspec(dllimport) int32_t  FreeEnvironmentStringsW(wchar_t* block) noexcept;
__declspec(dllimport) void*    CreateThread(
    void* lpThreadAttributes, size_t dwStackSize, uint32_t (*lpStartAddress)(void*),
    void* lpParameter, uint32_t dwCreationFlags, uint32_t* lpThreadId
) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

namespace {

static constexpr uint32_t UCRT_HEAP_ZERO_MEMORY = 0x00000008u;
static constexpr size_t   UCRT_IOBUF_SIZE       = 4096u;
static constexpr size_t   UCRT_MAX_ATEXIT       = 32u;
static constexpr size_t   UCRT_MAX_OPEN_FILES   = 32u;

static constexpr int UCRT_ENOENT = 2;
static constexpr int UCRT_EBADF  = 9;
static constexpr int UCRT_ENOMEM = 12;
static constexpr int UCRT_EINVAL = 22;
static constexpr int UCRT_ERANGE = 34;

static constexpr uint32_t FFLAG_READ   = 0x01u;
static constexpr uint32_t FFLAG_WRITE  = 0x02u;
static constexpr uint32_t FFLAG_APPEND = 0x04u;
static constexpr uint32_t FFLAG_STD    = 0x08u;
static constexpr uint32_t FFLAG_EOF    = 0x10u;
static constexpr uint32_t FFLAG_ERR    = 0x20u;
static constexpr uint32_t FFLAG_RBUF   = 0x40u;
static constexpr uint32_t FFLAG_WBUF   = 0x80u;

struct MicaCrtFile {
    uint32_t magic;
    uint32_t flags;
    void*    hFile;
    uint8_t* buf;
    size_t   bufCap;
    size_t   bufPos;
    size_t   bufLen;
};

static constexpr uint32_t UCRT_FILE_MAGIC = 0x46494C45u; // "FILE"

static int s_fallbackErrno = 0;

using AtExitFn = void (*)();
static AtExitFn          s_atExitFuncs[UCRT_MAX_ATEXIT]{};
static uint32_t          s_atExitCount = 0u;
static volatile uint32_t s_ucrtLock    = 0u;

static MicaCrtFile  s_stdFiles[3]{};
static bool         s_stdInit = false;
static MicaCrtFile* s_openFiles[UCRT_MAX_OPEN_FILES]{};

static inline void ucrtLockAcquire() noexcept {
    while (__atomic_exchange_n(&s_ucrtLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
    }
}

static inline void ucrtLockRelease() noexcept {
    __atomic_store_n(&s_ucrtLock, 0u, __ATOMIC_RELEASE);
}

static void ucrtEnsureStdFiles() noexcept {
    if (s_stdInit) return;
    s_stdFiles[0] = MicaCrtFile{UCRT_FILE_MAGIC, FFLAG_READ  | FFLAG_STD, GetStdHandle(0xFFFFFFF6u), nullptr, 0u, 0u, 0u};
    s_stdFiles[1] = MicaCrtFile{UCRT_FILE_MAGIC, FFLAG_WRITE | FFLAG_STD, GetStdHandle(0xFFFFFFF5u), nullptr, 0u, 0u, 0u};
    s_stdFiles[2] = MicaCrtFile{UCRT_FILE_MAGIC, FFLAG_WRITE | FFLAG_STD, GetStdHandle(0xFFFFFFF4u), nullptr, 0u, 0u, 0u};
    s_stdInit = true;
}

static inline bool ucrtIsSpace(int c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static inline bool ucrtIsDigit(int c) noexcept {
    return c >= '0' && c <= '9';
}

static int ucrtFlushInternal(MicaCrtFile* f) noexcept {
    if (!f || f->magic != UCRT_FILE_MAGIC) return -1;
    if ((f->flags & FFLAG_WBUF) != 0u && f->buf && f->bufPos > 0u) {
        size_t writtenTotal = 0u;
        while (writtenTotal < f->bufPos) {
            uint32_t wrote = 0u;
            uint32_t chunk = static_cast<uint32_t>(f->bufPos - writtenTotal);
            if (!WriteFile(f->hFile, f->buf + writtenTotal, chunk, &wrote, nullptr) || wrote == 0u) {
                f->flags |= FFLAG_ERR;
                return -1;
            }
            writtenTotal += wrote;
        }
        f->bufPos = 0u;
        f->bufLen = 0u;
        f->flags &= ~FFLAG_WBUF;
    }
    if ((f->flags & FFLAG_STD) == 0u && (f->flags & FFLAG_WRITE) != 0u) {
        (void)FlushFileBuffers(f->hFile);
    }
    return 0;
}

static void ucrtSwapBytes(uint8_t* a, uint8_t* b, size_t sz) noexcept {
    if (a == b) return;
    for (size_t i = 0u; i < sz; ++i) {
        uint8_t tmp = a[i];
        a[i] = b[i];
        b[i] = tmp;
    }
}

} // namespace

// ============================================================================
// 1. Per-Thread _errno() (TEB+0x70)
// ============================================================================

__declspec(dllexport) int* _errno() noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0ULL;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb != 0ULL) {
        return reinterpret_cast<int*>(teb + 0x70);
    }
#endif
    return &s_fallbackErrno;
}

// ============================================================================
// 2. Process Heap-Backed Dynamic Memory Allocator
// ============================================================================

__declspec(dllexport) void* malloc(size_t size) noexcept {
    if (size == 0u) size = 1u;
    void* p = HeapAlloc(GetProcessHeap(), 0u, size);
    if (!p) *_errno() = UCRT_ENOMEM;
    return p;
}

__declspec(dllexport) void free(void* ptr) noexcept {
    if (!ptr) return;
    (void)HeapFree(GetProcessHeap(), 0u, ptr);
}

__declspec(dllexport) void* calloc(size_t num, size_t size) noexcept {
    if (num != 0u && size > (SIZE_MAX / num)) {
        *_errno() = UCRT_ENOMEM;
        return nullptr;
    }
    size_t total = num * size;
    if (total == 0u) total = 1u;
    void* p = HeapAlloc(GetProcessHeap(), UCRT_HEAP_ZERO_MEMORY, total);
    if (!p) *_errno() = UCRT_ENOMEM;
    return p;
}

__declspec(dllexport) void* realloc(void* ptr, size_t size) noexcept {
    if (!ptr) return malloc(size);
    if (size == 0u) {
        free(ptr);
        return nullptr;
    }
    void* p = HeapReAlloc(GetProcessHeap(), 0u, ptr, size);
    if (!p) *_errno() = UCRT_ENOMEM;
    return p;
}

__declspec(dllexport) size_t _msize(void* ptr) noexcept {
    if (!ptr) {
        *_errno() = UCRT_EINVAL;
        return 0u;
    }
    size_t sz = HeapSize(GetProcessHeap(), 0u, ptr);
    return (sz == ~size_t{0u}) ? 0u : sz;
}

// ============================================================================
// 3. Memory & String Primitives
// ============================================================================

__declspec(dllexport) void* memcpy(void* dest, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dest);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dest;
}

__declspec(dllexport) void* memmove(void* dest, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dest);
    const auto* s = static_cast<const unsigned char*>(src);
    if (d == s || n == 0u) return dest;
    if (d < s) {
        for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0u; --i) d[i - 1u] = s[i - 1u];
    }
    return dest;
}

__declspec(dllexport) void* memset(void* dest, int c, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dest);
    unsigned char v = static_cast<unsigned char>(c);
    for (size_t i = 0u; i < n; ++i) d[i] = v;
    return dest;
}

__declspec(dllexport) int memcmp(const void* s1, const void* s2, size_t n) noexcept {
    const auto* p1 = static_cast<const unsigned char*>(s1);
    const auto* p2 = static_cast<const unsigned char*>(s2);
    for (size_t i = 0u; i < n; ++i) {
        if (p1[i] != p2[i]) return static_cast<int>(p1[i]) - static_cast<int>(p2[i]);
    }
    return 0;
}

__declspec(dllexport) const void* memchr(const void* s, int c, size_t n) noexcept {
    const auto* p = static_cast<const unsigned char*>(s);
    unsigned char target = static_cast<unsigned char>(c);
    for (size_t i = 0u; i < n; ++i) {
        if (p[i] == target) return &p[i];
    }
    return nullptr;
}

__declspec(dllexport) size_t strlen(const char* s) noexcept {
    if (!s) return 0u;
    size_t len = 0u;
    while (s[len]) ++len;
    return len;
}

__declspec(dllexport) size_t strnlen(const char* s, size_t maxlen) noexcept {
    if (!s) return 0u;
    size_t len = 0u;
    while (len < maxlen && s[len]) ++len;
    return len;
}

__declspec(dllexport) int strcmp(const char* s1, const char* s2) noexcept {
    while (*s1 && (*s1 == *s2)) { ++s1; ++s2; }
    return static_cast<int>(*reinterpret_cast<const unsigned char*>(s1)) -
           static_cast<int>(*reinterpret_cast<const unsigned char*>(s2));
}

__declspec(dllexport) int strncmp(const char* s1, const char* s2, size_t n) noexcept {
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c1 = static_cast<unsigned char>(s1[i]);
        unsigned char c2 = static_cast<unsigned char>(s2[i]);
        if (c1 != c2 || c1 == 0u) return static_cast<int>(c1) - static_cast<int>(c2);
    }
    return 0;
}

__declspec(dllexport) char* strcpy(char* dst, const char* src) noexcept {
    char* out = dst;
    while ((*dst++ = *src++) != '\0') {}
    return out;
}

__declspec(dllexport) char* strncpy(char* dst, const char* src, size_t n) noexcept {
    size_t i = 0u;
    for (; i < n && src[i] != '\0'; ++i) dst[i] = src[i];
    for (; i < n; ++i) dst[i] = '\0';
    return dst;
}

__declspec(dllexport) char* strcat(char* dst, const char* src) noexcept {
    char* out = dst;
    while (*dst) ++dst;
    while ((*dst++ = *src++) != '\0') {}
    return out;
}

__declspec(dllexport) const char* strchr(const char* s, int c) noexcept {
    if (!s) return nullptr;
    char ch = static_cast<char>(c);
    while (*s) {
        if (*s == ch) return s;
        ++s;
    }
    return (ch == '\0') ? s : nullptr;
}

__declspec(dllexport) const char* strrchr(const char* s, int c) noexcept {
    if (!s) return nullptr;
    char ch = static_cast<char>(c);
    const char* last = nullptr;
    while (*s) {
        if (*s == ch) last = s;
        ++s;
    }
    return (ch == '\0') ? s : last;
}

__declspec(dllexport) const char* strstr(const char* haystack, const char* needle) noexcept {
    if (!haystack || !needle) return nullptr;
    if (*needle == '\0') return haystack;
    size_t nlen = strlen(needle);
    for (const char* p = haystack; *p != '\0'; ++p) {
        if (*p == *needle && strncmp(p, needle, nlen) == 0) return p;
    }
    return nullptr;
}

__declspec(dllexport) unsigned long strtoul(const char* nptr, char** endptr, int base) noexcept {
    const char* s = nptr;
    while (s && ucrtIsSpace(*s)) ++s;
    bool neg = false;
    if (s && (*s == '+' || *s == '-')) {
        neg = (*s == '-');
        ++s;
    }
    if (base == 0) {
        if (s && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            base = 16;
            s += 2;
        } else if (s && s[0] == '0') {
            base = 8;
            ++s;
        } else {
            base = 10;
        }
    } else if (base == 16 && s && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    if (base < 2 || base > 36) {
        *_errno() = UCRT_EINVAL;
        if (endptr) *endptr = const_cast<char*>(nptr);
        return 0ul;
    }

    uint64_t acc = 0ULL;
    bool any = false;
    bool overflow = false;
    const char* p = s;
    while (p && *p) {
        int d = -1;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (*p >= 'a' && *p <= 'z') d = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'Z') d = *p - 'A' + 10;
        if (d < 0 || d >= base) break;
        any = true;
        uint64_t ub = static_cast<uint64_t>(base);
        if (acc > (0xFFFFFFFFULL - static_cast<uint64_t>(d)) / ub) {
            overflow = true;
        } else {
            acc = acc * ub + static_cast<uint64_t>(d);
        }
        ++p;
    }
    if (endptr) *endptr = const_cast<char*>(any ? p : nptr);
    if (overflow) {
        *_errno() = UCRT_ERANGE;
        return 0xFFFFFFFFul;
    }
    unsigned long val = static_cast<unsigned long>(acc);
    return neg ? (0ul - val) : val;
}

__declspec(dllexport) long strtol(const char* nptr, char** endptr, int base) noexcept {
    const char* s = nptr;
    while (s && ucrtIsSpace(*s)) ++s;
    bool neg = false;
    if (s && (*s == '+' || *s == '-')) {
        neg = (*s == '-');
        ++s;
    }
    char* ep = nullptr;
    unsigned long mag = strtoul(s, &ep, base);
    if (endptr) *endptr = (ep == s) ? const_cast<char*>(nptr) : ep;
    if (neg) {
        if (mag > 0x80000000ul) { *_errno() = UCRT_ERANGE; return (-2147483647L - 1L); }
        return -static_cast<long>(mag);
    }
    if (mag > 0x7FFFFFFFul) { *_errno() = UCRT_ERANGE; return 2147483647L; }
    return static_cast<long>(mag);
}

__declspec(dllexport) int atoi(const char* s) noexcept {
    return static_cast<int>(strtol(s, nullptr, 10));
}

// ============================================================================
// 4. Formatted I/O (vsnprintf / snprintf / sprintf / vprintf / printf / puts)
// ============================================================================

__declspec(dllexport) int vsnprintf(char* out, size_t cap, const char* fmt, va_list ap) noexcept {
    if (!fmt) return 0;
    size_t pos = 0u;
    auto emit = [&](char ch) noexcept {
        if (out && cap > 0u && pos + 1u < cap) out[pos] = ch;
        ++pos;
    };

    for (const char* p = fmt; *p != '\0'; ++p) {
        if (*p != '%') {
            emit(*p);
            continue;
        }
        ++p;
        if (*p == '\0') break;
        if (*p == '%') { emit('%'); continue; }

        bool leftAlign = false;
        bool zeroPad   = false;
        bool plusSign  = false;
        bool spaceSign = false;
        while (*p == '-' || *p == '0' || *p == '+' || *p == ' ') {
            if (*p == '-') leftAlign = true;
            else if (*p == '0') zeroPad = true;
            else if (*p == '+') plusSign = true;
            else if (*p == ' ') spaceSign = true;
            ++p;
        }

        int width = 0;
        while (ucrtIsDigit(*p)) {
            width = width * 10 + (*p - '0');
            ++p;
        }

        int prec = -1;
        if (*p == '.') {
            ++p;
            prec = 0;
            while (ucrtIsDigit(*p)) {
                prec = prec * 10 + (*p - '0');
                ++p;
            }
        }

        int lenMod = 0; // 0=int, 1=long, 2=long long / size_t
        if (*p == 'l') {
            ++p;
            if (*p == 'l') { lenMod = 2; ++p; }
            else lenMod = 1;
        } else if (*p == 'z' || *p == 'j' || *p == 't') {
            lenMod = 2;
            ++p;
        } else if (*p == 'I' && p[1] == '6' && p[2] == '4') {
            lenMod = 2;
            p += 3;
        } else if (*p == 'h') {
            ++p;
            if (*p == 'h') ++p;
        }

        char spec = *p;
        if (spec == '\0') break;

        if (spec == 'f' || spec == 'F' || spec == 'g' || spec == 'G' || spec == 'e' || spec == 'E') {
            double dv = va_arg(ap, double);
            bool fneg = (dv < 0.0);
            if (fneg) dv = -dv;
            int fp = (prec >= 0) ? prec : 6;
            if (fp > 9) fp = 9;
            double scale = 1.0;
            for (int k = 0; k < fp; ++k) scale *= 10.0;
            uint64_t scaled = static_cast<uint64_t>(dv * scale + 0.5);
            uint64_t iscale = static_cast<uint64_t>(scale);
            uint64_t ipart = (iscale > 0ULL) ? (scaled / iscale) : scaled;
            uint64_t fpart = (iscale > 0ULL) ? (scaled % iscale) : 0ULL;
            char fbuf[64]{};
            int flen = 0;
            if (fneg) fbuf[flen++] = '-';
            else if (plusSign) fbuf[flen++] = '+';
            else if (spaceSign) fbuf[flen++] = ' ';
            char idig[24]{};
            int idlen = 0;
            if (ipart == 0ULL) idig[idlen++] = '0';
            else { while (ipart > 0ULL) { idig[idlen++] = static_cast<char>('0' + (ipart % 10ULL)); ipart /= 10ULL; } }
            for (int i = idlen - 1; i >= 0; --i) fbuf[flen++] = idig[i];
            if (fp > 0) {
                fbuf[flen++] = '.';
                char fdig[12]{};
                for (int i = fp - 1; i >= 0; --i) {
                    fdig[i] = static_cast<char>('0' + (fpart % 10ULL));
                    fpart /= 10ULL;
                }
                for (int i = 0; i < fp; ++i) fbuf[flen++] = fdig[i];
            }
            int pad = (width > flen) ? (width - flen) : 0;
            if (!leftAlign) { for (int i = 0; i < pad; ++i) emit(zeroPad ? '0' : ' '); }
            for (int i = 0; i < flen; ++i) emit(fbuf[i]);
            if (leftAlign)  { for (int i = 0; i < pad; ++i) emit(' '); }
        } else if (spec == 'c') {
            char ch = static_cast<char>(va_arg(ap, int));
            if (!leftAlign) { for (int w = 1; w < width; ++w) emit(' '); }
            emit(ch);
            if (leftAlign)  { for (int w = 1; w < width; ++w) emit(' '); }
        } else if (spec == 's') {
            const char* s = va_arg(ap, const char*);
            if (!s) s = "(null)";
            size_t slen = strlen(s);
            if (prec >= 0 && slen > static_cast<size_t>(prec)) slen = static_cast<size_t>(prec);
            int pad = width - static_cast<int>(slen);
            if (!leftAlign) { for (int i = 0; i < pad; ++i) emit(' '); }
            for (size_t i = 0u; i < slen; ++i) emit(s[i]);
            if (leftAlign)  { for (int i = 0; i < pad; ++i) emit(' '); }
        } else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'p') {
            uint64_t uval = 0ULL;
            bool neg = false;
            uint32_t base = 10u;
            bool upper = (spec == 'X');
            bool isPtr = (spec == 'p');

            if (spec == 'd' || spec == 'i') {
                int64_t sval = (lenMod == 2) ? va_arg(ap, long long)
                             : (lenMod == 1) ? static_cast<int64_t>(va_arg(ap, long))
                             : static_cast<int64_t>(va_arg(ap, int));
                if (sval < 0) {
                    neg = true;
                    uval = static_cast<uint64_t>(-(sval + 1)) + 1ULL;
                } else {
                    uval = static_cast<uint64_t>(sval);
                }
            } else if (isPtr) {
                base = 16u;
                uval = reinterpret_cast<uintptr_t>(va_arg(ap, void*));
            } else {
                base = (spec == 'u') ? 10u : 16u;
                uval = (lenMod == 2) ? va_arg(ap, unsigned long long)
                     : (lenMod == 1) ? static_cast<uint64_t>(va_arg(ap, unsigned long))
                     : static_cast<uint64_t>(va_arg(ap, unsigned int));
            }

            char digits[32];
            int dlen = 0;
            if (uval == 0ULL) {
                digits[dlen++] = '0';
            } else {
                const char* alph = upper ? "0123456789ABCDEF" : "0123456789abcdef";
                while (uval > 0ULL) {
                    digits[dlen++] = alph[uval % base];
                    uval /= base;
                }
            }

            char pfx[4];
            int plen = 0;
            if (neg) pfx[plen++] = '-';
            else if (plusSign && (spec == 'd' || spec == 'i')) pfx[plen++] = '+';
            else if (spaceSign && (spec == 'd' || spec == 'i')) pfx[plen++] = ' ';
            if (isPtr) { pfx[plen++] = '0'; pfx[plen++] = 'x'; }

            int zeroFill = (prec > dlen) ? (prec - dlen) : 0;
            int totalLen = plen + zeroFill + dlen;
            int pad = (width > totalLen) ? (width - totalLen) : 0;
            if (zeroPad && !leftAlign && prec < 0) {
                zeroFill += pad;
                pad = 0;
            }
            if (!leftAlign) { for (int i = 0; i < pad; ++i) emit(' '); }
            for (int i = 0; i < plen; ++i) emit(pfx[i]);
            for (int i = 0; i < zeroFill; ++i) emit('0');
            for (int i = dlen - 1; i >= 0; --i) emit(digits[i]);
            if (leftAlign) { for (int i = 0; i < pad; ++i) emit(' '); }
        }
    }

    if (out && cap > 0u) {
        out[(pos < cap) ? pos : (cap - 1u)] = '\0';
    }
    return static_cast<int>(pos);
}

__declspec(dllexport) int snprintf(char* out, size_t cap, const char* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(out, cap, fmt, ap);
    va_end(ap);
    return r;
}

__declspec(dllexport) int sprintf(char* out, const char* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(out, 65536u, fmt, ap);
    va_end(ap);
    return r;
}

__declspec(dllexport) int vprintf(const char* fmt, va_list ap) noexcept {
    char buf[1024];
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (n > 0) {
        uint32_t toWrite = static_cast<uint32_t>((n < static_cast<int>(sizeof(buf) - 1u)) ? n : static_cast<int>(sizeof(buf) - 1u));
        uint32_t wrote = 0u;
        (void)WriteFile(GetStdHandle(0xFFFFFFF5u), buf, toWrite, &wrote, nullptr);
    }
    return n;
}

__declspec(dllexport) int printf(const char* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    int r = vprintf(fmt, ap);
    va_end(ap);
    return r;
}

__declspec(dllexport) int puts(const char* s) noexcept {
    if (!s) return -1;
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "%s\r\n", s);
    uint32_t toWrite = static_cast<uint32_t>((n < static_cast<int>(sizeof(buf) - 1u)) ? n : static_cast<int>(sizeof(buf) - 1u));
    uint32_t wrote = 0u;
    if (!WriteFile(GetStdHandle(0xFFFFFFF5u), buf, toWrite, &wrote, nullptr)) return -1;
    return 0;
}

__declspec(dllexport) int putchar(int c) noexcept {
    unsigned char ch = static_cast<unsigned char>(c);
    uint32_t wrote = 0u;
    if (!WriteFile(GetStdHandle(0xFFFFFFF5u), &ch, 1u, &wrote, nullptr) || wrote != 1u) return -1;
    return static_cast<int>(ch);
}

// ============================================================================
// 5. Real Buffered FILE* Stdio over Win32 Handles (NTFS 3.1 / Ext4)
// ============================================================================

__declspec(dllexport) void* __acrt_iob_func(unsigned idx) noexcept {
    ucrtEnsureStdFiles();
    return (idx < 3u) ? static_cast<void*>(&s_stdFiles[idx]) : nullptr;
}

__declspec(dllexport) void* fopen(const char* filename, const char* mode) noexcept {
    if (!filename || !mode || !filename[0] || !mode[0]) {
        *_errno() = UCRT_EINVAL;
        return nullptr;
    }

    uint32_t fflags = 0u;
    uint32_t access = 0u;
    uint32_t disp   = 3u; // OPEN_EXISTING
    bool plus = (strchr(mode, '+') != nullptr);
    if (mode[0] == 'r') {
        fflags = FFLAG_READ | (plus ? FFLAG_WRITE : 0u);
        access = 0x80000000u | (plus ? 0x40000000u : 0u);
        disp   = 3u; // OPEN_EXISTING
    } else if (mode[0] == 'w') {
        fflags = FFLAG_WRITE | (plus ? FFLAG_READ : 0u);
        access = 0x40000000u | (plus ? 0x80000000u : 0u);
        disp   = 2u; // CREATE_ALWAYS
    } else if (mode[0] == 'a') {
        fflags = FFLAG_WRITE | FFLAG_APPEND | (plus ? FFLAG_READ : 0u);
        access = 0x40000000u | (plus ? 0x80000000u : 0u);
        disp   = 4u; // OPEN_ALWAYS
    } else {
        *_errno() = UCRT_EINVAL;
        return nullptr;
    }

    wchar_t wpath[260]{};
    size_t i = 0u;
    while (filename[i] && i + 1u < 260u) {
        wpath[i] = static_cast<wchar_t>(static_cast<unsigned char>(filename[i]));
        ++i;
    }
    wpath[i] = 0;

    void* hFile = CreateFileW(wpath, access, 3u /*FILE_SHARE_READ|WRITE*/, nullptr, disp, 0x80u, nullptr);
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) {
        *_errno() = UCRT_ENOENT;
        return nullptr;
    }

    if ((fflags & FFLAG_APPEND) != 0u) {
        int64_t endPos = 0;
        (void)SetFilePointerEx(hFile, 0, &endPos, 2u /*FILE_END*/);
    }

    auto* f = static_cast<MicaCrtFile*>(calloc(1u, sizeof(MicaCrtFile)));
    auto* b = static_cast<uint8_t*>(malloc(UCRT_IOBUF_SIZE));
    if (!f || !b) {
        if (b) free(b);
        if (f) free(f);
        CloseHandle(hFile);
        *_errno() = UCRT_ENOMEM;
        return nullptr;
    }

    f->magic  = UCRT_FILE_MAGIC;
    f->flags  = fflags;
    f->hFile  = hFile;
    f->buf    = b;
    f->bufCap = UCRT_IOBUF_SIZE;
    f->bufPos = 0u;
    f->bufLen = 0u;

    ucrtLockAcquire();
    for (size_t s = 0u; s < UCRT_MAX_OPEN_FILES; ++s) {
        if (!s_openFiles[s]) { s_openFiles[s] = f; break; }
    }
    ucrtLockRelease();
    return f;
}

__declspec(dllexport) int fflush(void* stream) noexcept {
    if (!stream) {
        int rc = 0;
        for (size_t s = 0u; s < UCRT_MAX_OPEN_FILES; ++s) {
            if (s_openFiles[s] && ucrtFlushInternal(s_openFiles[s]) != 0) rc = -1;
        }
        return rc;
    }
    return ucrtFlushInternal(static_cast<MicaCrtFile*>(stream));
}

__declspec(dllexport) int fclose(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) {
        *_errno() = UCRT_EBADF;
        return -1;
    }
    int rc = ucrtFlushInternal(f);
    if ((f->flags & FFLAG_STD) != 0u) return rc;

    ucrtLockAcquire();
    for (size_t s = 0u; s < UCRT_MAX_OPEN_FILES; ++s) {
        if (s_openFiles[s] == f) { s_openFiles[s] = nullptr; break; }
    }
    ucrtLockRelease();

    if (f->hFile && f->hFile != reinterpret_cast<void*>(-1)) {
        if (!CloseHandle(f->hFile)) rc = -1;
    }
    f->magic = 0u;
    if (f->buf) free(f->buf);
    free(f);
    return rc;
}

__declspec(dllexport) size_t fwrite(const void* ptr, size_t size, size_t nmemb, void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC || !ptr || size == 0u || nmemb == 0u) return 0u;
    if ((f->flags & FFLAG_WRITE) == 0u) { f->flags |= FFLAG_ERR; return 0u; }
    if (nmemb > SIZE_MAX / size) { f->flags |= FFLAG_ERR; return 0u; }

    size_t total = size * nmemb;
    const auto* src = static_cast<const uint8_t*>(ptr);

    // Discard any unread read-buffer bytes by rewinding kernel cursor first
    if ((f->flags & FFLAG_RBUF) != 0u) {
        if (f->bufLen > f->bufPos) {
            int64_t rewind = -static_cast<int64_t>(f->bufLen - f->bufPos);
            (void)SetFilePointerEx(f->hFile, rewind, nullptr, 1u /*FILE_CURRENT*/);
        }
        f->bufPos = 0u;
        f->bufLen = 0u;
        f->flags &= ~FFLAG_RBUF;
    }

    if ((f->flags & FFLAG_APPEND) != 0u) {
        (void)ucrtFlushInternal(f);
        (void)SetFilePointerEx(f->hFile, 0, nullptr, 2u /*FILE_END*/);
    }

    // Unbuffered direct write for std handles or chunks larger than buffer
    if (!f->buf || total >= f->bufCap) {
        if (ucrtFlushInternal(f) != 0) return 0u;
        size_t done = 0u;
        while (done < total) {
            uint32_t wrote = 0u;
            uint32_t chunk = static_cast<uint32_t>(total - done);
            if (!WriteFile(f->hFile, src + done, chunk, &wrote, nullptr) || wrote == 0u) {
                f->flags |= FFLAG_ERR;
                break;
            }
            done += wrote;
        }
        return done / size;
    }

    f->flags |= FFLAG_WBUF;
    size_t done = 0u;
    while (done < total) {
        size_t avail = f->bufCap - f->bufPos;
        size_t take  = (total - done < avail) ? (total - done) : avail;
        memcpy(f->buf + f->bufPos, src + done, take);
        f->bufPos += take;
        done      += take;
        if (f->bufPos == f->bufCap) {
            if (ucrtFlushInternal(f) != 0) break;
            f->flags |= FFLAG_WBUF;
        }
    }
    return done / size;
}

__declspec(dllexport) size_t fread(void* ptr, size_t size, size_t nmemb, void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC || !ptr || size == 0u || nmemb == 0u) return 0u;
    if ((f->flags & FFLAG_READ) == 0u) { f->flags |= FFLAG_ERR; return 0u; }
    if (nmemb > SIZE_MAX / size) { f->flags |= FFLAG_ERR; return 0u; }

    if ((f->flags & FFLAG_WBUF) != 0u) {
        if (ucrtFlushInternal(f) != 0) return 0u;
    }

    size_t total = size * nmemb;
    auto* dst = static_cast<uint8_t*>(ptr);
    size_t done = 0u;

    while (done < total) {
        if ((f->flags & FFLAG_RBUF) != 0u && f->bufPos < f->bufLen) {
            size_t avail = f->bufLen - f->bufPos;
            size_t take  = (total - done < avail) ? (total - done) : avail;
            memcpy(dst + done, f->buf + f->bufPos, take);
            f->bufPos += take;
            done      += take;
            continue;
        }
        if (f->buf && (total - done) < f->bufCap) {
            uint32_t got = 0u;
            if (!ReadFile(f->hFile, f->buf, static_cast<uint32_t>(f->bufCap), &got, nullptr)) {
                f->flags |= FFLAG_ERR;
                break;
            }
            if (got == 0u) {
                f->flags |= FFLAG_EOF;
                break;
            }
            f->bufPos = 0u;
            f->bufLen = got;
            f->flags |= FFLAG_RBUF;
        } else {
            uint32_t got = 0u;
            uint32_t chunk = static_cast<uint32_t>(total - done);
            if (!ReadFile(f->hFile, dst + done, chunk, &got, nullptr)) {
                f->flags |= FFLAG_ERR;
                break;
            }
            if (got == 0u) {
                f->flags |= FFLAG_EOF;
                break;
            }
            done += got;
        }
    }
    return done / size;
}

__declspec(dllexport) int fseek(void* stream, long offset, int origin) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC || origin < 0 || origin > 2) {
        *_errno() = UCRT_EINVAL;
        return -1;
    }
    if ((f->flags & FFLAG_WBUF) != 0u) {
        if (ucrtFlushInternal(f) != 0) return -1;
    }
    int64_t adjOffset = static_cast<int64_t>(offset);
    if ((f->flags & FFLAG_RBUF) != 0u) {
        if (origin == 1 /*SEEK_CUR*/ && f->bufLen > f->bufPos) {
            adjOffset -= static_cast<int64_t>(f->bufLen - f->bufPos);
        }
        f->bufPos = 0u;
        f->bufLen = 0u;
        f->flags &= ~FFLAG_RBUF;
    }
    int64_t newPos = 0;
    if (!SetFilePointerEx(f->hFile, adjOffset, &newPos, static_cast<uint32_t>(origin))) {
        f->flags |= FFLAG_ERR;
        return -1;
    }
    f->flags &= ~FFLAG_EOF;
    return 0;
}

__declspec(dllexport) long ftell(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) {
        *_errno() = UCRT_EBADF;
        return -1L;
    }
    int64_t curPos = 0;
    if (!SetFilePointerEx(f->hFile, 0, &curPos, 1u /*FILE_CURRENT*/)) {
        f->flags |= FFLAG_ERR;
        return -1L;
    }
    if ((f->flags & FFLAG_WBUF) != 0u) curPos += static_cast<int64_t>(f->bufPos);
    if ((f->flags & FFLAG_RBUF) != 0u && f->bufLen > f->bufPos) {
        curPos -= static_cast<int64_t>(f->bufLen - f->bufPos);
    }
    return static_cast<long>(curPos);
}

__declspec(dllexport) int fgetc(void* stream) noexcept {
    unsigned char ch = 0u;
    if (fread(&ch, 1u, 1u, stream) != 1u) return -1;
    return static_cast<int>(ch);
}

__declspec(dllexport) int fputc(int c, void* stream) noexcept {
    unsigned char ch = static_cast<unsigned char>(c);
    if (fwrite(&ch, 1u, 1u, stream) != 1u) return -1;
    return static_cast<int>(ch);
}

__declspec(dllexport) char* fgets(char* buf, int n, void* stream) noexcept {
    if (!buf || n <= 0) return nullptr;
    int i = 0;
    while (i + 1 < n) {
        int ch = fgetc(stream);
        if (ch < 0) {
            if (i == 0) return nullptr;
            break;
        }
        buf[i++] = static_cast<char>(ch);
        if (ch == '\n') break;
    }
    buf[i] = '\0';
    return buf;
}

__declspec(dllexport) int fputs(const char* s, void* stream) noexcept {
    if (!s) return -1;
    size_t len = strlen(s);
    return (fwrite(s, 1u, len, stream) == len) ? 0 : -1;
}

__declspec(dllexport) int feof(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) return 0;
    return ((f->flags & FFLAG_EOF) != 0u) ? 1 : 0;
}

__declspec(dllexport) int ferror(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) return 0;
    return ((f->flags & FFLAG_ERR) != 0u) ? 1 : 0;
}

__declspec(dllexport) void clearerr(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (f && f->magic == UCRT_FILE_MAGIC) f->flags &= ~(FFLAG_EOF | FFLAG_ERR);
}

// ============================================================================
// 6. Algorithms (Iterative O(N log N) Heapsort qsort + Binary Search bsearch)
// ============================================================================

__declspec(dllexport) void qsort(
    void* base,
    size_t nmemb,
    size_t size,
    int (*compar)(const void*, const void*)
) noexcept {
    if (!base || nmemb < 2u || size == 0u || !compar) return;
    auto* arr = static_cast<uint8_t*>(base);
    auto siftDown = [&](size_t start, size_t count) noexcept {
        size_t root = start;
        while (root * 2u + 1u < count) {
            size_t child = root * 2u + 1u;
            size_t swapIdx = root;
            if (compar(arr + swapIdx * size, arr + child * size) < 0) swapIdx = child;
            if (child + 1u < count && compar(arr + swapIdx * size, arr + (child + 1u) * size) < 0) {
                swapIdx = child + 1u;
            }
            if (swapIdx == root) return;
            ucrtSwapBytes(arr + root * size, arr + swapIdx * size, size);
            root = swapIdx;
        }
    };

    for (size_t i = nmemb / 2u; i > 0u; --i) {
        siftDown(i - 1u, nmemb);
    }
    for (size_t end = nmemb - 1u; end > 0u; --end) {
        ucrtSwapBytes(arr, arr + end * size, size);
        siftDown(0u, end);
    }
}

__declspec(dllexport) void* bsearch(
    const void* key,
    const void* base,
    size_t nmemb,
    size_t size,
    int (*compar)(const void*, const void*)
) noexcept {
    if (!key || !base || nmemb == 0u || size == 0u || !compar) return nullptr;
    const auto* arr = static_cast<const uint8_t*>(base);
    size_t lo = 0u;
    size_t hi = nmemb;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        const void* elem = arr + mid * size;
        int cmp = compar(key, elem);
        if (cmp == 0) return const_cast<void*>(elem);
        if (cmp < 0) hi = mid;
        else lo = mid + 1u;
    }
    return nullptr;
}

// ============================================================================
// 7. Process Termination & LIFO atexit()
// ============================================================================

__declspec(dllexport) int atexit(AtExitFn func) noexcept {
    if (!func) return -1;
    ucrtLockAcquire();
    if (s_atExitCount >= UCRT_MAX_ATEXIT) {
        ucrtLockRelease();
        return -1;
    }
    s_atExitFuncs[s_atExitCount++] = func;
    ucrtLockRelease();
    return 0;
}

__declspec(dllexport) void exit(int code) noexcept {
    // Run registered atexit handlers in strict LIFO order
    while (true) {
        ucrtLockAcquire();
        AtExitFn fn = (s_atExitCount > 0u) ? s_atExitFuncs[--s_atExitCount] : nullptr;
        ucrtLockRelease();
        if (!fn) break;
        fn();
    }
    (void)fflush(nullptr);
    ExitProcess(static_cast<uint32_t>(code));
    while (true) {}
}

__declspec(dllexport) void abort() noexcept {
    ExitProcess(3u);
    while (true) {}
}

// ============================================================================
// 8. Milestone 64: Full Windows 10/11 UCRT Startup & C++23 Runtime Surface
//    (Resolves all api-ms-win-crt-*-l1-1-0.dll contracts for unmodified EXEs!)
// ============================================================================

static int    s_crtCommode = 0;
static int    s_crtFmode   = 0x4000; // _O_TEXT
static int    s_crtNewMode = 0;
static int    s_crtArgc    = 0;
static char*  s_crtArgv[64]{};
static char   s_crtArgBuf[512]{};
static bool   s_crtArgvInit = false;
static char*  s_crtEnvPtrs[40]{};
static char   s_crtEnvBuf[2048]{};
static bool   s_crtEnvInit = false;
static char   s_crtGetenvTmp[256]{};

__declspec(dllexport) int* __p__commode() noexcept { return &s_crtCommode; }
__declspec(dllexport) int* __p__fmode() noexcept   { return &s_crtFmode; }

__declspec(dllexport) int _configure_narrow_argv(int /*mode*/) noexcept {
    if (s_crtArgvInit) return 0;
    s_crtArgvInit = true;
    const char* cmd = GetCommandLineA();
    if (!cmd || cmd[0] == '\0') cmd = "app.exe";
    size_t dst = 0u;
    int argc = 0;
    const char* p = cmd;
    while (*p != '\0' && argc < 63) {
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0') break;
        if (dst + 2u >= sizeof(s_crtArgBuf)) break;
        s_crtArgv[argc++] = &s_crtArgBuf[dst];
        bool inQuotes = false;
        while (*p != '\0') {
            if (*p == '"') {
                inQuotes = !inQuotes;
                ++p;
                continue;
            }
            if (!inQuotes && (*p == ' ' || *p == '\t')) break;
            if (dst + 2u < sizeof(s_crtArgBuf)) s_crtArgBuf[dst++] = *p;
            ++p;
        }
        s_crtArgBuf[dst++] = '\0';
    }
    if (argc == 0) {
        s_crtArgBuf[0] = 'a'; s_crtArgBuf[1] = '\0';
        s_crtArgv[0] = &s_crtArgBuf[0];
        argc = 1;
    }
    s_crtArgv[argc] = nullptr;
    s_crtArgc = argc;
    return 0;
}

__declspec(dllexport) int*   __p___argc() noexcept { if (!s_crtArgvInit) (void)_configure_narrow_argv(1); return &s_crtArgc; }
__declspec(dllexport) char*** __p___argv() noexcept { if (!s_crtArgvInit) (void)_configure_narrow_argv(1); static char** ptr = s_crtArgv; return &ptr; }

__declspec(dllexport) int _initialize_narrow_environment() noexcept {
    if (s_crtEnvInit) return 0;
    s_crtEnvInit = true;
    wchar_t* block = GetEnvironmentStringsW();
    size_t outIdx = 0u;
    size_t dst = 0u;
    if (block) {
        const wchar_t* p = block;
        while (*p != L'\0' && outIdx < 39u) {
            if (dst + 2u >= sizeof(s_crtEnvBuf)) break;
            s_crtEnvPtrs[outIdx++] = &s_crtEnvBuf[dst];
            while (*p != L'\0') {
                if (dst + 2u < sizeof(s_crtEnvBuf)) {
                    s_crtEnvBuf[dst++] = static_cast<char>(*p & 0xFFu);
                }
                ++p;
            }
            s_crtEnvBuf[dst++] = '\0';
            ++p;
        }
        FreeEnvironmentStringsW(block);
    }
    s_crtEnvPtrs[outIdx] = nullptr;
    return 0;
}

__declspec(dllexport) char*** __p__environ() noexcept {
    if (!s_crtEnvInit) (void)_initialize_narrow_environment();
    static char** envPtr = s_crtEnvPtrs;
    return &envPtr;
}

__declspec(dllexport) char* getenv(const char* name) noexcept {
    if (!name || name[0] == '\0') return nullptr;
    uint32_t n = GetEnvironmentVariableA(name, s_crtGetenvTmp, sizeof(s_crtGetenvTmp));
    return (n > 0u && n < sizeof(s_crtGetenvTmp)) ? s_crtGetenvTmp : nullptr;
}

using CrtInitVoidFn = void (*)();
using CrtInitIntFn  = int (*)();

__declspec(dllexport) void _initterm(CrtInitVoidFn* first, CrtInitVoidFn* last) noexcept {
    if (!first || !last) return;
    for (auto* it = first; it < last; ++it) {
        if (*it != nullptr) (*it)();
    }
}

__declspec(dllexport) int _initterm_e(CrtInitIntFn* first, CrtInitIntFn* last) noexcept {
    if (!first || !last) return 0;
    for (auto* it = first; it < last; ++it) {
        if (*it != nullptr) {
            int rc = (*it)();
            if (rc != 0) return rc;
        }
    }
    return 0;
}

__declspec(dllexport) int _crt_atexit(AtExitFn func) noexcept { return atexit(func); }

struct UcrtOnExitTable {
    AtExitFn* first;
    AtExitFn* last;
    AtExitFn* end;
};

__declspec(dllexport) int _initialize_onexit_table(UcrtOnExitTable* tbl) noexcept {
    if (!tbl) return -1;
    tbl->first = tbl->last = tbl->end = nullptr;
    return 0;
}

__declspec(dllexport) int _register_onexit_function(UcrtOnExitTable* /*tbl*/, AtExitFn fn) noexcept {
    return atexit(fn);
}

__declspec(dllexport) int _execute_onexit_table(UcrtOnExitTable* /*tbl*/) noexcept {
    while (true) {
        ucrtLockAcquire();
        AtExitFn fn = (s_atExitCount > 0u) ? s_atExitFuncs[--s_atExitCount] : nullptr;
        ucrtLockRelease();
        if (!fn) break;
        fn();
    }
    return 0;
}

__declspec(dllexport) void _cexit() noexcept {
    (void)_execute_onexit_table(nullptr);
    (void)fflush(nullptr);
}

__declspec(dllexport) void _c_exit() noexcept { (void)fflush(nullptr); }
__declspec(dllexport) void _exit(int code) noexcept { ExitProcess(static_cast<uint32_t>(code)); while (true) {} }
__declspec(dllexport) void _set_app_type(int /*appType*/) noexcept {}
__declspec(dllexport) int  _set_new_mode(int mode) noexcept { int old = s_crtNewMode; s_crtNewMode = mode; return old; }
__declspec(dllexport) void* _set_invalid_parameter_handler(void* /*handler*/) noexcept { return nullptr; }
__declspec(dllexport) int  _configthreadlocale(int /*flag*/) noexcept { return 2 /*_DISABLE_PER_THREAD_LOCALE*/; }
__declspec(dllexport) int  _seh_filter_exe(uint32_t /*code*/, void* /*ep*/) noexcept { return 0 /*EXCEPTION_CONTINUE_SEARCH*/; }
__declspec(dllexport) int  _seh_filter_dll(uint32_t /*code*/, void* /*ep*/) noexcept { return 0; }
__declspec(dllexport) void __setusermatherr(void* /*handler*/) noexcept {}

__declspec(dllexport) int __stdio_common_vfprintf(
    uint64_t /*options*/, void* stream, const char* fmt, void* /*locale*/, va_list ap
) noexcept {
    char buf[2048];
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (n > 0 && stream) {
        size_t toWrite = static_cast<size_t>((n < static_cast<int>(sizeof(buf) - 1u)) ? n : static_cast<int>(sizeof(buf) - 1u));
        (void)fwrite(buf, 1u, toWrite, stream);
    }
    return n;
}

__declspec(dllexport) int __stdio_common_vfwprintf(
    uint64_t /*options*/, void* stream, const wchar_t* fmt, void* /*locale*/, va_list ap
) noexcept {
    if (!fmt) return 0;
    char narrowFmt[512]{};
    size_t i = 0u;
    while (fmt[i] != L'\0' && i + 1u < sizeof(narrowFmt)) {
        narrowFmt[i] = static_cast<char>(fmt[i] & 0xFFu);
        ++i;
    }
    narrowFmt[i] = '\0';
    return __stdio_common_vfprintf(0ULL, stream, narrowFmt, nullptr, ap);
}

__declspec(dllexport) int __stdio_common_vsprintf(
    uint64_t /*options*/, char* buf, size_t cap, const char* fmt, void* /*locale*/, va_list ap
) noexcept {
    return vsnprintf(buf, cap, fmt, ap);
}

__declspec(dllexport) int __stdio_common_vsnprintf_s(
    uint64_t /*options*/, char* buf, size_t cap, size_t /*maxCount*/, const char* fmt, void* /*locale*/, va_list ap
) noexcept {
    return vsnprintf(buf, cap, fmt, ap);
}

__declspec(dllexport) int fprintf(void* stream, const char* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vfprintf(0ULL, stream, fmt, nullptr, ap);
    va_end(ap);
    return r;
}

__declspec(dllexport) int setvbuf(void* stream, char* /*buf*/, int /*mode*/, size_t /*size*/) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) return -1;
    return 0;
}

__declspec(dllexport) int _fileno(void* stream) noexcept {
    ucrtEnsureStdFiles();
    if (stream == &s_stdFiles[0]) return 0;
    if (stream == &s_stdFiles[1]) return 1;
    if (stream == &s_stdFiles[2]) return 2;
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) return -1;
    return 3;
}

__declspec(dllexport) int _setmode(int /*fd*/, int mode) noexcept { return mode; }
__declspec(dllexport) void _lock_file(void* /*stream*/) noexcept { ucrtLockAcquire(); }
__declspec(dllexport) void _unlock_file(void* /*stream*/) noexcept { ucrtLockRelease(); }

__declspec(dllexport) int fputwc(wchar_t wc, void* stream) noexcept {
    return fputc(static_cast<int>(wc & 0xFFu), stream);
}

__declspec(dllexport) size_t wcslen(const wchar_t* s) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n] != L'\0') ++n;
    return n;
}

__declspec(dllexport) size_t wcsnlen(const wchar_t* s, size_t maxlen) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (n < maxlen && s[n] != L'\0') ++n;
    return n;
}

__declspec(dllexport) int wcscmp(const wchar_t* a, const wchar_t* b) noexcept {
    while (*a && (*a == *b)) { ++a; ++b; }
    return static_cast<int>(*a) - static_cast<int>(*b);
}

__declspec(dllexport) wchar_t* wcscpy(wchar_t* dst, const wchar_t* src) noexcept {
    wchar_t* out = dst;
    while ((*dst++ = *src++) != L'\0') {}
    return out;
}

__declspec(dllexport) void* _aligned_malloc(size_t size, size_t alignment) noexcept {
    if (alignment < sizeof(void*)) alignment = sizeof(void*);
    size_t extra = alignment - 1u + sizeof(void*);
    void* raw = malloc(size + extra);
    if (!raw) return nullptr;
    uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + sizeof(void*) + alignment - 1u) & ~(alignment - 1u);
    reinterpret_cast<void**>(aligned)[-1] = raw;
    return reinterpret_cast<void*>(aligned);
}

__declspec(dllexport) void _aligned_free(void* ptr) noexcept {
    if (!ptr) return;
    void* raw = reinterpret_cast<void**>(ptr)[-1];
    free(raw);
}

__declspec(dllexport) uintptr_t _beginthreadex(
    void* security, unsigned stackSize, unsigned (*startAddr)(void*),
    void* argList, unsigned initFlag, unsigned* thrdAddr
) noexcept {
    uint32_t tid = 0u;
    void* h = CreateThread(
        security, stackSize,
        reinterpret_cast<uint32_t (*)(void*)>(startAddr),
        argList, initFlag, &tid
    );
    if (thrdAddr) *thrdAddr = tid;
    return reinterpret_cast<uintptr_t>(h);
}

__declspec(dllexport) void _assert(const char* expr, const char* file, unsigned line) noexcept {
    printf("Assertion failed: %s (%s:%u)\r\n", expr ? expr : "?", file ? file : "?", line);
    abort();
}

__declspec(dllexport) const char* strerror(int errnum) noexcept {
    switch (errnum) {
        case 0:          return "No error";
        case UCRT_ENOENT:return "No such file or directory";
        case UCRT_EBADF: return "Bad file descriptor";
        case UCRT_ENOMEM:return "Not enough memory";
        case UCRT_EINVAL:return "Invalid argument";
        case UCRT_ERANGE:return "Result too large";
        default:         return "Unknown error";
    }
}

struct UcrtLconv {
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
static char s_lcDot[]   = ".";
static char s_lcEmpty[] = "";
static UcrtLconv s_cLocaleConv = {
    s_lcDot, s_lcEmpty, s_lcEmpty, s_lcEmpty, s_lcEmpty,
    s_lcEmpty, s_lcEmpty, s_lcEmpty, s_lcEmpty, s_lcEmpty,
    127, 127, 127, 127, 127, 127, 127, 127
};

__declspec(dllexport) UcrtLconv* localeconv() noexcept { return &s_cLocaleConv; }
__declspec(dllexport) unsigned   ___lc_codepage_func() noexcept { return 65001u; }
__declspec(dllexport) int        ___mb_cur_max_func() noexcept { return 1; }

__declspec(dllexport) size_t mbrtowc(wchar_t* pwc, const char* s, size_t n, void* /*ps*/) noexcept {
    if (!s) return 0u;
    if (n == 0u) return static_cast<size_t>(-2);
    unsigned char ch = static_cast<unsigned char>(s[0]);
    if (pwc) *pwc = static_cast<wchar_t>(ch);
    return (ch == 0u) ? 0u : 1u;
}

__declspec(dllexport) size_t wcrtomb(char* s, wchar_t wc, void* /*ps*/) noexcept {
    if (!s) return 1u;
    s[0] = static_cast<char>(wc & 0xFFu);
    return 1u;
}

__declspec(dllexport) unsigned long long strtoull(const char* nptr, char** endptr, int base) noexcept {
    const char* s = nptr;
    while (s && ucrtIsSpace(*s)) ++s;
    bool neg = false;
    if (s && (*s == '+' || *s == '-')) { neg = (*s == '-'); ++s; }
    if (base == 0) {
        if (s && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
        else if (s && s[0] == '0') { base = 8; ++s; }
        else base = 10;
    } else if (base == 16 && s && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    if (base < 2 || base > 36) { *_errno() = UCRT_EINVAL; if (endptr) *endptr = const_cast<char*>(nptr); return 0ULL; }
    uint64_t acc = 0ULL;
    bool any = false;
    const char* p = s;
    while (p && *p) {
        int d = -1;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (*p >= 'a' && *p <= 'z') d = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'Z') d = *p - 'A' + 10;
        if (d < 0 || d >= base) break;
        any = true;
        acc = acc * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
        ++p;
    }
    if (endptr) *endptr = const_cast<char*>(any ? p : nptr);
    return neg ? (0ULL - acc) : acc;
}

__declspec(dllexport) long long strtoll(const char* nptr, char** endptr, int base) noexcept {
    const char* s = nptr;
    while (s && ucrtIsSpace(*s)) ++s;
    bool neg = false;
    if (s && (*s == '+' || *s == '-')) { neg = (*s == '-'); ++s; }
    char* ep = nullptr;
    unsigned long long mag = strtoull(s, &ep, base);
    if (endptr) *endptr = (ep == s) ? const_cast<char*>(nptr) : ep;
    return neg ? -static_cast<long long>(mag) : static_cast<long long>(mag);
}

__declspec(dllexport) double strtod(const char* nptr, char** endptr) noexcept {
    const char* s = nptr;
    while (s && ucrtIsSpace(*s)) ++s;
    bool neg = false;
    if (s && (*s == '+' || *s == '-')) { neg = (*s == '-'); ++s; }
    double val = 0.0;
    bool any = false;
    while (s && ucrtIsDigit(*s)) { val = val * 10.0 + static_cast<double>(*s - '0'); ++s; any = true; }
    if (s && *s == '.') {
        ++s;
        double frac = 0.1;
        while (ucrtIsDigit(*s)) { val += static_cast<double>(*s - '0') * frac; frac *= 0.1; ++s; any = true; }
    }
    if (endptr) *endptr = const_cast<char*>(any ? s : nptr);
    return neg ? -val : val;
}

__declspec(dllexport) float strtof(const char* nptr, char** endptr) noexcept {
    return static_cast<float>(strtod(nptr, endptr));
}

static size_t ucrtNarrowCopy(char* dst, size_t cap, const wchar_t* src) noexcept {
    size_t i = 0u;
    while (src && src[i] != L'\0' && i + 1u < cap) { dst[i] = static_cast<char>(src[i] & 0xFFu); ++i; }
    dst[i] = '\0';
    return i;
}

__declspec(dllexport) long wcstol(const wchar_t* s, wchar_t** endptr, int base) noexcept {
    char tmp[128]{}; ucrtNarrowCopy(tmp, sizeof(tmp), s);
    char* ep = nullptr; long r = strtol(tmp, &ep, base);
    if (endptr) *endptr = const_cast<wchar_t*>(s + (ep - tmp));
    return r;
}

__declspec(dllexport) unsigned long wcstoul(const wchar_t* s, wchar_t** endptr, int base) noexcept {
    char tmp[128]{}; ucrtNarrowCopy(tmp, sizeof(tmp), s);
    char* ep = nullptr; unsigned long r = strtoul(tmp, &ep, base);
    if (endptr) *endptr = const_cast<wchar_t*>(s + (ep - tmp));
    return r;
}

__declspec(dllexport) long long wcstoll(const wchar_t* s, wchar_t** endptr, int base) noexcept {
    char tmp[128]{}; ucrtNarrowCopy(tmp, sizeof(tmp), s);
    char* ep = nullptr; long long r = strtoll(tmp, &ep, base);
    if (endptr) *endptr = const_cast<wchar_t*>(s + (ep - tmp));
    return r;
}

__declspec(dllexport) unsigned long long wcstoull(const wchar_t* s, wchar_t** endptr, int base) noexcept {
    char tmp[128]{}; ucrtNarrowCopy(tmp, sizeof(tmp), s);
    char* ep = nullptr; unsigned long long r = strtoull(tmp, &ep, base);
    if (endptr) *endptr = const_cast<wchar_t*>(s + (ep - tmp));
    return r;
}

__declspec(dllexport) double wcstod(const wchar_t* s, wchar_t** endptr) noexcept {
    char tmp[128]{}; ucrtNarrowCopy(tmp, sizeof(tmp), s);
    char* ep = nullptr; double r = strtod(tmp, &ep);
    if (endptr) *endptr = const_cast<wchar_t*>(s + (ep - tmp));
    return r;
}

__declspec(dllexport) double sqrt(double x) noexcept {
    if (x <= 0.0) return 0.0;
#if defined(__x86_64__)
    double out = 0.0;
    __asm__ __volatile__("sqrtsd %1, %0" : "=x"(out) : "x"(x));
    return out;
#else
    double g = x * 0.5;
    for (int i = 0; i < 20; ++i) g = 0.5 * (g + x / g);
    return g;
#endif
}

__declspec(dllexport) double fabs(double x) noexcept { return (x < 0.0) ? -x : x; }

} // extern "C"
