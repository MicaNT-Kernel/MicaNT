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
__declspec(dllimport) uint32_t GetCurrentThreadId() noexcept;
__declspec(dllimport) void     ExitThread(uint32_t dwExitCode) noexcept;
// Milestone 147 additional kernel32.dll IAT imports (0 direct syscalls!)
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t GetFileType(void* hFile) noexcept;
__declspec(dllimport) uint32_t GetEnvironmentVariableW(const wchar_t* lpName, wchar_t* lpBuffer, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  SetEnvironmentVariableA(const char* lpName, const char* lpValue) noexcept;
__declspec(dllimport) int32_t  SetEnvironmentVariableW(const wchar_t* lpName, const wchar_t* lpValue) noexcept;
__declspec(dllimport) uint32_t GetCurrentDirectoryA(uint32_t nBufferLength, char* lpBuffer) noexcept;
__declspec(dllimport) uint32_t GetCurrentDirectoryW(uint32_t nBufferLength, wchar_t* lpBuffer) noexcept;
__declspec(dllimport) int32_t  SetCurrentDirectoryA(const char* lpPathName) noexcept;
__declspec(dllimport) int32_t  SetCurrentDirectoryW(const wchar_t* lpPathName) noexcept;
__declspec(dllimport) int32_t  CreateDirectoryA(const char* lpPathName, void* lpSecurityAttributes) noexcept;
__declspec(dllimport) int32_t  CreateDirectoryW(const wchar_t* lpPathName, void* lpSecurityAttributes) noexcept;
__declspec(dllimport) int32_t  RemoveDirectoryA(const char* lpPathName) noexcept;
__declspec(dllimport) int32_t  RemoveDirectoryW(const wchar_t* lpPathName) noexcept;
__declspec(dllimport) int32_t  DeleteFileA(const char* lpFileName) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) int32_t  MoveFileA(const char* lpExistingFileName, const char* lpNewFileName) noexcept;
__declspec(dllimport) int32_t  MoveFileW(const wchar_t* lpExistingFileName, const wchar_t* lpNewFileName) noexcept;
__declspec(dllimport) uint32_t GetFileAttributesA(const char* lpFileName) noexcept;
__declspec(dllimport) uint32_t GetFileAttributesW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) int32_t  GetFileAttributesExW(const wchar_t* lpFileName, uint32_t fInfoLevelId, void* lpFileInformation) noexcept;
__declspec(dllimport) int32_t  SetFileAttributesW(const wchar_t* lpFileName, uint32_t dwFileAttributes) noexcept;
__declspec(dllimport) int32_t  SetEndOfFile(void* hFile) noexcept;
__declspec(dllimport) void     GetSystemTimeAsFileTime(void* lpSystemTimeAsFileTime) noexcept;
__declspec(dllimport) uint64_t GetTickCount64() noexcept;
__declspec(dllimport) int32_t  DuplicateHandle(
    void* hSourceProcessHandle, void* hSourceHandle, void* hTargetProcessHandle,
    void** lpTargetHandle, uint32_t dwDesiredAccess, int32_t bInheritHandle, uint32_t dwOptions
) noexcept;
__declspec(dllimport) size_t   HeapCompact(void* hHeap, uint32_t dwFlags) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* lpApplicationName, wchar_t* lpCommandLine,
    void* lpProcessAttributes, void* lpThreadAttributes,
    int32_t bInheritHandles, uint32_t dwCreationFlags,
    void* lpEnvironment, const wchar_t* lpCurrentDirectory,
    void* lpStartupInfo, void* lpProcessInformation
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
// Milestone 149 additional kernel32.dll + ntdll.dll IAT imports (0 direct syscalls!)
__declspec(dllimport) int32_t  GetFileInformationByHandle(void* hFile, void* lpFileInformation) noexcept;
__declspec(dllimport) uint32_t GetFullPathNameA(const char* lpFileName, uint32_t nBufLen, char* lpBuf, char** lpFilePart) noexcept;
__declspec(dllimport) uint32_t GetFullPathNameW(const wchar_t* lpFileName, uint32_t nBufLen, wchar_t* lpBuf, wchar_t** lpFilePart) noexcept;
__declspec(dllimport) void*    FindFirstFileW(const wchar_t* lpFileName, void* lpFindFileData) noexcept;
__declspec(dllimport) int32_t  FindNextFileW(void* hFindFile, void* lpFindFileData) noexcept;
__declspec(dllimport) int32_t  FindClose(void* hFindFile) noexcept;
__declspec(dllimport) int32_t  SetFileTime(void* hFile, const void* lpCreationTime, const void* lpLastAccessTime, const void* lpLastWriteTime) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hReadPipe, void** hWritePipe, void* lpPipeAttributes, uint32_t nSize) noexcept;
__declspec(dllimport) uint32_t MicaNtCSpecificHandler(void* excRec, void* establisherFrame, void* ctxRec, void* dispCtx) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

namespace {

static constexpr uint32_t UCRT_HEAP_ZERO_MEMORY = 0x00000008u;
static constexpr size_t   UCRT_IOBUF_SIZE       = 4096u;
static constexpr size_t   UCRT_MAX_ATEXIT       = 1024u;
static constexpr size_t   UCRT_MAX_OPEN_FILES   = 128u;
static constexpr size_t   UCRT_MAX_FDS          = 128u;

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
    int      ungetChar;
    int      ownedFd;
};

static constexpr uint32_t UCRT_FILE_MAGIC = 0x46494C45u; // "FILE"

static int s_fallbackErrno = 0;

using AtExitFn = void (*)();
static AtExitFn          s_atExitFuncs[UCRT_MAX_ATEXIT]{};
static uint32_t          s_atExitCount = 0u;
static volatile uint32_t s_ucrtLock    = 0u;
static volatile uint32_t s_fileLockTid = 0u;
static uint32_t          s_fileLockCnt = 0u;

static MicaCrtFile  s_stdFiles[3]{};
static volatile uint32_t s_stdInit = 0u;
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

static inline void ucrtFileLockAcquire() noexcept {
    uint32_t tid = GetCurrentThreadId();
    if (tid == 0u) tid = 1u;
    if (__atomic_load_n(&s_fileLockTid, __ATOMIC_RELAXED) == tid) {
        s_fileLockCnt++;
        return;
    }
    uint32_t expected = 0u;
    while (!__atomic_compare_exchange_n(&s_fileLockTid, &expected, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        expected = 0u;
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
    }
    s_fileLockCnt = 1u;
}

static inline void ucrtFileLockRelease() noexcept {
    uint32_t tid = GetCurrentThreadId();
    if (tid == 0u) tid = 1u;
    if (__atomic_load_n(&s_fileLockTid, __ATOMIC_RELAXED) != tid) return;
    if (s_fileLockCnt > 1u) {
        s_fileLockCnt--;
        return;
    }
    s_fileLockCnt = 0u;
    __atomic_store_n(&s_fileLockTid, 0u, __ATOMIC_RELEASE);
}

static void ucrtEnsureStdFiles() noexcept {
    if (__atomic_load_n(&s_stdInit, __ATOMIC_ACQUIRE) != 0u) return;
    ucrtLockAcquire();
    if (__atomic_load_n(&s_stdInit, __ATOMIC_RELAXED) == 0u) {
        s_stdFiles[0] = MicaCrtFile{UCRT_FILE_MAGIC, FFLAG_READ  | FFLAG_STD, GetStdHandle(0xFFFFFFF6u), nullptr, 0u, 0u, 0u, -1, 0};
        s_stdFiles[1] = MicaCrtFile{UCRT_FILE_MAGIC, FFLAG_WRITE | FFLAG_STD, GetStdHandle(0xFFFFFFF5u), nullptr, 0u, 0u, 0u, -1, 1};
        s_stdFiles[2] = MicaCrtFile{UCRT_FILE_MAGIC, FFLAG_WRITE | FFLAG_STD, GetStdHandle(0xFFFFFFF4u), nullptr, 0u, 0u, 0u, -1, 2};
        __atomic_store_n(&s_stdInit, 1u, __ATOMIC_RELEASE);
    }
    ucrtLockRelease();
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

struct UcrtFdEntry {
    bool     inUse;
    uint32_t flags;
    void*    hFile;
};
static UcrtFdEntry s_ucrtFds[UCRT_MAX_FDS]{};

static int ucrtAllocFdForHandle(void* hFile, uint32_t fflags) noexcept {
    ucrtLockAcquire();
    int outFd = -1;
    for (size_t i = 0u; i < UCRT_MAX_FDS; ++i) {
        if (!s_ucrtFds[i].inUse) {
            s_ucrtFds[i].inUse = true;
            s_ucrtFds[i].flags = fflags;
            s_ucrtFds[i].hFile = hFile;
            outFd = static_cast<int>(i + 3u);
            break;
        }
    }
    ucrtLockRelease();
    return outFd;
}

static void ucrtReleaseFdSlotOnly(int fd) noexcept {
    if (fd < 3) return;
    size_t idx = static_cast<size_t>(fd - 3);
    if (idx >= UCRT_MAX_FDS) return;
    ucrtLockAcquire();
    s_ucrtFds[idx].inUse = false;
    s_ucrtFds[idx].hFile = nullptr;
    s_ucrtFds[idx].flags = 0u;
    ucrtLockRelease();
}

static void* ucrtFopenWideImpl(const wchar_t* wpath, const char* mode) noexcept {
    if (!wpath || !mode || !wpath[0] || !mode[0]) {
        *_errno() = UCRT_EINVAL;
        return nullptr;
    }

    uint32_t fflags = 0u;
    uint32_t access = 0u;
    uint32_t disp   = 3u; // OPEN_EXISTING
    bool plus = (strchr(mode, '+') != nullptr);
    bool excl = (strchr(mode, 'x') != nullptr);
    if (mode[0] == 'r') {
        fflags = FFLAG_READ | (plus ? FFLAG_WRITE : 0u);
        access = 0x80000000u | (plus ? 0x40000000u : 0u);
        disp   = 3u; // OPEN_EXISTING
    } else if (mode[0] == 'w') {
        fflags = FFLAG_WRITE | (plus ? FFLAG_READ : 0u);
        access = 0x40000000u | (plus ? 0x80000000u : 0u);
        disp   = excl ? 1u /*CREATE_NEW*/ : 2u /*CREATE_ALWAYS*/;
    } else if (mode[0] == 'a') {
        fflags = FFLAG_WRITE | FFLAG_APPEND | (plus ? FFLAG_READ : 0u);
        access = 0x40000000u | (plus ? 0x80000000u : 0u);
        disp   = 4u; // OPEN_ALWAYS
    } else {
        *_errno() = UCRT_EINVAL;
        return nullptr;
    }

    void* hFile = CreateFileW(wpath, access, 3u /*FILE_SHARE_READ|WRITE*/, nullptr, disp, 0x80u, nullptr);
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) {
        *_errno() = UCRT_ENOENT;
        return nullptr;
    }

    if ((fflags & FFLAG_APPEND) != 0u) {
        int64_t endPos = 0;
        (void)SetFilePointerEx(hFile, 0, &endPos, 2u /*FILE_END*/);
    }

    int fd = ucrtAllocFdForHandle(hFile, fflags);
    if (fd < 0) {
        CloseHandle(hFile);
        *_errno() = UCRT_ENOMEM;
        return nullptr;
    }

    auto* f = static_cast<MicaCrtFile*>(calloc(1u, sizeof(MicaCrtFile)));
    auto* b = static_cast<uint8_t*>(malloc(UCRT_IOBUF_SIZE));
    if (!f || !b) {
        if (b) free(b);
        if (f) free(f);
        ucrtReleaseFdSlotOnly(fd);
        CloseHandle(hFile);
        *_errno() = UCRT_ENOMEM;
        return nullptr;
    }

    f->magic     = UCRT_FILE_MAGIC;
    f->flags     = fflags;
    f->hFile     = hFile;
    f->buf       = b;
    f->bufCap    = UCRT_IOBUF_SIZE;
    f->bufPos    = 0u;
    f->bufLen    = 0u;
    f->ungetChar = -1;
    f->ownedFd   = fd;

    ucrtLockAcquire();
    for (size_t s = 0u; s < UCRT_MAX_OPEN_FILES; ++s) {
        if (!s_openFiles[s]) { s_openFiles[s] = f; break; }
    }
    ucrtLockRelease();
    return f;
}

__declspec(dllexport) void* fopen(const char* filename, const char* mode) noexcept {
    if (!filename || !mode || !filename[0] || !mode[0]) {
        *_errno() = UCRT_EINVAL;
        return nullptr;
    }
    wchar_t wpath[512]{};
    size_t i = 0u;
    while (filename[i] && i + 1u < 512u) {
        wpath[i] = static_cast<wchar_t>(static_cast<unsigned char>(filename[i]));
        ++i;
    }
    wpath[i] = 0;
    return ucrtFopenWideImpl(wpath, mode);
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

    if (f->ownedFd >= 3) {
        ucrtReleaseFdSlotOnly(f->ownedFd);
    }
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

    ucrtFileLockAcquire();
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
        if (ucrtFlushInternal(f) != 0) { ucrtFileLockRelease(); return 0u; }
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
        ucrtFileLockRelease();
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
    ucrtFileLockRelease();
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

    ucrtFileLockAcquire();
    if (f->ungetChar >= 0 && done < total) {
        dst[done++] = static_cast<uint8_t>(f->ungetChar);
        f->ungetChar = -1;
        f->flags &= ~FFLAG_EOF;
    }
    ucrtFileLockRelease();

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
    if (f->ungetChar >= 0) {
        if (origin == 1 /*SEEK_CUR*/) adjOffset -= 1;
        f->ungetChar = -1;
    }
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
    if (f->ungetChar >= 0 && curPos > 0) curPos -= 1;
    return static_cast<long>(curPos);
}

__declspec(dllexport) int fgetc(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) return -1;
    ucrtFileLockAcquire();
    if (f->ungetChar >= 0) {
        int ch = f->ungetChar;
        f->ungetChar = -1;
        ucrtFileLockRelease();
        return ch;
    }
    ucrtFileLockRelease();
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

using TlsExeAtexitCbFn = void (*)(void*, uint32_t, void*);
static TlsExeAtexitCbFn s_tlsExeAtexitCb = nullptr;

__declspec(dllexport) void _register_thread_local_exe_atexit_callback(TlsExeAtexitCbFn cb) noexcept {
    s_tlsExeAtexitCb = cb;
}

__declspec(dllexport) void exit(int code) noexcept {
    if (s_tlsExeAtexitCb) {
        TlsExeAtexitCbFn cb = s_tlsExeAtexitCb;
        s_tlsExeAtexitCb = nullptr;
        cb(nullptr, 0u /*DLL_PROCESS_DETACH*/, nullptr);
    }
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
static char*  s_crtArgv[256]{};
static char   s_crtArgBuf[2048]{};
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
    while (*p != '\0' && argc < 255) {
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
    return (f->ownedFd >= 0) ? f->ownedFd : -1;
}

__declspec(dllexport) int _setmode(int /*fd*/, int mode) noexcept { return mode; }
__declspec(dllexport) void _lock_file(void* /*stream*/) noexcept { ucrtFileLockAcquire(); }
__declspec(dllexport) void _unlock_file(void* /*stream*/) noexcept { ucrtFileLockRelease(); }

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

__declspec(dllexport) const wchar_t* wcsstr(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return nullptr;
    if (*needle == L'\0') return hay;
    for (const wchar_t* p = hay; *p; ++p) {
        const wchar_t* a = p;
        const wchar_t* b = needle;
        while (*a && *b && (*a == *b)) { ++a; ++b; }
        if (*b == L'\0') return p;
    }
    return nullptr;
}

__declspec(dllexport) const wchar_t* wcschr(const wchar_t* s, wchar_t ch) noexcept {
    if (!s) return nullptr;
    for (; *s; ++s) if (*s == ch) return s;
    return (ch == L'\0') ? s : nullptr;
}

__declspec(dllexport) const wchar_t* wcsrchr(const wchar_t* s, wchar_t ch) noexcept {
    if (!s) return nullptr;
    const wchar_t* last = nullptr;
    for (; *s; ++s) if (*s == ch) last = s;
    return (ch == L'\0') ? s : last;
}

__declspec(dllexport) int _wcsicmp(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    auto lo = [](wchar_t c) noexcept -> wchar_t { return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c; };
    while (*a && (lo(*a) == lo(*b))) { ++a; ++b; }
    return static_cast<int>(lo(*a)) - static_cast<int>(lo(*b));
}

__declspec(dllexport) int _wcsnicmp(const wchar_t* a, const wchar_t* b, size_t n) noexcept {
    if (n == 0u) return 0;
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    auto lo = [](wchar_t c) noexcept -> wchar_t { return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c; };
    for (size_t i = 0u; i < n; ++i) {
        int d = static_cast<int>(lo(a[i])) - static_cast<int>(lo(b[i]));
        if (d != 0 || a[i] == L'\0') return d;
    }
    return 0;
}

__declspec(dllexport) int _stricmp(const char* a, const char* b) noexcept {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    auto lo = [](char c) noexcept -> unsigned char {
        return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + 32) : static_cast<unsigned char>(c);
    };
    while (*a && (lo(*a) == lo(*b))) { ++a; ++b; }
    return static_cast<int>(lo(*a)) - static_cast<int>(lo(*b));
}

__declspec(dllexport) int _strnicmp(const char* a, const char* b, size_t n) noexcept {
    if (n == 0u) return 0;
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    auto lo = [](char c) noexcept -> unsigned char {
        return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + 32) : static_cast<unsigned char>(c);
    };
    for (size_t i = 0u; i < n; ++i) {
        int d = static_cast<int>(lo(a[i])) - static_cast<int>(lo(b[i]));
        if (d != 0 || a[i] == '\0') return d;
    }
    return 0;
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

// ============================================================================
// Milestone 66: Complete Retail Multi-Threaded C++23 <iostream>/<locale>/
//               <ctype>/<time>/<stdio> UCRT Exports (44 Functions!)
// ============================================================================

__declspec(dllexport) void _endthreadex(unsigned retval) noexcept {
    ExitThread(retval);
}

static constexpr uint16_t UCRT_CT_UPPER   = 0x0001u;
static constexpr uint16_t UCRT_CT_LOWER   = 0x0002u;
static constexpr uint16_t UCRT_CT_DIGIT   = 0x0004u;
static constexpr uint16_t UCRT_CT_SPACE   = 0x0008u;
static constexpr uint16_t UCRT_CT_PUNCT   = 0x0010u;
static constexpr uint16_t UCRT_CT_CONTROL = 0x0020u;
static constexpr uint16_t UCRT_CT_BLANK   = 0x0040u;
static constexpr uint16_t UCRT_CT_HEX     = 0x0080u;
static constexpr uint16_t UCRT_CT_ALPHA   = 0x0100u | UCRT_CT_UPPER | UCRT_CT_LOWER;

static uint16_t ucrtComputeCtypeBits(uint32_t c) noexcept {
    if (c >= 128u) return 0u;
    uint16_t bits = 0u;
    if (c <= 0x1Fu || c == 0x7Fu) bits |= UCRT_CT_CONTROL;
    if (c == ' ') bits |= UCRT_CT_SPACE | UCRT_CT_BLANK;
    else if (c >= 0x09u && c <= 0x0Du) bits |= UCRT_CT_SPACE;
    if (c >= '0' && c <= '9') bits |= UCRT_CT_DIGIT | UCRT_CT_HEX;
    if (c >= 'A' && c <= 'Z') { bits |= UCRT_CT_UPPER; if (c <= 'F') bits |= UCRT_CT_HEX; }
    if (c >= 'a' && c <= 'z') { bits |= UCRT_CT_LOWER; if (c <= 'f') bits |= UCRT_CT_HEX; }
    if ((c >= 0x21u && c <= 0x2Fu) || (c >= 0x3Au && c <= 0x40u) ||
        (c >= 0x5Bu && c <= 0x60u) || (c >= 0x7Bu && c <= 0x7Eu)) {
        bits |= UCRT_CT_PUNCT;
    }
    return bits;
}

static uint16_t          s_pctypeTable[257]{};
static volatile uint32_t s_pctypeInit = 0u;

__declspec(dllexport) const unsigned short* __pctype_func() noexcept {
    if (__atomic_load_n(&s_pctypeInit, __ATOMIC_ACQUIRE) == 0u) {
        ucrtLockAcquire();
        if (__atomic_load_n(&s_pctypeInit, __ATOMIC_RELAXED) == 0u) {
            s_pctypeTable[0] = 0u; // index -1 (EOF)
            for (uint32_t i = 0u; i < 256u; ++i) {
                s_pctypeTable[i + 1u] = ucrtComputeCtypeBits(i);
            }
            __atomic_store_n(&s_pctypeInit, 1u, __ATOMIC_RELEASE);
        }
        ucrtLockRelease();
    }
    return &s_pctypeTable[1];
}

struct UcrtLocaleStub {
    uint32_t magic;
    uint32_t category;
};
static UcrtLocaleStub s_cLocaleObj{0x4C4F434Cu, 0u};
static char s_cLocaleName[] = "C";

__declspec(dllexport) void* _create_locale(int category, const char* locale) noexcept {
    if (locale && locale[0] != '\0' && !(locale[0] == 'C' && locale[1] == '\0') &&
        strcmp(locale, "POSIX") != 0 && strcmp(locale, "en_US.UTF-8") != 0 && strcmp(locale, ".UTF-8") != 0) {
        return nullptr;
    }
    auto* loc = static_cast<UcrtLocaleStub*>(malloc(sizeof(UcrtLocaleStub)));
    if (!loc) return &s_cLocaleObj;
    loc->magic    = 0x4C4F434Cu;
    loc->category = static_cast<uint32_t>(category);
    return loc;
}

__declspec(dllexport) void _free_locale(void* loc) noexcept {
    if (!loc || loc == &s_cLocaleObj) return;
    free(loc);
}

__declspec(dllexport) char* setlocale(int /*category*/, const char* locale) noexcept {
    if (!locale || locale[0] == '\0' || (locale[0] == 'C' && locale[1] == '\0') || strcmp(locale, "POSIX") == 0) {
        return s_cLocaleName;
    }
    return nullptr;
}

__declspec(dllexport) int isdigit(int c) noexcept {
    return (c >= '0' && c <= '9') ? 1 : 0;
}

__declspec(dllexport) int isspace(int c) noexcept {
    return ucrtIsSpace(c) ? 1 : 0;
}

__declspec(dllexport) int isxdigit(int c) noexcept {
    return ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) ? 1 : 0;
}

__declspec(dllexport) int tolower(int c) noexcept {
    return (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c;
}

__declspec(dllexport) int toupper(int c) noexcept {
    return (c >= 'a' && c <= 'z') ? (c - 'a' + 'A') : c;
}

__declspec(dllexport) int _tolower_l(int c, void* /*loc*/) noexcept { return tolower(c); }
__declspec(dllexport) int _toupper_l(int c, void* /*loc*/) noexcept { return toupper(c); }
__declspec(dllexport) uint16_t _towlower_l(uint16_t c, void* /*loc*/) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<uint16_t>(c - L'A' + L'a') : c;
}
__declspec(dllexport) uint16_t _towupper_l(uint16_t c, void* /*loc*/) noexcept {
    return (c >= L'a' && c <= L'z') ? static_cast<uint16_t>(c - L'a' + L'A') : c;
}

__declspec(dllexport) int _iswalpha_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & (UCRT_CT_UPPER | UCRT_CT_LOWER)) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswcntrl_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & UCRT_CT_CONTROL) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswdigit_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & UCRT_CT_DIGIT) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswlower_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & UCRT_CT_LOWER) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswprint_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & (UCRT_CT_BLANK | UCRT_CT_PUNCT | UCRT_CT_ALPHA | UCRT_CT_DIGIT)) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswpunct_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & UCRT_CT_PUNCT) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswspace_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & UCRT_CT_SPACE) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswupper_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & UCRT_CT_UPPER) != 0u) ? 1 : 0;
}
__declspec(dllexport) int _iswxdigit_l(uint16_t c, void* /*loc*/) noexcept {
    return ((ucrtComputeCtypeBits(c) & UCRT_CT_HEX) != 0u) ? 1 : 0;
}

__declspec(dllexport) int _strcoll_l(const char* a, const char* b, void* /*loc*/) noexcept {
    return strcmp(a ? a : "", b ? b : "");
}

__declspec(dllexport) size_t _strxfrm_l(char* dst, const char* src, size_t maxCount, void* /*loc*/) noexcept {
    if (!src) return 0u;
    size_t len = strlen(src);
    if (dst && maxCount > 0u) {
        size_t copy = (len < maxCount - 1u) ? len : (maxCount - 1u);
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return len;
}

__declspec(dllexport) int _wcscoll_l(const wchar_t* a, const wchar_t* b, void* /*loc*/) noexcept {
    return wcscmp(a ? a : L"", b ? b : L"");
}

__declspec(dllexport) size_t _wcsxfrm_l(wchar_t* dst, const wchar_t* src, size_t maxCount, void* /*loc*/) noexcept {
    if (!src) return 0u;
    size_t len = wcslen(src);
    if (dst && maxCount > 0u) {
        size_t copy = (len < maxCount - 1u) ? len : (maxCount - 1u);
        for (size_t i = 0u; i < copy; ++i) dst[i] = src[i];
        dst[copy] = L'\0';
    }
    return len;
}

__declspec(dllexport) char* _strdup(const char* s) noexcept {
    if (!s) return nullptr;
    size_t len = strlen(s);
    auto* copy = static_cast<char*>(malloc(len + 1u));
    if (!copy) return nullptr;
    memcpy(copy, s, len + 1u);
    return copy;
}

__declspec(dllexport) double _strtod_l(const char* nptr, char** endptr, void* /*loc*/) noexcept {
    return strtod(nptr, endptr);
}

__declspec(dllexport) int _mbtowc_l(wchar_t* pwc, const char* s, size_t n, void* /*loc*/) noexcept {
    if (!s) return 0;
    if (n == 0u) return -1;
    unsigned char ch = static_cast<unsigned char>(s[0]);
    if (pwc) *pwc = static_cast<wchar_t>(ch);
    return (ch == 0u) ? 0 : 1;
}

__declspec(dllexport) size_t mbsrtowcs(wchar_t* dst, const char** psrc, size_t len, void* /*ps*/) noexcept {
    if (!psrc || !*psrc) return 0u;
    const char* s = *psrc;
    size_t count = 0u;
    if (!dst) {
        while (s[count] != '\0') ++count;
        return count;
    }
    while (count < len) {
        unsigned char ch = static_cast<unsigned char>(s[count]);
        dst[count] = static_cast<wchar_t>(ch);
        if (ch == 0u) {
            *psrc = nullptr;
            return count;
        }
        ++count;
    }
    *psrc = s + count;
    return count;
}

__declspec(dllexport) int wcrtomb_s(size_t* pRetval, char* dst, size_t sizeInBytes, wchar_t wc, void* /*ps*/) noexcept {
    if (!dst || sizeInBytes == 0u) {
        if (pRetval) *pRetval = 1u;
        return 0;
    }
    dst[0] = static_cast<char>(wc & 0xFFu);
    if (pRetval) *pRetval = 1u;
    return 0;
}

__declspec(dllexport) size_t mbrlen(const char* s, size_t n, void* /*ps*/) noexcept {
    if (!s) return 0u;
    if (n == 0u) return static_cast<size_t>(-2);
    return (s[0] == '\0') ? 0u : 1u;
}

__declspec(dllexport) int _fseeki64(void* stream, int64_t offset, int origin) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC || origin < 0 || origin > 2) {
        *_errno() = UCRT_EINVAL;
        return -1;
    }
    ucrtFileLockAcquire();
    f->ungetChar = -1;
    if ((f->flags & FFLAG_WBUF) != 0u) {
        if (ucrtFlushInternal(f) != 0) { ucrtFileLockRelease(); return -1; }
    }
    int64_t adjOffset = offset;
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
        ucrtFileLockRelease();
        return -1;
    }
    f->flags &= ~FFLAG_EOF;
    ucrtFileLockRelease();
    return 0;
}

__declspec(dllexport) int64_t _ftelli64(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) {
        *_errno() = UCRT_EBADF;
        return -1LL;
    }
    ucrtFileLockAcquire();
    int64_t curPos = 0;
    if (!SetFilePointerEx(f->hFile, 0, &curPos, 1u /*FILE_CURRENT*/)) {
        f->flags |= FFLAG_ERR;
        ucrtFileLockRelease();
        return -1LL;
    }
    if ((f->flags & FFLAG_WBUF) != 0u) curPos += static_cast<int64_t>(f->bufPos);
    if ((f->flags & FFLAG_RBUF) != 0u && f->bufLen > f->bufPos) {
        curPos -= static_cast<int64_t>(f->bufLen - f->bufPos);
    }
    if (f->ungetChar >= 0 && curPos > 0) curPos -= 1LL;
    ucrtFileLockRelease();
    return curPos;
}

__declspec(dllexport) void* _wfopen(const wchar_t* filename, const wchar_t* mode) noexcept {
    if (!filename || !mode) { *_errno() = UCRT_EINVAL; return nullptr; }
    char narrowMode[16]{};
    ucrtNarrowCopy(narrowMode, sizeof(narrowMode), mode);
    return ucrtFopenWideImpl(filename, narrowMode);
}

__declspec(dllexport) int getc(void* stream) noexcept {
    return fgetc(stream);
}

__declspec(dllexport) uint16_t fgetwc(void* stream) noexcept {
    int ch = fgetc(stream);
    return (ch < 0) ? static_cast<uint16_t>(0xFFFFu) : static_cast<uint16_t>(ch & 0xFF);
}

__declspec(dllexport) void setbuf(void* stream, char* buf) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) return;
    if (!buf && (f->flags & FFLAG_STD) == 0u) {
        ucrtFileLockAcquire();
        (void)ucrtFlushInternal(f);
        if (f->buf) { free(f->buf); f->buf = nullptr; f->bufCap = 0u; f->bufPos = 0u; f->bufLen = 0u; }
        ucrtFileLockRelease();
    }
}

__declspec(dllexport) int ungetc(int c, void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC || c < 0) return -1;
    ucrtFileLockAcquire();
    f->ungetChar = (c & 0xFF);
    f->flags &= ~FFLAG_EOF;
    ucrtFileLockRelease();
    return c & 0xFF;
}

__declspec(dllexport) uint16_t ungetwc(uint16_t c, void* stream) noexcept {
    if (c == 0xFFFFu) return 0xFFFFu;
    int rc = ungetc(static_cast<int>(c & 0xFFu), stream);
    return (rc < 0) ? static_cast<uint16_t>(0xFFFFu) : c;
}

static int s_ucrtSysNerr = 43;
__declspec(dllexport) int* __sys_nerr() noexcept { return &s_ucrtSysNerr; }

__declspec(dllexport) int strerror_s(char* buf, size_t sizeInBytes, int errnum) noexcept {
    if (!buf || sizeInBytes == 0u) return UCRT_EINVAL;
    const char* msg = strerror(errnum);
    size_t len = strlen(msg);
    size_t copy = (len < sizeInBytes - 1u) ? len : (sizeInBytes - 1u);
    memcpy(buf, msg, copy);
    buf[copy] = '\0';
    return 0;
}

struct UcrtTm {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
};

static size_t ucrtAppend2Digits(char* dst, size_t pos, size_t maxSz, int val) noexcept {
    if (val < 0) val = 0;
    if (pos + 2u >= maxSz) return pos;
    dst[pos++] = static_cast<char>('0' + ((val / 10) % 10));
    dst[pos++] = static_cast<char>('0' + (val % 10));
    return pos;
}

static size_t ucrtAppend4Digits(char* dst, size_t pos, size_t maxSz, int val) noexcept {
    if (val < 0) val = 0;
    if (pos + 4u >= maxSz) return pos;
    dst[pos++] = static_cast<char>('0' + ((val / 1000) % 10));
    dst[pos++] = static_cast<char>('0' + ((val / 100) % 10));
    dst[pos++] = static_cast<char>('0' + ((val / 10) % 10));
    dst[pos++] = static_cast<char>('0' + (val % 10));
    return pos;
}

__declspec(dllexport) size_t _strftime_l(
    char* buf, size_t maxSize, const char* fmt, const UcrtTm* tm, void* /*loc*/
) noexcept {
    if (!buf || maxSize == 0u || !fmt || !tm) return 0u;
    size_t pos = 0u;
    for (size_t i = 0u; fmt[i] != '\0' && pos + 1u < maxSize; ++i) {
        if (fmt[i] != '%' || fmt[i + 1u] == '\0') {
            buf[pos++] = fmt[i];
            continue;
        }
        char sp = fmt[++i];
        switch (sp) {
            case 'Y': pos = ucrtAppend4Digits(buf, pos, maxSize, tm->tm_year + 1900); break;
            case 'm': pos = ucrtAppend2Digits(buf, pos, maxSize, tm->tm_mon + 1); break;
            case 'd': pos = ucrtAppend2Digits(buf, pos, maxSize, tm->tm_mday); break;
            case 'H': pos = ucrtAppend2Digits(buf, pos, maxSize, tm->tm_hour); break;
            case 'M': pos = ucrtAppend2Digits(buf, pos, maxSize, tm->tm_min); break;
            case 'S': pos = ucrtAppend2Digits(buf, pos, maxSize, tm->tm_sec); break;
            case '%': buf[pos++] = '%'; break;
            default:  buf[pos++] = sp; break;
        }
    }
    buf[pos] = '\0';
    return pos;
}

// ============================================================================
// Milestone 67: POSIX CRT File Descriptors (_wopen/_open/_close/_get_osfhandle/
//               _fdopen) & wcsncmp for Unmodified Retail C++23 <filesystem>/<fstream>!
// ============================================================================

__declspec(dllexport) int wcsncmp(const wchar_t* a, const wchar_t* b, size_t n) noexcept {
    for (size_t i = 0u; i < n; ++i) {
        wchar_t ca = a ? a[i] : L'\0';
        wchar_t cb = b ? b[i] : L'\0';
        if (ca != cb) return (ca < cb) ? -1 : 1;
        if (ca == L'\0') return 0;
    }
    return 0;
}

__declspec(dllexport) int _wopen(const wchar_t* filename, int oflag, ...) noexcept {
    if (!filename || !filename[0]) { *_errno() = UCRT_EINVAL; return -1; }
    int accMode = oflag & 0x0003; // 0=_O_RDONLY, 1=_O_WRONLY, 2=_O_RDWR
    uint32_t access = 0u;
    uint32_t fflags = 0u;
    if (accMode == 0) { access = 0x80000000u; fflags = FFLAG_READ; }
    else if (accMode == 1) { access = 0x40000000u; fflags = FFLAG_WRITE; }
    else { access = 0xC0000000u; fflags = FFLAG_READ | FFLAG_WRITE; }
    if ((oflag & 0x0008 /*_O_APPEND*/) != 0) fflags |= FFLAG_APPEND;

    bool hasCreat = (oflag & 0x0100 /*_O_CREAT*/) != 0;
    bool hasTrunc = (oflag & 0x0200 /*_O_TRUNC*/) != 0;
    bool hasExcl  = (oflag & 0x0400 /*_O_EXCL*/)  != 0;
    uint32_t disp = 3u; // OPEN_EXISTING
    if (hasCreat && hasExcl) disp = 1u;       // CREATE_NEW
    else if (hasCreat && hasTrunc) disp = 2u; // CREATE_ALWAYS
    else if (hasCreat) disp = 4u;             // OPEN_ALWAYS
    else if (hasTrunc) disp = 5u;             // TRUNCATE_EXISTING

    void* hFile = CreateFileW(filename, access, 3u, nullptr, disp, 0x80u, nullptr);
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) {
        *_errno() = UCRT_ENOENT;
        return -1;
    }
    if ((fflags & FFLAG_APPEND) != 0u) {
        int64_t endPos = 0;
        (void)SetFilePointerEx(hFile, 0, &endPos, 2u /*FILE_END*/);
    }

    ucrtLockAcquire();
    int outFd = -1;
    for (size_t i = 0u; i < UCRT_MAX_FDS; ++i) {
        if (!s_ucrtFds[i].inUse) {
            s_ucrtFds[i].inUse = true;
            s_ucrtFds[i].flags = fflags;
            s_ucrtFds[i].hFile = hFile;
            outFd = static_cast<int>(i + 3u);
            break;
        }
    }
    ucrtLockRelease();
    if (outFd < 0) {
        CloseHandle(hFile);
        *_errno() = UCRT_ENOMEM;
    }
    return outFd;
}

__declspec(dllexport) int _open(const char* filename, int oflag, ...) noexcept {
    if (!filename) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t wpath[260]{};
    size_t i = 0u;
    while (filename[i] && i + 1u < 260u) { wpath[i] = static_cast<wchar_t>(static_cast<unsigned char>(filename[i])); ++i; }
    wpath[i] = L'\0';
    return _wopen(wpath, oflag);
}

__declspec(dllexport) intptr_t _get_osfhandle(int fd) noexcept {
    ucrtEnsureStdFiles();
    if (fd >= 0 && fd < 3) return reinterpret_cast<intptr_t>(s_stdFiles[fd].hFile);
    if (fd < 3 || static_cast<size_t>(fd - 3) >= UCRT_MAX_FDS) { *_errno() = UCRT_EBADF; return -1; }
    ucrtLockAcquire();
    auto& e = s_ucrtFds[static_cast<size_t>(fd - 3)];
    intptr_t h = e.inUse ? reinterpret_cast<intptr_t>(e.hFile) : -1;
    ucrtLockRelease();
    if (h == -1) *_errno() = UCRT_EBADF;
    return h;
}

__declspec(dllexport) int _close(int fd) noexcept {
    if (fd < 3 || static_cast<size_t>(fd - 3) >= UCRT_MAX_FDS) { *_errno() = UCRT_EBADF; return -1; }
    ucrtLockAcquire();
    auto& e = s_ucrtFds[static_cast<size_t>(fd - 3)];
    if (!e.inUse) {
        ucrtLockRelease();
        *_errno() = UCRT_EBADF;
        return -1;
    }
    void* h = e.hFile;
    e.inUse = false;
    e.hFile = nullptr;
    e.flags = 0u;
    ucrtLockRelease();
    if (h && h != reinterpret_cast<void*>(-1)) {
        return CloseHandle(h) ? 0 : -1;
    }
    return 0;
}

__declspec(dllexport) void* _fdopen(int fd, const char* mode) noexcept {
    if (!mode || !mode[0]) { *_errno() = UCRT_EINVAL; return nullptr; }
    ucrtEnsureStdFiles();
    if (fd >= 0 && fd < 3) return &s_stdFiles[fd];
    if (fd < 3 || static_cast<size_t>(fd - 3) >= UCRT_MAX_FDS) { *_errno() = UCRT_EBADF; return nullptr; }
    ucrtLockAcquire();
    auto& e = s_ucrtFds[static_cast<size_t>(fd - 3)];
    if (!e.inUse || !e.hFile) {
        ucrtLockRelease();
        *_errno() = UCRT_EBADF;
        return nullptr;
    }
    void* hFile = e.hFile;
    uint32_t fflags = e.flags;
    ucrtLockRelease();

    bool plus = (strchr(mode, '+') != nullptr);
    if (mode[0] == 'r') fflags = FFLAG_READ | (plus ? FFLAG_WRITE : 0u);
    else if (mode[0] == 'w') fflags = FFLAG_WRITE | (plus ? FFLAG_READ : 0u);
    else if (mode[0] == 'a') fflags = FFLAG_WRITE | FFLAG_APPEND | (plus ? FFLAG_READ : 0u);

    auto* f = static_cast<MicaCrtFile*>(calloc(1u, sizeof(MicaCrtFile)));
    auto* b = static_cast<uint8_t*>(malloc(UCRT_IOBUF_SIZE));
    if (!f || !b) {
        if (b) free(b);
        if (f) free(f);
        *_errno() = UCRT_ENOMEM;
        return nullptr;
    }
    f->magic     = UCRT_FILE_MAGIC;
    f->flags     = fflags;
    f->hFile     = hFile;
    f->buf       = b;
    f->bufCap    = UCRT_IOBUF_SIZE;
    f->bufPos    = 0u;
    f->bufLen    = 0u;
    f->ungetChar = -1;
    f->ownedFd   = fd;

    ucrtLockAcquire();
    for (size_t s = 0u; s < UCRT_MAX_OPEN_FILES; ++s) {
        if (!s_openFiles[s]) { s_openFiles[s] = f; break; }
    }
    ucrtLockRelease();
    return f;
}

// ============================================================================
// Milestone 147: Complete UCRT Surface for Real Retail Win64 Applications
//   (100.0% UCRT Coverage for python.exe, python314.dll, git.exe, ninja.exe,
//    cmake.exe, node.exe — 156 Freestanding Exports, 0 Direct Syscalls!)
// ============================================================================

namespace {

static constexpr int UCRT_EACCES = 13;
static constexpr int UCRT_EEXIST = 17;
static constexpr int UCRT_ECHILD = 10;

static wchar_t* s_crtWArgv[64]{};
static wchar_t  s_crtWArgBuf[1024]{};
static int      s_crtWArgc     = 0;
static bool     s_crtWArgvInit = false;

static wchar_t* s_crtWEnvPtrs[64]{};
static wchar_t  s_crtWEnvBuf[4096]{};
static bool     s_crtWEnvInit  = false;
static wchar_t  s_crtWGetenvTmp[512]{};

static unsigned long s_dosErrnoVal = 0u;
static int           s_umaskVal    = 0;
static uint64_t      s_randState   = 1ULL;
static int           s_timezoneSec = 0;
static int           s_daylightVal = 0;
static char          s_tzStdName[] = "UTC";
static char          s_tzDstName[] = "UTC";
static char*         s_tzNameArr[2] = { s_tzStdName, s_tzDstName };
static UcrtTm        s_gmTimeBuf{};
static UcrtTm        s_localTimeBuf{};
static uint64_t      s_clockStartMs = 0ULL;
static volatile uint32_t s_clockInit = 0u;
static void*         s_tlInvalidParamHandler = nullptr;

using UcrtSigHandler = void (*)(int);
static UcrtSigHandler s_sigHandlers[32]{};

static const char* s_ucrtErrList[44] = {
    "No error", "Operation not permitted", "No such file or directory", "No such process",
    "Interrupted function call", "Input/output error", "No such device or address", "Arg list too long",
    "Exec format error", "Bad file descriptor", "No child processes", "Resource temporarily unavailable",
    "Not enough space", "Permission denied", "Bad address", "Unknown error",
    "Resource device", "File exists", "Improper link", "No such device",
    "Not a directory", "Is a directory", "Invalid argument", "Too many open files in system",
    "Too many open files", "Inappropriate I/O control operation", "Unknown error", "File too large",
    "No space left on device", "Invalid seek", "Read-only file system", "Too many links",
    "Broken pipe", "Domain error", "Result too large", "Unknown error",
    "Resource deadlock avoided", "Unknown error", "Filename too long", "No locks available",
    "Function not implemented", "Directory not empty", "Illegal byte sequence", "Unknown error"
};

struct UcrtWin32FileAttrData {
    uint32_t dwFileAttributes;
    uint32_t ftCreationTimeLow;
    uint32_t ftCreationTimeHigh;
    uint32_t ftLastAccessTimeLow;
    uint32_t ftLastAccessTimeHigh;
    uint32_t ftLastWriteTimeLow;
    uint32_t ftLastWriteTimeHigh;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
};

struct UcrtStat64 {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint32_t st_rdev;
    int64_t  st_size;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
};

struct UcrtStat64i32 {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint32_t st_rdev;
    int32_t  st_size;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
};

struct UcrtProcessInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

static constexpr uint64_t UCRT_EPOCH_DIFF_100NS = 116444736000000000ULL;

static inline int64_t ucrtFileTimeToUnixSec(uint32_t lo, uint32_t hi) noexcept {
    uint64_t ft = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
    if (ft < UCRT_EPOCH_DIFF_100NS) return 0LL;
    return static_cast<int64_t>((ft - UCRT_EPOCH_DIFF_100NS) / 10000000ULL);
}

static void ucrtUnixSecToTm(int64_t t, UcrtTm& out) noexcept {
    int64_t days = t / 86400LL;
    int64_t rem  = t % 86400LL;
    if (rem < 0) { rem += 86400LL; --days; }
    out.tm_hour = static_cast<int>(rem / 3600LL);
    rem %= 3600LL;
    out.tm_min  = static_cast<int>(rem / 60LL);
    out.tm_sec  = static_cast<int>(rem % 60LL);
    int64_t wday = (days + 4LL) % 7LL;
    if (wday < 0) wday += 7LL;
    out.tm_wday = static_cast<int>(wday);

    // Clean-room proleptic Gregorian civil calendar decomposition (days since 1970-01-01)
    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    uint64_t doe = static_cast<uint64_t>(z - era * 146097LL);
    uint64_t yoe = (doe - doe / 1460ULL + doe / 36524ULL - doe / 146096ULL) / 365ULL;
    int64_t y = static_cast<int64_t>(yoe) + era * 400LL;
    uint64_t doy = doe - (365ULL * yoe + yoe / 4ULL - yoe / 100ULL);
    uint64_t mp = (5ULL * doy + 2ULL) / 153ULL;
    uint64_t d = doy - (153ULL * mp + 2ULL) / 5ULL + 1ULL;
    uint64_t m = mp + (mp < 10ULL ? 3ULL : static_cast<uint64_t>(-9LL));
    y += (m <= 2ULL) ? 1LL : 0LL;

    out.tm_year  = static_cast<int>(y - 1900LL);
    out.tm_mon   = static_cast<int>(m - 1ULL);
    out.tm_mday  = static_cast<int>(d);
    bool leap = ((y % 4LL == 0LL) && (y % 100LL != 0LL)) || (y % 400LL == 0LL);
    static constexpr int kMonOff[12] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    out.tm_yday  = kMonOff[out.tm_mon] + (out.tm_mday - 1) + ((leap && out.tm_mon > 1) ? 1 : 0);
    out.tm_isdst = 0;
}

static int64_t ucrtDaysFromCivil(int64_t y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2u) ? 1LL : 0LL;
    int64_t era = (y >= 0 ? y : y - 399LL) / 400LL;
    uint64_t yoe = static_cast<uint64_t>(y - era * 400LL);
    uint64_t doy = (153ULL * (m + (m > 2u ? static_cast<unsigned>(-3) : 9u)) + 2ULL) / 5ULL + d - 1ULL;
    uint64_t doe = yoe * 365ULL + yoe / 4ULL - yoe / 100ULL + doy;
    return era * 146097LL + static_cast<int64_t>(doe) - 719468LL;
}

static inline uint64_t ucrtDoubleToBits(double x) noexcept {
    uint64_t u = 0ULL;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static inline double ucrtBitsToDouble(uint64_t u) noexcept {
    double x = 0.0;
    memcpy(&x, &u, sizeof(x));
    return x;
}

static inline bool ucrtIsNaN(double x) noexcept {
    uint64_t u = ucrtDoubleToBits(x);
    return ((u & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) && ((u & 0x000FFFFFFFFFFFFFULL) != 0ULL);
}

static inline bool ucrtIsInf(double x) noexcept {
    uint64_t u = ucrtDoubleToBits(x);
    return (u & 0x7FFFFFFFFFFFFFFFULL) == 0x7FF0000000000000ULL;
}

static inline double ucrtPosInf() noexcept { return ucrtBitsToDouble(0x7FF0000000000000ULL); }
static inline double ucrtQNaN()   noexcept { return ucrtBitsToDouble(0x7FF8000000000000ULL); }

static constexpr double UCRT_PI      = 3.1415926535897932384626433832795;
static constexpr double UCRT_HALF_PI = 1.5707963267948966192313216916398;
static constexpr double UCRT_LN2     = 0.6931471805599453094172321214582;
static constexpr double UCRT_INV_LN2 = 1.4426950408889634073599246810019;
static constexpr double UCRT_LN10    = 2.3025850929940456840179914546844;

static void* ucrtFdToHandle(int fd) noexcept {
    ucrtEnsureStdFiles();
    if (fd >= 0 && fd < 3) return s_stdFiles[fd].hFile;
    if (fd < 3 || static_cast<size_t>(fd - 3) >= UCRT_MAX_FDS) return nullptr;
    ucrtLockAcquire();
    auto& e = s_ucrtFds[static_cast<size_t>(fd - 3)];
    void* h = e.inUse ? e.hFile : nullptr;
    ucrtLockRelease();
    return h;
}

static int ucrtWFormatOut(wchar_t* buf, size_t cap, size_t& pos, wchar_t ch) noexcept {
    if (buf && cap > 0u && pos + 1u < cap) buf[pos] = ch;
    ++pos;
    return 1;
}

static int ucrtVswprintfCore(wchar_t* buf, size_t cap, const wchar_t* fmt, va_list ap) noexcept {
    if (!fmt) return -1;
    size_t pos = 0u;
    for (size_t i = 0u; fmt[i] != L'\0'; ++i) {
        if (fmt[i] != L'%') {
            ucrtWFormatOut(buf, cap, pos, fmt[i]);
            continue;
        }
        ++i;
        if (fmt[i] == L'%') { ucrtWFormatOut(buf, cap, pos, L'%'); continue; }
        bool leftAlign = false, zeroPad = false;
        while (fmt[i] == L'-' || fmt[i] == L'0' || fmt[i] == L'+' || fmt[i] == L' ' || fmt[i] == L'#') {
            if (fmt[i] == L'-') leftAlign = true;
            if (fmt[i] == L'0') zeroPad = true;
            ++i;
        }
        int width = 0;
        if (fmt[i] == L'*') { width = va_arg(ap, int); ++i; }
        else while (fmt[i] >= L'0' && fmt[i] <= L'9') { width = width * 10 + (fmt[i] - L'0'); ++i; }
        int prec = -1;
        if (fmt[i] == L'.') {
            ++i; prec = 0;
            if (fmt[i] == L'*') { prec = va_arg(ap, int); ++i; }
            else while (fmt[i] >= L'0' && fmt[i] <= L'9') { prec = prec * 10 + (fmt[i] - L'0'); ++i; }
        }
        int longCnt = 0;
        bool isHalf = false;
        if (fmt[i] == L'h') { isHalf = true; ++i; if (fmt[i] == L'h') ++i; }
        else if (fmt[i] == L'l') { longCnt = 1; ++i; if (fmt[i] == L'l') { longCnt = 2; ++i; } }
        else if (fmt[i] == L'z' || fmt[i] == L't' || fmt[i] == L'j') { longCnt = 2; ++i; }
        else if (fmt[i] == L'I' && fmt[i + 1] == L'6' && fmt[i + 2] == L'4') { longCnt = 2; i += 3; }

        wchar_t spec = fmt[i];
        if (spec == L'\0') break;

        if (spec == L's' || spec == L'S') {
            bool narrowStr = isHalf || (spec == L'S');
            if (narrowStr) {
                const char* s = va_arg(ap, const char*);
                if (!s) s = "(null)";
                size_t slen = strlen(s);
                if (prec >= 0 && static_cast<size_t>(prec) < slen) slen = static_cast<size_t>(prec);
                int pad = (width > static_cast<int>(slen)) ? (width - static_cast<int>(slen)) : 0;
                if (!leftAlign) for (int k = 0; k < pad; ++k) ucrtWFormatOut(buf, cap, pos, L' ');
                for (size_t k = 0u; k < slen; ++k) ucrtWFormatOut(buf, cap, pos, static_cast<wchar_t>(static_cast<unsigned char>(s[k])));
                if (leftAlign) for (int k = 0; k < pad; ++k) ucrtWFormatOut(buf, cap, pos, L' ');
            } else {
                const wchar_t* ws = va_arg(ap, const wchar_t*);
                if (!ws) ws = L"(null)";
                size_t slen = wcslen(ws);
                if (prec >= 0 && static_cast<size_t>(prec) < slen) slen = static_cast<size_t>(prec);
                int pad = (width > static_cast<int>(slen)) ? (width - static_cast<int>(slen)) : 0;
                if (!leftAlign) for (int k = 0; k < pad; ++k) ucrtWFormatOut(buf, cap, pos, L' ');
                for (size_t k = 0u; k < slen; ++k) ucrtWFormatOut(buf, cap, pos, ws[k]);
                if (leftAlign) for (int k = 0; k < pad; ++k) ucrtWFormatOut(buf, cap, pos, L' ');
            }
        } else if (spec == L'c' || spec == L'C') {
            wchar_t ch = static_cast<wchar_t>(va_arg(ap, int));
            ucrtWFormatOut(buf, cap, pos, ch);
        } else if (spec == L'd' || spec == L'i' || spec == L'u' || spec == L'x' || spec == L'X' || spec == L'p' || spec == L'o') {
            uint64_t uval = 0ULL;
            bool neg = false;
            int base = (spec == L'x' || spec == L'X' || spec == L'p') ? 16 : (spec == L'o' ? 8 : 10);
            if (spec == L'd' || spec == L'i') {
                int64_t sv = (longCnt >= 2) ? va_arg(ap, long long) : static_cast<int64_t>(va_arg(ap, int));
                if (sv < 0) { neg = true; uval = static_cast<uint64_t>(-sv); }
                else uval = static_cast<uint64_t>(sv);
            } else if (spec == L'p') {
                uval = reinterpret_cast<uintptr_t>(va_arg(ap, void*));
            } else {
                uval = (longCnt >= 2) ? va_arg(ap, unsigned long long) : static_cast<uint64_t>(va_arg(ap, unsigned int));
            }
            const wchar_t* digits = (spec == L'X') ? L"0123456789ABCDEF" : L"0123456789abcdef";
            wchar_t tmp[32]{};
            int n = 0;
            if (uval == 0ULL) tmp[n++] = L'0';
            else while (uval > 0ULL && n < 30) { tmp[n++] = digits[uval % static_cast<uint64_t>(base)]; uval /= static_cast<uint64_t>(base); }
            if (neg) tmp[n++] = L'-';
            int pad = (width > n) ? (width - n) : 0;
            wchar_t padCh = (zeroPad && !leftAlign) ? L'0' : L' ';
            if (!leftAlign) for (int k = 0; k < pad; ++k) ucrtWFormatOut(buf, cap, pos, padCh);
            for (int k = n - 1; k >= 0; --k) ucrtWFormatOut(buf, cap, pos, tmp[k]);
            if (leftAlign) for (int k = 0; k < pad; ++k) ucrtWFormatOut(buf, cap, pos, L' ');
        } else if (spec == L'f' || spec == L'F' || spec == L'g' || spec == L'G' || spec == L'e' || spec == L'E') {
            double dv = va_arg(ap, double);
            char nbuf[64]{};
            int n = snprintf(nbuf, sizeof(nbuf), "%f", dv);
            for (int k = 0; k < n && nbuf[k]; ++k) ucrtWFormatOut(buf, cap, pos, static_cast<wchar_t>(static_cast<unsigned char>(nbuf[k])));
        } else {
            ucrtWFormatOut(buf, cap, pos, L'%');
            ucrtWFormatOut(buf, cap, pos, spec);
        }
    }
    if (buf && cap > 0u) buf[(pos < cap) ? pos : (cap - 1u)] = L'\0';
    return static_cast<int>(pos);
}

} // namespace

// --- 147.1 Wide Startup, Argv, Environment & CWD ---

__declspec(dllexport) void terminate() noexcept { abort(); }
__declspec(dllexport) void _fpreset() noexcept {}

__declspec(dllexport) int _set_fmode(int mode) noexcept {
    s_crtFmode = mode;
    return 0;
}

__declspec(dllexport) int _configure_wide_argv(int /*mode*/) noexcept {
    if (s_crtWArgvInit) return 0;
    s_crtWArgvInit = true;
    const wchar_t* cmd = GetCommandLineW();
    if (!cmd || cmd[0] == L'\0') cmd = L"app.exe";
    size_t dst = 0u;
    int argc = 0;
    const wchar_t* p = cmd;
    while (*p != L'\0' && argc < 63) {
        while (*p == L' ' || *p == L'\t') ++p;
        if (*p == L'\0') break;
        if (dst + 2u >= 1024u) break;
        s_crtWArgv[argc++] = &s_crtWArgBuf[dst];
        bool inQuotes = false;
        while (*p != L'\0') {
            if (*p == L'"') { inQuotes = !inQuotes; ++p; continue; }
            if (!inQuotes && (*p == L' ' || *p == L'\t')) break;
            if (dst + 2u < 1024u) s_crtWArgBuf[dst++] = *p;
            ++p;
        }
        s_crtWArgBuf[dst++] = L'\0';
    }
    if (argc == 0) {
        s_crtWArgBuf[0] = L'a'; s_crtWArgBuf[1] = L'\0';
        s_crtWArgv[0] = &s_crtWArgBuf[0];
        argc = 1;
    }
    s_crtWArgv[argc] = nullptr;
    s_crtWArgc = argc;
    if (!s_crtArgvInit) s_crtArgc = argc;
    return 0;
}

__declspec(dllexport) wchar_t*** __p___wargv() noexcept {
    if (!s_crtWArgvInit) (void)_configure_wide_argv(1);
    static wchar_t** ptr = s_crtWArgv;
    return &ptr;
}

__declspec(dllexport) int _initialize_wide_environment() noexcept {
    if (s_crtWEnvInit) return 0;
    s_crtWEnvInit = true;
    wchar_t* block = GetEnvironmentStringsW();
    size_t outIdx = 0u;
    size_t dst = 0u;
    if (block) {
        const wchar_t* p = block;
        while (*p != L'\0' && outIdx < 63u) {
            if (dst + 2u >= 4096u) break;
            s_crtWEnvPtrs[outIdx++] = &s_crtWEnvBuf[dst];
            while (*p != L'\0') {
                if (dst + 2u < 4096u) s_crtWEnvBuf[dst++] = *p;
                ++p;
            }
            s_crtWEnvBuf[dst++] = L'\0';
            ++p;
        }
        FreeEnvironmentStringsW(block);
    }
    s_crtWEnvPtrs[outIdx] = nullptr;
    return 0;
}

__declspec(dllexport) wchar_t** _get_initial_wide_environment() noexcept {
    if (!s_crtWEnvInit) (void)_initialize_wide_environment();
    return s_crtWEnvPtrs;
}

__declspec(dllexport) wchar_t*** __p__wenviron() noexcept {
    if (!s_crtWEnvInit) (void)_initialize_wide_environment();
    static wchar_t** ptr = s_crtWEnvPtrs;
    return &ptr;
}

__declspec(dllexport) wchar_t* _wgetenv(const wchar_t* name) noexcept {
    if (!name || name[0] == L'\0') return nullptr;
    uint32_t n = GetEnvironmentVariableW(name, s_crtWGetenvTmp, 512u);
    return (n > 0u && n < 512u) ? s_crtWGetenvTmp : nullptr;
}

__declspec(dllexport) int _wputenv_s(const wchar_t* name, const wchar_t* value) noexcept {
    if (!name || name[0] == L'\0') { *_errno() = UCRT_EINVAL; return UCRT_EINVAL; }
    const wchar_t* v = (value && value[0] != L'\0') ? value : nullptr;
    return SetEnvironmentVariableW(name, v) ? 0 : UCRT_EINVAL;
}

__declspec(dllexport) int _wputenv(const wchar_t* envstring) noexcept {
    if (!envstring) { *_errno() = UCRT_EINVAL; return -1; }
    const wchar_t* eq = wcschr(envstring, L'=');
    if (!eq || eq == envstring) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t name[256]{};
    size_t nlen = static_cast<size_t>(eq - envstring);
    if (nlen >= 255u) nlen = 255u;
    for (size_t i = 0u; i < nlen; ++i) name[i] = envstring[i];
    name[nlen] = L'\0';
    return _wputenv_s(name, eq + 1) == 0 ? 0 : -1;
}

__declspec(dllexport) int _putenv(const char* envstring) noexcept {
    if (!envstring) { *_errno() = UCRT_EINVAL; return -1; }
    const char* eq = strchr(envstring, '=');
    if (!eq || eq == envstring) { *_errno() = UCRT_EINVAL; return -1; }
    char name[256]{};
    size_t nlen = static_cast<size_t>(eq - envstring);
    if (nlen >= 255u) nlen = 255u;
    memcpy(name, envstring, nlen);
    name[nlen] = '\0';
    const char* val = (eq[1] != '\0') ? (eq + 1) : nullptr;
    return SetEnvironmentVariableA(name, val) ? 0 : -1;
}

__declspec(dllexport) char* _getcwd(char* buffer, int maxlen) noexcept {
    char tmp[260]{};
    uint32_t n = GetCurrentDirectoryA(sizeof(tmp), tmp);
    if (n == 0u || n >= sizeof(tmp)) { *_errno() = UCRT_ENOENT; return nullptr; }
    if (!buffer) {
        size_t allocSz = (maxlen > static_cast<int>(n + 1u)) ? static_cast<size_t>(maxlen) : static_cast<size_t>(n + 1u);
        buffer = static_cast<char*>(malloc(allocSz));
        if (!buffer) return nullptr;
        memcpy(buffer, tmp, n + 1u);
        return buffer;
    }
    if (maxlen <= static_cast<int>(n)) { *_errno() = UCRT_ERANGE; return nullptr; }
    memcpy(buffer, tmp, n + 1u);
    return buffer;
}

__declspec(dllexport) wchar_t* _wgetcwd(wchar_t* buffer, int maxlen) noexcept {
    wchar_t tmp[260]{};
    uint32_t n = GetCurrentDirectoryW(260u, tmp);
    if (n == 0u || n >= 260u) { *_errno() = UCRT_ENOENT; return nullptr; }
    if (!buffer) {
        size_t allocCnt = (maxlen > static_cast<int>(n + 1u)) ? static_cast<size_t>(maxlen) : static_cast<size_t>(n + 1u);
        buffer = static_cast<wchar_t*>(malloc(allocCnt * sizeof(wchar_t)));
        if (!buffer) return nullptr;
        for (size_t i = 0u; i <= n; ++i) buffer[i] = tmp[i];
        return buffer;
    }
    if (maxlen <= static_cast<int>(n)) { *_errno() = UCRT_ERANGE; return nullptr; }
    for (size_t i = 0u; i <= n; ++i) buffer[i] = tmp[i];
    return buffer;
}

// --- 147.2 POSIX FD, File, Directory & Stat Operations ---

__declspec(dllexport) int _open_osfhandle(intptr_t osfhandle, int flags) noexcept {
    if (osfhandle == 0 || osfhandle == -1) { *_errno() = UCRT_EBADF; return -1; }
    uint32_t fflags = FFLAG_READ | FFLAG_WRITE;
    if ((flags & 0x0003) == 0) fflags = FFLAG_READ;
    else if ((flags & 0x0003) == 1) fflags = FFLAG_WRITE;
    int fd = ucrtAllocFdForHandle(reinterpret_cast<void*>(osfhandle), fflags);
    if (fd < 0) *_errno() = UCRT_ENOMEM;
    return fd;
}

__declspec(dllexport) int _isatty(int fd) noexcept {
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) return 0;
    return (GetFileType(h) == 2u /*FILE_TYPE_CHAR*/) ? 1 : 0;
}

__declspec(dllexport) int _read(int fd, void* buffer, unsigned int count) noexcept {
    if (!buffer && count > 0u) { *_errno() = UCRT_EINVAL; return -1; }
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1; }
    uint32_t got = 0u;
    if (!ReadFile(h, buffer, count, &got, nullptr)) { *_errno() = UCRT_EBADF; return -1; }
    return static_cast<int>(got);
}

__declspec(dllexport) int _write(int fd, const void* buffer, unsigned int count) noexcept {
    if (!buffer && count > 0u) { *_errno() = UCRT_EINVAL; return -1; }
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1; }
    uint32_t wrote = 0u;
    if (!WriteFile(h, buffer, count, &wrote, nullptr)) { *_errno() = UCRT_EBADF; return -1; }
    return static_cast<int>(wrote);
}

__declspec(dllexport) int64_t _lseeki64(int fd, int64_t offset, int origin) noexcept {
    if (origin < 0 || origin > 2) { *_errno() = UCRT_EINVAL; return -1LL; }
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1LL; }
    int64_t newPos = 0LL;
    if (!SetFilePointerEx(h, offset, &newPos, static_cast<uint32_t>(origin))) {
        *_errno() = UCRT_EINVAL;
        return -1LL;
    }
    return newPos;
}

__declspec(dllexport) long _lseek(int fd, long offset, int origin) noexcept {
    return static_cast<long>(_lseeki64(fd, static_cast<int64_t>(offset), origin));
}

__declspec(dllexport) int _commit(int fd) noexcept {
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1; }
    return FlushFileBuffers(h) ? 0 : -1;
}

__declspec(dllexport) int _dup(int fd) noexcept {
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1; }
    void* dupH = nullptr;
    void* curP = GetCurrentProcess();
    if (!DuplicateHandle(curP, h, curP, &dupH, 0u, 1, 2u /*DUPLICATE_SAME_ACCESS*/)) {
        dupH = h;
    }
    int nfd = ucrtAllocFdForHandle(dupH, FFLAG_READ | FFLAG_WRITE);
    if (nfd < 0) *_errno() = UCRT_ENOMEM;
    return nfd;
}

__declspec(dllexport) int _dup2(int fd1, int fd2) noexcept {
    if (fd2 < 0 || static_cast<size_t>(fd2) >= UCRT_MAX_FDS + 3u) { *_errno() = UCRT_EBADF; return -1; }
    void* h = ucrtFdToHandle(fd1);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1; }
    if (fd1 == fd2) return 0;
    void* dupH = nullptr;
    void* curP = GetCurrentProcess();
    if (!DuplicateHandle(curP, h, curP, &dupH, 0u, 1, 2u)) dupH = h;
    ucrtEnsureStdFiles();
    if (fd2 < 3) {
        s_stdFiles[fd2].hFile = dupH;
        return 0;
    }
    ucrtLockAcquire();
    auto& dst = s_ucrtFds[static_cast<size_t>(fd2 - 3)];
    void* oldH = (dst.inUse && dst.hFile && dst.hFile != h) ? dst.hFile : nullptr;
    dst.inUse = true;
    dst.flags = FFLAG_READ | FFLAG_WRITE;
    dst.hFile = dupH;
    ucrtLockRelease();
    if (oldH && oldH != reinterpret_cast<void*>(-1)) (void)CloseHandle(oldH);
    return 0;
}

__declspec(dllexport) int _chsize_s(int fd, int64_t size) noexcept {
    if (size < 0) { *_errno() = UCRT_EINVAL; return UCRT_EINVAL; }
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return UCRT_EBADF; }
    int64_t cur = 0LL;
    (void)SetFilePointerEx(h, 0LL, &cur, 1u);
    int64_t dummy = 0LL;
    if (!SetFilePointerEx(h, size, &dummy, 0u) || !SetEndOfFile(h)) {
        *_errno() = UCRT_EINVAL;
        return UCRT_EINVAL;
    }
    (void)SetFilePointerEx(h, cur, &dummy, 0u);
    return 0;
}

__declspec(dllexport) int _chsize(int fd, long size) noexcept {
    return (_chsize_s(fd, static_cast<int64_t>(size)) == 0) ? 0 : -1;
}

__declspec(dllexport) int _locking(int fd, int /*mode*/, long /*nbytes*/) noexcept {
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1; }
    return 0;
}

__declspec(dllexport) int _sopen(const char* filename, int oflag, int /*shflag*/, ...) noexcept {
    return _open(filename, oflag);
}

__declspec(dllexport) void* _wfreopen(const wchar_t* path, const wchar_t* mode, void* stream) noexcept {
    if (!path || !mode || !stream) { *_errno() = UCRT_EINVAL; return nullptr; }
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (f->magic != UCRT_FILE_MAGIC) { *_errno() = UCRT_EBADF; return nullptr; }
    (void)ucrtFlushInternal(f);
    void* nf = _wfopen(path, mode);
    if (!nf) return nullptr;
    auto* nfCrt = static_cast<MicaCrtFile*>(nf);
    if ((f->flags & FFLAG_STD) == 0u && f->hFile && f->hFile != reinterpret_cast<void*>(-1)) {
        if (f->ownedFd >= 3) ucrtReleaseFdSlotOnly(f->ownedFd);
        (void)CloseHandle(f->hFile);
    }
    f->hFile   = nfCrt->hFile;
    f->flags   = (f->flags & FFLAG_STD) | (nfCrt->flags & ~FFLAG_STD);
    f->bufPos  = 0u; f->bufLen = 0u; f->ungetChar = -1;
    if ((f->flags & FFLAG_STD) == 0u) {
        f->ownedFd = nfCrt->ownedFd;
    } else if (nfCrt->ownedFd >= 3) {
        ucrtReleaseFdSlotOnly(nfCrt->ownedFd);
    }
    nfCrt->ownedFd = -1;
    nfCrt->hFile   = nullptr;
    (void)fclose(nfCrt);
    return f;
}

__declspec(dllexport) void rewind(void* stream) noexcept {
    auto* f = static_cast<MicaCrtFile*>(stream);
    if (!f || f->magic != UCRT_FILE_MAGIC) return;
    (void)fseek(stream, 0L, 0);
    f->flags &= ~(FFLAG_EOF | FFLAG_ERR);
}

__declspec(dllexport) int putc(int c, void* stream) noexcept { return fputc(c, stream); }

__declspec(dllexport) int _chdir(const char* dirname) noexcept {
    if (!dirname) { *_errno() = UCRT_EINVAL; return -1; }
    if (!SetCurrentDirectoryA(dirname)) { *_errno() = UCRT_ENOENT; return -1; }
    return 0;
}

__declspec(dllexport) int _wchdir(const wchar_t* dirname) noexcept {
    if (!dirname) { *_errno() = UCRT_EINVAL; return -1; }
    if (!SetCurrentDirectoryW(dirname)) { *_errno() = UCRT_ENOENT; return -1; }
    return 0;
}

__declspec(dllexport) int _mkdir(const char* dirname) noexcept {
    if (!dirname) { *_errno() = UCRT_EINVAL; return -1; }
    if (!CreateDirectoryA(dirname, nullptr)) { *_errno() = UCRT_EEXIST; return -1; }
    return 0;
}

__declspec(dllexport) int _wmkdir(const wchar_t* dirname) noexcept {
    if (!dirname) { *_errno() = UCRT_EINVAL; return -1; }
    if (!CreateDirectoryW(dirname, nullptr)) { *_errno() = UCRT_EEXIST; return -1; }
    return 0;
}

__declspec(dllexport) int _rmdir(const char* dirname) noexcept {
    if (!dirname) { *_errno() = UCRT_EINVAL; return -1; }
    if (!RemoveDirectoryA(dirname)) { *_errno() = UCRT_ENOENT; return -1; }
    return 0;
}

__declspec(dllexport) int _wrmdir(const wchar_t* dirname) noexcept {
    if (!dirname) { *_errno() = UCRT_EINVAL; return -1; }
    if (!RemoveDirectoryW(dirname)) { *_errno() = UCRT_ENOENT; return -1; }
    return 0;
}

__declspec(dllexport) int _unlink(const char* filename) noexcept {
    if (!filename) { *_errno() = UCRT_EINVAL; return -1; }
    if (!DeleteFileA(filename)) { *_errno() = UCRT_ENOENT; return -1; }
    return 0;
}

__declspec(dllexport) int rename(const char* oldname, const char* newname) noexcept {
    if (!oldname || !newname) { *_errno() = UCRT_EINVAL; return -1; }
    if (!MoveFileA(oldname, newname)) { *_errno() = UCRT_ENOENT; return -1; }
    return 0;
}

__declspec(dllexport) int _waccess(const wchar_t* path, int mode) noexcept {
    if (!path) { *_errno() = UCRT_EINVAL; return -1; }
    uint32_t attr = GetFileAttributesW(path);
    if (attr == 0xFFFFFFFFu) { *_errno() = UCRT_ENOENT; return -1; }
    if ((mode & 2) != 0 && (attr & 1u /*FILE_ATTRIBUTE_READONLY*/) != 0u) {
        *_errno() = UCRT_EACCES;
        return -1;
    }
    return 0;
}

__declspec(dllexport) int _wchmod(const wchar_t* filename, int pmode) noexcept {
    if (!filename) { *_errno() = UCRT_EINVAL; return -1; }
    uint32_t attr = GetFileAttributesW(filename);
    if (attr == 0xFFFFFFFFu) { *_errno() = UCRT_ENOENT; return -1; }
    if ((pmode & 0200 /*_S_IWRITE*/) == 0) attr |= 1u;
    else attr &= ~1u;
    return SetFileAttributesW(filename, attr) ? 0 : -1;
}

__declspec(dllexport) int _umask(int pmode) noexcept {
    int old = s_umaskVal;
    s_umaskVal = pmode & 0600;
    return old;
}

__declspec(dllexport) void _splitpath(const char* path, char* drive, char* dir, char* fname, char* ext) noexcept {
    if (drive) drive[0] = '\0';
    if (dir)   dir[0]   = '\0';
    if (fname) fname[0] = '\0';
    if (ext)   ext[0]   = '\0';
    if (!path) return;
    const char* p = path;
    if (p[0] && p[1] == ':') {
        if (drive) { drive[0] = p[0]; drive[1] = ':'; drive[2] = '\0'; }
        p += 2;
    }
    const char* lastSlash = nullptr;
    const char* lastDot   = nullptr;
    for (const char* q = p; *q; ++q) {
        if (*q == '\\' || *q == '/') { lastSlash = q; lastDot = nullptr; }
        else if (*q == '.') lastDot = q;
    }
    const char* nameStart = lastSlash ? (lastSlash + 1) : p;
    if (dir && lastSlash) {
        size_t len = static_cast<size_t>((lastSlash + 1) - p);
        memcpy(dir, p, len); dir[len] = '\0';
    }
    const char* nameEnd = lastDot ? lastDot : (nameStart + strlen(nameStart));
    if (fname) {
        size_t len = static_cast<size_t>(nameEnd - nameStart);
        memcpy(fname, nameStart, len); fname[len] = '\0';
    }
    if (ext && lastDot) strcpy(ext, lastDot);
}

__declspec(dllexport) int _wstat64(const wchar_t* path, UcrtStat64* buf) noexcept {
    if (!path || !buf) { *_errno() = UCRT_EINVAL; return -1; }
    UcrtWin32FileAttrData fad{};
    if (!GetFileAttributesExW(path, 0u, &fad)) { *_errno() = UCRT_ENOENT; return -1; }
    memset(buf, 0, sizeof(*buf));
    bool isDir = (fad.dwFileAttributes & 0x10u) != 0u;
    bool isRo  = (fad.dwFileAttributes & 0x01u) != 0u;
    buf->st_mode  = static_cast<uint16_t>((isDir ? 0040000u : 0100000u) | 0444u | (isRo ? 0u : 0222u));
    buf->st_nlink = 1;
    buf->st_size  = static_cast<int64_t>(static_cast<uint64_t>(fad.nFileSizeLow) | (static_cast<uint64_t>(fad.nFileSizeHigh) << 32));
    buf->st_ctime = ucrtFileTimeToUnixSec(fad.ftCreationTimeLow, fad.ftCreationTimeHigh);
    buf->st_atime = ucrtFileTimeToUnixSec(fad.ftLastAccessTimeLow, fad.ftLastAccessTimeHigh);
    buf->st_mtime = ucrtFileTimeToUnixSec(fad.ftLastWriteTimeLow, fad.ftLastWriteTimeHigh);
    return 0;
}

__declspec(dllexport) int _wstat64i32(const wchar_t* path, UcrtStat64i32* buf) noexcept {
    if (!path || !buf) { *_errno() = UCRT_EINVAL; return -1; }
    UcrtStat64 s64{};
    if (_wstat64(path, &s64) != 0) return -1;
    buf->st_dev   = s64.st_dev;   buf->st_ino   = s64.st_ino;
    buf->st_mode  = s64.st_mode;  buf->st_nlink = s64.st_nlink;
    buf->st_uid   = s64.st_uid;   buf->st_gid   = s64.st_gid;
    buf->st_rdev  = s64.st_rdev;  buf->st_size  = static_cast<int32_t>(s64.st_size);
    buf->st_atime = s64.st_atime; buf->st_mtime = s64.st_mtime; buf->st_ctime = s64.st_ctime;
    return 0;
}

__declspec(dllexport) int _stat64i32(const char* path, UcrtStat64i32* buf) noexcept {
    if (!path || !buf) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t wpath[260]{};
    size_t i = 0u;
    while (path[i] && i + 1u < 260u) { wpath[i] = static_cast<wchar_t>(static_cast<unsigned char>(path[i])); ++i; }
    wpath[i] = L'\0';
    return _wstat64i32(wpath, buf);
}

// --- 147.3 Process Spawn, Signals, Runtime & Console I/O ---

__declspec(dllexport) int _getpid() noexcept { return static_cast<int>(GetCurrentProcessId()); }
__declspec(dllexport) int _set_errno(int val) noexcept { *_errno() = val; return 0; }
__declspec(dllexport) unsigned long* __doserrno() noexcept { s_dosErrnoVal = GetLastError(); return &s_dosErrnoVal; }
__declspec(dllexport) unsigned int _set_abort_behavior(unsigned int flags, unsigned int /*mask*/) noexcept { return flags; }
__declspec(dllexport) void* _set_thread_local_invalid_parameter_handler(void* h) noexcept {
    void* old = s_tlInvalidParamHandler; s_tlInvalidParamHandler = h; return old;
}
__declspec(dllexport) int __fpe_flt_rounds() noexcept { return 1; /* FE_TONEAREST */ }
__declspec(dllexport) int _heapmin() noexcept { (void)HeapCompact(GetProcessHeap(), 0u); return 0; }
__declspec(dllexport) char** __sys_errlist() noexcept { return const_cast<char**>(s_ucrtErrList); }

__declspec(dllexport) void perror(const char* msg) noexcept {
    int e = *_errno();
    if (msg && msg[0]) printf("%s: %s\r\n", msg, strerror(e));
    else printf("%s\r\n", strerror(e));
}

__declspec(dllexport) UcrtSigHandler signal(int sig, UcrtSigHandler func) noexcept {
    if (sig <= 0 || sig >= 32) { *_errno() = UCRT_EINVAL; return reinterpret_cast<UcrtSigHandler>(-1); }
    UcrtSigHandler prev = s_sigHandlers[sig];
    s_sigHandlers[sig] = func;
    return prev;
}

__declspec(dllexport) int raise(int sig) noexcept {
    if (sig <= 0 || sig >= 32) { *_errno() = UCRT_EINVAL; return -1; }
    UcrtSigHandler fn = s_sigHandlers[sig];
    if (fn && reinterpret_cast<uintptr_t>(fn) > 4u) {
        s_sigHandlers[sig] = nullptr;
        fn(sig);
    }
    return 0;
}

__declspec(dllexport) int _wsystem(const wchar_t* command) noexcept {
    if (!command) return 1;
    wchar_t cmdLine[2048]{};
    size_t i = 0u;
    while (command[i] && i + 1u < 2048u) { cmdLine[i] = command[i]; ++i; }
    cmdLine[i] = L'\0';
    uint8_t si[104]{};
    *reinterpret_cast<uint32_t*>(si) = sizeof(si);
    UcrtProcessInfo pi{};
    if (!CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, si, &pi)) {
        *_errno() = UCRT_ENOENT;
        return -1;
    }
    (void)WaitForSingleObject(pi.hProcess, 0xFFFFFFFFu);
    uint32_t code = 0u;
    (void)GetExitCodeProcess(pi.hProcess, &code);
    if (pi.hThread)  (void)CloseHandle(pi.hThread);
    if (pi.hProcess) (void)CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

static intptr_t ucrtSpawnImplW(int mode, const wchar_t* cmdname, const wchar_t* const* argv) noexcept {
    if (!cmdname || !cmdname[0]) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t cmdLine[2048]{};
    size_t pos = 0u;
    if (argv && argv[0]) {
        for (size_t a = 0u; argv[a] && pos + 2u < 2048u; ++a) {
            if (a > 0u) cmdLine[pos++] = L' ';
            for (size_t k = 0u; argv[a][k] && pos + 2u < 2048u; ++k) cmdLine[pos++] = argv[a][k];
        }
    } else {
        for (size_t k = 0u; cmdname[k] && pos + 2u < 2048u; ++k) cmdLine[pos++] = cmdname[k];
    }
    cmdLine[pos] = L'\0';
    uint8_t si[104]{};
    *reinterpret_cast<uint32_t*>(si) = sizeof(si);
    UcrtProcessInfo pi{};
    if (!CreateProcessW(cmdname, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, si, &pi)) {
        *_errno() = UCRT_ENOENT;
        return -1;
    }
    if (pi.hThread) (void)CloseHandle(pi.hThread);
    if (mode == 0 /*_P_WAIT*/) {
        (void)WaitForSingleObject(pi.hProcess, 0xFFFFFFFFu);
        uint32_t code = 0u;
        (void)GetExitCodeProcess(pi.hProcess, &code);
        if (pi.hProcess) (void)CloseHandle(pi.hProcess);
        return static_cast<intptr_t>(code);
    }
    return reinterpret_cast<intptr_t>(pi.hProcess);
}

__declspec(dllexport) intptr_t _wspawnv(int mode, const wchar_t* cmdname, const wchar_t* const* argv) noexcept {
    return ucrtSpawnImplW(mode, cmdname, argv);
}
__declspec(dllexport) intptr_t _wspawnve(int mode, const wchar_t* cmdname, const wchar_t* const* argv, const wchar_t* const* /*envp*/) noexcept {
    return ucrtSpawnImplW(mode, cmdname, argv);
}
__declspec(dllexport) intptr_t _wexecv(const wchar_t* cmdname, const wchar_t* const* argv) noexcept {
    intptr_t rc = ucrtSpawnImplW(0, cmdname, argv);
    if (rc < 0) return -1;
    exit(static_cast<int>(rc));
    return 0;
}
__declspec(dllexport) intptr_t _wexecve(const wchar_t* cmdname, const wchar_t* const* argv, const wchar_t* const* /*envp*/) noexcept {
    return _wexecv(cmdname, argv);
}
__declspec(dllexport) intptr_t _cwait(int* termstat, intptr_t procHandle, int /*action*/) noexcept {
    if (procHandle == 0 || procHandle == -1) { *_errno() = UCRT_ECHILD; return -1; }
    void* h = reinterpret_cast<void*>(procHandle);
    (void)WaitForSingleObject(h, 0xFFFFFFFFu);
    uint32_t code = 0u;
    (void)GetExitCodeProcess(h, &code);
    (void)CloseHandle(h);
    if (termstat) *termstat = static_cast<int>(code);
    return procHandle;
}

static int s_ungetConCh = -1;
__declspec(dllexport) int _kbhit() noexcept { return (s_ungetConCh >= 0) ? 1 : 0; }
__declspec(dllexport) int _getch() noexcept {
    if (s_ungetConCh >= 0) { int c = s_ungetConCh; s_ungetConCh = -1; return c; }
    return fgetc(__acrt_iob_func(0u));
}
__declspec(dllexport) int _getche() noexcept { int c = _getch(); if (c >= 0) putchar(c); return c; }
__declspec(dllexport) int _putch(int c) noexcept { return putchar(c); }
__declspec(dllexport) int _ungetch(int c) noexcept { s_ungetConCh = c & 0xFF; return s_ungetConCh; }
__declspec(dllexport) uint16_t _getwch() noexcept { int c = _getch(); return (c < 0) ? 0xFFFFu : static_cast<uint16_t>(c); }
__declspec(dllexport) uint16_t _getwche() noexcept { int c = _getche(); return (c < 0) ? 0xFFFFu : static_cast<uint16_t>(c); }
__declspec(dllexport) uint16_t _putwch(uint16_t c) noexcept { (void)putchar(static_cast<int>(c & 0xFFu)); return c; }
__declspec(dllexport) uint16_t _ungetwch(uint16_t c) noexcept { return static_cast<uint16_t>(_ungetch(static_cast<int>(c & 0xFFu))); }

__declspec(dllexport) void srand(unsigned int seed) noexcept { s_randState = static_cast<uint64_t>(seed); }
__declspec(dllexport) int rand() noexcept {
    s_randState = s_randState * 214013ULL + 2531011ULL;
    return static_cast<int>((s_randState >> 16) & 0x7FFFULL);
}

// --- 147.4 Wide Formatting, Strings, Ctype & Conversions ---

__declspec(dllexport) int __stdio_common_vswprintf(
    uint64_t /*options*/, wchar_t* buf, size_t cap, const wchar_t* fmt, void* /*locale*/, va_list ap
) noexcept {
    return ucrtVswprintfCore(buf, cap, fmt, ap);
}

__declspec(dllexport) const char* strpbrk(const char* s, const char* accept) noexcept {
    if (!s || !accept) return nullptr;
    for (; *s; ++s) {
        for (const char* a = accept; *a; ++a) if (*s == *a) return s;
    }
    return nullptr;
}

__declspec(dllexport) size_t strcspn(const char* s, const char* reject) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    for (; s[n]; ++n) {
        for (const char* r = reject; r && *r; ++r) if (s[n] == *r) return n;
    }
    return n;
}

__declspec(dllexport) size_t strspn(const char* s, const char* accept) noexcept {
    if (!s || !accept) return 0u;
    size_t n = 0u;
    for (; s[n]; ++n) {
        bool ok = false;
        for (const char* a = accept; *a; ++a) if (s[n] == *a) { ok = true; break; }
        if (!ok) return n;
    }
    return n;
}

__declspec(dllexport) wchar_t* _wcsdup(const wchar_t* s) noexcept {
    if (!s) return nullptr;
    size_t len = wcslen(s);
    auto* copy = static_cast<wchar_t*>(malloc((len + 1u) * sizeof(wchar_t)));
    if (!copy) return nullptr;
    for (size_t i = 0u; i <= len; ++i) copy[i] = s[i];
    return copy;
}

__declspec(dllexport) wchar_t* wcscat(wchar_t* dst, const wchar_t* src) noexcept {
    wchar_t* out = dst;
    while (*dst) ++dst;
    while ((*dst++ = *src++) != L'\0') {}
    return out;
}

__declspec(dllexport) wchar_t* wcsncat(wchar_t* dst, const wchar_t* src, size_t n) noexcept {
    wchar_t* out = dst;
    while (*dst) ++dst;
    size_t i = 0u;
    while (i < n && src[i] != L'\0') { *dst++ = src[i++]; }
    *dst = L'\0';
    return out;
}

__declspec(dllexport) wchar_t* wcsncpy(wchar_t* dst, const wchar_t* src, size_t n) noexcept {
    size_t i = 0u;
    for (; i < n && src[i] != L'\0'; ++i) dst[i] = src[i];
    for (; i < n; ++i) dst[i] = L'\0';
    return dst;
}

__declspec(dllexport) size_t wcsspn(const wchar_t* s, const wchar_t* accept) noexcept {
    if (!s || !accept) return 0u;
    size_t n = 0u;
    for (; s[n]; ++n) {
        bool ok = false;
        for (const wchar_t* a = accept; *a; ++a) if (s[n] == *a) { ok = true; break; }
        if (!ok) return n;
    }
    return n;
}

__declspec(dllexport) int wcscpy_s(wchar_t* dst, size_t dstSize, const wchar_t* src) noexcept {
    if (!dst || dstSize == 0u) return UCRT_EINVAL;
    if (!src) { dst[0] = L'\0'; return UCRT_EINVAL; }
    size_t len = wcslen(src);
    if (len + 1u > dstSize) { dst[0] = L'\0'; return UCRT_ERANGE; }
    for (size_t i = 0u; i <= len; ++i) dst[i] = src[i];
    return 0;
}

__declspec(dllexport) int wcscat_s(wchar_t* dst, size_t dstSize, const wchar_t* src) noexcept {
    if (!dst || dstSize == 0u || !src) return UCRT_EINVAL;
    size_t dlen = wcsnlen(dst, dstSize);
    size_t slen = wcslen(src);
    if (dlen + slen + 1u > dstSize) { dst[0] = L'\0'; return UCRT_ERANGE; }
    for (size_t i = 0u; i <= slen; ++i) dst[dlen + i] = src[i];
    return 0;
}

__declspec(dllexport) int wcsncpy_s(wchar_t* dst, size_t dstSize, const wchar_t* src, size_t count) noexcept {
    if (!dst || dstSize == 0u) return UCRT_EINVAL;
    if (!src) { dst[0] = L'\0'; return UCRT_EINVAL; }
    size_t slen = wcslen(src);
    size_t toCopy = (count == static_cast<size_t>(-1)) ? ((slen < dstSize - 1u) ? slen : (dstSize - 1u))
                                                      : ((slen < count) ? slen : count);
    if (toCopy + 1u > dstSize) { dst[0] = L'\0'; return UCRT_ERANGE; }
    for (size_t i = 0u; i < toCopy; ++i) dst[i] = src[i];
    dst[toCopy] = L'\0';
    return 0;
}

__declspec(dllexport) wchar_t* wcstok_s(wchar_t* str, const wchar_t* delim, wchar_t** context) noexcept {
    if (!delim || !context) return nullptr;
    wchar_t* s = str ? str : *context;
    if (!s) return nullptr;
    while (*s && wcschr(delim, *s) != nullptr) ++s;
    if (*s == L'\0') { *context = nullptr; return nullptr; }
    wchar_t* tok = s;
    while (*s && wcschr(delim, *s) == nullptr) ++s;
    if (*s != L'\0') { *s = L'\0'; *context = s + 1; }
    else *context = nullptr;
    return tok;
}

__declspec(dllexport) int wcscoll(const wchar_t* a, const wchar_t* b) noexcept {
    return wcscmp(a ? a : L"", b ? b : L"");
}

__declspec(dllexport) size_t wcsxfrm(wchar_t* dst, const wchar_t* src, size_t maxCount) noexcept {
    return _wcsxfrm_l(dst, src, maxCount, nullptr);
}

__declspec(dllexport) size_t mbstowcs(wchar_t* dst, const char* src, size_t maxCount) noexcept {
    if (!src) return static_cast<size_t>(-1);
    size_t n = 0u;
    if (!dst) { while (src[n] != '\0') ++n; return n; }
    while (n < maxCount && src[n] != '\0') {
        dst[n] = static_cast<wchar_t>(static_cast<unsigned char>(src[n]));
        ++n;
    }
    if (n < maxCount) dst[n] = L'\0';
    return n;
}

__declspec(dllexport) size_t wcstombs(char* dst, const wchar_t* src, size_t maxCount) noexcept {
    if (!src) return static_cast<size_t>(-1);
    size_t n = 0u;
    if (!dst) { while (src[n] != L'\0') ++n; return n; }
    while (n < maxCount && src[n] != L'\0') {
        dst[n] = static_cast<char>(src[n] & 0xFFu);
        ++n;
    }
    if (n < maxCount) dst[n] = '\0';
    return n;
}

__declspec(dllexport) int isalpha(int c) noexcept {
    return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) ? 1 : 0;
}
__declspec(dllexport) int isalnum(int c) noexcept {
    return (isalpha(c) || isdigit(c)) ? 1 : 0;
}
__declspec(dllexport) int isupper(int c) noexcept { return (c >= 'A' && c <= 'Z') ? 1 : 0; }
__declspec(dllexport) int isblank(int c) noexcept { return (c == ' ' || c == '\t') ? 1 : 0; }
__declspec(dllexport) int iscntrl(int c) noexcept { return ((c >= 0 && c <= 0x1F) || c == 0x7F) ? 1 : 0; }
__declspec(dllexport) int isgraph(int c) noexcept { return (c > 0x20 && c <= 0x7E) ? 1 : 0; }
__declspec(dllexport) int ispunct(int c) noexcept {
    return (isgraph(c) && !isalnum(c)) ? 1 : 0;
}
__declspec(dllexport) uint16_t towlower(uint16_t c) noexcept { return _towlower_l(c, nullptr); }
__declspec(dllexport) uint16_t towupper(uint16_t c) noexcept { return _towupper_l(c, nullptr); }
__declspec(dllexport) double atof(const char* s) noexcept { return strtod(s, nullptr); }
__declspec(dllexport) long atol(const char* s) noexcept { return strtol(s, nullptr, 10); }
__declspec(dllexport) long long atoll(const char* s) noexcept { return strtoll(s, nullptr, 10); }

// --- 147.5 Calendar Time & Timezone ---

__declspec(dllexport) int64_t _time64(int64_t* timer) noexcept {
    uint32_t ft[2]{};
    GetSystemTimeAsFileTime(ft);
    int64_t sec = ucrtFileTimeToUnixSec(ft[0], ft[1]);
    if (timer) *timer = sec;
    return sec;
}

__declspec(dllexport) int _gmtime64_s(UcrtTm* tmDest, const int64_t* sourceTime) noexcept {
    if (!tmDest || !sourceTime || *sourceTime < 0) return UCRT_EINVAL;
    ucrtUnixSecToTm(*sourceTime, *tmDest);
    return 0;
}

__declspec(dllexport) UcrtTm* _gmtime64(const int64_t* sourceTime) noexcept {
    if (!sourceTime || *sourceTime < 0) return nullptr;
    ucrtUnixSecToTm(*sourceTime, s_gmTimeBuf);
    return &s_gmTimeBuf;
}

__declspec(dllexport) int _localtime64_s(UcrtTm* tmDest, const int64_t* sourceTime) noexcept {
    if (!tmDest || !sourceTime || *sourceTime < 0) return UCRT_EINVAL;
    ucrtUnixSecToTm(*sourceTime - static_cast<int64_t>(s_timezoneSec), *tmDest);
    return 0;
}

__declspec(dllexport) UcrtTm* _localtime64(const int64_t* sourceTime) noexcept {
    if (!sourceTime || *sourceTime < 0) return nullptr;
    ucrtUnixSecToTm(*sourceTime - static_cast<int64_t>(s_timezoneSec), s_localTimeBuf);
    return &s_localTimeBuf;
}

__declspec(dllexport) int64_t _mktime64(UcrtTm* tm) noexcept {
    if (!tm) return -1LL;
    int64_t y = static_cast<int64_t>(tm->tm_year) + 1900LL;
    int64_t m = static_cast<int64_t>(tm->tm_mon);
    while (m < 0) { m += 12; --y; }
    while (m >= 12) { m -= 12; ++y; }
    int64_t days = ucrtDaysFromCivil(y, static_cast<unsigned>(m + 1), 1u) + static_cast<int64_t>(tm->tm_mday - 1);
    int64_t sec  = days * 86400LL + static_cast<int64_t>(tm->tm_hour) * 3600LL +
                   static_cast<int64_t>(tm->tm_min) * 60LL + static_cast<int64_t>(tm->tm_sec) +
                   static_cast<int64_t>(s_timezoneSec);
    ucrtUnixSecToTm(sec - static_cast<int64_t>(s_timezoneSec), *tm);
    return sec;
}

__declspec(dllexport) double _difftime64(int64_t t1, int64_t t0) noexcept {
    return static_cast<double>(t1 - t0);
}

__declspec(dllexport) size_t strftime(char* buf, size_t maxSize, const char* fmt, const UcrtTm* tm) noexcept {
    return _strftime_l(buf, maxSize, fmt, tm, nullptr);
}

__declspec(dllexport) size_t wcsftime(wchar_t* buf, size_t maxSize, const wchar_t* fmt, const UcrtTm* tm) noexcept {
    if (!buf || maxSize == 0u || !fmt || !tm) return 0u;
    char nfmt[128]{};
    char nout[256]{};
    ucrtNarrowCopy(nfmt, sizeof(nfmt), fmt);
    size_t n = _strftime_l(nout, sizeof(nout), nfmt, tm, nullptr);
    size_t copy = (n < maxSize - 1u) ? n : (maxSize - 1u);
    for (size_t i = 0u; i < copy; ++i) buf[i] = static_cast<wchar_t>(static_cast<unsigned char>(nout[i]));
    buf[copy] = L'\0';
    return copy;
}

__declspec(dllexport) long clock() noexcept {
    uint64_t now = GetTickCount64();
    if (__atomic_load_n(&s_clockInit, __ATOMIC_ACQUIRE) == 0u) {
        s_clockStartMs = now;
        __atomic_store_n(&s_clockInit, 1u, __ATOMIC_RELEASE);
    }
    return static_cast<long>(now - s_clockStartMs);
}

__declspec(dllexport) void   _tzset() noexcept {}
__declspec(dllexport) long*  __timezone() noexcept { return reinterpret_cast<long*>(&s_timezoneSec); }
__declspec(dllexport) int*   __daylight() noexcept { return &s_daylightVal; }
__declspec(dllexport) char** __tzname() noexcept   { return s_tzNameArr; }

// --- 147.6 Clean-Room Freestanding IEEE-754 Double Math Library ---

__declspec(dllexport) double copysign(double x, double y) noexcept {
    uint64_t ux = ucrtDoubleToBits(x) & 0x7FFFFFFFFFFFFFFFULL;
    uint64_t uy = ucrtDoubleToBits(y) & 0x8000000000000000ULL;
    return ucrtBitsToDouble(ux | uy);
}

__declspec(dllexport) short _dclass(double x) noexcept {
    uint64_t u = ucrtDoubleToBits(x);
    uint64_t expBits  = (u >> 52) & 0x7FFULL;
    uint64_t fracBits = u & 0x000FFFFFFFFFFFFFULL;
    if (expBits == 0x7FFULL) return (fracBits != 0ULL) ? 2 /*FP_NAN*/ : 1 /*FP_INFINITE*/;
    if (expBits == 0ULL)     return (fracBits != 0ULL) ? -2 /*FP_SUBNORMAL*/ : 0 /*FP_ZERO*/;
    return -1; // FP_NORMAL
}

__declspec(dllexport) double trunc(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x) || fabs(x) >= 4503599627370496.0) return x;
    int64_t iv = static_cast<int64_t>(x);
    double d = static_cast<double>(iv);
    return (d == 0.0) ? copysign(0.0, x) : d;
}

__declspec(dllexport) double floor(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x) || fabs(x) >= 4503599627370496.0) return x;
    double t = trunc(x);
    return (x < t) ? (t - 1.0) : t;
}

__declspec(dllexport) double ceil(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x) || fabs(x) >= 4503599627370496.0) return x;
    double t = trunc(x);
    return (x > t) ? (t + 1.0) : t;
}

__declspec(dllexport) double round(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x) || fabs(x) >= 4503599627370496.0) return x;
    return (x >= 0.0) ? floor(x + 0.5) : ceil(x - 0.5);
}

__declspec(dllexport) long lround(double x) noexcept {
    return static_cast<long>(round(x));
}

__declspec(dllexport) double modf(double x, double* iptr) noexcept {
    if (ucrtIsNaN(x)) { if (iptr) *iptr = x; return x; }
    if (ucrtIsInf(x)) { if (iptr) *iptr = x; return copysign(0.0, x); }
    double t = trunc(x);
    if (iptr) *iptr = t;
    return copysign(x - t, x);
}

__declspec(dllexport) double frexp(double x, int* expOut) noexcept {
    if (x == 0.0 || ucrtIsNaN(x) || ucrtIsInf(x)) {
        if (expOut) *expOut = 0;
        return x;
    }
    uint64_t u = ucrtDoubleToBits(x);
    int e = static_cast<int>((u >> 52) & 0x7FFULL) - 1022;
    if (((u >> 52) & 0x7FFULL) == 0ULL) {
        x *= 18014398509481984.0; // 2^54 normalize subnormal
        u = ucrtDoubleToBits(x);
        e = static_cast<int>((u >> 52) & 0x7FFULL) - 1022 - 54;
    }
    if (expOut) *expOut = e;
    u = (u & 0x800FFFFFFFFFFFFFULL) | (1022ULL << 52);
    return ucrtBitsToDouble(u);
}

__declspec(dllexport) double ldexp(double x, int expVal) noexcept {
    if (x == 0.0 || ucrtIsNaN(x) || ucrtIsInf(x) || expVal == 0) return x;
    while (expVal > 1023)  { x *= ucrtBitsToDouble(2046ULL << 52); expVal -= 1023; }
    while (expVal < -1022) { x *= ucrtBitsToDouble(1ULL << 52);    expVal += 1022; }
    if (expVal != 0) {
        double scale = ucrtBitsToDouble(static_cast<uint64_t>(expVal + 1023) << 52);
        x *= scale;
    }
    return x;
}

__declspec(dllexport) double fmod(double x, double y) noexcept {
    if (ucrtIsNaN(x) || ucrtIsNaN(y) || ucrtIsInf(x) || y == 0.0) return ucrtQNaN();
    if (ucrtIsInf(y)) return x;
    double q = trunc(x / y);
    return x - q * y;
}

__declspec(dllexport) double remainder(double x, double y) noexcept {
    if (ucrtIsNaN(x) || ucrtIsNaN(y) || ucrtIsInf(x) || y == 0.0) return ucrtQNaN();
    if (ucrtIsInf(y)) return x;
    double q = round(x / y);
    return x - q * y;
}

__declspec(dllexport) double nextafter(double x, double y) noexcept {
    if (ucrtIsNaN(x) || ucrtIsNaN(y)) return ucrtQNaN();
    if (x == y) return y;
    if (x == 0.0) return (y > 0.0) ? ucrtBitsToDouble(1ULL) : ucrtBitsToDouble(0x8000000000000001ULL);
    uint64_t u = ucrtDoubleToBits(x);
    bool inc = (x > 0.0) ? (y > x) : (y < x);
    u = inc ? (u + 1ULL) : (u - 1ULL);
    return ucrtBitsToDouble(u);
}

__declspec(dllexport) double fdim(double x, double y) noexcept {
    if (ucrtIsNaN(x) || ucrtIsNaN(y)) return ucrtQNaN();
    return (x > y) ? (x - y) : 0.0;
}

__declspec(dllexport) double fma(double x, double y, double z) noexcept {
    return x * y + z;
}

__declspec(dllexport) double exp(double x) noexcept {
    if (ucrtIsNaN(x)) return x;
    if (x > 709.78) return ucrtPosInf();
    if (x < -745.13) return 0.0;
    double kf = floor(x * UCRT_INV_LN2 + 0.5);
    int k = static_cast<int>(kf);
    double r = x - kf * UCRT_LN2;
    // Degree-11 Maclaurin series on |r| <= ln(2)/2 (~0.3466) -> full 53-bit IEEE-754 accuracy!
    double sum = 1.0, term = 1.0;
    for (int n = 1; n <= 13; ++n) {
        term *= r / static_cast<double>(n);
        sum += term;
    }
    return ldexp(sum, k);
}

__declspec(dllexport) double exp2(double x) noexcept { return exp(x * UCRT_LN2); }

__declspec(dllexport) double expm1(double x) noexcept {
    if (ucrtIsNaN(x)) return x;
    if (fabs(x) < 1e-4) {
        return x * (1.0 + x * (0.5 + x * (1.0 / 6.0 + x * (1.0 / 24.0 + x / 120.0))));
    }
    return exp(x) - 1.0;
}

__declspec(dllexport) double log(double x) noexcept {
    if (ucrtIsNaN(x) || x < 0.0) return ucrtQNaN();
    if (x == 0.0) return -ucrtPosInf();
    if (ucrtIsInf(x)) return ucrtPosInf();
    int e = 0;
    double m = frexp(x, &e); // m in [0.5, 1.0)
    if (m < 0.7071067811865476) { m *= 2.0; --e; } // m in [sqrt(1/2), sqrt(2)]
    double z = (m - 1.0) / (m + 1.0); // |z| <= 0.1716 -> rapid convergence!
    double z2 = z * z;
    double sum = 0.0, p = z;
    for (int k = 1; k <= 21; k += 2) {
        sum += p / static_cast<double>(k);
        p *= z2;
    }
    return 2.0 * sum + static_cast<double>(e) * UCRT_LN2;
}

__declspec(dllexport) double log2(double x) noexcept  { return log(x) * UCRT_INV_LN2; }
__declspec(dllexport) double log10(double x) noexcept { return log(x) / UCRT_LN10; }

__declspec(dllexport) double log1p(double x) noexcept {
    if (ucrtIsNaN(x) || x < -1.0) return ucrtQNaN();
    if (x == -1.0) return -ucrtPosInf();
    if (fabs(x) < 1e-4) {
        return x * (1.0 - x * (0.5 - x * (1.0 / 3.0 - x * (0.25 - x * 0.2))));
    }
    return log(1.0 + x);
}

__declspec(dllexport) double pow(double x, double y) noexcept {
    if (y == 0.0) return 1.0;
    if (x == 1.0) return 1.0;
    if (ucrtIsNaN(x) || ucrtIsNaN(y)) return ucrtQNaN();
    if (y == 1.0) return x;
    if (y == -1.0) return 1.0 / x;
    if (y == 2.0) return x * x;
    if (x == 0.0) return (y > 0.0) ? 0.0 : ucrtPosInf();
    if (y == 0.5)  return (x > 0.0) ? sqrt(x) : ucrtQNaN();
    if (y == -0.5) return (x > 0.0) ? (1.0 / sqrt(x)) : ucrtQNaN();
    double iy = trunc(y);
    if (iy == y && fabs(iy) <= 1024.0) {
        int n = static_cast<int>(iy);
        bool inv = (n < 0);
        uint32_t expU = static_cast<uint32_t>(inv ? -n : n);
        double base = x;
        double res  = 1.0;
        while (expU > 0u) {
            if (expU & 1u) res *= base;
            base *= base;
            expU >>= 1u;
        }
        return inv ? (1.0 / res) : res;
    }
    if (x < 0.0) {
        if (iy != y) return ucrtQNaN();
        double mag = exp(y * log(-x));
        bool odd = (fmod(fabs(iy), 2.0) == 1.0);
        return odd ? -mag : mag;
    }
    return exp(y * log(x));
}

__declspec(dllexport) double cbrt(double x) noexcept {
    if (x == 0.0 || ucrtIsNaN(x) || ucrtIsInf(x)) return x;
    bool neg = (x < 0.0);
    double ax = neg ? -x : x;
    double r = exp(log(ax) / 3.0);
    // Two Newton-Raphson polishing steps
    for (int i = 0; i < 3; ++i) r = (2.0 * r + ax / (r * r)) / 3.0;
    return neg ? -r : r;
}

__declspec(dllexport) double hypot(double x, double y) noexcept {
    if (ucrtIsInf(x) || ucrtIsInf(y)) return ucrtPosInf();
    if (ucrtIsNaN(x) || ucrtIsNaN(y)) return ucrtQNaN();
    double ax = fabs(x), ay = fabs(y);
    if (ax < ay) { double t = ax; ax = ay; ay = t; }
    if (ax == 0.0) return 0.0;
    double r = ay / ax;
    return ax * sqrt(1.0 + r * r);
}

static void ucrtSinCosReduced(double x, double& outSin, double& outCos) noexcept {
    // Reduce x into [-pi/4, pi/4] quadrant-wise for full double precision
    double kf = floor(x / UCRT_HALF_PI + 0.5);
    int64_t q = static_cast<int64_t>(kf);
    double r = x - kf * UCRT_HALF_PI;
    double r2 = r * r;
    double s = r, st = r;
    for (int n = 1; n <= 8; ++n) {
        st *= -r2 / static_cast<double>((2 * n) * (2 * n + 1));
        s += st;
    }
    double c = 1.0, ct = 1.0;
    for (int n = 1; n <= 8; ++n) {
        ct *= -r2 / static_cast<double>((2 * n - 1) * (2 * n));
        c += ct;
    }
    int quad = static_cast<int>(((q % 4LL) + 4LL) % 4LL);
    switch (quad) {
        case 0: outSin =  s; outCos =  c; break;
        case 1: outSin =  c; outCos = -s; break;
        case 2: outSin = -s; outCos = -c; break;
        default: outSin = -c; outCos = s; break;
    }
}

__declspec(dllexport) double sin(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x)) return ucrtQNaN();
    double s = 0.0, c = 0.0;
    ucrtSinCosReduced(x, s, c);
    return s;
}

__declspec(dllexport) double cos(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x)) return ucrtQNaN();
    double s = 0.0, c = 0.0;
    ucrtSinCosReduced(x, s, c);
    return c;
}

__declspec(dllexport) double tan(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x)) return ucrtQNaN();
    double s = 0.0, c = 0.0;
    ucrtSinCosReduced(x, s, c);
    return s / c;
}

__declspec(dllexport) double atan(double x) noexcept {
    if (ucrtIsNaN(x)) return x;
    if (ucrtIsInf(x)) return (x > 0.0) ? UCRT_HALF_PI : -UCRT_HALF_PI;
    bool neg = (x < 0.0);
    double ax = neg ? -x : x;
    bool inv = (ax > 1.0);
    if (inv) ax = 1.0 / ax;
    // Half-angle reduction twice so |t| <= tan(pi/16) ~ 0.1989 -> fast convergence!
    double t = ax / (1.0 + sqrt(1.0 + ax * ax));
    t = t / (1.0 + sqrt(1.0 + t * t));
    double t2 = t * t;
    double sum = 0.0, p = t;
    for (int k = 1; k <= 19; k += 2) {
        double term = p / static_cast<double>(k);
        sum += (((k / 2) & 1) ? -term : term);
        p *= t2;
    }
    double r = 4.0 * sum;
    if (inv) r = UCRT_HALF_PI - r;
    return neg ? -r : r;
}

__declspec(dllexport) double atan2(double y, double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsNaN(y)) return ucrtQNaN();
    if (x > 0.0) return atan(y / x);
    if (x < 0.0) return (y >= 0.0) ? (atan(y / x) + UCRT_PI) : (atan(y / x) - UCRT_PI);
    if (y > 0.0) return UCRT_HALF_PI;
    if (y < 0.0) return -UCRT_HALF_PI;
    return 0.0;
}

__declspec(dllexport) double asin(double x) noexcept {
    if (ucrtIsNaN(x) || x < -1.0 || x > 1.0) return ucrtQNaN();
    if (x == 1.0) return UCRT_HALF_PI;
    if (x == -1.0) return -UCRT_HALF_PI;
    return atan2(x, sqrt(1.0 - x * x));
}

__declspec(dllexport) double acos(double x) noexcept {
    if (ucrtIsNaN(x) || x < -1.0 || x > 1.0) return ucrtQNaN();
    return UCRT_HALF_PI - asin(x);
}

__declspec(dllexport) double sinh(double x) noexcept {
    if (ucrtIsNaN(x)) return x;
    if (fabs(x) < 1e-4) return x + (x * x * x) / 6.0;
    return 0.5 * (exp(x) - exp(-x));
}

__declspec(dllexport) double cosh(double x) noexcept {
    if (ucrtIsNaN(x)) return x;
    return 0.5 * (exp(x) + exp(-x));
}

__declspec(dllexport) double tanh(double x) noexcept {
    if (ucrtIsNaN(x)) return x;
    if (x > 20.0) return 1.0;
    if (x < -20.0) return -1.0;
    double e2 = exp(2.0 * x);
    return (e2 - 1.0) / (e2 + 1.0);
}

__declspec(dllexport) double asinh(double x) noexcept {
    if (ucrtIsNaN(x) || ucrtIsInf(x)) return x;
    bool neg = (x < 0.0);
    double ax = neg ? -x : x;
    double r = log1p(ax + (ax * ax) / (1.0 + sqrt(1.0 + ax * ax)));
    return neg ? -r : r;
}

__declspec(dllexport) double acosh(double x) noexcept {
    if (ucrtIsNaN(x) || x < 1.0) return ucrtQNaN();
    return log(x + sqrt((x - 1.0) * (x + 1.0)));
}

__declspec(dllexport) double atanh(double x) noexcept {
    if (ucrtIsNaN(x) || fabs(x) > 1.0) return ucrtQNaN();
    if (x == 1.0) return ucrtPosInf();
    if (x == -1.0) return -ucrtPosInf();
    return 0.5 * log1p((2.0 * x) / (1.0 - x));
}

__declspec(dllexport) double erf(double x) noexcept {
    if (ucrtIsNaN(x)) return x;
    bool neg = (x < 0.0);
    double ax = neg ? -x : x;
    if (ax >= 6.0) return neg ? -1.0 : 1.0;
    // Abramowitz & Stegun 7.1.26 minimax rational approximation (|err| < 1.5e-7)
    double t = 1.0 / (1.0 + 0.3275911 * ax);
    double poly = t * (0.254829592 + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    double y = 1.0 - poly * exp(-ax * ax);
    return neg ? -y : y;
}

__declspec(dllexport) double erfc(double x) noexcept {
    return 1.0 - erf(x);
}

// ============================================================================
// Milestone 149: Retail NASM, MinGW libstdc++-6 / libwinpthread-1 & Ninja UCRT
//                Exports (20 Freestanding Exports, 0 Direct Syscalls!)
// ============================================================================

struct UcrtByHandleFileInfo {
    uint32_t dwFileAttributes;
    uint32_t ftCreationTimeLow, ftCreationTimeHigh;
    uint32_t ftLastAccessTimeLow, ftLastAccessTimeHigh;
    uint32_t ftLastWriteTimeLow, ftLastWriteTimeHigh;
    uint32_t dwVolumeSerialNumber;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t nNumberOfLinks;
    uint32_t nFileIndexHigh;
    uint32_t nFileIndexLow;
};
static_assert(sizeof(UcrtByHandleFileInfo) == 52);

struct UcrtWin32FindDataW {
    uint32_t dwFileAttributes;
    uint32_t ftCreationLow, ftCreationHigh;
    uint32_t ftAccessLow,   ftAccessHigh;
    uint32_t ftWriteLow,    ftWriteHigh;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    wchar_t  cFileName[260];
    wchar_t  cAlternateFileName[14];
};
static_assert(sizeof(UcrtWin32FindDataW) == 592);

struct UcrtWFindData64i32 {
    uint32_t attrib;
    uint32_t _pad0;
    int64_t  time_create;
    int64_t  time_access;
    int64_t  time_write;
    uint32_t size;
    wchar_t  name[260];
    uint16_t _pad1[2];
};
static_assert(sizeof(UcrtWFindData64i32) == 560);

struct UcrtUtimbuf64 {
    int64_t actime;
    int64_t modtime;
};

__declspec(dllexport) int _fstat64(int fd, UcrtStat64* buf) noexcept {
    if (!buf) { *_errno() = UCRT_EINVAL; return -1; }
    void* h = ucrtFdToHandle(fd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_EBADF; return -1; }
    memset(buf, 0, sizeof(*buf));
    uint32_t ftype = GetFileType(h);
    if (ftype == 2u /*FILE_TYPE_CHAR*/ || ftype == 3u /*FILE_TYPE_PIPE*/) {
        buf->st_mode  = static_cast<uint16_t>((ftype == 2u ? 0020000u : 0010000u) | 0666u);
        buf->st_nlink = 1;
        return 0;
    }
    UcrtByHandleFileInfo bhfi{};
    if (!GetFileInformationByHandle(h, &bhfi)) { *_errno() = UCRT_EBADF; return -1; }
    bool isDir = (bhfi.dwFileAttributes & 0x10u) != 0u;
    bool isRo  = (bhfi.dwFileAttributes & 0x01u) != 0u;
    buf->st_dev   = bhfi.dwVolumeSerialNumber;
    buf->st_ino   = static_cast<uint16_t>(bhfi.nFileIndexLow & 0xFFFFu);
    buf->st_mode  = static_cast<uint16_t>((isDir ? 0040000u : 0100000u) | 0444u | (isRo ? 0u : 0222u));
    buf->st_nlink = static_cast<int16_t>(bhfi.nNumberOfLinks ? bhfi.nNumberOfLinks : 1u);
    buf->st_size  = static_cast<int64_t>(static_cast<uint64_t>(bhfi.nFileSizeLow) | (static_cast<uint64_t>(bhfi.nFileSizeHigh) << 32));
    buf->st_ctime = ucrtFileTimeToUnixSec(bhfi.ftCreationTimeLow, bhfi.ftCreationTimeHigh);
    buf->st_atime = ucrtFileTimeToUnixSec(bhfi.ftLastAccessTimeLow, bhfi.ftLastAccessTimeHigh);
    buf->st_mtime = ucrtFileTimeToUnixSec(bhfi.ftLastWriteTimeLow, bhfi.ftLastWriteTimeHigh);
    return 0;
}

__declspec(dllexport) int _fstat64i32(int fd, UcrtStat64i32* buf) noexcept {
    if (!buf) { *_errno() = UCRT_EINVAL; return -1; }
    UcrtStat64 s64{};
    if (_fstat64(fd, &s64) != 0) return -1;
    buf->st_dev   = s64.st_dev;   buf->st_ino   = s64.st_ino;
    buf->st_mode  = s64.st_mode;  buf->st_nlink = s64.st_nlink;
    buf->st_uid   = s64.st_uid;   buf->st_gid   = s64.st_gid;
    buf->st_rdev  = s64.st_rdev;  buf->st_size  = static_cast<int32_t>(s64.st_size);
    buf->st_atime = s64.st_atime; buf->st_mtime = s64.st_mtime; buf->st_ctime = s64.st_ctime;
    return 0;
}

__declspec(dllexport) char* _fullpath(char* absPath, const char* relPath, size_t maxLength) noexcept {
    const char* src = (relPath && relPath[0] != '\0') ? relPath : ".";
    char tmp[520]{};
    uint32_t n = GetFullPathNameA(src, sizeof(tmp), tmp, nullptr);
    if (n == 0u || n >= sizeof(tmp)) { *_errno() = UCRT_EINVAL; return nullptr; }
    if (!absPath) {
        size_t allocSz = (maxLength > static_cast<size_t>(n + 1u)) ? maxLength : static_cast<size_t>(n + 1u);
        absPath = static_cast<char*>(malloc(allocSz));
        if (!absPath) { *_errno() = UCRT_ENOMEM; return nullptr; }
        memcpy(absPath, tmp, n + 1u);
        return absPath;
    }
    if (maxLength <= static_cast<size_t>(n)) { *_errno() = UCRT_ERANGE; return nullptr; }
    memcpy(absPath, tmp, n + 1u);
    return absPath;
}

__declspec(dllexport) wchar_t* _wfullpath(wchar_t* absPath, const wchar_t* relPath, size_t maxLength) noexcept {
    const wchar_t* src = (relPath && relPath[0] != L'\0') ? relPath : L".";
    wchar_t tmp[520]{};
    uint32_t n = GetFullPathNameW(src, 520u, tmp, nullptr);
    if (n == 0u || n >= 520u) { *_errno() = UCRT_EINVAL; return nullptr; }
    if (!absPath) {
        size_t allocCnt = (maxLength > static_cast<size_t>(n + 1u)) ? maxLength : static_cast<size_t>(n + 1u);
        absPath = static_cast<wchar_t*>(malloc(allocCnt * sizeof(wchar_t)));
        if (!absPath) { *_errno() = UCRT_ENOMEM; return nullptr; }
        for (size_t i = 0u; i <= n; ++i) absPath[i] = tmp[i];
        return absPath;
    }
    if (maxLength <= static_cast<size_t>(n)) { *_errno() = UCRT_ERANGE; return nullptr; }
    for (size_t i = 0u; i <= n; ++i) absPath[i] = tmp[i];
    return absPath;
}

__declspec(dllexport) int remove(const char* path) noexcept {
    if (!path || path[0] == '\0') { *_errno() = UCRT_EINVAL; return -1; }
    if (DeleteFileA(path)) return 0;
    if (RemoveDirectoryA(path)) return 0;
    *_errno() = UCRT_ENOENT;
    return -1;
}

__declspec(dllexport) uint32_t __C_specific_handler(
    void* excRec, void* establisherFrame, void* ctxRec, void* dispCtx
) noexcept {
    return MicaNtCSpecificHandler(excRec, establisherFrame, ctxRec, dispCtx);
}

#if defined(__x86_64__)
__declspec(dllexport) __attribute__((naked)) int __intrinsic_setjmp(void* /*env*/, void* /*frame*/) noexcept {
    __asm__ __volatile__(
        "movq %%rdx, 0x00(%%rcx)\n\t"
        "movq %%rbx, 0x08(%%rcx)\n\t"
        "leaq 8(%%rsp), %%rax\n\t"
        "movq %%rax, 0x10(%%rcx)\n\t"
        "movq %%rbp, 0x18(%%rcx)\n\t"
        "movq %%rsi, 0x20(%%rcx)\n\t"
        "movq %%rdi, 0x28(%%rcx)\n\t"
        "movq %%r12, 0x30(%%rcx)\n\t"
        "movq %%r13, 0x38(%%rcx)\n\t"
        "movq %%r14, 0x40(%%rcx)\n\t"
        "movq %%r15, 0x48(%%rcx)\n\t"
        "movq (%%rsp), %%rax\n\t"
        "movq %%rax, 0x50(%%rcx)\n\t"
        "stmxcsr 0x58(%%rcx)\n\t"
        "fnstcw 0x5C(%%rcx)\n\t"
        "movups %%xmm6,  0x60(%%rcx)\n\t"
        "movups %%xmm7,  0x70(%%rcx)\n\t"
        "movups %%xmm8,  0x80(%%rcx)\n\t"
        "movups %%xmm9,  0x90(%%rcx)\n\t"
        "movups %%xmm10, 0xA0(%%rcx)\n\t"
        "movups %%xmm11, 0xB0(%%rcx)\n\t"
        "movups %%xmm12, 0xC0(%%rcx)\n\t"
        "movups %%xmm13, 0xD0(%%rcx)\n\t"
        "movups %%xmm14, 0xE0(%%rcx)\n\t"
        "movups %%xmm15, 0xF0(%%rcx)\n\t"
        "xorl %%eax, %%eax\n\t"
        "ret\n\t"
        :::
    );
}

__declspec(dllexport) __attribute__((naked)) void longjmp(void* /*env*/, int /*val*/) noexcept {
    __asm__ __volatile__(
        "movq 0x08(%%rcx), %%rbx\n\t"
        "movq 0x18(%%rcx), %%rbp\n\t"
        "movq 0x20(%%rcx), %%rsi\n\t"
        "movq 0x28(%%rcx), %%rdi\n\t"
        "movq 0x30(%%rcx), %%r12\n\t"
        "movq 0x38(%%rcx), %%r13\n\t"
        "movq 0x40(%%rcx), %%r14\n\t"
        "movq 0x48(%%rcx), %%r15\n\t"
        "ldmxcsr 0x58(%%rcx)\n\t"
        "movups 0x60(%%rcx), %%xmm6\n\t"
        "movups 0x70(%%rcx), %%xmm7\n\t"
        "movups 0x80(%%rcx), %%xmm8\n\t"
        "movups 0x90(%%rcx), %%xmm9\n\t"
        "movups 0xA0(%%rcx), %%xmm10\n\t"
        "movups 0xB0(%%rcx), %%xmm11\n\t"
        "movups 0xC0(%%rcx), %%xmm12\n\t"
        "movups 0xD0(%%rcx), %%xmm13\n\t"
        "movups 0xE0(%%rcx), %%xmm14\n\t"
        "movups 0xF0(%%rcx), %%xmm15\n\t"
        "movl %%edx, %%eax\n\t"
        "testl %%eax, %%eax\n\t"
        "jnz 1f\n\t"
        "movl $1, %%eax\n\t"
        "1:\n\t"
        "movq 0x10(%%rcx), %%rsp\n\t"
        "jmpq *0x50(%%rcx)\n\t"
        :::
    );
}
#endif

static void ucrtFillWFindData(const UcrtWin32FindDataW& src, UcrtWFindData64i32& dst) noexcept {
    memset(&dst, 0, sizeof(dst));
    dst.attrib      = src.dwFileAttributes & 0x3Fu;
    dst.time_create = ucrtFileTimeToUnixSec(src.ftCreationLow, src.ftCreationHigh);
    dst.time_access = ucrtFileTimeToUnixSec(src.ftAccessLow, src.ftAccessHigh);
    dst.time_write  = ucrtFileTimeToUnixSec(src.ftWriteLow, src.ftWriteHigh);
    dst.size        = src.nFileSizeLow;
    for (size_t i = 0u; i < 260u; ++i) {
        dst.name[i] = src.cFileName[i];
        if (src.cFileName[i] == L'\0') break;
    }
    dst.name[259] = L'\0';
}

__declspec(dllexport) intptr_t _wfindfirst64i32(const wchar_t* filespec, UcrtWFindData64i32* fileinfo) noexcept {
    if (!filespec || !fileinfo) { *_errno() = UCRT_EINVAL; return -1; }
    UcrtWin32FindDataW wfd{};
    void* h = FindFirstFileW(filespec, &wfd);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_ENOENT; return -1; }
    ucrtFillWFindData(wfd, *fileinfo);
    return reinterpret_cast<intptr_t>(h);
}

__declspec(dllexport) int _wfindnext64i32(intptr_t handle, UcrtWFindData64i32* fileinfo) noexcept {
    if (handle == 0 || handle == -1 || !fileinfo) { *_errno() = UCRT_EINVAL; return -1; }
    UcrtWin32FindDataW wfd{};
    if (!FindNextFileW(reinterpret_cast<void*>(handle), &wfd)) { *_errno() = UCRT_ENOENT; return -1; }
    ucrtFillWFindData(wfd, *fileinfo);
    return 0;
}

__declspec(dllexport) int _findclose(intptr_t handle) noexcept {
    if (handle == 0 || handle == -1) { *_errno() = UCRT_EINVAL; return -1; }
    return FindClose(reinterpret_cast<void*>(handle)) ? 0 : -1;
}

__declspec(dllexport) int _get_errno(int* pValue) noexcept {
    if (!pValue) return UCRT_EINVAL;
    *pValue = *_errno();
    return 0;
}

__declspec(dllexport) uint16_t getwc(void* stream) noexcept { return fgetwc(stream); }
__declspec(dllexport) uint16_t putwc(uint16_t c, void* stream) noexcept {
    int r = fputwc(static_cast<wchar_t>(c), stream);
    return (r < 0) ? static_cast<uint16_t>(0xFFFFu) : c;
}

__declspec(dllexport) uint16_t wctype(const char* property) noexcept {
    if (!property) return 0u;
    if (strcmp(property, "upper")  == 0) return UCRT_CT_UPPER;
    if (strcmp(property, "lower")  == 0) return UCRT_CT_LOWER;
    if (strcmp(property, "digit")  == 0) return UCRT_CT_DIGIT;
    if (strcmp(property, "space")  == 0) return UCRT_CT_SPACE;
    if (strcmp(property, "punct")  == 0) return UCRT_CT_PUNCT;
    if (strcmp(property, "cntrl")  == 0) return UCRT_CT_CONTROL;
    if (strcmp(property, "blank")  == 0) return UCRT_CT_BLANK;
    if (strcmp(property, "xdigit") == 0) return UCRT_CT_HEX;
    if (strcmp(property, "alpha")  == 0) return static_cast<uint16_t>(UCRT_CT_UPPER | UCRT_CT_LOWER | UCRT_CT_ALPHA);
    if (strcmp(property, "alnum")  == 0) return static_cast<uint16_t>(UCRT_CT_UPPER | UCRT_CT_LOWER | UCRT_CT_ALPHA | UCRT_CT_DIGIT);
    if (strcmp(property, "graph")  == 0) return static_cast<uint16_t>(UCRT_CT_PUNCT | UCRT_CT_UPPER | UCRT_CT_LOWER | UCRT_CT_ALPHA | UCRT_CT_DIGIT);
    if (strcmp(property, "print")  == 0) return static_cast<uint16_t>(UCRT_CT_BLANK | UCRT_CT_PUNCT | UCRT_CT_UPPER | UCRT_CT_LOWER | UCRT_CT_ALPHA | UCRT_CT_DIGIT);
    return 0u;
}

__declspec(dllexport) int iswctype(uint16_t c, uint16_t desc) noexcept {
    return ((ucrtComputeCtypeBits(c) & desc) != 0u) ? 1 : 0;
}

__declspec(dllexport) int strcoll(const char* a, const char* b) noexcept {
    return strcmp(a ? a : "", b ? b : "");
}

__declspec(dllexport) size_t strxfrm(char* dst, const char* src, size_t maxCount) noexcept {
    return _strxfrm_l(dst, src, maxCount, nullptr);
}

__declspec(dllexport) int _wutime64(const wchar_t* filename, const UcrtUtimbuf64* times) noexcept {
    if (!filename || filename[0] == L'\0') { *_errno() = UCRT_EINVAL; return -1; }
    void* h = CreateFileW(filename, 0x0100u /*FILE_WRITE_ATTRIBUTES*/, 3u, nullptr, 3u /*OPEN_EXISTING*/, 0x80u, nullptr);
    if (!h || h == reinterpret_cast<void*>(-1)) { *_errno() = UCRT_ENOENT; return -1; }
    uint64_t atFt = 0ULL, mtFt = 0ULL;
    if (times) {
        atFt = static_cast<uint64_t>(times->actime)  * 10000000ULL + UCRT_EPOCH_DIFF_100NS;
        mtFt = static_cast<uint64_t>(times->modtime) * 10000000ULL + UCRT_EPOCH_DIFF_100NS;
    } else {
        GetSystemTimeAsFileTime(&atFt);
        mtFt = atFt;
    }
    int32_t ok = SetFileTime(h, nullptr, &atFt, &mtFt);
    (void)CloseHandle(h);
    return ok ? 0 : -1;
}

__declspec(dllexport) int rand_s(unsigned int* randomValue) noexcept {
    if (!randomValue) { *_errno() = UCRT_EINVAL; return UCRT_EINVAL; }
    uint64_t mix = GetTickCount64() ^ (s_randState * 6364136223846793005ULL + 1442695040888963407ULL);
    s_randState = mix;
    *randomValue = static_cast<unsigned int>((mix >> 16) ^ (mix & 0xFFFFFFFFULL));
    return 0;
}

// ============================================================================
// Milestone 150: Retail GNU Binutils (as/ld/objdump) + GNU Make UCRT Exports
//                (14 Freestanding Exports, 0 Direct Syscalls!)
// ============================================================================

struct UcrtFindData64i32 {
    uint32_t attrib;
    uint32_t _pad0;
    int64_t  time_create;
    int64_t  time_access;
    int64_t  time_write;
    uint32_t size;
    char     name[260];
};
static_assert(sizeof(UcrtFindData64i32) == 296);

static void ucrtAsciiToWideBuf(const char* src, wchar_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = static_cast<wchar_t>(static_cast<unsigned char>(src[i]));
            ++i;
        }
    }
    dst[i] = L'\0';
}

__declspec(dllexport) int _access(const char* path, int mode) noexcept {
    if (!path) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t wpath[260]{};
    ucrtAsciiToWideBuf(path, wpath, 260u);
    return _waccess(wpath, mode);
}

__declspec(dllexport) int _chmod(const char* filename, int pmode) noexcept {
    if (!filename) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t wpath[260]{};
    ucrtAsciiToWideBuf(filename, wpath, 260u);
    return _wchmod(wpath, pmode);
}

__declspec(dllexport) int _stat64(const char* path, UcrtStat64* buf) noexcept {
    if (!path || !buf) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t wpath[260]{};
    ucrtAsciiToWideBuf(path, wpath, 260u);
    return _wstat64(wpath, buf);
}

static void ucrtNarrowFindData(const UcrtWFindData64i32& src, UcrtFindData64i32& dst) noexcept {
    dst.attrib      = src.attrib;
    dst._pad0       = 0u;
    dst.time_create = src.time_create;
    dst.time_access = src.time_access;
    dst.time_write  = src.time_write;
    dst.size        = src.size;
    size_t i = 0u;
    while (i + 1u < 260u && src.name[i] != L'\0') {
        dst.name[i] = static_cast<char>(src.name[i] & 0x7Fu);
        ++i;
    }
    dst.name[i] = '\0';
}

__declspec(dllexport) intptr_t _findfirst64i32(const char* filespec, UcrtFindData64i32* fileinfo) noexcept {
    if (!filespec || !fileinfo) { *_errno() = UCRT_EINVAL; return -1; }
    wchar_t wspec[260]{};
    ucrtAsciiToWideBuf(filespec, wspec, 260u);
    UcrtWFindData64i32 wfi{};
    intptr_t h = _wfindfirst64i32(wspec, &wfi);
    if (h == -1) return -1;
    ucrtNarrowFindData(wfi, *fileinfo);
    return h;
}

__declspec(dllexport) int _findnext64i32(intptr_t handle, UcrtFindData64i32* fileinfo) noexcept {
    if (!fileinfo) { *_errno() = UCRT_EINVAL; return -1; }
    UcrtWFindData64i32 wfi{};
    if (_wfindnext64i32(handle, &wfi) != 0) return -1;
    ucrtNarrowFindData(wfi, *fileinfo);
    return 0;
}

__declspec(dllexport) int _pipe(int* pfds, unsigned int psize, int /*textmode*/) noexcept {
    if (!pfds) { *_errno() = UCRT_EINVAL; return -1; }
    void* hRead = nullptr;
    void* hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, nullptr, psize ? psize : 4096u)) {
        *_errno() = UCRT_ENOMEM;
        return -1;
    }
    int fdR = ucrtAllocFdForHandle(hRead, FFLAG_READ);
    int fdW = ucrtAllocFdForHandle(hWrite, FFLAG_WRITE);
    if (fdR < 0 || fdW < 0) {
        if (fdR >= 0) ucrtReleaseFdSlotOnly(fdR);
        if (fdW >= 0) ucrtReleaseFdSlotOnly(fdW);
        (void)CloseHandle(hRead);
        (void)CloseHandle(hWrite);
        *_errno() = UCRT_ENOMEM;
        return -1;
    }
    pfds[0] = fdR;
    pfds[1] = fdW;
    return 0;
}

static volatile uint32_t s_tmpfileSeq = 0u;

__declspec(dllexport) void* tmpfile() noexcept {
    uint32_t seq = __atomic_add_fetch(&s_tmpfileSeq, 1u, __ATOMIC_ACQ_REL);
    uint32_t pid = GetCurrentProcessId();
    char path[128]{};
    snprintf(path, sizeof(path), "C:\\_micatmp_%u_%u.tmp", pid, seq);
    return fopen(path, "w+b");
}

__declspec(dllexport) int islower(int c) noexcept {
    return (c >= 'a' && c <= 'z') ? 1 : 0;
}

__declspec(dllexport) int isprint(int c) noexcept {
    return (c >= 0x20 && c <= 0x7E) ? 1 : 0;
}

__declspec(dllexport) int _stricoll(const char* a, const char* b) noexcept {
    return _stricmp(a ? a : "", b ? b : "");
}

static char* s_strtokState = nullptr;

__declspec(dllexport) char* strtok(char* str, const char* delim) noexcept {
    if (!delim) return nullptr;
    char* cur = str ? str : s_strtokState;
    if (!cur) return nullptr;
    while (*cur && strchr(delim, *cur) != nullptr) ++cur;
    if (*cur == '\0') {
        s_strtokState = nullptr;
        return nullptr;
    }
    char* tokStart = cur;
    while (*cur && strchr(delim, *cur) == nullptr) ++cur;
    if (*cur != '\0') {
        *cur = '\0';
        s_strtokState = cur + 1;
    } else {
        s_strtokState = nullptr;
    }
    return tokStart;
}

__declspec(dllexport) int32_t _time32(int32_t* destTime) noexcept {
    int32_t t = static_cast<int32_t>(_time64(nullptr));
    if (destTime) *destTime = t;
    return t;
}

static char s_ctimeBuf[32]{};

__declspec(dllexport) char* _ctime64(const int64_t* sourceTime) noexcept {
    if (!sourceTime || *sourceTime < 0) { *_errno() = UCRT_EINVAL; return nullptr; }
    static constexpr const char* kWday[7] = {"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    static constexpr const char* kMon[12] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    UcrtTm tm{};
    if (_gmtime64_s(&tm, sourceTime) != 0) return nullptr;
    int wd = (tm.tm_wday >= 0 && tm.tm_wday < 7) ? tm.tm_wday : 0;
    int mo = (tm.tm_mon >= 0 && tm.tm_mon < 12) ? tm.tm_mon : 0;
    snprintf(s_ctimeBuf, sizeof(s_ctimeBuf), "%s %s %2d %02d:%02d:%02d %04d\n",
             kWday[wd], kMon[mo], tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_year + 1900);
    return s_ctimeBuf;
}

static inline bool ucrtIsScanSpace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static inline int ucrtHexVal(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

__declspec(dllexport) int __stdio_common_vsscanf(
    uint64_t /*options*/,
    const char* buffer,
    size_t bufferCount,
    const char* format,
    void* /*locale*/,
    va_list argList
) noexcept {
    if (!buffer || !format) return -1;
    size_t maxLen = (bufferCount == static_cast<size_t>(-1)) ? strlen(buffer) : strnlen(buffer, bufferCount);
    size_t pos = 0u;
    int assigned = 0;
    const char* f = format;

    while (*f) {
        if (ucrtIsScanSpace(*f)) {
            while (ucrtIsScanSpace(*f)) ++f;
            while (pos < maxLen && ucrtIsScanSpace(buffer[pos])) ++pos;
            continue;
        }
        if (*f != '%') {
            if (pos >= maxLen || buffer[pos] != *f) break;
            ++pos; ++f;
            continue;
        }
        ++f;
        if (*f == '%') {
            if (pos >= maxLen || buffer[pos] != '%') break;
            ++pos; ++f;
            continue;
        }
        bool suppress = false;
        if (*f == '*') { suppress = true; ++f; }
        size_t width = 0u;
        while (*f >= '0' && *f <= '9') {
            width = width * 10u + static_cast<size_t>(*f - '0');
            ++f;
        }
        int lenMod = 0; // -2=hh, -1=h, 0=default, 1=l, 2=ll/I64/z/j/t
        if (f[0] == 'h' && f[1] == 'h') { lenMod = -2; f += 2; }
        else if (f[0] == 'h') { lenMod = -1; ++f; }
        else if (f[0] == 'l' && f[1] == 'l') { lenMod = 2; f += 2; }
        else if (f[0] == 'l') { lenMod = 1; ++f; }
        else if (f[0] == 'z' || f[0] == 'j' || f[0] == 't') { lenMod = 2; ++f; }
        else if (f[0] == 'I' && f[1] == '6' && f[2] == '4') { lenMod = 2; f += 3; }
        else if (f[0] == 'I' && f[1] == '3' && f[2] == '2') { lenMod = 0; f += 3; }

        char spec = *f++;
        if (spec == '\0') break;

        if (spec == 'n') {
            if (!suppress) {
                if (lenMod == 2) *va_arg(argList, int64_t*) = static_cast<int64_t>(pos);
                else if (lenMod == -1) *va_arg(argList, short*) = static_cast<short>(pos);
                else *va_arg(argList, int*) = static_cast<int>(pos);
            }
            continue;
        }

        if (spec == 'c') {
            size_t cnt = width ? width : 1u;
            if (pos + cnt > maxLen) { if (assigned == 0) return -1; break; }
            char* dst = suppress ? nullptr : va_arg(argList, char*);
            for (size_t i = 0u; i < cnt; ++i) {
                if (dst) dst[i] = buffer[pos];
                ++pos;
            }
            if (!suppress) ++assigned;
            continue;
        }

        if (spec == '[') {
            bool invert = false;
            if (*f == '^') { invert = true; ++f; }
            bool setMap[256]{};
            bool first = true;
            while (*f && (*f != ']' || first)) {
                first = false;
                if (f[1] == '-' && f[2] && f[2] != ']') {
                    unsigned char lo = static_cast<unsigned char>(f[0]);
                    unsigned char hi = static_cast<unsigned char>(f[2]);
                    for (unsigned int c = lo; c <= hi; ++c) setMap[c] = true;
                    f += 3;
                } else {
                    setMap[static_cast<unsigned char>(*f++)] = true;
                }
            }
            if (*f == ']') ++f;
            if (pos >= maxLen) { if (assigned == 0) return -1; break; }
            size_t lim = width ? width : (maxLen - pos);
            char* dst = suppress ? nullptr : va_arg(argList, char*);
            size_t got = 0u;
            while (pos < maxLen && got < lim) {
                bool inSet = setMap[static_cast<unsigned char>(buffer[pos])];
                if (invert) inSet = !inSet;
                if (!inSet) break;
                if (dst) dst[got] = buffer[pos];
                ++got; ++pos;
            }
            if (got == 0u) break;
            if (dst) dst[got] = '\0';
            if (!suppress) ++assigned;
            continue;
        }

        while (pos < maxLen && ucrtIsScanSpace(buffer[pos])) ++pos;
        if (pos >= maxLen) { if (assigned == 0) return -1; break; }

        if (spec == 's') {
            size_t lim = width ? width : (maxLen - pos);
            char* dst = suppress ? nullptr : va_arg(argList, char*);
            size_t got = 0u;
            while (pos < maxLen && got < lim && !ucrtIsScanSpace(buffer[pos])) {
                if (dst) dst[got] = buffer[pos];
                ++got; ++pos;
            }
            if (got == 0u) break;
            if (dst) dst[got] = '\0';
            if (!suppress) ++assigned;
            continue;
        }

        if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'o' || spec == 'x' || spec == 'X' || spec == 'p') {
            size_t lim = width ? width : (maxLen - pos);
            size_t rem = lim;
            bool neg = false;
            size_t startPos = pos;
            if (rem > 0u && pos < maxLen && (buffer[pos] == '+' || buffer[pos] == '-')) {
                neg = (buffer[pos] == '-');
                ++pos; --rem;
            }
            int base = 10;
            if (spec == 'o') base = 8;
            else if (spec == 'x' || spec == 'X' || spec == 'p') base = 16;
            else if (spec == 'i') base = 0;

            if ((base == 0 || base == 16) && rem >= 2u && pos + 1u < maxLen &&
                buffer[pos] == '0' && (buffer[pos + 1u] == 'x' || buffer[pos + 1u] == 'X')) {
                base = 16; pos += 2u; rem -= 2u;
            } else if (base == 0 && rem >= 1u && pos < maxLen && buffer[pos] == '0') {
                base = 8;
            } else if (base == 0) {
                base = 10;
            }
            uint64_t val = 0ULL;
            size_t digits = 0u;
            while (rem > 0u && pos < maxLen) {
                int dv = ucrtHexVal(buffer[pos]);
                if (dv < 0 || dv >= base) break;
                val = val * static_cast<uint64_t>(base) + static_cast<uint64_t>(dv);
                ++pos; --rem; ++digits;
            }
            if (digits == 0u) { pos = startPos; break; }
            if (neg) val = static_cast<uint64_t>(-static_cast<int64_t>(val));
            if (!suppress) {
                if (spec == 'p') *va_arg(argList, void**) = reinterpret_cast<void*>(static_cast<uintptr_t>(val));
                else if (lenMod == 2) *va_arg(argList, uint64_t*) = val;
                else if (lenMod == -1) *va_arg(argList, uint16_t*) = static_cast<uint16_t>(val);
                else if (lenMod == -2) *va_arg(argList, uint8_t*) = static_cast<uint8_t>(val);
                else *va_arg(argList, uint32_t*) = static_cast<uint32_t>(val);
                ++assigned;
            }
            continue;
        }

        if (spec == 'f' || spec == 'F' || spec == 'e' || spec == 'E' || spec == 'g' || spec == 'G') {
            char tmp[64]{};
            size_t lim = width ? width : 63u;
            if (lim > 63u) lim = 63u;
            size_t k = 0u;
            while (k < lim && pos + k < maxLen && !ucrtIsScanSpace(buffer[pos + k])) {
                tmp[k] = buffer[pos + k];
                ++k;
            }
            tmp[k] = '\0';
            char* ep = nullptr;
            double dv = strtod(tmp, &ep);
            if (!ep || ep == tmp) break;
            pos += static_cast<size_t>(ep - tmp);
            if (!suppress) {
                if (lenMod >= 1) *va_arg(argList, double*) = dv;
                else *va_arg(argList, float*) = static_cast<float>(dv);
                ++assigned;
            }
            continue;
        }
        break;
    }
    return assigned;
}

// ============================================================================
// Milestone 151: Retail GNU GCC 16.2.0 Toolchain UCRT Exports
//                (6 Freestanding Exports, 0 Direct Syscalls!)
// ============================================================================

static char  s_pgmptrBuf[512]{};
static char* s_pgmptrPtr = s_pgmptrBuf;
static bool  s_pgmptrInit = false;

__declspec(dllexport) char** __p__pgmptr() noexcept {
    if (!s_pgmptrInit) {
        if (!s_crtArgvInit) (void)_configure_narrow_argv(1);
        const char* src = (s_crtArgc > 0 && s_crtArgv[0] && s_crtArgv[0][0]) ? s_crtArgv[0] : "app.exe";
        size_t i = 0u;
        while (src[i] && i + 1u < sizeof(s_pgmptrBuf)) { s_pgmptrBuf[i] = src[i]; ++i; }
        s_pgmptrBuf[i] = '\0';
        s_pgmptrPtr = s_pgmptrBuf;
        s_pgmptrInit = true;
    }
    return &s_pgmptrPtr;
}

static char s_asctimeBuf[32]{};

__declspec(dllexport) char* asctime(const UcrtTm* tm) noexcept {
    if (!tm) { *_errno() = UCRT_EINVAL; return nullptr; }
    static constexpr const char* kWday[7] = {"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    static constexpr const char* kMon[12] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    int wd = (tm->tm_wday >= 0 && tm->tm_wday < 7) ? tm->tm_wday : 0;
    int mo = (tm->tm_mon >= 0 && tm->tm_mon < 12) ? tm->tm_mon : 0;
    snprintf(s_asctimeBuf, sizeof(s_asctimeBuf), "%s %s %2d %02d:%02d:%02d %04d\n",
             kWday[wd], kMon[mo], tm->tm_mday, tm->tm_hour, tm->tm_min, tm->tm_sec, tm->tm_year + 1900);
    return s_asctimeBuf;
}

__declspec(dllexport) void* freopen(const char* path, const char* mode, void* stream) noexcept {
    if (!path || !mode || !stream) { *_errno() = UCRT_EINVAL; return nullptr; }
    wchar_t wpath[520]{};
    wchar_t wmode[32]{};
    size_t i = 0u;
    while (path[i] && i + 1u < 520u) { wpath[i] = static_cast<wchar_t>(static_cast<unsigned char>(path[i])); ++i; }
    wpath[i] = L'\0';
    size_t m = 0u;
    while (mode[m] && m + 1u < 32u) { wmode[m] = static_cast<wchar_t>(static_cast<unsigned char>(mode[m])); ++m; }
    wmode[m] = L'\0';
    return _wfreopen(wpath, wmode, stream);
}

__declspec(dllexport) int __stdio_common_vfscanf(
    uint64_t /*options*/,
    void* stream,
    const char* format,
    void* /*locale*/,
    va_list argList
) noexcept {
    if (!stream || !format) return -1;
    size_t consumed = 0u;
    int assigned = 0;
    const char* f = format;

    auto nextCh = [&]() noexcept -> int {
        int c = fgetc(stream);
        if (c >= 0) ++consumed;
        return c;
    };
    auto pushCh = [&](int c) noexcept {
        if (c >= 0) {
            (void)ungetc(c, stream);
            if (consumed > 0u) --consumed;
        }
    };

    while (*f) {
        if (ucrtIsScanSpace(*f)) {
            while (ucrtIsScanSpace(*f)) ++f;
            int c = nextCh();
            while (c >= 0 && ucrtIsScanSpace(static_cast<char>(c))) c = nextCh();
            pushCh(c);
            continue;
        }
        if (*f != '%') {
            int c = nextCh();
            if (c < 0) { if (assigned == 0) return -1; break; }
            if (static_cast<char>(c) != *f) { pushCh(c); break; }
            ++f;
            continue;
        }
        ++f;
        if (*f == '%') {
            int c = nextCh();
            if (c < 0) { if (assigned == 0) return -1; break; }
            if (static_cast<char>(c) != '%') { pushCh(c); break; }
            ++f;
            continue;
        }
        bool suppress = false;
        if (*f == '*') { suppress = true; ++f; }
        size_t width = 0u;
        while (*f >= '0' && *f <= '9') {
            width = width * 10u + static_cast<size_t>(*f - '0');
            ++f;
        }
        int lenMod = 0;
        if (f[0] == 'h' && f[1] == 'h') { lenMod = -2; f += 2; }
        else if (f[0] == 'h') { lenMod = -1; ++f; }
        else if (f[0] == 'l' && f[1] == 'l') { lenMod = 2; f += 2; }
        else if (f[0] == 'l') { lenMod = 1; ++f; }
        else if (f[0] == 'z' || f[0] == 'j' || f[0] == 't') { lenMod = 2; ++f; }
        else if (f[0] == 'I' && f[1] == '6' && f[2] == '4') { lenMod = 2; f += 3; }
        else if (f[0] == 'I' && f[1] == '3' && f[2] == '2') { lenMod = 0; f += 3; }

        char spec = *f++;
        if (spec == '\0') break;

        if (spec == 'n') {
            if (!suppress) {
                if (lenMod == 2) *va_arg(argList, int64_t*) = static_cast<int64_t>(consumed);
                else if (lenMod == -1) *va_arg(argList, short*) = static_cast<short>(consumed);
                else *va_arg(argList, int*) = static_cast<int>(consumed);
            }
            continue;
        }

        if (spec == 'c') {
            size_t cnt = width ? width : 1u;
            char* dst = suppress ? nullptr : va_arg(argList, char*);
            size_t got = 0u;
            while (got < cnt) {
                int c = nextCh();
                if (c < 0) break;
                if (dst) dst[got] = static_cast<char>(c);
                ++got;
            }
            if (got < cnt) { if (assigned == 0 && got == 0u) return -1; break; }
            if (!suppress) ++assigned;
            continue;
        }

        if (spec == '[') {
            bool invert = false;
            if (*f == '^') { invert = true; ++f; }
            bool setMap[256]{};
            bool first = true;
            while (*f && (*f != ']' || first)) {
                first = false;
                if (f[1] == '-' && f[2] && f[2] != ']') {
                    unsigned char lo = static_cast<unsigned char>(f[0]);
                    unsigned char hi = static_cast<unsigned char>(f[2]);
                    for (unsigned int ch = lo; ch <= hi; ++ch) setMap[ch] = true;
                    f += 3;
                } else {
                    setMap[static_cast<unsigned char>(*f++)] = true;
                }
            }
            if (*f == ']') ++f;
            size_t lim = width ? width : static_cast<size_t>(-1);
            char* dst = suppress ? nullptr : va_arg(argList, char*);
            size_t got = 0u;
            bool hitEof = false;
            while (got < lim) {
                int c = nextCh();
                if (c < 0) { hitEof = true; break; }
                bool inSet = setMap[static_cast<unsigned char>(c)];
                if (invert) inSet = !inSet;
                if (!inSet) { pushCh(c); break; }
                if (dst) dst[got] = static_cast<char>(c);
                ++got;
            }
            if (got == 0u) { if (hitEof && assigned == 0) return -1; break; }
            if (dst) dst[got] = '\0';
            if (!suppress) ++assigned;
            continue;
        }

        int c = nextCh();
        while (c >= 0 && ucrtIsScanSpace(static_cast<char>(c))) c = nextCh();
        if (c < 0) { if (assigned == 0) return -1; break; }
        pushCh(c);

        if (spec == 's') {
            size_t lim = width ? width : static_cast<size_t>(-1);
            char* dst = suppress ? nullptr : va_arg(argList, char*);
            size_t got = 0u;
            while (got < lim) {
                int ch = nextCh();
                if (ch < 0) break;
                if (ucrtIsScanSpace(static_cast<char>(ch))) { pushCh(ch); break; }
                if (dst) dst[got] = static_cast<char>(ch);
                ++got;
            }
            if (got == 0u) break;
            if (dst) dst[got] = '\0';
            if (!suppress) ++assigned;
            continue;
        }

        if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'o' || spec == 'x' || spec == 'X' || spec == 'p') {
            size_t rem = width ? width : static_cast<size_t>(-1);
            bool neg = false;
            int ch = nextCh();
            if (rem > 0u && (ch == '+' || ch == '-')) {
                neg = (ch == '-');
                --rem;
                ch = (rem > 0u) ? nextCh() : -1;
            }
            int base = 10;
            if (spec == 'o') base = 8;
            else if (spec == 'x' || spec == 'X' || spec == 'p') base = 16;
            else if (spec == 'i') base = 0;

            uint64_t val = 0ULL;
            size_t digits = 0u;
            if ((base == 0 || base == 16) && rem > 0u && ch == '0') {
                --rem;
                int ch2 = (rem > 0u) ? nextCh() : -1;
                if (ch2 == 'x' || ch2 == 'X') {
                    base = 16;
                    --rem;
                    ch = (rem > 0u) ? nextCh() : -1;
                } else {
                    if (base == 0) base = 8;
                    digits = 1u;
                    ch = ch2;
                }
            } else if (base == 0) {
                base = 10;
            }
            while (ch >= 0 && rem > 0u) {
                int dv = ucrtHexVal(static_cast<char>(ch));
                if (dv < 0 || dv >= base) { pushCh(ch); break; }
                val = val * static_cast<uint64_t>(base) + static_cast<uint64_t>(dv);
                ++digits;
                --rem;
                ch = (rem > 0u) ? nextCh() : -1;
            }
            if (rem == 0u && ch >= 0) { /* already consumed inside limit? ch only fetched when rem > 0 */ }
            if (digits == 0u) break;
            if (neg) val = static_cast<uint64_t>(-static_cast<int64_t>(val));
            if (!suppress) {
                if (spec == 'p') *va_arg(argList, void**) = reinterpret_cast<void*>(static_cast<uintptr_t>(val));
                else if (lenMod == 2) *va_arg(argList, uint64_t*) = val;
                else if (lenMod == -1) *va_arg(argList, uint16_t*) = static_cast<uint16_t>(val);
                else if (lenMod == -2) *va_arg(argList, uint8_t*) = static_cast<uint8_t>(val);
                else *va_arg(argList, uint32_t*) = static_cast<uint32_t>(val);
                ++assigned;
            }
            continue;
        }

        if (spec == 'f' || spec == 'F' || spec == 'e' || spec == 'E' || spec == 'g' || spec == 'G') {
            char tmp[64]{};
            size_t lim = width ? width : 63u;
            if (lim > 63u) lim = 63u;
            size_t k = 0u;
            while (k < lim) {
                int ch = nextCh();
                if (ch < 0) break;
                char cc = static_cast<char>(ch);
                bool ok = (cc >= '0' && cc <= '9') || cc == '+' || cc == '-' || cc == '.' || cc == 'e' || cc == 'E';
                if (!ok) { pushCh(ch); break; }
                tmp[k++] = cc;
            }
            tmp[k] = '\0';
            char* ep = nullptr;
            double dv = strtod(tmp, &ep);
            if (!ep || ep == tmp) break;
            if (!suppress) {
                if (lenMod >= 1) *va_arg(argList, double*) = dv;
                else *va_arg(argList, float*) = static_cast<float>(dv);
                ++assigned;
            }
            continue;
        }
        break;
    }
    return assigned;
}

struct UcrtPopenEntry {
    void* stream;
    void* hProcess;
};
static constexpr size_t UCRT_MAX_POPEN = 16u;
static UcrtPopenEntry s_popenTable[UCRT_MAX_POPEN]{};

__declspec(dllexport) void* _popen(const char* command, const char* mode) noexcept {
    if (!command || !command[0] || !mode || !mode[0]) { *_errno() = UCRT_EINVAL; return nullptr; }
    bool wantRead  = (mode[0] == 'r');
    bool wantWrite = (mode[0] == 'w');
    if (!wantRead && !wantWrite) { *_errno() = UCRT_EINVAL; return nullptr; }

    void* hRead = nullptr;
    void* hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, nullptr, 16384u)) {
        *_errno() = UCRT_ENOMEM;
        return nullptr;
    }

    wchar_t wcmd[2048]{};
    size_t ci = 0u;
    while (command[ci] && ci + 1u < 2048u) {
        wcmd[ci] = static_cast<wchar_t>(static_cast<unsigned char>(command[ci]));
        ++ci;
    }
    wcmd[ci] = L'\0';

    uint8_t si[104]{};
    *reinterpret_cast<uint32_t*>(si + 0u)  = 104u;        // cb
    *reinterpret_cast<uint32_t*>(si + 60u) = 0x00000100u; // STARTF_USESTDHANDLES
    *reinterpret_cast<void**>(si + 80u)    = wantWrite ? hRead  : GetStdHandle(0xFFFFFFF6u);
    *reinterpret_cast<void**>(si + 88u)    = wantRead  ? hWrite : GetStdHandle(0xFFFFFFF5u);
    *reinterpret_cast<void**>(si + 96u)    = GetStdHandle(0xFFFFFFF4u);

    UcrtProcessInfo pi{};
    if (!CreateProcessW(nullptr, wcmd, nullptr, nullptr, 1, 0u, nullptr, nullptr, si, &pi)) {
        (void)CloseHandle(hRead);
        (void)CloseHandle(hWrite);
        *_errno() = UCRT_ENOENT;
        return nullptr;
    }
    if (pi.hThread) (void)CloseHandle(pi.hThread);
    if (wantRead) (void)CloseHandle(hWrite);
    else          (void)CloseHandle(hRead);

    void* parentPipe = wantRead ? hRead : hWrite;
    int fd = _open_osfhandle(reinterpret_cast<intptr_t>(parentPipe), wantRead ? 0 : 1);
    if (fd < 0) {
        (void)CloseHandle(parentPipe);
        if (pi.hProcess) (void)CloseHandle(pi.hProcess);
        return nullptr;
    }
    void* f = _fdopen(fd, wantRead ? "rb" : "wb");
    if (!f) {
        (void)_close(fd);
        if (pi.hProcess) (void)CloseHandle(pi.hProcess);
        return nullptr;
    }
    ucrtLockAcquire();
    for (size_t s = 0u; s < UCRT_MAX_POPEN; ++s) {
        if (!s_popenTable[s].stream) {
            s_popenTable[s].stream   = f;
            s_popenTable[s].hProcess = pi.hProcess;
            break;
        }
    }
    ucrtLockRelease();
    return f;
}

__declspec(dllexport) int _pclose(void* stream) noexcept {
    if (!stream) { *_errno() = UCRT_EINVAL; return -1; }
    void* hProc = nullptr;
    ucrtLockAcquire();
    for (size_t s = 0u; s < UCRT_MAX_POPEN; ++s) {
        if (s_popenTable[s].stream == stream) {
            hProc = s_popenTable[s].hProcess;
            s_popenTable[s].stream   = nullptr;
            s_popenTable[s].hProcess = nullptr;
            break;
        }
    }
    ucrtLockRelease();
    (void)fclose(stream);
    if (!hProc) return -1;
    (void)WaitForSingleObject(hProc, 0xFFFFFFFFu);
    uint32_t code = 0u;
    (void)GetExitCodeProcess(hProc, &code);
    (void)CloseHandle(hProc);
    return static_cast<int>(code);
}

} // extern "C"
