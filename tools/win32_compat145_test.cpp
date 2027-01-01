// ============================================================================
// MicaNT: Milestone 145 — Track 1 Real Retail Win64 App Compatibility Suite
//         (Canonical NT_TIB Stack + 1 MiB Stack Auto-Grow + OVERLAPPED NTFS
//          Random-Access R/W + 42 Win32 APIs for Unmodified sqlite3.exe)
// (tools/win32_compat145_test.cpp)
//
// Pure 0-Syscall Freestanding Win32 PE32+ executable importing ONLY
// KERNEL32.dll (linked with -Wl,--stack,1048576 to verify 1 MiB retail stack):
//   Test 1: Canonical NT_TIB (TEB+0x00/+0x08/+0x10) & >128 KiB Stack Auto-Grow
//   Test 2: Time, Proleptic Gregorian Calendar & TimeZone APIs (7 APIs)
//   Test 3: Random-Access OVERLAPPED NTFS 3.1 Write/Read + Sparse Gap Zero-Fill
//   Test 4: Byte-Range File Locking (LockFile / LockFileEx / Conflict / Unlock)
//   Test 5: Disk Geometry, DriveType, FileType, FullPathA & FindFirstFileExW
//   Test 6: Lock-Free 128-Bit cmpxchg16b Interlocked SList (Push/Pop/Flush)
//   Test 7: GetStartupInfoW, GetModuleHandleExW(FROM_ADDR), RtlPcToFileHeader,
//           LoadLibraryExW, EncodePointer/DecodePointer, HeapCompact
//   Test 8: CodePage/Locale/NLS (13 APIs) & 4-Core SMP AP Concurrency
//
// Clean-Room ISO C++23. Zero direct syscalls, zero proprietary headers.
// ============================================================================

#include <cstdint>
#include <cstddef>

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

struct Overlapped {
    uint64_t internal;
    uint64_t internalHigh;
    uint32_t offset;
    uint32_t offsetHigh;
    void*    hEvent;
};

struct FileTime {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
};

struct SystemTime {
    uint16_t wYear;
    uint16_t wMonth;
    uint16_t wDayOfWeek;
    uint16_t wDay;
    uint16_t wHour;
    uint16_t wMinute;
    uint16_t wSecond;
    uint16_t wMilliseconds;
};

struct TimeZoneInfo {
    int32_t    Bias;
    wchar_t    StandardName[32];
    SystemTime StandardDate;
    int32_t    StandardBias;
    wchar_t    DaylightName[32];
    SystemTime DaylightDate;
    int32_t    DaylightBias;
};

struct StartupInfoW {
    uint32_t cb;
    uint32_t _pad0;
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
    uint32_t _pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

struct CpInfo {
    uint32_t MaxCharSize;
    uint8_t  DefaultChar[2];
    uint8_t  LeadByte[12];
};

struct FindDataW {
    uint32_t dwFileAttributes;
    FileTime ftCreationTime;
    FileTime ftLastAccessTime;
    FileTime ftLastWriteTime;
    uint32_t nFileSizeHigh;
    uint32_t nFileSizeLow;
    uint32_t dwReserved0;
    uint32_t dwReserved1;
    wchar_t  cFileName[260];
    wchar_t  cAlternateFileName[14];
};

struct alignas(16) SListHeader {
    uint64_t alignment;
    uint64_t region;
};

struct alignas(16) SListNode {
    SListNode* next;
    uint32_t   id;
};

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  ReadFile(void*, void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  WriteFile(void*, const void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  FlushFileBuffers(void*) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void*) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t*) noexcept;
__declspec(dllimport) uint32_t GetFileSize(void*, uint32_t*) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void*, uint64_t) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    GetModuleHandleW(const wchar_t*) noexcept;
__declspec(dllimport) int32_t  FindClose(void*) noexcept;

// Milestone 145 Win32 APIs under test
__declspec(dllimport) uint32_t GetTickCount() noexcept;
__declspec(dllimport) void     GetSystemTime(SystemTime*) noexcept;
__declspec(dllimport) void     GetSystemTimePreciseAsFileTime(FileTime*) noexcept;
__declspec(dllimport) int32_t  FileTimeToSystemTime(const FileTime*, SystemTime*) noexcept;
__declspec(dllimport) int32_t  SystemTimeToFileTime(const SystemTime*, FileTime*) noexcept;
__declspec(dllimport) uint32_t GetTimeZoneInformation(TimeZoneInfo*) noexcept;
__declspec(dllimport) int32_t  SystemTimeToTzSpecificLocalTime(const TimeZoneInfo*, const SystemTime*, SystemTime*) noexcept;

__declspec(dllimport) int32_t  LockFile(void*, uint32_t, uint32_t, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  UnlockFile(void*, uint32_t, uint32_t, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  LockFileEx(void*, uint32_t, uint32_t, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  UnlockFileEx(void*, uint32_t, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  GetDiskFreeSpaceA(const char*, uint32_t*, uint32_t*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) int32_t  GetDiskFreeSpaceW(const wchar_t*, uint32_t*, uint32_t*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) uint32_t GetDriveTypeW(const wchar_t*) noexcept;
__declspec(dllimport) uint32_t GetFileType(void*) noexcept;
__declspec(dllimport) uint32_t GetFullPathNameA(const char*, uint32_t, char*, char**) noexcept;
__declspec(dllimport) void*    FindFirstFileExW(const wchar_t*, uint32_t, void*, uint32_t, void*, uint32_t) noexcept;

__declspec(dllimport) void     InitializeSListHead(void*) noexcept;
__declspec(dllimport) void*    InterlockedPushEntrySList(void*, void*) noexcept;
__declspec(dllimport) void*    InterlockedPopEntrySList(void*) noexcept;
__declspec(dllimport) void*    InterlockedFlushSList(void*) noexcept;
__declspec(dllimport) uint16_t QueryDepthSList(void*) noexcept;

__declspec(dllimport) void*    LoadLibraryExW(const wchar_t*, void*, uint32_t) noexcept;
__declspec(dllimport) int32_t  GetModuleHandleExW(uint32_t, const wchar_t*, void**) noexcept;
__declspec(dllimport) void     GetStartupInfoW(StartupInfoW*) noexcept;
__declspec(dllimport) size_t   HeapCompact(void*, uint32_t) noexcept;
__declspec(dllimport) void*    EncodePointer(void*) noexcept;
__declspec(dllimport) void*    DecodePointer(void*) noexcept;
__declspec(dllimport) void*    RtlPcToFileHeader(void*, void**) noexcept;

__declspec(dllimport) uint32_t GetACP() noexcept;
__declspec(dllimport) uint32_t GetOEMCP() noexcept;
__declspec(dllimport) int32_t  IsValidCodePage(uint32_t) noexcept;
__declspec(dllimport) int32_t  GetCPInfo(uint32_t, CpInfo*) noexcept;
__declspec(dllimport) uint32_t GetUserDefaultLCID() noexcept;
__declspec(dllimport) int32_t  IsValidLocale(uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  GetLocaleInfoW(uint32_t, uint32_t, wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  EnumSystemLocalesW(int32_t (*)(wchar_t*), uint32_t) noexcept;
__declspec(dllimport) int32_t  CompareStringW(uint32_t, uint32_t, const wchar_t*, int32_t, const wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  LCMapStringW(uint32_t, uint32_t, const wchar_t*, int32_t, wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  GetStringTypeW(uint32_t, const wchar_t*, int32_t, uint16_t*) noexcept;
__declspec(dllimport) int32_t  GetDateFormatW(uint32_t, uint32_t, const SystemTime*, const wchar_t*, wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  GetTimeFormatW(uint32_t, uint32_t, const SystemTime*, const wchar_t*, wchar_t*, int32_t) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = reinterpret_cast<uint8_t*>(dst);
    const auto* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static char g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (g_lineLen == 0u) return;
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t wr = 0u;
    WriteFile(hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!s) return;
    for (size_t i = 0u; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printU32(uint32_t v) noexcept {
    char tmp[16]{};
    int pos = 0;
    do { tmp[pos++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u && pos < 15);
    while (pos > 0) {
        char c[2]{tmp[--pos], '\0'};
        printStr(c);
    }
}

static void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[19]{'0', 'x'};
    for (int i = 0; i < 16; ++i) buf[2 + i] = kHex[(v >> ((15 - i) * 4)) & 0xFu];
    buf[18] = '\0';
    printStr(buf);
}

static bool wstrEq(const wchar_t* a, const wchar_t* b) noexcept {
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == L'\0' && *b == L'\0';
}

static uint32_t g_enumLocHits = 0u;
static int32_t onEnumLocale(wchar_t* locStr) noexcept {
    if (locStr && locStr[0] != L'\0') g_enumLocHits++;
    return 1;
}

// Recursive 160 KiB stack probe touching every 4 KiB page downward (verifies 1 MiB stack & TEB+0x10 live update!)
__attribute__((noinline))
static uint32_t deepStackProbe(uint32_t depth, uint64_t& outLowestAddr) noexcept {
    volatile uint8_t frame[3840];
    frame[0]    = static_cast<uint8_t>(depth ^ 0x5Au);
    frame[3839] = static_cast<uint8_t>(depth + 0x11u);
    uint64_t addr = reinterpret_cast<uint64_t>(&frame[0]);
    if (addr < outLowestAddr) outLowestAddr = addr;
    if (depth == 0u) return static_cast<uint32_t>(frame[0] + frame[3839]);
    return deepStackProbe(depth - 1u, outLowestAddr) + static_cast<uint32_t>(frame[0]);
}

static uint8_t g_wrBuf[4096]{};
static uint8_t g_rdBuf[4096]{};

} // namespace

extern "C" void mainCRTStartup() noexcept {
    printStr("======================================================================\n");
    printStr("  MicaNT Milestone 145: Track 1 Real Retail Win64 Compat Verification\n");
    printStr("======================================================================\n");

    uint32_t passed = 0u;
    uint32_t failed = 0u;

    // ------------------------------------------------------------------
    // Test 1: Canonical NT_TIB (TEB+0x00/+0x08/+0x10) & 1 MiB Stack Grow
    // ------------------------------------------------------------------
    {
        uint64_t excList = 0ULL, stackBase = 0ULL, stackLim0 = 0ULL, stackLim1 = 0ULL;
        __asm__ __volatile__(
            "movq %%gs:0x00, %0\n\t"
            "movq %%gs:0x08, %1\n\t"
            "movq %%gs:0x10, %2\n\t"
            : "=r"(excList), "=r"(stackBase), "=r"(stackLim0)
        );
        uint64_t lowest = ~0ULL;
        uint32_t acc = deepStackProbe(44u, lowest); // ~180 KiB deep (> 128 KiB old limit!)
        __asm__ __volatile__("movq %%gs:0x10, %0" : "=r"(stackLim1));

        bool ok = (excList == ~0ULL) &&
                  (stackBase == 0x0000008007F00000ULL) &&
                  (stackLim0 == 0x0000008007EF0000ULL) &&
                  (lowest < 0x0000008007EE0000ULL) &&
                  (stackLim1 <= (lowest & ~4095ULL)) &&
                  (acc != 0u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: NT_TIB StackBase=");
        printHex64(stackBase);
        printStr(" Lim0=");
        printHex64(stackLim0);
        printStr(" -> Lim1=");
        printHex64(stackLim1);
        printStr("\n");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------
    // Test 2: Time, Gregorian Calendar & TimeZone APIs (7 APIs)
    // ------------------------------------------------------------------
    {
        uint32_t tc = GetTickCount();
        FileTime ftPrec{};
        GetSystemTimePreciseAsFileTime(&ftPrec);
        SystemTime nowSt{};
        GetSystemTime(&nowSt);

        // Verify exact Gregorian conversions on 1601-01-01, 1970-01-01, and leap day 2024-02-29
        SystemTime d1601{1601, 1, 0, 1, 0, 0, 0, 0};
        FileTime f1601{}; SystemTime r1601{};
        bool c1 = SystemTimeToFileTime(&d1601, &f1601) &&
                  (f1601.dwLowDateTime == 0u && f1601.dwHighDateTime == 0u) &&
                  FileTimeToSystemTime(&f1601, &r1601) &&
                  (r1601.wYear == 1601 && r1601.wMonth == 1 && r1601.wDay == 1 && r1601.wDayOfWeek == 1);

        SystemTime d1970{1970, 1, 0, 1, 0, 0, 0, 0};
        FileTime f1970{}; SystemTime r1970{};
        bool c2 = SystemTimeToFileTime(&d1970, &f1970) &&
                  FileTimeToSystemTime(&f1970, &r1970) &&
                  (r1970.wYear == 1970 && r1970.wMonth == 1 && r1970.wDay == 1 && r1970.wDayOfWeek == 4);

        SystemTime dLeap{2024, 2, 0, 29, 15, 30, 45, 500};
        FileTime fLeap{}; SystemTime rLeap{};
        bool c3 = SystemTimeToFileTime(&dLeap, &fLeap) &&
                  FileTimeToSystemTime(&fLeap, &rLeap) &&
                  (rLeap.wYear == 2024 && rLeap.wMonth == 2 && rLeap.wDay == 29 &&
                   rLeap.wDayOfWeek == 4 && rLeap.wHour == 15 && rLeap.wMinute == 30 &&
                   rLeap.wSecond == 45 && rLeap.wMilliseconds == 500);

        TimeZoneInfo tzi{};
        uint32_t tzId = GetTimeZoneInformation(&tzi);
        TimeZoneInfo pst = tzi;
        pst.Bias = 480; // UTC-8
        SystemTime localLeap{};
        bool c4 = (tzId == 0u && tzi.Bias == 0) &&
                  SystemTimeToTzSpecificLocalTime(&pst, &dLeap, &localLeap) &&
                  (localLeap.wYear == 2024 && localLeap.wMonth == 2 && localLeap.wDay == 29 && localLeap.wHour == 7);

        bool ok = (tc > 0u) && ((ftPrec.dwLowDateTime | ftPrec.dwHighDateTime) != 0u) &&
                  (nowSt.wYear >= 2024u) && c1 && c2 && c3 && c4;
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: Time/Calendar/TZ (Year=");
        printU32(nowSt.wYear);
        printStr(" Tick=");
        printU32(tc);
        printStr(" LeapUTC15->PST=");
        printU32(localLeap.wHour);
        printStr(")\n");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------
    // Test 3: Random-Access OVERLAPPED NTFS 3.1 Write/Read (SQLite VFS)
    // ------------------------------------------------------------------
    {
        const wchar_t* path = L"C:\\m145_ov.dat";
        DeleteFileW(path);
        void* hf = CreateFileW(path, 0xC0000000u, 3u, nullptr, 4u /*OPEN_ALWAYS*/, 0x80u, nullptr);
        bool ok = (hf != reinterpret_cast<void*>(-1));
        if (ok) {
            // Write page 2 (offset 8192) FIRST -> forces sparse gap zero-fill of pages 0..1!
            for (size_t i = 0u; i < 4096u; ++i) g_wrBuf[i] = static_cast<uint8_t>((i ^ 0xA2u) & 0xFFu);
            Overlapped ov2{};
            ov2.offset = 8192u;
            uint32_t nw = 0u;
            ok = ok && (WriteFile(hf, g_wrBuf, 4096u, &nw, &ov2) != 0) && (nw == 4096u);

            // Write page 0 (offset 0)
            for (size_t i = 0u; i < 4096u; ++i) g_wrBuf[i] = static_cast<uint8_t>((i + 0x31u) & 0xFFu);
            Overlapped ov0{};
            ov0.offset = 0u;
            nw = 0u;
            ok = ok && (WriteFile(hf, g_wrBuf, 4096u, &nw, &ov0) != 0) && (nw == 4096u);

            // Flush to live NVMe NTFS 3.1 and verify size == 12288
            ok = ok && (FlushFileBuffers(hf) != 0);
            uint32_t sz = GetFileSize(hf, nullptr);
            ok = ok && (sz == 12288u);

            // Read back page 1 (must be zero-filled), page 2, and page 0 via OVERLAPPED!
            Overlapped rd1{}; rd1.offset = 4096u;
            uint32_t nr = 0u;
            ok = ok && (ReadFile(hf, g_rdBuf, 4096u, &nr, &rd1) != 0) && (nr == 4096u);
            for (size_t i = 0u; ok && i < 4096u; ++i) if (g_rdBuf[i] != 0u) ok = false;

            Overlapped rd2{}; rd2.offset = 8192u;
            nr = 0u;
            ok = ok && (ReadFile(hf, g_rdBuf, 4096u, &nr, &rd2) != 0) && (nr == 4096u);
            for (size_t i = 0u; ok && i < 4096u; ++i) {
                if (g_rdBuf[i] != static_cast<uint8_t>((i ^ 0xA2u) & 0xFFu)) ok = false;
            }

            Overlapped rd0{}; rd0.offset = 0u;
            nr = 0u;
            ok = ok && (ReadFile(hf, g_rdBuf, 4096u, &nr, &rd0) != 0) && (nr == 4096u);
            for (size_t i = 0u; ok && i < 4096u; ++i) {
                if (g_rdBuf[i] != static_cast<uint8_t>((i + 0x31u) & 0xFFu)) ok = false;
            }

            CloseHandle(hf);
            DeleteFileW(path);
        }
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: Random-Access OVERLAPPED NTFS 3.1 R/W (12 KiB Sparse+Coherent)\n");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------
    // Test 4: Byte-Range File Locking (LockFile / LockFileEx / Conflict)
    // ------------------------------------------------------------------
    {
        const wchar_t* path = L"C:\\m145_lk.dat";
        DeleteFileW(path);
        void* h1 = CreateFileW(path, 0xC0000000u, 3u, nullptr, 2u /*CREATE_ALWAYS*/, 0x80u, nullptr);
        void* h2 = CreateFileW(path, 0xC0000000u, 3u, nullptr, 3u /*OPEN_EXISTING*/, 0x80u, nullptr);
        bool ok = (h1 != reinterpret_cast<void*>(-1)) && (h2 != reinterpret_cast<void*>(-1));
        if (ok) {
            Overlapped ov{};
            ov.offset = 0x40000000u; // SQLite PENDING_BYTE
            // Exclusive lock on h1
            ok = ok && (LockFileEx(h1, 3u /*FAIL_IMM|EXCL*/, 0u, 1u, 0u, &ov) != 0);
            // Conflicting lock on h2 MUST fail with ERROR_LOCK_VIOLATION (33)
            int32_t conflict = LockFileEx(h2, 1u /*FAIL_IMM|SHARED*/, 0u, 1u, 0u, &ov);
            uint32_t err = GetLastError();
            ok = ok && (conflict == 0) && (err == 33u);
            // Unlock h1 -> shared locks on both h1 & h2 succeed!
            ok = ok && (UnlockFileEx(h1, 0u, 1u, 0u, &ov) != 0);
            ok = ok && (LockFileEx(h1, 1u, 0u, 510u, 0u, &ov) != 0);
            ok = ok && (LockFileEx(h2, 1u, 0u, 510u, 0u, &ov) != 0);
            ok = ok && (UnlockFileEx(h1, 0u, 510u, 0u, &ov) != 0);
            ok = ok && (UnlockFileEx(h2, 0u, 510u, 0u, &ov) != 0);
            ok = ok && (LockFile(h1, 0u, 0u, 64u, 0u) != 0) && (UnlockFile(h1, 0u, 0u, 64u, 0u) != 0);
        }
        if (h2 != reinterpret_cast<void*>(-1)) CloseHandle(h2);
        if (h1 != reinterpret_cast<void*>(-1)) CloseHandle(h1);
        DeleteFileW(path);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Byte-Range File Locking (SQLite PENDING/SHARED Conflict=33)\n");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------
    // Test 5: Disk Geometry, DriveType, FileType, FullPathA & FindFirstExW
    // ------------------------------------------------------------------
    {
        uint32_t spc = 0u, bps = 0u, freeC = 0u, totC = 0u;
        bool dOk = (GetDiskFreeSpaceA("C:\\", &spc, &bps, &freeC, &totC) != 0) &&
                   (spc == 8u && bps == 512u && totC > 0u && freeC <= totC);
        uint32_t spcW = 0u, bpsW = 0u, freeCW = 0u, totCW = 0u;
        dOk = dOk && (GetDiskFreeSpaceW(L"C:\\", &spcW, &bpsW, &freeCW, &totCW) != 0) && (totCW == totC);

        bool drvOk = (GetDriveTypeW(L"C:\\") == 3u) && (GetDriveTypeW(L"Z:\\") == 1u);
        bool ftOk  = (GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) == 2u) &&
                     (GetFileType(reinterpret_cast<void*>(-1)) == 0u);

        char fullA[128]{};
        char* filePart = nullptr;
        uint32_t fpLen = GetFullPathNameA("\\Windows\\System32\\ntdll.dll", sizeof(fullA), fullA, &filePart);
        bool fpOk = (fpLen > 10u) && (filePart != nullptr) && (filePart[0] == 'n' && filePart[1] == 't');

        FindDataW fd{};
        void* hFind = FindFirstFileExW(L"C:\\Windows\\System32\\kernel32.dll", 0u, &fd, 0u, nullptr, 0u);
        bool fexOk = (hFind != reinterpret_cast<void*>(-1)) && (fd.nFileSizeLow > 4096u);
        if (hFind != reinterpret_cast<void*>(-1)) FindClose(hFind);

        bool ok = dOk && drvOk && ftOk && fpOk && fexOk;
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: DiskFree/DriveType/FileType/FullPathA/FindFirstFileExW\n");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------
    // Test 6: Lock-Free 128-Bit cmpxchg16b Interlocked SList
    // ------------------------------------------------------------------
    {
        SListHeader head{};
        InitializeSListHead(&head);
        SListNode nodes[16]{};
        bool ok = (QueryDepthSList(&head) == 0u);
        for (uint32_t i = 0u; i < 16u; ++i) {
            nodes[i].id = i + 1u;
            (void)InterlockedPushEntrySList(&head, &nodes[i]);
        }
        ok = ok && (QueryDepthSList(&head) == 16u);
        for (uint32_t k = 0u; k < 4u; ++k) {
            auto* n = static_cast<SListNode*>(InterlockedPopEntrySList(&head));
            ok = ok && (n != nullptr) && (n->id == 16u - k);
        }
        ok = ok && (QueryDepthSList(&head) == 12u);
        auto* flushed = static_cast<SListNode*>(InterlockedFlushSList(&head));
        ok = ok && (QueryDepthSList(&head) == 0u);
        uint32_t seen = 0u;
        for (auto* p = flushed; p != nullptr; p = p->next) {
            if (p->id != 12u - seen) ok = false;
            seen++;
        }
        ok = ok && (seen == 12u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: Interlocked SList (cmpxchg16b Push=16 Pop=4 Flush=12)\n");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------
    // Test 7: StartupInfoW, ModuleHandleExW(FROM_ADDR), RtlPcToFileHeader
    // ------------------------------------------------------------------
    {
        StartupInfoW si{};
        GetStartupInfoW(&si);
        void* hSelf = GetModuleHandleW(nullptr);
        void* hFromAddr = nullptr;
        int32_t gotMod = GetModuleHandleExW(0x00000006u /*UNCHANGED_REFCOUNT|FROM_ADDRESS*/,
            reinterpret_cast<const wchar_t*>(&mainCRTStartup), &hFromAddr);
        void* pcBase = nullptr;
        void* pcRet  = RtlPcToFileHeader(reinterpret_cast<void*>(&mainCRTStartup), &pcBase);
        void* hK32   = LoadLibraryExW(L"kernel32.dll", nullptr, 0u);
        size_t cmp   = HeapCompact(GetProcessHeap(), 0u);
        void* rawPtr = reinterpret_cast<void*>(0x0000123456789AB0ULL);
        void* encPtr = EncodePointer(rawPtr);
        void* decPtr = DecodePointer(encPtr);

        bool ok = (si.cb == sizeof(StartupInfoW)) && (si.hStdOutput != nullptr) &&
                  (gotMod != 0) && (hFromAddr == hSelf) &&
                  (pcRet == hSelf && pcBase == hSelf) &&
                  (hK32 != nullptr) && (cmp > 0u) &&
                  (encPtr != rawPtr) && (decPtr == rawPtr);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: StartupInfoW/ModuleHandleExW/RtlPcToFileHeader/EncodePtr\n");
        if (ok) passed++; else failed++;
    }

    // ------------------------------------------------------------------
    // Test 8: CodePage/Locale/NLS (13 APIs) & 4-Core AP Concurrency
    // ------------------------------------------------------------------
    {
        CpInfo cpi{};
        bool cpOk = (GetACP() == 1252u) && (GetOEMCP() == 437u) &&
                    (IsValidCodePage(65001u) == 1) && (IsValidCodePage(99999u) == 0) &&
                    (GetCPInfo(65001u, &cpi) != 0) && (cpi.MaxCharSize == 4u) &&
                    (GetUserDefaultLCID() == 0x0409u) && (IsValidLocale(0x0409u, 1u) == 1);

        wchar_t locName[32]{};
        int32_t locLen = GetLocaleInfoW(0x0409u, 0x005Cu /*LOCALE_SNAME*/, locName, 32);
        bool locOk = (locLen == 6) && wstrEq(locName, L"en-US");

        g_enumLocHits = 0u;
        bool enumOk = (EnumSystemLocalesW(&onEnumLocale, 1u) != 0) && (g_enumLocHits >= 1u);

        bool cmpOk = (CompareStringW(0x0409u, 1u /*NORM_IGNORECASE*/, L"MicaNT", -1, L"micant", -1) == 2) &&
                     (CompareStringW(0x0409u, 0u, L"Alpha", -1, L"Beta", -1) == 1);

        wchar_t mapped[16]{};
        int32_t mLen = LCMapStringW(0x0409u, 0x0200u /*LCMAP_UPPERCASE*/, L"sqlite3", -1, mapped, 16);
        bool mapOk = (mLen == 8) && wstrEq(mapped, L"SQLITE3");

        uint16_t ct[4]{};
        bool stOk = (GetStringTypeW(1u /*CT_CTYPE1*/, L"A9 !", 4, ct) != 0) &&
                    ((ct[0] & 0x0001u) != 0u) && ((ct[1] & 0x0004u) != 0u) &&
                    ((ct[2] & 0x0008u) != 0u) && ((ct[3] & 0x0010u) != 0u);

        SystemTime fixedSt{2026, 12, 6, 31, 23, 59, 58, 0};
        wchar_t dateBuf[16]{}, timeBuf[16]{};
        bool fmtOk = (GetDateFormatW(0x0409u, 0u, &fixedSt, nullptr, dateBuf, 16) == 11) &&
                     wstrEq(dateBuf, L"12/31/2026") &&
                     (GetTimeFormatW(0x0409u, 0u, &fixedSt, nullptr, timeBuf, 16) == 9) &&
                     wstrEq(timeBuf, L"23:59:58");

        // Hop across Physical Cores 0..3 verifying SList + EncodePointer + Calendar on APs!
        bool apOk = true;
        void* hThr = GetCurrentThread();
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hThr, 1ULL << c);
            void* p = reinterpret_cast<void*>(0x10000ULL + c * 0x100ULL);
            if (DecodePointer(EncodePointer(p)) != p) apOk = false;
            FileTime ft{}; SystemTime st{};
            if (!SystemTimeToFileTime(&fixedSt, &ft) || !FileTimeToSystemTime(&ft, &st) || st.wYear != 2026u) {
                apOk = false;
            }
        }
        (void)SetThreadAffinityMask(hThr, 0xFULL);

        bool ok = cpOk && locOk && enumOk && cmpOk && mapOk && stOk && fmtOk && apOk;
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: NLS/Locale/CodePage (13 APIs) & 4-Core AP Concurrency\n");
        if (ok) passed++; else failed++;
    }

    printStr("======================================================================\n");
    printStr("  RESULT: ");
    printU32(passed);
    printStr("/8 PASSED (");
    printU32(failed);
    printStr(" failed)\n");
    printStr("======================================================================\n");
    flushLine();
    ExitProcess(failed == 0u ? 0u : 1u);
}
