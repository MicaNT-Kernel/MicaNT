/**
 * @file win32_compat146_test.cpp
 * @brief Milestone 146: Track 1 Retail Win64 Archiver & Multi-DLL Compatibility Verification Suite
 *        (8 Freestanding Clean-Room Tests, 0 Direct Syscalls — Dynamic IAT to kernel32/msvcrt/oleaut32/advapi32/user32).
 *
 * Verifies every clean-room Win32/MSVCRT/OLEAUT32/ADVAPI32/USER32 capability unlocked in M146:
 *   Test 1: oleaut32.dll canonical Windows ordinal ABI (#2/#4/#6/#7/#9/#10/#149/#150 via GetProcAddress(MAKEINTRESOURCEA))
 *   Test 2: msvcrt.dll _iob[0..2] data export, wcsstr, _get_osfhandle, _isatty, ?terminate@@YAXXZ & ??1type_info@@UEAA@XZ
 *   Test 3: msvcrt.dll _beginthreadex real SMP multi-threaded worker execution + join + exit code
 *   Test 4: advapi32.dll SystemFunction036 (ChaCha20 CSPRNG), LookupPrivilegeValueW, GetFileSecurityW & SetFileSecurityW
 *   Test 5: user32.dll CharUpperW (both IS_INTRESOURCE single-char AND in-place string) & CharPrevExA (SBCS + UTF-8)
 *   Test 6: kernel32.dll GetVersion, GetLargePageMinimum, SetFileApisToOEM, CompareFileTime, Local/DOS FileTime roundtrip
 *   Test 7: kernel32.dll GetLogicalDriveStringsW, FindFirstStreamW/FindNextStreamW & MoveFileWithProgressW on live NTFS 3.1
 *   Test 8: Live NTFS 3.1 > 64 KiB (96 KiB) WriteFile -> Cc flush/detach -> ReadFile bit-exact CRC verification & cleanup
 */

#include <cstdint>
#include <cstddef>

extern "C" {

struct FileTime {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
};

struct Luid {
    uint32_t lowPart;
    int32_t  highPart;
};

struct Win32FindStreamData {
    int64_t StreamSize;
    wchar_t cStreamName[296];
};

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

struct Variant24 {
    uint16_t vt;
    uint16_t r1, r2, r3;
    uint64_t data[2];
};

// --- kernel32.dll IAT ---
__declspec(dllimport) void*     GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t   WriteFile(void* hFile, const void* lpBuf, uint32_t nLen, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t   ReadFile(void* hFile, void* lpBuf, uint32_t nLen, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void*     CreateFileW(const wchar_t* lpName, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t   CloseHandle(void* hObj) noexcept;
__declspec(dllimport) int32_t   DeleteFileW(const wchar_t* lpName) noexcept;
__declspec(dllimport) uint32_t  GetLastError() noexcept;
__declspec(dllimport) void      ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) void*     LoadLibraryA(const char* lpName) noexcept;
__declspec(dllimport) void*     GetProcAddress(void* hMod, const char* lpProcName) noexcept;
__declspec(dllimport) uint32_t  WaitForSingleObject(void* hHandle, uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t   GetExitCodeThread(void* hThread, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) void*     VirtualAlloc(void* addr, size_t sz, uint32_t type, uint32_t prot) noexcept;
__declspec(dllimport) int32_t   VirtualFree(void* addr, size_t sz, uint32_t type) noexcept;

// M146 kernel32 exports
__declspec(dllimport) uint32_t  GetVersion() noexcept;
__declspec(dllimport) size_t    GetLargePageMinimum() noexcept;
__declspec(dllimport) void      SetFileApisToOEM() noexcept;
__declspec(dllimport) int32_t   CompareFileTime(const FileTime* ft1, const FileTime* ft2) noexcept;
__declspec(dllimport) int32_t   FileTimeToLocalFileTime(const FileTime* ft, FileTime* lft) noexcept;
__declspec(dllimport) int32_t   LocalFileTimeToFileTime(const FileTime* lft, FileTime* ft) noexcept;
__declspec(dllimport) int32_t   FileTimeToDosDateTime(const FileTime* ft, uint16_t* fatDate, uint16_t* fatTime) noexcept;
__declspec(dllimport) int32_t   DosDateTimeToFileTime(uint16_t fatDate, uint16_t fatTime, FileTime* ft) noexcept;
__declspec(dllimport) int32_t   MoveFileWithProgressW(const wchar_t* src, const wchar_t* dst, void* cb, void* data, uint32_t flags) noexcept;
__declspec(dllimport) void*     FindFirstStreamW(const wchar_t* file, uint32_t level, void* data, uint32_t flags) noexcept;
__declspec(dllimport) int32_t   FindNextStreamW(void* hFind, void* data) noexcept;
__declspec(dllimport) int32_t   FindClose(void* hFind) noexcept;
__declspec(dllimport) uint32_t  GetLogicalDriveStringsW(uint32_t nBufLen, wchar_t* lpBuf) noexcept;

// M146 msvcrt exports
__declspec(dllimport) MsvcrtIobuf _iob[3];
__declspec(dllimport) const wchar_t* wcsstr(const wchar_t* hay, const wchar_t* needle) noexcept;
__declspec(dllimport) intptr_t  _get_osfhandle(int32_t fd) noexcept;
__declspec(dllimport) int32_t   _isatty(int32_t fd) noexcept;
__declspec(dllimport) uintptr_t _beginthreadex(void* sec, uint32_t stk, uint32_t (*fn)(void*), void* arg, uint32_t fl, uint32_t* tid) noexcept;

// M146 advapi32 exports
__declspec(dllimport) uint8_t   SystemFunction036(void* buf, uint32_t len) noexcept;
__declspec(dllimport) int32_t   LookupPrivilegeValueW(const wchar_t* sys, const wchar_t* name, Luid* luid) noexcept;
__declspec(dllimport) int32_t   GetFileSecurityW(const wchar_t* file, uint32_t info, void* sd, uint32_t len, uint32_t* need) noexcept;
__declspec(dllimport) int32_t   SetFileSecurityW(const wchar_t* file, uint32_t info, void* sd) noexcept;

// M146 user32 exports
__declspec(dllimport) wchar_t*  CharUpperW(wchar_t* lpsz) noexcept;
__declspec(dllimport) char*     CharPrevExA(uint16_t cp, const char* start, const char* cur, uint32_t flags) noexcept;

// Freestanding helpers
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

static void PrintStr(const char* s) noexcept {
    uint32_t len = 0u;
    while (s[len]) ++len;
    uint32_t w = 0u;
    WriteFile(GetStdHandle(static_cast<uint32_t>(-11)), s, len, &w, nullptr);
}

static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

struct WorkerCtx {
    volatile uint32_t input;
    volatile uint32_t output;
};

static uint32_t SmpWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<WorkerCtx*>(param);
    uint32_t acc = ctx->input;
    for (uint32_t i = 1u; i <= 64u; ++i) acc += i;
    ctx->output = acc;
    return 0x1460u;
}

void mainCRTStartup() noexcept {
    PrintStr("[M146-Compat] Starting Track 1 7-Zip/Multi-DLL Compatibility Suite (8 Tests)...\r\n");
    int passed = 0;

    // --- Test 1: oleaut32.dll canonical Windows ordinal ABI (#2/#4/#6/#7/#9/#10/#149/#150) ---
    {
        bool ok = false;
        void* hOa = LoadLibraryA("oleaut32.dll");
        if (hOa) {
            using SysAllocStrFn     = wchar_t* (*)(const wchar_t*);
            using SysAllocStrLenFn  = wchar_t* (*)(const wchar_t*, uint32_t);
            using SysFreeStrFn      = void (*)(wchar_t*);
            using SysStrLenFn       = uint32_t (*)(wchar_t*);
            using VarClearFn        = int32_t (*)(Variant24*);
            using VarCopyFn         = int32_t (*)(Variant24*, const Variant24*);
            using SysStrByteLenFn   = uint32_t (*)(wchar_t*);
            using SysAllocByteLenFn = wchar_t* (*)(const char*, uint32_t);

            auto pAlloc     = reinterpret_cast<SysAllocStrFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(2)));
            auto pAllocLen  = reinterpret_cast<SysAllocStrLenFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(4)));
            auto pFree      = reinterpret_cast<SysFreeStrFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(6)));
            auto pStrLen    = reinterpret_cast<SysStrLenFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(7)));
            auto pVarClear  = reinterpret_cast<VarClearFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(9)));
            auto pVarCopy   = reinterpret_cast<VarCopyFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(10)));
            auto pByteLen   = reinterpret_cast<SysStrByteLenFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(149)));
            auto pAllocByte = reinterpret_cast<SysAllocByteLenFn>(GetProcAddress(hOa, reinterpret_cast<const char*>(150)));

            if (pAlloc && pAllocLen && pFree && pStrLen && pVarClear && pVarCopy && pByteLen && pAllocByte) {
                wchar_t* b1 = pAlloc(L"MicaNT-7z");
                wchar_t* b2 = pAllocLen(L"ABCDEF", 4u);
                wchar_t* b3 = pAllocByte("RAW8BYTE", 8u);
                bool bstrOk = (b1 && pStrLen(b1) == 9u && pByteLen(b1) == 18u &&
                               b2 && pStrLen(b2) == 4u && WStrEq(b2, L"ABCD") &&
                               b3 && pByteLen(b3) == 8u);
                Variant24 vSrc{}; vSrc.vt = 8u /*VT_BSTR*/; vSrc.data[0] = reinterpret_cast<uint64_t>(b1);
                Variant24 vDst{}; vDst.vt = 0u;
                bool varOk = (pVarCopy(&vDst, &vSrc) == 0 && vDst.vt == 8u &&
                              vDst.data[0] != vSrc.data[0] &&
                              WStrEq(reinterpret_cast<const wchar_t*>(vDst.data[0]), L"MicaNT-7z"));
                (void)pVarClear(&vDst);
                (void)pVarClear(&vSrc); // frees b1
                pFree(b2);
                pFree(b3);
                ok = bstrOk && varOk && (vDst.vt == 0u);
            }
        }
        if (ok) { ++passed; PrintStr("  [PASS] Test 1: oleaut32.dll Canonical Ordinals (#2/#4/#6/#7/#9/#10/#149/#150)\r\n"); }
        else    { PrintStr("  [FAIL] Test 1: oleaut32.dll Canonical Ordinals\r\n"); }
    }

    // --- Test 2: msvcrt.dll _iob, wcsstr, _get_osfhandle, _isatty, mangled C++ exports ---
    {
        void* hCrt = LoadLibraryA("msvcrt.dll");
        void* pTerm = hCrt ? GetProcAddress(hCrt, "?terminate@@YAXXZ") : nullptr;
        void* pTi   = hCrt ? GetProcAddress(hCrt, "??1type_info@@UEAA@XZ") : nullptr;
        void* pSeh  = hCrt ? GetProcAddress(hCrt, "__C_specific_handler") : nullptr;
        void* pCxx  = hCrt ? GetProcAddress(hCrt, "__CxxFrameHandler") : nullptr;
        void* pThr  = hCrt ? GetProcAddress(hCrt, "_CxxThrowException") : nullptr;
        void* pPur  = hCrt ? GetProcAddress(hCrt, "_purecall") : nullptr;
        const wchar_t* hit = wcsstr(L"MicaNT-Sovereign-7Zip", L"Sovereign");
        intptr_t hOut = _get_osfhandle(1);
        bool ok = (_iob[0]._file == 0 && _iob[1]._file == 1 && _iob[2]._file == 2) &&
                  (hit && hit[0] == L'S') &&
                  (hOut != -1 && hOut != 0) &&
                  (_isatty(1) == 1 && _isatty(99) == 0) &&
                  (pTerm && pTi && pSeh && pCxx && pThr && pPur);
        if (ok) { ++passed; PrintStr("  [PASS] Test 2: msvcrt.dll _iob, wcsstr, _get_osfhandle, _isatty & C++ EH Exports\r\n"); }
        else    { PrintStr("  [FAIL] Test 2: msvcrt.dll Runtime Exports\r\n"); }
    }

    // --- Test 3: msvcrt.dll _beginthreadex real SMP thread execution ---
    {
        WorkerCtx wctx{ 100u, 0u };
        uint32_t tid = 0u;
        uintptr_t hTh = _beginthreadex(nullptr, 0u, &SmpWorkerFn, &wctx, 0u, &tid);
        bool ok = false;
        if (hTh != 0u) {
            uint32_t wr = WaitForSingleObject(reinterpret_cast<void*>(hTh), 5000u);
            uint32_t ec = 0u;
            (void)GetExitCodeThread(reinterpret_cast<void*>(hTh), &ec);
            (void)CloseHandle(reinterpret_cast<void*>(hTh));
            // 100 + sum(1..64) = 100 + 2080 = 2180
            ok = (wr == 0u && tid != 0u && wctx.output == 2180u && ec == 0x1460u);
        }
        if (ok) { ++passed; PrintStr("  [PASS] Test 3: msvcrt.dll _beginthreadex Live SMP Thread Spawn & Join\r\n"); }
        else    { PrintStr("  [FAIL] Test 3: msvcrt.dll _beginthreadex\r\n"); }
    }

    // --- Test 4: advapi32.dll SystemFunction036, LookupPrivilegeValueW, Get/SetFileSecurityW ---
    {
        uint8_t rnd[32]{};
        uint8_t okRnd = SystemFunction036(rnd, sizeof(rnd));
        uint32_t nonZero = 0u;
        for (size_t i = 0u; i < sizeof(rnd); ++i) if (rnd[i] != 0u) ++nonZero;

        Luid lLock{}, lSec{}, lBad{};
        int32_t p1 = LookupPrivilegeValueW(nullptr, L"SeLockMemoryPrivilege", &lLock);
        int32_t p2 = LookupPrivilegeValueW(nullptr, L"SeSecurityPrivilege", &lSec);
        int32_t p3 = LookupPrivilegeValueW(nullptr, L"SeNonExistentPrivilege99", &lBad);

        uint32_t need = 0u;
        int32_t g1 = GetFileSecurityW(L"C:\\README.txt", 4u, nullptr, 0u, &need);
        uint8_t sdBuf[64]{};
        int32_t g2 = GetFileSecurityW(L"C:\\README.txt", 4u, sdBuf, sizeof(sdBuf), &need);
        int32_t s1 = SetFileSecurityW(L"C:\\README.txt", 4u, sdBuf);

        bool ok = (okRnd == 1u && nonZero >= 16u) &&
                  (p1 == 1 && lLock.lowPart == 4u && p2 == 1 && lSec.lowPart == 8u && p3 == 0) &&
                  (g1 == 0 && need == 20u && g2 == 1 && sdBuf[0] == 1u && s1 == 1);
        if (ok) { ++passed; PrintStr("  [PASS] Test 4: advapi32.dll SystemFunction036, LookupPrivilegeValueW & FileSecurityW\r\n"); }
        else    { PrintStr("  [FAIL] Test 4: advapi32.dll Security APIs\r\n"); }
    }

    // --- Test 5: user32.dll CharUpperW (single-char + in-place string) & CharPrevExA ---
    {
        wchar_t chUp = static_cast<wchar_t>(reinterpret_cast<uintptr_t>(CharUpperW(reinterpret_cast<wchar_t*>(static_cast<uintptr_t>(L'q')))));
        wchar_t buf[16] = L"Mica7z_test";
        wchar_t* ret = CharUpperW(buf);
        const char* sbcs = "ABC";
        char* prev1 = CharPrevExA(1252u, sbcs, sbcs + 2, 0u);
        const char utf8[5] = { 'A', static_cast<char>(0xC3), static_cast<char>(0xA9), 'B', '\0' }; // "AéB"
        char* prevUtf = CharPrevExA(65001u, utf8, utf8 + 3, 0u);
        bool ok = (chUp == L'Q') &&
                  (ret == buf && WStrEq(buf, L"MICA7Z_TEST")) &&
                  (prev1 == sbcs + 1) &&
                  (prevUtf == utf8 + 1);
        if (ok) { ++passed; PrintStr("  [PASS] Test 5: user32.dll CharUpperW (Char+String) & CharPrevExA (SBCS+UTF-8)\r\n"); }
        else    { PrintStr("  [FAIL] Test 5: user32.dll Character APIs\r\n"); }
    }

    // --- Test 6: kernel32.dll Version, LargePage, OEM, Compare/Local/DOS FileTime ---
    {
        SetFileApisToOEM();
        uint32_t ver = GetVersion();
        size_t lpMin = GetLargePageMinimum();

        // 2026-06-15 14:30:20 -> FAT date = ((2026-1980)<<9)|(6<<5)|15, FAT time = (14<<11)|(30<<5)|(20>>1)
        uint16_t fatD = static_cast<uint16_t>(((2026u - 1980u) << 9) | (6u << 5) | 15u);
        uint16_t fatT = static_cast<uint16_t>((14u << 11) | (30u << 5) | (20u >> 1));
        FileTime ft1{}, ftLoc{}, ftUtc{};
        uint16_t outD = 0u, outT = 0u;
        bool rtOk = DosDateTimeToFileTime(fatD, fatT, &ft1) != 0 &&
                    FileTimeToLocalFileTime(&ft1, &ftLoc) != 0 &&
                    LocalFileTimeToFileTime(&ftLoc, &ftUtc) != 0 &&
                    CompareFileTime(&ft1, &ftUtc) == 0 &&
                    FileTimeToDosDateTime(&ftUtc, &outD, &outT) != 0 &&
                    outD == fatD && outT == fatT;
        FileTime ft2 = ft1;
        ft2.dwLowDateTime += 100u;
        bool cmpOk = (CompareFileTime(&ft1, &ft2) == -1 && CompareFileTime(&ft2, &ft1) == 1);
        bool ok = ((ver & 0xFFu) == 10u && lpMin == 2u * 1024u * 1024u && rtOk && cmpOk);
        if (ok) { ++passed; PrintStr("  [PASS] Test 6: kernel32.dll Version, LargePage & DOS/Local FileTime Roundtrip\r\n"); }
        else    { PrintStr("  [FAIL] Test 6: kernel32.dll FileTime/Version APIs\r\n"); }
    }

    // --- Test 7: kernel32.dll GetLogicalDriveStringsW, FindFirstStreamW & MoveFileWithProgressW ---
    {
        wchar_t drives[32]{};
        uint32_t dLen = GetLogicalDriveStringsW(32u, drives);
        bool drvOk = (dLen == 8u && drives[0] == L'C' && drives[1] == L':' && drives[2] == L'\\' && drives[3] == L'\0' &&
                      drives[4] == L'E' && drives[5] == L':' && drives[6] == L'\\' && drives[7] == L'\0');

        const wchar_t* srcPath = L"C:\\m146_mv_src.tmp";
        const wchar_t* dstPath = L"C:\\m146_mv_dst.tmp";
        (void)DeleteFileW(srcPath);
        (void)DeleteFileW(dstPath);
        void* h = CreateFileW(srcPath, 0xC0000000u, 3u, nullptr, 2u /*CREATE_ALWAYS*/, 0x80u, nullptr);
        uint32_t wr = 0u;
        const char msg[] = "M146-STREAM-MOVE";
        bool fileOk = (h != reinterpret_cast<void*>(-1) && WriteFile(h, msg, 16u, &wr, nullptr) && wr == 16u);
        if (h != reinterpret_cast<void*>(-1)) CloseHandle(h);

        Win32FindStreamData sd{};
        void* hSt = FindFirstStreamW(srcPath, 0u, &sd, 0u);
        bool stOk = (hSt != reinterpret_cast<void*>(-1) && sd.StreamSize == 16 && WStrEq(sd.cStreamName, L"::$DATA") &&
                     FindNextStreamW(hSt, &sd) == 0 && GetLastError() == 38u && FindClose(hSt) != 0);

        bool mvOk = (MoveFileWithProgressW(srcPath, dstPath, nullptr, nullptr, 1u) != 0);
        Win32FindStreamData sd2{};
        void* hSt2 = FindFirstStreamW(dstPath, 0u, &sd2, 0u);
        if (hSt2 != reinterpret_cast<void*>(-1)) { FindClose(hSt2); } else { mvOk = false; }
        (void)DeleteFileW(dstPath);

        if (drvOk && fileOk && stOk && mvOk) {
            ++passed;
            PrintStr("  [PASS] Test 7: kernel32.dll LogicalDrives, FindFirstStreamW & MoveFileWithProgressW\r\n");
        } else {
            PrintStr("  [FAIL] Test 7: kernel32.dll Streams/Move/Drives\r\n");
        }
    }

    // --- Test 8: Live NTFS 3.1 > 64 KiB (96 KiB) WriteFile -> Cc Detach -> ReadFile Integrity ---
    {
        constexpr uint32_t kBigSize = 98304u; // 96 KiB (crosses 64 KiB Cc VACB boundary!)
        auto* tx = static_cast<uint8_t*>(VirtualAlloc(nullptr, kBigSize, 0x3000u, 0x04u));
        auto* rx = static_cast<uint8_t*>(VirtualAlloc(nullptr, kBigSize, 0x3000u, 0x04u));
        bool ok = false;
        const wchar_t* bigPath = L"C:\\m146_big96k.bin";
        (void)DeleteFileW(bigPath);
        if (tx && rx) {
            for (uint32_t i = 0u; i < kBigSize; ++i) {
                tx[i] = static_cast<uint8_t>(((i * 73u) ^ (i >> 5) ^ 0x5Au) & 0xFFu);
            }
            void* hw = CreateFileW(bigPath, 0xC0000000u, 3u, nullptr, 2u, 0x80u, nullptr);
            if (hw != reinterpret_cast<void*>(-1)) {
                uint32_t w1 = 0u, w2 = 0u;
                // Write 40 KiB (inside Cc), then 56 KiB (crosses 64 KiB -> flush/detach Cc -> direct 256 KiB NTFS DMA!)
                bool wrOk = WriteFile(hw, tx, 40960u, &w1, nullptr) != 0 && w1 == 40960u &&
                            WriteFile(hw, tx + 40960u, kBigSize - 40960u, &w2, nullptr) != 0 && w2 == kBigSize - 40960u;
                CloseHandle(hw);
                if (wrOk) {
                    void* hr = CreateFileW(bigPath, 0x80000000u, 3u, nullptr, 3u, 0x80u, nullptr);
                    if (hr != reinterpret_cast<void*>(-1)) {
                        uint32_t gotTotal = 0u;
                        while (gotTotal < kBigSize) {
                            uint32_t rd = 0u;
                            if (!ReadFile(hr, rx + gotTotal, kBigSize - gotTotal, &rd, nullptr) || rd == 0u) break;
                            gotTotal += rd;
                        }
                        CloseHandle(hr);
                        if (gotTotal == kBigSize) {
                            ok = true;
                            for (uint32_t i = 0u; i < kBigSize; ++i) {
                                if (rx[i] != tx[i]) { ok = false; break; }
                            }
                        }
                    }
                }
            }
        }
        (void)DeleteFileW(bigPath);
        if (tx) VirtualFree(tx, 0u, 0x8000u);
        if (rx) VirtualFree(rx, 0u, 0x8000u);
        if (ok) { ++passed; PrintStr("  [PASS] Test 8: Live NTFS 3.1 96 KiB Cross-Cc-Boundary Write/Read Bit-Exact\r\n"); }
        else    { PrintStr("  [FAIL] Test 8: Live NTFS 3.1 96 KiB Write/Read\r\n"); }
    }

    if (passed == 8) {
        PrintStr("[M146-Compat] ALL 8/8 TESTS PASSED (Track 1 7-Zip/Multi-DLL Compat 100% Verified)!\r\n");
        ExitProcess(0u);
    }
    PrintStr("[M146-Compat] SOME TESTS FAILED!\r\n");
    ExitProcess(1u);
}

} // extern "C"
