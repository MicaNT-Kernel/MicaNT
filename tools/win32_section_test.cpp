/**
 * @file win32_section_test.cpp
 * @brief Sovereign Unmodified-ABI Win32 NT Section Object, Cross-CR3 Shared Memory,
 *        Dual-FS Memory-Mapped File, & Hardware VirtualProtect/VirtualQuery Suite
 *        (C:\Windows\System32\win32_section_test.exe).
 *
 * ZERO MicaNT headers. ZERO inline assembly. ZERO direct syscall instructions.
 * Dynamically imports ONLY standard Windows Win32 APIs from KERNEL32.dll
 * (chaining through NTDLL.dll -> Ring 0 KiSystemCall64):
 *   - CreateFileMappingW / OpenFileMappingW / MapViewOfFile / UnmapViewOfFile
 *   - VirtualAlloc / VirtualProtect / VirtualQuery / VirtualFree
 *   - CreateProcessW / WaitForSingleObject / GetExitCodeProcess
 *   - CreateFileW / WriteFile / CloseHandle
 */

#include <cstdint>
#include <cstddef>

extern "C" {

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct MemoryBasicInfo {
    uint64_t BaseAddress;
    uint64_t AllocationBase;
    uint32_t AllocationProtect;
    uint16_t PartitionId;
    uint16_t Reserved0;
    uint64_t RegionSize;
    uint32_t State;
    uint32_t Protect;
    uint32_t Type;
    uint32_t Reserved1;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* addr, size_t sz, uint32_t allocType, uint32_t protect) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* addr, size_t sz, uint32_t freeType) noexcept;
__declspec(dllimport) int32_t     VirtualProtect(void* addr, size_t sz, uint32_t newProtect, uint32_t* oldProtect) noexcept;
__declspec(dllimport) size_t      VirtualQuery(const void* addr, void* buf, size_t len) noexcept;
__declspec(dllimport) void*       CreateFileMappingW(void* hFile, void* attrs, uint32_t protect, uint32_t maxHi, uint32_t maxLo, const wchar_t* name) noexcept;
__declspec(dllimport) void*       OpenFileMappingW(uint32_t desiredAccess, int32_t inherit, const wchar_t* name) noexcept;
__declspec(dllimport) void*       MapViewOfFile(void* hMap, uint32_t desiredAccess, uint32_t offHi, uint32_t offLo, size_t bytes) noexcept;
__declspec(dllimport) int32_t     UnmapViewOfFile(const void* baseAddr) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmdLine, void* pa, void* ta,
                                                 int32_t inherit, uint32_t flags, void* env, const wchar_t* cwd,
                                                 void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t code) noexcept;

} // extern "C"

namespace {

static constexpr uint32_t STD_OUTPUT_HANDLE       = 0xFFFFFFF5u;
static constexpr uint32_t GENERIC_READ            = 0x80000000u;
static constexpr uint32_t FILE_SHARE_READ         = 0x00000001u;
static constexpr uint32_t OPEN_EXISTING           = 3u;
static constexpr uint32_t FILE_ATTR_NORMAL        = 0x00000080u;
static constexpr uint32_t MEM_COMMIT              = 0x00001000u;
static constexpr uint32_t MEM_RESERVE             = 0x00002000u;
static constexpr uint32_t MEM_RELEASE             = 0x00008000u;
static constexpr uint32_t MEM_PRIVATE             = 0x00020000u;
static constexpr uint32_t MEM_MAPPED              = 0x00040000u;
static constexpr uint32_t PAGE_READONLY           = 0x00000002u;
static constexpr uint32_t PAGE_READWRITE          = 0x00000004u;
static constexpr uint32_t PAGE_EXECUTE_READ       = 0x00000020u;
static constexpr uint32_t FILE_MAP_WRITE          = 0x00000002u;
static constexpr uint32_t FILE_MAP_READ           = 0x00000004u;
static constexpr uint32_t FILE_MAP_ALL_ACCESS     = 0x000F001Fu;
static constexpr uint32_t INFINITE_TIMEOUT        = 0xFFFFFFFFu;
static constexpr uint32_t SHM_MAGIC               = 0x4D494341u; // "MICA"
static constexpr uint64_t PAGE1_SENTINEL          = 0xCAFEBABE12345678ULL;

struct SharedIpcBlock {
    uint32_t magic;
    uint32_t parentPid;
    uint32_t childPid;
    uint32_t reqLen;
    uint32_t reqCrc32;
    uint32_t repLen;
    uint32_t repCrc32;
    uint32_t state; // 1 = request ready, 2 = child replied
    char     reqMsg[64];
    char     repMsg[64];
};

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool ContainsSubstr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    size_t nl = StrLen(needle);
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (j < nl && hay[i + j] == needle[j]) ++j;
        if (j == nl) return true;
    }
    return false;
}

static uint32_t ComputeCrc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

static void AppendStr(char* dst, size_t cap, const char* src) noexcept {
    size_t d = StrLen(dst);
    for (size_t i = 0; src && src[i] && d + 1 < cap; ++i) dst[d++] = src[i];
    dst[d] = '\0';
}

static void AppendU64(char* dst, size_t cap, uint64_t v) noexcept {
    char tmp[24];
    size_t n = 0;
    if (v == 0) tmp[n++] = '0';
    else {
        while (v > 0 && n < 22) { tmp[n++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    }
    char rev[24];
    for (size_t i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    AppendStr(dst, cap, rev);
}

static void AppendHex32(char* dst, size_t cap, uint32_t v) noexcept {
    const char hex[] = "0123456789ABCDEF";
    char s[11]; s[0] = '0'; s[1] = 'x';
    for (int i = 0; i < 8; ++i) s[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    s[10] = '\0';
    AppendStr(dst, cap, s);
}

static void AppendHex64(char* dst, size_t cap, uint64_t v) noexcept {
    const char hex[] = "0123456789ABCDEF";
    char s[19]; s[0] = '0'; s[1] = 'x';
    for (int i = 0; i < 16; ++i) s[2 + i] = hex[(v >> (60 - i * 4)) & 0xFu];
    s[18] = '\0';
    AppendStr(dst, cap, s);
}

static void PrintLine(void* hOut, const char* s) noexcept {
    char buf[220];
    size_t n = 0;
    while (s[n] && n + 3 < sizeof(buf)) { buf[n] = s[n]; ++n; }
    buf[n++] = '\r'; buf[n++] = '\n';
    uint32_t w = 0;
    WriteFile(hOut, buf, static_cast<uint32_t>(n), &w, nullptr);
}

static int RunChildMode(void* hOut, uint32_t myPid) noexcept {
    void* hMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, L"Global\\MicaNtSec32");
    if (!hMap) {
        PrintLine(hOut, "[sec_child] FAIL: OpenFileMappingW(Global\\MicaNtSec32) returned NULL");
        return 11;
    }
    void* view = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!view) {
        PrintLine(hOut, "[sec_child] FAIL: MapViewOfFile returned NULL");
        CloseHandle(hMap);
        return 12;
    }

    MemoryBasicInfo mbi{};
    if (VirtualQuery(view, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || mbi.Type != MEM_MAPPED ||
        mbi.Protect != PAGE_READWRITE || mbi.RegionSize != 8192) {
        PrintLine(hOut, "[sec_child] FAIL: VirtualQuery mismatch on mapped view");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        return 13;
    }

    auto* blk = static_cast<SharedIpcBlock*>(view);
    uint32_t checkCrc = ComputeCrc32(reinterpret_cast<const uint8_t*>(blk->reqMsg), blk->reqLen);
    if (blk->magic != SHM_MAGIC || blk->state != 1u || blk->parentPid == myPid || checkCrc != blk->reqCrc32) {
        PrintLine(hOut, "[sec_child] FAIL: Parent shared memory payload/CRC32 mismatch");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        return 14;
    }

    const char reply[] = "ACK-FROM-ISOLATED-CR3-CHILD-VIA-NT-SECTION";
    size_t rlen = StrLen(reply);
    for (size_t i = 0; i <= rlen && i < sizeof(blk->repMsg); ++i) blk->repMsg[i] = reply[i];
    blk->repLen   = static_cast<uint32_t>(rlen);
    blk->repCrc32 = ComputeCrc32(reinterpret_cast<const uint8_t*>(blk->repMsg), blk->repLen);
    blk->childPid = myPid;
    blk->state    = 2u;

    // Write across the 2nd 4 KiB page of the shared section as well!
    auto* page1 = reinterpret_cast<uint64_t*>(static_cast<uint8_t*>(view) + 4096);
    *page1 = PAGE1_SENTINEL;

    char msg[180]{};
    AppendStr(msg, sizeof(msg), "[sec_child] PID=");
    AppendU64(msg, sizeof(msg), myPid);
    AppendStr(msg, sizeof(msg), " Mapped Shared Section @ ");
    AppendHex64(msg, sizeof(msg), reinterpret_cast<uint64_t>(view));
    AppendStr(msg, sizeof(msg), " | Verified Parent PID=");
    AppendU64(msg, sizeof(msg), blk->parentPid);
    AppendStr(msg, sizeof(msg), " ReqCRC=");
    AppendHex32(msg, sizeof(msg), checkCrc);
    PrintLine(hOut, msg);

    if (!UnmapViewOfFile(view) || !CloseHandle(hMap)) {
        PrintLine(hOut, "[sec_child] FAIL: UnmapViewOfFile/CloseHandle failed");
        return 15;
    }
    return 0;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t myPid = GetCurrentProcessId();
    const char* cmdLine = GetCommandLineA();

    if (ContainsSubstr(cmdLine, "/child")) {
        int rc = RunChildMode(hOut, myPid);
        ExitProcess(static_cast<uint32_t>(rc));
    }

    PrintLine(hOut, "==========================================================================");
    PrintLine(hOut, "  MicaNT Authentic NT Section, Shared Memory & VirtualProtect Suite (M32)");
    PrintLine(hOut, "==========================================================================");

    // --- Test 1: Cross-CR3 Named Shared Memory IPC (8 KiB / 2 Shared PFNs) ---
    void* hMap = CreateFileMappingW(
        reinterpret_cast<void*>(-1), nullptr, PAGE_READWRITE, 0, 8192, L"Global\\MicaNtSec32"
    );
    if (!hMap) {
        PrintLine(hOut, "[Test 1] FAIL: CreateFileMappingW returned NULL");
        ExitProcess(1);
    }
    void* view = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!view) {
        PrintLine(hOut, "[Test 1] FAIL: MapViewOfFile returned NULL");
        CloseHandle(hMap);
        ExitProcess(2);
    }

    MemoryBasicInfo mbi{};
    if (VirtualQuery(view, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || mbi.Type != MEM_MAPPED ||
        mbi.Protect != PAGE_READWRITE || mbi.RegionSize != 8192) {
        PrintLine(hOut, "[Test 1] FAIL: VirtualQuery on Parent section view failed");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        ExitProcess(3);
    }

    auto* blk = static_cast<SharedIpcBlock*>(view);
    const char req[] = "MicaNT-M32-CrossCR3-SharedMemory-Payload";
    size_t qlen = StrLen(req);
    blk->magic     = SHM_MAGIC;
    blk->parentPid = myPid;
    blk->childPid  = 0;
    blk->reqLen    = static_cast<uint32_t>(qlen);
    for (size_t i = 0; i <= qlen && i < sizeof(blk->reqMsg); ++i) blk->reqMsg[i] = req[i];
    blk->reqCrc32  = ComputeCrc32(reinterpret_cast<const uint8_t*>(blk->reqMsg), blk->reqLen);
    blk->state     = 1u;
    auto* page1    = reinterpret_cast<uint64_t*>(static_cast<uint8_t*>(view) + 4096);
    *page1 = 0ULL;

    wchar_t childCmd[] = L"\\Windows\\System32\\win32_section_test.exe /child";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_section_test.exe", childCmd,
                        nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintLine(hOut, "[Test 1] FAIL: CreateProcessW(child) failed");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        ExitProcess(4);
    }
    uint32_t wres = WaitForSingleObject(pi.hProcess, INFINITE_TIMEOUT);
    uint32_t cExit = 0xBADu;
    GetExitCodeProcess(pi.hProcess, &cExit);
    if (wres != 0u || cExit != 0u) {
        PrintLine(hOut, "[Test 1] FAIL: Child process did not exit 0");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        ExitProcess(5);
    }

    uint32_t repCrc = ComputeCrc32(reinterpret_cast<const uint8_t*>(blk->repMsg), blk->repLen);
    if (blk->state != 2u || blk->childPid != pi.dwProcessId || repCrc != blk->repCrc32 || *page1 != PAGE1_SENTINEL) {
        PrintLine(hOut, "[Test 1] FAIL: Child reply or Page-1 sentinel mismatch in Parent view!");
        UnmapViewOfFile(view);
        CloseHandle(hMap);
        ExitProcess(6);
    }
    // Authentic NT rule: VirtualFree MUST reject freeing a section view!
    if (VirtualFree(view, 0, MEM_RELEASE) != 0) {
        PrintLine(hOut, "[Test 1] FAIL: VirtualFree erroneously released a section view!");
        ExitProcess(7);
    }
    if (!UnmapViewOfFile(view) || !CloseHandle(hMap)) {
        PrintLine(hOut, "[Test 1] FAIL: Parent UnmapViewOfFile/CloseHandle failed");
        ExitProcess(8);
    }
    {
        char ln[196]{};
        AppendStr(ln, sizeof(ln), "[Test 1] Cross-CR3 Named Shared Memory IPC PASS! (Parent=");
        AppendU64(ln, sizeof(ln), myPid);
        AppendStr(ln, sizeof(ln), " Child=");
        AppendU64(ln, sizeof(ln), pi.dwProcessId);
        AppendStr(ln, sizeof(ln), " RepCRC=");
        AppendHex32(ln, sizeof(ln), repCrc);
        AppendStr(ln, sizeof(ln), " P1=OK)");
        PrintLine(hOut, ln);
    }

    // --- Test 2A: File-Backed Memory-Mapped Section on NVMe NTFS (C:\MicaNT\system.ini) ---
    void* hNtfs = CreateFileW(L"C:\\MicaNT\\system.ini", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
    if (hNtfs == reinterpret_cast<void*>(-1)) {
        PrintLine(hOut, "[Test 2A] FAIL: CreateFileW(C:\\MicaNT\\system.ini) failed");
        ExitProcess(21);
    }
    void* hNtfsMap = CreateFileMappingW(hNtfs, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hNtfsMap) {
        PrintLine(hOut, "[Test 2A] FAIL: CreateFileMappingW(NTFS) failed");
        CloseHandle(hNtfs);
        ExitProcess(22);
    }
    // Security check: mapping a PAGE_READONLY section with FILE_MAP_WRITE must be DENIED!
    if (MapViewOfFile(hNtfsMap, FILE_MAP_WRITE, 0, 0, 0) != nullptr) {
        PrintLine(hOut, "[Test 2A] FAIL: RO section allowed FILE_MAP_WRITE!");
        CloseHandle(hNtfsMap);
        CloseHandle(hNtfs);
        ExitProcess(23);
    }
    void* ntfsView = MapViewOfFile(hNtfsMap, FILE_MAP_READ, 0, 0, 0);
    if (!ntfsView) {
        PrintLine(hOut, "[Test 2A] FAIL: MapViewOfFile(NTFS RO) failed");
        CloseHandle(hNtfsMap);
        CloseHandle(hNtfs);
        ExitProcess(24);
    }
    // Security check: VirtualProtect must reject elevating a PAGE_READONLY section view to PAGE_READWRITE!
    uint32_t dummyOld = 0;
    if (VirtualProtect(ntfsView, 4096, PAGE_READWRITE, &dummyOld) != 0) {
        PrintLine(hOut, "[Test 2A] FAIL: VirtualProtect erroneously elevated RO section view to RW!");
        UnmapViewOfFile(ntfsView);
        CloseHandle(hNtfsMap);
        CloseHandle(hNtfs);
        ExitProcess(25);
    }
    uint32_t ntfsCrc = ComputeCrc32(static_cast<const uint8_t*>(ntfsView), 142);
    UnmapViewOfFile(ntfsView);
    CloseHandle(hNtfsMap);
    CloseHandle(hNtfs);
    if (ntfsCrc != 0x60186D8Eu) {
        PrintLine(hOut, "[Test 2A] FAIL: Mapped C:\\MicaNT\\system.ini CRC32 mismatch!");
        ExitProcess(26);
    }

    // --- Test 2B: File-Backed Memory-Mapped Section on AHCI Linux Ext4 (E:\payload_12k.bin) ---
    void* hExt4 = CreateFileW(L"E:\\payload_12k.bin", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTR_NORMAL, nullptr);
    if (hExt4 == reinterpret_cast<void*>(-1)) {
        PrintLine(hOut, "[Test 2B] FAIL: CreateFileW(E:\\payload_12k.bin) failed");
        ExitProcess(27);
    }
    void* hExt4Map = CreateFileMappingW(hExt4, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hExt4Map) {
        PrintLine(hOut, "[Test 2B] FAIL: CreateFileMappingW(Ext4) failed");
        CloseHandle(hExt4);
        ExitProcess(28);
    }
    void* ext4View = MapViewOfFile(hExt4Map, FILE_MAP_READ, 0, 0, 0);
    if (!ext4View) {
        PrintLine(hOut, "[Test 2B] FAIL: MapViewOfFile(Ext4 RO) failed");
        CloseHandle(hExt4Map);
        CloseHandle(hExt4);
        ExitProcess(29);
    }
    MemoryBasicInfo ext4Mbi{};
    if (VirtualQuery(ext4View, &ext4Mbi, sizeof(ext4Mbi)) != sizeof(ext4Mbi) ||
        ext4Mbi.Type != MEM_MAPPED || ext4Mbi.Protect != PAGE_READONLY || ext4Mbi.RegionSize != 12288) {
        PrintLine(hOut, "[Test 2B] FAIL: VirtualQuery(Ext4 12KiB view) mismatch");
        UnmapViewOfFile(ext4View);
        CloseHandle(hExt4Map);
        CloseHandle(hExt4);
        ExitProcess(30);
    }
    uint32_t ext4Crc = ComputeCrc32(static_cast<const uint8_t*>(ext4View), 12288);
    UnmapViewOfFile(ext4View);
    CloseHandle(hExt4Map);
    CloseHandle(hExt4);
    if (ext4Crc != 0x7B9F7738u) {
        PrintLine(hOut, "[Test 2B] FAIL: Mapped E:\\payload_12k.bin CRC32 mismatch!");
        ExitProcess(31);
    }
    {
        char ln[196]{};
        AppendStr(ln, sizeof(ln), "[Test 2] Dual-FS File-Backed Memory-Mapped Sections PASS! (NTFS=");
        AppendHex32(ln, sizeof(ln), ntfsCrc);
        AppendStr(ln, sizeof(ln), " | Ext4=");
        AppendHex32(ln, sizeof(ln), ext4Crc);
        AppendStr(ln, sizeof(ln), " | RO Guard=OK)");
        PrintLine(hOut, ln);
    }

    // --- Test 3: Hardware VirtualProtect (0x50) + Live PTE VirtualQuery (0x23) ---
    auto* vmBuf = static_cast<uint32_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!vmBuf) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualAlloc failed");
        ExitProcess(41);
    }
    vmBuf[0] = 0x55AA3232u;

    MemoryBasicInfo q1{}, q2{}, q3{};
    uint32_t old1 = 0, old2 = 0, old3 = 0;
    if (VirtualQuery(vmBuf, &q1, sizeof(q1)) != sizeof(q1) ||
        q1.State != MEM_COMMIT || q1.Type != MEM_PRIVATE || q1.Protect != PAGE_READWRITE) {
        PrintLine(hOut, "[Test 3] FAIL: Initial VirtualQuery(RW) mismatch");
        ExitProcess(42);
    }
    if (!VirtualProtect(vmBuf, 4096, PAGE_READONLY, &old1) || old1 != PAGE_READWRITE) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualProtect(RW->RO) failed");
        ExitProcess(43);
    }
    if (VirtualQuery(vmBuf, &q2, sizeof(q2)) != sizeof(q2) ||
        q2.Protect != PAGE_READONLY || vmBuf[0] != 0x55AA3232u) {
        PrintLine(hOut, "[Test 3] FAIL: Hardware PTE VirtualQuery(RO) mismatch");
        ExitProcess(44);
    }
    if (!VirtualProtect(vmBuf, 4096, PAGE_EXECUTE_READ, &old2) || old2 != PAGE_READONLY) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualProtect(RO->RX) failed");
        ExitProcess(45);
    }
    if (VirtualQuery(vmBuf, &q3, sizeof(q3)) != sizeof(q3) || q3.Protect != PAGE_EXECUTE_READ) {
        PrintLine(hOut, "[Test 3] FAIL: Hardware PTE VirtualQuery(RX) mismatch");
        ExitProcess(46);
    }
    if (!VirtualProtect(vmBuf, 4096, PAGE_READWRITE, &old3) || old3 != PAGE_EXECUTE_READ) {
        PrintLine(hOut, "[Test 3] FAIL: VirtualProtect(RX->RW) failed");
        ExitProcess(47);
    }
    vmBuf[0] = 0xA5A53232u;
    if (vmBuf[0] != 0xA5A53232u || !VirtualFree(vmBuf, 0, MEM_RELEASE)) {
        PrintLine(hOut, "[Test 3] FAIL: Post-restore write or VirtualFree failed");
        ExitProcess(48);
    }
    PrintLine(hOut, "[Test 3] Hardware VirtualProtect + VirtualQuery (RW->RO->RX->RW) PASS!");
    PrintLine(hOut, "[win32_section_test] ALL MILESTONE 32 NT SECTION & VM PROTECTION TESTS PASSED!");
    ExitProcess(0);
}
