/**
 * @file win32_m90_test.cpp
 * @brief Milestone 90 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        74 Sovereign Known System32 DLLs:
 *          - rasapi32.dll  (71st): RAS Phonebook Enum, VPN Dial/Status/EnumConnections/HangUp
 *          - normaliz.dll  (72nd): UTF-16LE NFC/NFD/NFKC/NFKD & RFC 3492 Punycode IDNA
 *          - mscms.dll     (73rd): WCS/ICC v4 'acsp' Profile Header, Color Transform, RGB->Gray/CMYK
 *          - virtdisk.dll  (74th): Native VHDX Create/Open/Attach/PhysPath/Info/Compact/Detach/CloseHandle
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x90),
 *        4-Core AP Concurrency & Triple 0xA4/0xA6/0xA8 Exit Auto-Reclaim,
 *        Landmark 352-Export Unique WDK Audit (micadiag.sys 348 IAT, IOCTL 0x00220130),
 *        and Zero-Leak M90 Ring-0 Telemetry (74 Known DLLs, 89 API-Sets, 352 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"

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

#pragma pack(push, 4)
struct TestRasEntryNameW { uint32_t dwSize; wchar_t szEntryName[257]; uint32_t dwFlags; wchar_t szPbk[261]; };
struct TestRasDialParamsW {
    uint32_t dwSize; wchar_t szEntryName[257]; wchar_t szPhone[129]; wchar_t szCb[129];
    wchar_t szUser[257]; wchar_t szPass[257]; wchar_t szDom[16]; uint32_t dwSub; uint64_t dwCbId; uint32_t dwIf;
};
struct TestRasConnStatusW {
    uint32_t dwSize; uint32_t rasconnstate; uint32_t dwError;
    wchar_t szDeviceType[17]; wchar_t szDeviceName[129]; wchar_t szPhone[129]; uint8_t tailPad[2];
};
struct TestRasConnW {
    uint32_t dwSize; uint64_t hrasconn; wchar_t szEntryName[257]; wchar_t szDeviceType[17];
    wchar_t szDeviceName[129]; wchar_t szPbk[260]; uint32_t dwSub; uint8_t guid[16];
    uint32_t dwFlags; uint64_t luid;
};
#pragma pack(pop)

struct TestProfile { uint32_t dwType; void* pData; uint32_t cbSize; };
struct TestProfileHdr {
    uint32_t phSize, phCMMType, phVersion, phClass, phDataCS, phConnCS, phDT[3], phSignature;
    uint32_t phPlatform, phFlags, phMfg, phModel, phAttr[2], phIntent;
    int32_t  phIllum[3]; uint32_t phCreator; uint8_t phRes[44];
};
struct TestColor { uint16_t c[4]; uint8_t pad[8]; };
struct TestVst { uint32_t devId; uint8_t vendor[16]; };
struct TestCreateVhdParams {
    uint32_t ver; uint32_t pad; uint8_t uid[16]; uint64_t maxSize;
    uint32_t blockSize; uint32_t sectorSize; uint8_t rest[88];
};
struct TestGetVhdInfo {
    uint32_t ver; uint32_t pad;
    union {
        struct { uint64_t virtSz; uint64_t physSz; uint32_t blkSz; uint32_t secSz; } sz;
        uint8_t guid[16];
    };
};

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecurityAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inherit,
    uint32_t flags, void* env, const wchar_t* cwd, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryM90TelemetryMica(micant::abi::MicaM90Telemetry* outTel) noexcept;

// Sovereign rasapi32.dll (71st)
__declspec(dllimport) uint32_t RasEnumEntriesW(const wchar_t*, const wchar_t*, TestRasEntryNameW*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) uint32_t RasDialW(void*, const wchar_t*, const TestRasDialParamsW*, uint32_t, void*, void**) noexcept;
__declspec(dllimport) uint32_t RasHangUpW(void*) noexcept;
__declspec(dllimport) uint32_t RasGetConnectStatusW(void*, TestRasConnStatusW*) noexcept;
__declspec(dllimport) uint32_t RasEnumConnectionsW(TestRasConnW*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) uint32_t RasGetErrorStringW(uint32_t, wchar_t*, uint32_t) noexcept;

// Sovereign normaliz.dll (72nd)
__declspec(dllimport) int32_t  NormalizeString(int32_t, const wchar_t*, int32_t, wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  IsNormalizedString(int32_t, const wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  IdnToAscii(uint32_t, const wchar_t*, int32_t, wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  IdnToUnicode(uint32_t, const wchar_t*, int32_t, wchar_t*, int32_t) noexcept;
__declspec(dllimport) int32_t  IdnToNameprepUnicode(uint32_t, const wchar_t*, int32_t, wchar_t*, int32_t) noexcept;

// Sovereign mscms.dll (73rd)
__declspec(dllimport) void*    OpenColorProfileW(const TestProfile*, uint32_t, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  CloseColorProfile(void*) noexcept;
__declspec(dllimport) int32_t  GetColorProfileHeader(void*, TestProfileHdr*) noexcept;
__declspec(dllimport) int32_t  IsColorProfileValid(void*, int32_t*) noexcept;
__declspec(dllimport) int32_t  GetStandardColorSpaceProfileW(const wchar_t*, uint32_t, wchar_t*, uint32_t*) noexcept;
__declspec(dllimport) int32_t  GetColorDirectoryW(const wchar_t*, wchar_t*, uint32_t*) noexcept;
__declspec(dllimport) void*    CreateColorTransformW(const void*, void*, void*, uint32_t) noexcept;
__declspec(dllimport) int32_t  DeleteColorTransform(void*) noexcept;
__declspec(dllimport) int32_t  TranslateColors(void*, const TestColor*, uint32_t, uint32_t, TestColor*, uint32_t) noexcept;

// Sovereign virtdisk.dll (74th)
__declspec(dllimport) uint32_t CreateVirtualDisk(const TestVst*, const wchar_t*, uint32_t, void*, uint32_t, uint32_t, const TestCreateVhdParams*, void*, void**) noexcept;
__declspec(dllimport) uint32_t OpenVirtualDisk(const TestVst*, const wchar_t*, uint32_t, uint32_t, const void*, void**) noexcept;
__declspec(dllimport) uint32_t AttachVirtualDisk(void*, void*, uint32_t, uint32_t, const void*, void*) noexcept;
__declspec(dllimport) uint32_t DetachVirtualDisk(void*, uint32_t, uint32_t) noexcept;
__declspec(dllimport) uint32_t GetVirtualDiskInformation(void*, uint32_t*, TestGetVhdInfo*, uint32_t*) noexcept;
__declspec(dllimport) uint32_t GetVirtualDiskPhysicalPath(void*, uint32_t*, wchar_t*) noexcept;
__declspec(dllimport) uint32_t CompactVirtualDisk(void*, uint32_t, const void*, void*) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void FlushLine() noexcept {
    if (g_hOut && g_lineLen > 0u) {
        uint32_t wr = 0u;
        (void)WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
        g_lineLen = 0u;
    }
}

static void OutStr(const char* s) noexcept {
    while (s && *s) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) FlushLine();
        g_lineBuf[g_lineLen++] = *s++;
        if (g_lineBuf[g_lineLen - 1u] == '\n') FlushLine();
    }
}

static void OutU32(uint32_t v) noexcept {
    char b[16]{};
    size_t n = 0u;
    do { b[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v && n < 15u);
    char rev[16]{};
    for (size_t i = 0u; i < n; ++i) rev[i] = b[n - 1u - i];
    OutStr(rev);
}

static void OutHex32(uint32_t v) noexcept {
    static constexpr char H[] = "0123456789ABCDEF";
    char b[11] = "0x00000000";
    for (int i = 0; i < 8; ++i) b[9 - i] = H[(v >> (i * 4)) & 0xFu];
    OutStr(b);
}

static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) { if (*a != *b) return false; ++a; ++b; }
    return *a == 0 && *b == 0;
}

static bool WContains(const wchar_t* hay, const wchar_t* ndl) noexcept {
    if (!hay || !ndl) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (ndl[j] && hay[i + j] == ndl[j]) ++j;
        if (!ndl[j]) return true;
    }
    return false;
}

static void CopyW(wchar_t* dst, const wchar_t* src) noexcept {
    size_t i = 0;
    while (src[i]) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}

struct ApWorkerCtx {
    uint32_t idx;
    uint32_t ok;
};

static uint32_t ApWorkerEntry(void* arg) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(arg);
    bool allOk = true;
    for (uint32_t iter = 0u; iter < 3u; ++iter) {
        // RAS dial + status + hangup
        TestRasDialParamsW dp{};
        dp.dwSize = sizeof(dp);
        CopyW(dp.szEntryName, L"MicaNT-VPN");
        void* hRas = nullptr;
        TestRasConnStatusW st{};
        st.dwSize = sizeof(st);
        if (RasDialW(nullptr, nullptr, &dp, 0u, nullptr, &hRas) != 0u || !hRas) { allOk = false; break; }
        if (RasGetConnectStatusW(hRas, &st) != 0u || st.rasconnstate != 8192u) allOk = false;
        if (RasHangUpW(hRas) != 0u) allOk = false;

        // CMS open profile + transform + close
        wchar_t pn[] = L"sRGB.icm";
        TestProfile pr{ 1u, pn, sizeof(pn) };
        void* hP = OpenColorProfileW(&pr, 1u, 1u, 3u);
        uint32_t dummyLcs[4]{};
        void* hX = CreateColorTransformW(dummyLcs, hP, nullptr, 0u);
        if (!hP || !hX) allOk = false;
        if (hX) DeleteColorTransform(hX);
        if (hP) CloseColorProfile(hP);

        // VirtDisk create + attach + detach + CloseHandle (AP core NtClose for 0xA8!)
        TestVst vst{ 3u, {} };
        TestCreateVhdParams cp{};
        cp.ver = 1u; cp.maxSize = 64ULL * 1024ULL * 1024ULL; cp.blockSize = 32u * 1024u * 1024u; cp.sectorSize = 4096u;
        void* hV = nullptr;
        if (CreateVirtualDisk(&vst, L"C:\\Temp\\ap_m90.vhdx", 0x003F0000u, nullptr, 0u, 0u, &cp, nullptr, &hV) != 0u || !hV) {
            allOk = false;
        } else {
            if (AttachVirtualDisk(hV, nullptr, 0u, 0u, nullptr, nullptr) != 0u) allOk = false;
            if (DetachVirtualDisk(hV, 0u, 0u) != 0u) allOk = false;
            if (!CloseHandle(hV)) allOk = false;
        }
    }
    c->ok = allOk ? 1u : 0u;
    return c->ok;
}

static void RunLeakChild() noexcept {
    // Deliberately leak 1 RAS conn (0xA4), 1 CMS profile + 1 CMS transform (0xA6), and 1 attached VHD (0xA8)
    TestRasDialParamsW dp{};
    dp.dwSize = sizeof(dp);
    CopyW(dp.szEntryName, L"MicaNT-CorpDial");
    void* hRas = nullptr;
    (void)RasDialW(nullptr, nullptr, &dp, 0u, nullptr, &hRas);

    wchar_t pn[] = L"leak.icm";
    TestProfile pr{ 1u, pn, sizeof(pn) };
    void* hP = OpenColorProfileW(&pr, 1u, 1u, 3u);
    uint32_t dummyLcs[4]{};
    void* hX = CreateColorTransformW(dummyLcs, hP, nullptr, 0u);
    (void)hX;

    TestVst vst{ 3u, {} };
    TestCreateVhdParams cp{};
    cp.ver = 1u; cp.maxSize = 64ULL * 1024ULL * 1024ULL;
    void* hV = nullptr;
    (void)CreateVirtualDisk(&vst, L"C:\\Temp\\leak_m90.vhdx", 0x003F0000u, nullptr, 0u, 0u, &cp, nullptr, &hV);
    if (hV) (void)AttachVirtualDisk(hV, nullptr, 0u, 0u, nullptr, nullptr);
    ExitProcess(0x90u);
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && WContains(cmdLine, L"/m90-leak")) {
        RunLeakChild();
    }

    OutStr("=== [MILESTONE 90] 74 Known DLLs (rasapi32/normaliz/mscms/virtdisk) + 89 API-Sets + Landmark 352-WDK Suite ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign rasapi32.dll (71st)
    {
        TestRasEntryNameW ents[4]{};
        for (int i = 0; i < 4; ++i) ents[i].dwSize = sizeof(TestRasEntryNameW);
        uint32_t cbEnt = sizeof(ents), cEnt = 0u;
        uint32_t e1 = RasEnumEntriesW(nullptr, nullptr, ents, &cbEnt, &cEnt);

        TestRasDialParamsW dp{};
        dp.dwSize = sizeof(dp);
        CopyW(dp.szEntryName, L"MicaNT-VPN");
        void* hRas = nullptr;
        uint32_t e2 = RasDialW(nullptr, nullptr, &dp, 0u, nullptr, &hRas);

        TestRasConnStatusW st{};
        st.dwSize = sizeof(st);
        uint32_t e3 = RasGetConnectStatusW(hRas, &st);

        TestRasConnW conns[4]{};
        for (int i = 0; i < 4; ++i) conns[i].dwSize = sizeof(TestRasConnW);
        uint32_t cbC = sizeof(conns), cConns = 0u;
        uint32_t e4 = RasEnumConnectionsW(conns, &cbC, &cConns);

        wchar_t errTxt[64]{};
        uint32_t e5 = RasGetErrorStringW(0u, errTxt, 64u);
        uint32_t e6 = RasHangUpW(hRas);

        bool ok = (e1 == 0u && cEnt == 2u && WStrEq(ents[0].szEntryName, L"MicaNT-VPN") &&
                   e2 == 0u && hRas != nullptr && e3 == 0u && st.rasconnstate == 8192u &&
                   e4 == 0u && cConns == 1u && conns[0].hrasconn == reinterpret_cast<uint64_t>(hRas) &&
                   e5 == 0u && errTxt[0] == L'T' && e6 == 0u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 1: Sovereign rasapi32.dll (71st) VPN Dial/Status/Enum (entries=");
            OutU32(cEnt); OutStr(" state="); OutU32(st.rasconnstate); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 1: rasapi32.dll failed\n");
        }
    }

    // Test 2: Sovereign normaliz.dll (72nd)
    {
        const wchar_t kDecomp[] = { L'c', L'a', L'f', L'e', 0x0301, 0 };
        int32_t isNfc0 = IsNormalizedString(1, kDecomp, -1); // 0 (not NFC!)
        wchar_t nfc[32]{};
        int32_t nfcL = NormalizeString(1, kDecomp, -1, nfc, 32);
        int32_t isNfc1 = IsNormalizedString(1, nfc, -1);     // 1 (is NFC!)
        wchar_t nfd[32]{};
        int32_t nfdL = NormalizeString(2, nfc, -1, nfd, 32); // back to NFD (6 incl NUL)

        const wchar_t kFull[] = { 0xFF2Du, 0xFF49u, 0xFF43u, 0xFF41u, 0 }; // Fullwidth "Mica"
        wchar_t nfkc[16]{};
        int32_t nfkcL = NormalizeString(5, kFull, -1, nfkc, 16);

        const wchar_t kIdn[] = { L'm', 0x00FC, L'n', L'c', L'h', L'e', L'n', L'.', L'd', L'e', 0 };
        wchar_t asc[64]{}, uni[64]{}, np[64]{};
        int32_t aL = IdnToAscii(0u, kIdn, -1, asc, 64);
        int32_t uL = IdnToUnicode(0u, asc, -1, uni, 64);
        int32_t npL = IdnToNameprepUnicode(0u, L"MiCaNT.ORG", -1, np, 64);

        bool ok = (isNfc0 == 0 && nfcL == 5 && nfc[3] == 0x00E9 && isNfc1 == 1 &&
                   nfdL == 6 && nfd[3] == L'e' && nfd[4] == 0x0301 &&
                   nfkcL == 5 && WStrEq(nfkc, L"Mica") &&
                   aL == 18 && WStrEq(asc, L"xn--mnchen-3ya.de") &&
                   uL == 11 && WStrEq(uni, kIdn) &&
                   npL == 11 && WStrEq(np, L"micant.org"));
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 2: Sovereign normaliz.dll (72nd) NFC/NFD/NFKC & Punycode IDNA (ascLen=");
            OutU32(static_cast<uint32_t>(aL)); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 2: normaliz.dll failed\n");
        }
    }

    // Test 3: Sovereign mscms.dll (73rd)
    {
        wchar_t dirBuf[128]{}, stdBuf[160]{};
        uint32_t dirCb = sizeof(dirBuf), stdCb = sizeof(stdBuf);
        int32_t dOk = GetColorDirectoryW(nullptr, dirBuf, &dirCb);
        int32_t sOk = GetStandardColorSpaceProfileW(nullptr, 0x73524742u, stdBuf, &stdCb);

        TestProfile pr{ 1u, stdBuf, stdCb };
        void* hProf = OpenColorProfileW(&pr, 1u, 1u, 3u);
        int32_t isVal = 0;
        int32_t vOk = IsColorProfileValid(hProf, &isVal);
        TestProfileHdr hdr{};
        int32_t hOk = GetColorProfileHeader(hProf, &hdr);

        uint32_t lcs[4]{ 0x50534F43u, 588u, 0x73524742u, 0u };
        void* hXform = CreateColorTransformW(lcs, hProf, nullptr, 0u);
        TestColor inC[2]{}, outGray[2]{}, outCmyk[2]{};
        inC[0].c[0] = 65535u; inC[0].c[1] = 65535u; inC[0].c[2] = 65535u; // White
        inC[1].c[0] = 65535u; inC[1].c[1] = 0u;     inC[1].c[2] = 0u;     // Pure Red
        int32_t t1 = TranslateColors(hXform, inC, 2u, 2u, outGray, 1u);
        int32_t t2 = TranslateColors(hXform, inC, 2u, 2u, outCmyk, 7u);
        int32_t dx = DeleteColorTransform(hXform);
        int32_t cp = CloseColorProfile(hProf);

        bool ok = (dOk && sOk && hProf && vOk && isVal == 1 && hOk && hdr.phSignature == 0x61637370u &&
                   hdr.phVersion == 0x04300000u && hXform && t1 && t2 &&
                   outGray[0].c[0] >= 65000u && outGray[1].c[0] > 10000u && outGray[1].c[0] < 20000u &&
                   outCmyk[1].c[0] == 0u && outCmyk[1].c[1] == 65535u && outCmyk[1].c[2] == 65535u && outCmyk[1].c[3] == 0u &&
                   dx && cp);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 3: Sovereign mscms.dll (73rd) ICC v4 'acsp' & RGB->Gray/CMYK (sig=");
            OutHex32(hdr.phSignature); OutStr(" grayW="); OutU32(outGray[0].c[0]); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 3: mscms.dll failed\n");
        }
    }

    // Test 4: Sovereign virtdisk.dll (74th)
    {
        TestVst vst{ 3u, {} }; // VHDX
        TestCreateVhdParams cp{};
        cp.ver = 1u; cp.maxSize = 256ULL * 1024ULL * 1024ULL;
        cp.blockSize = 32u * 1024u * 1024u; cp.sectorSize = 4096u;
        void* hVhd = nullptr;
        uint32_t r1 = CreateVirtualDisk(&vst, L"C:\\Temp\\m90_test.vhdx", 0x003F0000u, nullptr, 0u, 0u, &cp, nullptr, &hVhd);
        uint32_t r2 = AttachVirtualDisk(hVhd, nullptr, 0u, 0u, nullptr, nullptr);
        wchar_t phys[128]{};
        uint32_t pCb = sizeof(phys);
        uint32_t r3 = GetVirtualDiskPhysicalPath(hVhd, &pCb, phys);
        TestGetVhdInfo infoSz{}, infoId{};
        infoSz.ver = 1u; infoId.ver = 2u;
        uint32_t iSz = sizeof(infoSz), iUsed = 0u;
        uint32_t r4 = GetVirtualDiskInformation(hVhd, &iSz, &infoSz, &iUsed);
        uint64_t physBefore = infoSz.sz.physSz;
        uint32_t r5 = CompactVirtualDisk(hVhd, 0u, nullptr, nullptr);
        uint32_t r6 = GetVirtualDiskInformation(hVhd, &iSz, &infoSz, &iUsed);
        uint32_t iSz2 = sizeof(infoId);
        uint32_t r7 = GetVirtualDiskInformation(hVhd, &iSz2, &infoId, nullptr);
        void* hVhd2 = nullptr;
        uint32_t r8 = OpenVirtualDisk(&vst, L"C:\\Temp\\m90_test.vhdx", 0x003F0000u, 0u, nullptr, &hVhd2);
        uint32_t r9 = DetachVirtualDisk(hVhd, 0u, 0u);
        int32_t c1 = CloseHandle(hVhd);
        int32_t c2 = CloseHandle(hVhd2);

        bool ok = (r1 == 0u && hVhd && r2 == 0u && r3 == 0u && WContains(phys, L"PhysicalDrive") &&
                   r4 == 0u && infoSz.sz.virtSz == 256ULL * 1024ULL * 1024ULL && infoSz.sz.secSz == 4096u &&
                   r5 == 0u && r6 == 0u && infoSz.sz.physSz < physBefore &&
                   r7 == 0u && (infoId.guid[6] & 0xF0u) == 0x40u &&
                   r8 == 0u && hVhd2 && r9 == 0u && c1 && c2);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 4: Sovereign virtdisk.dll (74th) VHDX Lifecycle & Compact (sec=");
            OutU32(infoSz.sz.secSz); OutStr("MB_virt=256)\n");
        } else {
            OutStr("  [FAIL] Test 4: virtdisk.dll failed\n");
        }
    }

    // Test 5: Unmodified Retail C++23 4-DLL Utility (unmod_m90_cxx23.exe)
    {
        SecurityAttr sa{ sizeof(SecurityAttr), nullptr, 1 };
        void* hR = nullptr; void* hW = nullptr;
        bool ok = false;
        uint32_t exitCode = 999u, outBytes = 0u;
        if (CreatePipe(&hR, &hW, &sa, 4096u)) {
            StartupInfoW si{};
            si.cb = sizeof(si);
            si.dwFlags = STARTF_STDHAND;
            si.hStdOutput = hW;
            si.hStdError  = hW;
            ProcessInfo pi{};
            wchar_t cmd[] = L"unmod_m90_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_m90_cxx23.exe", cmd, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hW);
                hW = nullptr;
                WaitForSingleObject(pi.hProcess, WAIT_INF);
                GetExitCodeProcess(pi.hProcess, &exitCode);
                char cap[256]{};
                ReadFile(hR, cap, sizeof(cap) - 1u, &outBytes, nullptr);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                bool hasTag = false;
                for (uint32_t i = 0u; i + 15u <= outBytes; ++i) {
                    if (cap[i] == 'u' && cap[i + 6] == 'm' && cap[i + 7] == '9' && cap[i + 8] == '0') { hasTag = true; break; }
                }
                ok = (exitCode == 0x90u && hasTag);
            }
            if (hW) CloseHandle(hW);
            CloseHandle(hR);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=");
            OutHex32(exitCode); OutStr(" out="); OutU32(outBytes); OutStr("B)\n");
        } else {
            OutStr("  [FAIL] Test 5: unmod_m90_cxx23.exe failed exit="); OutHex32(exitCode); OutStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency & Triple 0xA4/0xA6/0xA8 Exit Auto-Reclaim
    {
        micant::abi::MicaM90Telemetry tBefore{};
        QueryM90TelemetryMica(&tBefore);

        ApWorkerCtx ctx[3] = { {0, 0}, {1, 0}, {2, 0} };
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) {
            hTh[i] = CreateThread(nullptr, 0, &ApWorkerEntry, &ctx[i], 0u, nullptr);
        }
        for (int i = 0; i < 3; ++i) {
            if (hTh[i]) { WaitForSingleObject(hTh[i], WAIT_INF); CloseHandle(hTh[i]); }
        }

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        wchar_t leakCmd[] = L"win32_m90_test.exe /m90-leak";
        uint32_t leakExit = 0u;
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_m90_test.exe", leakCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, WAIT_INF);
            GetExitCodeProcess(pi.hProcess, &leakExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        micant::abi::MicaM90Telemetry tAfter{};
        QueryM90TelemetryMica(&tAfter);
        uint32_t apDelta   = tAfter.apOpsTotal - tBefore.apOpsTotal;
        uint32_t recRas    = tAfter.rasConnsReclaimed - tBefore.rasConnsReclaimed;
        uint32_t recCms    = tAfter.cmsHandlesReclaimed - tBefore.cmsHandlesReclaimed;
        uint32_t recVhd    = tAfter.vhdHandlesReclaimed - tBefore.vhdHandlesReclaimed;

        bool ok = (ctx[0].ok == 1u && ctx[1].ok == 1u && ctx[2].ok == 1u && leakExit == 0x90u &&
                   apDelta >= 45u && recRas >= 1u && recCms >= 2u && recVhd >= 1u &&
                   tAfter.rasConnsActive == 0u && tAfter.cmsProfilesActive == 0u &&
                   tAfter.cmsXformsActive == 0u && tAfter.vhdHandlesActive == 0u &&
                   tAfter.vhdAttachedCount == 0u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency & Triple 0xA4/0xA6/0xA8 Reclaim (apOps=");
            OutU32(apDelta); OutStr(" recRas="); OutU32(recRas);
            OutStr(" recCms="); OutU32(recCms); OutStr(" recVhd="); OutU32(recVhd); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 6: AP/Reclaim failed ap="); OutU32(apDelta);
            OutStr(" rec="); OutU32(recRas); OutStr("/"); OutU32(recCms); OutStr("/"); OutU32(recVhd); OutStr("\n");
        }
    }

    // Test 7: Landmark 352-Export Unique WDK Audit (micadiag.sys 348 IAT, IOCTL 0x00220130)
    {
        micant::abi::MicaM90WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) io.deviceName[i] = dev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M90_WDK_AUDIT;
        io.outputPtr = reinterpret_cast<uint64_t>(&rep);
        io.outputLength = sizeof(rep);
        int32_t iok = DeviceIoControlMica(&io);
        bool ok = (iok == 1 &&
                   rep.magic == micant::abi::MICA_M90_MAGIC &&
                   rep.wdkExportCount == 352u &&
                   rep.utf8RoundtripOk == 1u &&
                   rep.initStrExOk == 1u &&
                   rep.charIntRadixOk == 1u &&
                   rep.backwardRunClearOk == 1u &&
                   rep.elapsedTimeOk == 1u &&
                   rep.backRunStart == 50u && rep.backRunLen == 8u &&
                   rep.elapsedDays == 3u && rep.elapsedHours == 14u &&
                   rep.elapsedMins == 25u && rep.elapsedSecs == 36u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: Landmark 352-WDK UTF8/InitEx/Radix/BackRun/Elapsed Audit (back=");
            OutU32(rep.backRunStart); OutStr("+"); OutU32(rep.backRunLen);
            OutStr(" el="); OutU32(rep.elapsedDays); OutStr("d"); OutU32(rep.elapsedHours); OutStr("h)\n");
        } else {
            OutStr("  [FAIL] Test 7: M90 WDK audit failed\n");
        }
    }

    // Test 8: Zero-Leak M90 Ring-0 Telemetry
    {
        micant::abi::MicaM90Telemetry tel{};
        int32_t qok = QueryM90TelemetryMica(&tel);
        bool ok = (qok != 0 && tel.magic == micant::abi::MICA_M90_MAGIC &&
                   tel.knownDllCount == 74u && tel.apiSetCount >= 89u && tel.wdkExportCount == 352u &&
                   tel.rasConnsActive == 0u && tel.cmsProfilesActive == 0u && tel.cmsXformsActive == 0u &&
                   tel.vhdHandlesActive == 0u && tel.vhdAttachedCount == 0u &&
                   tel.normOpsTotal >= 6u && tel.idnConversionsTotal >= 4u &&
                   tel.cmsColorsTranslated >= 5u && tel.vhdCompactionsTotal >= 2u &&
                   tel.wdkUtf8RadixCalls >= 14u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M90 Telemetry (DLLs=");
            OutU32(tel.knownDllCount); OutStr(" ApiSets="); OutU32(tel.apiSetCount);
            OutStr(" WDK="); OutU32(tel.wdkExportCount); OutStr(" idn="); OutU32(tel.idnConversionsTotal);
            OutStr(" colors="); OutU32(tel.cmsColorsTranslated); OutStr(" vhdComp="); OutU32(tel.vhdCompactionsTotal);
            OutStr(" wdkCalls="); OutU32(tel.wdkUtf8RadixCalls); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 8: M90 Telemetry failed\n");
        }
    }

    OutStr("=== [MILESTONE 90] RESULT: ");
    OutU32(passed);
    OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}

} // extern "C"
