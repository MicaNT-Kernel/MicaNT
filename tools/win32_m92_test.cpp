// ============================================================================
// MicaNT: Milestone 92 Verification Suite — LANDMARK 82 Sovereign Known System32
// DLLs (mfplat.dll 79th, msi.dll 80th!, tapi32.dll 81st, snmpapi.dll 82nd),
// 97 API-Set v6 Contracts, Unmodified Retail C++23 4-DLL Utility, 4-Core AP
// Concurrency & Triple 0xB0/0xB2/0xB4 Reclaim, and Landmark 368-Export WDK!
// (tools/win32_m92_test.cpp)
//
// ZERO direct syscalls; 100% dynamic PE32+ IAT through System32 DLLs.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"

#pragma pack(push, 4)
struct TestAsnOid {
    uint32_t  idLength;
    uint32_t* ids;
};
struct TestAsnOctets {
    uint8_t* stream;
    uint32_t length;
    int32_t  dynamic;
};
#pragma pack(pop)

struct TestLineInitEx {
    uint32_t dwTotalSize;
    uint32_t dwNeededSize;
    uint32_t dwUsedSize;
    uint32_t dwOptions;
    uint64_t hEvent;
    uint32_t dwCompletionKey;
};
struct TestLineExtId { uint32_t d[4]; };

struct TestStartupInfoW {
    uint32_t cb;
    void*    r1; void* r2; void* r3;
    uint32_t f[8];
    uint16_t show; uint16_t cbR2;
    void*    lpR2;
    void*    hStdIn;
    void*    hStdOut;
    void*    hStdErr;
};
struct TestProcInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};
struct TestSecAttr {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

extern "C" {
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void*, const void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  ReadFile(void*, void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void*) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void**, void**, TestSecAttr*, uint32_t) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(const wchar_t*, wchar_t*, void*, void*, int32_t, uint32_t, void*, const wchar_t*, TestStartupInfoW*, TestProcInfo*) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void*, uint32_t) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void*, uint32_t*) noexcept;
__declspec(dllimport) void*    CreateThread(void*, size_t, uint32_t(*)(void*), void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryM92TelemetryMica(micant::abi::MicaM92Telemetry* outTel) noexcept;

// Sovereign mfplat.dll (79th)
__declspec(dllimport) int32_t  MFStartup(uint32_t ver, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  MFShutdown() noexcept;
__declspec(dllimport) int32_t  MFCreateMemoryBuffer(uint32_t cbMax, void** ppBuf) noexcept;
__declspec(dllimport) int32_t  MFCreateSample(void** ppSmp) noexcept;
__declspec(dllimport) int32_t  MFCreateAttributes(void** ppAttr, uint32_t init) noexcept;
__declspec(dllimport) uint32_t MFGetPlatformVersion() noexcept;
__declspec(dllimport) int64_t  MFllMulDiv(int64_t a, int64_t b, int64_t c, int64_t d) noexcept;

// Sovereign msi.dll (80th — LANDMARK 80 KNOWN DLLs!)
__declspec(dllimport) uint32_t MsiCreateRecord(uint32_t cParams) noexcept;
__declspec(dllimport) uint32_t MsiRecordSetStringW(uint32_t hRec, uint32_t iField, const wchar_t* val) noexcept;
__declspec(dllimport) uint32_t MsiRecordGetStringW(uint32_t hRec, uint32_t iField, wchar_t* buf, uint32_t* pcch) noexcept;
__declspec(dllimport) uint32_t MsiRecordSetInteger(uint32_t hRec, uint32_t iField, int32_t val) noexcept;
__declspec(dllimport) int32_t  MsiRecordGetInteger(uint32_t hRec, uint32_t iField) noexcept;
__declspec(dllimport) uint32_t MsiRecordGetFieldCount(uint32_t hRec) noexcept;
__declspec(dllimport) uint32_t MsiFormatRecordW(uint32_t hInst, uint32_t hRec, wchar_t* buf, uint32_t* pcch) noexcept;
__declspec(dllimport) uint32_t MsiCloseHandle(uint32_t h) noexcept;
__declspec(dllimport) uint32_t MsiGetProductInfoW(const wchar_t* prod, const wchar_t* attr, wchar_t* buf, uint32_t* pcch) noexcept;

// Sovereign tapi32.dll (81st)
__declspec(dllimport) int32_t  lineInitializeExW(uint32_t*, void*, void*, const wchar_t*, uint32_t*, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  lineShutdown(uint32_t) noexcept;
__declspec(dllimport) int32_t  lineNegotiateAPIVersion(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t*, TestLineExtId*) noexcept;
__declspec(dllimport) int32_t  lineGetDevCapsW(uint32_t, uint32_t, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  lineOpenW(uint32_t, uint32_t, uint32_t*, uint32_t, uint32_t, uintptr_t, uint32_t, uint32_t, const void*) noexcept;
__declspec(dllimport) int32_t  lineClose(uint32_t) noexcept;

// Sovereign snmpapi.dll (82nd)
__declspec(dllimport) int32_t  SnmpUtilOidCpy(TestAsnOid*, const TestAsnOid*) noexcept;
__declspec(dllimport) int32_t  SnmpUtilOidCmp(const TestAsnOid*, const TestAsnOid*) noexcept;
__declspec(dllimport) int32_t  SnmpUtilOidAppend(TestAsnOid*, const TestAsnOid*) noexcept;
__declspec(dllimport) void     SnmpUtilOidFree(TestAsnOid*) noexcept;
__declspec(dllimport) char*    SnmpUtilOidToA(const TestAsnOid*) noexcept;
__declspec(dllimport) int32_t  SnmpUtilOctetsCpy(TestAsnOctets*, const TestAsnOctets*) noexcept;
__declspec(dllimport) int32_t  SnmpUtilOctetsCmp(const TestAsnOctets*, const TestAsnOctets*) noexcept;
__declspec(dllimport) void     SnmpUtilOctetsFree(TestAsnOctets*) noexcept;
__declspec(dllimport) uint32_t SnmpSvcGetUptime() noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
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
    char tmp[16]{};
    size_t n = 0;
    do { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u);
    while (n > 0) { char c[2] = { tmp[--n], 0 }; OutStr(c); }
}
static void OutHex32(uint32_t v) noexcept {
    const char* hd = "0123456789ABCDEF";
    char buf[11] = "0x00000000";
    for (int i = 0; i < 8; ++i) buf[9 - i] = hd[(v >> (i * 4)) & 0xFu];
    OutStr(buf);
}
static bool StrContains(const char* hay, const char* ndl) noexcept {
    if (!hay || !ndl) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (ndl[j] && hay[i + j] == ndl[j]) ++j;
        if (!ndl[j]) return true;
    }
    return false;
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
static inline const uintptr_t* VtblOf(void* com) noexcept {
    return *reinterpret_cast<const uintptr_t* const*>(com);
}

struct ApWorkerCtx { uint32_t idx; uint32_t ok; };

static uint32_t ApWorkerEntry(void* arg) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(arg);
    bool allOk = true;
    for (uint32_t iter = 0u; iter < 3u; ++iter) {
        // 1. MF startup + sample + shutdown
        if (MFStartup(0x00020070u, 0u) != 0) allOk = false;
        void* buf = nullptr;
        void* smp = nullptr;
        if (MFCreateMemoryBuffer(64u, &buf) == 0 && MFCreateSample(&smp) == 0 && buf && smp) {
            auto addB = reinterpret_cast<int32_t(*)(void*, void*)>(VtblOf(smp)[42]);
            auto relS = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(smp)[2]);
            auto relB = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(buf)[2]);
            addB(smp, buf);
            relS(smp);
            relB(buf);
        } else { allOk = false; }
        (void)MFShutdown();

        // 2. MSI record create + format + close
        uint32_t hRec = MsiCreateRecord(1u);
        if (hRec) {
            MsiRecordSetStringW(hRec, 0u, L"AP=[1]");
            MsiRecordSetInteger(hRec, 1u, static_cast<int32_t>(c->idx * 10u + iter));
            wchar_t fb[32]{}; uint32_t fl = 32u;
            if (MsiFormatRecordW(0u, hRec, fb, &fl) != 0u) allOk = false;
            if (MsiCloseHandle(hRec) != 0u) allOk = false;
        } else { allOk = false; }

        // 3. TAPI init + open + close + shutdown
        uint32_t hApp = 0u, nDev = 0u, ver = 0x00020002u;
        TestLineInitEx ip{}; ip.dwTotalSize = sizeof(ip); ip.dwOptions = 2u;
        if (lineInitializeExW(&hApp, nullptr, nullptr, L"ap", &nDev, &ver, &ip) == 0 && hApp) {
            uint32_t hLine = 0u;
            if (lineOpenW(hApp, 0u, &hLine, ver, 0u, 0u, 1u, 4u, nullptr) == 0 && hLine) {
                if (lineClose(hLine) != 0) allOk = false;
            } else { allOk = false; }
            if (lineShutdown(hApp) != 0) allOk = false;
        } else { allOk = false; }

        // 4. SNMP OID copy + ToA + free
        uint32_t ids[3] = { 1u, 3u, 6u };
        TestAsnOid src{ 3u, ids }, dst{ 0u, nullptr };
        if (SnmpUtilOidCpy(&dst, &src)) {
            (void)SnmpUtilOidToA(&dst);
            SnmpUtilOidFree(&dst);
        } else { allOk = false; }
    }
    c->ok = allOk ? 1u : 0u;
    return c->ok;
}

static void RunLeakChild() noexcept {
    // Deliberately leak 1 MF session (0xB0), 1 MSI record (0xB2), 2 TAPI handles (app + line, 0xB4)
    (void)MFStartup(0x00020070u, 0u);
    (void)MsiCreateRecord(2u);
    uint32_t hApp = 0u, nDev = 0u, ver = 0x00020002u, hLine = 0u;
    TestLineInitEx ip{}; ip.dwTotalSize = sizeof(ip); ip.dwOptions = 2u;
    if (lineInitializeExW(&hApp, nullptr, nullptr, L"leak", &nDev, &ver, &ip) == 0 && hApp) {
        (void)lineOpenW(hApp, 0u, &hLine, ver, 0u, 0u, 1u, 4u, nullptr);
    }
    ExitProcess(0x92u);
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(0xFFFFFFF5u);
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && WContains(cmdLine, L"/m92-leak")) {
        RunLeakChild();
    }

    OutStr("=== [MILESTONE 92] LANDMARK 82 Known DLLs (mfplat/msi-80th!/tapi32/snmpapi) + 97 API-Sets + Landmark 368-WDK Suite ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign mfplat.dll (79th)
    {
        bool ok = false;
        uint32_t totLen = 0u;
        if (MFStartup(0x00020070u, 0u) == 0) {
            void* buf = nullptr; void* smp = nullptr; void* attr = nullptr;
            if (MFCreateMemoryBuffer(128u, &buf) == 0 && MFCreateSample(&smp) == 0 && MFCreateAttributes(&attr, 2u) == 0) {
                auto lockFn = reinterpret_cast<int32_t(*)(void*, uint8_t**, uint32_t*, uint32_t*)>(VtblOf(buf)[3]);
                auto unlkFn = reinterpret_cast<int32_t(*)(void*)>(VtblOf(buf)[4]);
                auto setLen = reinterpret_cast<int32_t(*)(void*, uint32_t)>(VtblOf(buf)[6]);
                auto relBuf = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(buf)[2]);
                uint8_t* p = nullptr; uint32_t maxL = 0u, curL = 0u;
                if (lockFn(buf, &p, &maxL, &curL) == 0 && p && maxL == 128u) {
                    p[0] = 'M'; p[1] = 'F'; p[2] = '9'; p[3] = '2';
                    unlkFn(buf);
                    setLen(buf, 4u);
                }
                auto addBuf = reinterpret_cast<int32_t(*)(void*, void*)>(VtblOf(smp)[42]);
                auto getTot = reinterpret_cast<int32_t(*)(void*, uint32_t*)>(VtblOf(smp)[45]);
                auto setTm  = reinterpret_cast<int32_t(*)(void*, int64_t)>(VtblOf(smp)[36]);
                auto getTm  = reinterpret_cast<int32_t(*)(void*, int64_t*)>(VtblOf(smp)[35]);
                auto relSmp = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(smp)[2]);
                auto relAtr = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(attr)[2]);
                addBuf(smp, buf);
                getTot(smp, &totLen);
                setTm(smp, 920000LL);
                int64_t gt = 0; getTm(smp, &gt);
                int64_t md = MFllMulDiv(48000LL, 1000LL, 48000LL, 0LL);
                ok = (totLen == 4u && gt == 920000LL && md == 1000LL && MFGetPlatformVersion() == 0x00020070u);
                relAtr(attr); relSmp(smp); relBuf(buf);
            }
            (void)MFShutdown();
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 1: Sovereign mfplat.dll (79th) 8/33/47-Slot Media Foundation (bufB=");
            OutU32(totLen); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 1: mfplat.dll failed\n"); }
    }

    // Test 2: Sovereign msi.dll (80th — LANDMARK 80 KNOWN SYSTEM32 DLLs!)
    {
        uint32_t hRec = MsiCreateRecord(3u);
        bool ok = false;
        uint32_t fCnt = 0u;
        if (hRec != 0u) {
            fCnt = MsiRecordGetFieldCount(hRec);
            MsiRecordSetStringW(hRec, 0u, L"[1] v[2] DLL#[3]");
            MsiRecordSetStringW(hRec, 1u, L"MicaNT");
            MsiRecordSetStringW(hRec, 2u, L"10.0");
            MsiRecordSetInteger(hRec, 3u, 80);
            uint32_t probeLen = 0u;
            uint32_t rcProbe = MsiFormatRecordW(0u, hRec, nullptr, &probeLen); // two-call size probe -> 234!
            wchar_t out[96]{}; uint32_t outCap = 96u;
            uint32_t rcFmt = MsiFormatRecordW(0u, hRec, out, &outCap);
            wchar_t verBuf[64]{}; uint32_t verCap = 64u;
            uint32_t rcProd = MsiGetProductInfoW(L"{MICANT}", L"VersionString", verBuf, &verCap);
            int32_t iv = MsiRecordGetInteger(hRec, 3u);
            uint32_t rcCls = MsiCloseHandle(hRec);
            ok = (fCnt == 3u && rcProbe == 234u && probeLen == 19u && rcFmt == 0u &&
                  WContains(out, L"MicaNT v10.0 DLL#80") && rcProd == 0u &&
                  WContains(verBuf, L"26100") && iv == 80 && rcCls == 0u);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 2: Sovereign msi.dll (80th LANDMARK!) Record/Format/Product (fields=");
            OutU32(fCnt); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 2: msi.dll failed\n"); }
    }

    // Test 3: Sovereign tapi32.dll (81st)
    {
        uint32_t hApp = 0u, nDev = 0u, ver = 0x00020002u;
        TestLineInitEx ip{}; ip.dwTotalSize = sizeof(ip); ip.dwOptions = 2u;
        bool ok = false;
        if (lineInitializeExW(&hApp, nullptr, nullptr, L"m92", &nDev, &ver, &ip) == 0 && hApp && nDev == 2u) {
            uint32_t negVer = 0u; TestLineExtId ext{};
            int32_t r2 = lineNegotiateAPIVersion(hApp, 0u, 0x00010004u, 0x00020002u, &negVer, &ext);
            uint8_t caps[512]{};
            *reinterpret_cast<uint32_t*>(caps) = sizeof(caps);
            int32_t r3 = lineGetDevCapsW(hApp, 0u, negVer, 0u, caps);
            uint32_t nameOff = *reinterpret_cast<uint32_t*>(caps + 36);
            uint32_t nameSz  = *reinterpret_cast<uint32_t*>(caps + 32);
            const wchar_t* lineName = (nameOff >= 292u && nameOff + nameSz <= sizeof(caps))
                ? reinterpret_cast<const wchar_t*>(caps + nameOff) : L"";
            uint32_t hLine = 0u;
            int32_t r4 = lineOpenW(hApp, 0u, &hLine, negVer, 0u, 0u, 1u, 4u, nullptr);
            int32_t r5 = (r4 == 0 && hLine) ? lineClose(hLine) : -1;
            int32_t r6 = lineShutdown(hApp);
            ok = (r2 == 0 && negVer == 0x00020002u && r3 == 0 && WContains(lineName, L"MicaNT VoIP") &&
                  r4 == 0 && r5 == 0 && r6 == 0);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 3: Sovereign tapi32.dll (81st) TAPI 2.2 Line/Caps (lines=");
            OutU32(nDev); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 3: tapi32.dll failed\n"); }
    }

    // Test 4: Sovereign snmpapi.dll (82nd)
    {
        uint32_t aIds[4] = { 1u, 3u, 6u, 1u };
        uint32_t bIds[3] = { 4u, 1u, 311u };
        TestAsnOid oidA{ 4u, aIds }, oidB{ 3u, bIds }, oidC{ 0u, nullptr };
        uint8_t raw[6] = { 'M','I','C','A','9','2' };
        TestAsnOctets octSrc{ raw, 6u, 0 }, octDst{ nullptr, 0u, 0 };
        bool ok = false;
        uint32_t up = SnmpSvcGetUptime();
        if (SnmpUtilOidCpy(&oidC, &oidA) && SnmpUtilOidAppend(&oidC, &oidB) &&
            SnmpUtilOctetsCpy(&octDst, &octSrc)) {
            const char* s = SnmpUtilOidToA(&oidC);
            int32_t oCmp = SnmpUtilOctetsCmp(&octSrc, &octDst);
            int32_t oidGt = SnmpUtilOidCmp(&oidC, &oidA);
            ok = (s && StrContains(s, "1.3.6.1.4.1.311") && oCmp == 0 && oidGt > 0 && up > 0u);
            SnmpUtilOidFree(&oidC);
            SnmpUtilOctetsFree(&octDst);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 4: Sovereign snmpapi.dll (82nd) ASN.1 OID/Octets (upCs=");
            OutU32(up); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 4: snmpapi.dll failed\n"); }
    }

    // Test 5: Unmodified Retail C++23 4-DLL Utility (unmod_m92_cxx23.exe)
    {
        TestSecAttr sa{ sizeof(TestSecAttr), nullptr, 1 };
        void* hRd = nullptr; void* hWr = nullptr;
        bool ok = false;
        uint32_t exitCode = 0u, got = 0u;
        char outBuf[256]{};
        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            TestStartupInfoW si{}; si.cb = sizeof(si);
            si.f[7] = 0x00000100u; // STARTF_USESTDHANDLES
            si.hStdOut = hWr; si.hStdErr = hWr;
            TestProcInfo pi{};
            wchar_t cmd[] = L"C:\\Windows\\System32\\unmod_m92_cxx23.exe";
            if (CreateProcessW(nullptr, cmd, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t rd = 0u;
                while (got + 1u < sizeof(outBuf) && ReadFile(hRd, outBuf + got, static_cast<uint32_t>(sizeof(outBuf) - 1u - got), &rd, nullptr) && rd > 0u) {
                    got += rd;
                }
                outBuf[got] = '\0';
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                ok = (exitCode == 0x92u && StrContains(outBuf, "mf=1 msi=1 tapi=1 snmp=1"));
            }
            if (hWr) CloseHandle(hWr);
            CloseHandle(hRd);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=");
            OutHex32(exitCode); OutStr(" out="); OutU32(got); OutStr("B)\n");
        } else {
            OutStr("  [FAIL] Test 5: unmod_m92_cxx23.exe failed exit="); OutHex32(exitCode); OutStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency & Triple 0xB0/0xB2/0xB4 Exit Auto-Reclamation
    {
        micant::abi::MicaM92Telemetry t0{}, t1{};
        QueryM92TelemetryMica(&t0);

        ApWorkerCtx ctx[3]{ {1u,0u}, {2u,0u}, {3u,0u} };
        void* hTh[3]{};
        for (uint32_t i = 0u; i < 3u; ++i) {
            uint32_t tid = 0u;
            hTh[i] = CreateThread(nullptr, 0u, &ApWorkerEntry, &ctx[i], 0u, &tid);
        }
        for (uint32_t i = 0u; i < 3u; ++i) {
            if (hTh[i]) { WaitForSingleObject(hTh[i], 15000u); CloseHandle(hTh[i]); }
        }
        bool apOk = (ctx[0].ok == 1u && ctx[1].ok == 1u && ctx[2].ok == 1u);

        TestStartupInfoW si{}; si.cb = sizeof(si);
        TestProcInfo pi{};
        wchar_t leakCmd[] = L"C:\\Windows\\System32\\win32_m92_test.exe /m92-leak";
        uint32_t leakExit = 0u;
        if (CreateProcessW(nullptr, leakCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &leakExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        QueryM92TelemetryMica(&t1);
        uint32_t dAp   = t1.apOpsTotal - t0.apOpsTotal;
        uint32_t dMf   = t1.reclaimedMf - t0.reclaimedMf;
        uint32_t dMsi  = t1.reclaimedMsi - t0.reclaimedMsi;
        uint32_t dTapi = t1.reclaimedTapi - t0.reclaimedTapi;
        bool ok = (apOk && leakExit == 0x92u && dAp >= 36u && dMf >= 1u && dMsi >= 1u && dTapi >= 2u &&
                   t1.mfSessionsActive == 0u && t1.msiHandlesActive == 0u && t1.tapiHandlesActive == 0u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency & Triple 0xB0/0xB2/0xB4 Reclaim (apOps=");
            OutU32(dAp); OutStr(" recMf="); OutU32(dMf); OutStr(" recMsi="); OutU32(dMsi);
            OutStr(" recTapi="); OutU32(dTapi); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 6: AP/Reclaim failed\n"); }
    }

    // Test 7: Landmark 368-Export WDK Audit via Ring-0 micadiag.sys (IOCTL 0x00220138, 364 IAT!)
    {
        micant::abi::MicaM92WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) io.deviceName[i] = dev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M92_WDK_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        int32_t rc = DeviceIoControlMica(&io);
        uint32_t expectIp = 10u | (92u << 8) | (80u << 16) | (1u << 24);
        bool ok = (rc == 1 && rep.magic == micant::abi::MICA_M92_MAGIC &&
                   rep.wdkExportCount == 368u && rep.unicodeOpsOk == 1u && rep.ipv4WideOk == 1u &&
                   rep.accessMaskOk == 1u && rep.luidArrayOk == 1u &&
                   rep.parsedIpv4NetOrder == expectIp && rep.luidArrCopiedCount == 3u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: Landmark 368-WDK Unicode/IPv4W/AccessMask/LuidArr Audit (ip=");
            OutHex32(rep.parsedIpv4NetOrder); OutStr(" mask="); OutHex32(rep.mappedMaskOut); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 7: Landmark 368-WDK IOCTL failed\n"); }
    }

    // Test 8: Zero-Leak M92 Telemetry
    {
        micant::abi::MicaM92Telemetry tel{};
        int32_t okQ = QueryM92TelemetryMica(&tel);
        bool ok = (okQ == 1 && tel.magic == micant::abi::MICA_M92_MAGIC &&
                   tel.knownDllCount >= 82u && tel.apiSetCount >= 97u && tel.wdkExportCount >= 368u &&
                   tel.mfSessionsActive == 0u && tel.msiHandlesActive == 0u && tel.tapiHandlesActive == 0u &&
                   tel.mfSamplesNoted >= 11u && tel.msiFormatsTotal >= 12u &&
                   tel.snmpOpsTotal >= 20u && tel.wdkStrMaskLuidCalls >= 13u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M92 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" mfS="); OutU32(tel.mfSamplesNoted); OutStr(" msiF="); OutU32(tel.msiFormatsTotal);
            OutStr(" snmp="); OutU32(tel.snmpOpsTotal); OutStr(" wdkCalls="); OutU32(tel.wdkStrMaskLuidCalls);
            OutStr(")\n");
        } else { OutStr("  [FAIL] Test 8: M92 Telemetry failed\n"); }
    }

    OutStr("=== [MILESTONE 92] RESULT: ");
    OutU32(passed);
    OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
