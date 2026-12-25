// ============================================================================
// MicaNT: Milestone 93 Verification Suite — 86 Sovereign Known System32 DLLs
// (d3dcompiler_47.dll 83rd, xmllite.dll 84th, fltlib.dll 85th, fwpuclnt.dll 86th),
// LANDMARK 101 API-Set v6 Contracts (100+!), Unmodified Retail C++23 4-DLL
// Utility, 4-Core AP Concurrency & Triple 0xB6/0xB8/0xBA Reclaim, and
// Landmark 376-Export WDK (RTL_DYNAMIC_HASH_TABLE, 372 micadiag.sys IAT)!
// (tools/win32_m93_test.cpp)
//
// ZERO direct syscalls; 100% dynamic PE32+ IAT through System32 DLLs.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"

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
__declspec(dllimport) int32_t  QueryM93TelemetryMica(micant::abi::MicaM93Telemetry* outTel) noexcept;

// Sovereign d3dcompiler_47.dll (83rd)
__declspec(dllimport) int32_t  D3DCreateBlob(size_t sz, void** ppBlob) noexcept;
__declspec(dllimport) int32_t  D3DCompile(const void*, size_t, const char*, const void*, void*, const char*, const char*, uint32_t, uint32_t, void**, void**) noexcept;
__declspec(dllimport) int32_t  D3DDisassemble(const void*, size_t, uint32_t, const char*, void**) noexcept;
__declspec(dllimport) int32_t  D3DStripShader(const void*, size_t, uint32_t, void**) noexcept;

// Sovereign xmllite.dll (84th)
__declspec(dllimport) int32_t  CreateXmlReader(const void*, void**, void*) noexcept;
__declspec(dllimport) int32_t  CreateXmlWriter(const void*, void**, void*) noexcept;

// Sovereign fltlib.dll (85th)
__declspec(dllimport) int32_t  FilterConnectCommunicationPort(const wchar_t*, uint32_t, const void*, uint16_t, void*, void**) noexcept;
__declspec(dllimport) int32_t  FilterSendMessage(void*, void*, uint32_t, void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t  FilterFindFirst(uint32_t, void*, uint32_t, uint32_t*, void**) noexcept;
__declspec(dllimport) int32_t  FilterFindNext(void*, uint32_t, void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t  FilterFindClose(void*) noexcept;

// Sovereign fwpuclnt.dll (86th)
__declspec(dllimport) uint32_t FwpmEngineOpen0(const wchar_t*, uint32_t, void*, const void*, void**) noexcept;
__declspec(dllimport) uint32_t FwpmEngineClose0(void*) noexcept;
__declspec(dllimport) uint32_t FwpmTransactionBegin0(void*, uint32_t) noexcept;
__declspec(dllimport) uint32_t FwpmTransactionCommit0(void*) noexcept;
__declspec(dllimport) uint32_t FwpmTransactionAbort0(void*) noexcept;
__declspec(dllimport) uint32_t FwpmFilterAdd0(void*, const void*, void*, uint64_t*) noexcept;
__declspec(dllimport) uint32_t FwpmFilterDeleteById0(void*, uint64_t) noexcept;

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

// Freestanding COM IStream (slots 0..4: QI, AddRef, Release, Read, Write)
struct FreeMemStream {
    const void** vtbl;
    uint32_t     refCount;
    char         buf[512];
    uint32_t     len;
    uint32_t     pos;
};
static int32_t  Ms_QI(FreeMemStream* s, const void*, void** ppv) noexcept { *ppv = s; ++s->refCount; return 0; }
static uint32_t Ms_AddRef(FreeMemStream* s) noexcept { return ++s->refCount; }
static uint32_t Ms_Rel(FreeMemStream* s) noexcept { return (s->refCount > 0u) ? --s->refCount : 0u; }
static int32_t  Ms_Read(FreeMemStream* s, void* pv, uint32_t cb, uint32_t* got) noexcept {
    uint32_t avail = (s->pos < s->len) ? (s->len - s->pos) : 0u;
    uint32_t n = (cb < avail) ? cb : avail;
    auto* d = static_cast<char*>(pv);
    for (uint32_t i = 0; i < n; ++i) d[i] = s->buf[s->pos++];
    if (got) *got = n;
    return (n == cb) ? 0 : 1;
}
static int32_t Ms_Write(FreeMemStream* s, const void* pv, uint32_t cb, uint32_t* wr) noexcept {
    uint32_t cap = static_cast<uint32_t>(sizeof(s->buf) - 1u) - s->pos;
    uint32_t n = (cb < cap) ? cb : cap;
    const auto* src = static_cast<const char*>(pv);
    for (uint32_t i = 0; i < n; ++i) s->buf[s->pos++] = src[i];
    if (s->pos > s->len) s->len = s->pos;
    s->buf[s->len] = '\0';
    if (wr) *wr = n;
    return 0;
}
static const void** GetMsVtbl() noexcept {
    static const void* v[5]{};
    static bool init = false;
    if (!init) {
        v[0] = reinterpret_cast<const void*>(&Ms_QI);
        v[1] = reinterpret_cast<const void*>(&Ms_AddRef);
        v[2] = reinterpret_cast<const void*>(&Ms_Rel);
        v[3] = reinterpret_cast<const void*>(&Ms_Read);
        v[4] = reinterpret_cast<const void*>(&Ms_Write);
        init = true;
    }
    return v;
}

struct ApWorkerCtx { uint32_t idx; uint32_t ok; };

static uint32_t ApWorkerEntry(void* arg) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(arg);
    bool allOk = true;
    for (uint32_t iter = 0u; iter < 3u; ++iter) {
        // 1. D3DCompile + Release (0xBA)
        const char* src = "float4 ps() : SV_TARGET { return 1; }";
        void* blob = nullptr;
        if (D3DCompile(src, 37u, nullptr, nullptr, nullptr, "ps", "ps_5_0", 0u, 0u, &blob, nullptr) == 0 && blob) {
            auto rel = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(blob)[2]);
            rel(blob);
        } else { allOk = false; }

        // 2. FltLib connect + send + close (0xB6)
        void* hPort = nullptr;
        if (FilterConnectCommunicationPort(L"\\ApPort", 0u, nullptr, 0u, nullptr, &hPort) == 0 && hPort) {
            uint32_t inM = 0x100u + c->idx * 16u + iter, outM = 0u, retB = 0u;
            if (FilterSendMessage(hPort, &inM, 4u, &outM, 4u, &retB) != 0 || outM != (inM ^ 0x93F17000u)) allOk = false;
            if (!CloseHandle(hPort)) allOk = false;
        } else { allOk = false; }

        // 3. WFP open + filter add + delete + close (0xB8)
        void* hEng = nullptr;
        if (FwpmEngineOpen0(nullptr, 10u, nullptr, nullptr, &hEng) == 0u && hEng) {
            uint8_t filt[200]{};
            *reinterpret_cast<uint32_t*>(filt + 128) = 0x1002u; // FWP_ACTION_PERMIT
            uint64_t fid = 0ULL;
            if (FwpmFilterAdd0(hEng, filt, nullptr, &fid) != 0u || fid == 0ULL) allOk = false;
            if (FwpmFilterDeleteById0(hEng, fid) != 0u) allOk = false;
            if (FwpmEngineClose0(hEng) != 0u) allOk = false;
        } else { allOk = false; }
    }
    c->ok = allOk ? 1u : 0u;
    return c->ok;
}

static void RunLeakChild() noexcept {
    // Deliberately leak 1 D3DBlob (0xBA), 1 FltLib port (0xB6), 1 WFP engine + 1 filter (0xB8)
    void* blob = nullptr;
    (void)D3DCreateBlob(64u, &blob);
    void* hPort = nullptr;
    (void)FilterConnectCommunicationPort(L"\\LeakPort", 0u, nullptr, 0u, nullptr, &hPort);
    void* hEng = nullptr;
    if (FwpmEngineOpen0(nullptr, 10u, nullptr, nullptr, &hEng) == 0u && hEng) {
        uint8_t filt[200]{};
        *reinterpret_cast<uint32_t*>(filt + 128) = 0x1001u;
        uint64_t fid = 0ULL;
        (void)FwpmFilterAdd0(hEng, filt, nullptr, &fid);
    }
    ExitProcess(0x93u);
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(0xFFFFFFF5u);
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && WContains(cmdLine, L"/m93-leak")) {
        RunLeakChild();
    }

    OutStr("=== [MILESTONE 93] 86 Known DLLs (d3dcompiler_47/xmllite/fltlib/fwpuclnt) + LANDMARK 101 API-Sets + 376-WDK Suite ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign d3dcompiler_47.dll (83rd)
    {
        const char* src = "float4 vsMain(float3 p : POSITION) : SV_POSITION { return float4(p, 1); }";
        size_t sLen = 0; while (src[sLen]) ++sLen;
        void* code = nullptr; void* err = nullptr;
        bool ok = false;
        uint32_t dxbcLen = 0u;
        if (D3DCompile(src, sLen, "test.hlsl", nullptr, nullptr, "vsMain", "vs_5_0", 0u, 0u, &code, &err) == 0 && code) {
            auto getPtr = reinterpret_cast<void*(*)(void*)>(VtblOf(code)[3]);
            auto getSz  = reinterpret_cast<size_t(*)(void*)>(VtblOf(code)[4]);
            auto rel    = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(code)[2]);
            const auto* p = static_cast<const char*>(getPtr(code));
            dxbcLen = static_cast<uint32_t>(getSz(code));
            void* dis = nullptr; void* strp = nullptr;
            if (D3DDisassemble(p, dxbcLen, 0u, nullptr, &dis) == 0 && dis &&
                D3DStripShader(p, dxbcLen, 0u, &strp) == 0 && strp) {
                const auto* asmS = static_cast<const char*>(getPtr(dis));
                ok = (dxbcLen >= 44u && p[0] == 'D' && p[1] == 'X' && p[2] == 'B' && p[3] == 'C' &&
                      asmS && StrContains(asmS, "vs_5_0") && getSz(strp) == dxbcLen);
                rel(strp); rel(dis);
            }
            rel(code);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 1: Sovereign d3dcompiler_47.dll (83rd) DXBC Compile/Disasm (dxbcB=");
            OutU32(dxbcLen); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 1: d3dcompiler_47.dll failed\n"); }
    }

    // Test 2: Sovereign xmllite.dll (84th)
    {
        FreeMemStream ms{};
        ms.vtbl = GetMsVtbl();
        ms.refCount = 1u;
        void* wr = nullptr; void* rd = nullptr;
        bool ok = false;
        uint32_t xmlBytes = 0u;
        if (CreateXmlWriter(nullptr, &wr, nullptr) == 0 && wr) {
            auto setOut  = reinterpret_cast<int32_t(*)(void*, void*)>(VtblOf(wr)[3]);
            auto wStartD = reinterpret_cast<int32_t(*)(void*, uint32_t)>(VtblOf(wr)[26]);
            auto wStartE = reinterpret_cast<int32_t(*)(void*, const wchar_t*, const wchar_t*, const wchar_t*)>(VtblOf(wr)[27]);
            auto wAttr   = reinterpret_cast<int32_t(*)(void*, const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*)>(VtblOf(wr)[7]);
            auto wStr    = reinterpret_cast<int32_t(*)(void*, const wchar_t*)>(VtblOf(wr)[28]);
            auto wEndE   = reinterpret_cast<int32_t(*)(void*)>(VtblOf(wr)[15]);
            auto wEndD   = reinterpret_cast<int32_t(*)(void*)>(VtblOf(wr)[14]);
            auto relWr   = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(wr)[2]);
            setOut(wr, &ms);
            wStartD(wr, 0u);
            wStartE(wr, nullptr, L"Kernel", nullptr);
            wAttr(wr, nullptr, L"apisets", nullptr, L"101");
            wStr(wr, L"MicaNT93");
            wEndE(wr); wEndD(wr);
            relWr(wr);
            xmlBytes = ms.len;
            ms.pos = 0u;

            if (CreateXmlReader(nullptr, &rd, nullptr) == 0 && rd) {
                auto setIn  = reinterpret_cast<int32_t(*)(void*, void*)>(VtblOf(rd)[3]);
                auto readN  = reinterpret_cast<int32_t(*)(void*, uint32_t*)>(VtblOf(rd)[6]);
                auto mv1    = reinterpret_cast<int32_t(*)(void*)>(VtblOf(rd)[8]);
                auto getNm  = reinterpret_cast<int32_t(*)(void*, const wchar_t**, uint32_t*)>(VtblOf(rd)[14]);
                auto getVal = reinterpret_cast<int32_t(*)(void*, const wchar_t**, uint32_t*)>(VtblOf(rd)[16]);
                auto relRd  = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(rd)[2]);
                setIn(rd, &ms);
                uint32_t nt = 0u;
                bool sawE = false, sawA = false, sawT = false;
                while (readN(rd, &nt) == 0) {
                    if (nt == 1u) {
                        const wchar_t* nm = nullptr; getNm(rd, &nm, nullptr);
                        if (nm && WContains(nm, L"Kernel")) sawE = true;
                        if (mv1(rd) == 0) {
                            const wchar_t* av = nullptr; getVal(rd, &av, nullptr);
                            if (av && WContains(av, L"101")) sawA = true;
                        }
                    } else if (nt == 3u) {
                        const wchar_t* tv = nullptr; getVal(rd, &tv, nullptr);
                        if (tv && WContains(tv, L"MicaNT93")) sawT = true;
                    }
                }
                relRd(rd);
                ok = (xmlBytes > 40u && sawE && sawA && sawT);
            }
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 2: Sovereign xmllite.dll (84th) 26/32-Slot Pull XML (xmlB=");
            OutU32(xmlBytes); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 2: xmllite.dll failed\n"); }
    }

    // Test 3: Sovereign fltlib.dll (85th)
    {
        uint8_t buf[128]{};
        uint32_t retB = 0u;
        void* hFind = nullptr;
        bool ok = false;
        uint32_t instCnt = 0u;
        if (FilterFindFirst(0u, buf, sizeof(buf), &retB, &hFind) == 0 && hFind) {
            instCnt = *reinterpret_cast<uint32_t*>(buf + 8);
            uint32_t dummy = 0u;
            int32_t hrNext = FilterFindNext(hFind, 0u, buf, sizeof(buf), &dummy); // ERROR_NO_MORE_ITEMS
            void* hPort = nullptr;
            uint32_t inM = 0xCAFE0093u, outM = 0u, mRet = 0u;
            bool msgOk = false;
            if (FilterConnectCommunicationPort(L"\\MicaFlt", 0u, nullptr, 0u, nullptr, &hPort) == 0 && hPort) {
                if (FilterSendMessage(hPort, &inM, 4u, &outM, 4u, &mRet) == 0 &&
                    mRet == 4u && outM == (inM ^ 0x93F17000u)) msgOk = true;
                CloseHandle(hPort);
            }
            int32_t hrCls = FilterFindClose(hFind);
            ok = (instCnt == 2u && hrNext == static_cast<int32_t>(0x80070103u) && msgOk && hrCls == 0);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 3: Sovereign fltlib.dll (85th) Filter Port/Find (inst=");
            OutU32(instCnt); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 3: fltlib.dll failed\n"); }
    }

    // Test 4: Sovereign fwpuclnt.dll (86th)
    {
        void* hEng = nullptr;
        uint8_t sess[72]{};
        *reinterpret_cast<uint32_t*>(sess + 32) = 1u; // DYNAMIC
        bool ok = false;
        uint64_t fidCommit = 0ULL;
        if (FwpmEngineOpen0(nullptr, 10u, nullptr, sess, &hEng) == 0u && hEng) {
            // Test Tx Abort rollback first, then Tx Commit + Delete
            uint8_t filt[200]{};
            *reinterpret_cast<uint32_t*>(filt + 128) = 0x1001u; // BLOCK
            uint64_t fidAbort = 0ULL;
            uint32_t a1 = FwpmTransactionBegin0(hEng, 0u);
            uint32_t a2 = FwpmFilterAdd0(hEng, filt, nullptr, &fidAbort);
            uint32_t a3 = FwpmTransactionAbort0(hEng);
            uint32_t a4 = FwpmFilterDeleteById0(hEng, fidAbort); // Must NOT exist after abort!
            uint32_t c1 = FwpmTransactionBegin0(hEng, 0u);
            uint32_t c2 = FwpmFilterAdd0(hEng, filt, nullptr, &fidCommit);
            uint32_t c3 = FwpmTransactionCommit0(hEng);
            uint32_t c4 = FwpmFilterDeleteById0(hEng, fidCommit);
            uint32_t c5 = FwpmEngineClose0(hEng);
            ok = (a1 == 0u && a2 == 0u && a3 == 0u && a4 != 0u &&
                  c1 == 0u && c2 == 0u && fidCommit != 0ULL && c3 == 0u && c4 == 0u && c5 == 0u);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 4: Sovereign fwpuclnt.dll (86th) WFP Tx/Filter (fid=");
            OutHex32(static_cast<uint32_t>(fidCommit)); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 4: fwpuclnt.dll failed\n"); }
    }

    // Test 5: Unmodified Retail C++23 4-DLL Utility (unmod_m93_cxx23.exe)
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
            wchar_t cmd[] = L"C:\\Windows\\System32\\unmod_m93_cxx23.exe";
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
                ok = (exitCode == 0x93u && StrContains(outBuf, "d3dc=1 xml=1 flt=1 wfp=1"));
            }
            if (hWr) CloseHandle(hWr);
            CloseHandle(hRd);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=");
            OutHex32(exitCode); OutStr(" out="); OutU32(got); OutStr("B)\n");
        } else {
            OutStr("  [FAIL] Test 5: unmod_m93_cxx23.exe failed exit="); OutHex32(exitCode); OutStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency & Triple 0xB6/0xB8/0xBA Exit Auto-Reclamation
    {
        micant::abi::MicaM93Telemetry t0{}, t1{};
        QueryM93TelemetryMica(&t0);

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
        wchar_t leakCmd[] = L"C:\\Windows\\System32\\win32_m93_test.exe /m93-leak";
        uint32_t leakExit = 0u;
        if (CreateProcessW(nullptr, leakCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &leakExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        QueryM93TelemetryMica(&t1);
        uint32_t dAp   = t1.apOpsTotal - t0.apOpsTotal;
        uint32_t dFlt  = t1.reclaimedFlt - t0.reclaimedFlt;
        uint32_t dWfp  = t1.reclaimedWfp - t0.reclaimedWfp;
        uint32_t dD3dc = t1.reclaimedD3dc - t0.reclaimedD3dc;
        bool ok = (apOk && leakExit == 0x93u && dAp >= 45u && dFlt >= 1u && dWfp >= 1u && dD3dc >= 1u &&
                   t1.fltHandlesActive == 0u && t1.wfpEnginesActive == 0u && t1.wfpFiltersActive == 0u && t1.d3dcCtxActive == 0u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency & Triple 0xB6/0xB8/0xBA Reclaim (apOps=");
            OutU32(dAp); OutStr(" recFlt="); OutU32(dFlt); OutStr(" recWfp="); OutU32(dWfp);
            OutStr(" recD3dc="); OutU32(dD3dc); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 6: AP/Reclaim failed\n"); }
    }

    // Test 7: Landmark 376-Export WDK Audit via Ring-0 micadiag.sys (IOCTL 0x0022013C, 372 IAT!)
    {
        micant::abi::MicaM93WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) io.deviceName[i] = dev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M93_WDK_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        int32_t rc = DeviceIoControlMica(&io);
        bool ok = (rc == 1 && rep.magic == micant::abi::MICA_M93_MAGIC &&
                   rep.wdkExportCount == 376u && rep.createDeleteOk == 1u && rep.insertLookupOk == 1u &&
                   rep.removeOk == 1u && rep.enumOk == 1u && rep.insertedCount == 6u &&
                   rep.enumeratedCount == 6u && rep.finalCount == 4u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: Landmark 376-WDK RTL_DYNAMIC_HASH_TABLE Audit (ins=");
            OutU32(rep.insertedCount); OutStr(" enum="); OutU32(rep.enumeratedCount);
            OutStr(" fin="); OutU32(rep.finalCount); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 7: Landmark 376-WDK IOCTL failed\n"); }
    }

    // Test 8: Zero-Leak M93 Telemetry (LANDMARK 101 API-SETS!)
    {
        micant::abi::MicaM93Telemetry tel{};
        int32_t okQ = QueryM93TelemetryMica(&tel);
        bool ok = (okQ == 1 && tel.magic == micant::abi::MICA_M93_MAGIC &&
                   tel.knownDllCount >= 86u && tel.apiSetCount >= 101u && tel.wdkExportCount >= 376u &&
                   tel.fltHandlesActive == 0u && tel.wfpEnginesActive == 0u &&
                   tel.wfpFiltersActive == 0u && tel.d3dcCtxActive == 0u &&
                   tel.d3dcCompilesTotal >= 11u && tel.xmlParsesTotal >= 2u &&
                   tel.fltMessagesTotal >= 11u && tel.wfpTxCommitted >= 2u && tel.wdkHashTableCalls >= 21u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M93 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" d3dc="); OutU32(tel.d3dcCompilesTotal); OutStr(" xml="); OutU32(tel.xmlParsesTotal);
            OutStr(" fltM="); OutU32(tel.fltMessagesTotal); OutStr(" wfpTx="); OutU32(tel.wfpTxCommitted);
            OutStr(" wdkCalls="); OutU32(tel.wdkHashTableCalls); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 8: M93 Telemetry failed\n"); }
    }

    OutStr("=== [MILESTONE 93] RESULT: ");
    OutU32(passed);
    OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
