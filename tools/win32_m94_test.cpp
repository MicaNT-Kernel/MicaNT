// ============================================================================
// MicaNT: Milestone 94 Verification Suite — LANDMARK 90 Sovereign Known System32
// DLLs (xaudio2_9.dll 87th, wldap32.dll 88th, odbc32.dll 89th, winusb.dll 90th),
// 105 API-Set v6 Contracts, Unmodified Retail C++23 4-DLL Utility, 4-Core AP
// Concurrency & 4-Tag 0xBC/0xBE/0xC0/0xC2 Reclaim, and Landmark 384-Export WDK
// (Security Descriptor Self-Relative Serialization + ACL/SID + IPv6 Wide,
// 380 micadiag.sys IAT)!
// (tools/win32_m94_test.cpp)
//
// ZERO direct syscalls; 100% dynamic PE32+ IAT through System32 DLLs.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/xa2_ldap_odbc_wusb94.hpp"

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

#pragma pack(push, 1)
struct TestXa2VoiceDetails {
    uint32_t creationFlags;
    uint32_t activeFlags;
    uint32_t inputChannels;
    uint32_t inputSampleRate;
};
struct TestXa2Buffer {
    uint32_t       flags;
    uint32_t       audioBytes;
    const uint8_t* pAudioData;
    uint32_t       playBegin;
    uint32_t       playLength;
    uint32_t       loopBegin;
    uint32_t       loopLength;
    uint32_t       loopCount;
    void*          pContext;
};
struct TestXa2VoiceState {
    void*    pCurrentBufferContext;
    uint32_t buffersQueued;
    uint64_t samplesPlayed;
};
struct TestWaveFormatEx {
    uint16_t wFormatTag;
    uint16_t nChannels;
    uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;
    uint16_t cbSize;
};
struct TestUsbIfaceDesc {
    uint8_t bLength;
    uint8_t bDescriptorType;
    uint8_t bInterfaceNumber;
    uint8_t bAlternateSetting;
    uint8_t bNumEndpoints;
    uint8_t bInterfaceClass;
    uint8_t bInterfaceSubClass;
    uint8_t bInterfaceProtocol;
    uint8_t iInterface;
};
struct TestWinUsbSetup {
    uint8_t  requestType;
    uint8_t  request;
    uint16_t value;
    uint16_t index;
    uint16_t length;
};
#pragma pack(pop)

struct TestWinUsbPipeInfo {
    uint32_t pipeType;
    uint8_t  pipeId;
    uint8_t  pad0;
    uint16_t maxPkt;
    uint8_t  interval;
    uint8_t  pad1[3];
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
__declspec(dllimport) int32_t  QueryM94TelemetryMica(micant::abi::MicaM94Telemetry* outTel) noexcept;

// Sovereign xaudio2_9.dll (87th)
__declspec(dllimport) int32_t  XAudio2Create(void** ppXAudio2, uint32_t flags, uint32_t proc) noexcept;

// Sovereign wldap32.dll (88th)
__declspec(dllimport) void*    ldap_initW(const wchar_t*, uint32_t) noexcept;
__declspec(dllimport) uint32_t ldap_unbind(void*) noexcept;
__declspec(dllimport) uint32_t ldap_simple_bind_sW(void*, const wchar_t*, const wchar_t*) noexcept;
__declspec(dllimport) uint32_t ldap_search_sW(void*, const wchar_t*, uint32_t, const wchar_t*, wchar_t**, uint32_t, void**) noexcept;
__declspec(dllimport) uint32_t ldap_count_entries(void*, void*) noexcept;
__declspec(dllimport) void*    ldap_first_entry(void*, void*) noexcept;
__declspec(dllimport) wchar_t* ldap_get_dnW(void*, void*) noexcept;
__declspec(dllimport) void     ldap_memfreeW(wchar_t*) noexcept;
__declspec(dllimport) uint32_t ldap_msgfree(void*) noexcept;

// Sovereign odbc32.dll (89th)
__declspec(dllimport) int16_t  SQLAllocHandle(int16_t, void*, void**) noexcept;
__declspec(dllimport) int16_t  SQLFreeHandle(int16_t, void*) noexcept;
__declspec(dllimport) int16_t  SQLSetEnvAttr(void*, int32_t, void*, int32_t) noexcept;
__declspec(dllimport) int16_t  SQLDriverConnectW(void*, void*, const wchar_t*, int16_t, wchar_t*, int16_t, int16_t*, uint16_t) noexcept;
__declspec(dllimport) int16_t  SQLDisconnect(void*) noexcept;
__declspec(dllimport) int16_t  SQLExecDirectW(void*, const wchar_t*, int32_t) noexcept;
__declspec(dllimport) int16_t  SQLNumResultCols(void*, int16_t*) noexcept;
__declspec(dllimport) int16_t  SQLFetch(void*) noexcept;
__declspec(dllimport) int16_t  SQLGetData(void*, uint16_t, int16_t, void*, int64_t, int64_t*) noexcept;

// Sovereign winusb.dll (90th - LANDMARK 90 KNOWN DLLs!)
__declspec(dllimport) int32_t  WinUsb_Initialize(void*, void**) noexcept;
__declspec(dllimport) int32_t  WinUsb_Free(void*) noexcept;
__declspec(dllimport) int32_t  WinUsb_QueryInterfaceSettings(void*, uint8_t, TestUsbIfaceDesc*) noexcept;
__declspec(dllimport) int32_t  WinUsb_QueryPipe(void*, uint8_t, uint8_t, TestWinUsbPipeInfo*) noexcept;
__declspec(dllimport) int32_t  WinUsb_ControlTransfer(void*, TestWinUsbSetup, uint8_t*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  WinUsb_WritePipe(void*, uint8_t, uint8_t*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  WinUsb_ReadPipe(void*, uint8_t, uint8_t*, uint32_t, uint32_t*, void*) noexcept;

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
static bool StrEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] && b[i] && a[i] == b[i]) ++i;
    return a[i] == b[i];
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
static const uintptr_t* VtblOf(void* obj) noexcept {
    return *reinterpret_cast<const uintptr_t* const*>(obj);
}

struct ApWorkerArg {
    uint32_t tid;
    volatile uint32_t ok;
};

static uint32_t ApWorkerProc(void* p) noexcept {
    auto* a = static_cast<ApWorkerArg*>(p);
    bool allOk = true;

    for (uint32_t iter = 0u; iter < 2u; ++iter) {
        // XAudio2 create + submit + release on AP core
        void* xa2 = nullptr;
        if (XAudio2Create(&xa2, 0u, 1u) == 0 && xa2) {
            const auto* vt = VtblOf(xa2);
            using CreateSrcFn = int32_t(*)(void*, void**, const TestWaveFormatEx*, uint32_t, float, void*, const void*, const void*) noexcept;
            using RelFn = uint32_t(*)(void*) noexcept;
            TestWaveFormatEx wfx{ 1u, 2u, 48000u, 192000u, 4u, 16u, 0u };
            void* sv = nullptr;
            if (reinterpret_cast<CreateSrcFn>(vt[5])(xa2, &sv, &wfx, 0u, 2.0f, nullptr, nullptr, nullptr) == 0 && sv) {
                const auto* svt = VtblOf(sv);
                using SubFn = int32_t(*)(void*, const TestXa2Buffer*, const void*) noexcept;
                using DstFn = void(*)(void*) noexcept;
                uint8_t pcm[128]{};
                TestXa2Buffer b{}; b.audioBytes = 128u; b.pAudioData = pcm;
                if (reinterpret_cast<SubFn>(svt[21])(sv, &b, nullptr) != 0) allOk = false;
                reinterpret_cast<DstFn>(svt[18])(sv);
            } else allOk = false;
            reinterpret_cast<RelFn>(vt[2])(xa2);
        } else allOk = false;

        // WLDAP32 init + bind + search + unbind on AP core
        void* ld = ldap_initW(L"dc.micant.local", 389u);
        if (ld) {
            void* res = nullptr;
            if (ldap_simple_bind_sW(ld, L"CN=AP", L"pw") != 0u ||
                ldap_search_sW(ld, L"DC=micant,DC=local", 2u, L"(cn=*)", nullptr, 0u, &res) != 0u ||
                !res || ldap_count_entries(ld, res) != 2u) allOk = false;
            if (res) ldap_msgfree(res);
            if (ldap_unbind(ld) != 0u) allOk = false;
        } else allOk = false;

        // ODBC32 alloc + exec + free on AP core
        void* stmt = nullptr;
        if (SQLAllocHandle(3, nullptr, &stmt) == 0 && stmt) {
            if (SQLExecDirectW(stmt, L"SELECT 1", -3) != 0) allOk = false;
            if (SQLFreeHandle(3, stmt) != 0) allOk = false;
        } else allOk = false;

        // WinUSB init + bulk write/read + free on AP core
        void* usb = nullptr;
        if (WinUsb_Initialize(reinterpret_cast<void*>(static_cast<uintptr_t>(0x9410u + a->tid)), &usb) && usb) {
            uint8_t tx[8] = { 'A','P', static_cast<uint8_t>('0' + a->tid), static_cast<uint8_t>('0' + iter), 'M','9','4','!' };
            uint8_t rx[8]{};
            uint32_t wr = 0u, rd = 0u;
            if (!WinUsb_WritePipe(usb, 0x02u, tx, 8u, &wr, nullptr) ||
                !WinUsb_ReadPipe(usb, 0x81u, rx, 8u, &rd, nullptr) ||
                wr != 8u || rd != 8u || rx[2] != tx[2] || rx[3] != tx[3]) allOk = false;
            if (!WinUsb_Free(usb)) allOk = false;
        } else allOk = false;
    }

    a->ok = allOk ? 1u : 0u;
    return 0u;
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(static_cast<uint32_t>(-11));
    const wchar_t* cmd = GetCommandLineW();

    // Child leak-reclamation probe: intentionally leak 1 handle of EVERY new M94 tag (0xBC/0xBE/0xC0/0xC2)!
    if (cmd && WContains(cmd, L"/m94-leak")) {
        void* xa2 = nullptr;
        (void)XAudio2Create(&xa2, 0u, 1u);
        (void)ldap_initW(L"leak.micant.local", 389u);
        void* env = nullptr;
        (void)SQLAllocHandle(1, nullptr, &env);
        void* usb = nullptr;
        (void)WinUsb_Initialize(reinterpret_cast<void*>(static_cast<uintptr_t>(0x9499u)), &usb);
        ExitProcess(0x94u);
    }

    OutStr("=== [MILESTONE 94] LANDMARK 90 Known DLLs (xaudio2_9/wldap32/odbc32/winusb) + 105 API-Sets + 384-WDK Suite ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign xaudio2_9.dll (87th) COM Engine + Non-IUnknown Mastering/Source Voices
    {
        bool ok = false;
        void* xa2 = nullptr;
        uint32_t chMask = 0u;
        uint64_t samples = 0ULL;
        if (XAudio2Create(&xa2, 0u, 1u) == 0 && xa2) {
            const auto* vt = VtblOf(xa2);
            using CreateMasterFn = int32_t(*)(void*, void**, uint32_t, uint32_t, uint32_t, const wchar_t*, const void*, uint32_t) noexcept;
            using CreateSrcFn    = int32_t(*)(void*, void**, const TestWaveFormatEx*, uint32_t, float, void*, const void*, const void*) noexcept;
            using RelFn          = uint32_t(*)(void*) noexcept;
            void* mv = nullptr;
            if (reinterpret_cast<CreateMasterFn>(vt[7])(xa2, &mv, 2u, 48000u, 0u, nullptr, nullptr, 0u) == 0 && mv) {
                const auto* mvt = VtblOf(mv);
                using DetFn  = void(*)(void*, TestXa2VoiceDetails*) noexcept;
                using MaskFn = int32_t(*)(void*, uint32_t*) noexcept;
                using DstFn  = void(*)(void*) noexcept;
                TestXa2VoiceDetails mvd{};
                reinterpret_cast<DetFn>(mvt[0])(mv, &mvd);
                (void)reinterpret_cast<MaskFn>(mvt[19])(mv, &chMask);

                TestWaveFormatEx wfx{ 1u, 2u, 48000u, 192000u, 4u, 16u, 0u };
                void* sv = nullptr;
                if (reinterpret_cast<CreateSrcFn>(vt[5])(xa2, &sv, &wfx, 0u, 2.0f, nullptr, nullptr, nullptr) == 0 && sv) {
                    const auto* svt = VtblOf(sv);
                    using StartFn = int32_t(*)(void*, uint32_t, uint32_t) noexcept;
                    using SubFn   = int32_t(*)(void*, const TestXa2Buffer*, const void*) noexcept;
                    using StateFn = void(*)(void*, TestXa2VoiceState*, uint32_t) noexcept;
                    uint8_t pcm[2048]{};
                    void* tag = reinterpret_cast<void*>(static_cast<uintptr_t>(0x94BEEF00u));
                    TestXa2Buffer xb{}; xb.audioBytes = 2048u; xb.pAudioData = pcm; xb.pContext = tag;
                    int32_t s1 = reinterpret_cast<StartFn>(svt[19])(sv, 0u, 0u);
                    int32_t s2 = reinterpret_cast<SubFn>(svt[21])(sv, &xb, nullptr);
                    TestXa2VoiceState st{};
                    reinterpret_cast<StateFn>(svt[25])(sv, &st, 0u);
                    samples = st.samplesPlayed;
                    reinterpret_cast<DstFn>(svt[18])(sv);
                    ok = (mvd.inputChannels == 2u && mvd.inputSampleRate == 48000u && chMask == 0x3u &&
                          s1 == 0 && s2 == 0 && st.buffersQueued == 1u && samples == 512ULL &&
                          st.pCurrentBufferContext == tag);
                }
                reinterpret_cast<DstFn>(mvt[18])(mv);
            }
            reinterpret_cast<RelFn>(vt[2])(xa2);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 1: Sovereign xaudio2_9.dll (87th) IXAudio2+Mastering(20)+Source(29) mask=");
            OutHex32(chMask); OutStr(" samples="); OutU32(static_cast<uint32_t>(samples)); OutStr("\n");
        } else {
            OutStr("  [FAIL] Test 1: xaudio2_9.dll\n");
        }
    }

    // Test 2: Sovereign wldap32.dll (88th) Active Directory / LDAP Bind & Subtree Search
    {
        bool ok = false;
        uint32_t cnt = 0u;
        void* ld = ldap_initW(L"dc1.micant.local", 389u);
        if (ld) {
            uint32_t bSt = ldap_simple_bind_sW(ld, L"CN=Admin,DC=micant,DC=local", L"pw");
            void* res = nullptr;
            uint32_t sSt = ldap_search_sW(ld, L"DC=micant,DC=local", 2u, L"(objectClass=*)", nullptr, 0u, &res);
            if (bSt == 0u && sSt == 0u && res) {
                cnt = ldap_count_entries(ld, res);
                void* ent = ldap_first_entry(ld, res);
                wchar_t* dn = ent ? ldap_get_dnW(ld, ent) : nullptr;
                ok = (cnt == 2u && dn && WContains(dn, L"CN=MicaNT-DC,DC=micant,DC=local"));
                if (dn) ldap_memfreeW(dn);
                ldap_msgfree(res);
            }
            if (ldap_unbind(ld) != 0u) ok = false;
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 2: Sovereign wldap32.dll (88th) ldap_init+bind+search+dn entries=");
            OutU32(cnt); OutStr("\n");
        } else {
            OutStr("  [FAIL] Test 2: wldap32.dll\n");
        }
    }

    // Test 3: Sovereign odbc32.dll (89th) SQL ENV/DBC/STMT + Exec + Fetch + GetData
    {
        bool ok = false;
        int16_t cols = 0;
        void* env = nullptr; void* dbc = nullptr; void* stmt = nullptr;
        if (SQLAllocHandle(1, nullptr, &env) == 0 && env) {
            (void)SQLSetEnvAttr(env, 200, reinterpret_cast<void*>(static_cast<uintptr_t>(3u)), 0);
            if (SQLAllocHandle(2, env, &dbc) == 0 && dbc) {
                wchar_t outConn[128]{}; int16_t outLen = 0;
                if (SQLDriverConnectW(dbc, nullptr, L"DRIVER={MicaNT};", -3, outConn, 128, &outLen, 0u) == 0 &&
                    SQLAllocHandle(3, dbc, &stmt) == 0 && stmt) {
                    char c1[64]{}, c2[64]{};
                    int64_t l1 = 0, l2 = 0;
                    if (SQLExecDirectW(stmt, L"SELECT a, b FROM t", -3) == 0 &&
                        SQLNumResultCols(stmt, &cols) == 0 && cols == 2 &&
                        SQLFetch(stmt) == 0 &&
                        SQLGetData(stmt, 1u, 1, c1, sizeof(c1), &l1) == 0 &&
                        SQLGetData(stmt, 2u, 1, c2, sizeof(c2), &l2) == 0 &&
                        SQLFetch(stmt) == 100) {
                        ok = (StrEq(c1, "MicaNT-94") && StrEq(c2, "90-KnownDLLs") && l1 == 9 && l2 == 12);
                    }
                    SQLFreeHandle(3, stmt);
                }
                SQLDisconnect(dbc);
                SQLFreeHandle(2, dbc);
            }
            SQLFreeHandle(1, env);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 3: Sovereign odbc32.dll (89th) ENV+DBC+STMT+Exec+Fetch cols=");
            OutU32(static_cast<uint32_t>(cols)); OutStr(" (MicaNT-94 / 90-KnownDLLs)\n");
        } else {
            OutStr("  [FAIL] Test 3: odbc32.dll\n");
        }
    }

    // Test 4: Sovereign winusb.dll (LANDMARK 90th Known DLL!) Control + Bulk Pipe Loopback
    {
        bool ok = false;
        uint32_t ctrlLen = 0u, wrLen = 0u, rdLen = 0u;
        void* usb = nullptr;
        if (WinUsb_Initialize(reinterpret_cast<void*>(static_cast<uintptr_t>(0x9401u)), &usb) && usb) {
            TestUsbIfaceDesc idesc{};
            TestWinUsbPipeInfo p0{}, p1{};
            TestWinUsbSetup setup{ 0x80u, 6u, 0x0100u, 0u, 18u };
            uint8_t desc[18]{};
            uint8_t tx[12] = { 'L','A','N','D','M','A','R','K','9','0','!','!' };
            uint8_t rx[12]{};
            if (WinUsb_QueryInterfaceSettings(usb, 0u, &idesc) &&
                WinUsb_QueryPipe(usb, 0u, 0u, &p0) &&
                WinUsb_QueryPipe(usb, 0u, 1u, &p1) &&
                WinUsb_ControlTransfer(usb, setup, desc, 18u, &ctrlLen, nullptr) &&
                WinUsb_WritePipe(usb, p1.pipeId, tx, 12u, &wrLen, nullptr) &&
                WinUsb_ReadPipe(usb, p0.pipeId, rx, 12u, &rdLen, nullptr)) {
                bool eq = (wrLen == 12u && rdLen == 12u);
                for (size_t i = 0; i < 12u && eq; ++i) if (tx[i] != rx[i]) eq = false;
                ok = (idesc.bNumEndpoints == 2u && p0.pipeId == 0x81u && p1.pipeId == 0x02u &&
                      ctrlLen == 18u && desc[0] == 18u && desc[1] == 1u && eq);
            }
            if (!WinUsb_Free(usb)) ok = false;
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 4: Sovereign winusb.dll (LANDMARK 90th!) ctrl=");
            OutU32(ctrlLen); OutStr("B bulkLoop="); OutU32(rdLen); OutStr("B\n");
        } else {
            OutStr("  [FAIL] Test 4: winusb.dll\n");
        }
    }

    // Test 5: Unmodified Retail C++23 4-DLL Utility (unmod_m94_cxx23.exe -> Exit=0x94!)
    {
        bool ok = false;
        uint32_t ec = 0u;
        uint32_t gotBytes = 0u;
        void* hRd = nullptr; void* hWr = nullptr;
        TestSecAttr sa{ sizeof(TestSecAttr), nullptr, 1 };
        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            TestStartupInfoW si{};
            si.cb      = sizeof(TestStartupInfoW);
            si.f[7]    = 0x00000100u; // STARTF_USESTDHANDLES
            si.hStdOut = hWr;
            si.hStdErr = hWr;
            TestProcInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_m94_cxx23.exe";
            if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                GetExitCodeProcess(pi.hProcess, &ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                char outBuf[512]{};
                uint32_t r = 0u;
                while (gotBytes + 1u < sizeof(outBuf) && ReadFile(hRd, outBuf + gotBytes, static_cast<uint32_t>(sizeof(outBuf) - 1u - gotBytes), &r, nullptr) && r > 0u) {
                    gotBytes += r;
                }
                outBuf[gotBytes] = '\0';
                ok = (ec == 0x94u && StrContains(outBuf, "xa2=1 ldap=1 odbc=1 wusb=1"));
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m94_cxx23.exe Exit=");
            OutHex32(ec); OutStr(" out="); OutU32(gotBytes); OutStr("B\n");
        } else {
            OutStr("  [FAIL] Test 5: unmod_m94_cxx23.exe ec="); OutHex32(ec); OutStr("\n");
        }
    }

    // Test 6: 4-Core SMP AP Concurrency + Child 4-Tag (0xBC/0xBE/0xC0/0xC2) Automatic Reclamation
    {
        ApWorkerArg args[4]{};
        void* ths[4]{};
        bool created = true;
        for (uint32_t i = 0u; i < 4u; ++i) {
            args[i].tid = i; args[i].ok = 0u;
            ths[i] = CreateThread(nullptr, 0u, &ApWorkerProc, &args[i], 0u, nullptr);
            if (!ths[i]) created = false;
        }
        bool apOk = created;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (ths[i]) {
                WaitForSingleObject(ths[i], 10000u);
                CloseHandle(ths[i]);
            }
            if (args[i].ok != 1u) apOk = false;
        }

        // Spawn child that intentionally leaks 0xBC + 0xBE + 0xC0 + 0xC2 and exits
        bool leakOk = false;
        TestStartupInfoW si{}; si.cb = sizeof(TestStartupInfoW);
        TestProcInfo pi{};
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_m94_test.exe /m94-leak";
        if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 10000u);
            uint32_t ec = 0u;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            leakOk = (ec == 0x94u);
        }

        if (apOk && leakOk) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 4-Tag 0xBC/0xBE/0xC0/0xC2 Auto-Reclaim\n");
        } else {
            OutStr("  [FAIL] Test 6: apOk="); OutU32(apOk ? 1u : 0u);
            OutStr(" leakOk="); OutU32(leakOk ? 1u : 0u); OutStr("\n");
        }
    }

    // Test 7: Landmark 384-Export WDK Audit (SD Self-Relative + ACL/SID + IPv6 Wide, 380 micadiag.sys IAT!)
    {
        micant::abi::MicaM94WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M94_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t okIoctl = DeviceIoControlMica(&req);
        bool ok = (okIoctl == 1 &&
                   rep.magic == micant::abi::MICA_M94_MAGIC &&
                   rep.wdkExportCount == 384u &&
                   rep.sidInspectOk == 1u && rep.aclInspectOk == 1u &&
                   rep.sdSelfRelRoundTripOk == 1u && rep.ipv6WideRoundTripOk == 1u &&
                   rep.sdSelfRelBytes == 164u && rep.aceCountObserved == 2u &&
                   rep.ipv6Word0Observed == 0x2001u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: Landmark 384-WDK Audit (SD SelfRel=");
            OutU32(rep.sdSelfRelBytes); OutStr("B ACEs="); OutU32(rep.aceCountObserved);
            OutStr(" IPv6W0="); OutHex32(rep.ipv6Word0Observed); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 7: WDK384 ok="); OutU32(static_cast<uint32_t>(okIoctl));
            OutStr(" sid="); OutU32(rep.sidInspectOk); OutStr(" acl="); OutU32(rep.aclInspectOk);
            OutStr(" sd="); OutU32(rep.sdSelfRelRoundTripOk); OutStr(" v6="); OutU32(rep.ipv6WideRoundTripOk);
            OutStr(" sz="); OutU32(rep.sdSelfRelBytes); OutStr("\n");
        }
    }

    // Test 8: Zero-Leak M94 Telemetry (LANDMARK 90 KNOWN DLLs + 105 API-SETS + 384 WDK!)
    {
        micant::abi::MicaM94Telemetry tel{};
        int32_t qOk = QueryM94TelemetryMica(&tel);
        bool ok = (qOk != 0 && tel.magic == micant::abi::MICA_M94_MAGIC &&
                   tel.knownDllCount >= 90u && tel.apiSetCount >= 105u && tel.wdkExportCount >= 384u &&
                   tel.xa2EnginesActive == 0u && tel.ldapSessionsActive == 0u &&
                   tel.odbcHandlesActive == 0u && tel.winUsbHandlesActive == 0u &&
                   tel.xa2BuffersSubmitted >= 10u && tel.ldapSearchesTotal >= 10u &&
                   tel.odbcQueriesTotal >= 10u && tel.winUsbXfersTotal >= 20u &&
                   tel.reclaimedXa2 >= 1u && tel.reclaimedLdap >= 1u &&
                   tel.reclaimedOdbc >= 1u && tel.reclaimedWinUsb >= 1u &&
                   tel.apOpsTotal >= 20u && tel.wdkSecSdIpv6Calls >= 12u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M94 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" xa2B="); OutU32(tel.xa2BuffersSubmitted); OutStr(" ldapS="); OutU32(tel.ldapSearchesTotal);
            OutStr(" odbcQ="); OutU32(tel.odbcQueriesTotal); OutStr(" usbX="); OutU32(tel.winUsbXfersTotal);
            OutStr(" wdkCalls="); OutU32(tel.wdkSecSdIpv6Calls); OutStr(" apOps="); OutU32(tel.apOpsTotal);
            OutStr(" rec="); OutU32(tel.reclaimedXa2); OutStr("/"); OutU32(tel.reclaimedLdap);
            OutStr("/"); OutU32(tel.reclaimedOdbc); OutStr("/"); OutU32(tel.reclaimedWinUsb); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 8: M94 Telemetry active="); OutU32(tel.xa2EnginesActive);
            OutStr("/"); OutU32(tel.ldapSessionsActive); OutStr("/"); OutU32(tel.odbcHandlesActive);
            OutStr("/"); OutU32(tel.winUsbHandlesActive); OutStr(" rec="); OutU32(tel.reclaimedXa2);
            OutStr("/"); OutU32(tel.reclaimedLdap); OutStr("/"); OutU32(tel.reclaimedOdbc);
            OutStr("/"); OutU32(tel.reclaimedWinUsb); OutStr(" ap="); OutU32(tel.apOpsTotal);
            OutStr(" wdk="); OutU32(tel.wdkSecSdIpv6Calls); OutStr("\n");
        }
    }

    OutStr("=== [MILESTONE 94] RESULT: "); OutU32(passed); OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
