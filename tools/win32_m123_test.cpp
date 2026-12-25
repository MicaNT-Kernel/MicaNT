// ============================================================================
// MicaNT: Milestone 123 (206 Sovereign Known System32 DLLs!)
//   d3dx9_41 (203rd), computestorage (204th), winhvplatform (205th), webauthn (206th)
//   221 API-Set v6 Contracts | 616 Unique WDK Exports (612 IAT!)
//   Disjoint Extended 16-Bit Tags: 0xFF37 / 0xFF38 / 0xFF39 | Zero Direct Syscalls
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"

extern "C" {

using HANDLE = void*;
using BOOL   = int32_t;
using DWORD  = uint32_t;

struct SecAttr { DWORD nLen; void* lpSD; BOOL bInh; };
struct StartupInfoW {
    DWORD cb; uint16_t* lpRes; uint16_t* lpDesk; uint16_t* lpTitle;
    DWORD x, y, xs, ys, xc, yc, fa, fl; uint16_t sw, cb2; uint8_t* lp2;
    HANDLE hIn, hOut, hErr;
};
struct ProcessInfo { HANDLE hProcess; HANDLE hThread; DWORD pid; DWORD tid; };

__declspec(dllimport) HANDLE   GetStdHandle(DWORD nStdHandle) noexcept;
__declspec(dllimport) BOOL     WriteFile(HANDLE hFile, const void* lpBuf, DWORD nBytes, DWORD* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) BOOL     ReadFile(HANDLE hFile, const void* lpBuf, DWORD nBytes, DWORD* lpRead, void* lpOv) noexcept;
__declspec(dllimport) BOOL     CloseHandle(HANDLE hObj) noexcept;
__declspec(dllimport) BOOL     CreatePipe(HANDLE* hRd, HANDLE* hWr, SecAttr* lpSA, DWORD nSize) noexcept;
__declspec(dllimport) BOOL     CreateProcessW(const uint16_t* app, uint16_t* cmd, void* pa, void* ta, BOOL inh, DWORD flags, void* env, const uint16_t* cwd, StartupInfoW* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) DWORD    WaitForSingleObject(HANDLE hHandle, DWORD dwMs) noexcept;
__declspec(dllimport) BOOL     GetExitCodeProcess(HANDLE hProcess, DWORD* lpExitCode) noexcept;
__declspec(dllimport) HANDLE   CreateThread(void* sa, size_t ss, DWORD (*fn)(void*), void* param, DWORD flags, DWORD* tid) noexcept;
__declspec(dllimport) const uint16_t* GetCommandLineW() noexcept;
__declspec(dllimport) BOOL     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) BOOL     QueryM123TelemetryMica(micant::abi::MicaM123Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD code) noexcept;

// Sovereign d3dx9_41.dll (203rd)
__declspec(dllimport) int32_t  D3DXCheckVersion(uint32_t d3dSdkVer, uint32_t d3dxSdkVer) noexcept;
__declspec(dllimport) int32_t  D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept;

// Sovereign computestorage.dll (204th)
__declspec(dllimport) int32_t HcsInitializeWritableLayer(const uint16_t* path, const uint16_t* data, const uint16_t* opts) noexcept;
__declspec(dllimport) int32_t HcsDestroyLayer(const uint16_t* path) noexcept;
__declspec(dllimport) int32_t HcsAttachLayerStorageFilter(const uint16_t* path, const uint16_t* data) noexcept;
__declspec(dllimport) int32_t HcsDetachLayerStorageFilter(const uint16_t* path) noexcept;

// Sovereign winhvplatform.dll (205th)
__declspec(dllimport) int32_t WHvCreatePartition(void** part) noexcept;
__declspec(dllimport) int32_t WHvDeletePartition(void* part) noexcept;
__declspec(dllimport) int32_t WHvSetupPartition(void* part) noexcept;
__declspec(dllimport) int32_t WHvCreateVirtualProcessor(void* part, uint32_t vpIndex, uint32_t flags) noexcept;
__declspec(dllimport) int32_t WHvDeleteVirtualProcessor(void* part, uint32_t vpIndex) noexcept;
__declspec(dllimport) int32_t WHvGetCapability(uint32_t code, void* buf, uint32_t sz, uint32_t* written) noexcept;

// Sovereign webauthn.dll (206th)
__declspec(dllimport) uint32_t WebAuthNGetApiVersionNumber() noexcept;
__declspec(dllimport) int32_t  WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(int32_t* pbAvail) noexcept;
__declspec(dllimport) int32_t  WebAuthNAuthenticatorMakeCredential(void*, const void*, const void*, const void*, const void*, const void*, void**) noexcept;
__declspec(dllimport) void     WebAuthNFreeCredentialAttestation(void*) noexcept;
__declspec(dllimport) int32_t  WebAuthNGetCancellationId(void* guid) noexcept;

} // extern "C"

namespace {

struct ComObjRaw { void** lpVtbl; uint64_t kHandle; uint32_t refCount; uint32_t numBytes; };
struct WebAuthnAttRaw {
    uint32_t dwVersion; uint32_t pad0; const uint16_t* fmt;
    uint32_t cbAuth; uint32_t pad1; uint8_t* pbAuth;
    uint32_t cbAtt; uint32_t pad2; uint8_t* pbAtt;
    uint32_t decType; uint32_t pad3; void* pvDec;
    uint32_t cbObj; uint32_t pad4; uint8_t* pbObj;
    uint32_t cbCred; uint32_t pad5; uint8_t* pbCred;
    uint64_t kHandle;
};
using ReleaseFn   = uint32_t (*)(void*) noexcept;
using GetSize32Fn = uint32_t (*)(void*) noexcept;

HANDLE g_out = nullptr;

void printStr(const char* s) noexcept {
    if (!g_out || !s) return;
    DWORD len = 0; while (s[len]) ++len;
    DWORD wr = 0; WriteFile(g_out, s, len, &wr, nullptr);
}

void printU32(uint32_t v) noexcept {
    char buf[16]; int i = 0;
    if (v == 0u) { printStr("0"); return; }
    while (v > 0u) { buf[i++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
    char rev[16]; for (int j = 0; j < i; ++j) rev[j] = buf[i - 1 - j]; rev[i] = '\0';
    printStr(rev);
}

void printHex32(uint32_t v) noexcept {
    const char hex[] = "0123456789ABCDEF";
    char buf[11]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0'; printStr(buf);
}

bool cmdContainsAscii(const uint16_t* w, const char* needle) noexcept {
    if (!w || !needle) return false;
    for (size_t i = 0; w[i]; ++i) {
        size_t j = 0;
        while (needle[j] && w[i + j] == static_cast<uint16_t>(static_cast<unsigned char>(needle[j]))) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

struct ApWorkerCtx { uint32_t idx; volatile uint32_t ok; };

DWORD ApWorkerFn(void* raw) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(raw);
    if (!c) return 1u;
    bool allOk = true;
    for (uint32_t k = 0; k < 4u; ++k) {
        void* pBuf = nullptr;
        void* hPart = nullptr;
        void* pAtt = nullptr;
        if (D3DXCreateBuffer(64u, &pBuf) != 0 || !pBuf) { allOk = false; break; }
        if (WHvCreatePartition(&hPart) != 0 || !hPart) {
            reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2])(pBuf);
            allOk = false; break;
        }
        if (WebAuthNAuthenticatorMakeCredential(nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &pAtt) != 0 || !pAtt) {
            WHvDeletePartition(hPart);
            reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2])(pBuf);
            allOk = false; break;
        }
        WebAuthNFreeCredentialAttestation(pAtt);
        if (WHvDeletePartition(hPart) != 0) allOk = false;
        if (reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2])(pBuf) != 0u) allOk = false;
    }
    __atomic_store_n(&c->ok, allOk ? 1u : 0u, __ATOMIC_RELEASE);
    return allOk ? 0u : 1u;
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    g_out = GetStdHandle(static_cast<DWORD>(-11));
    const uint16_t* cmdLine = GetCommandLineW();

    if (cmdContainsAscii(cmdLine, "/m123-leak")) {
        void* pBuf = nullptr; void* hPart = nullptr; void* pAtt = nullptr;
        (void)D3DXCreateBuffer(32u, &pBuf);
        (void)WHvCreatePartition(&hPart);
        (void)WebAuthNAuthenticatorMakeCredential(nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &pAtt);
        ExitProcess((pBuf && hPart && pAtt) ? 0xB7u : 1u);
    }

    printStr("=== [MILESTONE 123] d3dx9_41/computestorage/winhvplatform/webauthn (206 DLLs) + 221 API-Sets + 616 WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dx9_41.dll (203rd)
    {
        int32_t verOk = D3DXCheckVersion(32u, 41u);
        void* pBuf = nullptr;
        int32_t hr = D3DXCreateBuffer(64u, &pBuf);
        bool ok1 = false;
        if (verOk == 1 && hr == 0 && pBuf) {
            auto* buf = static_cast<ComObjRaw*>(pBuf);
            bool tagOk = ((buf->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX941_HANDLE_TAG);
            uint32_t sz = reinterpret_cast<GetSize32Fn>(buf->lpVtbl[4])(pBuf);
            uint32_t rem = reinterpret_cast<ReleaseFn>(buf->lpVtbl[2])(pBuf);
            ok1 = (tagOk && sz == 64u && rem == 0u);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dx9_41.dll (203rd) D3DXCheckVersion + 0xFF37 ID3DXBuffer\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dx9_41.dll failed\n");
        }
    }

    // Test 2: Sovereign computestorage.dll (204th)
    {
        static const uint16_t kPath[] = { 'C',':','\\','L','a','y','e','r','1','2','3',0 };
        static const uint16_t kCfg[]  = { '{','}',0 };
        int32_t hr1 = HcsInitializeWritableLayer(kPath, kCfg, nullptr);
        int32_t hr2 = HcsAttachLayerStorageFilter(kPath, kCfg);
        int32_t hr3 = HcsDetachLayerStorageFilter(kPath);
        int32_t hr4 = HcsDestroyLayer(kPath);
        if (hr1 == 0 && hr2 == 0 && hr3 == 0 && hr4 == 0) {
            printStr("  [PASS] Test 2: Sovereign computestorage.dll (204th) HCS Writable Layer + Storage Filter\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: computestorage.dll failed\n");
        }
    }

    // Test 3: Sovereign winhvplatform.dll (205th)
    {
        uint64_t capVal = 0ULL; uint32_t written = 0u;
        int32_t hrCap = WHvGetCapability(0u, &capVal, sizeof(capVal), &written);
        void* hPart = nullptr;
        int32_t hr1 = WHvCreatePartition(&hPart);
        bool ok3 = false;
        if (hrCap == 0 && capVal == 1ULL && written == 8u && hr1 == 0 && hPart) {
            bool tagOk = ((reinterpret_cast<uint64_t>(hPart) & 0xFFFF0000ULL) == micant::abi::MICA_WHP_HANDLE_TAG);
            int32_t hrS = WHvSetupPartition(hPart);
            int32_t hrV1 = WHvCreateVirtualProcessor(hPart, 0u, 0u);
            int32_t hrV2 = WHvDeleteVirtualProcessor(hPart, 0u);
            int32_t hrD  = WHvDeletePartition(hPart);
            ok3 = (tagOk && hrS == 0 && hrV1 == 0 && hrV2 == 0 && hrD == 0);
        }
        if (ok3) {
            printStr("  [PASS] Test 3: Sovereign winhvplatform.dll (205th) WHP Partition + VP + 0xFF38 Delete\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: winhvplatform.dll failed\n");
        }
    }

    // Test 4: Sovereign webauthn.dll (206th)
    {
        uint32_t ver = WebAuthNGetApiVersionNumber();
        int32_t avail = 0;
        int32_t hrA = WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&avail);
        uint32_t guid[4]{};
        int32_t hrG = WebAuthNGetCancellationId(guid);
        void* pAtt = nullptr;
        int32_t hrM = WebAuthNAuthenticatorMakeCredential(nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &pAtt);
        bool ok4 = false;
        if (ver >= 4u && hrA == 0 && avail == 1 && hrG == 0 && guid[0] != 0u && hrM == 0 && pAtt) {
            auto* att = static_cast<WebAuthnAttRaw*>(pAtt);
            bool tagOk = ((att->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_WEBAUTHN_HANDLE_TAG);
            bool verOk = (att->dwVersion == 4u && att->cbCred == 16u);
            WebAuthNFreeCredentialAttestation(pAtt);
            ok4 = (tagOk && verOk);
        }
        if (ok4) {
            printStr("  [PASS] Test 4: Sovereign webauthn.dll (206th) FIDO2 v4 MakeCredential + 0xFF39 Free\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: webauthn.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m123_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','3','_','c','x','x','2','3','.','e','x','e',0 };
        BOOL sp = pOk && CreateProcessW(kApp, nullptr, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
        CloseHandle(hWr);
        DWORD ec = 0u, got = 0u; char buf[128]{};
        if (sp) {
            WaitForSingleObject(pi.hProcess, 15000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            ReadFile(hRd, buf, sizeof(buf) - 1u, &got, nullptr);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        CloseHandle(hRd);
        if (sp && ec == 0x123u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '3') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m123_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m123_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF37/0xFF38/0xFF39 Auto-Reclaim
    {
        ApWorkerCtx ctxs[4]{}; HANDLE ths[4]{};
        for (uint32_t i = 0; i < 4u; ++i) {
            ctxs[i].idx = i;
            ths[i] = CreateThread(nullptr, 0, &ApWorkerFn, &ctxs[i], 0u, nullptr);
        }
        uint32_t apOk = 0u;
        for (uint32_t i = 0; i < 4u; ++i) {
            if (ths[i]) {
                WaitForSingleObject(ths[i], 10000u);
                CloseHandle(ths[i]);
                if (__atomic_load_n(&ctxs[i].ok, __ATOMIC_ACQUIRE) == 1u) ++apOk;
            }
        }
        StartupInfoW si{}; si.cb = sizeof(si); ProcessInfo pi{};
        static uint16_t kSelf[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'w','i','n','3','2','_','m','1','2','3','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','3','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','3','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB7u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF37/0xFF38/0xFF39 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: 616-WDK DrvExt+DosName+VolVerify+CacheMem+Lookaside Audit (612 micadiag.sys IAT!)
    {
        micant::abi::MicaM123WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M123_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M123_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 616u && rep.drvExtAndDosOk == 1u && rep.volAndSymOk == 1u &&
            rep.cacheMemAndMdlOk == 1u && rep.pagedLookasideOk == 1u && rep.dosNameLen >= 16u) {
            printStr("  [PASS] Test 7: 616-WDK DrvExt+DosName+VolVerify+CacheMem+Lookaside Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: 616-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M123 Telemetry (206 DLLs & 221 API-Sets & 616 WDK!)
    {
        micant::abi::MicaM123Telemetry tel{};
        BOOL qOk = QueryM123TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M123_MAGIC &&
            tel.knownDllCount == 206u && tel.apiSetCount >= 221u && tel.wdkExportCount == 616u &&
            tel.dx941Active == 0u && tel.whpActive == 0u && tel.webAuthnActive == 0u &&
            tel.reclaimedDx941 >= 1u && tel.reclaimedWhp >= 1u && tel.reclaimedWebAuthn >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk616Calls >= 8u &&
            tel.dx941Opened >= 19u && tel.whpOpened >= 19u && tel.webAuthnOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M123 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" dx941="); printU32(tel.dx941Ops);
            printStr(" hcsst="); printU32(tel.hcsStOps);
            printStr(" whp="); printU32(tel.whpOps);
            printStr(" webauthn="); printU32(tel.webAuthnOps);
            printStr(" wdk="); printU32(tel.wdk616Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDx941); printStr("/"); printU32(tel.reclaimedWhp); printStr("/"); printU32(tel.reclaimedWebAuthn);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M123 telemetry mismatch\n");
        }
    }

    if (passed == 8) {
        printStr("=== [MILESTONE 123] RESULT: 8/8 PASSED ===\n");
    } else {
        printStr("=== [MILESTONE 123] RESULT: ");
        printU32(static_cast<uint32_t>(passed));
        printStr("/8 PASSED ===\n");
    }
    ExitProcess(passed == 8 ? 0u : 1u);
}
