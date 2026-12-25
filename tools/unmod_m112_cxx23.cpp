// ============================================================================
// MicaNT: Unmodified Retail C++23 Utility (tools/unmod_m112_cxx23.cpp)
// LANDMARK 162 Known System32 DLLs (160+!) & LANDMARK 528 WDK!
// ZERO MicaNT headers! Standard Windows SDK headers ONLY:
//   <windows.h>, <ks.h>, <dbgeng.h>, <vfw.h>, <rpc.h>, <rpcnsi.h>
// Links standard MinGW-w64 -lksuser -ldbgeng -lavifil32 -lrpcns4 -luuid!
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ks.h>
#include <dbgeng.h>
#include <vfw.h>
#include <rpc.h>
#include <rpcnsi.h>
#include <cstdio>

int main() {
    // 1. ksuser.dll (159th)
    HANDLE hClk = nullptr, hPin = nullptr;
    DWORD k1 = KsCreateClock(nullptr, nullptr, &hClk);
    DWORD k2 = KsCreatePin(nullptr, nullptr, GENERIC_READ, &hPin);
    bool ksOk = (k1 == ERROR_SUCCESS && hClk != nullptr && k2 == ERROR_SUCCESS && hPin != nullptr);
    if (hPin) CloseHandle(hPin);
    if (hClk) CloseHandle(hClk);

    // 2. dbgeng.dll (#160 LANDMARK!)
    IDebugClient* pDbg = nullptr;
    HRESULT d1 = DebugCreate(IID_IUnknown, reinterpret_cast<void**>(&pDbg));
    IUnknown* pUnk = nullptr;
    HRESULT d2 = pDbg ? pDbg->QueryInterface(IID_IUnknown, reinterpret_cast<void**>(&pUnk)) : E_FAIL;
    bool dbgOk = (d1 == S_OK && pDbg != nullptr && d2 == S_OK && pUnk != nullptr);
    if (pUnk) pUnk->Release();
    if (pDbg) pDbg->Release();

    // 3. avifil32.dll (161st)
    AVIFileInit();
    PAVIFILE pAvi = nullptr;
    HRESULT a1 = AVIFileOpenW(&pAvi, L"C:\\MicaNT\\clip.avi", OF_READ, nullptr);
    ULONG aRef = pAvi ? AVIFileAddRef(pAvi) : 0u;
    if (pAvi) AVIFileRelease(pAvi);
    if (pAvi) AVIFileRelease(pAvi);
    AVIFileExit();
    bool aviOk = (a1 == S_OK && pAvi != nullptr && aRef == 2u);

    // 4. rpcns4.dll (162nd)
    RPC_NS_HANDLE hNs = nullptr;
    RPC_STATUS r1 = RpcNsBindingImportBeginW(RPC_C_NS_SYNTAX_DEFAULT, nullptr, nullptr, nullptr, &hNs);
    RPC_BINDING_HANDLE bnd = nullptr;
    RPC_STATUS r2 = hNs ? RpcNsBindingImportNext(hNs, &bnd) : 1;
    RPC_STATUS r3 = hNs ? RpcNsBindingImportDone(&hNs) : 1;
    bool rnsOk = (r1 == RPC_S_OK && r2 == RPC_S_NO_MORE_BINDINGS && r3 == RPC_S_OK && hNs == nullptr);

    if (ksOk && dbgOk && aviOk && rnsOk) {
        std::printf("M112_UNMOD_OK ks=1 dbg160=1 avi=1 rns=1\n");
        std::fflush(stdout);
        return 0x112;
    }
    std::printf("M112_UNMOD_FAIL ks=%d dbg=%d avi=%d rns=%d\n", ksOk ? 1 : 0, dbgOk ? 1 : 0, aviOk ? 1 : 0, rnsOk ? 1 : 0);
    std::fflush(stdout);
    return 1;
}
