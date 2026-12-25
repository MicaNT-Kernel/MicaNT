// ============================================================================
// MicaNT: Sovereign mi.dll (171st Known System32 DLL — Milestone 115)
// Windows Management Infrastructure (WMIv2 / MI Client API)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x156).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtMiUiaDiQtzOpMica(void* req, uint32_t sz);
}

namespace {

constexpr uint32_t MI_RES_OK            = 0u;
constexpr uint32_t MI_RES_INVALID_PARAM = 4u;
constexpr uint32_t MI_RES_NOT_SUPPORTED = 7u;

struct MiSession;
struct MiApplication;

struct MiSessionFT {
    uint32_t (__stdcall *Close)(MiSession* session, void* completionContext,
                                void (__stdcall *completionCallback)(void*));
    uint32_t (__stdcall *GetApplication)(MiSession* session, MiApplication* application);
    void* reservedOps[14];
};

struct MiApplicationFT {
    uint32_t (__stdcall *Close)(MiApplication* application);
    uint32_t (__stdcall *NewSession)(MiApplication* application, const wchar_t* protocol,
                                     const wchar_t* destination, void* options,
                                     void* callbacks, void** extendedError, MiSession* session);
    void* reservedOps[9];
};

struct MiApplication {
    uint64_t reserved1;
    intptr_t reserved2;
    const MiApplicationFT* ft;
};

struct MiSession {
    uint64_t reserved1;
    intptr_t reserved2;
    const MiSessionFT* ft;
};

struct MiClientFTV1 {
    const MiApplicationFT* applicationFT;
    const MiSessionFT*     sessionFT;
    const void*            reservedFTs[8];
};

extern const MiApplicationFT g_miAppFT;
extern const MiSessionFT     g_miSessFT;

uint32_t __stdcall MiSession_CloseImpl(
    MiSession* session, void* completionContext, void (__stdcall *completionCallback)(void*)) {
    if (!session || session->reserved1 == 0ULL) return MI_RES_INVALID_PARAM;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic  = micant::abi::MICA_M115_MAGIC;
    req.op     = micant::abi::MICA_M115_OP_MI_CLOSE;
    req.handle = session->reserved1;
    uint32_t st = NtMiUiaDiQtzOpMica(&req, sizeof(req));
    session->reserved1 = 0ULL;
    session->reserved2 = 0;
    session->ft        = nullptr;
    if (completionCallback) completionCallback(completionContext);
    return (st == 0u) ? MI_RES_OK : MI_RES_INVALID_PARAM;
}

uint32_t __stdcall MiSession_GetAppImpl(MiSession* session, MiApplication* application) {
    if (!session || !application) return MI_RES_INVALID_PARAM;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_MI_NOTE;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
    application->reserved1 = static_cast<uint64_t>(session->reserved2);
    application->reserved2 = 0;
    application->ft        = &g_miAppFT;
    return MI_RES_OK;
}

uint32_t __stdcall MiApp_CloseImpl(MiApplication* application) {
    if (!application || application->reserved1 == 0ULL) return MI_RES_INVALID_PARAM;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic  = micant::abi::MICA_M115_MAGIC;
    req.op     = micant::abi::MICA_M115_OP_MI_CLOSE;
    req.handle = application->reserved1;
    uint32_t st = NtMiUiaDiQtzOpMica(&req, sizeof(req));
    application->reserved1 = 0ULL;
    application->reserved2 = 0;
    application->ft        = nullptr;
    return (st == 0u) ? MI_RES_OK : MI_RES_INVALID_PARAM;
}

uint32_t __stdcall MiApp_NewSessionImpl(
    MiApplication* application, const wchar_t* /*protocol*/, const wchar_t* /*destination*/,
    void* /*options*/, void* /*callbacks*/, void** extendedError, MiSession* session) {
    if (extendedError) *extendedError = nullptr;
    if (!application || !session || application->reserved1 == 0ULL) return MI_RES_INVALID_PARAM;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_MI_OPEN;
    req.val64 = 0x53455353ULL; // 'SESS'
    uint32_t st = NtMiUiaDiQtzOpMica(&req, sizeof(req));
    if (st != 0u || req.handle == 0ULL) return MI_RES_NOT_SUPPORTED;
    session->reserved1 = req.handle;
    session->reserved2 = static_cast<intptr_t>(application->reserved1);
    session->ft        = &g_miSessFT;
    return MI_RES_OK;
}

const MiSessionFT g_miSessFT = {
    &MiSession_CloseImpl,
    &MiSession_GetAppImpl,
    { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
      nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr }
};

const MiApplicationFT g_miAppFT = {
    &MiApp_CloseImpl,
    &MiApp_NewSessionImpl,
    { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr }
};

const MiClientFTV1 g_miClientFTStorage = {
    &g_miAppFT,
    &g_miSessFT,
    { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr }
};

} // namespace

extern "C" {

__declspec(dllexport) const MiClientFTV1* mi_clientFT_V1 = &g_miClientFTStorage;

__declspec(dllexport) uint32_t __stdcall MI_Application_InitializeV1(
    uint32_t flags, const wchar_t* /*applicationID*/, void** extendedError, MiApplication* application) {
    if (extendedError) *extendedError = nullptr;
    if (!application) return MI_RES_INVALID_PARAM;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_MI_OPEN;
    req.flags = flags;
    req.val64 = 0x41505031ULL; // 'APP1'
    uint32_t st = NtMiUiaDiQtzOpMica(&req, sizeof(req));
    if (st != 0u || req.handle == 0ULL) {
        application->reserved1 = 0ULL;
        application->reserved2 = 0;
        application->ft        = nullptr;
        return MI_RES_NOT_SUPPORTED;
    }
    application->reserved1 = req.handle;
    application->reserved2 = 1;
    application->ft        = &g_miAppFT;
    return MI_RES_OK;
}

__declspec(dllexport) int32_t __stdcall DllCanUnloadNow() {
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_MI_NOTE;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
    return 0; // S_OK
}

__declspec(dllexport) int32_t __stdcall DllGetClassObject(
    const void* /*rclsid*/, const void* /*riid*/, void** ppv) {
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80040111u); // CLASS_E_CLASSNOTAVAILABLE
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
