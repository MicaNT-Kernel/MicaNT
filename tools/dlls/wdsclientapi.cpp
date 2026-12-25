// ============================================================================
// MicaNT: Sovereign System32\wdsclientapi.dll (147th Known DLL — Milestone 109)
// Zero direct syscalls! Routes Windows Deployment Services session & image
// enumeration handles (0xFF0D0000ULL) through ntdll!NtWdsEvrP2pSchOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWdsEvrP2pSchOpMica(micant::abi::MicaWdsEvrP2pSchOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr int32_t S_OK_V           = 0;
constexpr int32_t E_INVALIDARG_V   = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_HANDLE_V       = static_cast<int32_t>(0x80070006u);
constexpr int32_t E_OUTOFMEMORY_V  = static_cast<int32_t>(0x8007000Eu);
constexpr int32_t E_NO_MORE_FILES  = static_cast<int32_t>(0x80070012u);

uint16_t g_wdsImgName[] = { 'M','i','c','a','N','T','-','x','6','4','-','C','u','t','l','e','r','.','w','i','m',0 };

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void wideToAscii(const uint16_t* src, char* dst, size_t cap) noexcept {
    size_t k = 0;
    if (src) {
        while (src[k] != 0u && k + 1u < cap) {
            dst[k] = (src[k] < 128u) ? static_cast<char>(src[k]) : '?';
            ++k;
        }
    }
    dst[k] = '\0';
}

inline void noteWds() noexcept {
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_WDS_NOTE;
    (void)NtWdsEvrP2pSchOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t WdsCliCreateSession(uint16_t* pwszServer, void* /*pCred*/, void** phSession) noexcept {
    if (!pwszServer || !phSession) return E_INVALIDARG_V;
    *phSession = nullptr;
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_WDS_OPEN;
    req.arg0  = 1u;
    wideToAscii(pwszServer, req.text, sizeof(req.text));
    if (NtWdsEvrP2pSchOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return E_OUTOFMEMORY_V;
    *phSession = reinterpret_cast<void*>(req.handle);
    return S_OK_V;
}

__declspec(dllexport) int32_t WdsCliClose(void* handle) noexcept {
    if (!handle) return E_HANDLE_V;
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M109_MAGIC;
    req.op     = micant::abi::MICA_M109_OP_WDS_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(handle);
    return (NtWdsEvrP2pSchOpMica(&req, sizeof(req)) == 0ULL) ? S_OK_V : E_HANDLE_V;
}

__declspec(dllexport) int32_t WdsCliAuthorizeSession(void* hSession, void* /*pCred*/) noexcept {
    noteWds();
    return hSession ? S_OK_V : E_HANDLE_V;
}

__declspec(dllexport) int32_t WdsCliFindFirstImage(void* hSession, void** phFindHandle) noexcept {
    if (!hSession || !phFindHandle) return E_INVALIDARG_V;
    *phFindHandle = nullptr;
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_WDS_OPEN;
    req.arg0  = 2u;
    req.text[0] = 'i'; req.text[1] = 'm'; req.text[2] = 'g'; req.text[3] = '\0';
    if (NtWdsEvrP2pSchOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return E_OUTOFMEMORY_V;
    *phFindHandle = reinterpret_cast<void*>(req.handle);
    return S_OK_V;
}

__declspec(dllexport) int32_t WdsCliFindNextImage(void* handle) noexcept {
    noteWds();
    return handle ? E_NO_MORE_FILES : E_HANDLE_V;
}

__declspec(dllexport) int32_t WdsCliGetImageName(void* hIfh, uint16_t** ppwszValue) noexcept {
    noteWds();
    if (!hIfh || !ppwszValue) return E_INVALIDARG_V;
    *ppwszValue = g_wdsImgName;
    return S_OK_V;
}

__declspec(dllexport) int32_t WdsCliGetImageArchitecture(void* hIfh, uint32_t* pdwValue) noexcept {
    noteWds();
    if (!hIfh || !pdwValue) return E_INVALIDARG_V;
    *pdwValue = 9u; // PROCESSOR_ARCHITECTURE_AMD64
    return S_OK_V;
}

__declspec(dllexport) int32_t WdsCliInitializeLog(void* hSession, uint32_t /*arch*/, uint16_t* /*client*/, uint16_t* /*addr*/) noexcept {
    noteWds();
    return hSession ? S_OK_V : E_HANDLE_V;
}

} // extern "C"
