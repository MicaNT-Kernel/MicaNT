// ============================================================================
// MicaNT: Sovereign System32\gpedit.dll (130th Known DLL LANDMARK! — M104)
// Zero direct syscalls! Routes all Group Policy link tables, RSoP import/export
// & GPO browse operations through ntdll.dll!NtHlinkIcmTxfGpOpMica (SSN 0x140).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtHlinkIcmTxfGpOpMica(micant::abi::MicaHlinkIcmTxfGpOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr int32_t HR_S_OK      = 0;
constexpr int32_t HR_E_INVALID = static_cast<int32_t>(0x80070057u);
constexpr int32_t HR_E_FAIL    = static_cast<int32_t>(0x80004005u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void encodePair(const uint16_t* a, const uint16_t* b, char* out, size_t cap) noexcept {
    size_t k = 0;
    if (a) {
        for (size_t i = 0; a[i] != 0u && k + 2u < cap; ++i) {
            out[k++] = (a[i] < 128u) ? static_cast<char>(a[i]) : '?';
        }
    }
    if (k + 1u < cap) out[k++] = '|';
    if (b) {
        for (size_t i = 0; b[i] != 0u && k + 1u < cap; ++i) {
            out[k++] = (b[i] < 128u) ? static_cast<char>(b[i]) : '?';
        }
    }
    out[k] = '\0';
}

inline void copyAsciiToWide(const char* src, uint16_t* dst, uint32_t maxChars) noexcept {
    if (!dst || maxChars == 0u) return;
    uint32_t i = 0;
    while (src && src[i] != '\0' && i + 1u < maxChars) {
        dst[i] = static_cast<uint8_t>(src[i]);
        ++i;
    }
    dst[i] = 0u;
}

inline void noteGpOp() noexcept {
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_GP_NOTE;
    (void)NtHlinkIcmTxfGpOpMica(&req, sizeof(req));
}

struct GpoBrowseInfo {
    uint32_t  dwSize;
    uint32_t  dwFlags;
    void*     hwndOwner;
    uint16_t* lpTitle;
    uint16_t* lpInitialOU;
    uint16_t* lpDSPath;
    uint32_t  dwDSPathSize;
    uint32_t  pad0;
    uint16_t* lpName;
    uint32_t  dwNameSize;
    int32_t   gpoType;
    int32_t   gpoHint;
    uint32_t  pad1;
};
static_assert(sizeof(GpoBrowseInfo) == 72u, "GPOBROWSEINFO must be 72 bytes on x64");

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t CreateGPOLink(const uint16_t* lpGPO, const uint16_t* lpContainer, int32_t fHighPriority) noexcept {
    if (!lpGPO || !lpContainer) return HR_E_INVALID;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_GP_LINK_ADD;
    req.flags = fHighPriority ? 1u : 0u;
    encodePair(lpGPO, lpContainer, req.text, sizeof(req.text));
    return (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) == 0ULL) ? HR_S_OK : HR_E_FAIL;
}

__declspec(dllexport) int32_t DeleteGPOLink(const uint16_t* lpGPO, const uint16_t* lpContainer) noexcept {
    if (!lpGPO || !lpContainer) return HR_E_INVALID;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_GP_LINK_DEL;
    encodePair(lpGPO, lpContainer, req.text, sizeof(req.text));
    return (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) == 0ULL) ? HR_S_OK : HR_E_FAIL;
}

__declspec(dllexport) int32_t DeleteAllGPOLinks(const uint16_t* lpContainer) noexcept {
    if (!lpContainer) return HR_E_INVALID;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_GP_LINK_DEL_ALL;
    size_t k = 0;
    while (lpContainer[k] != 0u && k + 1u < sizeof(req.text)) {
        req.text[k] = (lpContainer[k] < 128u) ? static_cast<char>(lpContainer[k]) : '?';
        ++k;
    }
    req.text[k] = '\0';
    return (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) == 0ULL) ? HR_S_OK : HR_E_FAIL;
}

__declspec(dllexport) int32_t ExportRSoPData(const uint16_t* lpNameSpace, const uint16_t* lpFileName) noexcept {
    noteGpOp();
    if (!lpNameSpace || !lpFileName) return HR_E_INVALID;
    return HR_S_OK;
}

__declspec(dllexport) int32_t ImportRSoPData(const uint16_t* lpNameSpace, const uint16_t* lpFileName) noexcept {
    noteGpOp();
    if (!lpNameSpace || !lpFileName) return HR_E_INVALID;
    return HR_S_OK;
}

__declspec(dllexport) int32_t BrowseForGPO(GpoBrowseInfo* lpBrowseInfo) noexcept {
    noteGpOp();
    if (!lpBrowseInfo || lpBrowseInfo->dwSize < sizeof(GpoBrowseInfo)) return HR_E_INVALID;
    copyAsciiToWide("LDAP://CN=MicaNT-GPO,CN=Policies", lpBrowseInfo->lpDSPath, lpBrowseInfo->dwDSPathSize);
    copyAsciiToWide("MicaNT Local Group Policy", lpBrowseInfo->lpName, lpBrowseInfo->dwNameSize);
    lpBrowseInfo->gpoType = 0; // GPOTypeLocal
    lpBrowseInfo->gpoHint = 1; // GPHintMachine
    return HR_S_OK;
}

} // extern "C"
