// ============================================================================
// MicaNT: Sovereign System32\shfolder.dll (132nd Known DLL — Milestone 105)
// Zero direct syscalls! Routes special folder queries through
// ntdll.dll!NtAviShfUrlRasOpMica (SSN 0x142).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAviShfUrlRasOpMica(micant::abi::MicaAviShfUrlRasOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr int32_t HR_S_OK      = 0;
constexpr int32_t HR_E_INVALID = static_cast<int32_t>(0x80070057u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline const char* resolveCsidlPath(int32_t csidl) noexcept {
    switch (csidl & 0x00FF) {
        case 0x0005: return "C:\\Users\\MicaNT\\Documents";
        case 0x000D: return "C:\\Users\\MicaNT\\Music";
        case 0x001A: return "C:\\Users\\MicaNT\\AppData\\Roaming";
        case 0x001C: return "C:\\Users\\MicaNT\\AppData\\Local";
        case 0x0023: return "C:\\ProgramData";
        case 0x0024: return "C:\\Windows";
        case 0x0025: return "C:\\Windows\\System32";
        case 0x0026: return "C:\\Program Files";
        case 0x0027: return "C:\\Users\\MicaNT\\Pictures";
        case 0x002B: return "C:\\Program Files\\Common Files";
        case 0x002E: return "C:\\Users\\Public\\Documents";
        default:     return "C:\\Users\\MicaNT";
    }
}

inline void noteShFolder(int32_t csidl) noexcept {
    micant::abi::MicaAviShfUrlRasOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M105_MAGIC;
    req.op    = micant::abi::MICA_M105_OP_SHF_QUERY;
    req.arg0  = static_cast<uint32_t>(csidl);
    (void)NtAviShfUrlRasOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t SHGetFolderPathW(
    void* /*hwnd*/, int32_t csidl, void* /*hToken*/, uint32_t /*dwFlags*/, uint16_t* pszPath
) noexcept {
    noteShFolder(csidl);
    if (!pszPath) return HR_E_INVALID;
    const char* p = resolveCsidlPath(csidl);
    size_t i = 0;
    while (p[i] != '\0' && i < 259u) { pszPath[i] = static_cast<uint8_t>(p[i]); ++i; }
    pszPath[i] = 0u;
    return HR_S_OK;
}

__declspec(dllexport) int32_t SHGetFolderPathA(
    void* /*hwnd*/, int32_t csidl, void* /*hToken*/, uint32_t /*dwFlags*/, char* pszPath
) noexcept {
    noteShFolder(csidl);
    if (!pszPath) return HR_E_INVALID;
    const char* p = resolveCsidlPath(csidl);
    size_t i = 0;
    while (p[i] != '\0' && i < 259u) { pszPath[i] = p[i]; ++i; }
    pszPath[i] = '\0';
    return HR_S_OK;
}

} // extern "C"
