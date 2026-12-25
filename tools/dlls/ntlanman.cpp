// ============================================================================
// MicaNT: Sovereign System32\ntlanman.dll (152nd Known DLL — Milestone 110)
// Zero direct syscalls! Implements Windows LanMan Network Provider API
// (NPGetCaps/NPGetUser/NPGetConnection/NPOpenEnum/NPCloseEnum) backed by
// Ring-0 0xFF110000ULL handles via ntdll!NtMfLanStiSamOpMica (SSN 0x14C).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtMfLanStiSamOpMica(micant::abi::MicaMfLanStiSamOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t WN_SUCCESS_V       = 0u;
constexpr uint32_t WN_BAD_POINTER_V   = 487u;
constexpr uint32_t WN_MORE_DATA_V     = 234u;
constexpr uint32_t WN_NO_MORE_ENTRIES = 259u;
constexpr uint32_t WN_BAD_HANDLE_V    = 6u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteLan() noexcept {
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M110_MAGIC;
    req.op    = micant::abi::MICA_M110_OP_LAN_NOTE;
    (void)NtMfLanStiSamOpMica(&req, sizeof(req));
}

inline uint32_t copyOutWide(uint16_t* dst, uint32_t* pcch, const char* src) noexcept {
    if (!pcch) return WN_BAD_POINTER_V;
    uint32_t len = 0u; while (src[len] != '\0') ++len;
    if (!dst || *pcch < len + 1u) { *pcch = len + 1u; return WN_MORE_DATA_V; }
    for (uint32_t i = 0; i < len; ++i) dst[i] = static_cast<uint8_t>(src[i]);
    dst[len] = 0u;
    *pcch = len;
    return WN_SUCCESS_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t NPGetCaps(uint32_t nIndex) noexcept {
    noteLan();
    switch (nIndex) {
        case 1u:  return 0x00050001u; // WNNC_SPEC_VERSION51
        case 2u:  return 0x00020000u; // WNNC_NET_LANMAN
        case 3u:  return 0x00010000u; // WNNC_DRIVER_VERSION
        case 4u:  return 0x00000001u; // WNNC_USER (WNNC_USR_GETUSER)
        case 6u:  return 0x0000000Fu; // WNNC_CONNECTION
        case 11u: return 0x00000007u; // WNNC_ENUMERATION
        default:  return 0u;
    }
}

__declspec(dllexport) uint32_t NPGetUser(uint16_t* /*lpName*/, uint16_t* lpUserName, uint32_t* lpnBufferLen) noexcept {
    noteLan();
    return copyOutWide(lpUserName, lpnBufferLen, "MICANT\\Admin");
}

__declspec(dllexport) uint32_t NPGetConnection(uint16_t* lpLocalName, uint16_t* lpRemoteName, uint32_t* lpnBufferLen) noexcept {
    noteLan();
    if (!lpLocalName) return WN_BAD_POINTER_V;
    return copyOutWide(lpRemoteName, lpnBufferLen, "\\\\micant-fs\\share");
}

__declspec(dllexport) uint32_t NPOpenEnum(
    uint32_t dwScope, uint32_t dwType, uint32_t /*dwUsage*/, void* /*lpNetRes*/, void** lphEnum
) noexcept {
    if (!lphEnum) return WN_BAD_POINTER_V;
    *lphEnum = nullptr;
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M110_MAGIC;
    req.op    = micant::abi::MICA_M110_OP_LAN_OPEN;
    req.arg0  = dwScope;
    req.flags = dwType;
    req.text[0] = 'l'; req.text[1] = 'a'; req.text[2] = 'n'; req.text[3] = '\0';
    if (NtMfLanStiSamOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 14u;
    *lphEnum = reinterpret_cast<void*>(req.handle);
    return WN_SUCCESS_V;
}

__declspec(dllexport) uint32_t NPEnumResource(void* hEnum, uint32_t* lpcCount, void* /*lpBuf*/, uint32_t* /*lpBufSz*/) noexcept {
    noteLan();
    if (!hEnum) return WN_BAD_HANDLE_V;
    if (lpcCount) *lpcCount = 0u;
    return WN_NO_MORE_ENTRIES;
}

__declspec(dllexport) uint32_t NPCloseEnum(void* hEnum) noexcept {
    if (!hEnum) return WN_BAD_HANDLE_V;
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M110_MAGIC;
    req.op     = micant::abi::MICA_M110_OP_LAN_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hEnum);
    return (NtMfLanStiSamOpMica(&req, sizeof(req)) == 0ULL) ? WN_SUCCESS_V : WN_BAD_HANDLE_V;
}

__declspec(dllexport) uint32_t NPFormatNetworkName(
    uint16_t* lpRemoteName, uint16_t* lpFormattedName, uint32_t* lpnLength, uint32_t /*flags*/, uint32_t /*aveChar*/
) noexcept {
    noteLan();
    if (!lpRemoteName || !lpFormattedName || !lpnLength) return WN_BAD_POINTER_V;
    uint32_t len = 0u; while (lpRemoteName[len] != 0u) ++len;
    if (*lpnLength < len + 1u) { *lpnLength = len + 1u; return WN_MORE_DATA_V; }
    for (uint32_t i = 0; i <= len; ++i) lpFormattedName[i] = lpRemoteName[i];
    *lpnLength = len;
    return WN_SUCCESS_V;
}

__declspec(dllexport) uint32_t NPGetUniversalName(
    const uint16_t* lpLocalPath, uint32_t /*infoLvl*/, void* /*lpBuf*/, uint32_t* lpBufSz
) noexcept {
    noteLan();
    if (!lpLocalPath || !lpBufSz) return WN_BAD_POINTER_V;
    return WN_SUCCESS_V;
}

} // extern "C"
