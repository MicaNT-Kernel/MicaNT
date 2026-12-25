// ============================================================================
// MicaNT: Sovereign System32\scarddlg.dll (135th Known DLL — Milestone 106)
// Zero direct syscalls! Routes smart card selection dialogs through
// ntdll.dll!NtScMqQosNdfOpMica (SSN 0x144).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtScMqQosNdfOpMica(micant::abi::MicaScMqQosNdfOpReq* req, uint32_t len) noexcept;
}

namespace {

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteScardDlg() noexcept {
    micant::abi::MicaScMqQosNdfOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M106_MAGIC;
    req.op    = micant::abi::MICA_M106_OP_SCARD_NOTE;
    (void)NtScMqQosNdfOpMica(&req, sizeof(req));
}

inline void copyAsciiToWide(const char* src, uint16_t* dst, uint32_t cap) noexcept {
    if (!dst || cap == 0u) return;
    uint32_t i = 0;
    while (src && src[i] && i + 1u < cap) { dst[i] = static_cast<uint8_t>(src[i]); ++i; }
    dst[i] = 0u;
}

inline void copyAscii(const char* src, char* dst, uint32_t cap) noexcept {
    if (!dst || cap == 0u) return;
    uint32_t i = 0;
    while (src && src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

struct OpenCardNameExW {
    uint32_t  dwStructSize;
    uint64_t  hSCardContext;
    void*     hwndOwner;
    uint32_t  dwFlags;
    const uint16_t* lpstrTitle;
    const uint16_t* lpstrSearchDesc;
    void*     hIcon;
    void*     pOpenCardSearchCriteria;
    void*     lpfnConnect;
    void*     pvUserData;
    uint32_t  dwShareMode;
    uint32_t  dwPreferredProtocols;
    uint16_t* lpstrRdr;
    uint32_t  nMaxRdr;
    uint16_t* lpstrCard;
    uint32_t  nMaxCard;
    uint32_t  dwActiveProtocol;
    uint64_t  hCardHandle;
};
static_assert(sizeof(OpenCardNameExW) == 128u, "OPENCARDNAME_EXW must be 128 bytes on x64");

struct OpenCardNameExA {
    uint32_t    dwStructSize;
    uint64_t    hSCardContext;
    void*       hwndOwner;
    uint32_t    dwFlags;
    const char* lpstrTitle;
    const char* lpstrSearchDesc;
    void*       hIcon;
    void*       pOpenCardSearchCriteria;
    void*       lpfnConnect;
    void*       pvUserData;
    uint32_t    dwShareMode;
    uint32_t    dwPreferredProtocols;
    char*       lpstrRdr;
    uint32_t    nMaxRdr;
    char*       lpstrCard;
    uint32_t    nMaxCard;
    uint32_t    dwActiveProtocol;
    uint64_t    hCardHandle;
};
static_assert(sizeof(OpenCardNameExA) == 128u, "OPENCARDNAME_EXA must be 128 bytes on x64");

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t SCardUIDlgSelectCardW(OpenCardNameExW* ocn) noexcept {
    noteScardDlg();
    if (!ocn || ocn->dwStructSize < sizeof(OpenCardNameExW)) return static_cast<int32_t>(0x80100004u); // SCARD_E_INVALID_PARAMETER
    copyAsciiToWide("MicaNT Virtual Reader 0", ocn->lpstrRdr, ocn->nMaxRdr);
    copyAsciiToWide("MicaNT Sovereign PIV", ocn->lpstrCard, ocn->nMaxCard);
    ocn->dwActiveProtocol = 2u; // SCARD_PROTOCOL_T1
    return 0; // SCARD_S_SUCCESS
}

__declspec(dllexport) int32_t SCardUIDlgSelectCardA(OpenCardNameExA* ocn) noexcept {
    noteScardDlg();
    if (!ocn || ocn->dwStructSize < sizeof(OpenCardNameExA)) return static_cast<int32_t>(0x80100004u);
    copyAscii("MicaNT Virtual Reader 0", ocn->lpstrRdr, ocn->nMaxRdr);
    copyAscii("MicaNT Sovereign PIV", ocn->lpstrCard, ocn->nMaxCard);
    ocn->dwActiveProtocol = 2u;
    return 0;
}

__declspec(dllexport) int32_t GetOpenCardNameW(void* ocn) noexcept {
    noteScardDlg();
    return ocn ? 0 : static_cast<int32_t>(0x80100004u);
}

__declspec(dllexport) int32_t GetOpenCardNameA(void* ocn) noexcept {
    noteScardDlg();
    return ocn ? 0 : static_cast<int32_t>(0x80100004u);
}

__declspec(dllexport) int32_t SCardDlgExtendedError() noexcept {
    noteScardDlg();
    return 0;
}

} // extern "C"
