// ============================================================================
// MicaNT: Sovereign System32\rasdlg.dll (134th Known DLL — Milestone 105)
// Zero direct syscalls! Binary-exact #pragma pack(4) <rasdlg.h> structs +
// extended 16-bit Ring-0 handle tag (MICA_RASDLG_HANDLE_TAG = 0xFF030000ULL)
// via ntdll.dll!NtAviShfUrlRasOpMica (SSN 0x142).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAviShfUrlRasOpMica(micant::abi::MicaAviShfUrlRasOpReq* req, uint32_t len) noexcept;
}

namespace {

#pragma pack(push, 4)
struct RasPbDlg {
    uint32_t dwSize;
    void*    hwndOwner;
    uint32_t dwFlags;
    int32_t  xDlg;
    int32_t  yDlg;
    uint64_t dwCallbackId;
    void*    pCallback;
    uint32_t dwError;
    uint64_t reserved;
    uint64_t reserved2;
};
static_assert(sizeof(RasPbDlg) == 60u, "RASPBDLG must be 60 bytes under pack(4)");

struct RasEntryDlgWInfo {
    uint32_t dwSize;
    void*    hwndOwner;
    uint32_t dwFlags;
    int32_t  xDlg;
    int32_t  yDlg;
    uint16_t szEntry[257];
    uint32_t dwError;
    uint64_t reserved;
    uint64_t reserved2;
};
static_assert(sizeof(RasEntryDlgWInfo) == 560u, "RASENTRYDLGW must be 560 bytes under pack(4)");

struct RasEntryDlgAInfo {
    uint32_t dwSize;
    void*    hwndOwner;
    uint32_t dwFlags;
    int32_t  xDlg;
    int32_t  yDlg;
    char     szEntry[257];
    uint32_t dwError;
    uint64_t reserved;
    uint64_t reserved2;
};
static_assert(sizeof(RasEntryDlgAInfo) == 304u, "RASENTRYDLGA must be 304 bytes under pack(4)");

struct RasDialDlg {
    uint32_t dwSize;
    void*    hwndOwner;
    uint32_t dwFlags;
    int32_t  xDlg;
    int32_t  yDlg;
    uint32_t dwSubEntry;
    uint32_t dwError;
    uint64_t reserved;
    uint64_t reserved2;
};
static_assert(sizeof(RasDialDlg) == 48u, "RASDIALDLG must be 48 bytes under pack(4)");
#pragma pack(pop)

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void scopedRasDlgSession(uint32_t kind, uint32_t flags) noexcept {
    micant::abi::MicaAviShfUrlRasOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M105_MAGIC;
    req.op    = micant::abi::MICA_M105_OP_RASDLG_OPEN;
    req.arg0  = kind;
    req.flags = flags;
    req.text[0] = 'r'; req.text[1] = 'a'; req.text[2] = 's'; req.text[3] = '\0';
    if (NtAviShfUrlRasOpMica(&req, sizeof(req)) == 0ULL && req.handle != 0ULL) {
        req.op = micant::abi::MICA_M105_OP_RASDLG_CLOSE;
        (void)NtAviShfUrlRasOpMica(&req, sizeof(req));
    }
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t RasPhonebookDlgW(uint16_t* /*pb*/, uint16_t* /*entry*/, RasPbDlg* lpInfo) noexcept {
    if (!lpInfo || lpInfo->dwSize != sizeof(RasPbDlg)) return 0;
    scopedRasDlgSession(1u, lpInfo->dwFlags);
    lpInfo->dwError = 0u;
    return 1;
}

__declspec(dllexport) int32_t RasPhonebookDlgA(char* /*pb*/, char* /*entry*/, RasPbDlg* lpInfo) noexcept {
    if (!lpInfo || lpInfo->dwSize != sizeof(RasPbDlg)) return 0;
    scopedRasDlgSession(2u, lpInfo->dwFlags);
    lpInfo->dwError = 0u;
    return 1;
}

__declspec(dllexport) int32_t RasEntryDlgW(uint16_t* /*pb*/, uint16_t* entry, RasEntryDlgWInfo* lpInfo) noexcept {
    if (!lpInfo || lpInfo->dwSize != sizeof(RasEntryDlgWInfo)) return 0;
    scopedRasDlgSession(3u, lpInfo->dwFlags);
    if (entry && entry[0] != 0u) {
        size_t i = 0;
        while (entry[i] != 0u && i < 256u) { lpInfo->szEntry[i] = entry[i]; ++i; }
        lpInfo->szEntry[i] = 0u;
    } else if (lpInfo->szEntry[0] == 0u) {
        static constexpr char kDef[] = "MicaNT-VPN";
        for (size_t i = 0; kDef[i]; ++i) lpInfo->szEntry[i] = static_cast<uint8_t>(kDef[i]);
        lpInfo->szEntry[10] = 0u;
    }
    lpInfo->dwError = 0u;
    return 1;
}

__declspec(dllexport) int32_t RasEntryDlgA(char* /*pb*/, char* entry, RasEntryDlgAInfo* lpInfo) noexcept {
    if (!lpInfo || lpInfo->dwSize != sizeof(RasEntryDlgAInfo)) return 0;
    scopedRasDlgSession(4u, lpInfo->dwFlags);
    if (entry && entry[0] != '\0') {
        size_t i = 0;
        while (entry[i] != '\0' && i < 256u) { lpInfo->szEntry[i] = entry[i]; ++i; }
        lpInfo->szEntry[i] = '\0';
    } else if (lpInfo->szEntry[0] == '\0') {
        static constexpr char kDef[] = "MicaNT-VPN";
        for (size_t i = 0; kDef[i]; ++i) lpInfo->szEntry[i] = kDef[i];
        lpInfo->szEntry[10] = '\0';
    }
    lpInfo->dwError = 0u;
    return 1;
}

__declspec(dllexport) int32_t RasDialDlgW(uint16_t* /*pb*/, uint16_t* /*entry*/, uint16_t* /*phone*/, RasDialDlg* lpInfo) noexcept {
    if (!lpInfo || lpInfo->dwSize != sizeof(RasDialDlg)) return 0;
    scopedRasDlgSession(5u, lpInfo->dwFlags);
    lpInfo->dwError = 0u;
    return 1;
}

__declspec(dllexport) int32_t RasDialDlgA(char* /*pb*/, char* /*entry*/, char* /*phone*/, RasDialDlg* lpInfo) noexcept {
    if (!lpInfo || lpInfo->dwSize != sizeof(RasDialDlg)) return 0;
    scopedRasDlgSession(6u, lpInfo->dwFlags);
    lpInfo->dwError = 0u;
    return 1;
}

} // extern "C"
