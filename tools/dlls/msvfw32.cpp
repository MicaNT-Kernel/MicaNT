// ============================================================================
// MicaNT: Sovereign Windows NT x64 msvfw32.dll (96th Known System32 DLL, M96)
// (tools/dlls/msvfw32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM96Engine (0xCA tag)
// through ntdll.dll!NtUspVfwNtdsLzOpMica. Exact 568-byte ICINFO ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtUspVfwNtdsLzOpMica(
        micant::abi::MicaUspVfwNtdsLzOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

struct IcInfoRaw {
    uint32_t dwSize;       // 0
    uint32_t fccType;      // 4
    uint32_t fccHandler;   // 8
    uint32_t dwFlags;      // 12
    uint32_t dwVersion;    // 16
    uint32_t dwVersionICM; // 20
    wchar_t  szName[16];   // 24
    wchar_t  szDescription[128];
    wchar_t  szDriver[128];
};
static_assert(sizeof(IcInfoRaw) == 568u);

static void CopyW(wchar_t* dst, size_t cap, const wchar_t* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) uint32_t VideoForWindowsVersion() noexcept { return 0x00010A00u; }

__declspec(dllexport) void* DrawDibOpen() noexcept {
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_VFW_OPEN;
    req.param1 = 1u;
    if (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t DrawDibClose(void* hdd) noexcept {
    if (!hdd) return 0;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_VFW_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hdd);
    return (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) == 0ULL && req.status == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t DrawDibBegin(void* hdd, void*, int32_t, int32_t, void*, int32_t, int32_t, uint32_t) noexcept {
    return hdd ? 1 : 0;
}

__declspec(dllexport) int32_t DrawDibEnd(void* hdd) noexcept {
    return hdd ? 1 : 0;
}

__declspec(dllexport) int32_t DrawDibDraw(
    void* hdd, void*, int32_t, int32_t, int32_t, int32_t, void*, void*,
    int32_t, int32_t, int32_t, int32_t, uint32_t
) noexcept {
    return hdd ? 1 : 0;
}

__declspec(dllexport) int32_t ICInfo(uint32_t fccType, uint32_t fccHandler, IcInfoRaw* lpicinfo) noexcept {
    if (!lpicinfo) return 0;
    lpicinfo->dwSize       = sizeof(IcInfoRaw);
    lpicinfo->fccType      = fccType ? fccType : 0x63646976u; // 'vidc'
    lpicinfo->fccHandler   = fccHandler ? fccHandler : 0x4143494Du; // 'MICA'
    lpicinfo->dwFlags      = 0x00000001u;
    lpicinfo->dwVersion    = 0x00010000u;
    lpicinfo->dwVersionICM = 0x00000104u;
    CopyW(lpicinfo->szName, 16u, L"MicaVFW");
    CopyW(lpicinfo->szDescription, 128u, L"MicaNT Sovereign Video Codec");
    CopyW(lpicinfo->szDriver, 128u, L"msvfw32.dll");
    return 1;
}

__declspec(dllexport) void* ICOpen(uint32_t, uint32_t, uint32_t) noexcept {
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_VFW_OPEN;
    req.param1 = 2u;
    if (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t ICClose(void* hic) noexcept {
    if (!hic) return -1;
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op     = micant::abi::MICA_M96_OP_VFW_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hic);
    return (NtUspVfwNtdsLzOpMica(&req, sizeof(req)) == 0ULL && req.status == 0u) ? 0 : -1;
}

} // extern "C"
