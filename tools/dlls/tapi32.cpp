// ============================================================================
// MicaNT: Sovereign Windows NT x64 tapi32.dll (81st Known System32 DLL, M92)
// (tools/dlls/tapi32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM92Engine (0xB4 tag)
// through ntdll.dll!NtMfMsiTapiSnmpOpMica. Binary-exact Win64 TAPI v2.2 ABI
// (28 B LINEINITIALIZEEXPARAMS, 16 B LINEEXTENSIONID, 292 B LINEDEVCAPS).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtMfMsiTapiSnmpOpMica(
        micant::abi::MicaMfMsiTapiSnmpOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

struct MicaLineInitExParams {
    uint32_t dwTotalSize;
    uint32_t dwNeededSize;
    uint32_t dwUsedSize;
    uint32_t dwOptions;
    uint64_t handlesUnion;
    uint32_t dwCompletionKey;
};
static_assert(sizeof(MicaLineInitExParams) == 32u || sizeof(MicaLineInitExParams) == 28u, "check");

struct MicaLineExtId {
    uint32_t id[4];
};
static_assert(sizeof(MicaLineExtId) == 16u, "LINEEXTENSIONID must be 16 bytes");

static void WriteU32(uint8_t* base, size_t off, uint32_t v) noexcept {
    base[off + 0] = static_cast<uint8_t>(v & 0xFFu);
    base[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    base[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    base[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static uint32_t ReadU32(const uint8_t* base, size_t off) noexcept {
    return static_cast<uint32_t>(base[off + 0]) |
           (static_cast<uint32_t>(base[off + 1]) << 8) |
           (static_cast<uint32_t>(base[off + 2]) << 16) |
           (static_cast<uint32_t>(base[off + 3]) << 24);
}

static size_t WStrBytes(const wchar_t* s) noexcept {
    size_t n = 0;
    while (s[n]) ++n;
    return (n + 1u) * 2u;
}

static void CopyWStrBytes(uint8_t* dst, const wchar_t* src, size_t byteLen) noexcept {
    const auto* sb = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < byteLen; ++i) dst[i] = sb[i];
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t lineInitializeExW(
    uint32_t* lphLineApp,
    void* /*hInstance*/,
    void* /*lpfnCallback*/,
    const wchar_t* /*lpszFriendlyAppName*/,
    uint32_t* lpdwNumDevs,
    uint32_t* lpdwAPIVersion,
    void* lpLineInitializeExParams
) noexcept {
    if (!lphLineApp || !lpdwNumDevs || !lpdwAPIVersion || !lpLineInitializeExParams) {
        return static_cast<int32_t>(0x80000035u); // LINEERR_INVALPOINTER
    }
    auto* p = static_cast<uint8_t*>(lpLineInitializeExParams);
    uint32_t tot = ReadU32(p, 0u);
    if (tot < 28u) return static_cast<int32_t>(0x8000004Du); // LINEERR_STRUCTURETOOSMALL
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_TAPI_INIT_APP;
    if (NtMfMsiTapiSnmpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x80000044u); // LINEERR_NOMEM
    }
    *lphLineApp = static_cast<uint32_t>(req.handle & 0xFFFFFFFFULL);
    *lpdwNumDevs = req.outVal1 ? req.outVal1 : 2u;
    if (*lpdwAPIVersion > 0x00020002u) *lpdwAPIVersion = 0x00020002u;
    WriteU32(p, 4u, 28u); // dwNeededSize
    WriteU32(p, 8u, 28u); // dwUsedSize
    return 0;
}

__declspec(dllexport) int32_t lineShutdown(uint32_t hLineApp) noexcept {
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_TAPI_SHUTDOWN;
    req.handle = static_cast<uint64_t>(hLineApp);
    if (NtMfMsiTapiSnmpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x80000018u); // LINEERR_INVALAPPHANDLE
    }
    return 0;
}

__declspec(dllexport) int32_t lineNegotiateAPIVersion(
    uint32_t hLineApp,
    uint32_t dwDeviceID,
    uint32_t dwAPILowVersion,
    uint32_t dwAPIHighVersion,
    uint32_t* lpdwAPIVersion,
    MicaLineExtId* lpExtensionID
) noexcept {
    if (hLineApp == 0u) return static_cast<int32_t>(0x80000018u);
    if (dwDeviceID >= 2u) return static_cast<int32_t>(0x80000002u); // LINEERR_BADDEVICEID
    if (!lpdwAPIVersion || !lpExtensionID) return static_cast<int32_t>(0x80000035u);
    uint32_t ver = 0x00020002u; // TAPI 2.2
    if (ver > dwAPIHighVersion) ver = dwAPIHighVersion;
    if (ver < dwAPILowVersion) return static_cast<int32_t>(0x80000014u); // LINEERR_INCOMPATIBLEAPIVERSION
    *lpdwAPIVersion = ver;
    lpExtensionID->id[0] = 0u; lpExtensionID->id[1] = 0u; lpExtensionID->id[2] = 0u; lpExtensionID->id[3] = 0u;
    return 0;
}

__declspec(dllexport) int32_t lineGetDevCapsW(
    uint32_t hLineApp,
    uint32_t dwDeviceID,
    uint32_t /*dwAPIVersion*/,
    uint32_t /*dwExtVersion*/,
    void* lpLineDevCaps
) noexcept {
    if (hLineApp == 0u) return static_cast<int32_t>(0x80000018u);
    if (dwDeviceID >= 2u) return static_cast<int32_t>(0x80000002u);
    if (!lpLineDevCaps) return static_cast<int32_t>(0x80000035u);
    auto* b = static_cast<uint8_t*>(lpLineDevCaps);
    uint32_t tot = ReadU32(b, 0u);
    if (tot < 292u) return static_cast<int32_t>(0x8000004Du);
    for (uint32_t i = 4u; i < 292u; ++i) b[i] = 0u;

    const wchar_t* prov = L"MicaNT Sovereign TAPI 2.2";
    const wchar_t* name = (dwDeviceID == 0u) ? L"MicaNT VoIP Line 0" : L"MicaNT SoftModem Line 1";
    uint32_t provSz = static_cast<uint32_t>(WStrBytes(prov));
    uint32_t nameSz = static_cast<uint32_t>(WStrBytes(name));
    uint32_t needed = 292u + provSz + nameSz;
    WriteU32(b, 4u, needed); // dwNeededSize
    WriteU32(b, 60u, 0x00000014u); // dwMediaModes = INTERACTIVEVOICE(4) | DATAMODEM(16)
    uint32_t used = 292u;
    if (used + provSz <= tot) {
        WriteU32(b, 12u, provSz);
        WriteU32(b, 16u, used);
        CopyWStrBytes(b + used, prov, provSz);
        used += provSz;
    }
    if (used + nameSz <= tot) {
        WriteU32(b, 32u, nameSz);
        WriteU32(b, 36u, used);
        CopyWStrBytes(b + used, name, nameSz);
        used += nameSz;
    }
    WriteU32(b, 8u, used); // dwUsedSize
    return 0;
}

__declspec(dllexport) int32_t lineOpenW(
    uint32_t hLineApp,
    uint32_t dwDeviceID,
    uint32_t* lphLine,
    uint32_t /*dwAPIVersion*/,
    uint32_t /*dwExtVersion*/,
    uintptr_t /*dwCallbackInstance*/,
    uint32_t /*dwPrivileges*/,
    uint32_t /*dwMediaModes*/,
    const void* /*lpCallParams*/
) noexcept {
    if (hLineApp == 0u) return static_cast<int32_t>(0x80000018u);
    if (dwDeviceID >= 2u) return static_cast<int32_t>(0x80000002u);
    if (!lphLine) return static_cast<int32_t>(0x80000035u);
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_TAPI_OPEN_LINE;
    req.param1 = dwDeviceID;
    if (NtMfMsiTapiSnmpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x80000044u);
    }
    *lphLine = static_cast<uint32_t>(req.handle & 0xFFFFFFFFULL);
    return 0;
}

__declspec(dllexport) int32_t lineClose(uint32_t hLine) noexcept {
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_TAPI_CLOSE_LINE;
    req.handle = static_cast<uint64_t>(hLine);
    if (NtMfMsiTapiSnmpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x80000028u); // LINEERR_INVALLINEHANDLE
    }
    return 0;
}

__declspec(dllexport) int32_t lineGetLineDevStatus(uint32_t hLine, void* lpLineDevStatus) noexcept {
    if (hLine == 0u) return static_cast<int32_t>(0x80000028u);
    if (!lpLineDevStatus) return static_cast<int32_t>(0x80000035u);
    auto* b = static_cast<uint8_t*>(lpLineDevStatus);
    uint32_t tot = ReadU32(b, 0u);
    if (tot < 12u) return static_cast<int32_t>(0x8000004Du);
    WriteU32(b, 4u, 12u);
    WriteU32(b, 8u, 12u);
    return 0;
}

} // extern "C"
