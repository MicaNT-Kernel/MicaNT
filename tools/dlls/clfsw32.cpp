// ============================================================================
// MicaNT: Sovereign Windows NT x64 clfsw32.dll (94th Known System32 DLL, M95)
// (tools/dlls/clfsw32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM95Engine (0xC8 tag)
// through ntdll.dll!NtAcmGluD3d10ClfsOpMica. Authentic Windows NT Common Log
// File System (CLFS) log, container, marshalling area, & LSN comparison ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtAcmGluD3d10ClfsOpMica(
        micant::abi::MicaAcmGluD3d10ClfsOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

struct ClfsLsn { uint64_t ullOffset; };
static_assert(sizeof(ClfsLsn) == 8u);

struct ClfsWriteEntry {
    void*    buffer;
    uint32_t byteLength;
    uint32_t pad;
};
static_assert(sizeof(ClfsWriteEntry) == 16u);

static inline void* InvalidHandleVal() noexcept {
    return reinterpret_cast<void*>(static_cast<uintptr_t>(-1));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) void* CreateLogFile(
    const wchar_t* pszLogFileName, uint32_t, uint32_t, void*, uint32_t, uint32_t
) noexcept {
    if (!pszLogFileName || !pszLogFileName[0]) return InvalidHandleVal();
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op = micant::abi::MICA_M95_OP_CLFS_CREATE_LOG;
    if (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return InvalidHandleVal();
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t AddLogContainer(
    void* hLog, uint64_t* pcbContainer, const wchar_t* pwszContainerPath, void*
) noexcept {
    if (!hLog || hLog == InvalidHandleVal() || !pwszContainerPath) return 0;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op     = micant::abi::MICA_M95_OP_CLFS_ADD_CONTAINER;
    req.handle = reinterpret_cast<uint64_t>(hLog);
    if (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0;
    if (pcbContainer && *pcbContainer == 0ULL) *pcbContainer = 524288ULL;
    return 1;
}

__declspec(dllexport) int32_t CreateLogMarshallingArea(
    void* hLog, void*, void*, void*, uint32_t, uint32_t, uint32_t, void** ppvMarshal
) noexcept {
    if (!hLog || hLog == InvalidHandleVal() || !ppvMarshal) return 0;
    *ppvMarshal = nullptr;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op     = micant::abi::MICA_M95_OP_CLFS_CREATE_MARSHAL;
    req.handle = reinterpret_cast<uint64_t>(hLog);
    if (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0;
    *ppvMarshal = reinterpret_cast<void*>(req.handle);
    return 1;
}

__declspec(dllexport) int32_t DeleteLogMarshallingArea(void* pvMarshal) noexcept {
    if (!pvMarshal) return 0;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op     = micant::abi::MICA_M95_OP_CLFS_DELETE_MARSHAL;
    req.handle = reinterpret_cast<uint64_t>(pvMarshal);
    return (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) == 0ULL && req.status == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t ReserveAndAppendLog(
    void* pvMarshal, const ClfsWriteEntry* rgWriteEntries, uint32_t cWriteEntries,
    const ClfsLsn*, const ClfsLsn*, uint32_t, int64_t*, uint32_t, ClfsLsn* plsn, void*
) noexcept {
    if (!pvMarshal || (cWriteEntries > 0u && !rgWriteEntries)) return 0;
    uint32_t totalBytes = 0u;
    for (uint32_t i = 0u; i < cWriteEntries; ++i) totalBytes += rgWriteEntries[i].byteLength;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op     = micant::abi::MICA_M95_OP_CLFS_APPEND_LOG;
    req.handle = reinterpret_cast<uint64_t>(pvMarshal);
    req.param1 = totalBytes;
    if (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0;
    if (plsn) plsn->ullOffset = req.val64;
    return 1;
}

__declspec(dllexport) uint8_t LsnEqual(const ClfsLsn* a, const ClfsLsn* b) noexcept {
    return (a && b && a->ullOffset == b->ullOffset) ? 1u : 0u;
}

__declspec(dllexport) uint8_t LsnGreater(const ClfsLsn* a, const ClfsLsn* b) noexcept {
    return (a && b && a->ullOffset > b->ullOffset) ? 1u : 0u;
}

__declspec(dllexport) uint8_t LsnLess(const ClfsLsn* a, const ClfsLsn* b) noexcept {
    return (a && b && a->ullOffset < b->ullOffset) ? 1u : 0u;
}

__declspec(dllexport) uint8_t LsnNull(const ClfsLsn* a) noexcept {
    return (!a || a->ullOffset == 0ULL) ? 1u : 0u;
}

} // extern "C"
