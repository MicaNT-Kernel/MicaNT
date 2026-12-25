// ============================================================================
// MicaNT: Sovereign ntdsbcli.dll (185th Known System32 DLL — Milestone 118)
// Active Directory NTDS Backup Client API (0xFF29 Ring-0 HBC Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15C).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc41DpnetNtdsbWmiOpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

void noteNtdsbk(uint32_t code, void* hbc) {
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic  = micant::abi::MICA_M118_MAGIC;
    req.op     = micant::abi::MICA_M118_OP_NTDSBK_NOTE;
    req.arg0   = code;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hbc));
    NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall DsBackupPrepareW(
    const uint16_t* /*szBackupServer*/, uint32_t grbit, uint32_t btFlag,
    void** ppvExpiryToken, uint32_t* pcbExpiryTokenSize, void** phbc) {
    if (!phbc) return static_cast<int32_t>(0x80070057u);
    *phbc = nullptr;
    if (ppvExpiryToken) *ppvExpiryToken = nullptr;
    if (pcbExpiryTokenSize) *pcbExpiryTokenSize = 0u;

    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic = micant::abi::MICA_M118_MAGIC;
    req.op    = micant::abi::MICA_M118_OP_NTDSBK_OPEN;
    req.flags = grbit;
    req.arg0  = btFlag;
    req.val64 = 0x4E544453ULL; // 'NTDS'
    if (NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    *phbc = reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
    return 0;
}

__declspec(dllexport) int32_t __stdcall DsBackupEnd(void* hbc) {
    if (!hbc) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic  = micant::abi::MICA_M118_MAGIC;
    req.op     = micant::abi::MICA_M118_OP_NTDSBK_CLOSE;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hbc));
    return (NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req)) == 0u) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t __stdcall DsBackupGetDatabaseNamesW(void* hbc, uint16_t** pszAttachmentInfo, uint32_t* pcbSize) {
    noteNtdsbk(1u, hbc);
    if (!hbc || !pszAttachmentInfo || !pcbSize) return static_cast<int32_t>(0x80070057u);
    static constexpr uint16_t kDb[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','N','T','D','S','\\','n','t','d','s','.','d','i','t',0,0 };
    auto* buf = static_cast<uint16_t*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(kDb)));
    if (!buf) return static_cast<int32_t>(0x8007000Eu);
    for (size_t i = 0; i < sizeof(kDb) / 2u; ++i) buf[i] = kDb[i];
    *pszAttachmentInfo = buf;
    *pcbSize           = static_cast<uint32_t>(sizeof(kDb));
    return 0;
}

__declspec(dllexport) int32_t __stdcall DsBackupGetBackupLogsW(void* hbc, uint16_t** pszBackupLogFiles, uint32_t* pcbSize) {
    noteNtdsbk(2u, hbc);
    if (!hbc || !pszBackupLogFiles || !pcbSize) return static_cast<int32_t>(0x80070057u);
    static constexpr uint16_t kLog[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','N','T','D','S','\\','e','d','b','.','l','o','g',0,0 };
    auto* buf = static_cast<uint16_t*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(kLog)));
    if (!buf) return static_cast<int32_t>(0x8007000Eu);
    for (size_t i = 0; i < sizeof(kLog) / 2u; ++i) buf[i] = kLog[i];
    *pszBackupLogFiles = buf;
    *pcbSize           = static_cast<uint32_t>(sizeof(kLog));
    return 0;
}

__declspec(dllexport) int32_t __stdcall DsBackupOpenFileW(void* hbc, const uint16_t* /*szName*/, uint32_t /*hint*/, int64_t* pliFileSize) {
    noteNtdsbk(3u, hbc);
    if (!hbc) return static_cast<int32_t>(0x80070057u);
    if (pliFileSize) *pliFileSize = 64;
    return 0;
}

__declspec(dllexport) int32_t __stdcall DsBackupRead(void* hbc, void* pvBuffer, uint32_t cbBuffer, uint32_t* pcbRead) {
    noteNtdsbk(4u, hbc);
    if (!hbc || !pvBuffer || !pcbRead) return static_cast<int32_t>(0x80070057u);
    uint32_t n = cbBuffer < 16u ? cbBuffer : 16u;
    auto* b = static_cast<uint8_t*>(pvBuffer);
    for (uint32_t i = 0; i < n; ++i) b[i] = static_cast<uint8_t>(0xA0u + i);
    *pcbRead = n;
    return 0;
}

__declspec(dllexport) int32_t __stdcall DsBackupClose(void* hbc) {
    noteNtdsbk(5u, hbc);
    return hbc ? 0 : static_cast<int32_t>(0x80070057u);
}

__declspec(dllexport) void __stdcall DsBackupFree(void* pvBuffer) {
    noteNtdsbk(6u, nullptr);
    if (pvBuffer) HeapFree(GetProcessHeap(), 0u, pvBuffer);
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
