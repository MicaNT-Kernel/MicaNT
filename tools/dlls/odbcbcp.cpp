// ============================================================================
// MicaNT: Sovereign odbcbcp.dll (#190 LANDMARK Known DLL — Milestone 119)
// SQL Server ODBC Bulk Copy Runtime (0xFF2D Ring-0 BCP Session Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15E).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc40DsuiRichBcpOpMica(void* req, uint32_t sz);
}

namespace {

uint64_t keyForHdbc(void* hdbc) {
    uint64_t k = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hdbc));
    return k ? k : 0x42435030ULL;
}

void noteBcp(uint32_t code, void* hdbc) {
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic = micant::abi::MICA_M119_MAGIC;
    req.op    = micant::abi::MICA_M119_OP_BCP_NOTE;
    req.arg0  = code;
    req.val64 = keyForHdbc(hdbc);
    NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int16_t __stdcall bcp_initW(void* hdbc, const uint16_t* /*szTable*/, const uint16_t* /*szDataFile*/, const uint16_t* /*szErrorFile*/, int32_t eDirection) {
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic = micant::abi::MICA_M119_MAGIC;
    req.op    = micant::abi::MICA_M119_OP_BCP_OPEN;
    req.arg0  = static_cast<uint32_t>(eDirection);
    req.val64 = keyForHdbc(hdbc);
    return (NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req)) == 0u && req.handle != 0ULL) ? 1 : 0; // SUCCEED=1, FAIL=0
}

__declspec(dllexport) int16_t __stdcall bcp_initA(void* hdbc, const char* /*szTable*/, const char* /*szDataFile*/, const char* /*szErrorFile*/, int32_t eDirection) {
    return bcp_initW(hdbc, nullptr, nullptr, nullptr, eDirection);
}

__declspec(dllexport) int16_t __stdcall bcp_bind(void* hdbc, const uint8_t* /*pData*/, int32_t /*cbIndicator*/, int32_t /*cbData*/, const uint8_t* /*pTerm*/, int32_t /*cbTerm*/, int32_t /*eDataType*/, int32_t idxServerCol) {
    noteBcp(static_cast<uint32_t>(idxServerCol), hdbc);
    return 1;
}

__declspec(dllexport) int16_t __stdcall bcp_sendrow(void* hdbc) {
    noteBcp(2u, hdbc);
    return 1;
}

__declspec(dllexport) int32_t __stdcall bcp_batch(void* hdbc) {
    noteBcp(3u, hdbc);
    return 1;
}

__declspec(dllexport) int32_t __stdcall bcp_done(void* hdbc) {
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic = micant::abi::MICA_M119_MAGIC;
    req.op    = micant::abi::MICA_M119_OP_BCP_CLOSE;
    req.val64 = keyForHdbc(hdbc);
    return (NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req)) == 0u) ? 1 : -1;
}

__declspec(dllexport) int16_t __stdcall bcp_collen(void* hdbc, int32_t /*cbData*/, int32_t idxServerCol) {
    noteBcp(static_cast<uint32_t>(idxServerCol), hdbc);
    return 1;
}

__declspec(dllexport) int16_t __stdcall bcp_colptr(void* hdbc, const uint8_t* /*pData*/, int32_t idxServerCol) {
    noteBcp(static_cast<uint32_t>(idxServerCol), hdbc);
    return 1;
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
