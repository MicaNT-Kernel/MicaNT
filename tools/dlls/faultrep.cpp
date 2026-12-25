// ============================================================================
// MicaNT: Sovereign System32 Known DLL #110 — faultrep.dll
// (Windows Error Reporting / Fault Reporting, tools/dlls/faultrep.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtGdipCuiT2eFrepOpMica).
// Exact Win64 ABI parity with <errorrep.h> (frrvOk=0, frrvOkHeadless=7).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtGdipCuiT2eFrepOpMica(
    micant::abi::MicaGdipCuiT2eFrepOpReq* req,
    uint32_t reqLen
) noexcept;

__declspec(dllexport) uint32_t ReportFault(void* pep, uint32_t dwOpt) noexcept {
    if (!pep) return 3u; // frrvErrNoDW
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_FREP_REPORT;
    req.param1 = dwOpt;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 7u; // frrvOkHeadless
}

__declspec(dllexport) int32_t AddERExcludedApplicationW(const uint16_t* wszApplication) noexcept {
    if (!wszApplication || wszApplication[0] == 0u) return 0;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op = micant::abi::MICA_M99_OP_FREP_ADD_EXCL;
    size_t i = 0;
    while (i + 1u < sizeof(req.text) && wszApplication[i] != 0u) {
        req.text[i] = (wszApplication[i] < 128u) ? static_cast<char>(wszApplication[i]) : '?';
        ++i;
    }
    req.text[i] = '\0';
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 1;
}

__declspec(dllexport) int32_t AddERExcludedApplicationA(const char* szApplication) noexcept {
    if (!szApplication || szApplication[0] == '\0') return 0;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op = micant::abi::MICA_M99_OP_FREP_ADD_EXCL;
    size_t i = 0;
    while (i + 1u < sizeof(req.text) && szApplication[i] != '\0') {
        req.text[i] = szApplication[i];
        ++i;
    }
    req.text[i] = '\0';
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 1;
}

__declspec(dllexport) int32_t ReportEREvent(uint32_t dwType, const uint16_t* /*app*/, const uint16_t* /*mod*/) noexcept {
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op     = micant::abi::MICA_M99_OP_FREP_REPORT;
    req.param1 = dwType;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t CreateMinidumpW(uint32_t /*pid*/, const uint16_t* path, void* /*ctx*/) noexcept {
    if (!path || path[0] == 0u) return 0;
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    req.op = micant::abi::MICA_M99_OP_FREP_REPORT;
    (void)NtGdipCuiT2eFrepOpMica(&req, sizeof(req));
    return 1;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
