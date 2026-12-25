// ============================================================================
// MicaNT: Sovereign quartz.dll (174th Known System32 DLL — Milestone 115)
// DirectShow ActiveMovie Runtime (AMGetErrorTextA/W, AmpFactorToDB, DBToAmpFactor)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x156).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtMiUiaDiQtzOpMica(void* req, uint32_t sz);
}

namespace {

void noteQtzOp(uint32_t code) {
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_QTZ_NOTE;
    req.arg0  = code;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
}

const char* lookupErrorText(int32_t hr) {
    uint32_t u = static_cast<uint32_t>(hr);
    if (u == 0x00000000u) return "The operation completed successfully.";
    if (u == 0x00000001u) return "Operation returned S_FALSE.";
    if (u == 0x80070057u) return "An invalid argument was supplied.";
    if (u == 0x8007000Eu) return "Not enough storage is available.";
    if (u == 0x80004002u) return "No such interface supported.";
    if (u == 0x80004005u) return "Unspecified DirectShow error.";
    if (u == 0x80040200u) return "An invalid media type was specified.";
    if (u == 0x80040207u) return "There is no common media type between these pins.";
    return "DirectShow Quartz Runtime status code.";
}

} // namespace

extern "C" {

__declspec(dllexport) uint32_t __stdcall AMGetErrorTextA(int32_t hr, char* pbuffer, uint32_t maxLen) {
    noteQtzOp(static_cast<uint32_t>(hr));
    if (!pbuffer || maxLen == 0u) return 0u;
    const char* msg = lookupErrorText(hr);
    uint32_t n = 0u;
    while (msg[n] && (n + 1u) < maxLen) {
        pbuffer[n] = msg[n];
        ++n;
    }
    pbuffer[n] = '\0';
    return n;
}

__declspec(dllexport) uint32_t __stdcall AMGetErrorTextW(int32_t hr, wchar_t* pbuffer, uint32_t maxLen) {
    noteQtzOp(static_cast<uint32_t>(hr));
    if (!pbuffer || maxLen == 0u) return 0u;
    const char* msg = lookupErrorText(hr);
    uint32_t n = 0u;
    while (msg[n] && (n + 1u) < maxLen) {
        pbuffer[n] = static_cast<wchar_t>(static_cast<uint8_t>(msg[n]));
        ++n;
    }
    pbuffer[n] = L'\0';
    return n;
}

// Pure integer monotonic mapping: amplitude factor [0..65535] <-> [-10000..0] hundredths of dB
__declspec(dllexport) int32_t __stdcall AmpFactorToDB(uint32_t lFactor) {
    noteQtzOp(10u);
    if (lFactor == 0u) return -10000;
    if (lFactor >= 65535u) return 0;
    // Approximate 2000 * log10(lFactor / 65535) via leading-bit octave (-602 cB/octave)
    uint32_t v = lFactor;
    int32_t msb = 0;
    while (v > 1u) { v >>= 1u; ++msb; }
    int32_t octavesDown = 15 - msb;
    int32_t db = -(octavesDown * 602);
    if (db < -10000) db = -10000;
    return db;
}

__declspec(dllexport) uint32_t __stdcall DBToAmpFactor(int32_t lDB) {
    noteQtzOp(11u);
    if (lDB >= 0) return 65535u;
    if (lDB <= -10000) return 0u;
    int32_t octavesDown = (-lDB) / 602;
    if (octavesDown >= 16) return 1u;
    return 65535u >> static_cast<uint32_t>(octavesDown);
}

__declspec(dllexport) int32_t __stdcall DllCanUnloadNow() { return 0; }
__declspec(dllexport) int32_t __stdcall DllGetClassObject(const void*, const void*, void** ppv) {
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80040111u);
}
__declspec(dllexport) int32_t __stdcall DllRegisterServer()   { return 0; }
__declspec(dllexport) int32_t __stdcall DllUnregisterServer() { return 0; }

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
