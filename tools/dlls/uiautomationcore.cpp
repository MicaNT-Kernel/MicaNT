// ============================================================================
// MicaNT: Sovereign uiautomationcore.dll (172nd Known System32 DLL — Milestone 115)
// Windows UI Automation Core API
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x156).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtMiUiaDiQtzOpMica(void* req, uint32_t sz);
}

namespace {

struct MicaGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};

void noteUiaOp(uint32_t code) {
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_UIA_NOTE;
    req.arg0  = code;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall UiaClientsAreListening() {
    noteUiaOp(1u);
    return 1; // TRUE
}

__declspec(dllexport) int32_t __stdcall UiaGetRootNode(void** huianode) {
    if (!huianode) return static_cast<int32_t>(0x80070057u); // E_INVALIDARG
    *huianode = nullptr;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_UIA_OPEN;
    req.val64 = 0x524F4F54ULL; // 'ROOT'
    if (NtMiUiaDiQtzOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu); // E_OUTOFMEMORY
    }
    *huianode = reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
    return 0; // S_OK
}

__declspec(dllexport) int32_t __stdcall UiaNodeFromHandle(void* hwnd, void** huianode) {
    if (!huianode) return static_cast<int32_t>(0x80070057u);
    *huianode = nullptr;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_UIA_OPEN;
    req.val64 = reinterpret_cast<uint64_t>(hwnd);
    if (NtMiUiaDiQtzOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    *huianode = reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
    return 0;
}

__declspec(dllexport) int32_t __stdcall UiaNodeRelease(void* huianode) {
    if (!huianode) return 0;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic  = micant::abi::MICA_M115_MAGIC;
    req.op     = micant::abi::MICA_M115_OP_UIA_CLOSE;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(huianode));
    return (NtMiUiaDiQtzOpMica(&req, sizeof(req)) == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t __stdcall UiaAddEvent(
    void* huianode, int32_t eventId, void* /*callback*/, int32_t /*scope*/,
    int32_t* /*propIds*/, int32_t /*propCount*/, void* /*cacheReq*/, void** huiaevent) {
    if (!huianode || !huiaevent) return static_cast<int32_t>(0x80070057u);
    *huiaevent = nullptr;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_UIA_OPEN;
    req.arg0  = static_cast<uint32_t>(eventId);
    req.val64 = 0x45564E54ULL; // 'EVNT'
    if (NtMiUiaDiQtzOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    *huiaevent = reinterpret_cast<void*>(static_cast<uintptr_t>(req.handle));
    return 0;
}

__declspec(dllexport) int32_t __stdcall UiaRemoveEvent(void* huiaevent) {
    if (!huiaevent) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic  = micant::abi::MICA_M115_MAGIC;
    req.op     = micant::abi::MICA_M115_OP_UIA_CLOSE;
    req.handle = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(huiaevent));
    return (NtMiUiaDiQtzOpMica(&req, sizeof(req)) == 0u) ? 0 : static_cast<int32_t>(0x80070057u);
}

__declspec(dllexport) int32_t __stdcall UiaLookupId(int32_t type, const MicaGuid* guid) {
    noteUiaOp(static_cast<uint32_t>(type));
    if (!guid) return 0;
    return 30001 + static_cast<int32_t>((guid->data1 ^ static_cast<uint32_t>(type)) & 0x3FFu);
}

__declspec(dllexport) int32_t __stdcall UiaHasServerSideProvider(void* hwnd) {
    noteUiaOp(2u);
    return hwnd ? 1 : 0;
}

__declspec(dllexport) int32_t __stdcall UiaDisconnectAllProviders() {
    noteUiaOp(3u);
    return 0;
}

__declspec(dllexport) int32_t __stdcall UiaDisconnectProvider(void* /*elprov*/) {
    noteUiaOp(4u);
    return 0;
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
