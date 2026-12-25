// ============================================================================
// MicaNT: Sovereign System32 Known DLL #105 — dxva2.dll
// (DirectX Video Acceleration 2 & Physical Monitor DDC/CI, tools/dlls/dxva2.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtEseTdhDxvaWicOpMica
// & kernel32.dll LocalAlloc/LocalFree). Exact Win64 ABI parity with
// <dxva2api.h>, <physicalmonitorenumerationapi.h>, <highlevelmonitorconfigurationapi.h>:
//   PHYSICAL_MONITOR = 264 B, IDirect3DDeviceManager9Vtbl = 10 slots!
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtEseTdhDxvaWicOpMica(
    micant::abi::MicaEseTdhDxvaWicOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;

struct PHYSICAL_MONITOR_ABI {
    void*    hPhysicalMonitor;
    uint16_t szPhysicalMonitorDescription[128];
};
static_assert(sizeof(PHYSICAL_MONITOR_ABI) == 264u, "PHYSICAL_MONITOR must be 264 bytes");

struct MicaDxvaDevMgrVtbl {
    int32_t  (*QueryInterface)(void* self, const void* riid, void** ppv);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
    int32_t  (*ResetDevice)(void* self, void* pDevice, uint32_t resetToken);
    int32_t  (*OpenDeviceHandle)(void* self, void** phDevice);
    int32_t  (*CloseDeviceHandle)(void* self, void* hDevice);
    int32_t  (*TestDevice)(void* self, void* hDevice);
    int32_t  (*LockDevice)(void* self, void* hDevice, void** ppDevice, int32_t fBlock);
    int32_t  (*UnlockDevice)(void* self, void* hDevice, int32_t fSaveState);
    int32_t  (*GetVideoService)(void* self, void* hDevice, const void* riid, void** ppService);
};
static_assert(sizeof(MicaDxvaDevMgrVtbl) == 10u * sizeof(void*), "IDirect3DDeviceManager9Vtbl must have 10 slots");

struct MicaDxvaDevMgrObj {
    const MicaDxvaDevMgrVtbl* lpVtbl;
    volatile uint32_t         refCount;
    uint32_t                  resetToken;
    void*                     boundDevice;
};

namespace {

int32_t MgrQI(void* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* o = static_cast<MicaDxvaDevMgrObj*>(self);
    __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
    *ppv = o;
    return 0;
}
uint32_t MgrAddRef(void* self) {
    auto* o = static_cast<MicaDxvaDevMgrObj*>(self);
    return __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
}
uint32_t MgrRelease(void* self) {
    auto* o = static_cast<MicaDxvaDevMgrObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
    if (r == 0u) LocalFree(o);
    return r;
}
int32_t MgrResetDevice(void* self, void* pDevice, uint32_t token) {
    auto* o = static_cast<MicaDxvaDevMgrObj*>(self);
    if (!o || token != o->resetToken) return static_cast<int32_t>(0x80070057u);
    o->boundDevice = pDevice;
    return 0;
}
int32_t MgrOpenDeviceHandle(void* self, void** phDevice) {
    if (!self || !phDevice) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_DXVA_OPEN_MON;
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    *phDevice = reinterpret_cast<void*>(req.handle);
    return 0;
}
int32_t MgrCloseDeviceHandle(void* /*self*/, void* hDevice) {
    if (!hDevice) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_DXVA_CLOSE_MON;
    req.handle = reinterpret_cast<uint64_t>(hDevice);
    return (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) == 0ULL) ? 0 : static_cast<int32_t>(0x80070006u);
}
int32_t MgrTestDevice(void* /*self*/, void* hDevice) {
    return hDevice ? 0 : static_cast<int32_t>(0x80070006u);
}
int32_t MgrLockDevice(void* self, void* hDevice, void** ppDevice, int32_t /*fBlock*/) {
    if (!self || !hDevice || !ppDevice) return static_cast<int32_t>(0x80070057u);
    auto* o = static_cast<MicaDxvaDevMgrObj*>(self);
    *ppDevice = o->boundDevice ? o->boundDevice : self;
    return 0;
}
int32_t MgrUnlockDevice(void* /*self*/, void* hDevice, int32_t /*fSaveState*/) {
    return hDevice ? 0 : static_cast<int32_t>(0x80070006u);
}
int32_t MgrGetVideoService(void* self, void* hDevice, const void* /*riid*/, void** ppService) {
    if (!self || !hDevice || !ppService) return static_cast<int32_t>(0x80070057u);
    *ppService = self;
    MgrAddRef(self);
    return 0;
}

static const MicaDxvaDevMgrVtbl g_devMgrVtbl = {
    &MgrQI, &MgrAddRef, &MgrRelease,
    &MgrResetDevice, &MgrOpenDeviceHandle, &MgrCloseDeviceHandle,
    &MgrTestDevice, &MgrLockDevice, &MgrUnlockDevice, &MgrGetVideoService
};

void copyAsciiToWide(const char* src, uint16_t* dst, size_t cap) noexcept {
    size_t i = 0;
    while (src[i] && i + 1u < cap) { dst[i] = static_cast<uint8_t>(src[i]); ++i; }
    dst[i] = 0u;
}

} // namespace

__declspec(dllexport) int32_t DXVA2CreateDirect3DDeviceManager9(uint32_t* pResetToken, void** ppDXVAManager) noexcept {
    if (!pResetToken || !ppDXVAManager) return static_cast<int32_t>(0x80070057u);
    auto* o = static_cast<MicaDxvaDevMgrObj*>(LocalAlloc(0x0040u, sizeof(MicaDxvaDevMgrObj)));
    if (!o) return static_cast<int32_t>(0x8007000Eu);
    o->lpVtbl      = &g_devMgrVtbl;
    o->refCount    = 1u;
    o->resetToken  = 0x4D393832u;
    o->boundDevice = nullptr;
    *pResetToken   = o->resetToken;
    *ppDXVAManager = o;
    return 0;
}

__declspec(dllexport) int32_t GetNumberOfPhysicalMonitorsFromHMONITOR(void* /*hMonitor*/, uint32_t* pdwNum) noexcept {
    if (!pdwNum) return 0;
    *pdwNum = 1u;
    return 1;
}

__declspec(dllexport) int32_t GetPhysicalMonitorsFromHMONITOR(void* /*hMonitor*/, uint32_t arraySz, PHYSICAL_MONITOR_ABI* arr) noexcept {
    if (arraySz < 1u || !arr) return 0;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_DXVA_OPEN_MON;
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0;
    arr[0].hPhysicalMonitor = reinterpret_cast<void*>(req.handle);
    copyAsciiToWide("MicaNT UEFI GOP Display (1920x1080)", arr[0].szPhysicalMonitorDescription, 128u);
    return 1;
}

__declspec(dllexport) int32_t DestroyPhysicalMonitor(void* hMonitor) noexcept {
    if (!hMonitor) return 0;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_DXVA_CLOSE_MON;
    req.handle = reinterpret_cast<uint64_t>(hMonitor);
    return (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t DestroyPhysicalMonitors(uint32_t arraySz, PHYSICAL_MONITOR_ABI* arr) noexcept {
    if (!arr || arraySz == 0u) return 0;
    int32_t allOk = 1;
    for (uint32_t i = 0; i < arraySz; ++i) {
        if (!DestroyPhysicalMonitor(arr[i].hPhysicalMonitor)) allOk = 0;
    }
    return allOk;
}

__declspec(dllexport) int32_t GetMonitorCapabilities(void* hMonitor, uint32_t* pCaps, uint32_t* pColorTemps) noexcept {
    if (!hMonitor || !pCaps || !pColorTemps) return 0;
    *pCaps       = 0x00000002u | 0x00000004u | 0x00000010u; // BRIGHTNESS | CONTRAST | COLOR_TEMP
    *pColorTemps = 0x00000010u; // 6500K
    return 1;
}

__declspec(dllexport) int32_t GetMonitorBrightness(void* hMonitor, uint32_t* pMin, uint32_t* pCur, uint32_t* pMax) noexcept {
    if (!hMonitor || !pMin || !pCur || !pMax) return 0;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_DXVA_GET_BRIGHT;
    req.handle = reinterpret_cast<uint64_t>(hMonitor);
    req.param1 = 0u; // brightness
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL) return 0;
    *pMin = 0u; *pCur = req.outVal1; *pMax = 100u;
    return 1;
}

__declspec(dllexport) int32_t SetMonitorBrightness(void* hMonitor, uint32_t dwNew) noexcept {
    if (!hMonitor || dwNew > 100u) return 0;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_DXVA_SET_BRIGHT;
    req.handle = reinterpret_cast<uint64_t>(hMonitor);
    req.param1 = 0u;
    req.param2 = dwNew;
    return (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t GetMonitorContrast(void* hMonitor, uint32_t* pMin, uint32_t* pCur, uint32_t* pMax) noexcept {
    if (!hMonitor || !pMin || !pCur || !pMax) return 0;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_DXVA_GET_BRIGHT;
    req.handle = reinterpret_cast<uint64_t>(hMonitor);
    req.param1 = 1u; // contrast
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL) return 0;
    *pMin = 0u; *pCur = req.outVal1; *pMax = 100u;
    return 1;
}

__declspec(dllexport) int32_t SetMonitorContrast(void* hMonitor, uint32_t dwNew) noexcept {
    if (!hMonitor || dwNew > 100u) return 0;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_DXVA_SET_BRIGHT;
    req.handle = reinterpret_cast<uint64_t>(hMonitor);
    req.param1 = 1u;
    req.param2 = dwNew;
    return (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t GetMonitorTechnologyType(void* hMonitor, uint32_t* pType) noexcept {
    if (!hMonitor || !pType) return 0;
    *pType = 3u; // MC_THIN_FILM_TRANSISTOR
    return 1;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
