// ============================================================================
// MicaNT: Sovereign vssapi.dll (193rd Known System32 DLL — Milestone 120)
// Volume Shadow Copy Service Client API (COM IVssBackupComponents + 0xFF2F)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x160).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc39IcmpVssIpropOpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

struct MicaVssObj;

struct MicaVssVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaVssObj* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaVssObj* self);
    uint32_t (__stdcall *Release)(MicaVssObj* self);
    int32_t  (__stdcall *InitializeForBackup)(MicaVssObj* self, const uint16_t* xml);
};

struct MicaVssObj {
    const MicaVssVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t initialized;
    uint64_t kHandle; // Ring-0 0xFF2F MICA_VSS_HANDLE_TAG
};

int32_t __stdcall Vss_QI(MicaVssObj* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall Vss_AddRef(MicaVssObj* self) { return self ? ++self->refCount : 0u; }

uint32_t __stdcall Vss_Release(MicaVssObj* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
            req.magic  = micant::abi::MICA_M120_MAGIC;
            req.op     = micant::abi::MICA_M120_OP_VSS_CLOSE;
            req.handle = self->kHandle;
            NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t __stdcall Vss_InitForBackup(MicaVssObj* self, const uint16_t* /*xml*/) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic  = micant::abi::MICA_M120_MAGIC;
    req.op     = micant::abi::MICA_M120_OP_VSS_NOTE;
    req.arg0   = 10u;
    req.handle = self->kHandle;
    NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
    self->initialized = 1u;
    return 0;
}

const MicaVssVtbl g_vssVtbl = {
    &Vss_QI, &Vss_AddRef, &Vss_Release, &Vss_InitForBackup
};

void noteVss(uint32_t code) {
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic = micant::abi::MICA_M120_MAGIC;
    req.op    = micant::abi::MICA_M120_OP_VSS_NOTE;
    req.arg0  = code;
    NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall IsVolumeSnapshottedInternal(const uint16_t* volName, int32_t* pbSnapshotsPresent, int32_t* plSnapshotCapability) {
    noteVss(1u);
    if (!volName || !pbSnapshotsPresent || !plSnapshotCapability) return static_cast<int32_t>(0x80070057u);
    *pbSnapshotsPresent   = 1;
    *plSnapshotCapability = 0x00000001; // VSS_SC_SUPPORTED
    return 0;
}

__declspec(dllexport) int32_t __stdcall IsVolumeSnapshotted(const uint16_t* volName, int32_t* pbSnapshotsPresent, int32_t* plSnapshotCapability) {
    return IsVolumeSnapshottedInternal(volName, pbSnapshotsPresent, plSnapshotCapability);
}

__declspec(dllexport) int32_t __stdcall ShouldBlockRevert(const uint16_t* volName, int32_t* pbBlock) {
    noteVss(2u);
    if (!volName || !pbBlock) return static_cast<int32_t>(0x80070057u);
    *pbBlock = 0;
    return 0;
}

__declspec(dllexport) void __stdcall VssFreeSnapshotPropertiesInternal(void* /*pProp*/) {
    noteVss(3u);
}

__declspec(dllexport) void __stdcall VssFreeSnapshotProperties(void* pProp) {
    VssFreeSnapshotPropertiesInternal(pProp);
}

__declspec(dllexport) int32_t __stdcall CreateVssBackupComponentsInternal(void** ppBackup) {
    if (!ppBackup) return static_cast<int32_t>(0x80070057u);
    *ppBackup = nullptr;
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic = micant::abi::MICA_M120_MAGIC;
    req.op    = micant::abi::MICA_M120_OP_VSS_OPEN;
    req.val64 = 0x56535342ULL; // 'VSSB'
    if (NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* obj = static_cast<MicaVssObj*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaVssObj)));
    if (!obj) {
        req.op = micant::abi::MICA_M120_OP_VSS_CLOSE;
        NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl      = &g_vssVtbl;
    obj->refCount    = 1u;
    obj->initialized = 0u;
    obj->kHandle     = req.handle;
    *ppBackup        = obj;
    return 0;
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
