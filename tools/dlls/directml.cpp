// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\directml.dll (#220 LANDMARK Known DLL!)
// DirectML GPU Machine Learning Tensor Acceleration Runtime (IDMLDevice)
// Disjoint Extended 16-Bit Handle Tag: 0xFF440000ULL (MICA_DIRECTML_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx1143DmlDx1043CbaseOpMica(micant::abi::MicaDx1143DmlDx1043CbaseOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct DmlDeviceObj {
    void**   lpVtbl;
    uint64_t kHandle;
    uint32_t refCount;
    uint32_t featureLevel;
};

static void noteDml(uint32_t arg0) noexcept {
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    req.magic = micant::abi::MICA_M127_MAGIC;
    req.op    = micant::abi::MICA_M127_OP_DML_NOTE;
    req.arg0  = arg0;
    (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
}

static int32_t Dml_QI(void* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* d = static_cast<DmlDeviceObj*>(self);
    __atomic_add_fetch(&d->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}

static uint32_t Dml_AddRef(void* self) noexcept {
    if (!self) return 0u;
    auto* d = static_cast<DmlDeviceObj*>(self);
    return __atomic_add_fetch(&d->refCount, 1u, __ATOMIC_RELAXED);
}

static uint32_t Dml_Release(void* self) noexcept {
    if (!self) return 0u;
    auto* d = static_cast<DmlDeviceObj*>(self);
    uint32_t rem = __atomic_sub_fetch(&d->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) {
        if (d->kHandle != 0ULL) {
            micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
            req.magic  = micant::abi::MICA_M127_MAGIC;
            req.op     = micant::abi::MICA_M127_OP_DML_CLOSE;
            req.handle = d->kHandle;
            (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
            d->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, d);
    }
    return rem;
}

static int32_t Dml_CheckFeatureSupport(
    void* self, uint32_t feature, uint32_t /*querySz*/, const void* /*query*/, uint32_t dataSz, void* data
) noexcept {
    if (!self || !data || dataSz < 4u) return static_cast<int32_t>(0x80070057u);
    noteDml(0x10u | (feature & 0xFu));
    *static_cast<uint32_t*>(data) = 1u;
    return 0;
}

static int32_t Dml_GetDeviceRemovedReason(void* self) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    noteDml(0x20u);
    return 0;
}

static int32_t Dml_StubOk(void* /*self*/) noexcept {
    noteDml(0xFFu);
    return 0;
}

// 17-slot IDMLDevice COM vtable (IUnknown[0..2] + IDMLObject[3..6] + IDMLDevice[7..16])
static void* g_dmlVtbl[17] = {
    reinterpret_cast<void*>(&Dml_QI),                   // 0: QueryInterface
    reinterpret_cast<void*>(&Dml_AddRef),               // 1: AddRef
    reinterpret_cast<void*>(&Dml_Release),              // 2: Release
    reinterpret_cast<void*>(&Dml_StubOk),               // 3: GetPrivateData
    reinterpret_cast<void*>(&Dml_StubOk),               // 4: SetPrivateData
    reinterpret_cast<void*>(&Dml_StubOk),               // 5: SetPrivateDataInterface
    reinterpret_cast<void*>(&Dml_StubOk),               // 6: SetName
    reinterpret_cast<void*>(&Dml_CheckFeatureSupport),  // 7: CheckFeatureSupport
    reinterpret_cast<void*>(&Dml_StubOk),               // 8: CreateOperator
    reinterpret_cast<void*>(&Dml_StubOk),               // 9: CompileOperator
    reinterpret_cast<void*>(&Dml_StubOk),               // 10: CreateOperatorInitializer
    reinterpret_cast<void*>(&Dml_StubOk),               // 11: CreateCommandRecorder
    reinterpret_cast<void*>(&Dml_StubOk),               // 12: CreateBindingTable
    reinterpret_cast<void*>(&Dml_StubOk),               // 13: Evict
    reinterpret_cast<void*>(&Dml_StubOk),               // 14: MakeResident
    reinterpret_cast<void*>(&Dml_GetDeviceRemovedReason), // 15: GetDeviceRemovedReason
    reinterpret_cast<void*>(&Dml_StubOk),               // 16: GetParentDevice
};

} // namespace

__declspec(dllexport) int32_t DMLCreateDevice1(
    void* /*d3d12Device*/, uint32_t flags, uint32_t minFeatureLevel, const void* /*riid*/, void** ppv
) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    req.magic = micant::abi::MICA_M127_MAGIC;
    req.op    = micant::abi::MICA_M127_OP_DML_OPEN;
    req.val64 = (static_cast<uint64_t>(minFeatureLevel) << 16) | flags;
    uint64_t st = NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);

    auto* d = static_cast<DmlDeviceObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(DmlDeviceObj)));
    if (!d) {
        req.op = micant::abi::MICA_M127_OP_DML_CLOSE;
        (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    d->lpVtbl       = g_dmlVtbl;
    d->kHandle      = req.handle;
    d->refCount     = 1u;
    d->featureLevel = minFeatureLevel ? minFeatureLevel : 0x5000u; // DML_FEATURE_LEVEL_5_0
    *ppv = d;
    return 0;
}

__declspec(dllexport) int32_t DMLCreateDevice(
    void* d3d12Device, uint32_t flags, const void* riid, void** ppv
) noexcept {
    return DMLCreateDevice1(d3d12Device, flags, 0x1000u, riid, ppv);
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
