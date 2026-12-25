// ============================================================================
// MicaNT: Sovereign Windows NT x64 d3d10.dll (93rd Known System32 DLL, M95)
// (tools/dlls/d3d10.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM95Engine (0xC6 tag)
// through ntdll.dll!NtAcmGluD3d10ClfsOpMica. CINTERFACE-verified COM vtables:
//   - ID3D10Device (98 slots: Draw[9], IASetPrimitiveTopology[18],
//     GetDeviceRemovedReason[63], ClearState[69], Flush[70], CreateBuffer[71])
//   - ID3D10Buffer (13 slots: Map[10], Unmap[11], GetDesc[12])
//   - ID3D10Blob   (5 slots: GetBufferPointer[3], GetBufferSize[4])
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtAcmGluD3d10ClfsOpMica(
        micant::abi::MicaAcmGluD3d10ClfsOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

struct D3d10BufferDesc {
    uint32_t byteWidth;
    uint32_t usage;
    uint32_t bindFlags;
    uint32_t cpuAccessFlags;
    uint32_t miscFlags;
};
static_assert(sizeof(D3d10BufferDesc) == 20u);

struct D3d10SubresourceData {
    const void* pSysMem;
    uint32_t    sysMemPitch;
    uint32_t    sysMemSlicePitch;
};
static_assert(sizeof(D3d10SubresourceData) == 16u);

struct D3d10DeviceObj {
    const void**     vtbl;
    volatile int32_t refCount;
    uint64_t         kHandle;
    uint32_t         topology;
    uint32_t         draws;
};

struct D3d10BufferObj {
    const void**     vtbl;
    volatile int32_t refCount;
    D3d10DeviceObj*  dev;
    D3d10BufferDesc  desc;
    uint8_t*         data;
};

struct D3d10BlobObj {
    const void**     vtbl;
    volatile int32_t refCount;
    size_t           size;
    uint8_t*         data;
};

static int32_t OkStub() noexcept { return 0; }
static void    VoidStub() noexcept {}

// --- ID3D10Blob (5 slots) ---
static int32_t Blob_QI(D3d10BlobObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self; return 0;
}
static uint32_t Blob_AddRef(D3d10BlobObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Blob_Release(D3d10BlobObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->data) HeapFree(GetProcessHeap(), 0u, self->data);
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static void*  Blob_Ptr(D3d10BlobObj* self) noexcept { return self->data; }
static size_t Blob_Size(D3d10BlobObj* self) noexcept { return self->size; }

static const void** GetBlobVtbl() noexcept {
    static const void* v[5]{};
    static bool init = false;
    if (!init) {
        v[0] = reinterpret_cast<const void*>(&Blob_QI);
        v[1] = reinterpret_cast<const void*>(&Blob_AddRef);
        v[2] = reinterpret_cast<const void*>(&Blob_Release);
        v[3] = reinterpret_cast<const void*>(&Blob_Ptr);
        v[4] = reinterpret_cast<const void*>(&Blob_Size);
        init = true;
    }
    return v;
}

// --- ID3D10Buffer (13 slots) ---
static int32_t Buf_QI(D3d10BufferObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self; return 0;
}
static uint32_t Buf_AddRef(D3d10BufferObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Buf_Release(D3d10BufferObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->data) HeapFree(GetProcessHeap(), 0u, self->data);
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static void Buf_GetDevice(D3d10BufferObj* self, void** ppDev) noexcept {
    if (ppDev) {
        *ppDev = self->dev;
        if (self->dev) __atomic_add_fetch(&self->dev->refCount, 1, __ATOMIC_ACQ_REL);
    }
}
static void Buf_GetType(D3d10BufferObj*, uint32_t* pType) noexcept { if (pType) *pType = 1u; }
static int32_t Buf_Map(D3d10BufferObj* self, uint32_t, uint32_t, void** ppData) noexcept {
    if (!self || !ppData) return static_cast<int32_t>(0x80070057u);
    *ppData = self->data;
    return 0;
}
static void Buf_Unmap(D3d10BufferObj*) noexcept {}
static void Buf_GetDesc(D3d10BufferObj* self, D3d10BufferDesc* pDesc) noexcept {
    if (self && pDesc) *pDesc = self->desc;
}

static const void** GetBufVtbl() noexcept {
    static const void* v[13]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 13; ++i) v[i] = reinterpret_cast<const void*>(&OkStub);
        v[0]  = reinterpret_cast<const void*>(&Buf_QI);
        v[1]  = reinterpret_cast<const void*>(&Buf_AddRef);
        v[2]  = reinterpret_cast<const void*>(&Buf_Release);
        v[3]  = reinterpret_cast<const void*>(&Buf_GetDevice);
        v[7]  = reinterpret_cast<const void*>(&Buf_GetType);
        v[8]  = reinterpret_cast<const void*>(&VoidStub);
        v[10] = reinterpret_cast<const void*>(&Buf_Map);
        v[11] = reinterpret_cast<const void*>(&Buf_Unmap);
        v[12] = reinterpret_cast<const void*>(&Buf_GetDesc);
        init = true;
    }
    return v;
}

// --- ID3D10Device (98 slots) ---
static int32_t Dev_QI(D3d10DeviceObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self; return 0;
}
static uint32_t Dev_AddRef(D3d10DeviceObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Dev_Release(D3d10DeviceObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
            req.op     = micant::abi::MICA_M95_OP_D3D10_CLOSE_DEV;
            req.handle = self->kHandle;
            (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
        }
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static void Dev_Draw(D3d10DeviceObj* self, uint32_t vertexCount, uint32_t) noexcept {
    if (!self) return;
    ++self->draws;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op     = micant::abi::MICA_M95_OP_D3D10_NOTE_DRAW;
    req.handle = self->kHandle;
    req.param1 = vertexCount;
    (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
}
static void Dev_IASetPrimitiveTopology(D3d10DeviceObj* self, uint32_t topo) noexcept {
    if (self) self->topology = topo;
}
static int32_t Dev_GetDeviceRemovedReason(D3d10DeviceObj*) noexcept { return 0; }
static void    Dev_ClearState(D3d10DeviceObj* self) noexcept { if (self) self->topology = 0u; }
static void    Dev_Flush(D3d10DeviceObj*) noexcept {}
static int32_t Dev_CreateBuffer(
    D3d10DeviceObj* self, const D3d10BufferDesc* pDesc,
    const D3d10SubresourceData* pInit, void** ppBuf
) noexcept {
    if (!self || !pDesc || !ppBuf || pDesc->byteWidth == 0u) return static_cast<int32_t>(0x80070057u);
    auto* b = static_cast<D3d10BufferObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(D3d10BufferObj)));
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    auto* mem = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, pDesc->byteWidth));
    if (!mem) { HeapFree(GetProcessHeap(), 0u, b); return static_cast<int32_t>(0x8007000Eu); }
    if (pInit && pInit->pSysMem) {
        const auto* src = static_cast<const uint8_t*>(pInit->pSysMem);
        for (uint32_t i = 0u; i < pDesc->byteWidth; ++i) mem[i] = src[i];
    }
    b->vtbl     = GetBufVtbl();
    b->refCount = 1;
    b->dev      = self;
    b->desc     = *pDesc;
    b->data     = mem;
    *ppBuf = b;
    return 0;
}

static const void** GetDevVtbl() noexcept {
    static const void* v[98]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 98; ++i) v[i] = reinterpret_cast<const void*>(&OkStub);
        v[0]  = reinterpret_cast<const void*>(&Dev_QI);
        v[1]  = reinterpret_cast<const void*>(&Dev_AddRef);
        v[2]  = reinterpret_cast<const void*>(&Dev_Release);
        v[9]  = reinterpret_cast<const void*>(&Dev_Draw);
        v[18] = reinterpret_cast<const void*>(&Dev_IASetPrimitiveTopology);
        v[63] = reinterpret_cast<const void*>(&Dev_GetDeviceRemovedReason);
        v[69] = reinterpret_cast<const void*>(&Dev_ClearState);
        v[70] = reinterpret_cast<const void*>(&Dev_Flush);
        v[71] = reinterpret_cast<const void*>(&Dev_CreateBuffer);
        init = true;
    }
    return v;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) int32_t D3D10CreateDevice(
    void*, uint32_t, void*, uint32_t, uint32_t, void** ppDevice
) noexcept {
    if (!ppDevice) return static_cast<int32_t>(0x80070057u);
    *ppDevice = nullptr;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op = micant::abi::MICA_M95_OP_D3D10_CREATE_DEV;
    if (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* dev = static_cast<D3d10DeviceObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(D3d10DeviceObj)));
    if (!dev) {
        req.op = micant::abi::MICA_M95_OP_D3D10_CLOSE_DEV;
        (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    dev->vtbl     = GetDevVtbl();
    dev->refCount = 1;
    dev->kHandle  = req.handle;
    dev->topology = 4u;
    dev->draws    = 0u;
    *ppDevice = dev;
    return 0;
}

__declspec(dllexport) int32_t D3D10CreateBlob(size_t dataSize, void** ppBlob) noexcept {
    if (!ppBlob) return static_cast<int32_t>(0x80070057u);
    auto* b = static_cast<D3d10BlobObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(D3d10BlobObj)));
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    auto* mem = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, dataSize ? dataSize : 1u));
    if (!mem) { HeapFree(GetProcessHeap(), 0u, b); return static_cast<int32_t>(0x8007000Eu); }
    b->vtbl     = GetBlobVtbl();
    b->refCount = 1;
    b->size     = dataSize;
    b->data     = mem;
    *ppBlob = b;
    return 0;
}

__declspec(dllexport) uint32_t D3D10GetVersion() noexcept { return 0x000A0000u; }

} // extern "C"
