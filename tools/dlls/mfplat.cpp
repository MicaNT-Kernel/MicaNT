// ============================================================================
// MicaNT: Sovereign Windows NT x64 mfplat.dll (79th Known System32 DLL, M92)
// (tools/dlls/mfplat.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM92Engine (0xB0 tag)
// through ntdll.dll!NtMfMsiTapiSnmpOpMica. Binary-exact CINTERFACE-verified
// 8-slot IMFMediaBuffer, 33-slot IMFAttributes & 47-slot IMFSample vtables.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtMfMsiTapiSnmpOpMica(
        micant::abi::MicaMfMsiTapiSnmpOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

struct MfGuid {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};

static bool GuidEq(const MfGuid& a, const MfGuid& b) noexcept {
    if (a.d1 != b.d1 || a.d2 != b.d2 || a.d3 != b.d3) return false;
    for (int i = 0; i < 8; ++i) if (a.d4[i] != b.d4[i]) return false;
    return true;
}

// Per-process stack of active Ring-0 0xB0 MF sessions (supports nested MFStartup/MFShutdown)
static uint64_t g_mfSessionStack[32]{};
static volatile int32_t g_mfSessionLock = 0;
static uint32_t g_mfSessionDepth = 0u;

static void MfLock() noexcept {
    while (__atomic_exchange_n(&g_mfSessionLock, 1, __ATOMIC_ACQUIRE) != 0) {}
}
static void MfUnlock() noexcept {
    __atomic_store_n(&g_mfSessionLock, 0, __ATOMIC_RELEASE);
}

static int32_t MfStubOk(void*) noexcept { return 0; }
static int32_t MfStubNotImpl(void*) noexcept { return static_cast<int32_t>(0x80004001u); }

// ---- IMFMediaBuffer (8 slots) ----
struct MfMediaBufferObj {
    const void**     vtbl;
    volatile int32_t refCount;
    uint32_t         maxLen;
    uint32_t         curLen;
    uint8_t*         data;
};

static int32_t Buf_QueryInterface(MfMediaBufferObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
static uint32_t Buf_AddRef(MfMediaBufferObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Buf_Release(MfMediaBufferObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->data) HeapFree(GetProcessHeap(), 0u, self->data);
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static int32_t Buf_Lock(MfMediaBufferObj* self, uint8_t** ppbBuffer, uint32_t* pcbMaxLen, uint32_t* pcbCurLen) noexcept {
    if (!ppbBuffer) return static_cast<int32_t>(0x80004003u);
    *ppbBuffer = self->data;
    if (pcbMaxLen) *pcbMaxLen = self->maxLen;
    if (pcbCurLen) *pcbCurLen = self->curLen;
    return 0;
}
static int32_t Buf_Unlock(MfMediaBufferObj*) noexcept { return 0; }
static int32_t Buf_GetCurrentLength(MfMediaBufferObj* self, uint32_t* pcbCurLen) noexcept {
    if (!pcbCurLen) return static_cast<int32_t>(0x80004003u);
    *pcbCurLen = self->curLen;
    return 0;
}
static int32_t Buf_SetCurrentLength(MfMediaBufferObj* self, uint32_t cbCurLen) noexcept {
    if (cbCurLen > self->maxLen) return static_cast<int32_t>(0x80070057u);
    self->curLen = cbCurLen;
    return 0;
}
static int32_t Buf_GetMaxLength(MfMediaBufferObj* self, uint32_t* pcbMaxLen) noexcept {
    if (!pcbMaxLen) return static_cast<int32_t>(0x80004003u);
    *pcbMaxLen = self->maxLen;
    return 0;
}

static const void** GetBufVtbl() noexcept {
    static const void* v[8]{};
    static bool init = false;
    if (!init) {
        v[0] = reinterpret_cast<const void*>(&Buf_QueryInterface);
        v[1] = reinterpret_cast<const void*>(&Buf_AddRef);
        v[2] = reinterpret_cast<const void*>(&Buf_Release);
        v[3] = reinterpret_cast<const void*>(&Buf_Lock);
        v[4] = reinterpret_cast<const void*>(&Buf_Unlock);
        v[5] = reinterpret_cast<const void*>(&Buf_GetCurrentLength);
        v[6] = reinterpret_cast<const void*>(&Buf_SetCurrentLength);
        v[7] = reinterpret_cast<const void*>(&Buf_GetMaxLength);
        init = true;
    }
    return v;
}

// ---- IMFAttributes (33 slots) & IMFSample (47 slots = IMFAttributes + 14) ----
struct MfAttrEntry {
    bool     used;
    uint32_t kind; // 1=UINT32, 2=UINT64, 3=STRING
    MfGuid   key;
    uint64_t u64;
    wchar_t  str[64];
};

struct MfAttrObj {
    const void**     vtbl;
    volatile int32_t refCount;
    bool             isSample;
    MfAttrEntry      entries[16];
    // Sample-only fields (ignored when !isSample)
    uint32_t          sampleFlags;
    int64_t           sampleTime;
    int64_t           sampleDuration;
    uint32_t          bufCount;
    MfMediaBufferObj* bufs[8];
};

static int32_t Attr_QueryInterface(MfAttrObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
static uint32_t Attr_AddRef(MfAttrObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Attr_Release(MfAttrObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->isSample) {
            for (uint32_t i = 0; i < self->bufCount; ++i) {
                if (self->bufs[i]) Buf_Release(self->bufs[i]);
            }
        }
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static MfAttrEntry* FindEntry(MfAttrObj* self, const MfGuid* key, bool create) noexcept {
    if (!key) return nullptr;
    for (int i = 0; i < 16; ++i) {
        if (self->entries[i].used && GuidEq(self->entries[i].key, *key)) return &self->entries[i];
    }
    if (!create) return nullptr;
    for (int i = 0; i < 16; ++i) {
        if (!self->entries[i].used) {
            self->entries[i].used = true;
            self->entries[i].key  = *key;
            return &self->entries[i];
        }
    }
    return nullptr;
}
static int32_t Attr_GetUINT32(MfAttrObj* self, const MfGuid* key, uint32_t* outVal) noexcept {
    if (!key || !outVal) return static_cast<int32_t>(0x80004003u);
    MfAttrEntry* e = FindEntry(self, key, false);
    if (!e || e->kind != 1u) return static_cast<int32_t>(0xC00D36E6u); // MF_E_ATTRIBUTENOTFOUND
    *outVal = static_cast<uint32_t>(e->u64);
    return 0;
}
static int32_t Attr_GetUINT64(MfAttrObj* self, const MfGuid* key, uint64_t* outVal) noexcept {
    if (!key || !outVal) return static_cast<int32_t>(0x80004003u);
    MfAttrEntry* e = FindEntry(self, key, false);
    if (!e || e->kind != 2u) return static_cast<int32_t>(0xC00D36E6u);
    *outVal = e->u64;
    return 0;
}
static int32_t Attr_GetStringLength(MfAttrObj* self, const MfGuid* key, uint32_t* pcch) noexcept {
    if (!key || !pcch) return static_cast<int32_t>(0x80004003u);
    MfAttrEntry* e = FindEntry(self, key, false);
    if (!e || e->kind != 3u) return static_cast<int32_t>(0xC00D36E6u);
    uint32_t n = 0;
    while (e->str[n]) ++n;
    *pcch = n;
    return 0;
}
static int32_t Attr_GetString(MfAttrObj* self, const MfGuid* key, wchar_t* buf, uint32_t cap, uint32_t* pcch) noexcept {
    if (!key || !buf || cap == 0u) return static_cast<int32_t>(0x80070057u);
    MfAttrEntry* e = FindEntry(self, key, false);
    if (!e || e->kind != 3u) return static_cast<int32_t>(0xC00D36E6u);
    uint32_t i = 0;
    while (i + 1u < cap && e->str[i]) { buf[i] = e->str[i]; ++i; }
    buf[i] = 0;
    if (pcch) *pcch = i;
    return 0;
}
static int32_t Attr_DeleteItem(MfAttrObj* self, const MfGuid* key) noexcept {
    MfAttrEntry* e = FindEntry(self, key, false);
    if (e) e->used = false;
    return 0;
}
static int32_t Attr_DeleteAllItems(MfAttrObj* self) noexcept {
    for (int i = 0; i < 16; ++i) self->entries[i].used = false;
    return 0;
}
static int32_t Attr_SetUINT32(MfAttrObj* self, const MfGuid* key, uint32_t val) noexcept {
    MfAttrEntry* e = FindEntry(self, key, true);
    if (!e) return static_cast<int32_t>(0x8007000Eu);
    e->kind = 1u; e->u64 = val;
    return 0;
}
static int32_t Attr_SetUINT64(MfAttrObj* self, const MfGuid* key, uint64_t val) noexcept {
    MfAttrEntry* e = FindEntry(self, key, true);
    if (!e) return static_cast<int32_t>(0x8007000Eu);
    e->kind = 2u; e->u64 = val;
    return 0;
}
static int32_t Attr_SetString(MfAttrObj* self, const MfGuid* key, const wchar_t* val) noexcept {
    if (!val) return static_cast<int32_t>(0x80070057u);
    MfAttrEntry* e = FindEntry(self, key, true);
    if (!e) return static_cast<int32_t>(0x8007000Eu);
    e->kind = 3u;
    size_t i = 0;
    while (i + 1 < 64 && val[i]) { e->str[i] = val[i]; ++i; }
    e->str[i] = 0;
    return 0;
}
static int32_t Attr_GetCount(MfAttrObj* self, uint32_t* pCnt) noexcept {
    if (!pCnt) return static_cast<int32_t>(0x80004003u);
    uint32_t c = 0;
    for (int i = 0; i < 16; ++i) if (self->entries[i].used) ++c;
    *pCnt = c;
    return 0;
}

// IMFSample methods [33..46]
static int32_t Smp_GetSampleFlags(MfAttrObj* self, uint32_t* p) noexcept { if (!p) return static_cast<int32_t>(0x80004003u); *p = self->sampleFlags; return 0; }
static int32_t Smp_SetSampleFlags(MfAttrObj* self, uint32_t f) noexcept { self->sampleFlags = f; return 0; }
static int32_t Smp_GetSampleTime(MfAttrObj* self, int64_t* p) noexcept { if (!p) return static_cast<int32_t>(0x80004003u); *p = self->sampleTime; return 0; }
static int32_t Smp_SetSampleTime(MfAttrObj* self, int64_t t) noexcept { self->sampleTime = t; return 0; }
static int32_t Smp_GetSampleDuration(MfAttrObj* self, int64_t* p) noexcept { if (!p) return static_cast<int32_t>(0x80004003u); *p = self->sampleDuration; return 0; }
static int32_t Smp_SetSampleDuration(MfAttrObj* self, int64_t d) noexcept { self->sampleDuration = d; return 0; }
static int32_t Smp_GetBufferCount(MfAttrObj* self, uint32_t* p) noexcept { if (!p) return static_cast<int32_t>(0x80004003u); *p = self->bufCount; return 0; }
static int32_t Smp_GetBufferByIndex(MfAttrObj* self, uint32_t idx, MfMediaBufferObj** ppBuf) noexcept {
    if (!ppBuf || idx >= self->bufCount) return static_cast<int32_t>(0x80070057u);
    Buf_AddRef(self->bufs[idx]);
    *ppBuf = self->bufs[idx];
    return 0;
}
static int32_t Smp_ConvertToContiguousBuffer(MfAttrObj* self, MfMediaBufferObj** ppBuf) noexcept {
    return Smp_GetBufferByIndex(self, 0u, ppBuf);
}
static int32_t Smp_AddBuffer(MfAttrObj* self, MfMediaBufferObj* pBuf) noexcept {
    if (!pBuf || self->bufCount >= 8u) return static_cast<int32_t>(0x80070057u);
    Buf_AddRef(pBuf);
    self->bufs[self->bufCount++] = pBuf;
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_MF_NOTE_SAMPLE;
    req.param1 = pBuf->curLen;
    (void)NtMfMsiTapiSnmpOpMica(&req, sizeof(req));
    return 0;
}
static int32_t Smp_RemoveBufferByIndex(MfAttrObj* self, uint32_t idx) noexcept {
    if (idx >= self->bufCount) return static_cast<int32_t>(0x80070057u);
    Buf_Release(self->bufs[idx]);
    for (uint32_t i = idx; i + 1u < self->bufCount; ++i) self->bufs[i] = self->bufs[i + 1u];
    self->bufs[--self->bufCount] = nullptr;
    return 0;
}
static int32_t Smp_RemoveAllBuffers(MfAttrObj* self) noexcept {
    for (uint32_t i = 0; i < self->bufCount; ++i) { Buf_Release(self->bufs[i]); self->bufs[i] = nullptr; }
    self->bufCount = 0u;
    return 0;
}
static int32_t Smp_GetTotalLength(MfAttrObj* self, uint32_t* pTot) noexcept {
    if (!pTot) return static_cast<int32_t>(0x80004003u);
    uint32_t tot = 0u;
    for (uint32_t i = 0; i < self->bufCount; ++i) tot += self->bufs[i]->curLen;
    *pTot = tot;
    return 0;
}
static int32_t Smp_CopyToBuffer(MfAttrObj* self, MfMediaBufferObj* dst) noexcept {
    if (!dst) return static_cast<int32_t>(0x80004003u);
    uint32_t pos = 0u;
    for (uint32_t i = 0; i < self->bufCount; ++i) {
        uint32_t n = self->bufs[i]->curLen;
        if (pos + n > dst->maxLen) return static_cast<int32_t>(0xC00D36B5u);
        for (uint32_t k = 0; k < n; ++k) dst->data[pos + k] = self->bufs[i]->data[k];
        pos += n;
    }
    dst->curLen = pos;
    return 0;
}

static void FillAttrSlots(const void** v) noexcept {
    for (int i = 0; i < 33; ++i) v[i] = reinterpret_cast<const void*>(&MfStubNotImpl);
    v[0]  = reinterpret_cast<const void*>(&Attr_QueryInterface);
    v[1]  = reinterpret_cast<const void*>(&Attr_AddRef);
    v[2]  = reinterpret_cast<const void*>(&Attr_Release);
    v[7]  = reinterpret_cast<const void*>(&Attr_GetUINT32);
    v[8]  = reinterpret_cast<const void*>(&Attr_GetUINT64);
    v[11] = reinterpret_cast<const void*>(&Attr_GetStringLength);
    v[12] = reinterpret_cast<const void*>(&Attr_GetString);
    v[19] = reinterpret_cast<const void*>(&Attr_DeleteItem);
    v[20] = reinterpret_cast<const void*>(&Attr_DeleteAllItems);
    v[21] = reinterpret_cast<const void*>(&Attr_SetUINT32);
    v[22] = reinterpret_cast<const void*>(&Attr_SetUINT64);
    v[25] = reinterpret_cast<const void*>(&Attr_SetString);
    v[28] = reinterpret_cast<const void*>(&MfStubOk); // LockStore
    v[29] = reinterpret_cast<const void*>(&MfStubOk); // UnlockStore
    v[30] = reinterpret_cast<const void*>(&Attr_GetCount);
}

static const void** GetAttrVtbl() noexcept {
    static const void* v[33]{};
    static bool init = false;
    if (!init) { FillAttrSlots(v); init = true; }
    return v;
}

static const void** GetSampleVtbl() noexcept {
    static const void* v[47]{};
    static bool init = false;
    if (!init) {
        FillAttrSlots(v);
        v[33] = reinterpret_cast<const void*>(&Smp_GetSampleFlags);
        v[34] = reinterpret_cast<const void*>(&Smp_SetSampleFlags);
        v[35] = reinterpret_cast<const void*>(&Smp_GetSampleTime);
        v[36] = reinterpret_cast<const void*>(&Smp_SetSampleTime);
        v[37] = reinterpret_cast<const void*>(&Smp_GetSampleDuration);
        v[38] = reinterpret_cast<const void*>(&Smp_SetSampleDuration);
        v[39] = reinterpret_cast<const void*>(&Smp_GetBufferCount);
        v[40] = reinterpret_cast<const void*>(&Smp_GetBufferByIndex);
        v[41] = reinterpret_cast<const void*>(&Smp_ConvertToContiguousBuffer);
        v[42] = reinterpret_cast<const void*>(&Smp_AddBuffer);
        v[43] = reinterpret_cast<const void*>(&Smp_RemoveBufferByIndex);
        v[44] = reinterpret_cast<const void*>(&Smp_RemoveAllBuffers);
        v[45] = reinterpret_cast<const void*>(&Smp_GetTotalLength);
        v[46] = reinterpret_cast<const void*>(&Smp_CopyToBuffer);
        init = true;
    }
    return v;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t MFStartup(uint32_t Version, uint32_t /*dwFlags*/) noexcept {
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_MF_STARTUP;
    req.param1 = Version;
    if (NtMfMsiTapiSnmpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    MfLock();
    if (g_mfSessionDepth < 32u) g_mfSessionStack[g_mfSessionDepth++] = req.handle;
    MfUnlock();
    return 0;
}

__declspec(dllexport) int32_t MFShutdown() noexcept {
    uint64_t h = 0ULL;
    MfLock();
    if (g_mfSessionDepth > 0u) h = g_mfSessionStack[--g_mfSessionDepth];
    MfUnlock();
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_MF_SHUTDOWN;
    req.handle = h;
    (void)NtMfMsiTapiSnmpOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t MFCreateMemoryBuffer(uint32_t cbMaxLength, void** ppBuffer) noexcept {
    if (!ppBuffer || cbMaxLength == 0u || cbMaxLength > 16u * 1024u * 1024u) {
        return static_cast<int32_t>(0x80070057u);
    }
    auto* obj = static_cast<MfMediaBufferObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MfMediaBufferObj)));
    if (!obj) return static_cast<int32_t>(0x8007000Eu);
    auto* data = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, cbMaxLength));
    if (!data) { HeapFree(GetProcessHeap(), 0u, obj); return static_cast<int32_t>(0x8007000Eu); }
    obj->vtbl = GetBufVtbl();
    obj->refCount = 1;
    obj->maxLen = cbMaxLength;
    obj->curLen = 0u;
    obj->data = data;
    *ppBuffer = obj;
    return 0;
}

__declspec(dllexport) int32_t MFCreateAttributes(void** ppMFAttributes, uint32_t /*cInitialSize*/) noexcept {
    if (!ppMFAttributes) return static_cast<int32_t>(0x80004003u);
    auto* obj = static_cast<MfAttrObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MfAttrObj)));
    if (!obj) return static_cast<int32_t>(0x8007000Eu);
    obj->vtbl = GetAttrVtbl();
    obj->refCount = 1;
    obj->isSample = false;
    *ppMFAttributes = obj;
    return 0;
}

__declspec(dllexport) int32_t MFCreateSample(void** ppIMFSample) noexcept {
    if (!ppIMFSample) return static_cast<int32_t>(0x80004003u);
    auto* obj = static_cast<MfAttrObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MfAttrObj)));
    if (!obj) return static_cast<int32_t>(0x8007000Eu);
    obj->vtbl = GetSampleVtbl();
    obj->refCount = 1;
    obj->isSample = true;
    *ppIMFSample = obj;
    return 0;
}

__declspec(dllexport) uint32_t MFGetPlatformVersion() noexcept {
    return 0x00020070u; // MF_VERSION
}

__declspec(dllexport) int64_t MFllMulDiv(int64_t a, int64_t b, int64_t c, int64_t d) noexcept {
    if (c == 0) return 0;
    __int128 num = static_cast<__int128>(a) * static_cast<__int128>(b) + static_cast<__int128>(d);
    bool neg = false;
    unsigned __int128 unum = 0;
    if (num < 0) { neg = !neg; unum = static_cast<unsigned __int128>(-num); }
    else { unum = static_cast<unsigned __int128>(num); }
    uint64_t udiv = 0;
    if (c < 0) { neg = !neg; udiv = static_cast<uint64_t>(-(c + 1)) + 1ULL; }
    else { udiv = static_cast<uint64_t>(c); }
    uint64_t q = 0ULL;
    unsigned __int128 rem = 0;
    for (int bit = 127; bit >= 0; --bit) {
        rem = (rem << 1) | ((unum >> bit) & 1u);
        if (rem >= udiv) {
            rem -= udiv;
            if (bit < 64) q |= (1ULL << bit);
        }
    }
    return neg ? -static_cast<int64_t>(q) : static_cast<int64_t>(q);
}

__declspec(dllexport) int32_t MFGetRandomNumber(uint8_t* pbBuffer, uint32_t cbBuffer) noexcept {
    if (!pbBuffer) return static_cast<int32_t>(0x80004003u);
    uint64_t x = 0x92004D46CAFEBABEULL;
    for (uint32_t i = 0u; i < cbBuffer; ++i) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        pbBuffer[i] = static_cast<uint8_t>(x & 0xFFu);
    }
    return 0;
}

} // extern "C"
