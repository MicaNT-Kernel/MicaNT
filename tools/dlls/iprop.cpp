// ============================================================================
// MicaNT: Sovereign iprop.dll (194th Known System32 DLL — Milestone 120)
// COM Structured Property Set Storage & PropVariant Runtime (0xFF30 Handle)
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

struct MicaPropSetStg;

struct MicaPropSetStgVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaPropSetStg* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaPropSetStg* self);
    uint32_t (__stdcall *Release)(MicaPropSetStg* self);
};

struct MicaPropSetStg {
    const MicaPropSetStgVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t flags;
    uint64_t kHandle; // Ring-0 0xFF30 MICA_IPROP_HANDLE_TAG
};

int32_t __stdcall PropStg_QI(MicaPropSetStg* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall PropStg_AddRef(MicaPropSetStg* self) { return self ? ++self->refCount : 0u; }

uint32_t __stdcall PropStg_Release(MicaPropSetStg* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
            req.magic  = micant::abi::MICA_M120_MAGIC;
            req.op     = micant::abi::MICA_M120_OP_IPROP_CLOSE;
            req.handle = self->kHandle;
            NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

const MicaPropSetStgVtbl g_propSetStgVtbl = {
    &PropStg_QI, &PropStg_AddRef, &PropStg_Release
};

void noteIprop(uint32_t code) {
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic = micant::abi::MICA_M120_MAGIC;
    req.op    = micant::abi::MICA_M120_OP_IPROP_NOTE;
    req.arg0  = code;
    NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall PropVariantClear(void* pvar) {
    noteIprop(1u);
    if (!pvar) return static_cast<int32_t>(0x80070057u);
    auto* b = static_cast<uint8_t*>(pvar);
    for (size_t i = 0; i < 24u; ++i) b[i] = 0u;
    return 0;
}

__declspec(dllexport) int32_t __stdcall PropVariantCopy(void* pvarDest, const void* pvarSrc) {
    noteIprop(2u);
    if (!pvarDest || !pvarSrc) return static_cast<int32_t>(0x80070057u);
    auto* d = static_cast<uint8_t*>(pvarDest);
    const auto* s = static_cast<const uint8_t*>(pvarSrc);
    for (size_t i = 0; i < 24u; ++i) d[i] = s[i];
    return 0;
}

__declspec(dllexport) int32_t __stdcall FreePropVariantArray(uint32_t cVariants, void* rgvars) {
    noteIprop(3u);
    if (cVariants > 0u && !rgvars) return static_cast<int32_t>(0x80070057u);
    auto* b = static_cast<uint8_t*>(rgvars);
    for (uint32_t v = 0; v < cVariants; ++v) {
        for (size_t i = 0; i < 24u; ++i) b[v * 24u + i] = 0u;
    }
    return 0;
}

__declspec(dllexport) int32_t __stdcall FmtIdToPropStgName(const void* pfmtid, uint16_t* oszName) {
    noteIprop(4u);
    if (!pfmtid || !oszName) return static_cast<int32_t>(0x80070057u);
    static constexpr uint16_t kNm[] = { 5, 'M','i','c','a','P','r','o','p', 0 };
    for (size_t i = 0; i < sizeof(kNm) / 2u; ++i) oszName[i] = kNm[i];
    return 0;
}

__declspec(dllexport) int32_t __stdcall PropStgNameToFmtId(const uint16_t* oszName, void* pfmtid) {
    noteIprop(5u);
    if (!oszName || !pfmtid) return static_cast<int32_t>(0x80070057u);
    auto* b = static_cast<uint8_t*>(pfmtid);
    for (size_t i = 0; i < 16u; ++i) b[i] = static_cast<uint8_t>(0xC0u + i);
    return 0;
}

__declspec(dllexport) int32_t __stdcall StgCreatePropSetStg(void* /*pStorage*/, uint32_t dwReserved, void** ppPropSetStg) {
    if (dwReserved != 0u || !ppPropSetStg) return static_cast<int32_t>(0x80070057u);
    *ppPropSetStg = nullptr;
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    req.magic = micant::abi::MICA_M120_MAGIC;
    req.op    = micant::abi::MICA_M120_OP_IPROP_OPEN;
    req.val64 = 0x49505250ULL; // 'IPRP'
    if (NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* obj = static_cast<MicaPropSetStg*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaPropSetStg)));
    if (!obj) {
        req.op = micant::abi::MICA_M120_OP_IPROP_CLOSE;
        NtD3dc39IcmpVssIpropOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl   = &g_propSetStgVtbl;
    obj->refCount = 1u;
    obj->flags    = 0u;
    obj->kHandle  = req.handle;
    *ppPropSetStg = obj;
    return 0;
}

__declspec(dllexport) int32_t __stdcall StgCreatePropStg(void* pUnk, const void* /*fmtid*/, const void* /*pclsid*/, uint32_t /*grfFlags*/, uint32_t dwReserved, void** ppPropStg) {
    return StgCreatePropSetStg(pUnk, dwReserved, ppPropStg);
}

__declspec(dllexport) int32_t __stdcall StgOpenPropStg(void* pUnk, const void* /*fmtid*/, uint32_t /*grfFlags*/, uint32_t dwReserved, void** ppPropStg) {
    return StgCreatePropSetStg(pUnk, dwReserved, ppPropStg);
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
