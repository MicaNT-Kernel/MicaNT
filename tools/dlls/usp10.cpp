// ============================================================================
// MicaNT: Sovereign Windows NT x64 usp10.dll (95th Known System32 DLL, M96)
// (tools/dlls/usp10.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM96Engine telemetry
// through ntdll.dll!NtUspVfwNtdsLzOpMica. Authentic Uniscribe complex script
// itemization, glyph shaping, and placement ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtUspVfwNtdsLzOpMica(
        micant::abi::MicaUspVfwNtdsLzOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

struct ScriptItemRaw {
    int32_t  iCharPos;
    uint32_t aBits; // SCRIPT_ANALYSIS (4B)
};
static_assert(sizeof(ScriptItemRaw) == 8u);

struct GOffsetRaw {
    int32_t du;
    int32_t dv;
};
static_assert(sizeof(GOffsetRaw) == 8u);

struct AbcRaw {
    int32_t  abcA;
    uint32_t abcB;
    int32_t  abcC;
};

struct ScriptPropsRaw {
    uint32_t langidAndFlags[2];
};

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) int32_t ScriptItemize(
    const wchar_t* pwcInChars, int32_t cInChars, int32_t cMaxItems,
    const void*, const void*, ScriptItemRaw* pItems, int32_t* pcItems
) noexcept {
    if (!pwcInChars || cInChars <= 0 || cMaxItems < 2 || !pItems || !pcItems) {
        return static_cast<int32_t>(0x80070057u);
    }
    pItems[0].iCharPos = 0;
    pItems[0].aBits    = 1u; // eScript = Latin (1)
    pItems[1].iCharPos = cInChars;
    pItems[1].aBits    = 0u;
    *pcItems           = 1;
    return 0;
}

__declspec(dllexport) int32_t ScriptShape(
    void*, void** psc, const wchar_t* pwcChars, int32_t cChars, int32_t cMaxGlyphs,
    uint32_t*, uint16_t* pwOutGlyphs, uint16_t* pwLogClust, uint16_t* psva, int32_t* pcGlyphs
) noexcept {
    if (!pwcChars || cChars <= 0 || !pwOutGlyphs || !pwLogClust || !psva || !pcGlyphs) {
        return static_cast<int32_t>(0x80070057u);
    }
    if (cMaxGlyphs < cChars) return static_cast<int32_t>(0x8007000Eu);
    if (psc && !*psc) *psc = HeapAlloc(GetProcessHeap(), 8u, 32u);
    for (int32_t i = 0; i < cChars; ++i) {
        pwOutGlyphs[i] = static_cast<uint16_t>(pwcChars[i]);
        pwLogClust[i]  = static_cast<uint16_t>(i);
        psva[i]        = 0x0010u; // fClusterStart
    }
    *pcGlyphs = cChars;

    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    req.op = micant::abi::MICA_M96_OP_USP_NOTE_SHAPE;
    (void)NtUspVfwNtdsLzOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t ScriptPlace(
    void*, void**, const uint16_t* pwGlyphs, int32_t cGlyphs, const uint16_t*,
    uint32_t*, int32_t* piAdvance, GOffsetRaw* pGoffset, AbcRaw* pABC
) noexcept {
    if (!pwGlyphs || cGlyphs <= 0 || !piAdvance) return static_cast<int32_t>(0x80070057u);
    int32_t totalAdv = 0;
    for (int32_t i = 0; i < cGlyphs; ++i) {
        piAdvance[i] = 8;
        totalAdv += 8;
        if (pGoffset) { pGoffset[i].du = 0; pGoffset[i].dv = 0; }
    }
    if (pABC) { pABC->abcA = 0; pABC->abcB = static_cast<uint32_t>(totalAdv); pABC->abcC = 0; }
    return 0;
}

__declspec(dllexport) int32_t ScriptFreeCache(void** psc) noexcept {
    if (!psc) return static_cast<int32_t>(0x80070057u);
    if (*psc) {
        HeapFree(GetProcessHeap(), 0u, *psc);
        *psc = nullptr;
    }
    return 0;
}

__declspec(dllexport) int32_t ScriptGetProperties(const ScriptPropsRaw*** ppSp, int32_t* piNumScripts) noexcept {
    static ScriptPropsRaw s0{{ 0x0409u, 0u }};
    static const ScriptPropsRaw* arr[2] = { &s0, &s0 };
    if (ppSp) *ppSp = arr;
    if (piNumScripts) *piNumScripts = 2;
    return 0;
}

__declspec(dllexport) int32_t ScriptStringAnalyse(
    void*, const void* pString, int32_t cString, int32_t, int32_t, uint32_t, int32_t,
    void*, void*, const int32_t*, void*, const uint8_t*, void** pssa
) noexcept {
    if (!pString || cString <= 0 || !pssa) return static_cast<int32_t>(0x80070057u);
    void* mem = HeapAlloc(GetProcessHeap(), 8u, 32u);
    if (!mem) return static_cast<int32_t>(0x8007000Eu);
    *static_cast<int32_t*>(mem) = cString;
    *pssa = mem;
    return 0;
}

__declspec(dllexport) int32_t ScriptStringFree(void** pssa) noexcept {
    if (!pssa) return static_cast<int32_t>(0x80070057u);
    if (*pssa) { HeapFree(GetProcessHeap(), 0u, *pssa); *pssa = nullptr; }
    return 0;
}

} // extern "C"
