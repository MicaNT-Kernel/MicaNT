// ============================================================================
// MicaNT: Sovereign Windows NT x64 snmpapi.dll (82nd Known System32 DLL, M92)
// (tools/dlls/snmpapi.cpp)
//
// Zero direct syscalls; exact #pragma pack(4) <snmp.h> Win64 ABI verified via
// probe_m92_abi.py (12 B AsnObjectIdentifier, 16 B AsnOctetString, 20 B AsnAny,
// 32 B SnmpVarBind), backed by kernel32 Heap/TickCount64 & Ring-0 M92 telemetry.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtMfMsiTapiSnmpOpMica(
        micant::abi::MicaMfMsiTapiSnmpOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*    GetProcessHeap() noexcept;
    __declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) void*    HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
    __declspec(dllimport) uint64_t GetTickCount64() noexcept;
}

#pragma pack(push, 4)
struct MicaAsnOid {
    uint32_t  idLength;
    uint32_t* ids;
};
static_assert(sizeof(MicaAsnOid) == 12u, "AsnObjectIdentifier must be 12 bytes");
static_assert(offsetof(MicaAsnOid, ids) == 4u, "ids must be at offset 4");

struct MicaAsnOctets {
    uint8_t* stream;
    uint32_t length;
    int32_t  dynamic;
};
static_assert(sizeof(MicaAsnOctets) == 16u, "AsnOctetString must be 16 bytes");

struct MicaAsnAny {
    uint8_t asnType;
    uint8_t pad[3];
    union {
        int32_t       number;
        uint32_t      unsigned32;
        uint64_t      counter64;
        MicaAsnOctets string;
        MicaAsnOid    object;
    } asnValue;
};
static_assert(sizeof(MicaAsnAny) == 20u, "AsnAny must be 20 bytes");
static_assert(offsetof(MicaAsnAny, asnValue) == 4u, "asnValue must be at offset 4");

struct MicaSnmpVarBind {
    MicaAsnOid name;
    MicaAsnAny value;
};
static_assert(sizeof(MicaSnmpVarBind) == 32u, "SnmpVarBind must be 32 bytes");
#pragma pack(pop)

namespace {

static char g_oidStrBuf[256]{};

static void NoteSnmpKernelOp() noexcept {
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_SNMP_NOTE_OP;
    (void)NtMfMsiTapiSnmpOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) void* SnmpUtilMemAlloc(uint32_t nBytes) noexcept {
    return HeapAlloc(GetProcessHeap(), 8u, nBytes ? nBytes : 1u);
}

__declspec(dllexport) void SnmpUtilMemFree(void* pMem) noexcept {
    if (pMem) HeapFree(GetProcessHeap(), 0u, pMem);
}

__declspec(dllexport) void* SnmpUtilMemReAlloc(void* pMem, uint32_t nBytes) noexcept {
    if (!pMem) return SnmpUtilMemAlloc(nBytes);
    return HeapReAlloc(GetProcessHeap(), 8u, pMem, nBytes ? nBytes : 1u);
}

__declspec(dllexport) int32_t SnmpUtilOidCpy(MicaAsnOid* pOidDst, const MicaAsnOid* pOidSrc) noexcept {
    if (!pOidDst || !pOidSrc) return 0;
    pOidDst->idLength = 0u;
    pOidDst->ids = nullptr;
    if (pOidSrc->idLength == 0u) return 1;
    if (!pOidSrc->ids || pOidSrc->idLength > 128u) return 0;
    auto* buf = static_cast<uint32_t*>(SnmpUtilMemAlloc(pOidSrc->idLength * sizeof(uint32_t)));
    if (!buf) return 0;
    for (uint32_t i = 0u; i < pOidSrc->idLength; ++i) buf[i] = pOidSrc->ids[i];
    pOidDst->idLength = pOidSrc->idLength;
    pOidDst->ids = buf;
    NoteSnmpKernelOp();
    return 1;
}

__declspec(dllexport) int32_t SnmpUtilOidNCmp(
    const MicaAsnOid* pOid1, const MicaAsnOid* pOid2, uint32_t nSubIds
) noexcept {
    if (!pOid1 || !pOid2) return 0;
    uint32_t l1 = (pOid1->idLength < nSubIds) ? pOid1->idLength : nSubIds;
    uint32_t l2 = (pOid2->idLength < nSubIds) ? pOid2->idLength : nSubIds;
    uint32_t minL = (l1 < l2) ? l1 : l2;
    for (uint32_t i = 0u; i < minL; ++i) {
        if (pOid1->ids[i] < pOid2->ids[i]) return -1;
        if (pOid1->ids[i] > pOid2->ids[i]) return 1;
    }
    if (l1 < l2) return -1;
    if (l1 > l2) return 1;
    return 0;
}

__declspec(dllexport) int32_t SnmpUtilOidCmp(const MicaAsnOid* pOid1, const MicaAsnOid* pOid2) noexcept {
    if (!pOid1 || !pOid2) return 0;
    uint32_t maxL = (pOid1->idLength > pOid2->idLength) ? pOid1->idLength : pOid2->idLength;
    return SnmpUtilOidNCmp(pOid1, pOid2, maxL);
}

__declspec(dllexport) int32_t SnmpUtilOidAppend(MicaAsnOid* pOidDst, const MicaAsnOid* pOidSrc) noexcept {
    if (!pOidDst || !pOidSrc) return 0;
    if (pOidSrc->idLength == 0u) return 1;
    if (!pOidSrc->ids) return 0;
    uint32_t newLen = pOidDst->idLength + pOidSrc->idLength;
    if (newLen > 128u) return 0;
    auto* nb = static_cast<uint32_t*>(SnmpUtilMemReAlloc(pOidDst->ids, newLen * sizeof(uint32_t)));
    if (!nb) return 0;
    for (uint32_t i = 0u; i < pOidSrc->idLength; ++i) nb[pOidDst->idLength + i] = pOidSrc->ids[i];
    pOidDst->ids = nb;
    pOidDst->idLength = newLen;
    NoteSnmpKernelOp();
    return 1;
}

__declspec(dllexport) void SnmpUtilOidFree(MicaAsnOid* pOid) noexcept {
    if (!pOid) return;
    if (pOid->ids) SnmpUtilMemFree(pOid->ids);
    pOid->ids = nullptr;
    pOid->idLength = 0u;
}

__declspec(dllexport) char* SnmpUtilOidToA(const MicaAsnOid* pOid) noexcept {
    size_t pos = 0;
    g_oidStrBuf[0] = '\0';
    if (!pOid || !pOid->ids) return g_oidStrBuf;
    for (uint32_t i = 0u; i < pOid->idLength && pos + 14u < sizeof(g_oidStrBuf); ++i) {
        if (i > 0u) g_oidStrBuf[pos++] = '.';
        uint32_t v = pOid->ids[i];
        char tmp[12]{};
        size_t n = 0;
        do { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u);
        while (n > 0) g_oidStrBuf[pos++] = tmp[--n];
    }
    g_oidStrBuf[pos] = '\0';
    NoteSnmpKernelOp();
    return g_oidStrBuf;
}

__declspec(dllexport) int32_t SnmpUtilOctetsCmp(const MicaAsnOctets* o1, const MicaAsnOctets* o2) noexcept {
    if (!o1 || !o2) return 0;
    uint32_t minL = (o1->length < o2->length) ? o1->length : o2->length;
    for (uint32_t i = 0u; i < minL; ++i) {
        if (o1->stream[i] < o2->stream[i]) return -1;
        if (o1->stream[i] > o2->stream[i]) return 1;
    }
    if (o1->length < o2->length) return -1;
    if (o1->length > o2->length) return 1;
    return 0;
}

__declspec(dllexport) int32_t SnmpUtilOctetsCpy(MicaAsnOctets* dst, const MicaAsnOctets* src) noexcept {
    if (!dst || !src) return 0;
    dst->stream = nullptr; dst->length = 0u; dst->dynamic = 0;
    if (src->length == 0u) return 1;
    if (!src->stream || src->length > 65536u) return 0;
    auto* buf = static_cast<uint8_t*>(SnmpUtilMemAlloc(src->length));
    if (!buf) return 0;
    for (uint32_t i = 0u; i < src->length; ++i) buf[i] = src->stream[i];
    dst->stream = buf; dst->length = src->length; dst->dynamic = 1;
    return 1;
}

__declspec(dllexport) void SnmpUtilOctetsFree(MicaAsnOctets* o) noexcept {
    if (!o) return;
    if (o->dynamic && o->stream) SnmpUtilMemFree(o->stream);
    o->stream = nullptr; o->length = 0u; o->dynamic = 0;
}

__declspec(dllexport) void SnmpUtilVarBindFree(MicaSnmpVarBind* pVb) noexcept {
    if (!pVb) return;
    SnmpUtilOidFree(&pVb->name);
    if (pVb->value.asnType == 0x04u) SnmpUtilOctetsFree(&pVb->value.asnValue.string);
    else if (pVb->value.asnType == 0x06u) SnmpUtilOidFree(&pVb->value.asnValue.object);
}

__declspec(dllexport) uint32_t SnmpSvcGetUptime() noexcept {
    NoteSnmpKernelOp();
    uint64_t ticks = GetTickCount64() / 10ULL; // centiseconds (RFC 1155 TimeTicks)
    return (ticks == 0ULL) ? 1u : static_cast<uint32_t>(ticks & 0xFFFFFFFFULL);
}

} // extern "C"
