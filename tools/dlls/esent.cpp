// ============================================================================
// MicaNT: Sovereign System32 Known DLL #103 — esent.dll
// (Extensible Storage Engine / Jet Blue Database, tools/dlls/esent.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtEseTdhDxvaWicOpMica).
// Exact Win64 ABI parity with <esent.h> (JET_INSTANCE/SESID/TABLEID=8B,
// JET_DBID=4B, JET_COLUMNDEF=28B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtEseTdhDxvaWicOpMica(
    micant::abi::MicaEseTdhDxvaWicOpReq* req,
    uint32_t reqLen
) noexcept;

struct JET_COLUMNDEF_ABI {
    uint32_t cbStruct;
    uint32_t columnid;
    uint32_t coltyp;
    uint16_t wCountry;
    uint16_t langid;
    uint16_t cp;
    uint16_t wCollate;
    uint32_t cbMax;
    uint32_t grbit;
};
static_assert(sizeof(JET_COLUMNDEF_ABI) == 28u, "JET_COLUMNDEF must be 28 bytes");

namespace {

void wideToAscii(const uint16_t* w, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (w) {
        while (i + 1u < cap && w[i] != 0u) { dst[i] = (w[i] < 128u) ? static_cast<char>(w[i]) : '?'; ++i; }
    }
    dst[i] = '\0';
}

void asciiCopy(const char* s, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (s) { while (i + 1u < cap && s[i] != '\0') { dst[i] = s[i]; ++i; } }
    dst[i] = '\0';
}

// Instance handle is stored directly as 0xD6xxxxxx; session & table carry the same instance handle
bool isEseHandle(uint64_t h) noexcept {
    return (h & 0xFF000000ULL) == micant::abi::MICA_ESENT_HANDLE_TAG;
}

} // namespace

__declspec(dllexport) int32_t JetCreateInstanceW(uint64_t* pinstance, const uint16_t* szInstanceName) noexcept {
    if (!pinstance) return -1003; // JET_errInvalidParameter
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_ESE_CREATE_INST;
    wideToAscii(szInstanceName, req.text, sizeof(req.text));
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return -1011;
    *pinstance = req.handle;
    return 0; // JET_errSuccess
}

__declspec(dllexport) int32_t JetCreateInstanceA(uint64_t* pinstance, const char* szInstanceName) noexcept {
    if (!pinstance) return -1003;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_ESE_CREATE_INST;
    asciiCopy(szInstanceName, req.text, sizeof(req.text));
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return -1011;
    *pinstance = req.handle;
    return 0;
}

__declspec(dllexport) int32_t JetInit(uint64_t* pinstance) noexcept {
    if (!pinstance) return -1003;
    if (*pinstance == 0ULL) return JetCreateInstanceA(pinstance, "DefaultEse");
    return isEseHandle(*pinstance) ? 0 : -1003;
}

__declspec(dllexport) int32_t JetBeginSessionW(uint64_t instance, uint64_t* psesid, const uint16_t* /*user*/, const uint16_t* /*pass*/) noexcept {
    if (!psesid || !isEseHandle(instance)) return -1003;
    *psesid = instance;
    return 0;
}

__declspec(dllexport) int32_t JetBeginSessionA(uint64_t instance, uint64_t* psesid, const char* /*user*/, const char* /*pass*/) noexcept {
    if (!psesid || !isEseHandle(instance)) return -1003;
    *psesid = instance;
    return 0;
}

__declspec(dllexport) int32_t JetCreateDatabaseW(uint64_t sesid, const uint16_t* /*fn*/, const uint16_t* /*conn*/, uint32_t* pdbid, uint32_t /*grbit*/) noexcept {
    if (!pdbid || !isEseHandle(sesid)) return -1003;
    *pdbid = 1u;
    return 0;
}

__declspec(dllexport) int32_t JetCreateDatabaseA(uint64_t sesid, const char* /*fn*/, const char* /*conn*/, uint32_t* pdbid, uint32_t /*grbit*/) noexcept {
    if (!pdbid || !isEseHandle(sesid)) return -1003;
    *pdbid = 1u;
    return 0;
}

__declspec(dllexport) int32_t JetCreateTableW(uint64_t sesid, uint32_t /*dbid*/, const uint16_t* /*tbl*/, uint32_t /*pages*/, uint32_t /*dens*/, uint64_t* ptableid) noexcept {
    if (!ptableid || !isEseHandle(sesid)) return -1003;
    *ptableid = sesid;
    return 0;
}

__declspec(dllexport) int32_t JetCreateTableA(uint64_t sesid, uint32_t /*dbid*/, const char* /*tbl*/, uint32_t /*pages*/, uint32_t /*dens*/, uint64_t* ptableid) noexcept {
    if (!ptableid || !isEseHandle(sesid)) return -1003;
    *ptableid = sesid;
    return 0;
}

__declspec(dllexport) int32_t JetAddColumnW(uint64_t sesid, uint64_t tableid, const uint16_t* /*col*/, const JET_COLUMNDEF_ABI* /*def*/, const void* /*pvDef*/, uint32_t /*cbDef*/, uint32_t* pcolid) noexcept {
    if (!pcolid || !isEseHandle(sesid) || !isEseHandle(tableid)) return -1003;
    *pcolid = 1u;
    return 0;
}

__declspec(dllexport) int32_t JetAddColumnA(uint64_t sesid, uint64_t tableid, const char* /*col*/, const JET_COLUMNDEF_ABI* /*def*/, const void* /*pvDef*/, uint32_t /*cbDef*/, uint32_t* pcolid) noexcept {
    if (!pcolid || !isEseHandle(sesid) || !isEseHandle(tableid)) return -1003;
    *pcolid = 1u;
    return 0;
}

__declspec(dllexport) int32_t JetPrepareUpdate(uint64_t sesid, uint64_t tableid, uint32_t /*prep*/) noexcept {
    return (isEseHandle(sesid) && isEseHandle(tableid)) ? 0 : -1003;
}

__declspec(dllexport) int32_t JetSetColumn(uint64_t sesid, uint64_t tableid, uint32_t colid, const void* pvData, uint32_t cbData, uint32_t /*grbit*/, void* /*psetinfo*/) noexcept {
    if (!isEseHandle(sesid) || !isEseHandle(tableid) || (!pvData && cbData > 0u) || cbData > 96u) return -1003;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_ESE_PUT_ROW;
    req.handle = tableid;
    req.param1 = colid;
    req.param2 = cbData;
    const auto* src = static_cast<const uint8_t*>(pvData);
    for (uint32_t i = 0; i < cbData; ++i) req.payload[i] = src[i];
    return (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) == 0ULL) ? 0 : -1003;
}

__declspec(dllexport) int32_t JetUpdate(uint64_t sesid, uint64_t tableid, void* pvBookmark, uint32_t cbBookmark, uint32_t* pcbActual) noexcept {
    if (!isEseHandle(sesid) || !isEseHandle(tableid)) return -1003;
    if (pvBookmark && cbBookmark >= 4u) {
        auto* b = static_cast<uint32_t*>(pvBookmark);
        *b = static_cast<uint32_t>(tableid & 0x00FFFFFFULL);
    }
    if (pcbActual) *pcbActual = 4u;
    return 0;
}

__declspec(dllexport) int32_t JetMove(uint64_t sesid, uint64_t tableid, int32_t /*cRow*/, uint32_t /*grbit*/) noexcept {
    return (isEseHandle(sesid) && isEseHandle(tableid)) ? 0 : -1003;
}

__declspec(dllexport) int32_t JetRetrieveColumn(uint64_t sesid, uint64_t tableid, uint32_t /*colid*/, void* pvData, uint32_t cbData, uint32_t* pcbActual, uint32_t /*grbit*/, void* /*pretinfo*/) noexcept {
    if (!isEseHandle(sesid) || !isEseHandle(tableid)) return -1003;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_ESE_GET_ROW;
    req.handle = tableid;
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL) return -1003;
    uint32_t avail = req.outVal1;
    if (pcbActual) *pcbActual = avail;
    if (pvData && cbData > 0u) {
        uint32_t n = (avail < cbData) ? avail : cbData;
        auto* dst = static_cast<uint8_t*>(pvData);
        for (uint32_t i = 0; i < n; ++i) dst[i] = req.payload[i];
    }
    return 0;
}

__declspec(dllexport) int32_t JetCloseTable(uint64_t sesid, uint64_t tableid) noexcept {
    return (isEseHandle(sesid) && isEseHandle(tableid)) ? 0 : -1003;
}

__declspec(dllexport) int32_t JetCloseDatabase(uint64_t sesid, uint32_t /*dbid*/, uint32_t /*grbit*/) noexcept {
    return isEseHandle(sesid) ? 0 : -1003;
}

__declspec(dllexport) int32_t JetEndSession(uint64_t sesid, uint32_t /*grbit*/) noexcept {
    return isEseHandle(sesid) ? 0 : -1003;
}

__declspec(dllexport) int32_t JetTerm(uint64_t instance) noexcept {
    if (!isEseHandle(instance)) return -1003;
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_ESE_TERM_INST;
    req.handle = instance;
    return (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) == 0ULL) ? 0 : -1003;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
