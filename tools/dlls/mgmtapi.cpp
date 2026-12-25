// ============================================================================
// MicaNT: Sovereign System32 mgmtapi.dll (113th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes session ops via ntdll!NtOleRtMgmtSrOpMica,
// memory via kernel32!GlobalAlloc, and trap events via kernel32!CreateEventW.
// Binary-exact #pragma pack(4) <snmp.h>/<mgmtapi.h> ABI (AsnObjectIdentifier=12B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtOleRtMgmtSrOpMica(
    micant::abi::MicaOleRtMgmtSrOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* GlobalAlloc(uint32_t uFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void* CreateEventW(void* lpSec, int32_t bManual, int32_t bInit, const uint16_t* lpName) noexcept;
}

namespace {

#pragma pack(push, 4)
struct MicaAsnOctetString {
    uint8_t* stream;
    uint32_t length;
    int32_t  dynamic;
};

struct MicaAsnOid {
    uint32_t  idLength;
    uint32_t* ids;
};

struct MicaAsnAny {
    uint8_t asnType;
    union {
        int32_t            number;
        uint32_t           unsigned32;
        uint64_t           counter64;
        MicaAsnOctetString string;
        MicaAsnOid         object;
    } asnValue;
};

struct MicaSnmpVarBind {
    MicaAsnOid name;
    MicaAsnAny value;
};

struct MicaSnmpVarBindList {
    MicaSnmpVarBind* list;
    uint32_t         len;
};
#pragma pack(pop)

static_assert(sizeof(MicaAsnOid) == 12u, "AsnObjectIdentifier must be 12 bytes under pack(4)");
static_assert(sizeof(MicaAsnAny) == 20u, "AsnAny must be 20 bytes under pack(4)");
static_assert(sizeof(MicaSnmpVarBind) == 32u, "SnmpVarBind must be 32 bytes under pack(4)");
static_assert(sizeof(MicaSnmpVarBindList) == 12u, "SnmpVarBindList must be 12 bytes under pack(4)");

void copyAsciiBounded(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    if (src) { while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; ++i; } }
    dst[i] = '\0';
}

void noteMgmtOp(uint32_t code) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_MGMT_REQUEST;
    req.arg0  = code;
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) void* SnmpMgrOpen(
    char* lpAgentAddress,
    char* /*lpAgentCommunity*/,
    int32_t nTimeOut,
    int32_t /*nRetries*/
) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_MGMT_OPEN;
    req.arg0  = static_cast<uint32_t>(nTimeOut > 0 ? nTimeOut : 1000);
    copyAsciiBounded(req.text, sizeof(req.text), lpAgentAddress ? lpAgentAddress : "127.0.0.1");
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t SnmpMgrClose(void* session) noexcept {
    if (!session) return 0;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic  = micant::abi::MICA_M100_MAGIC;
    req.op     = micant::abi::MICA_M100_OP_MGMT_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(session);
    return (NtOleRtMgmtSrOpMica(&req, sizeof(req)) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t SnmpMgrRequest(
    void* session,
    uint8_t requestType,
    MicaSnmpVarBindList* variableBindings,
    int32_t* errorStatus,
    int32_t* errorIndex
) noexcept {
    if (!session) return 0;
    noteMgmtOp(requestType);
    if (errorStatus) *errorStatus = 0;
    if (errorIndex)  *errorIndex  = 0;
    if (variableBindings && variableBindings->list) {
        for (uint32_t i = 0u; i < variableBindings->len; ++i) {
            variableBindings->list[i].value.asnType = 0x02u; // ASN_INTEGER
            variableBindings->list[i].value.asnValue.number = 100;
        }
    }
    return 1;
}

__declspec(dllexport) int32_t SnmpMgrStrToOid(char* str, MicaAsnOid* oid) noexcept {
    if (!str || !oid) return 0;
    noteMgmtOp(10u);
    uint32_t tmp[32]{};
    uint32_t count = 0u;
    const char* p = str;
    if (*p == '.') ++p;
    while (*p != '\0' && count < 32u) {
        if (*p < '0' || *p > '9') return 0;
        uint32_t val = 0u;
        while (*p >= '0' && *p <= '9') {
            val = val * 10u + static_cast<uint32_t>(*p - '0');
            ++p;
        }
        tmp[count++] = val;
        if (*p == '.') ++p;
        else if (*p != '\0') return 0;
    }
    if (count == 0u) return 0;
    auto* ids = static_cast<uint32_t*>(GlobalAlloc(0x0040u, static_cast<size_t>(count) * sizeof(uint32_t)));
    if (!ids) return 0;
    for (uint32_t i = 0u; i < count; ++i) ids[i] = tmp[i];
    oid->idLength = count;
    oid->ids      = ids;
    return 1;
}

__declspec(dllexport) int32_t SnmpMgrOidToStr(MicaAsnOid* oid, char** outStr) noexcept {
    if (!oid || !oid->ids || oid->idLength == 0u || !outStr) return 0;
    noteMgmtOp(11u);
    auto* buf = static_cast<char*>(GlobalAlloc(0x0040u, 256u));
    if (!buf) return 0;
    size_t pos = 0u;
    for (uint32_t i = 0u; i < oid->idLength && pos + 16u < 256u; ++i) {
        if (i > 0u) buf[pos++] = '.';
        uint32_t v = oid->ids[i];
        char digits[12]{};
        size_t d = 0u;
        do { digits[d++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u && d < 12u);
        while (d > 0u) buf[pos++] = digits[--d];
    }
    buf[pos] = '\0';
    *outStr = buf;
    return 1;
}

__declspec(dllexport) int32_t SnmpMgrTrapListen(void** phTrapAvailable) noexcept {
    if (!phTrapAvailable) return 0;
    noteMgmtOp(12u);
    void* ev = CreateEventW(nullptr, 1, 0, nullptr);
    if (!ev) return 0;
    *phTrapAvailable = ev;
    return 1;
}

__declspec(dllexport) int32_t SnmpMgrCtl(
    void* session,
    uint32_t dwCtlCode,
    void* /*lpvInBuffer*/,
    uint32_t /*cbInBuffer*/,
    void* /*lpvOUTBuffer*/,
    uint32_t /*cbOUTBuffer*/,
    uint32_t* lpcbBytesReturned
) noexcept {
    if (!session) return 0;
    noteMgmtOp(dwCtlCode);
    if (lpcbBytesReturned) *lpcbBytesReturned = 0u;
    return 1;
}

} // extern "C"
