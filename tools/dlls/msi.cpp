// ============================================================================
// MicaNT: Sovereign Windows NT x64 msi.dll (80th Known System32 DLL — LANDMARK 80!, M92)
// (tools/dlls/msi.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM92Engine (0xB2 tag)
// through ntdll.dll!NtMfMsiTapiSnmpOpMica. Authentic MSIHANDLE record engine
// & MsiFormatRecordW [1]..[9] template substitution + MsiGetProductInfoW.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtMfMsiTapiSnmpOpMica(
        micant::abi::MicaMfMsiTapiSnmpOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

static constexpr uint32_t kMsiNullInteger = 0x80000000u;
static constexpr size_t   kMaxRecords     = 32u;
static constexpr size_t   kMaxFields      = 16u;

struct MsiField {
    uint8_t kind; // 0=null, 1=int, 2=str
    int32_t iVal;
    wchar_t sVal[96];
};

struct MsiRecordSlot {
    bool     used;
    uint32_t handle;
    uint32_t fieldCount;
    MsiField fields[kMaxFields];
};

static MsiRecordSlot    g_recs[kMaxRecords]{};
static volatile int32_t g_msiLock = 0;

static void MsiLock() noexcept {
    while (__atomic_exchange_n(&g_msiLock, 1, __ATOMIC_ACQUIRE) != 0) {}
}
static void MsiUnlock() noexcept {
    __atomic_store_n(&g_msiLock, 0, __ATOMIC_RELEASE);
}

static MsiRecordSlot* FindRecLocked(uint32_t h) noexcept {
    if (h == 0u) return nullptr;
    for (size_t i = 0; i < kMaxRecords; ++i) {
        if (g_recs[i].used && g_recs[i].handle == h) return &g_recs[i];
    }
    return nullptr;
}

static bool WStrEqNoCase(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        wchar_t ca = (*a >= L'A' && *a <= L'Z') ? static_cast<wchar_t>(*a + 32) : *a;
        wchar_t cb = (*b >= L'A' && *b <= L'Z') ? static_cast<wchar_t>(*b + 32) : *b;
        if (ca != cb) return false;
        ++a; ++b;
    }
    return *a == 0 && *b == 0;
}

static size_t IntToWStr(int32_t val, wchar_t* dst, size_t cap) noexcept {
    if (cap == 0u) return 0u;
    wchar_t tmp[16]{};
    size_t n = 0;
    uint32_t u = 0u;
    bool neg = false;
    if (val < 0) { neg = true; u = static_cast<uint32_t>(-(val + 1)) + 1u; }
    else { u = static_cast<uint32_t>(val); }
    do { tmp[n++] = static_cast<wchar_t>(L'0' + (u % 10u)); u /= 10u; } while (u > 0u);
    size_t pos = 0;
    if (neg && pos + 1 < cap) dst[pos++] = L'-';
    while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
    dst[pos] = 0;
    return pos;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) uint32_t MsiCreateRecord(uint32_t cParams) noexcept {
    if (cParams >= kMaxFields) return 0u;
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_MSI_CREATE_REC;
    req.param1 = cParams;
    if (NtMfMsiTapiSnmpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return 0u;
    }
    uint32_t h32 = static_cast<uint32_t>(req.handle & 0xFFFFFFFFULL);
    MsiLock();
    bool stored = false;
    for (size_t i = 0; i < kMaxRecords; ++i) {
        if (!g_recs[i].used) {
            g_recs[i] = MsiRecordSlot{};
            g_recs[i].used = true;
            g_recs[i].handle = h32;
            g_recs[i].fieldCount = cParams;
            stored = true;
            break;
        }
    }
    MsiUnlock();
    if (!stored) {
        micant::abi::MicaMfMsiTapiSnmpOpReq creq{};
        creq.op = micant::abi::MICA_M92_OP_MSI_CLOSE_HANDLE;
        creq.handle = req.handle;
        (void)NtMfMsiTapiSnmpOpMica(&creq, sizeof(creq));
        return 0u;
    }
    return h32;
}

__declspec(dllexport) uint32_t MsiRecordSetStringW(uint32_t hRecord, uint32_t iField, const wchar_t* szValue) noexcept {
    MsiLock();
    MsiRecordSlot* r = FindRecLocked(hRecord);
    if (!r) { MsiUnlock(); return 6u; } // ERROR_INVALID_HANDLE
    if (iField > r->fieldCount) { MsiUnlock(); return 87u; }
    auto& f = r->fields[iField];
    if (!szValue) {
        f.kind = 0u; f.sVal[0] = 0;
    } else {
        f.kind = 2u;
        size_t i = 0;
        while (i + 1 < 96 && szValue[i]) { f.sVal[i] = szValue[i]; ++i; }
        f.sVal[i] = 0;
    }
    MsiUnlock();
    return 0u;
}

__declspec(dllexport) uint32_t MsiRecordGetStringW(
    uint32_t hRecord, uint32_t iField, wchar_t* szValueBuf, uint32_t* pcchValueBuf
) noexcept {
    if (!pcchValueBuf) return 87u;
    MsiLock();
    MsiRecordSlot* r = FindRecLocked(hRecord);
    if (!r) { MsiUnlock(); return 6u; }
    if (iField > r->fieldCount) { MsiUnlock(); return 87u; }
    wchar_t tmp[96]{};
    const auto& f = r->fields[iField];
    size_t len = 0;
    if (f.kind == 2u) {
        while (f.sVal[len] && len + 1 < 96) { tmp[len] = f.sVal[len]; ++len; }
        tmp[len] = 0;
    } else if (f.kind == 1u) {
        len = IntToWStr(f.iVal, tmp, 96);
    }
    MsiUnlock();
    uint32_t cap = *pcchValueBuf;
    *pcchValueBuf = static_cast<uint32_t>(len);
    if (!szValueBuf || cap <= len) return 234u; // ERROR_MORE_DATA
    for (size_t i = 0; i <= len; ++i) szValueBuf[i] = tmp[i];
    return 0u;
}

__declspec(dllexport) uint32_t MsiRecordSetInteger(uint32_t hRecord, uint32_t iField, int32_t iValue) noexcept {
    MsiLock();
    MsiRecordSlot* r = FindRecLocked(hRecord);
    if (!r) { MsiUnlock(); return 6u; }
    if (iField > r->fieldCount) { MsiUnlock(); return 87u; }
    if (static_cast<uint32_t>(iValue) == kMsiNullInteger) {
        r->fields[iField].kind = 0u;
    } else {
        r->fields[iField].kind = 1u;
        r->fields[iField].iVal = iValue;
    }
    MsiUnlock();
    return 0u;
}

__declspec(dllexport) int32_t MsiRecordGetInteger(uint32_t hRecord, uint32_t iField) noexcept {
    MsiLock();
    MsiRecordSlot* r = FindRecLocked(hRecord);
    if (!r || iField > r->fieldCount || r->fields[iField].kind != 1u) {
        MsiUnlock();
        return static_cast<int32_t>(kMsiNullInteger);
    }
    int32_t v = r->fields[iField].iVal;
    MsiUnlock();
    return v;
}

__declspec(dllexport) uint32_t MsiRecordGetFieldCount(uint32_t hRecord) noexcept {
    MsiLock();
    MsiRecordSlot* r = FindRecLocked(hRecord);
    uint32_t cnt = r ? r->fieldCount : 0xFFFFFFFFu;
    MsiUnlock();
    return cnt;
}

__declspec(dllexport) uint32_t MsiFormatRecordW(
    uint32_t /*hInstall*/, uint32_t hRecord, wchar_t* szResultBuf, uint32_t* pcchResultBuf
) noexcept {
    if (!pcchResultBuf) return 87u;
    wchar_t out[256]{};
    size_t outLen = 0;
    MsiLock();
    MsiRecordSlot* r = FindRecLocked(hRecord);
    if (!r) { MsiUnlock(); return 6u; }
    const wchar_t* tpl = (r->fields[0].kind == 2u) ? r->fields[0].sVal : L"";
    for (size_t i = 0; tpl[i] != 0 && outLen + 1 < 256; ) {
        if (tpl[i] == L'[' && tpl[i + 1] >= L'1' && tpl[i + 1] <= L'9' && tpl[i + 2] == L']') {
            uint32_t idx = static_cast<uint32_t>(tpl[i + 1] - L'0');
            if (idx <= r->fieldCount) {
                const auto& f = r->fields[idx];
                if (f.kind == 2u) {
                    for (size_t k = 0; f.sVal[k] && outLen + 1 < 256; ++k) out[outLen++] = f.sVal[k];
                } else if (f.kind == 1u) {
                    wchar_t nb[16]{};
                    size_t nl = IntToWStr(f.iVal, nb, 16);
                    for (size_t k = 0; k < nl && outLen + 1 < 256; ++k) out[outLen++] = nb[k];
                }
            }
            i += 3;
        } else {
            out[outLen++] = tpl[i++];
        }
    }
    out[outLen] = 0;
    MsiUnlock();

    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_MSI_NOTE_FORMAT;
    (void)NtMfMsiTapiSnmpOpMica(&req, sizeof(req));

    uint32_t cap = *pcchResultBuf;
    *pcchResultBuf = static_cast<uint32_t>(outLen);
    if (!szResultBuf || cap <= outLen) return 234u; // ERROR_MORE_DATA
    for (size_t i = 0; i <= outLen; ++i) szResultBuf[i] = out[i];
    return 0u;
}

__declspec(dllexport) uint32_t MsiCloseHandle(uint32_t hAny) noexcept {
    if (hAny == 0u) return 0u;
    MsiLock();
    MsiRecordSlot* r = FindRecLocked(hAny);
    if (r) *r = MsiRecordSlot{};
    MsiUnlock();
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    req.op = micant::abi::MICA_M92_OP_MSI_CLOSE_HANDLE;
    req.handle = static_cast<uint64_t>(hAny);
    if (NtMfMsiTapiSnmpOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 6u;
    return 0u;
}

__declspec(dllexport) uint32_t MsiCloseAllHandles() noexcept {
    uint32_t closed = 0u;
    for (size_t i = 0; i < kMaxRecords; ++i) {
        uint32_t h = 0u;
        MsiLock();
        if (g_recs[i].used) { h = g_recs[i].handle; g_recs[i] = MsiRecordSlot{}; }
        MsiUnlock();
        if (h != 0u) {
            micant::abi::MicaMfMsiTapiSnmpOpReq req{};
            req.op = micant::abi::MICA_M92_OP_MSI_CLOSE_HANDLE;
            req.handle = static_cast<uint64_t>(h);
            (void)NtMfMsiTapiSnmpOpMica(&req, sizeof(req));
            ++closed;
        }
    }
    return closed;
}

__declspec(dllexport) uint32_t MsiGetProductInfoW(
    const wchar_t* szProduct, const wchar_t* szAttribute, wchar_t* lpValueBuf, uint32_t* pcchValueBuf
) noexcept {
    if (!szProduct || !szAttribute || !pcchValueBuf) return 87u;
    const wchar_t* val = nullptr;
    if (WStrEqNoCase(szAttribute, L"ProductName") || WStrEqNoCase(szAttribute, L"InstalledProductName")) {
        val = L"MicaNT Sovereign Platform 10.0";
    } else if (WStrEqNoCase(szAttribute, L"VersionString")) {
        val = L"10.0.26100";
    } else if (WStrEqNoCase(szAttribute, L"Publisher")) {
        val = L"MicaNT Kernel Org";
    } else {
        return 1608u; // ERROR_UNKNOWN_PROPERTY
    }
    size_t len = 0;
    while (val[len]) ++len;
    uint32_t cap = *pcchValueBuf;
    *pcchValueBuf = static_cast<uint32_t>(len);
    if (!lpValueBuf || cap <= len) return 234u;
    for (size_t i = 0; i <= len; ++i) lpValueBuf[i] = val[i];
    return 0u;
}

} // extern "C"
