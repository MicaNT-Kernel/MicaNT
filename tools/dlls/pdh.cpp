/**
 * @file pdh.cpp
 * @brief Sovereign Windows NT x64 Performance Data Helper DLL
 *        (C:\Windows\System32\pdh.dll, LANDMARK 50th Known DLL!).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll via PE32+ IAT, bridging genuine Win64 <pdh.h> performance
 * counter query/collection APIs directly into Ring-0 BareMetalCfgHidAuthzPdh84Engine (handle tag 0x84,
 * SSN 0x118) sampling live bare-metal PFN free RAM, SMP cores, process count, and monotonic uptime.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCfgHidAuthzPdhOpMica(micant::abi::MicaCfgHidAuthzPdhOpReq* req, uint32_t reqLen) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

struct PdhFmtCounterValueWin64 {
    uint32_t CStatus;
    uint32_t Pad0;
    union {
        int32_t  longValue;
        double   doubleValue;
        int64_t  largeValue;
        uint64_t raw64;
    };
};
static_assert(sizeof(PdhFmtCounterValueWin64) == 16u);

static void WideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            uint16_t c = static_cast<uint16_t>(src[i]);
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

static uint32_t Call84(micant::abi::MicaCfgHidAuthzPdhOpReq& req) noexcept {
    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL) return 0xC0000BBCu; // PDH_INVALID_HANDLE
    return req.status;
}

} // namespace

__declspec(dllexport) uint32_t PdhOpenQueryW(const wchar_t* /*szDataSource*/, uintptr_t /*dwUserData*/, void** phQuery) noexcept {
    if (!phQuery) return 0xC0000BBDu; // PDH_INVALID_ARGUMENT
    *phQuery = nullptr;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op = micant::abi::MICA_M84_OP_PDH_OPEN_QUERY;
    uint32_t st = Call84(req);
    if (st == 0u) *phQuery = reinterpret_cast<void*>(req.handle);
    return st;
}

__declspec(dllexport) uint32_t PdhOpenQueryA(const char* /*szDataSource*/, uintptr_t dwUserData, void** phQuery) noexcept {
    return PdhOpenQueryW(nullptr, dwUserData, phQuery);
}

__declspec(dllexport) uint32_t PdhCloseQuery(void* hQuery) noexcept {
    if (!hQuery) return 0xC0000BBCu;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_PDH_CLOSE_QUERY;
    req.handle = reinterpret_cast<uint64_t>(hQuery);
    return Call84(req);
}

__declspec(dllexport) uint32_t PdhAddCounterA(void* hQuery, const char* szFullCounterPath, uintptr_t /*dwUserData*/, void** phCounter) noexcept {
    if (!hQuery || !szFullCounterPath || !phCounter) return 0xC0000BBDu;
    *phCounter = nullptr;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_PDH_ADD_COUNTER;
    req.handle = reinterpret_cast<uint64_t>(hQuery);
    size_t i = 0u;
    while (szFullCounterPath[i] && i + 1u < sizeof(req.pathA)) { req.pathA[i] = szFullCounterPath[i]; ++i; }
    req.pathA[i] = '\0';
    uint32_t st = Call84(req);
    if (st == 0u) *phCounter = reinterpret_cast<void*>(req.handle2);
    return st;
}

__declspec(dllexport) uint32_t PdhAddCounterW(void* hQuery, const wchar_t* szFullCounterPath, uintptr_t dwUserData, void** phCounter) noexcept {
    if (!szFullCounterPath) return 0xC0000BBDu;
    char pA[96]{};
    WideToAscii(szFullCounterPath, pA, sizeof(pA));
    return PdhAddCounterA(hQuery, pA, dwUserData, phCounter);
}

__declspec(dllexport) uint32_t PdhAddEnglishCounterA(void* hQuery, const char* szFullCounterPath, uintptr_t dwUserData, void** phCounter) noexcept {
    return PdhAddCounterA(hQuery, szFullCounterPath, dwUserData, phCounter);
}

__declspec(dllexport) uint32_t PdhAddEnglishCounterW(void* hQuery, const wchar_t* szFullCounterPath, uintptr_t dwUserData, void** phCounter) noexcept {
    return PdhAddCounterW(hQuery, szFullCounterPath, dwUserData, phCounter);
}

__declspec(dllexport) uint32_t PdhRemoveCounter(void* hCounter) noexcept {
    if (!hCounter) return 0xC0000BBCu;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_PDH_REMOVE_COUNTER;
    req.handle = reinterpret_cast<uint64_t>(hCounter);
    return Call84(req);
}

__declspec(dllexport) uint32_t PdhCollectQueryData(void* hQuery) noexcept {
    if (!hQuery) return 0xC0000BBCu;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_PDH_COLLECT;
    req.handle = reinterpret_cast<uint64_t>(hQuery);
    return Call84(req);
}

__declspec(dllexport) uint32_t PdhGetFormattedCounterValue(
    void* hCounter, uint32_t dwFormat, uint32_t* lpdwType, PdhFmtCounterValueWin64* pValue
) noexcept {
    if (!hCounter || !pValue) return 0xC0000BBDu;
    memset(pValue, 0, sizeof(*pValue));
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_PDH_GET_FMT_VALUE;
    req.handle = reinterpret_cast<uint64_t>(hCounter);
    req.param1 = dwFormat;
    uint32_t st = Call84(req);
    if (st == 0u) {
        pValue->CStatus = req.param2;
        pValue->raw64   = req.val64;
        if (lpdwType) *lpdwType = 0x00010000u; // PERF_COUNTER_RAWCOUNT
    }
    return st;
}

__declspec(dllexport) uint32_t PdhValidatePathA(const char* szFullPathBuffer) noexcept {
    if (!szFullPathBuffer) return 0xC0000BBDu;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op = micant::abi::MICA_M84_OP_PDH_VALIDATE_PATH;
    size_t i = 0u;
    while (szFullPathBuffer[i] && i + 1u < sizeof(req.pathA)) { req.pathA[i] = szFullPathBuffer[i]; ++i; }
    req.pathA[i] = '\0';
    return Call84(req);
}

__declspec(dllexport) uint32_t PdhValidatePathW(const wchar_t* szFullPathBuffer) noexcept {
    if (!szFullPathBuffer) return 0xC0000BBDu;
    char pA[96]{};
    WideToAscii(szFullPathBuffer, pA, sizeof(pA));
    return PdhValidatePathA(pA);
}

__declspec(dllexport) uint32_t PdhLookupPerfNameByIndexW(
    const wchar_t* /*szMachineName*/, uint32_t dwNameIndex, wchar_t* szNameBuffer, uint32_t* pcchNameBufferSize
) noexcept {
    if (!pcchNameBufferSize) return 0xC0000BBDu;
    const wchar_t* name = (dwNameIndex == 4u) ? L"Memory"
                        : (dwNameIndex == 238u) ? L"Processor"
                        : (dwNameIndex == 2u) ? L"System" : L"Counter";
    uint32_t len = 0u;
    while (name[len]) ++len;
    if (!szNameBuffer || *pcchNameBufferSize < len + 1u) {
        *pcchNameBufferSize = len + 1u;
        return 0x800007D2u; // PDH_MORE_DATA
    }
    for (uint32_t i = 0u; i <= len; ++i) szNameBuffer[i] = name[i];
    *pcchNameBufferSize = len + 1u;
    return 0u;
}

} // extern "C"
