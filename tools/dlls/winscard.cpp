/**
 * @file winscard.cpp
 * @brief Sovereign Windows PC/SC Smart Card Resource Manager DLL
 *        (C:\Windows\System32\winscard.dll, Landmark 70th Known DLL!).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll only.
 *
 * Binary-exact Win64 SCARD structs verified against llvm-mingw <winscard.h>:
 *   - SCARD_READERSTATEW (64 B): szReader@0, pvUserData@8, dwCurrentState@16,
 *                                dwEventState@20, cbAtr@24, rgbAtr[36]@28
 *   - SCARD_IO_REQUEST (8 B): dwProtocol@0, cbPciLength@4
 *
 * Exports (13: 10 functions + 3 standard PCI data descriptors):
 *   SCardEstablishContext, SCardReleaseContext, SCardIsValidContext,
 *   SCardListReadersW, SCardListReadersA, SCardGetStatusChangeW,
 *   SCardConnectW, SCardDisconnect, SCardTransmit, SCardFreeMemory,
 *   g_rgSCardT0Pci, g_rgSCardT1Pci, g_rgSCardRawPci
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/http_url_cred_scard89.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtHttpUrlCredScardOpMica(micant::abi::MicaHttpUrlCredScardOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    RtlGetProcessHeapMica() noexcept;
__declspec(dllimport) void*    RtlAllocateHeap(void* heap, uint32_t flags, size_t sz) noexcept;
__declspec(dllimport) int32_t  RtlFreeHeap(void* heap, uint32_t flags, void* ptr) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

struct MicaSCardIoRequest {
    uint32_t dwProtocol;
    uint32_t cbPciLength;
};
static_assert(sizeof(MicaSCardIoRequest) == 8, "SCARD_IO_REQUEST must be 8 bytes");

struct MicaSCardReaderStateW {
    const wchar_t* szReader;
    void*          pvUserData;
    uint32_t       dwCurrentState;
    uint32_t       dwEventState;
    uint32_t       cbAtr;
    uint8_t        rgbAtr[36];
};
static_assert(sizeof(MicaSCardReaderStateW) == 64, "SCARD_READERSTATEW must be 64 bytes");
static_assert(offsetof(MicaSCardReaderStateW, dwCurrentState) == 16, "dwCurrentState offset");
static_assert(offsetof(MicaSCardReaderStateW, cbAtr) == 24, "cbAtr offset");
static_assert(offsetof(MicaSCardReaderStateW, rgbAtr) == 28, "rgbAtr offset");

extern __declspec(dllexport) const MicaSCardIoRequest g_rgSCardT0Pci  = { 0x00000001u, 8u };
extern __declspec(dllexport) const MicaSCardIoRequest g_rgSCardT1Pci  = { 0x00000002u, 8u };
extern __declspec(dllexport) const MicaSCardIoRequest g_rgSCardRawPci = { 0x00010000u, 8u };

namespace {

static constexpr uint32_t SCARD_AUTOALLOC_VAL = 0xFFFFFFFFu;
static constexpr int32_t  SCARD_S_SUCCESS_V   = 0;
static constexpr int32_t  SCARD_E_INVALID_PAR = static_cast<int32_t>(0x80100004u);
static constexpr int32_t  SCARD_E_NO_MEM      = static_cast<int32_t>(0x80100006u);
static constexpr int32_t  SCARD_E_INSUFF_BUF  = static_cast<int32_t>(0x80100008u);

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

} // namespace

__declspec(dllexport) int32_t SCardEstablishContext(
    uint32_t dwScope,
    const void* pvReserved1,
    const void* pvReserved2,
    uintptr_t* phContext
) noexcept {
    if (pvReserved1 || pvReserved2 || !phContext) return SCARD_E_INVALID_PAR;
    *phContext = 0;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_SCARD_ESTABLISH;
    req.param1 = dwScope;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return req.status ? static_cast<int32_t>(req.status) : SCARD_E_NO_MEM;
    }
    *phContext = static_cast<uintptr_t>(req.handle);
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardReleaseContext(uintptr_t hContext) noexcept {
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_SCARD_RELEASE;
    req.handle = static_cast<uint64_t>(hContext);
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? static_cast<int32_t>(req.status) : static_cast<int32_t>(0x80100003u);
    }
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardIsValidContext(uintptr_t hContext) noexcept {
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_SCARD_IS_VALID;
    req.handle = static_cast<uint64_t>(hContext);
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(0x80100003u);
    return static_cast<int32_t>(req.status);
}

__declspec(dllexport) int32_t SCardListReadersW(
    uintptr_t hContext,
    const wchar_t* /*mszGroups*/,
    wchar_t* mszReaders,
    uint32_t* pcchReaders
) noexcept {
    if (!pcchReaders) return SCARD_E_INVALID_PAR;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_SCARD_LIST_READERS;
    req.handle = static_cast<uint64_t>(hContext);
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? static_cast<int32_t>(req.status) : static_cast<int32_t>(0x80100003u);
    }
    uint32_t len = 0u;
    while (req.textA[len]) ++len;
    uint32_t needChars = len + 2u; // Multi-string: name\0\0
    if (*pcchReaders == SCARD_AUTOALLOC_VAL) {
        if (!mszReaders) return SCARD_E_INVALID_PAR;
        auto* buf = static_cast<wchar_t*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, needChars * sizeof(wchar_t)));
        if (!buf) return SCARD_E_NO_MEM;
        for (uint32_t i = 0u; i < len; ++i) buf[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.textA[i]));
        buf[len]      = 0;
        buf[len + 1u] = 0;
        *reinterpret_cast<wchar_t**>(mszReaders) = buf;
        *pcchReaders = needChars;
        return SCARD_S_SUCCESS_V;
    }
    if (!mszReaders) {
        *pcchReaders = needChars;
        return SCARD_S_SUCCESS_V;
    }
    if (*pcchReaders < needChars) {
        *pcchReaders = needChars;
        return SCARD_E_INSUFF_BUF;
    }
    for (uint32_t i = 0u; i < len; ++i) mszReaders[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.textA[i]));
    mszReaders[len]      = 0;
    mszReaders[len + 1u] = 0;
    *pcchReaders = needChars;
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardListReadersA(
    uintptr_t hContext,
    const char* /*mszGroups*/,
    char* mszReaders,
    uint32_t* pcchReaders
) noexcept {
    if (!pcchReaders) return SCARD_E_INVALID_PAR;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_SCARD_LIST_READERS;
    req.handle = static_cast<uint64_t>(hContext);
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? static_cast<int32_t>(req.status) : static_cast<int32_t>(0x80100003u);
    }
    uint32_t len = 0u;
    while (req.textA[len]) ++len;
    uint32_t needChars = len + 2u;
    if (*pcchReaders == SCARD_AUTOALLOC_VAL) {
        if (!mszReaders) return SCARD_E_INVALID_PAR;
        auto* buf = static_cast<char*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, needChars));
        if (!buf) return SCARD_E_NO_MEM;
        for (uint32_t i = 0u; i < len; ++i) buf[i] = req.textA[i];
        buf[len] = '\0'; buf[len + 1u] = '\0';
        *reinterpret_cast<char**>(mszReaders) = buf;
        *pcchReaders = needChars;
        return SCARD_S_SUCCESS_V;
    }
    if (!mszReaders) { *pcchReaders = needChars; return SCARD_S_SUCCESS_V; }
    if (*pcchReaders < needChars) { *pcchReaders = needChars; return SCARD_E_INSUFF_BUF; }
    for (uint32_t i = 0u; i < len; ++i) mszReaders[i] = req.textA[i];
    mszReaders[len] = '\0'; mszReaders[len + 1u] = '\0';
    *pcchReaders = needChars;
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardGetStatusChangeW(
    uintptr_t hContext,
    uint32_t /*dwTimeout*/,
    MicaSCardReaderStateW* rgReaderStates,
    uint32_t cReaders
) noexcept {
    if (!rgReaderStates || cReaders == 0u) return SCARD_E_INVALID_PAR;
    for (uint32_t i = 0u; i < cReaders; ++i) {
        micant::abi::MicaHttpUrlCredScardOpReq req{};
        req.op          = micant::abi::MICA_M89_OP_SCARD_GET_STATUS;
        req.handle      = static_cast<uint64_t>(hContext);
        req.outBufVa    = reinterpret_cast<uint64_t>(rgReaderStates[i].rgbAtr);
        req.outBufBytes = sizeof(rgReaderStates[i].rgbAtr);
        if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
            return req.status ? static_cast<int32_t>(req.status) : static_cast<int32_t>(0x80100003u);
        }
        rgReaderStates[i].dwEventState = req.param2;
        rgReaderStates[i].cbAtr        = req.param3;
    }
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardConnectW(
    uintptr_t hContext,
    const wchar_t* szReader,
    uint32_t dwShareMode,
    uint32_t dwPreferredProtocols,
    uintptr_t* phCard,
    uint32_t* pdwActiveProtocol
) noexcept {
    if (!szReader || !phCard || !pdwActiveProtocol) return SCARD_E_INVALID_PAR;
    *phCard            = 0;
    *pdwActiveProtocol = 0u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_SCARD_CONNECT;
    req.handle = static_cast<uint64_t>(hContext);
    req.param1 = dwShareMode;
    req.param2 = dwPreferredProtocols;
    WideToAscii(szReader, req.textA, sizeof(req.textA));
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle2 == 0ULL) {
        return req.status ? static_cast<int32_t>(req.status) : static_cast<int32_t>(0x80100003u);
    }
    *phCard            = static_cast<uintptr_t>(req.handle2);
    *pdwActiveProtocol = req.param2;
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardDisconnect(uintptr_t hCard, uint32_t dwDisposition) noexcept {
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_SCARD_DISCONNECT;
    req.handle = static_cast<uint64_t>(hCard);
    req.param3 = dwDisposition;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? static_cast<int32_t>(req.status) : static_cast<int32_t>(0x80100003u);
    }
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardTransmit(
    uintptr_t hCard,
    const MicaSCardIoRequest* /*pioSendPci*/,
    const uint8_t* pbSendBuffer,
    uint32_t cbSendLength,
    MicaSCardIoRequest* pioRecvPci,
    uint8_t* pbRecvBuffer,
    uint32_t* pcbRecvLength
) noexcept {
    if (!pbSendBuffer || cbSendLength < 4u || !pbRecvBuffer || !pcbRecvLength) return SCARD_E_INVALID_PAR;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op          = micant::abi::MICA_M89_OP_SCARD_TRANSMIT;
    req.handle      = static_cast<uint64_t>(hCard);
    req.inBufVa     = reinterpret_cast<uint64_t>(pbSendBuffer);
    req.inBufBytes  = cbSendLength;
    req.outBufVa    = reinterpret_cast<uint64_t>(pbRecvBuffer);
    req.outBufBytes = *pcbRecvLength;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? static_cast<int32_t>(req.status) : static_cast<int32_t>(0x80100003u);
    }
    *pcbRecvLength = req.outLen;
    if (pioRecvPci) { pioRecvPci->dwProtocol = 2u; pioRecvPci->cbPciLength = 8u; }
    return SCARD_S_SUCCESS_V;
}

__declspec(dllexport) int32_t SCardFreeMemory(uintptr_t /*hContext*/, void* pvMem) noexcept {
    if (pvMem) (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, pvMem);
    return SCARD_S_SUCCESS_V;
}

} // extern "C"
