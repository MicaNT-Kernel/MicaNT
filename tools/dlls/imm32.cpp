/**
 * @file imm32.cpp
 * @brief Sovereign Windows NT x64 Input Method Manager (IME) DLL
 *        (C:\Windows\System32\imm32.dll, 53rd Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <imm.h> IME context & composition string APIs directly into Ring-0 BareMetalM85Engine
 * (handle tag 0x8A, SSN 0x11A).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wininet_avrt_imm_msimg85.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtWinInetAvrtImmMsImgOpMica(micant::abi::MicaWinInetAvrtImmMsImgOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

__declspec(dllexport) void* ImmCreateContext() noexcept {
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op = micant::abi::MICA_M85_OP_IMM_CREATE_CTX;
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 8u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t ImmDestroyContext(void* hImc) noexcept {
    if (!hImc) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_IMM_DESTROY_CTX;
    req.handle = reinterpret_cast<uint64_t>(hImc);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* ImmAssociateContext(void* hWnd, void* hImc) noexcept {
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op      = micant::abi::MICA_M85_OP_IMM_ASSOC_CTX;
    req.handle  = reinterpret_cast<uint64_t>(hWnd);
    req.handle2 = reinterpret_cast<uint64_t>(hImc);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle2);
}

__declspec(dllexport) void* ImmGetContext(void* hWnd) noexcept {
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_IMM_GET_CTX;
    req.handle = reinterpret_cast<uint64_t>(hWnd);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return nullptr;
    return reinterpret_cast<void*>(req.handle2);
}

__declspec(dllexport) int32_t ImmReleaseContext(void* /*hWnd*/, void* /*hImc*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t ImmSetOpenStatus(void* hImc, int32_t fOpen) noexcept {
    if (!hImc) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_IMM_SET_OPEN;
    req.handle = reinterpret_cast<uint64_t>(hImc);
    req.param1 = fOpen ? 1u : 0u;
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ImmGetOpenStatus(void* hImc) noexcept {
    if (!hImc) return 0;
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_IMM_GET_OPEN;
    req.handle = reinterpret_cast<uint64_t>(hImc);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0;
    return req.param1 ? 1 : 0;
}

__declspec(dllexport) int32_t ImmSetConversionStatus(void* hImc, uint32_t fdwConversion, uint32_t fdwSentence) noexcept {
    if (!hImc) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_IMM_SET_CONV;
    req.handle = reinterpret_cast<uint64_t>(hImc);
    req.param1 = fdwConversion;
    req.param2 = fdwSentence;
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ImmGetConversionStatus(void* hImc, uint32_t* lpfdwConversion, uint32_t* lpfdwSentence) noexcept {
    if (!hImc) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_IMM_GET_CONV;
    req.handle = reinterpret_cast<uint64_t>(hImc);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    if (lpfdwConversion) *lpfdwConversion = req.param1;
    if (lpfdwSentence)   *lpfdwSentence   = req.param2;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ImmSetCompositionStringW(
    void* hImc, uint32_t dwIndex, void* lpComp, uint32_t dwCompLen, void* /*lpRead*/, uint32_t /*dwReadLen*/
) noexcept {
    if (!hImc) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op         = micant::abi::MICA_M85_OP_IMM_SET_COMP;
    req.handle     = reinterpret_cast<uint64_t>(hImc);
    req.flags      = dwIndex;
    req.inBufVa    = reinterpret_cast<uint64_t>(lpComp);
    req.inBufBytes = (dwCompLen <= 128u) ? dwCompLen : 128u;
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t ImmGetCompositionStringW(
    void* hImc, uint32_t dwIndex, void* lpBuf, uint32_t dwBufLen
) noexcept {
    if (!hImc) return -1; // IMM_ERROR_NODATA
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op          = micant::abi::MICA_M85_OP_IMM_GET_COMP;
    req.handle      = reinterpret_cast<uint64_t>(hImc);
    req.flags       = dwIndex;
    req.outBufVa    = reinterpret_cast<uint64_t>(lpBuf);
    req.outBufBytes = dwBufLen;
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return -1;
    return static_cast<int32_t>(req.outLen);
}

__declspec(dllexport) int32_t ImmNotifyIME(void* hImc, uint32_t /*dwAction*/, uint32_t /*dwIndex*/, uint32_t /*dwValue*/) noexcept {
    return hImc ? 1 : 0;
}

__declspec(dllexport) int32_t ImmIsIME(void* /*hKL*/) noexcept {
    return 1;
}

} // extern "C"
