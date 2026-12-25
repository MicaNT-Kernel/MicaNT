/**
 * @file avrt.cpp
 * @brief Sovereign Windows NT x64 Multimedia Class Scheduler Service (MMCSS) DLL
 *        (C:\Windows\System32\avrt.dll, 52nd Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <avrt.h> APIs directly into Ring-0 BareMetalM85Engine (handle tag 0x88, SSN 0x11A).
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

namespace {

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

__declspec(dllexport) void* AvSetMmThreadCharacteristicsA(const char* taskName, uint32_t* taskIndex) noexcept {
    if (!taskName || !taskIndex) { SetLastError(87u); return nullptr; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_AVRT_SET_CHARS;
    req.param2 = *taskIndex;
    size_t i = 0u;
    while (taskName[i] && i + 1u < sizeof(req.textA)) { req.textA[i] = taskName[i]; ++i; }
    req.textA[i] = '\0';
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 1550u);
        return nullptr;
    }
    *taskIndex = req.param2;
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* AvSetMmThreadCharacteristicsW(const wchar_t* taskName, uint32_t* taskIndex) noexcept {
    if (!taskName || !taskIndex) { SetLastError(87u); return nullptr; }
    char tA[64]{};
    WideToAscii(taskName, tA, sizeof(tA));
    return AvSetMmThreadCharacteristicsA(tA, taskIndex);
}

__declspec(dllexport) void* AvSetMmMaxThreadCharacteristicsA(const char* firstTask, const char* /*secondTask*/, uint32_t* taskIndex) noexcept {
    return AvSetMmThreadCharacteristicsA(firstTask, taskIndex);
}

__declspec(dllexport) void* AvSetMmMaxThreadCharacteristicsW(const wchar_t* firstTask, const wchar_t* /*secondTask*/, uint32_t* taskIndex) noexcept {
    return AvSetMmThreadCharacteristicsW(firstTask, taskIndex);
}

__declspec(dllexport) int32_t AvRevertMmThreadCharacteristics(void* avrtHandle) noexcept {
    if (!avrtHandle) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_AVRT_REVERT;
    req.handle = reinterpret_cast<uint64_t>(avrtHandle);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AvSetMmThreadPriority(void* avrtHandle, int32_t priority) noexcept {
    if (!avrtHandle) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_AVRT_SET_PRIO;
    req.handle = reinterpret_cast<uint64_t>(avrtHandle);
    req.param1 = static_cast<uint32_t>(priority);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AvQuerySystemResponsiveness(void* avrtHandle, uint32_t* systemResponsivenessValue) noexcept {
    if (!avrtHandle || !systemResponsivenessValue) { SetLastError(87u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_AVRT_QUERY_RESP;
    req.handle = reinterpret_cast<uint64_t>(avrtHandle);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    *systemResponsivenessValue = req.param3;
    SetLastError(0u);
    return 1;
}

} // extern "C"
