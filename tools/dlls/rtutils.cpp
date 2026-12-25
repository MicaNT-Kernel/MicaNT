// ============================================================================
// MicaNT: Sovereign System32 rtutils.dll (112th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes handle & event ops via ntdll!NtOleRtMgmtSrOpMica
// and error string buffers via kernel32!LocalAlloc.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtOleRtMgmtSrOpMica(
    micant::abi::MicaOleRtMgmtSrOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
}

namespace {

void copyWideToAscii(char* dst, size_t cap, const uint16_t* src) noexcept {
    size_t i = 0;
    if (src) {
        while (i + 1u < cap && src[i] != 0u) {
            uint16_t c = src[i];
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

void copyAsciiBounded(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    if (src) {
        while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) void* RouterLogRegisterW(const uint16_t* lpszSource) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_RT_LOG_OPEN;
    copyWideToAscii(req.text, sizeof(req.text), lpszSource);
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* RouterLogRegisterA(const char* lpszSource) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_RT_LOG_OPEN;
    copyAsciiBounded(req.text, sizeof(req.text), lpszSource);
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void RouterLogDeregisterW(void* hLogHandle) noexcept {
    if (!hLogHandle) return;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic  = micant::abi::MICA_M100_MAGIC;
    req.op     = micant::abi::MICA_M100_OP_RT_LOG_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hLogHandle);
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));
}

__declspec(dllexport) void RouterLogDeregisterA(void* hLogHandle) noexcept {
    RouterLogDeregisterW(hLogHandle);
}

__declspec(dllexport) void RouterLogEventW(
    void* hLogHandle,
    uint32_t dwEventType,
    uint32_t dwMessageId,
    uint32_t /*dwSubStringCount*/,
    uint16_t** /*plpszSubStringArray*/,
    uint32_t /*dwErrorCode*/
) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic  = micant::abi::MICA_M100_MAGIC;
    req.op     = micant::abi::MICA_M100_OP_RT_LOG_EVENT;
    req.handle = reinterpret_cast<uint64_t>(hLogHandle);
    req.flags  = dwEventType;
    req.arg0   = dwMessageId;
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));
}

__declspec(dllexport) void RouterLogEventA(
    void* hLogHandle,
    uint32_t dwEventType,
    uint32_t dwMessageId,
    uint32_t dwSubStringCount,
    char** /*plpszSubStringArray*/,
    uint32_t dwErrorCode
) noexcept {
    RouterLogEventW(hLogHandle, dwEventType, dwMessageId, dwSubStringCount, nullptr, dwErrorCode);
}

__declspec(dllexport) uint32_t RouterGetErrorStringW(uint32_t dwErrorCode, uint16_t** lplpwszErrorString) noexcept {
    if (!lplpwszErrorString) return 87u;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_RT_LOG_EVENT;
    req.arg0  = dwErrorCode;
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));

    static constexpr char kMsg[] = "MicaNT Router Error";
    auto* buf = static_cast<uint16_t*>(LocalAlloc(0u, sizeof(kMsg) * 2u));
    if (!buf) return 14u;
    for (size_t i = 0; i < sizeof(kMsg); ++i) buf[i] = static_cast<uint16_t>(static_cast<uint8_t>(kMsg[i]));
    *lplpwszErrorString = buf;
    return 0u;
}

__declspec(dllexport) uint32_t RouterGetErrorStringA(uint32_t dwErrorCode, char** lplpszErrorString) noexcept {
    if (!lplpszErrorString) return 87u;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_RT_LOG_EVENT;
    req.arg0  = dwErrorCode;
    (void)NtOleRtMgmtSrOpMica(&req, sizeof(req));

    static constexpr char kMsg[] = "MicaNT Router Error";
    auto* buf = static_cast<char*>(LocalAlloc(0u, sizeof(kMsg)));
    if (!buf) return 14u;
    for (size_t i = 0; i < sizeof(kMsg); ++i) buf[i] = kMsg[i];
    *lplpszErrorString = buf;
    return 0u;
}

__declspec(dllexport) uint32_t TraceRegisterExW(const uint16_t* lpszCallerName, uint32_t dwFlags) noexcept {
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic = micant::abi::MICA_M100_MAGIC;
    req.op    = micant::abi::MICA_M100_OP_RT_TRACE_OPEN;
    req.flags = dwFlags;
    copyWideToAscii(req.text, sizeof(req.text), lpszCallerName);
    if (NtOleRtMgmtSrOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 0xFFFFFFFFu;
    return static_cast<uint32_t>(req.handle & 0xFFFFFFFFULL);
}

__declspec(dllexport) uint32_t TraceDeregisterW(uint32_t dwTraceID) noexcept {
    if (dwTraceID == 0xFFFFFFFFu) return 87u;
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    req.magic  = micant::abi::MICA_M100_MAGIC;
    req.op     = micant::abi::MICA_M100_OP_RT_TRACE_CLOSE;
    req.handle = micant::abi::MICA_RTUTILS_HANDLE_TAG | static_cast<uint64_t>(dwTraceID & 0x00FFFFFFu);
    return (NtOleRtMgmtSrOpMica(&req, sizeof(req)) == 0ULL) ? 0u : 6u;
}

} // extern "C"
