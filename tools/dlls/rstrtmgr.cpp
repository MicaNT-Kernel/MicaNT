// ============================================================================
// MicaNT: Sovereign System32 Known DLL #99 — rstrtmgr.dll (Restart Manager)
// (tools/dlls/rstrtmgr.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtRmSlcSfcSensOpMica).
// Exact Win64 ABI parity with <restartmanager.h> (RM_UNIQUE_PROCESS=12B,
// RM_PROCESS_INFO=668B, CCH_RM_SESSION_KEY=32).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtRmSlcSfcSensOpMica(
    micant::abi::MicaRmSlcSfcSensOpReq* req,
    size_t reqLen
) noexcept;

struct RM_FILETIME {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
};

struct RM_UNIQUE_PROCESS {
    uint32_t    dwProcessId;
    RM_FILETIME ProcessStartTime;
};
static_assert(sizeof(RM_UNIQUE_PROCESS) == 12u, "RM_UNIQUE_PROCESS must be 12 bytes");

struct RM_PROCESS_INFO {
    RM_UNIQUE_PROCESS Process;
    uint16_t          strAppName[256];
    uint16_t          strServiceShortName[64];
    uint32_t          ApplicationType;
    uint32_t          AppStatus;
    uint32_t          TSSessionId;
    int32_t           bRestartable;
};
static_assert(sizeof(RM_PROCESS_INFO) == 668u, "RM_PROCESS_INFO must be 668 bytes");

using RM_WRITE_STATUS_CALLBACK = void (*)(uint32_t nPercentComplete);

namespace {

void zeroBytes(void* p, size_t n) noexcept {
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

void wideToAscii(const uint16_t* w, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (w) {
        while (i + 1u < cap && w[i] != 0u) {
            dst[i] = (w[i] < 128u) ? static_cast<char>(w[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

void asciiToWide(const char* a, uint16_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (a) {
        while (i + 1u < cap && a[i] != '\0') {
            dst[i] = static_cast<uint8_t>(a[i]);
            ++i;
        }
    }
    dst[i] = 0u;
}

uint64_t sessionToHandle(uint32_t dwSessionHandle) noexcept {
    if (dwSessionHandle == 0u || dwSessionHandle > 0x00FFFFFFu) return 0ULL;
    return micant::abi::MICA_RM_HANDLE_TAG | static_cast<uint64_t>(dwSessionHandle);
}

} // namespace

__declspec(dllexport) uint32_t RmStartSession(
    uint32_t* pSessionHandle,
    uint32_t  dwSessionFlags,
    uint16_t* strSessionKey
) noexcept {
    if (!pSessionHandle || !strSessionKey || dwSessionFlags != 0u) return 87u; // ERROR_INVALID_PARAMETER
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_RM_START;
    req.param1 = dwSessionFlags;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        return 14u; // ERROR_OUTOFMEMORY
    }
    *pSessionHandle = static_cast<uint32_t>(req.handle & 0x00FFFFFFULL);
    asciiToWide(req.text, strSessionKey, 33u);
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t RmJoinSession(
    uint32_t*       pSessionHandle,
    const uint16_t* strSessionKey
) noexcept {
    if (!pSessionHandle || !strSessionKey || strSessionKey[0] == 0u) return 87u;
    uint16_t tmpKey[36]{};
    return RmStartSession(pSessionHandle, 0u, tmpKey);
}

__declspec(dllexport) uint32_t RmRegisterResources(
    uint32_t                 dwSessionHandle,
    uint32_t                 nFiles,
    const uint16_t* const*   rgsFileNames,
    uint32_t                 nApplications,
    const RM_UNIQUE_PROCESS* rgApplications,
    uint32_t                 nServices,
    const uint16_t* const*   rgsServiceNames
) noexcept {
    uint64_t h = sessionToHandle(dwSessionHandle);
    if (h == 0ULL) return 6u; // ERROR_INVALID_HANDLE
    uint32_t total = nFiles + nApplications + nServices;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_RM_REGISTER;
    req.handle = h;
    req.param1 = (total > 0u) ? total : 1u;
    if (nFiles > 0u && rgsFileNames && rgsFileNames[0]) {
        wideToAscii(rgsFileNames[0], req.text, sizeof(req.text));
    } else if (nServices > 0u && rgsServiceNames && rgsServiceNames[0]) {
        wideToAscii(rgsServiceNames[0], req.text, sizeof(req.text));
    } else if (nApplications > 0u && rgApplications) {
        asciiToWide("MicaApp", nullptr, 0u);
        req.text[0] = 'P'; req.text[1] = 'I'; req.text[2] = 'D'; req.text[3] = '\0';
    }
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) return 6u;
    return 0u;
}

__declspec(dllexport) uint32_t RmGetList(
    uint32_t         dwSessionHandle,
    uint32_t*        pnProcInfoNeeded,
    uint32_t*        pnProcInfo,
    RM_PROCESS_INFO* rgAffectedApps,
    uint32_t*        lpdwRebootReasons
) noexcept {
    if (!pnProcInfoNeeded || !pnProcInfo) return 87u;
    uint64_t h = sessionToHandle(dwSessionHandle);
    if (h == 0ULL) return 6u;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_RM_GET_LIST;
    req.handle = h;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) return 6u;
    uint32_t needed = req.outVal1;
    *pnProcInfoNeeded = needed;
    if (lpdwRebootReasons) *lpdwRebootReasons = 0u; // RmRebootReasonNone
    if (needed == 0u) {
        *pnProcInfo = 0u;
        return 0u;
    }
    if (!rgAffectedApps || *pnProcInfo < needed) {
        *pnProcInfo = 0u;
        return 234u; // ERROR_MORE_DATA
    }
    zeroBytes(&rgAffectedApps[0], sizeof(RM_PROCESS_INFO));
    rgAffectedApps[0].Process.dwProcessId = req.outVal2;
    asciiToWide(req.text, rgAffectedApps[0].strAppName, 256u);
    asciiToWide("MicaSvc", rgAffectedApps[0].strServiceShortName, 64u);
    rgAffectedApps[0].ApplicationType = 5u; // RmConsole
    rgAffectedApps[0].AppStatus       = 1u; // RmStatusRunning
    rgAffectedApps[0].TSSessionId     = 1u;
    rgAffectedApps[0].bRestartable    = 1;
    *pnProcInfo = 1u;
    return 0u;
}

__declspec(dllexport) uint32_t RmShutdown(
    uint32_t                 dwSessionHandle,
    uint32_t                 lActionFlags,
    RM_WRITE_STATUS_CALLBACK fnStatus
) noexcept {
    uint64_t h = sessionToHandle(dwSessionHandle);
    if (h == 0ULL) return 6u;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_RM_SHUTDOWN;
    req.handle = h;
    req.param1 = lActionFlags;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) return 6u;
    if (fnStatus) fnStatus(100u);
    return 0u;
}

__declspec(dllexport) uint32_t RmRestart(
    uint32_t                 dwSessionHandle,
    uint32_t                 dwRestartFlags,
    RM_WRITE_STATUS_CALLBACK fnStatus
) noexcept {
    uint64_t h = sessionToHandle(dwSessionHandle);
    if (h == 0ULL) return 6u;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_RM_RESTART;
    req.handle = h;
    req.param1 = dwRestartFlags;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) return 6u;
    if (fnStatus) fnStatus(100u);
    return 0u;
}

__declspec(dllexport) uint32_t RmEndSession(uint32_t dwSessionHandle) noexcept {
    uint64_t h = sessionToHandle(dwSessionHandle);
    if (h == 0ULL) return 6u;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_RM_END;
    req.handle = h;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) return 6u;
    return 0u;
}

__declspec(dllexport) uint32_t RmAddFilter(
    uint32_t                 dwSessionHandle,
    const uint16_t*          /*strModuleName*/,
    const RM_UNIQUE_PROCESS* /*pProcess*/,
    const uint16_t*          /*strServiceShortName*/,
    uint32_t                 /*FilterAction*/
) noexcept {
    return (sessionToHandle(dwSessionHandle) != 0ULL) ? 0u : 6u;
}

__declspec(dllexport) uint32_t RmRemoveFilter(
    uint32_t                 dwSessionHandle,
    const uint16_t*          /*strModuleName*/,
    const RM_UNIQUE_PROCESS* /*pProcess*/,
    const uint16_t*          /*strServiceShortName*/
) noexcept {
    return (sessionToHandle(dwSessionHandle) != 0ULL) ? 0u : 6u;
}

__declspec(dllexport) uint32_t RmCancelCurrentTask(uint32_t dwSessionHandle) noexcept {
    return (sessionToHandle(dwSessionHandle) != 0ULL) ? 0u : 6u;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept {
    return 1;
}

} // extern "C"
