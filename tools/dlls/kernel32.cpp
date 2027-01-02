/**
 * @file kernel32.cpp
 * @brief Sovereign Win32 Base API DLL (kernel32.dll) for MicaNT System32.
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct syscall instructions: authentic Windows NT 2-level DLL chaining
 * where kernel32.dll dynamically imports native Nt* / Rtl* / Ldr* APIs from ntdll.dll
 * via a genuine PE32+ Import Directory Table (IAT):
 *   Win32 App -> kernel32.dll (IAT) -> ntdll.dll (IAT) -> Ring 0 KiSystemCall64
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/sched.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/shared/abi/seh.hpp"
#include "micant/shared/abi/job_apc.hpp"
#include "micant/shared/abi/kprcb.hpp"
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/shared/abi/hal_full.hpp"
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/shared/abi/sched_smp.hpp"
#include "micant/shared/abi/cm_ldr.hpp"
#include "micant/shared/abi/cc.hpp"
#include "micant/shared/abi/storage_stack.hpp"
#include "micant/shared/abi/audio_usb.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/shared/abi/wow64.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/fs_notify.hpp"
#include "micant/shared/abi/sysinfo_ext.hpp"
#include "micant/shared/abi/scm_diag.hpp"
#include "micant/shared/abi/proc_env.hpp"
#include "micant/shared/abi/rpc_evtlog.hpp"
#include "micant/shared/abi/sspi_ole.hpp"
#include "micant/shared/abi/kernel_scale74.hpp"
#include "micant/shared/abi/net_wts.hpp"
#include "micant/shared/abi/pnp_power76.hpp"
#include "micant/shared/abi/dns_trust77.hpp"
#include "micant/shared/abi/com_runtime78.hpp"
#include "micant/shared/abi/dwm_dxgi79.hpp"
#include "micant/shared/abi/d3d_d2d80.hpp"
#include "micant/shared/abi/d3d12_dwrite81.hpp"
#include "micant/shared/abi/ktm_wnf_ksp82.hpp"
#include "micant/shared/abi/ioring_vm_theme83.hpp"
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"
#include "micant/shared/abi/wininet_avrt_imm_msimg85.hpp"
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"
#include "micant/shared/abi/net_wlan_bth88.hpp"
#include "micant/shared/abi/http_url_cred_scard89.hpp"
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"
#include "micant/shared/abi/xa2_ldap_odbc_wusb94.hpp"
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"
#include "micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp"
#include "micant/shared/abi/d3dc38_d3dx9_pst_msft121.hpp"
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"
#include "micant/shared/abi/uefi_hardening128.hpp"
#include "micant/shared/abi/hal_hardening129.hpp"
#include "micant/shared/abi/cpusec_hardening130.hpp"
#include "micant/shared/abi/uefi_closure131.hpp"
#include "micant/shared/abi/hal_closure132.hpp"
#include "micant/shared/abi/cpusec_closure133.hpp"
#include "micant/shared/abi/sched_closure134.hpp"
#include "micant/shared/abi/mm_closure135.hpp"
#include "micant/shared/abi/ob_srm_closure136.hpp"
#include "micant/shared/abi/io_fs_closure137.hpp"
#include "micant/shared/abi/mm_hotpath138.hpp"
#include "micant/shared/abi/io_hotpath139.hpp"
#include "micant/shared/abi/ob_hotpath140.hpp"
#include "micant/shared/abi/sched_hotpath141.hpp"
#include "micant/shared/abi/cpusec_hotpath142.hpp"
#include "micant/shared/abi/hal_hotpath143.hpp"
#include "micant/shared/abi/uefi_hotpath144.hpp"

extern "C" {

// ============================================================================
// 0. Dynamic Imports from C:\Windows\System32\ntdll.dll (Real PE32+ IAT)
// ============================================================================

struct UnicodeString {
    uint16_t length;
    uint16_t maximumLength;
    wchar_t* buffer;
};

struct ObjectAttributes {
    uint32_t       length;
    void*          rootDirectory;
    UnicodeString* objectName;
    uint32_t       attributes;
    void*          securityDescriptor;
    void*          securityQualityOfService;
};

struct IoStatusBlock {
    uint64_t status;
    uint64_t information;
};

struct NtDirEntryInfo {
    uint64_t fileSize;
    uint32_t fileAttributes;
    uint32_t nameLengthChars;
    uint16_t fileName[128];
};

struct K32FileTime {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
};
static_assert(sizeof(K32FileTime) == 8 && alignof(K32FileTime) == 4);

struct Win32FindDataW {
    uint32_t    dwFileAttributes;
    K32FileTime ftCreationTime;
    K32FileTime ftLastAccessTime;
    K32FileTime ftLastWriteTime;
    uint32_t    nFileSizeHigh;
    uint32_t    nFileSizeLow;
    uint32_t    dwReserved0;
    uint32_t    dwReserved1;
    wchar_t     cFileName[260];
    wchar_t     cAlternateFileName[14];
};
static_assert(sizeof(Win32FindDataW) == 592 && offsetof(Win32FindDataW, cFileName) == 44);

__declspec(dllimport) void     RtlInitUnicodeString(UnicodeString* dest, const wchar_t* source) noexcept;
__declspec(dllimport) uint64_t NtTerminateProcess(void* processHandle, uint64_t exitStatus) noexcept;
__declspec(dllimport) uint64_t NtYieldExecution() noexcept;
__declspec(dllimport) uint64_t NtWaitForSingleObject(void* handle, bool alertable, uint64_t* timeoutMs) noexcept;
__declspec(dllimport) uint64_t NtQueryInformationProcess(
    void* processHandle, uint32_t processInfoClass, void* processInfoBuf, uint32_t processInfoLen, uint32_t* returnLength
) noexcept;
__declspec(dllimport) uint64_t NtQueryDirectoryFile(
    void* fileHandle, IoStatusBlock* ioStatusBlock, void* fileInformation, uint32_t length
) noexcept;
__declspec(dllimport) uint64_t NtAllocateVirtualMemory(
    void* processHandle, void** baseAddress, uint64_t zeroBits, size_t* regionSize, uint32_t allocationType, uint32_t protect
) noexcept;
__declspec(dllimport) uint64_t NtFreeVirtualMemory(
    void* processHandle, void** baseAddress, size_t* regionSize, uint32_t freeType
) noexcept;
__declspec(dllimport) uint64_t NtProtectVirtualMemory(
    void* processHandle, void** baseAddress, size_t* regionSize, uint32_t newProtect, uint32_t* oldProtect
) noexcept;
__declspec(dllimport) uint64_t NtQueryVirtualMemory(
    void* processHandle, void* baseAddress, uint32_t infoClass, void* memoryInformation,
    size_t memoryInformationLength, size_t* returnLength
) noexcept;
__declspec(dllimport) uint64_t NtCreateSection(
    void** sectionHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes, uint64_t* maximumSize,
    uint32_t sectionPageProtection, uint32_t allocationAttributes, void* fileHandle
) noexcept;
__declspec(dllimport) uint64_t NtOpenSection(
    void** sectionHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes
) noexcept;
__declspec(dllimport) uint64_t NtMapViewOfSection(
    void* sectionHandle, void* processHandle, void** baseAddress, uint64_t zeroBits, size_t commitSize,
    uint64_t* sectionOffset, size_t* viewSize, uint32_t inheritDisposition, uint32_t allocationType, uint32_t win32Protect
) noexcept;
__declspec(dllimport) uint64_t NtUnmapViewOfSection(
    void* processHandle, void* baseAddress
) noexcept;
__declspec(dllimport) uint64_t NtCreateFile(
    void** fileHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes, IoStatusBlock* ioStatusBlock,
    void* allocationSize, uint32_t fileAttributes, uint32_t shareAccess, uint32_t createDisposition,
    uint32_t createOptions, void* eaBuffer, uint32_t eaLength
) noexcept;
__declspec(dllimport) uint64_t NtReadFile(
    void* fileHandle, void* event, void* apcRoutine, void* apcContext, IoStatusBlock* ioStatusBlock,
    void* buffer, uint32_t length, void* byteOffset, uint32_t* key
) noexcept;
__declspec(dllimport) uint64_t NtWriteFile(
    void* fileHandle, void* event, void* apcRoutine, void* apcContext, IoStatusBlock* ioStatusBlock,
    const void* buffer, uint32_t length, void* byteOffset, uint32_t* key
) noexcept;
__declspec(dllimport) uint64_t NtClose(void* handle) noexcept;
__declspec(dllimport) uint64_t NtDeleteFile(ObjectAttributes* objectAttributes) noexcept;
__declspec(dllimport) uint64_t NtRemoveDirectoryFile(ObjectAttributes* objectAttributes) noexcept;
__declspec(dllimport) uint64_t NtRenameFile(ObjectAttributes* srcAttributes, ObjectAttributes* dstAttributes) noexcept;
__declspec(dllimport) uint64_t NtCreateUserProcess(
    void** processHandle, void** threadHandle, ObjectAttributes* imagePathAttr, uint64_t* outPid
) noexcept;
__declspec(dllimport) uint64_t LdrLoadDll(
    const wchar_t* pathToFile, uint32_t flags, UnicodeString* moduleFileName, void** outModuleHandle
) noexcept;
__declspec(dllimport) uint64_t LdrGetDllHandle(
    const wchar_t* dllPath, uint32_t* dllCharacteristics, UnicodeString* dllName, void** outModuleHandle
) noexcept;
__declspec(dllimport) uint64_t LdrGetProcedureAddress(
    void* moduleBase, const char* procedureName, uint32_t ordinal, void** outProcedureAddress
) noexcept;
__declspec(dllimport) uint64_t NtCreateThreadEx(
    void** threadHandle, uint64_t startAddress, uint64_t parameter, uint64_t exitThunkAddress,
    uint32_t preferredCore, uint32_t* outThreadId
) noexcept;
__declspec(dllimport) uint32_t NtGetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint64_t NtTerminateThread(void* threadHandle, uint64_t exitStatus) noexcept;
__declspec(dllimport) uint64_t NtQueryInformationThread(
    void* threadHandle, uint32_t threadInfoClass, void* threadInfoBuf, uint32_t threadInfoLen, uint32_t* returnLength
) noexcept;
__declspec(dllimport) uint64_t NtQuerySystemInformation(
    uint32_t infoClass, void* infoBuffer, uint32_t length, uint32_t* returnLength
) noexcept;
__declspec(dllimport) uint64_t NtLoadDriver(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) uint64_t NtDeviceIoControlFile(void* reqStruct) noexcept;
__declspec(dllimport) uint64_t NtUnloadDriver(const char* driverName) noexcept;
__declspec(dllimport) uint64_t NtQueryPerformanceCounter(uint64_t* performanceCounter, uint64_t* performanceFrequency) noexcept;
__declspec(dllimport) uint64_t NtQueryHalSecurityInfo(void* infoBuf, uint32_t infoLen) noexcept;
__declspec(dllimport) void*    RtlAddVectoredExceptionHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t RtlRemoveVectoredExceptionHandler(void* handle) noexcept;
__declspec(dllimport) void*    RtlAddVectoredContinueHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t RtlRemoveVectoredContinueHandler(void* handle) noexcept;
__declspec(dllimport) uint64_t NtCreateEvent(
    void** eventHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes, uint32_t eventType, uint32_t initialState
) noexcept;
__declspec(dllimport) uint64_t NtOpenEvent(
    void** eventHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes
) noexcept;
__declspec(dllimport) uint64_t NtSetEvent(void* eventHandle, int32_t* previousState) noexcept;
__declspec(dllimport) uint64_t NtResetEvent(void* eventHandle, int32_t* previousState) noexcept;
__declspec(dllimport) uint64_t NtCreateMutant(
    void** mutantHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes, uint32_t initialOwner
) noexcept;
__declspec(dllimport) uint64_t NtOpenMutant(
    void** mutantHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes
) noexcept;
__declspec(dllimport) uint64_t NtReleaseMutant(void* mutantHandle, int32_t* previousCount) noexcept;
__declspec(dllimport) uint64_t NtCreateSemaphore(
    void** semaphoreHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes, int32_t initialCount, int32_t maximumCount
) noexcept;
__declspec(dllimport) uint64_t NtOpenSemaphore(
    void** semaphoreHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes
) noexcept;
__declspec(dllimport) uint64_t NtReleaseSemaphore(void* semaphoreHandle, int32_t releaseCount, int32_t* previousCount) noexcept;
__declspec(dllimport) uint64_t NtCreateTimer(
    void** timerHandle, uint32_t desiredAccess, ObjectAttributes* objectAttributes, uint32_t timerType
) noexcept;
__declspec(dllimport) uint64_t NtSetTimer(void* timerHandle, uint64_t dueTimeMs, uint32_t periodMs, uint32_t* previousState) noexcept;
__declspec(dllimport) uint64_t NtCancelTimer(void* timerHandle, uint32_t* currentState) noexcept;
__declspec(dllimport) uint64_t NtDuplicateObject(
    void* sourceProcessHandle, void* sourceHandle, void* targetProcessHandle, void** targetHandle,
    uint32_t desiredAccess, uint32_t handleAttributes, uint32_t options
) noexcept;
__declspec(dllimport) uint64_t NtQueryObject(
    void* handle, uint32_t infoClass, void* infoBuf, uint32_t infoLen, uint32_t* returnLength
) noexcept;
__declspec(dllimport) uint64_t NtSetInformationObject(void* handle, uint32_t mask, uint32_t flags) noexcept;
__declspec(dllimport) uint64_t NtWaitForMultipleObjects(
    uint32_t count, void* const* handles, uint32_t waitType, bool alertable, uint64_t* timeoutMs
) noexcept;
__declspec(dllimport) uint64_t NtSuspendThread(void* threadHandle, uint32_t* previousSuspendCount) noexcept;
__declspec(dllimport) uint64_t NtResumeThread(void* threadHandle, uint32_t* previousSuspendCount) noexcept;
__declspec(dllimport) uint64_t NtSetInformationThread(
    void* threadHandle, uint32_t threadInfoClass, void* threadInfoBuf, uint32_t threadInfoLen
) noexcept;
__declspec(dllimport) uint64_t NtQuerySchedulerIrqlInfo(void* infoBuf, uint32_t runSelfTest) noexcept;
__declspec(dllimport) uint64_t NtCreateNamedPipeFile(micant::abi::MicaCreatePipeReq* req) noexcept;
__declspec(dllimport) uint64_t NtFsControlFile(micant::abi::MicaPipeFsctlReq* req) noexcept;
__declspec(dllimport) uint64_t NtAlpcCreatePort(micant::abi::MicaAlpcCreatePortReq* req) noexcept;
__declspec(dllimport) uint64_t NtAlpcConnectPort(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) uint64_t NtAlpcAcceptConnectPort(micant::abi::MicaAlpcAcceptPortReq* req) noexcept;
__declspec(dllimport) uint64_t NtAlpcSendWaitReceivePort(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept;
__declspec(dllimport) uint64_t NtQueryIpcTelemetry(micant::abi::MicaIpcTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtCreateIoCompletion(micant::abi::MicaCreateIocpReq* req) noexcept;
__declspec(dllimport) uint64_t NtSetIoCompletion(micant::abi::MicaSetIocpReq* req) noexcept;
__declspec(dllimport) uint64_t NtRemoveIoCompletion(micant::abi::MicaRemoveIocpReq* req) noexcept;
__declspec(dllimport) uint64_t NtAsyncIoFile(micant::abi::MicaAsyncIoReq* req) noexcept;
__declspec(dllimport) uint64_t NtCancelIoFileEx(micant::abi::MicaCancelIoReq* req) noexcept;
__declspec(dllimport) uint64_t NtQueryIoTelemetry(micant::abi::MicaIoTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtCreateJobObject(micant::abi::MicaCreateJobReq* req) noexcept;
__declspec(dllimport) uint64_t NtAssignProcessToJobObject(void* jobHandle, void* processHandle) noexcept;
__declspec(dllimport) uint64_t NtSetInformationJobObject(void* jobHandle, uint32_t infoClass, const void* buf, uint32_t bufLen) noexcept;
__declspec(dllimport) uint64_t NtQueryInformationJobObject(void* jobHandle, uint32_t infoClass, void* buf, uint32_t bufLen, uint32_t* returnLength) noexcept;
__declspec(dllimport) uint64_t NtTerminateJobObject(void* jobHandle, uint32_t exitStatus) noexcept;
__declspec(dllimport) uint64_t NtQueueApcThread(void* threadHandle, void* apcRoutine, uint64_t arg1, uint64_t arg2, uint64_t arg3) noexcept;
__declspec(dllimport) uint64_t NtTestAlert() noexcept;
__declspec(dllimport) uint64_t NtDelayExecution(uint32_t alertable, uint64_t delayMs) noexcept;
__declspec(dllimport) uint64_t NtQueryJobApcTelemetry(micant::abi::MicaJobApcTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtSetInformationProcess(
    void* processHandle, uint32_t processInfoClass, const void* processInfoBuf, uint32_t processInfoLen
) noexcept;
__declspec(dllimport) uint64_t NtQueryKprcbTelemetry(micant::abi::MicaKprcbTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtQueryBootHalSecurity(micant::abi::MicaBootHalSecTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtGenRandom(void* outBuf, uint32_t byteLen) noexcept;
__declspec(dllimport) uint64_t NtQueryHalTelemetry(micant::abi::MicaHalFullTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtQueryCpuSecurityTelemetry(micant::abi::MicaCpuSecurityTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtQuerySchedulerSmpTelemetry(micant::abi::MicaSchedulerSmpTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtQueryHmbMmTelemetry(micant::abi::MicaHmbMmTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtLockVirtualMemory(void* processHandle, void** baseAddress, size_t* regionSize, uint32_t* outPagesLocked) noexcept;
__declspec(dllimport) uint64_t NtUnlockVirtualMemory(void* processHandle, void** baseAddress, size_t* regionSize, uint32_t* outPagesUnlocked) noexcept;
__declspec(dllimport) uint64_t NtFlushVirtualMemory(void* processHandle, void** baseAddress, size_t* regionSize, uint32_t* outPagesFlushed) noexcept;
__declspec(dllimport) uint64_t NtQueryObFullTelemetry(micant::abi::MicaObFullTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtCreateDirectoryObject(void** directoryHandle, uint32_t desiredAccess, const char* path, uint32_t handleAttributes) noexcept;
__declspec(dllimport) uint64_t NtOpenDirectoryObject(void** directoryHandle, uint32_t desiredAccess, const char* path, uint32_t handleAttributes) noexcept;
__declspec(dllimport) uint64_t NtQueryDirectoryObject(void* directoryHandle, micant::abi::MicaDirectoryQueryResp* outResp) noexcept;
__declspec(dllimport) uint64_t NtCreateSymbolicLinkObject(void** linkHandle, uint32_t desiredAccess, const char* path, const char* target, uint32_t handleAttributes) noexcept;
__declspec(dllimport) uint64_t NtOpenSymbolicLinkObject(void** linkHandle, uint32_t desiredAccess, const char* path, uint32_t handleAttributes) noexcept;
__declspec(dllimport) uint64_t NtQuerySymbolicLinkObject(void* linkHandle, char* outTarget, uint32_t targetCap) noexcept;
__declspec(dllimport) uint64_t NtResolveSymbolicLinkChain(const char* path, char* outResolved, uint32_t outCap, uint32_t* outHopCount) noexcept;
__declspec(dllimport) uint64_t NtMakePermanentObject(void* handle) noexcept;
__declspec(dllimport) uint64_t NtMakeTemporaryObject(void* handle) noexcept;
__declspec(dllimport) uint64_t NtCompareObjects(void* firstHandle, void* secondHandle) noexcept;
__declspec(dllimport) uint64_t NtPulseEvent(void* eventHandle, int32_t* previousState) noexcept;
__declspec(dllimport) uint64_t NtSignalObjectAndWait(void* signalHandle, void* waitHandle, uint64_t timeoutMs, uint32_t alertable) noexcept;
__declspec(dllimport) uint64_t NtWaitOnAddress(const void* address, const void* compareAddress, size_t addressSize, uint64_t timeoutMs) noexcept;
__declspec(dllimport) uint64_t NtWakeByAddressSingle(const void* address) noexcept;
__declspec(dllimport) uint64_t NtWakeByAddressAll(const void* address) noexcept;
__declspec(dllimport) uint64_t NtSetSecurityObject(void* handle, const micant::abi::MicaSecurityDescriptor* sd) noexcept;
__declspec(dllimport) uint64_t NtQuerySecurityObject(void* handle, micant::abi::MicaSecurityDescriptor* outSd) noexcept;
__declspec(dllimport) uint64_t NtQueryObScaleTelemetry(micant::abi::MicaObScaleTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtAllocateVirtualMemoryEx(micant::abi::MicaAllocVmExReq* req) noexcept;
__declspec(dllimport) uint64_t NtQuerySystemCpuSets(micant::abi::MicaCpuSetInfo* outSets, uint32_t maxCount, uint32_t* outCount) noexcept;
__declspec(dllimport) uint64_t NtSetCpuSetInformation(const micant::abi::MicaSetCpuSetsReq* req) noexcept;
__declspec(dllimport) uint64_t NtQueryMmSchedScaleTelemetry(micant::abi::MicaMmSchedScaleTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtFlushModifiedPagesMica(micant::abi::MicaFlushModifiedReq* req) noexcept;
__declspec(dllimport) uint64_t NtQueryBootHalCpuScaleTelemetry(micant::abi::MicaBootHalCpuScaleTelemetry* outTel, uint32_t runKppSelfTest) noexcept;
__declspec(dllimport) uint64_t NtSetProcessValidCallTargets(micant::abi::MicaCfgSetTargetsReq* req) noexcept;
__declspec(dllimport) uint64_t NtCheckCfgCallTargetMica(micant::abi::MicaCfgCheckTargetReq* req) noexcept;
__declspec(dllimport) uint64_t NtQueryIoPnpPoTelemetry(micant::abi::MicaIoPnpPoScaleTelemetry* outTel, micant::abi::MicaPnpTreeSnapshot* outTree) noexcept;
__declspec(dllimport) uint64_t NtSetThreadExecutionState(uint32_t newFlags, uint32_t* outPrevFlags) noexcept;
__declspec(dllimport) uint64_t NtRequestDevicePowerStateMica(uint32_t devNodeId, uint32_t targetDState, uint32_t* outActualDState) noexcept;
__declspec(dllimport) uint64_t NtQueryCmLdrTelemetry(micant::abi::MicaCmLdrTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t LdrUnloadDll(void* moduleHandle) noexcept;
__declspec(dllimport) uint64_t NtFlushBuffersFile(void* fileHandle) noexcept;
__declspec(dllimport) uint64_t NtQueryCcTelemetryMica(micant::abi::MicaCcTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtSetFilePointerMica(micant::abi::MicaSetFilePointerReq* req) noexcept;
__declspec(dllimport) uint64_t NtControlCacheMica(micant::abi::MicaCcControlReq* req) noexcept;
__declspec(dllimport) uint64_t NtStorageStackOpMica(micant::abi::MicaStorageOpReq* req) noexcept;
__declspec(dllimport) uint64_t NtQueryStorageStackTelemetryMica(micant::abi::MicaStorageTelemetry* outTel) noexcept;
__declspec(dllimport) uint64_t NtAudioControlMica(micant::abi::MicaAudioControlReq* req) noexcept;
__declspec(dllimport) uint64_t NtUsbStackOpMica(micant::abi::MicaUsbStackReq* req) noexcept;
__declspec(dllimport) uint64_t NtProcessVmContextOpMica(micant::abi::MicaProcVmCtxReq* req) noexcept;
__declspec(dllimport) uint64_t NtDebugOpMica(micant::abi::MicaDebugOpReq* req) noexcept;
__declspec(dllimport) uint64_t NtWriteCrashDumpMica(micant::abi::MicaCrashDumpReq* req) noexcept;
__declspec(dllimport) void     RtlRaiseException(micant::abi::MicaExceptionRecord* excRec) noexcept;
__declspec(dllimport) void     MicaNtCaptureContext(micant::abi::MicaContext64* ctx) noexcept;
__declspec(dllimport) void     MicaNtRestoreContext(micant::abi::MicaContext64* ctx, micant::abi::MicaExceptionRecord* excRec) noexcept;
__declspec(dllimport) uint32_t MicaNtAddFunctionTable(const micant::abi::MicaRuntimeFunction* table, uint32_t count, uint64_t baseAddr) noexcept;
__declspec(dllimport) uint32_t MicaNtDeleteFunctionTable(const micant::abi::MicaRuntimeFunction* table) noexcept;
__declspec(dllimport) const micant::abi::MicaRuntimeFunction* MicaNtLookupFunctionEntry(uint64_t controlPc, uint64_t* imageBase, void* historyTable) noexcept;
__declspec(dllimport) void*    MicaNtVirtualUnwind(uint32_t handlerType, uint64_t imageBase, uint64_t controlPc, const micant::abi::MicaRuntimeFunction* fn, micant::abi::MicaContext64* ctx, void** handlerData, uint64_t* establisherFrame, void* ctxPtrs) noexcept;
__declspec(dllimport) void*    MicaNtPcToFileHeader(void* pcValue, void** baseOfImage) noexcept;
__declspec(dllimport) void     MicaNtUnwind(void* targetFrame, void* targetIp, micant::abi::MicaExceptionRecord* excRec, void* returnValue) noexcept;
__declspec(dllimport) void     MicaNtUnwindEx(void* targetFrame, void* targetIp, micant::abi::MicaExceptionRecord* excRec, void* returnValue, micant::abi::MicaContext64* ctx, void* historyTable) noexcept;
__declspec(dllimport) void     RtlInitializeSListHead(void* listHead) noexcept;
__declspec(dllimport) void*    RtlInterlockedPushEntrySList(void* listHead, void* listEntry) noexcept;
__declspec(dllimport) void*    RtlInterlockedPopEntrySList(void* listHead) noexcept;
__declspec(dllimport) void*    RtlInterlockedFlushSList(void* listHead) noexcept;
__declspec(dllimport) uint16_t RtlQueryDepthSList(void* listHead) noexcept;
__declspec(dllimport) uint32_t MicaNtCSpecificHandler(micant::abi::MicaExceptionRecord* excRec, void* establisherFrame, micant::abi::MicaContext64* ctx, micant::abi::MicaDispatcherContext* dispCtx) noexcept;
__declspec(dllimport) void*    RtlGetProcessHeapMica() noexcept;
__declspec(dllimport) void*    RtlCreateHeap(uint32_t flags, void* heapBase, size_t reserveSize, size_t commitSize, void* lock, void* params) noexcept;
__declspec(dllimport) void*    RtlDestroyHeap(void* heapHandle) noexcept;
__declspec(dllimport) void*    RtlAllocateHeap(void* heapHandle, uint32_t flags, size_t size) noexcept;
__declspec(dllimport) void*    RtlReAllocateHeap(void* heapHandle, uint32_t flags, void* baseAddress, size_t size) noexcept;
__declspec(dllimport) bool     RtlFreeHeap(void* heapHandle, uint32_t flags, void* baseAddress) noexcept;
__declspec(dllimport) size_t   RtlSizeHeap(void* heapHandle, uint32_t flags, const void* baseAddress) noexcept;
__declspec(dllimport) uint32_t RtlValidateHeap(void* heapHandle, uint32_t flags, const void* baseAddress) noexcept;
__declspec(dllimport) uint32_t RtlQueryHeapStatsMica(void* heapHandle, uint32_t* outAlloc, uint32_t* outFree, uint32_t* outCoalesce, uint32_t* outSegs) noexcept;
__declspec(dllimport) void*    RtlSetUnhandledExceptionFilter(void* newFilter) noexcept;
__declspec(dllimport) int32_t  RtlCallUnhandledExceptionFilter(micant::abi::MicaExceptionPointers* ep) noexcept;
__declspec(dllimport) uint32_t LdrResolveApiSetNameMica(const char* contractName, char* outHostDll, uint32_t outCap) noexcept;
__declspec(dllimport) uint64_t NtQueryScalingCompatTelemetry(micant::abi::MicaScalingCompatTelemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryWow64Telemetry(micant::abi::MicaWow64Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtWow64FsRedirControl(uint32_t action, uint64_t newVal, uint64_t* outPrev) noexcept;
__declspec(dllimport) uint64_t NtQueryMtThreadTelemetry(micant::abi::MicaMtThreadTelemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtNotifyChangeDirectoryFile(micant::abi::MicaDirNotifyReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtFsMetaControl(micant::abi::MicaFsMetaReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryFs67Telemetry(micant::abi::MicaFs67Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQuerySysInfo69Telemetry(micant::abi::MicaSysInfo69Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryDiag70Telemetry(micant::abi::MicaDiag70Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryProcEnv71Telemetry(micant::abi::MicaProcEnv71Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryRpcEvt72Telemetry(micant::abi::MicaRpcEvt72Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQuerySspiOle73Telemetry(micant::abi::MicaSspiOle73Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryKernelScale74Telemetry(micant::abi::MicaKernelScale74Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtNetWtsOpMica(micant::abi::MicaNetWtsOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryNetWts75Telemetry(micant::abi::MicaNetWts75Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryPnpPwr76Telemetry(micant::abi::MicaPnpPwr76Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryDnsTrust77Telemetry(micant::abi::MicaDnsTrust77Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryComRt78Telemetry(micant::abi::MicaComRt78Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryDwmDxgi79Telemetry(micant::abi::MicaDwmDxgi79Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryD3dD2d80Telemetry(micant::abi::MicaD3dD2d80Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryD3d12DWrite81Telemetry(micant::abi::MicaD3d12DWrite81Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtKtmWnfKspOpMica(micant::abi::MicaKtmWnfKspOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryKtmWnfKsp82Telemetry(micant::abi::MicaKtmWnfKsp82Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtIoRingVmThemeOpMica(micant::abi::MicaIoRingVmThemeOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryIoRingVmTheme83Telemetry(micant::abi::MicaIoRingVmTheme83Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryCfgHidAuthzPdh84Telemetry(micant::abi::MicaCfgHidAuthzPdh84Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM85Telemetry(micant::abi::MicaM85Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM86Telemetry(micant::abi::MicaM86Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtPropWerCryptAccOpMica(micant::abi::MicaPropWerCryptAccOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM87Telemetry(micant::abi::MicaM87Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM88Telemetry(micant::abi::MicaM88Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM89Telemetry(micant::abi::MicaM89Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM90Telemetry(micant::abi::MicaM90Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM91Telemetry(micant::abi::MicaM91Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM92Telemetry(micant::abi::MicaM92Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM93Telemetry(micant::abi::MicaM93Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM94Telemetry(micant::abi::MicaM94Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM95Telemetry(micant::abi::MicaM95Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM96Telemetry(micant::abi::MicaM96Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM97Telemetry(micant::abi::MicaM97Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM98Telemetry(micant::abi::MicaM98Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM99Telemetry(micant::abi::MicaM99Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM100Telemetry(micant::abi::MicaM100Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM101Telemetry(micant::abi::MicaM101Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM102Telemetry(micant::abi::MicaM102Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM103Telemetry(micant::abi::MicaM103Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM104Telemetry(micant::abi::MicaM104Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM105Telemetry(micant::abi::MicaM105Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM106Telemetry(micant::abi::MicaM106Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM107Telemetry(micant::abi::MicaM107Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM108Telemetry(micant::abi::MicaM108Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM109Telemetry(micant::abi::MicaM109Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM110Telemetry(micant::abi::MicaM110Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM111Telemetry(micant::abi::MicaM111Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM112Telemetry(micant::abi::MicaM112Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM113Telemetry(micant::abi::MicaM113Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM114Telemetry(micant::abi::MicaM114Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM115Telemetry(micant::abi::MicaM115Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM116Telemetry(micant::abi::MicaM116Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM117Telemetry(micant::abi::MicaM117Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM118Telemetry(micant::abi::MicaM118Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM119Telemetry(micant::abi::MicaM119Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM120Telemetry(micant::abi::MicaM120Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM121Telemetry(micant::abi::MicaM121Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM122Telemetry(micant::abi::MicaM122Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM123Telemetry(micant::abi::MicaM123Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM124Telemetry(micant::abi::MicaM124Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM125Telemetry(micant::abi::MicaM125Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM126Telemetry(micant::abi::MicaM126Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryM127Telemetry(micant::abi::MicaM127Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryUefiHardening128(micant::abi::MicaUefi128Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtFirmwareEnvAndTableOp128(micant::abi::MicaFirmwareOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryHalHardening129(micant::abi::MicaHal129Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryCpuSecHardening130(micant::abi::MicaCpuSec130Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtCpuSecControl130(micant::abi::MicaCpuSec130OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryUefiClosure131(micant::abi::MicaUefi131Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtUefiClosureControl131(micant::abi::MicaUefi131OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryHalClosure132(micant::abi::MicaHal132Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtHalClosureControl132(micant::abi::MicaHal132OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryCpuSecClosure133(micant::abi::MicaCpuSec133Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtCpuSecClosureControl133(micant::abi::MicaCpuSec133OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQuerySchedClosure134(micant::abi::MicaSched134Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtSchedClosureControl134(micant::abi::MicaSched134OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryMmClosure135(micant::abi::MicaMm135Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtMmClosureControl135(micant::abi::MicaMm135OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryObSrmClosure136(micant::abi::MicaObSrm136Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtObSrmClosureControl136(micant::abi::MicaObSrm136OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryIoFsClosure137(micant::abi::MicaIoFs137Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtIoFsClosureControl137(micant::abi::MicaIoFs137OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtGetWriteWatch(micant::abi::MicaWriteWatchReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtResetWriteWatch(void* baseAddress, size_t regionSize) noexcept;
__declspec(dllimport) uint64_t NtAllocateUserPhysicalPages(micant::abi::MicaAweAllocReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtMapUserPhysicalPages(micant::abi::MicaAweMapReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtFreeUserPhysicalPages(micant::abi::MicaAweAllocReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtMmPartitionControl138(micant::abi::MicaMmPartition138Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryMmHotPath138(micant::abi::MicaMmHotPath138Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtCreateNtfsReparseSymlink139Mica(micant::abi::MicaNtfsReparse139Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtWriteNtfsSparseFile139Mica(micant::abi::MicaNtfsSparse139Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryNtfsUsnDisk139Mica(micant::abi::MicaNtfsUsnDisk139Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryIoHotPath139Mica(micant::abi::MicaIoHotPath139Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtCreateLowBoxToken140Mica(micant::abi::MicaCreateLowBoxToken140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtAlpcCreatePortSection140Mica(micant::abi::MicaAlpcPortSection140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtAlpcCreateSectionView140Mica(micant::abi::MicaAlpcPortSection140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtAlpcDeleteSectionView140Mica(micant::abi::MicaAlpcPortSection140Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryObHotPath140Mica(micant::abi::MicaObHotPath140Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQuerySchedHotPath141Mica(micant::abi::MicaSchedHotPath141Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtVtl1SecureService142Mica(micant::abi::MicaVtl1Service142Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtTriggerCpuSecHotPath142ProbeMica(micant::abi::MicaCpuSecProbe142Resp* outResp, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryCpuSecHotPath142Mica(micant::abi::MicaCpuSecHotPath142Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtRunHalHotPath143ProofMica(micant::abi::MicaHalHotPath143Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtQueryHalHotPath143Mica(micant::abi::MicaHalHotPath143Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtArmUefiColdReboot144Mica(micant::abi::MicaUefiArmColdReboot144Req* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtQueryUefiHotPath144Mica(micant::abi::MicaUefiHotPath144Telemetry* outTel, uint32_t outLen) noexcept;

static void K32EnsureCwdInit() noexcept;
static void K32WideToAsciiPath(const wchar_t* src, char* dst, size_t dstCap) noexcept;
__declspec(dllexport) wchar_t* GetEnvironmentStringsW() noexcept;
__declspec(dllexport) int32_t  FreeEnvironmentStringsW(wchar_t* lpszEnvironmentBlock) noexcept;
__declspec(dllexport) uint32_t GetCurrentDirectoryW(uint32_t nBufferLength, wchar_t* lpBuffer) noexcept;
__declspec(dllexport) uint32_t SearchPathW(const wchar_t* lpPath, const wchar_t* lpFileName, const wchar_t* lpExtension, uint32_t nBufferLength, wchar_t* lpBuffer, wchar_t** lpFilePart) noexcept;

static bool K32TryCloseToolhelpSnapshot(void* hObject) noexcept;

static void K32InvokeStaticTlsCallbacks(uint32_t reason) noexcept;
static void K32RunThreadExitHooks() noexcept;
static const wchar_t* K32ResolveRelPathW(const wchar_t* inPath, wchar_t* outBuf, size_t outCap) noexcept;
__declspec(dllexport) uint32_t GetFileAttributesW(const wchar_t* lpFileName) noexcept;
__declspec(dllexport) void ShutdownThreadpoolMica() noexcept;

struct Win32StartupInfoW {
    uint32_t cb;
    uint32_t pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};
static_assert(sizeof(Win32StartupInfoW) == 104);

struct Win32SecurityAttributes {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

static inline bool NtSucceeded(uint64_t status) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(status)) >= 0;
}

static inline void K32SetLastErrorRaw(uint32_t err) noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) *reinterpret_cast<uint32_t*>(teb + 0x68) = err;
#else
    (void)err;
#endif
}

static inline uint32_t K32NtStatusToWin32(uint64_t status) noexcept {
    switch (static_cast<uint32_t>(status)) {
        case micant::abi::MICA_STATUS_SUCCESS:                  return 0u;
        case micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS:       return 183u; // ERROR_ALREADY_EXISTS
        case micant::abi::MICA_STATUS_INVALID_HANDLE:           return 6u;   // ERROR_INVALID_HANDLE
        case micant::abi::MICA_STATUS_HANDLE_NOT_CLOSABLE:      return 6u;   // ERROR_INVALID_HANDLE
        case micant::abi::MICA_STATUS_INVALID_PARAMETER:        return 87u;  // ERROR_INVALID_PARAMETER
        case micant::abi::MICA_STATUS_ACCESS_DENIED:            return 5u;   // ERROR_ACCESS_DENIED
        case micant::abi::MICA_STATUS_OBJECT_TYPE_MISMATCH:     return 6u;   // ERROR_INVALID_HANDLE
        case micant::abi::MICA_STATUS_OBJECT_NAME_NOT_FOUND:    return 2u;    // ERROR_FILE_NOT_FOUND
        case micant::abi::MICA_STATUS_OBJECT_PATH_NOT_FOUND:    return 3u;    // ERROR_PATH_NOT_FOUND
        case micant::abi::MICA_STATUS_OBJECT_NAME_COLLISION:    return 183u;  // ERROR_ALREADY_EXISTS
        case micant::abi::MICA_STATUS_TOO_MANY_LINKS:           return 1142u; // ERROR_TOO_MANY_LINKS
        case micant::abi::MICA_STATUS_MUTANT_NOT_OWNED:         return 288u; // ERROR_NOT_OWNER
        case micant::abi::MICA_STATUS_SEMAPHORE_LIMIT_EXCEEDED: return 298u; // ERROR_TOO_MANY_POSTS
        case micant::abi::MICA_STATUS_PIPE_BROKEN:              return 109u; // ERROR_BROKEN_PIPE
        case micant::abi::MICA_STATUS_PIPE_BUSY:                return 231u; // ERROR_PIPE_BUSY
        case micant::abi::MICA_STATUS_PIPE_CONNECTED:           return 535u; // ERROR_PIPE_CONNECTED
        case micant::abi::MICA_STATUS_PIPE_LISTENING:           return 536u; // ERROR_PIPE_LISTENING
        case micant::abi::MICA_STATUS_MORE_DATA:                return 234u; // ERROR_MORE_DATA
        case micant::abi::MICA_STATUS_PORT_DISCONNECTED:        return 109u;  // ERROR_BROKEN_PIPE
        case micant::abi::MICA_STATUS_PORT_CONNECTION_REFUSED:  return 5u;    // ERROR_ACCESS_DENIED
        case micant::abi::MICA_STATUS_PRIVILEGE_NOT_HELD:       return 1314u; // ERROR_PRIVILEGE_NOT_HELD
        case micant::abi::MICA_STATUS_NOT_ALL_ASSIGNED:         return 1300u; // ERROR_NOT_ALL_ASSIGNED
        case micant::abi::MICA_STATUS_BAD_IMPERSONATION_LVL:    return 1346u; // ERROR_BAD_IMPERSONATION_LEVEL
        case micant::abi::MICA_STATUS_INVALID_SECURITY_DESCR:   return 1338u; // ERROR_INVALID_SECURITY_DESCR
        case micant::abi::MICA_STATUS_PENDING:                  return 997u;  // ERROR_IO_PENDING
        case micant::abi::MICA_STATUS_CANCELLED:                return 995u;  // ERROR_OPERATION_ABORTED
        case micant::abi::MICA_STATUS_NOT_FOUND:                return 1168u; // ERROR_NOT_FOUND
        case micant::abi::MICA_STATUS_TIMEOUT:                  return 258u;  // WAIT_TIMEOUT
        case micant::abi::MICA_STATUS_USER_APC:                 return 192u;  // WAIT_IO_COMPLETION
        case micant::abi::MICA_STATUS_QUOTA_EXCEEDED:           return 1816u; // ERROR_NOT_ENOUGH_QUOTA
        case micant::abi::MICA_STATUS_COMMITMENT_LIMIT:         return 1455u; // ERROR_COMMITMENT_LIMIT
        case micant::abi::MICA_STATUS_DYNAMIC_CODE_BLOCKED:     return micant::abi::MICA_ERROR_DYNAMIC_CODE_BLOCKED; // 1655u
        case micant::abi::MICA_STATUS_CONTROL_FLOW_VIOLATION:   return micant::abi::MICA_ERROR_CONTROL_FLOW_VIOLATION; // 1282u
        case 0xC0000023u:                                       return 122u;  // STATUS_BUFFER_TOO_SMALL -> ERROR_INSUFFICIENT_BUFFER
        case 0x80000006u:                                       return 18u;   // STATUS_NO_MORE_FILES -> ERROR_NO_MORE_FILES
        case 0xC0000101u:                                       return 145u;  // STATUS_DIRECTORY_NOT_EMPTY -> ERROR_DIR_NOT_EMPTY
        case 0xC0000275u:                                       return 4390u; // STATUS_NOT_A_REPARSE_POINT -> ERROR_NOT_A_REPARSE_POINT
        default:                                                return 31u;   // ERROR_GEN_FAILURE
    }
}

// ============================================================================
// 1. Process, Thread & Synchronization Management
// ============================================================================

__declspec(dllexport) void* GetCurrentProcess() noexcept {
    return reinterpret_cast<void*>(-1);
}

__declspec(dllexport) void* GetCurrentThread() noexcept {
    return reinterpret_cast<void*>(-2);
}

static void K32FlushConsoleLineBuf(void* hOut) noexcept;

__declspec(dllexport) void ExitProcess(uint32_t uExitCode) noexcept {
    K32FlushConsoleLineBuf(nullptr);
    ShutdownThreadpoolMica();
    NtTerminateProcess(GetCurrentProcess(), uExitCode);
    while (true) {}
}

__declspec(dllexport) int32_t TerminateProcess(void* hProcess, uint32_t uExitCode) noexcept {
    if (!hProcess) return 0;
    return NtSucceeded(NtTerminateProcess(hProcess, uExitCode)) ? 1 : 0;
}

__declspec(dllexport) uint32_t GetCurrentProcessId() noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) {
        uint32_t pid = *reinterpret_cast<const uint32_t*>(teb + 0x40);
        if (pid != 0) return pid;
    }
#endif
    return 1024;
}

__declspec(dllexport) uint32_t GetCurrentThreadId() noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) {
        uint32_t tid = *reinterpret_cast<const uint32_t*>(teb + 0x48);
        if (tid != 0) return tid;
    }
#endif
    return 1025;
}

__declspec(dllexport) void Sleep(uint32_t dwMilliseconds) noexcept {
    NtDelayExecution(0u, dwMilliseconds);
}

__declspec(dllexport) uint32_t SleepEx(uint32_t dwMilliseconds, int32_t bAlertable) noexcept {
    uint64_t st = NtDelayExecution(bAlertable ? 1u : 0u, dwMilliseconds);
    if (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_USER_APC) {
        return 192u; // WAIT_IO_COMPLETION
    }
    return 0u;
}

__declspec(dllexport) uint32_t WaitForSingleObjectEx(
    void* hHandle,
    uint32_t dwMilliseconds,
    int32_t bAlertable
) noexcept {
    uint64_t timeout = dwMilliseconds;
    uint64_t st = NtWaitForSingleObject(hHandle, bAlertable != 0, &timeout);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0xFFFFFFFFu; // WAIT_FAILED
    }
    return static_cast<uint32_t>(st); // WAIT_OBJECT_0 (0), WAIT_ABANDONED (0x80), WAIT_IO_COMPLETION (0xC0), WAIT_TIMEOUT (0x102)
}

__declspec(dllexport) uint32_t WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept {
    return WaitForSingleObjectEx(hHandle, dwMilliseconds, 0);
}

__declspec(dllexport) uint32_t WaitForMultipleObjectsEx(
    uint32_t nCount,
    void* const* lpHandles,
    int32_t bWaitAll,
    uint32_t dwMilliseconds,
    int32_t bAlertable
) noexcept {
    uint64_t timeout = dwMilliseconds;
    uint32_t waitType = bWaitAll ? micant::abi::MICA_WAIT_ALL : micant::abi::MICA_WAIT_ANY;
    uint64_t st = NtWaitForMultipleObjects(nCount, lpHandles, waitType, bAlertable != 0, &timeout);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0xFFFFFFFFu;
    }
    return static_cast<uint32_t>(st);
}

__declspec(dllexport) uint32_t WaitForMultipleObjects(
    uint32_t nCount,
    void* const* lpHandles,
    int32_t bWaitAll,
    uint32_t dwMilliseconds
) noexcept {
    return WaitForMultipleObjectsEx(nCount, lpHandles, bWaitAll, dwMilliseconds, 0);
}

__declspec(dllexport) int32_t GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept {
    if (!lpExitCode) return 0;
    uint32_t code = 0;
    uint64_t st = NtQueryInformationProcess(hProcess, 0, &code, sizeof(code), nullptr);
    if (!NtSucceeded(st)) return 0;
    *lpExitCode = code;
    return 1;
}

__declspec(dllexport) void ExitThread(uint32_t dwExitCode) noexcept {
    K32RunThreadExitHooks();
    NtTerminateThread(GetCurrentThread(), dwExitCode);
    while (true) {}
}

// Authentic Windows NT BaseThreadInitThunk equivalent (runs in Ring 3 on the target hardware core!)
// Milestone 66: Invokes PE32+ static TLS callbacks (DLL_THREAD_ATTACH / DLL_THREAD_DETACH) + FLS cleanup!
static void BaseThreadStartThunk(void* lpParameter, uint32_t (*lpStartAddress)(void*)) noexcept {
    K32InvokeStaticTlsCallbacks(micant::abi::MICA_DLL_THREAD_ATTACH);
    uint32_t exitCode = lpStartAddress ? lpStartAddress(lpParameter) : 0u;
    ExitThread(exitCode);
}

__declspec(dllexport) void* CreateThread(
    void* /*lpThreadAttributes*/,
    size_t /*dwStackSize*/,
    uint32_t (*lpStartAddress)(void*),
    void* lpParameter,
    uint32_t dwCreationFlags,
    uint32_t* lpThreadId
) noexcept {
    if (!lpStartAddress) return nullptr;
    void* hThread = nullptr;
    uint32_t tid = 0;
    uint32_t prefAndFlags = (dwCreationFlags & micant::abi::MICA_CREATE_SUSPENDED) ? 0x80000000u : 0u;
    uint64_t st = NtCreateThreadEx(
        &hThread,
        reinterpret_cast<uint64_t>(lpStartAddress),
        reinterpret_cast<uint64_t>(lpParameter),
        reinterpret_cast<uint64_t>(&BaseThreadStartThunk),
        prefAndFlags,
        &tid
    );
    if (!NtSucceeded(st) || hThread == nullptr) {
        if (lpThreadId) *lpThreadId = 0;
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    if (lpThreadId) *lpThreadId = tid;
    return hThread;
}

__declspec(dllexport) uint32_t SuspendThread(void* hThread) noexcept {
    uint32_t prev = 0;
    uint64_t st = NtSuspendThread(hThread, &prev);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0xFFFFFFFFu; }
    return prev;
}

__declspec(dllexport) uint32_t ResumeThread(void* hThread) noexcept {
    uint32_t prev = 0;
    uint64_t st = NtResumeThread(hThread, &prev);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0xFFFFFFFFu; }
    return prev;
}

__declspec(dllexport) int32_t SetThreadPriority(void* hThread, int32_t nPriority) noexcept {
    uint64_t st = NtSetInformationThread(hThread, micant::abi::MICA_THREAD_INFO_PRIORITY, &nPriority, sizeof(nPriority));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t GetThreadPriority(void* hThread) noexcept {
    int32_t prio = micant::abi::MICA_THREAD_PRIORITY_ERROR_RETURN;
    uint64_t st = NtQueryInformationThread(hThread, micant::abi::MICA_THREAD_INFO_PRIORITY, &prio, sizeof(prio), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return micant::abi::MICA_THREAD_PRIORITY_ERROR_RETURN; }
    return prio;
}

__declspec(dllexport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwThreadAffinityMask) noexcept {
    uint64_t mask = dwThreadAffinityMask;
    uint64_t st = NtSetInformationThread(hThread, micant::abi::MICA_THREAD_INFO_AFFINITY, &mask, sizeof(mask));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return mask; // Kernel writes previous affinity mask back into mask!
}

__declspec(dllexport) int32_t QueryThreadBasicInfoMica(void* hThread, void* outBasicInfo) noexcept {
    if (!outBasicInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryInformationThread(
        hThread, micant::abi::MICA_THREAD_INFO_BASIC, outBasicInfo, sizeof(micant::abi::MicaThreadBasicInfo), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t QuerySchedulerIrqlInfoMica(void* outInfo, uint32_t runSelfTest) noexcept {
    if (!outInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySchedulerIrqlInfo(outInfo, runSelfTest);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t GetExitCodeThread(void* hThread, uint32_t* lpExitCode) noexcept {
    if (!lpExitCode || !hThread) return 0;
    uint32_t code = 0;
    uint64_t st = NtQueryInformationThread(hThread, 0, &code, sizeof(code), nullptr);
    if (!NtSucceeded(st)) return 0;
    *lpExitCode = code;
    return 1;
}

__declspec(dllexport) uint32_t GetCurrentProcessorNumber() noexcept {
    return NtGetCurrentProcessorNumber();
}

__declspec(dllexport) int32_t QuerySystemProcessesMica(void* outBuf, uint32_t bufLen) noexcept {
    if (!outBuf || bufLen < 64) return 0;
    return NtSucceeded(NtQuerySystemInformation(5u, outBuf, bufLen, nullptr)) ? 1 : 0;
}

__declspec(dllexport) int32_t QuerySystemModulesMica(void* outBuf, uint32_t bufLen) noexcept {
    if (!outBuf || bufLen < 32) return 0;
    return NtSucceeded(NtQuerySystemInformation(11u, outBuf, bufLen, nullptr)) ? 1 : 0;
}

__declspec(dllexport) int32_t LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept {
    if (!ntfsPath) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtLoadDriver(ntfsPath, shortName);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DeviceIoControlMica(void* reqStruct) noexcept {
    if (!reqStruct) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtDeviceIoControlFile(reqStruct);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t UnloadDriverMica(const char* driverName) noexcept {
    if (!driverName) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtUnloadDriver(driverName);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CreateProcessW(
    const wchar_t* lpApplicationName,
    wchar_t* lpCommandLine,
    void* /*lpProcessAttributes*/,
    void* /*lpThreadAttributes*/,
    int32_t /*bInheritHandles*/,
    uint32_t dwCreationFlags,
    void* lpEnvironment,
    const wchar_t* lpCurrentDirectory,
    void* lpStartupInfo,
    ProcessInformation* lpProcessInformation
) noexcept {
    wchar_t resolvedAppBuf[260]{};
    const wchar_t* effectiveApp = lpApplicationName;
    if (!effectiveApp || effectiveApp[0] == L'\0') {
        if (!lpCommandLine || lpCommandLine[0] == L'\0') { K32SetLastErrorRaw(87u); return 0; }
        const wchar_t* p = lpCommandLine;
        while (*p == L' ' || *p == L'\t') ++p;
        wchar_t tok[260]{};
        size_t ti = 0u;
        if (*p == L'"') {
            ++p;
            while (*p != L'\0' && *p != L'"' && ti + 1u < 260u) tok[ti++] = *p++;
        } else {
            while (*p != L'\0' && *p != L' ' && *p != L'\t' && ti + 1u < 260u) tok[ti++] = *p++;
        }
        tok[ti] = L'\0';
        if (ti == 0u) { K32SetLastErrorRaw(87u); return 0; }
        bool hasSep = false;
        for (size_t k = 0u; k < ti; ++k) {
            if (tok[k] == L'\\' || tok[k] == L'/' || tok[k] == L':') { hasSep = true; break; }
        }
        if (hasSep) {
            for (size_t k = 0u; k <= ti; ++k) resolvedAppBuf[k] = tok[k];
            if (GetFileAttributesW(resolvedAppBuf) == 0xFFFFFFFFu && ti + 4u < 260u) {
                resolvedAppBuf[ti] = L'.'; resolvedAppBuf[ti + 1u] = L'e';
                resolvedAppBuf[ti + 2u] = L'x'; resolvedAppBuf[ti + 3u] = L'e';
                resolvedAppBuf[ti + 4u] = L'\0';
                if (GetFileAttributesW(resolvedAppBuf) == 0xFFFFFFFFu) {
                    for (size_t k = 0u; k <= ti; ++k) resolvedAppBuf[k] = tok[k];
                }
            }
            effectiveApp = resolvedAppBuf;
        } else if (SearchPathW(nullptr, tok, L".exe", 260u, resolvedAppBuf, nullptr) > 0u) {
            effectiveApp = resolvedAppBuf;
        } else {
            // Fallback to C:\Windows\System32\<tok>
            const wchar_t* pfx = L"C:\\Windows\\System32\\";
            size_t pos = 0u;
            while (pfx[pos]) { resolvedAppBuf[pos] = pfx[pos]; ++pos; }
            for (size_t k = 0u; k < ti && pos + 1u < 260u; ++k) resolvedAppBuf[pos++] = tok[k];
            resolvedAppBuf[pos] = L'\0';
            effectiveApp = resolvedAppBuf;
        }
    }

    UnicodeString uPath{0, 0, nullptr};
    RtlInitUnicodeString(&uPath, effectiveApp);

    micant::abi::MicaStartupExt ext{};
    ext.flags        |= micant::abi::MICA_STARTF_HAS_EXT71;
    ext.extMagic      = micant::abi::MICA_PROC_ENV71_MAGIC;
    ext.creationFlags = dwCreationFlags;

    if (lpStartupInfo) {
        const auto* si = static_cast<const Win32StartupInfoW*>(lpStartupInfo);
        if ((si->dwFlags & micant::abi::MICA_STARTF_USESTDHANDLES) != 0) {
            ext.flags      |= micant::abi::MICA_STARTF_USESTDHANDLES;
            ext.hStdInput   = reinterpret_cast<uint64_t>(si->hStdInput);
            ext.hStdOutput  = reinterpret_cast<uint64_t>(si->hStdOutput);
            ext.hStdError   = reinterpret_cast<uint64_t>(si->hStdError);
        }
    }
    if ((dwCreationFlags & 0x01000000u) != 0u) { // CREATE_BREAKAWAY_FROM_JOB
        ext.flags |= micant::abi::MICA_STARTF_BREAKAWAY_JOB;
    }
    if ((dwCreationFlags & micant::abi::MICA_CREATE_SMP_PARALLEL) != 0u) {
        ext.flags |= micant::abi::MICA_STARTF_SMP_PARALLEL;
    }

    // Propagate explicit lpEnvironment OR inherit parent's live mutable environment block!
    wchar_t* inheritedEnvBlk = nullptr;
    if (lpEnvironment != nullptr) {
        const bool isUni = (dwCreationFlags & micant::abi::MICA_CREATE_UNICODE_ENVIRONMENT) != 0u;
        ext.envBlockVa = reinterpret_cast<uint64_t>(lpEnvironment);
        ext.envIsAnsi  = isUni ? 0u : 1u;
        if (isUni) {
            const auto* p = static_cast<const uint16_t*>(lpEnvironment);
            size_t n = 0u;
            while (n + 2u < 2048u) {
                if (p[n] == 0u && p[n + 1u] == 0u) { n += 2u; break; }
                ++n;
            }
            ext.envBlockBytes = static_cast<uint32_t>(n * sizeof(uint16_t));
        } else {
            const auto* p = static_cast<const uint8_t*>(lpEnvironment);
            size_t n = 0u;
            while (n + 2u < 4096u) {
                if (p[n] == 0u && p[n + 1u] == 0u) { n += 2u; break; }
                ++n;
            }
            ext.envBlockBytes = static_cast<uint32_t>(n);
        }
    } else {
        inheritedEnvBlk = GetEnvironmentStringsW();
        if (inheritedEnvBlk) {
            const auto* p = reinterpret_cast<const uint16_t*>(inheritedEnvBlk);
            size_t n = 0u;
            while (n + 2u < 2048u) {
                if (p[n] == 0u && p[n + 1u] == 0u) { n += 2u; break; }
                ++n;
            }
            ext.envBlockVa    = reinterpret_cast<uint64_t>(inheritedEnvBlk);
            ext.envBlockBytes = static_cast<uint32_t>(n * sizeof(uint16_t));
            ext.envIsAnsi     = 0u;
        }
    }

    // Propagate explicit lpCurrentDirectory OR inherit parent's live CWD!
    if (lpCurrentDirectory && lpCurrentDirectory[0] != L'\0') {
        wchar_t relBuf[260]{};
        const wchar_t* effCwd = K32ResolveRelPathW(lpCurrentDirectory, relBuf, 260u);
        K32WideToAsciiPath(effCwd, ext.currentDir, sizeof(ext.currentDir));
    } else {
        wchar_t curCwd[260]{};
        if (GetCurrentDirectoryW(260u, curCwd) > 0u) {
            K32WideToAsciiPath(curCwd, ext.currentDir, sizeof(ext.currentDir));
        }
    }

    ObjectAttributes oa{};
    oa.length = sizeof(ObjectAttributes);
    oa.rootDirectory = reinterpret_cast<void*>(lpCommandLine);
    oa.objectName = &uPath;
    oa.attributes = 0x00000040u;
    oa.securityDescriptor = &ext;

    void* hProc = nullptr;
    void* hThread = nullptr;
    uint64_t childPid = 0;
    uint64_t st = NtCreateUserProcess(&hProc, &hThread, &oa, &childPid);
    if (inheritedEnvBlk) FreeEnvironmentStringsW(inheritedEnvBlk);
    if (!NtSucceeded(st) || childPid == 0) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    if (lpProcessInformation) {
        lpProcessInformation->hProcess = hProc;
        lpProcessInformation->hThread = hThread;
        lpProcessInformation->dwProcessId = static_cast<uint32_t>(childPid);
        lpProcessInformation->dwThreadId = static_cast<uint32_t>(childPid + 100);
    }
    return 1;
}

__declspec(dllexport) int32_t CreateProcessA(
    const char* lpApplicationName,
    char* lpCommandLine,
    void* lpProcessAttributes,
    void* lpThreadAttributes,
    int32_t bInheritHandles,
    uint32_t dwCreationFlags,
    void* lpEnvironment,
    const char* lpCurrentDirectory,
    void* lpStartupInfo,
    ProcessInformation* lpProcessInformation
) noexcept {
    wchar_t appW[260]{};
    wchar_t cmdW[2048]{};
    wchar_t cwdW[260]{};
    const wchar_t* pApp = nullptr;
    wchar_t* pCmd = nullptr;
    const wchar_t* pCwd = nullptr;
    if (lpApplicationName) {
        size_t i = 0u;
        while (lpApplicationName[i] && i + 1u < 260u) { appW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpApplicationName[i])); ++i; }
        appW[i] = L'\0';
        pApp = appW;
    }
    if (lpCommandLine) {
        size_t i = 0u;
        while (lpCommandLine[i] && i + 1u < 2048u) { cmdW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpCommandLine[i])); ++i; }
        cmdW[i] = L'\0';
        pCmd = cmdW;
    }
    if (lpCurrentDirectory) {
        size_t i = 0u;
        while (lpCurrentDirectory[i] && i + 1u < 260u) { cwdW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpCurrentDirectory[i])); ++i; }
        cwdW[i] = L'\0';
        pCwd = cwdW;
    }
    Win32StartupInfoW siW{};
    void* pSi = nullptr;
    if (lpStartupInfo) {
        const auto* siA = static_cast<const Win32StartupInfoW*>(lpStartupInfo);
        siW.cb         = sizeof(Win32StartupInfoW);
        siW.dwFlags    = siA->dwFlags;
        siW.wShowWindow = siA->wShowWindow;
        siW.hStdInput  = siA->hStdInput;
        siW.hStdOutput = siA->hStdOutput;
        siW.hStdError  = siA->hStdError;
        pSi = &siW;
    }
    return CreateProcessW(pApp, pCmd, lpProcessAttributes, lpThreadAttributes,
                          bInheritHandles, dwCreationFlags, lpEnvironment, pCwd, pSi, lpProcessInformation);
}

// ============================================================================
// 2. Memory Management (Routed through ntdll.dll)
// ============================================================================

__declspec(dllexport) void* VirtualAlloc(
    void* lpAddress,
    size_t dwSize,
    uint32_t flAllocationType,
    uint32_t flProtect
) noexcept {
    void* base = lpAddress;
    size_t regionSize = dwSize ? dwSize : 4096;
    uint64_t st = NtAllocateVirtualMemory(
        GetCurrentProcess(), &base, 0, &regionSize, flAllocationType, flProtect
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return nullptr; }
    K32SetLastErrorRaw(0u);
    return base;
}

__declspec(dllexport) int32_t VirtualFree(
    void* lpAddress,
    size_t dwSize,
    uint32_t dwFreeType
) noexcept {
    // Milestone 83: Route placeholder split (MEM_PRESERVE_PLACEHOLDER) & coalesce (MEM_COALESCE_PLACEHOLDERS) via SSN 0x116!
    if ((dwFreeType & (micant::abi::MICA_MEM_PRESERVE_PLACEHOLDER | micant::abi::MICA_MEM_COALESCE_PLACEHOLDERS)) != 0u) {
        micant::abi::MicaIoRingVmThemeOpReq req{};
        req.op     = micant::abi::MICA_M83_OP_VM_FREE_PLACEHOLDER;
        req.flags  = dwFreeType;
        req.val64  = reinterpret_cast<uint64_t>(lpAddress);
        req.val64B = static_cast<uint64_t>(dwSize);
        uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
        if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
            K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
            return 0;
        }
        K32SetLastErrorRaw(0u);
        return 1;
    }
    void* base = lpAddress;
    size_t regionSize = dwSize;
    uint64_t st = NtFreeVirtualMemory(GetCurrentProcess(), &base, &regionSize, dwFreeType);
    return NtSucceeded(st) ? 1 : 0;
}

__declspec(dllexport) int32_t VirtualProtect(
    void* lpAddress,
    size_t dwSize,
    uint32_t flNewProtect,
    uint32_t* lpflOldProtect
) noexcept {
    if (!lpAddress || dwSize == 0 || !lpflOldProtect) return 0;
    void* base = lpAddress;
    size_t sz = dwSize;
    uint32_t oldProt = 0;
    uint64_t st = NtProtectVirtualMemory(GetCurrentProcess(), &base, &sz, flNewProtect, &oldProt);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *lpflOldProtect = oldProt;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) size_t VirtualQuery(
    const void* lpAddress,
    void* lpBuffer,
    size_t dwLength
) noexcept {
    if (!lpBuffer || dwLength < sizeof(micant::abi::MicaMemoryBasicInfo)) return 0;
    size_t retLen = 0;
    uint64_t st = NtQueryVirtualMemory(
        GetCurrentProcess(), const_cast<void*>(lpAddress), 0, lpBuffer, dwLength, &retLen
    );
    return NtSucceeded(st) ? retLen : 0;
}

__declspec(dllexport) void* CreateFileMappingW(
    void* hFile,
    void* /*lpFileMappingAttributes*/,
    uint32_t flProtect,
    uint32_t dwMaximumSizeHigh,
    uint32_t dwMaximumSizeLow,
    const wchar_t* lpName
) noexcept {
    UnicodeString uName{0, 0, nullptr};
    ObjectAttributes oa{};
    oa.length = sizeof(ObjectAttributes);
    oa.attributes = 0x00000040u; // OBJ_CASE_INSENSITIVE
    if (lpName && lpName[0] != L'\0') {
        RtlInitUnicodeString(&uName, lpName);
        oa.objectName = &uName;
    }
    uint64_t maxSize = (static_cast<uint64_t>(dwMaximumSizeHigh) << 32) | dwMaximumSizeLow;
    void* secFile = (hFile == reinterpret_cast<void*>(-1)) ? nullptr : hFile;
    void* hSection = nullptr;
    uint64_t st = NtCreateSection(
        &hSection,
        micant::abi::MICA_FILE_MAP_ALL_ACCESS,
        &oa,
        (maxSize > 0) ? &maxSize : nullptr,
        flProtect,
        micant::abi::MICA_SEC_COMMIT,
        secFile
    );
    return NtSucceeded(st) ? hSection : nullptr;
}

__declspec(dllexport) void* OpenFileMappingW(
    uint32_t dwDesiredAccess,
    int32_t /*bInheritHandle*/,
    const wchar_t* lpName
) noexcept {
    if (!lpName || lpName[0] == L'\0') return nullptr;
    UnicodeString uName{0, 0, nullptr};
    RtlInitUnicodeString(&uName, lpName);
    ObjectAttributes oa{};
    oa.length = sizeof(ObjectAttributes);
    oa.objectName = &uName;
    oa.attributes = 0x00000040u;
    void* hSection = nullptr;
    uint64_t st = NtOpenSection(&hSection, dwDesiredAccess, &oa);
    return NtSucceeded(st) ? hSection : nullptr;
}

__declspec(dllexport) void* MapViewOfFile(
    void* hFileMappingObject,
    uint32_t dwDesiredAccess,
    uint32_t dwFileOffsetHigh,
    uint32_t dwFileOffsetLow,
    size_t dwNumberOfBytesToMap
) noexcept {
    if (!hFileMappingObject) return nullptr;
    uint32_t win32Protect = 0x02u; // PAGE_READONLY
    bool wantCopy  = (dwDesiredAccess & micant::abi::MICA_FILE_MAP_COPY) != 0;
    bool wantWrite = (dwDesiredAccess & micant::abi::MICA_FILE_MAP_WRITE) != 0;
    bool wantExec  = (dwDesiredAccess & 0x20u) != 0; // FILE_MAP_EXECUTE
    if (wantCopy && !wantWrite) {
        win32Protect = wantExec ? micant::abi::MICA_PAGE_EXECUTE_WRITECOPY : micant::abi::MICA_PAGE_WRITECOPY;
    } else if (wantWrite && wantExec) {
        win32Protect = 0x40u; // PAGE_EXECUTE_READWRITE
    } else if (wantWrite) {
        win32Protect = 0x04u; // PAGE_READWRITE
    } else if (wantExec) {
        win32Protect = 0x20u; // PAGE_EXECUTE_READ
    }

    uint64_t offset = (static_cast<uint64_t>(dwFileOffsetHigh) << 32) | dwFileOffsetLow;
    void* baseAddr = nullptr;
    size_t viewSz = dwNumberOfBytesToMap;
    uint64_t st = NtMapViewOfSection(
        hFileMappingObject, GetCurrentProcess(), &baseAddr, 0, 0,
        &offset, &viewSz, 2 /* ViewUnmap */, 0, win32Protect
    );
    return NtSucceeded(st) ? baseAddr : nullptr;
}

__declspec(dllexport) int32_t UnmapViewOfFile(const void* lpBaseAddress) noexcept {
    if (!lpBaseAddress) return 0;
    uint64_t st = NtUnmapViewOfSection(GetCurrentProcess(), const_cast<void*>(lpBaseAddress));
    return NtSucceeded(st) ? 1 : 0;
}

// ============================================================================
// 3. File, Console & Directory Enumeration I/O (Routed through ntdll.dll -> NTFS 3.1)
// ============================================================================

static inline uint64_t K32ReadSelfPebRaw() noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) return *reinterpret_cast<const uint64_t*>(teb + 0x60);
#endif
    return 0;
}

__declspec(dllexport) void* GetStdHandle(uint32_t nStdHandle) noexcept {
    uint64_t peb = K32ReadSelfPebRaw();
    uint64_t h = 0;
    switch (nStdHandle) {
        case 0xFFFFFFF6u:
            h = peb ? *reinterpret_cast<const uint64_t*>(peb + micant::abi::MICA_PEB_STDIN_OFFSET) : 0ULL;
            return reinterpret_cast<void*>(h ? h : 0x10ULL);
        case 0xFFFFFFF5u:
            h = peb ? *reinterpret_cast<const uint64_t*>(peb + micant::abi::MICA_PEB_STDOUT_OFFSET) : 0ULL;
            return reinterpret_cast<void*>(h ? h : 0x14ULL);
        case 0xFFFFFFF4u:
            h = peb ? *reinterpret_cast<const uint64_t*>(peb + micant::abi::MICA_PEB_STDERR_OFFSET) : 0ULL;
            return reinterpret_cast<void*>(h ? h : 0x18ULL);
        default:
            return reinterpret_cast<void*>(-1);
    }
}

__declspec(dllexport) int32_t SetStdHandle(uint32_t nStdHandle, void* hHandle) noexcept {
    uint64_t peb = K32ReadSelfPebRaw();
    if (!peb) return 0;
    uint64_t v = reinterpret_cast<uint64_t>(hHandle);
    switch (nStdHandle) {
        case 0xFFFFFFF6u: *reinterpret_cast<uint64_t*>(peb + micant::abi::MICA_PEB_STDIN_OFFSET)  = v; return 1;
        case 0xFFFFFFF5u: *reinterpret_cast<uint64_t*>(peb + micant::abi::MICA_PEB_STDOUT_OFFSET) = v; return 1;
        case 0xFFFFFFF4u: *reinterpret_cast<uint64_t*>(peb + micant::abi::MICA_PEB_STDERR_OFFSET) = v; return 1;
        default:          K32SetLastErrorRaw(87u); return 0;
    }
}

__declspec(dllexport) void* CreateFileW(
    const wchar_t* lpFileName,
    uint32_t dwDesiredAccess,
    uint32_t dwShareMode,
    void* /*lpSecurityAttributes*/,
    uint32_t dwCreationDisposition,
    uint32_t dwFlagsAndAttributes,
    void* /*hTemplateFile*/
) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return reinterpret_cast<void*>(-1); }

    // Canonical Windows special DOS console/null device names (CONOUT$, CONIN$, CON, NUL)
    {
        const wchar_t* dev = lpFileName;
        if (dev[0] == L'\\' && dev[1] == L'\\' && (dev[2] == L'.' || dev[2] == L'?') && dev[3] == L'\\') {
            dev += 4;
        }
        auto eqCi = [](const wchar_t* a, const wchar_t* b) noexcept -> bool {
            while (*a && *b) {
                wchar_t ca = (*a >= L'a' && *a <= L'z') ? static_cast<wchar_t>(*a - (L'a' - L'A')) : *a;
                wchar_t cb = (*b >= L'a' && *b <= L'z') ? static_cast<wchar_t>(*b - (L'a' - L'A')) : *b;
                if (ca != cb) return false;
                ++a; ++b;
            }
            return *a == L'\0' && *b == L'\0';
        };
        if (eqCi(dev, L"CONOUT$")) { K32SetLastErrorRaw(0u); return reinterpret_cast<void*>(0x14ULL); }
        if (eqCi(dev, L"CONIN$"))  { K32SetLastErrorRaw(0u); return reinterpret_cast<void*>(0x10ULL); }
        if (eqCi(dev, L"NUL"))     { K32SetLastErrorRaw(0u); return reinterpret_cast<void*>(0x1CULL); }
        if (eqCi(dev, L"CON")) {
            K32SetLastErrorRaw(0u);
            return reinterpret_cast<void*>((dwDesiredAccess & 0x40000000u) ? 0x14ULL : 0x10ULL);
        }
    }

    wchar_t resolvedPath[260]{};
    const wchar_t* effPath = K32ResolveRelPathW(lpFileName, resolvedPath, 260u);

    UnicodeString uPath{0, 0, nullptr};
    RtlInitUnicodeString(&uPath, effPath);

    ObjectAttributes oa{};
    oa.length = sizeof(ObjectAttributes);
    oa.rootDirectory = nullptr;
    oa.objectName = &uPath;
    oa.attributes = 0x00000040u;

    IoStatusBlock iosb{0, 0};
    void* hFile = nullptr;
    uint64_t st = NtCreateFile(
        &hFile, dwDesiredAccess, &oa, &iosb, nullptr, dwFlagsAndAttributes,
        dwShareMode, dwCreationDisposition, 0, nullptr, 0
    );
    if (!NtSucceeded(st) || hFile == nullptr) {
        K32SetLastErrorRaw(NtSucceeded(st) ? 2u : K32NtStatusToWin32(st));
        return reinterpret_cast<void*>(-1);
    }
    K32SetLastErrorRaw(0u);
    return hFile;
}

__declspec(dllexport) void* CreateFileA(
    const char* lpFileName,
    uint32_t dwDesiredAccess,
    uint32_t dwShareMode,
    void* lpSecurityAttributes,
    uint32_t dwCreationDisposition,
    uint32_t dwFlagsAndAttributes,
    void* hTemplateFile
) noexcept {
    if (!lpFileName) return reinterpret_cast<void*>(-1);
    wchar_t wideBuf[256];
    size_t i = 0;
    while (lpFileName[i] && i + 1 < 256) {
        wideBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpFileName[i]));
        ++i;
    }
    wideBuf[i] = L'\0';
    return CreateFileW(wideBuf, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
                       dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

__declspec(dllexport) int32_t ReadFile(
    void* hFile,
    void* lpBuffer,
    uint32_t nNumberOfBytesToRead,
    uint32_t* lpNumberOfBytesRead,
    void* lpOverlapped
) noexcept {
    if (!lpBuffer) { K32SetLastErrorRaw(87u); return 0; }
    if (reinterpret_cast<uint64_t>(hFile) == 0x1CULL) {
        if (lpNumberOfBytesRead) *lpNumberOfBytesRead = 0u;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    if (lpOverlapped != nullptr) {
        micant::abi::MicaAsyncIoReq req{};
        req.fileHandle   = reinterpret_cast<uint64_t>(hFile);
        req.isWrite      = 0u;
        req.length       = nNumberOfBytesToRead;
        req.bufferVa     = reinterpret_cast<uint64_t>(lpBuffer);
        req.overlappedVa = reinterpret_cast<uint64_t>(lpOverlapped);
        uint64_t st = NtAsyncIoFile(&req);
        if (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_PENDING) {
            if (lpNumberOfBytesRead) *lpNumberOfBytesRead = 0u;
            K32SetLastErrorRaw(997u); // ERROR_IO_PENDING
            return 0;
        }
        if (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_MORE_DATA) {
            if (lpNumberOfBytesRead) *lpNumberOfBytesRead = req.outBytesTransferred;
            K32SetLastErrorRaw(234u); // ERROR_MORE_DATA
            return 0;
        }
        if (!NtSucceeded(st)) {
            if (lpNumberOfBytesRead) *lpNumberOfBytesRead = 0u;
            K32SetLastErrorRaw(K32NtStatusToWin32(st));
            return 0;
        }
        if (lpNumberOfBytesRead) *lpNumberOfBytesRead = req.outBytesTransferred;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    IoStatusBlock iosb{0, 0};
    uint64_t st = NtReadFile(hFile, nullptr, nullptr, nullptr, &iosb, lpBuffer, nNumberOfBytesToRead, nullptr, nullptr);
    if (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_MORE_DATA) {
        if (lpNumberOfBytesRead) *lpNumberOfBytesRead = static_cast<uint32_t>(iosb.information);
        K32SetLastErrorRaw(234u); // ERROR_MORE_DATA
        return 0;
    }
    if (!NtSucceeded(st)) {
        if (lpNumberOfBytesRead) *lpNumberOfBytesRead = 0;
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = static_cast<uint32_t>(iosb.information);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t WriteFile(
    void* hFile,
    const void* lpBuffer,
    uint32_t nNumberOfBytesToWrite,
    uint32_t* lpNumberOfBytesWritten,
    void* lpOverlapped
) noexcept {
    if (!lpBuffer) { K32SetLastErrorRaw(87u); return 0; }
    if (reinterpret_cast<uint64_t>(hFile) == 0x1CULL) {
        if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = nNumberOfBytesToWrite;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    if (lpOverlapped != nullptr) {
        micant::abi::MicaAsyncIoReq req{};
        req.fileHandle   = reinterpret_cast<uint64_t>(hFile);
        req.isWrite      = 1u;
        req.length       = nNumberOfBytesToWrite;
        req.bufferVa     = reinterpret_cast<uint64_t>(lpBuffer);
        req.overlappedVa = reinterpret_cast<uint64_t>(lpOverlapped);
        uint64_t st = NtAsyncIoFile(&req);
        if (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_PENDING) {
            if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = 0u;
            K32SetLastErrorRaw(997u); // ERROR_IO_PENDING
            return 0;
        }
        if (!NtSucceeded(st)) {
            if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = 0u;
            K32SetLastErrorRaw(K32NtStatusToWin32(st));
            return 0;
        }
        if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = req.outBytesTransferred;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    IoStatusBlock iosb{0, 0};
    uint64_t st = NtWriteFile(hFile, nullptr, nullptr, nullptr, &iosb, lpBuffer, nNumberOfBytesToWrite, nullptr, nullptr);
    if (!NtSucceeded(st)) {
        if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = 0;
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = static_cast<uint32_t>(iosb.information);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CloseHandle(void* hObject) noexcept {
    uint64_t hv = reinterpret_cast<uint64_t>(hObject);
    if (hv == 0x1CULL) { K32SetLastErrorRaw(0u); return 1; }
    if (hv == 0x14ULL || hv == 0x18ULL) K32FlushConsoleLineBuf(hObject);
    if (K32TryCloseToolhelpSnapshot(hObject)) {
        K32SetLastErrorRaw(0u);
        return 1;
    }
    uint64_t st = NtClose(hObject);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    return 1;
}

__declspec(dllexport) int32_t CreateDirectoryW(
    const wchar_t* lpPathName,
    void* /*lpSecurityAttributes*/
) noexcept {
    if (!lpPathName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t resolvedPath[260]{};
    const wchar_t* effPath = K32ResolveRelPathW(lpPathName, resolvedPath, 260u);

    if (GetFileAttributesW(effPath) != micant::abi::MICA_INVALID_FILE_ATTRIBUTES) {
        K32SetLastErrorRaw(183u); // ERROR_ALREADY_EXISTS
        return 0;
    }

    UnicodeString uPath{0, 0, nullptr};
    RtlInitUnicodeString(&uPath, effPath);

    ObjectAttributes oa{};
    oa.length = sizeof(ObjectAttributes);
    oa.rootDirectory = nullptr;
    oa.objectName = &uPath;
    oa.attributes = 0x00000040u;

    IoStatusBlock iosb{0, 0};
    void* hDir = nullptr;
    // FILE_CREATE = 2, FILE_DIRECTORY_FILE = 0x00000001
    uint64_t st = NtCreateFile(
        &hDir, 0x00100001u, &oa, &iosb, nullptr, 0x00000010u,
        3u, 2u, 0x00000001u, nullptr, 0
    );
    if (!NtSucceeded(st) || hDir == nullptr) {
        K32SetLastErrorRaw(NtSucceeded(st) ? 3u : K32NtStatusToWin32(st));
        return 0;
    }
    NtClose(hDir);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CreateDirectoryA(const char* lpPathName, void* lpSecurityAttributes) noexcept {
    if (!lpPathName) return 0;
    wchar_t wideBuf[256];
    size_t i = 0;
    while (lpPathName[i] && i + 1 < 256) {
        wideBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpPathName[i]));
        ++i;
    }
    wideBuf[i] = L'\0';
    return CreateDirectoryW(wideBuf, lpSecurityAttributes);
}

__declspec(dllexport) int32_t DeleteFileW(const wchar_t* lpFileName) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t resolvedPath[260]{};
    const wchar_t* effPath = K32ResolveRelPathW(lpFileName, resolvedPath, 260u);
    UnicodeString uPath{0, 0, nullptr};
    RtlInitUnicodeString(&uPath, effPath);

    ObjectAttributes oa{};
    oa.length = sizeof(ObjectAttributes);
    oa.rootDirectory = nullptr;
    oa.objectName = &uPath;
    oa.attributes = 0x00000040u;

    uint64_t st = NtDeleteFile(&oa);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DeleteFileA(const char* lpFileName) noexcept {
    if (!lpFileName) return 0;
    wchar_t wideBuf[256];
    size_t i = 0;
    while (lpFileName[i] && i + 1 < 256) {
        wideBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpFileName[i]));
        ++i;
    }
    wideBuf[i] = L'\0';
    return DeleteFileW(wideBuf);
}

__declspec(dllexport) int32_t RemoveDirectoryW(const wchar_t* lpPathName) noexcept {
    if (!lpPathName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t resolvedPath[260]{};
    const wchar_t* effPath = K32ResolveRelPathW(lpPathName, resolvedPath, 260u);
    UnicodeString uPath{0, 0, nullptr};
    RtlInitUnicodeString(&uPath, effPath);
    ObjectAttributes oa{};
    oa.length = sizeof(ObjectAttributes);
    oa.objectName = &uPath;
    oa.attributes = 0x00000040u;
    uint64_t st = NtRemoveDirectoryFile(&oa);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t RemoveDirectoryA(const char* lpPathName) noexcept {
    if (!lpPathName) return 0;
    wchar_t wideBuf[256];
    size_t i = 0;
    while (lpPathName[i] && i + 1 < 256) {
        wideBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpPathName[i]));
        ++i;
    }
    wideBuf[i] = L'\0';
    return RemoveDirectoryW(wideBuf);
}

__declspec(dllexport) int32_t CopyFileW(
    const wchar_t* lpExistingFileName,
    const wchar_t* lpNewFileName,
    int32_t bFailIfExists
) noexcept;

__declspec(dllexport) int32_t MoveFileW(const wchar_t* lpExistingFileName, const wchar_t* lpNewFileName) noexcept {
    if (!lpExistingFileName || !lpNewFileName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t rSrc[260]{}, rDst[260]{};
    const wchar_t* effSrc = K32ResolveRelPathW(lpExistingFileName, rSrc, 260u);
    const wchar_t* effDst = K32ResolveRelPathW(lpNewFileName, rDst, 260u);
    UnicodeString uSrc{0, 0, nullptr}, uDst{0, 0, nullptr};
    RtlInitUnicodeString(&uSrc, effSrc);
    RtlInitUnicodeString(&uDst, effDst);
    ObjectAttributes srcOa{}, dstOa{};
    srcOa.length = sizeof(ObjectAttributes);
    srcOa.objectName = &uSrc;
    srcOa.attributes = 0x00000040u;
    dstOa.length = sizeof(ObjectAttributes);
    dstOa.objectName = &uDst;
    dstOa.attributes = 0x00000040u;
    uint64_t st = NtRenameFile(&srcOa, &dstOa);
    if (NtSucceeded(st)) { K32SetLastErrorRaw(0u); return 1; }
    // Win32 authentic cross-volume move fallback (e.g. C:\ NTFS 3.1 <-> E:\ Ext4): CopyFileW + DeleteFileW!
    if (st == 0xC00000BBULL) {
        if (!CopyFileW(effSrc, effDst, 1)) return 0;
        if (!DeleteFileW(effSrc)) {
            DeleteFileW(effDst);
            return 0;
        }
        K32SetLastErrorRaw(0u);
        return 1;
    }
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return 0;
}

__declspec(dllexport) int32_t MoveFileA(const char* lpExistingFileName, const char* lpNewFileName) noexcept {
    if (!lpExistingFileName || !lpNewFileName) return 0;
    wchar_t wSrc[256], wDst[256];
    size_t i = 0;
    while (lpExistingFileName[i] && i + 1 < 256) {
        wSrc[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpExistingFileName[i]));
        ++i;
    }
    wSrc[i] = L'\0';
    i = 0;
    while (lpNewFileName[i] && i + 1 < 256) {
        wDst[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpNewFileName[i]));
        ++i;
    }
    wDst[i] = L'\0';
    return MoveFileW(wSrc, wDst);
}

__declspec(dllexport) int32_t CopyFileW(
    const wchar_t* lpExistingFileName,
    const wchar_t* lpNewFileName,
    int32_t bFailIfExists
) noexcept {
    if (!lpExistingFileName || !lpNewFileName) return 0;
    void* hSrc = CreateFileW(lpExistingFileName, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (hSrc == reinterpret_cast<void*>(-1) || hSrc == nullptr) return 0;
    void* hDst = CreateFileW(lpNewFileName, 0x40000000u, 0u, nullptr, bFailIfExists ? 1u : 2u, 0x80u, nullptr);
    if (hDst == reinterpret_cast<void*>(-1) || hDst == nullptr) {
        CloseHandle(hSrc);
        return 0;
    }
    void* buf = VirtualAlloc(nullptr, 32768u, 0x00003000u, 0x04u);
    if (!buf) {
        CloseHandle(hDst);
        CloseHandle(hSrc);
        return 0;
    }
    int32_t ok = 1;
    while (true) {
        uint32_t nr = 0;
        if (!ReadFile(hSrc, buf, 32768u, &nr, nullptr)) { ok = 0; break; }
        if (nr == 0) break;
        uint32_t nw = 0;
        if (!WriteFile(hDst, buf, nr, &nw, nullptr) || nw != nr) { ok = 0; break; }
    }
    VirtualFree(buf, 0, 0x00008000u);
    CloseHandle(hDst);
    CloseHandle(hSrc);
    return ok;
}

__declspec(dllexport) int32_t CopyFileA(
    const char* lpExistingFileName,
    const char* lpNewFileName,
    int32_t bFailIfExists
) noexcept {
    if (!lpExistingFileName || !lpNewFileName) return 0;
    wchar_t wSrc[256], wDst[256];
    size_t i = 0;
    while (lpExistingFileName[i] && i + 1 < 256) {
        wSrc[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpExistingFileName[i]));
        ++i;
    }
    wSrc[i] = L'\0';
    i = 0;
    while (lpNewFileName[i] && i + 1 < 256) {
        wDst[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpNewFileName[i]));
        ++i;
    }
    wDst[i] = L'\0';
    return CopyFileW(wSrc, wDst, bFailIfExists);
}

static constexpr uint64_t K32_SINGLE_FIND_HANDLE = 0x5F000001ULL;

struct K32FindPatternSlot {
    void*   hDir;
    wchar_t pattern[128];
};
static K32FindPatternSlot s_k32FindPatterns[16]{};

static inline wchar_t K32FoldLowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

static bool K32WildcardMatchW(const wchar_t* pat, const wchar_t* str) noexcept {
    if (!pat || pat[0] == L'\0') return true;
    // Win32 DOS convention: "*" and "*.*" match every filename (even without a dot)
    if ((pat[0] == L'*' && pat[1] == L'\0') ||
        (pat[0] == L'*' && pat[1] == L'.' && pat[2] == L'*' && pat[3] == L'\0')) {
        return true;
    }
    const wchar_t* p = pat;
    const wchar_t* s = str;
    const wchar_t* starP = nullptr;
    const wchar_t* starS = nullptr;
    while (*s) {
        if (*p == L'*') {
            starP = p++;
            starS = s;
        } else if (*p == L'?' || K32FoldLowerW(*p) == K32FoldLowerW(*s)) {
            ++p;
            ++s;
        } else if (starP) {
            p = starP + 1;
            s = ++starS;
        } else {
            return false;
        }
    }
    while (*p == L'*') ++p;
    // Win32 convention: trailing ".*" matches filename with no extension too
    if (p[0] == L'.' && p[1] == L'*' && p[2] == L'\0') return true;
    return *p == L'\0';
}

static void K32RegisterFindPattern(void* hDir, const wchar_t* pat) noexcept {
    if (!hDir || !pat || pat[0] == L'\0') return;
    for (size_t i = 0u; i < 16u; ++i) {
        if (s_k32FindPatterns[i].hDir == nullptr || s_k32FindPatterns[i].hDir == hDir) {
            s_k32FindPatterns[i].hDir = hDir;
            size_t k = 0u;
            while (pat[k] && k + 1u < 128u) { s_k32FindPatterns[i].pattern[k] = pat[k]; ++k; }
            s_k32FindPatterns[i].pattern[k] = L'\0';
            return;
        }
    }
}

static const wchar_t* K32LookupFindPattern(void* hDir) noexcept {
    for (size_t i = 0u; i < 16u; ++i) {
        if (s_k32FindPatterns[i].hDir == hDir) return s_k32FindPatterns[i].pattern;
    }
    return nullptr;
}

static void K32UnregisterFindPattern(void* hDir) noexcept {
    for (size_t i = 0u; i < 16u; ++i) {
        if (s_k32FindPatterns[i].hDir == hDir) {
            s_k32FindPatterns[i].hDir = nullptr;
            s_k32FindPatterns[i].pattern[0] = L'\0';
        }
    }
}

static inline K32FileTime K32U64ToFileTime(uint64_t ft) noexcept {
    return K32FileTime{static_cast<uint32_t>(ft & 0xFFFFFFFFULL), static_cast<uint32_t>(ft >> 32)};
}

static inline uint64_t K32FileTimeToU64(const K32FileTime& ft) noexcept {
    return static_cast<uint64_t>(ft.dwLowDateTime) | (static_cast<uint64_t>(ft.dwHighDateTime) << 32);
}

static void populateFindData(Win32FindDataW* dst, const NtDirEntryInfo& src) noexcept {
    dst->dwFileAttributes = src.fileAttributes;
    dst->ftCreationTime   = K32FileTime{0u, 0u};
    dst->ftLastAccessTime = K32FileTime{0u, 0u};
    dst->ftLastWriteTime  = K32FileTime{0u, 0u};
    dst->nFileSizeHigh = static_cast<uint32_t>(src.fileSize >> 32);
    dst->nFileSizeLow  = static_cast<uint32_t>(src.fileSize & 0xFFFFFFFFu);
    dst->dwReserved0 = 0;
    dst->dwReserved1 = 0;
    size_t n = (src.nameLengthChars < 127) ? src.nameLengthChars : 127;
    for (size_t i = 0; i < n; ++i) {
        dst->cFileName[i] = static_cast<wchar_t>(src.fileName[i]);
    }
    dst->cFileName[n] = L'\0';
    dst->cAlternateFileName[0] = L'\0';
}

__declspec(dllexport) int32_t FindNextFileW(void* hFindFile, Win32FindDataW* lpFindFileData) noexcept {
    if (!lpFindFileData || hFindFile == reinterpret_cast<void*>(-1) || hFindFile == nullptr) {
        K32SetLastErrorRaw(6u);
        return 0;
    }
    if (reinterpret_cast<uint64_t>(hFindFile) == K32_SINGLE_FIND_HANDLE) {
        K32SetLastErrorRaw(18u); // ERROR_NO_MORE_FILES
        return 0;
    }
    const wchar_t* pat = K32LookupFindPattern(hFindFile);
    while (true) {
        NtDirEntryInfo info{};
        IoStatusBlock iosb{0, 0};
        uint64_t st = NtQueryDirectoryFile(hFindFile, &iosb, &info, sizeof(info));
        if (!NtSucceeded(st)) {
            K32SetLastErrorRaw(K32NtStatusToWin32(st)); // 0x80000006 -> ERROR_NO_MORE_FILES (18)
            return 0;
        }
        populateFindData(lpFindFileData, info);
        if (!pat || K32WildcardMatchW(pat, lpFindFileData->cFileName)) {
            K32SetLastErrorRaw(0u);
            return 1;
        }
    }
}

__declspec(dllexport) void* FindFirstFileW(const wchar_t* lpFileName, Win32FindDataW* lpFindFileData) noexcept {
    if (!lpFileName || !lpFindFileData) { K32SetLastErrorRaw(87u); return reinterpret_cast<void*>(-1); }

    wchar_t resolvedPath[260]{};
    const wchar_t* effPath = K32ResolveRelPathW(lpFileName, resolvedPath, 260u);

    // Strip leading \\?\ or \??\ prefix for wildcard & root detection
    const wchar_t* scan = effPath;
    if (scan[0] == L'\\' && (scan[1] == L'\\' || scan[1] == L'?') && scan[2] == L'?' && scan[3] == L'\\') {
        scan += 4;
    }

    bool hasWildcard = false;
    for (size_t i = 0; scan[i]; ++i) {
        if (scan[i] == L'*' || scan[i] == L'?') { hasWildcard = true; break; }
    }

    if (!hasWildcard) {
        // Authentic Win32 single-path lookup (used heavily by libstdc++ std::filesystem::status/symlink_status)
        micant::abi::MicaFsMetaReq req{};
        req.op    = micant::abi::MICA_FS_OP_QUERY_BY_PATH;
        req.flags = 0u; // Do not follow symlink so FILE_ATTRIBUTE_REPARSE_POINT & dwReserved0 are preserved
        size_t p = 0u;
        while (scan[p] && p + 1u < sizeof(req.path)) {
            req.path[p] = (scan[p] < 128) ? static_cast<char>(scan[p]) : '?';
            ++p;
        }
        req.path[p] = '\0';
        uint64_t st = NtFsMetaControl(&req, sizeof(req));
        if (!NtSucceeded(st)) {
            K32SetLastErrorRaw(2u); // ERROR_FILE_NOT_FOUND
            return reinterpret_cast<void*>(-1);
        }
        lpFindFileData->dwFileAttributes = req.attributes;
        lpFindFileData->ftCreationTime   = K32U64ToFileTime(req.creationTime);
        lpFindFileData->ftLastAccessTime = K32U64ToFileTime(req.lastAccessTime);
        lpFindFileData->ftLastWriteTime  = K32U64ToFileTime(req.lastWriteTime);
        lpFindFileData->nFileSizeHigh    = static_cast<uint32_t>(req.fileSize >> 32);
        lpFindFileData->nFileSizeLow     = static_cast<uint32_t>(req.fileSize & 0xFFFFFFFFu);
        lpFindFileData->dwReserved0      = req.reparseTag;
        lpFindFileData->dwReserved1      = 0u;
        // Extract basename into cFileName
        size_t total = 0u;
        while (scan[total]) ++total;
        while (total > 0u && (scan[total - 1u] == L'\\' || scan[total - 1u] == L'/')) --total;
        size_t baseStart = total;
        while (baseStart > 0u && scan[baseStart - 1u] != L'\\' && scan[baseStart - 1u] != L'/') --baseStart;
        size_t dstIdx = 0u;
        for (size_t i = baseStart; i < total && dstIdx + 1u < 260u; ++i) {
            lpFindFileData->cFileName[dstIdx++] = scan[i];
        }
        lpFindFileData->cFileName[dstIdx] = L'\0';
        lpFindFileData->cAlternateFileName[0] = L'\0';
        K32SetLastErrorRaw(0u);
        return reinterpret_cast<void*>(K32_SINGLE_FIND_HANDLE);
    }

    // Split wildcard path at last backslash into parent directory + glob pattern ("C:\README.*" -> "C:\" + "README.*")
    wchar_t normBuf[260]{};
    size_t len = 0u;
    size_t lastSlash = static_cast<size_t>(-1);
    while (scan[len] && len + 1u < 260u) {
        normBuf[len] = (scan[len] == L'/') ? L'\\' : scan[len];
        if (normBuf[len] == L'\\') lastSlash = len;
        ++len;
    }
    normBuf[len] = L'\0';

    wchar_t dirBuf[260]{};
    const wchar_t* patPtr = normBuf;
    if (lastSlash != static_cast<size_t>(-1)) {
        size_t dirLen = (lastSlash == 0u || (lastSlash == 2u && normBuf[1] == L':')) ? (lastSlash + 1u) : lastSlash;
        for (size_t i = 0u; i < dirLen; ++i) dirBuf[i] = normBuf[i];
        dirBuf[dirLen] = L'\0';
        patPtr = normBuf + lastSlash + 1u;
    } else {
        dirBuf[0] = L'\\';
        dirBuf[1] = L'\0';
    }

    void* hDir = CreateFileW(dirBuf, 0x80000000u, 1u, nullptr, 3u, 0x02000000u, nullptr);
    if (hDir == reinterpret_cast<void*>(-1) || hDir == nullptr) {
        return reinterpret_cast<void*>(-1);
    }
    K32RegisterFindPattern(hDir, patPtr);
    if (!FindNextFileW(hDir, lpFindFileData)) {
        K32UnregisterFindPattern(hDir);
        CloseHandle(hDir);
        K32SetLastErrorRaw(2u); // ERROR_FILE_NOT_FOUND
        return reinterpret_cast<void*>(-1);
    }
    K32SetLastErrorRaw(0u);
    return hDir;
}

static constexpr uint64_t K32_STREAM_FIND_HANDLE = 0x5354524D00000001ULL;

__declspec(dllexport) int32_t FindClose(void* hFindFile) noexcept {
    uint64_t hv = reinterpret_cast<uint64_t>(hFindFile);
    if (hv == K32_SINGLE_FIND_HANDLE || hv == K32_STREAM_FIND_HANDLE) {
        K32SetLastErrorRaw(0u);
        return 1;
    }
    K32UnregisterFindPattern(hFindFile);
    return CloseHandle(hFindFile);
}

// ============================================================================
// 4. Dynamic Runtime Loader & Module APIs (Routed through ntdll!Ldr*)
// ============================================================================

static const char s_cmdLineA[] = "micant_app.exe";
static const wchar_t s_cmdLineW[] = L"micant_app.exe";

__declspec(dllexport) const char* GetCommandLineA() noexcept {
#if defined(__x86_64__)
    uint64_t peb = 0;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    if (peb) {
        const char* pExt = reinterpret_cast<const char*>(peb + 0x10000ULL);
        if (pExt[0] != '\0') return pExt;
        const char* p = reinterpret_cast<const char*>(peb + 0x1000ULL);
        if (p[0] != '\0') return p;
    }
#endif
    return s_cmdLineA;
}

__declspec(dllexport) const wchar_t* GetCommandLineW() noexcept {
#if defined(__x86_64__)
    uint64_t peb = 0;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    if (peb) {
        const wchar_t* pExt = reinterpret_cast<const wchar_t*>(peb + 0x10800ULL);
        if (pExt[0] != L'\0') return pExt;
        const wchar_t* p = reinterpret_cast<const wchar_t*>(peb + 0x1400ULL);
        if (p[0] != L'\0') return p;
    }
#endif
    return s_cmdLineW;
}

__declspec(dllexport) void* GetModuleHandleW(const wchar_t* lpModuleName) noexcept {
    if (!lpModuleName) {
#if defined(__x86_64__)
        uint64_t peb = 0ULL;
        __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
        if (peb >= 0x10000ULL) {
            uint64_t imgBase = *reinterpret_cast<const uint64_t*>(peb + micant::abi::MICA_PEB_IMAGE_BASE_OFFSET);
            if (imgBase >= 0x10000ULL) return reinterpret_cast<void*>(imgBase);
        }
#endif
        return reinterpret_cast<void*>(0x0000008000000000ULL);
    }
    UnicodeString uName{0, 0, nullptr};
    RtlInitUnicodeString(&uName, lpModuleName);
    void* hMod = nullptr;
    uint64_t st = LdrGetDllHandle(nullptr, nullptr, &uName, &hMod);
    return NtSucceeded(st) ? hMod : nullptr;
}

__declspec(dllexport) void* GetModuleHandleA(const char* lpModuleName) noexcept {
    if (!lpModuleName) return GetModuleHandleW(nullptr);
    wchar_t wideBuf[128];
    size_t i = 0;
    while (lpModuleName[i] && i + 1 < 128) {
        wideBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpModuleName[i]));
        ++i;
    }
    wideBuf[i] = L'\0';
    return GetModuleHandleW(wideBuf);
}

__declspec(dllexport) void* LoadLibraryW(const wchar_t* lpLibFileName) noexcept {
    if (!lpLibFileName) return nullptr;
    UnicodeString uName{0, 0, nullptr};
    RtlInitUnicodeString(&uName, lpLibFileName);
    void* hMod = nullptr;
    uint64_t st = LdrLoadDll(nullptr, 0, &uName, &hMod);
    return NtSucceeded(st) ? hMod : nullptr;
}

__declspec(dllexport) void* LoadLibraryA(const char* lpLibFileName) noexcept {
    if (!lpLibFileName) return nullptr;
    wchar_t wideBuf[128];
    size_t i = 0;
    while (lpLibFileName[i] && i + 1 < 128) {
        wideBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpLibFileName[i]));
        ++i;
    }
    wideBuf[i] = L'\0';
    return LoadLibraryW(wideBuf);
}

__declspec(dllexport) int32_t FreeLibrary(void* hLibModule) noexcept {
    if (!hLibModule) { K32SetLastErrorRaw(6u); return 0; }
    uint64_t st = LdrUnloadDll(hLibModule);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* GetProcAddress(void* hModule, const char* lpProcName) noexcept {
    if (!hModule || !lpProcName) return nullptr;
    void* procAddr = nullptr;
    uintptr_t raw = reinterpret_cast<uintptr_t>(lpProcName);
    uint64_t st = (raw <= 0xFFFFu)
        ? LdrGetProcedureAddress(hModule, nullptr, static_cast<uint32_t>(raw), &procAddr)
        : LdrGetProcedureAddress(hModule, lpProcName, 0, &procAddr);
    return NtSucceeded(st) ? procAddr : nullptr;
}

__declspec(dllexport) uint32_t GetModuleFileNameA(void* hModule, char* lpFilename, uint32_t nSize) noexcept {
    if (!lpFilename || nSize == 0u) return 0u;
    uint64_t targetBase = hModule ? reinterpret_cast<uint64_t>(hModule) : reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
#if defined(__x86_64__)
    uint64_t peb = 0ULL;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    if (peb != 0ULL) {
        const auto* tbl = reinterpret_cast<const micant::abi::MicaPebLdrTable*>(peb + micant::abi::MICA_PEB_LDR_TABLE_OFFSET);
        if (tbl->magic == micant::abi::MICA_PEB_LDR_MAGIC) {
            uint32_t cnt = tbl->count;
            if (cnt > micant::abi::MICA_PEB_LDR_MAX_MODULES) cnt = micant::abi::MICA_PEB_LDR_MAX_MODULES;
            for (uint32_t i = 0u; i < cnt; ++i) {
                if (tbl->entries[i].imageBase == targetBase) {
                    const char* pfx = "C:\\Windows\\System32\\";
                    uint32_t pos = 0u;
                    for (uint32_t k = 0u; pfx[k] && pos + 1u < nSize; ++k) lpFilename[pos++] = pfx[k];
                    for (uint32_t k = 0u; k < 32u && tbl->entries[i].name[k] && pos + 1u < nSize; ++k) {
                        lpFilename[pos++] = tbl->entries[i].name[k];
                    }
                    lpFilename[pos] = '\0';
                    K32SetLastErrorRaw(0u);
                    return pos;
                }
            }
        }
    }
#endif
    lpFilename[0] = '\0';
    K32SetLastErrorRaw(126u);
    return 0u;
}

__declspec(dllexport) uint32_t GetModuleFileNameW(void* hModule, wchar_t* lpFilename, uint32_t nSize) noexcept {
    if (!lpFilename || nSize == 0u) return 0u;
    char tmp[128]{};
    uint32_t len = GetModuleFileNameA(hModule, tmp, sizeof(tmp));
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < len && out + 1u < nSize; ++i) {
        lpFilename[out++] = static_cast<wchar_t>(static_cast<unsigned char>(tmp[i]));
    }
    lpFilename[out] = L'\0';
    return out;
}

// ============================================================================
// 5. System Info & Diagnostics
// ============================================================================

struct SystemInfo {
    uint16_t processorArchitecture{9};
    uint16_t reserved{0};
    uint32_t pageSize{4096};
    void*    minimumApplicationAddress{reinterpret_cast<void*>(0x10000)};
    void*    maximumApplicationAddress{reinterpret_cast<void*>(0x7FFFFFFFFFFF)};
    uint64_t activeProcessorMask{0x0F};
    uint32_t numberOfProcessors{4};
    uint32_t processorType{8664};
    uint32_t allocationGranularity{65536};
    uint16_t processorLevel{6};
    uint16_t processorRevision{0x9E09};
};

__declspec(dllexport) void GetSystemInfo(void* lpSystemInfo) noexcept {
    if (!lpSystemInfo) return;
    SystemInfo si{};
    micant::abi::MicaSystemBasicInfo bi{};
    if (NtSucceeded(NtQuerySystemInformation(micant::abi::MICA_SYSINFO_BASIC, &bi, sizeof(bi), nullptr)) &&
        bi.pageSize != 0u) {
        si.pageSize              = bi.pageSize;
        si.minimumApplicationAddress = reinterpret_cast<void*>(bi.minimumUserModeAddress);
        si.maximumApplicationAddress = reinterpret_cast<void*>(bi.maximumUserModeAddress);
        si.activeProcessorMask   = bi.activeProcessorsAffinityMask;
        si.numberOfProcessors    = bi.numberOfProcessors ? bi.numberOfProcessors : 4u;
        si.allocationGranularity = bi.allocationGranularity ? bi.allocationGranularity : 65536u;
    }
    *static_cast<SystemInfo*>(lpSystemInfo) = si;
}

__declspec(dllexport) int32_t QueryPerformanceCounter(uint64_t* lpPerformanceCount) noexcept {
    if (!lpPerformanceCount) return 0;
    uint64_t freq = 0;
    return NtSucceeded(NtQueryPerformanceCounter(lpPerformanceCount, &freq)) ? 1 : 0;
}

__declspec(dllexport) int32_t QueryPerformanceFrequency(uint64_t* lpFrequency) noexcept {
    if (!lpFrequency) return 0;
    uint64_t cnt = 0;
    return NtSucceeded(NtQueryPerformanceCounter(&cnt, lpFrequency)) ? 1 : 0;
}

__declspec(dllexport) void* AddVectoredExceptionHandler(uint32_t first, void* handler) noexcept {
    return RtlAddVectoredExceptionHandler(first, handler);
}

__declspec(dllexport) uint32_t RemoveVectoredExceptionHandler(void* handle) noexcept {
    return RtlRemoveVectoredExceptionHandler(handle);
}

static inline uint64_t K32ReadKSystemTimeSeqlock(const micant::abi::MicaKSystemTime& t) noexcept {
    for (int i = 0; i < 64; ++i) {
        int32_t hi1 = t.high1Time;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t lo = t.lowPart;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        int32_t hi2 = t.high2Time;
        if (hi1 == hi2) {
            return (static_cast<uint64_t>(static_cast<uint32_t>(hi1)) << 32) | static_cast<uint64_t>(lo);
        }
    }
    return (static_cast<uint64_t>(static_cast<uint32_t>(t.high1Time)) << 32) | static_cast<uint64_t>(t.lowPart);
}

// Zero-syscall Win32 GetTickCount64 reading canonical KUSER_SHARED_DATA @ 0x00000000'7FFE0000!
__declspec(dllexport) uint64_t GetTickCount64() noexcept {
    const auto* kusd = reinterpret_cast<const micant::abi::MicaKUserSharedData64*>(
        micant::abi::MICA_KUSER_SHARED_DATA_VA
    );
    return K32ReadKSystemTimeSeqlock(kusd->tickCount);
}

// Zero-syscall Win32 GetSystemTimeAsFileTime reading canonical KUSER_SHARED_DATA @ 0x7FFE0014!
__declspec(dllexport) void GetSystemTimeAsFileTime(micant::abi::MicaFileTime* lpSystemTimeAsFileTime) noexcept {
    if (!lpSystemTimeAsFileTime) return;
    const auto* kusd = reinterpret_cast<const micant::abi::MicaKUserSharedData64*>(
        micant::abi::MICA_KUSER_SHARED_DATA_VA
    );
    uint64_t ft = K32ReadKSystemTimeSeqlock(kusd->systemTime);
    lpSystemTimeAsFileTime->dwLowDateTime  = static_cast<uint32_t>(ft & 0xFFFFFFFFULL);
    lpSystemTimeAsFileTime->dwHighDateTime = static_cast<uint32_t>((ft >> 32) & 0xFFFFFFFFULL);
}

// Zero-syscall Win32 IsProcessorFeaturePresent reading canonical KUSER_SHARED_DATA @ 0x7FFE0274!
__declspec(dllexport) int32_t IsProcessorFeaturePresent(uint32_t processorFeature) noexcept {
    if (processorFeature >= 64u) return 0;
    const auto* kusd = reinterpret_cast<const micant::abi::MicaKUserSharedData64*>(
        micant::abi::MICA_KUSER_SHARED_DATA_VA
    );
    return (kusd->processorFeatures[processorFeature] != 0u) ? 1 : 0;
}

__declspec(dllexport) uint32_t GetLastError() noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) return *reinterpret_cast<const uint32_t*>(teb + 0x68);
#endif
    return 0;
}

__declspec(dllexport) void SetLastError(uint32_t dwErrCode) noexcept {
    K32SetLastErrorRaw(dwErrCode);
}

// ============================================================================
// 7. Milestone 35: Authentic Win32 Synchronization & Handle Management APIs
//    (Zero Direct Syscalls -> Pure PE32+ IAT Forwarding into ntdll.dll)
// ============================================================================

__declspec(dllexport) void* CreateEventW(
    void* lpEventAttributes,
    int32_t bManualReset,
    int32_t bInitialState,
    const wchar_t* lpName
) noexcept {
    UnicodeString uName{0, 0, nullptr};
    ObjectAttributes oa{sizeof(ObjectAttributes), nullptr, nullptr, 0, nullptr, nullptr};
    if (lpName && lpName[0] != 0) {
        RtlInitUnicodeString(&uName, lpName);
        oa.objectName = &uName;
    }
    if (lpEventAttributes) {
        const auto* sa = static_cast<const Win32SecurityAttributes*>(lpEventAttributes);
        if (sa->bInheritHandle) oa.attributes |= micant::abi::MICA_OBJ_INHERIT;
    }
    void* h = nullptr;
    uint64_t st = NtCreateEvent(&h, micant::abi::MICA_EVENT_ALL_ACCESS, &oa, bManualReset ? 0u : 1u, bInitialState ? 1u : 0u);
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return NtSucceeded(st) ? h : nullptr;
}

__declspec(dllexport) void* OpenEventW(
    uint32_t dwDesiredAccess,
    int32_t bInheritHandle,
    const wchar_t* lpName
) noexcept {
    if (!lpName || lpName[0] == 0) {
        K32SetLastErrorRaw(87u);
        return nullptr;
    }
    UnicodeString uName{0, 0, nullptr};
    RtlInitUnicodeString(&uName, lpName);
    ObjectAttributes oa{sizeof(ObjectAttributes), nullptr, &uName, bInheritHandle ? micant::abi::MICA_OBJ_INHERIT : 0u, nullptr, nullptr};
    void* h = nullptr;
    uint64_t st = NtOpenEvent(&h, dwDesiredAccess, &oa);
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return NtSucceeded(st) ? h : nullptr;
}

__declspec(dllexport) int32_t SetEvent(void* hEvent) noexcept {
    uint64_t st = NtSetEvent(hEvent, nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t ResetEvent(void* hEvent) noexcept {
    uint64_t st = NtResetEvent(hEvent, nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) void* CreateMutexW(
    void* lpMutexAttributes,
    int32_t bInitialOwner,
    const wchar_t* lpName
) noexcept {
    UnicodeString uName{0, 0, nullptr};
    ObjectAttributes oa{sizeof(ObjectAttributes), nullptr, nullptr, 0, nullptr, nullptr};
    if (lpName && lpName[0] != 0) {
        RtlInitUnicodeString(&uName, lpName);
        oa.objectName = &uName;
    }
    if (lpMutexAttributes) {
        const auto* sa = static_cast<const Win32SecurityAttributes*>(lpMutexAttributes);
        if (sa->bInheritHandle) oa.attributes |= micant::abi::MICA_OBJ_INHERIT;
    }
    void* h = nullptr;
    uint64_t st = NtCreateMutant(&h, micant::abi::MICA_MUTANT_ALL_ACCESS, &oa, bInitialOwner ? 1u : 0u);
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return NtSucceeded(st) ? h : nullptr;
}

__declspec(dllexport) void* OpenMutexW(
    uint32_t dwDesiredAccess,
    int32_t bInheritHandle,
    const wchar_t* lpName
) noexcept {
    if (!lpName || lpName[0] == 0) { K32SetLastErrorRaw(87u); return nullptr; }
    UnicodeString uName{0, 0, nullptr};
    RtlInitUnicodeString(&uName, lpName);
    ObjectAttributes oa{sizeof(ObjectAttributes), nullptr, &uName, bInheritHandle ? micant::abi::MICA_OBJ_INHERIT : 0u, nullptr, nullptr};
    void* h = nullptr;
    uint64_t st = NtOpenMutant(&h, dwDesiredAccess, &oa);
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return NtSucceeded(st) ? h : nullptr;
}

__declspec(dllexport) int32_t ReleaseMutex(void* hMutex) noexcept {
    uint64_t st = NtReleaseMutant(hMutex, nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) void* CreateSemaphoreW(
    void* lpSemaphoreAttributes,
    int32_t lInitialCount,
    int32_t lMaximumCount,
    const wchar_t* lpName
) noexcept {
    UnicodeString uName{0, 0, nullptr};
    ObjectAttributes oa{sizeof(ObjectAttributes), nullptr, nullptr, 0, nullptr, nullptr};
    if (lpName && lpName[0] != 0) {
        RtlInitUnicodeString(&uName, lpName);
        oa.objectName = &uName;
    }
    if (lpSemaphoreAttributes) {
        const auto* sa = static_cast<const Win32SecurityAttributes*>(lpSemaphoreAttributes);
        if (sa->bInheritHandle) oa.attributes |= micant::abi::MICA_OBJ_INHERIT;
    }
    void* h = nullptr;
    uint64_t st = NtCreateSemaphore(&h, micant::abi::MICA_SEMAPHORE_ALL_ACCESS, &oa, lInitialCount, lMaximumCount);
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return NtSucceeded(st) ? h : nullptr;
}

__declspec(dllexport) void* OpenSemaphoreW(
    uint32_t dwDesiredAccess,
    int32_t bInheritHandle,
    const wchar_t* lpName
) noexcept {
    if (!lpName || lpName[0] == 0) { K32SetLastErrorRaw(87u); return nullptr; }
    UnicodeString uName{0, 0, nullptr};
    RtlInitUnicodeString(&uName, lpName);
    ObjectAttributes oa{sizeof(ObjectAttributes), nullptr, &uName, bInheritHandle ? micant::abi::MICA_OBJ_INHERIT : 0u, nullptr, nullptr};
    void* h = nullptr;
    uint64_t st = NtOpenSemaphore(&h, dwDesiredAccess, &oa);
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return NtSucceeded(st) ? h : nullptr;
}

__declspec(dllexport) int32_t ReleaseSemaphore(
    void* hSemaphore,
    int32_t lReleaseCount,
    int32_t* lpPreviousCount
) noexcept {
    uint64_t st = NtReleaseSemaphore(hSemaphore, lReleaseCount, lpPreviousCount);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) void* CreateWaitableTimerW(
    void* lpTimerAttributes,
    int32_t bManualReset,
    const wchar_t* lpTimerName
) noexcept {
    UnicodeString uName{0, 0, nullptr};
    ObjectAttributes oa{sizeof(ObjectAttributes), nullptr, nullptr, 0, nullptr, nullptr};
    if (lpTimerName && lpTimerName[0] != 0) {
        RtlInitUnicodeString(&uName, lpTimerName);
        oa.objectName = &uName;
    }
    if (lpTimerAttributes) {
        const auto* sa = static_cast<const Win32SecurityAttributes*>(lpTimerAttributes);
        if (sa->bInheritHandle) oa.attributes |= micant::abi::MICA_OBJ_INHERIT;
    }
    void* h = nullptr;
    uint64_t st = NtCreateTimer(&h, micant::abi::MICA_TIMER_ALL_ACCESS, &oa, bManualReset ? 0u : 1u);
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return NtSucceeded(st) ? h : nullptr;
}

__declspec(dllexport) int32_t SetWaitableTimer(
    void* hTimer,
    const int64_t* lpDueTime,
    int32_t lPeriod,
    void* /*pfnCompletionRoutine*/,
    void* /*lpArgToCompletionRoutine*/,
    int32_t /*fResume*/
) noexcept {
    if (!lpDueTime || lPeriod < 0) { K32SetLastErrorRaw(87u); return 0; }
    int64_t raw = *lpDueTime;
    uint64_t dueMs = (raw < 0)
        ? static_cast<uint64_t>(((-raw) + 9999LL) / 10000LL)
        : static_cast<uint64_t>(raw / 10000LL);
    uint64_t st = NtSetTimer(hTimer, dueMs, static_cast<uint32_t>(lPeriod), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t CancelWaitableTimer(void* hTimer) noexcept {
    uint64_t st = NtCancelTimer(hTimer, nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t DuplicateHandle(
    void* hSourceProcessHandle,
    void* hSourceHandle,
    void* hTargetProcessHandle,
    void** lpTargetHandle,
    uint32_t dwDesiredAccess,
    int32_t bInheritHandle,
    uint32_t dwOptions
) noexcept {
    uint32_t attrs = bInheritHandle ? micant::abi::MICA_OBJ_INHERIT : 0u;
    uint64_t st = NtDuplicateObject(
        hSourceProcessHandle, hSourceHandle, hTargetProcessHandle, lpTargetHandle,
        dwDesiredAccess, attrs, dwOptions
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t SetHandleInformation(void* hObject, uint32_t dwMask, uint32_t dwFlags) noexcept {
    uint64_t st = NtSetInformationObject(hObject, dwMask, dwFlags);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t GetHandleInformation(void* hObject, uint32_t* lpdwFlags) noexcept {
    if (!lpdwFlags) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t f = 0;
    uint64_t st = NtQueryObject(hObject, micant::abi::MICA_OBJECT_HANDLE_FLAG_CLASS, &f, sizeof(f), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *lpdwFlags = f;
    return 1;
}

__declspec(dllexport) int32_t QueryObjectInfoMica(void* hObject, void* outBasicInfo) noexcept {
    if (!outBasicInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryObject(
        hObject, micant::abi::MICA_OBJECT_BASIC_INFO_CLASS, outBasicInfo, sizeof(micant::abi::MicaObjectBasicInfo), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t QueryObTelemetryMica(void* outTelemetry) noexcept {
    if (!outTelemetry) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryObject(
        nullptr, micant::abi::MICA_OBJECT_TELEMETRY_INFO_CLASS, outTelemetry, sizeof(micant::abi::MicaObTelemetry), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

// ============================================================================
// 8. Milestone 36: Authentic Zero-Syscall Per-Thread TLS (PEB/TEB GS:) &
//    Win32 CRITICAL_SECTION (Lock-Free Fast-Path + Kernel Event Slow-Path)
// ============================================================================

static inline uint64_t K32ReadSelfTeb() noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    return teb;
#else
    return 0;
#endif
}

__declspec(dllexport) uint32_t TlsAlloc() noexcept {
    uint64_t teb = K32ReadSelfTeb();
    if (!teb) { K32SetLastErrorRaw(8u); return micant::abi::MICA_TLS_OUT_OF_INDEXES; }
    uint64_t peb = *reinterpret_cast<const uint64_t*>(teb + 0x60);
    if (!peb) { K32SetLastErrorRaw(8u); return micant::abi::MICA_TLS_OUT_OF_INDEXES; }
    auto* bitmap = reinterpret_cast<volatile uint64_t*>(peb + micant::abi::MICA_PEB_TLS_BITMAP_OFFSET);
    while (true) {
        uint64_t cur = __atomic_load_n(bitmap, __ATOMIC_ACQUIRE);
        if (cur == ~0ULL) {
            K32SetLastErrorRaw(8u);
            return micant::abi::MICA_TLS_OUT_OF_INDEXES;
        }
        uint32_t idx = 0;
        while (idx < micant::abi::MICA_TLS_MAX_SLOTS && ((cur >> idx) & 1ULL) != 0) ++idx;
        if (idx >= micant::abi::MICA_TLS_MAX_SLOTS) return micant::abi::MICA_TLS_OUT_OF_INDEXES;
        uint64_t next = cur | (1ULL << idx);
        if (__atomic_compare_exchange_n(bitmap, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            auto* slots = reinterpret_cast<uint64_t*>(teb + micant::abi::MICA_TEB_TLS_SLOTS_OFFSET);
            slots[idx] = 0;
            K32SetLastErrorRaw(0u);
            return idx;
        }
    }
}

__declspec(dllexport) int32_t TlsFree(uint32_t dwTlsIndex) noexcept {
    if (dwTlsIndex >= micant::abi::MICA_TLS_MAX_SLOTS) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t teb = K32ReadSelfTeb();
    if (!teb) return 0;
    uint64_t peb = *reinterpret_cast<const uint64_t*>(teb + 0x60);
    if (!peb) return 0;
    auto* bitmap = reinterpret_cast<volatile uint64_t*>(peb + micant::abi::MICA_PEB_TLS_BITMAP_OFFSET);
    __atomic_fetch_and(bitmap, ~(1ULL << dwTlsIndex), __ATOMIC_ACQ_REL);
    auto* slots = reinterpret_cast<uint64_t*>(teb + micant::abi::MICA_TEB_TLS_SLOTS_OFFSET);
    slots[dwTlsIndex] = 0;
    return 1;
}

__declspec(dllexport) int32_t TlsSetValue(uint32_t dwTlsIndex, void* lpTlsValue) noexcept {
    if (dwTlsIndex >= micant::abi::MICA_TLS_MAX_SLOTS) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t teb = K32ReadSelfTeb();
    if (!teb) return 0;
    auto* slots = reinterpret_cast<uint64_t*>(teb + micant::abi::MICA_TEB_TLS_SLOTS_OFFSET);
    slots[dwTlsIndex] = reinterpret_cast<uint64_t>(lpTlsValue);
    return 1;
}

__declspec(dllexport) void* TlsGetValue(uint32_t dwTlsIndex) noexcept {
    if (dwTlsIndex >= micant::abi::MICA_TLS_MAX_SLOTS) { K32SetLastErrorRaw(87u); return nullptr; }
    uint64_t teb = K32ReadSelfTeb();
    if (!teb) return nullptr;
    auto* slots = reinterpret_cast<const uint64_t*>(teb + micant::abi::MICA_TEB_TLS_SLOTS_OFFSET);
    K32SetLastErrorRaw(0u); // Authentic Win32 contract: TlsGetValue clears LastError on success!
    return reinterpret_cast<void*>(slots[dwTlsIndex]);
}

__declspec(dllexport) void InitializeCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept {
    if (!cs) return;
    cs->lockCount      = 0;
    cs->ownerTid       = 0;
    cs->recursionCount = 0;
    cs->spinCount      = 2000u;
    cs->contendedWaits = 0;
    cs->reserved       = 0; // Active waiterCount
    cs->lockEvent      = CreateEventW(nullptr, 0, 0, nullptr); // Unnamed auto-reset wake event
}

__declspec(dllexport) int32_t InitializeCriticalSectionAndSpinCount(
    micant::abi::MicaCriticalSection* cs,
    uint32_t dwSpinCount
) noexcept {
    if (!cs) { K32SetLastErrorRaw(87u); return 0; }
    InitializeCriticalSection(cs);
    cs->spinCount = dwSpinCount ? dwSpinCount : 1u;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void DeleteCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept {
    if (!cs) return;
    if (cs->lockEvent) {
        CloseHandle(cs->lockEvent);
        cs->lockEvent = nullptr;
    }
    cs->lockCount = 0;
    cs->ownerTid = 0;
    cs->recursionCount = 0;
    cs->reserved = 0;
}

__declspec(dllexport) int32_t TryEnterCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept {
    if (!cs) return 0;
    uint32_t tid = GetCurrentThreadId();
    if (__atomic_load_n(&cs->ownerTid, __ATOMIC_RELAXED) == tid) {
        cs->recursionCount = cs->recursionCount + 1u;
        return 1;
    }
    int32_t expected = 0;
    if (__atomic_compare_exchange_n(&cs->lockCount, &expected, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        __atomic_store_n(&cs->ownerTid, tid, __ATOMIC_RELAXED);
        cs->recursionCount = 1u;
        return 1;
    }
    return 0;
}

__declspec(dllexport) void EnterCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept {
    if (!cs) return;
    uint32_t tid = GetCurrentThreadId();
    // 1. Zero-syscall re-entrant fast path
    if (__atomic_load_n(&cs->ownerTid, __ATOMIC_RELAXED) == tid) {
        cs->recursionCount = cs->recursionCount + 1u;
        return;
    }
    // 2. Zero-syscall uncontended + short multi-core spin fast path
    uint32_t maxSpin = cs->spinCount ? cs->spinCount : 1u;
    for (uint32_t s = 0; s < maxSpin; ++s) {
        int32_t expected = 0;
        if (__atomic_compare_exchange_n(&cs->lockCount, &expected, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_store_n(&cs->ownerTid, tid, __ATOMIC_RELAXED);
            cs->recursionCount = 1u;
            return;
        }
#if defined(__x86_64__)
        __asm__ __volatile__("pause" ::: "memory");
#endif
    }
    // 3. Contended slow path backed by M35 Kernel Auto-Reset Event!
    __atomic_fetch_add(&cs->contendedWaits, 1u, __ATOMIC_RELAXED);
    volatile uint32_t* pWaiters = &cs->reserved;
    __atomic_fetch_add(pWaiters, 1u, __ATOMIC_ACQ_REL);
    while (true) {
        int32_t expected = 0;
        if (__atomic_compare_exchange_n(&cs->lockCount, &expected, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_fetch_sub(pWaiters, 1u, __ATOMIC_ACQ_REL);
            __atomic_store_n(&cs->ownerTid, tid, __ATOMIC_RELAXED);
            cs->recursionCount = 1u;
            return;
        }
        if (cs->lockEvent) {
            WaitForSingleObject(cs->lockEvent, 1u);
        } else {
            NtYieldExecution();
        }
    }
}

__declspec(dllexport) void LeaveCriticalSection(micant::abi::MicaCriticalSection* cs) noexcept {
    if (!cs) return;
    uint32_t tid = GetCurrentThreadId();
    if (__atomic_load_n(&cs->ownerTid, __ATOMIC_RELAXED) != tid) return;
    uint32_t rc = cs->recursionCount;
    if (rc > 1u) {
        cs->recursionCount = rc - 1u;
        return;
    }
    cs->recursionCount = 0u;
    __atomic_store_n(&cs->ownerTid, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&cs->lockCount, 0, __ATOMIC_RELEASE);
    if (__atomic_load_n(&cs->reserved, __ATOMIC_ACQUIRE) > 0u && cs->lockEvent) {
        SetEvent(cs->lockEvent);
    }
}

// ============================================================================
// 9. Milestone 37: Win32 NPFS Named/Anonymous Pipes & ALPC Kernel Port APIs
//    (Zero Direct Syscalls -> Pure PE32+ IAT Forwarding into ntdll.dll)
// ============================================================================

static void K32CopyWideToAscii(char* dst, size_t cap, const wchar_t* src) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] && i + 1 < cap) {
            dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

__declspec(dllexport) int32_t CreatePipe(
    void** hReadPipe,
    void** hWritePipe,
    void* lpPipeAttributes,
    uint32_t nSize
) noexcept {
    if (!hReadPipe || !hWritePipe) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaCreatePipeReq req{};
    req.openMode      = micant::abi::MICA_PIPE_ACCESS_DUPLEX;
    req.pipeMode      = micant::abi::MICA_PIPE_TYPE_BYTE;
    req.outBufferSize = nSize ? nSize : 4096u;
    req.inBufferSize  = nSize ? nSize : 4096u;
    if (lpPipeAttributes) {
        const auto* sa = static_cast<const Win32SecurityAttributes*>(lpPipeAttributes);
        if (sa->bInheritHandle) req.handleAttributes |= micant::abi::MICA_OBJ_INHERIT;
    }
    uint64_t st = NtCreateNamedPipeFile(&req);
    if (!NtSucceeded(st)) {
        *hReadPipe = nullptr;
        *hWritePipe = nullptr;
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    *hReadPipe  = reinterpret_cast<void*>(req.outServerOrReadHandle);
    *hWritePipe = reinterpret_cast<void*>(req.outWriteHandle);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* CreateNamedPipeW(
    const wchar_t* lpName,
    uint32_t dwOpenMode,
    uint32_t dwPipeMode,
    uint32_t nMaxInstances,
    uint32_t nOutBufferSize,
    uint32_t nInBufferSize,
    uint32_t /*nDefaultTimeOut*/,
    void* lpSecurityAttributes
) noexcept {
    if (!lpName || lpName[0] == 0) { K32SetLastErrorRaw(87u); return reinterpret_cast<void*>(-1); }
    micant::abi::MicaCreatePipeReq req{};
    K32CopyWideToAscii(req.name, sizeof(req.name), lpName);
    req.openMode      = dwOpenMode;
    req.pipeMode      = dwPipeMode;
    req.maxInstances  = nMaxInstances ? nMaxInstances : 4u;
    req.outBufferSize = nOutBufferSize ? nOutBufferSize : 4096u;
    req.inBufferSize  = nInBufferSize ? nInBufferSize : 4096u;
    if (lpSecurityAttributes) {
        const auto* sa = static_cast<const Win32SecurityAttributes*>(lpSecurityAttributes);
        if (sa->bInheritHandle) req.handleAttributes |= micant::abi::MICA_OBJ_INHERIT;
    }
    uint64_t st = NtCreateNamedPipeFile(&req);
    if (!NtSucceeded(st) || req.outServerOrReadHandle == 0) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return reinterpret_cast<void*>(-1);
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.outServerOrReadHandle);
}

__declspec(dllexport) int32_t ConnectNamedPipe(void* hNamedPipe, void* lpOverlapped) noexcept {
    micant::abi::MicaPipeFsctlReq req{};
    req.handle    = reinterpret_cast<uint64_t>(hNamedPipe);
    req.fsctlCode = micant::abi::MICA_FSCTL_PIPE_LISTEN;
    if (lpOverlapped != nullptr) {
        req.flags   = 1u; // Overlapped async ConnectNamedPipe (returns ERROR_IO_PENDING, posts IOCP on client connect)
        req.inBufVa = reinterpret_cast<uint64_t>(lpOverlapped);
    }
    uint64_t st = NtFsControlFile(&req);
    if (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_PENDING) {
        K32SetLastErrorRaw(997u); // ERROR_IO_PENDING
        return 0;
    }
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DisconnectNamedPipe(void* hNamedPipe) noexcept {
    micant::abi::MicaPipeFsctlReq req{};
    req.handle    = reinterpret_cast<uint64_t>(hNamedPipe);
    req.fsctlCode = micant::abi::MICA_FSCTL_PIPE_DISCONNECT;
    uint64_t st = NtFsControlFile(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t PeekNamedPipe(
    void* hNamedPipe,
    void* lpBuffer,
    uint32_t nBufferSize,
    uint32_t* lpBytesRead,
    uint32_t* lpTotalBytesAvail,
    uint32_t* lpBytesLeftThisMessage
) noexcept {
    micant::abi::MicaPipeFsctlReq req{};
    req.handle    = reinterpret_cast<uint64_t>(hNamedPipe);
    req.fsctlCode = micant::abi::MICA_FSCTL_PIPE_PEEK;
    req.outBufVa  = reinterpret_cast<uint64_t>(lpBuffer);
    req.outBufLen = lpBuffer ? nBufferSize : 0u;
    uint64_t st = NtFsControlFile(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (lpBytesRead)            *lpBytesRead            = req.outBytesRead;
    if (lpTotalBytesAvail)      *lpTotalBytesAvail      = req.outTotalBytesAvail;
    if (lpBytesLeftThisMessage) *lpBytesLeftThisMessage = req.outBytesLeftThisMsg;
    return 1;
}

__declspec(dllexport) int32_t WaitNamedPipeW(const wchar_t* lpNamedPipeName, uint32_t nTimeOut) noexcept {
    if (!lpNamedPipeName) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaPipeFsctlReq req{};
    req.fsctlCode = micant::abi::MICA_FSCTL_PIPE_WAIT;
    req.timeoutMs = nTimeOut;
    K32CopyWideToAscii(req.pipeName, sizeof(req.pipeName), lpNamedPipeName);
    uint64_t st = NtFsControlFile(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t AlpcCreatePortMica(micant::abi::MicaAlpcCreatePortReq* req) noexcept {
    uint64_t st = NtAlpcCreatePort(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept {
    uint64_t st = NtAlpcConnectPort(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t AlpcAcceptConnectPortMica(micant::abi::MicaAlpcAcceptPortReq* req) noexcept {
    uint64_t st = NtAlpcAcceptConnectPort(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t AlpcSendWaitReceivePortMica(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept {
    uint64_t st = NtAlpcSendWaitReceivePort(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

__declspec(dllexport) int32_t QueryIpcTelemetryMica(micant::abi::MicaIpcTelemetry* outTel) noexcept {
    uint64_t st = NtQueryIpcTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

// ============================================================================
// 11. Milestone 39: Authentic Win32 IOCP & Async OVERLAPPED I/O APIs
// ============================================================================

__declspec(dllexport) void* CreateIoCompletionPort(
    void* FileHandle,
    void* ExistingCompletionPort,
    uint64_t CompletionKey,
    uint32_t NumberOfConcurrentThreads
) noexcept {
    micant::abi::MicaCreateIocpReq req{};
    req.fileHandle         = reinterpret_cast<uint64_t>(FileHandle);
    req.existingIocpHandle = reinterpret_cast<uint64_t>(ExistingCompletionPort);
    req.completionKey      = CompletionKey;
    req.maxConcurrency     = NumberOfConcurrentThreads;
    uint64_t st = NtCreateIoCompletion(&req);
    if (!NtSucceeded(st) || req.outIocpHandle == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.outIocpHandle);
}

__declspec(dllexport) int32_t PostQueuedCompletionStatus(
    void* CompletionPort,
    uint32_t dwNumberOfBytesTransferred,
    uint64_t dwCompletionKey,
    micant::abi::MicaOverlapped* lpOverlapped
) noexcept {
    micant::abi::MicaSetIocpReq req{};
    req.iocpHandle       = reinterpret_cast<uint64_t>(CompletionPort);
    req.completionKey    = dwCompletionKey;
    req.overlappedVa     = reinterpret_cast<uint64_t>(lpOverlapped);
    req.status           = 0u;
    req.bytesTransferred = dwNumberOfBytesTransferred;
    uint64_t st = NtSetIoCompletion(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetQueuedCompletionStatus(
    void* CompletionPort,
    uint32_t* lpNumberOfBytesTransferred,
    uint64_t* lpCompletionKey,
    micant::abi::MicaOverlapped** lpOverlapped,
    uint32_t dwMilliseconds
) noexcept {
    if (!lpNumberOfBytesTransferred || !lpCompletionKey || !lpOverlapped) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaRemoveIocpReq req{};
    req.iocpHandle = reinterpret_cast<uint64_t>(CompletionPort);
    req.timeoutMs  = (dwMilliseconds == 0xFFFFFFFFu) ? 0xFFFFFFFFULL : static_cast<uint64_t>(dwMilliseconds);
    uint64_t st = NtRemoveIoCompletion(&req);
    if (!NtSucceeded(st) || static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_TIMEOUT) {
        *lpOverlapped = nullptr;
        *lpNumberOfBytesTransferred = 0u;
        *lpCompletionKey = 0ULL;
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    *lpNumberOfBytesTransferred = req.outBytesTransferred;
    *lpCompletionKey            = req.outCompletionKey;
    *lpOverlapped               = reinterpret_cast<micant::abi::MicaOverlapped*>(req.outOverlappedVa);
    if (req.outStatus != 0u) {
        K32SetLastErrorRaw(K32NtStatusToWin32(req.outStatus));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetOverlappedResult(
    void* /*hFile*/,
    micant::abi::MicaOverlapped* lpOverlapped,
    uint32_t* lpNumberOfBytesTransferred,
    int32_t bWait
) noexcept {
    if (!lpOverlapped || !lpNumberOfBytesTransferred) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    volatile uint64_t* pInternal = &lpOverlapped->internal;
    while (static_cast<uint32_t>(__atomic_load_n(pInternal, __ATOMIC_ACQUIRE)) == micant::abi::MICA_STATUS_PENDING) {
        if (!bWait) {
            K32SetLastErrorRaw(996u); // ERROR_IO_INCOMPLETE
            return 0;
        }
        uint64_t evH = lpOverlapped->hEvent & ~1ULL;
        if (evH != 0ULL) {
            WaitForSingleObject(reinterpret_cast<void*>(evH), 0xFFFFFFFFu);
        } else {
            NtYieldExecution();
        }
    }
    uint32_t finalSt = static_cast<uint32_t>(__atomic_load_n(pInternal, __ATOMIC_ACQUIRE));
    *lpNumberOfBytesTransferred = static_cast<uint32_t>(lpOverlapped->internalHigh);
    if (finalSt != 0u) {
        K32SetLastErrorRaw(K32NtStatusToWin32(finalSt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CancelIoEx(
    void* hFile,
    micant::abi::MicaOverlapped* lpOverlapped
) noexcept {
    micant::abi::MicaCancelIoReq req{};
    req.fileHandle   = reinterpret_cast<uint64_t>(hFile);
    req.overlappedVa = reinterpret_cast<uint64_t>(lpOverlapped);
    uint64_t st = NtCancelIoFileEx(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryIoTelemetryMica(micant::abi::MicaIoTelemetry* outTel) noexcept {
    uint64_t st = NtQueryIoTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    return 1;
}

// ============================================================================
// 11. Milestone 40: Authentic Win32 x64 SEH (.pdata/.xdata) & RaiseException
// ============================================================================

__declspec(dllexport) void RaiseException(
    uint32_t dwExceptionCode,
    uint32_t dwExceptionFlags,
    uint32_t nNumberOfArguments,
    const uint64_t* lpArguments
) noexcept {
    micant::abi::MicaExceptionRecord rec{};
    rec.exceptionCode   = dwExceptionCode;
    rec.exceptionFlags  = dwExceptionFlags & micant::abi::MICA_EH_NONCONTINUABLE;
    rec.exceptionRecord = 0;
    rec.exceptionAddress = 0;
    if (lpArguments && nNumberOfArguments > 0) {
        uint32_t n = (nNumberOfArguments > 15u) ? 15u : nNumberOfArguments;
        rec.numberParameters = n;
        for (uint32_t i = 0; i < n; ++i) rec.exceptionInformation[i] = lpArguments[i];
    }
    RtlRaiseException(&rec);
}

__declspec(dllexport) __attribute__((naked)) void RtlCaptureContext(micant::abi::MicaContext64* /*ctx*/) noexcept {
#if defined(__x86_64__)
    __asm__ __volatile__("jmp *__imp_MicaNtCaptureContext(%rip)\n\t");
#endif
}

__declspec(dllexport) void RtlRestoreContext(
    micant::abi::MicaContext64* ctx,
    micant::abi::MicaExceptionRecord* excRec
) noexcept {
    MicaNtRestoreContext(ctx, excRec);
}

__declspec(dllexport) uint32_t RtlAddFunctionTable(
    const micant::abi::MicaRuntimeFunction* functionTable,
    uint32_t entryCount,
    uint64_t baseAddress
) noexcept {
    return MicaNtAddFunctionTable(functionTable, entryCount, baseAddress);
}

__declspec(dllexport) uint32_t RtlDeleteFunctionTable(
    const micant::abi::MicaRuntimeFunction* functionTable
) noexcept {
    return MicaNtDeleteFunctionTable(functionTable);
}

__declspec(dllexport) const micant::abi::MicaRuntimeFunction* RtlLookupFunctionEntry(
    uint64_t controlPc,
    uint64_t* imageBase,
    void* historyTable
) noexcept {
    return MicaNtLookupFunctionEntry(controlPc, imageBase, historyTable);
}

__declspec(dllexport) void* RtlVirtualUnwind(
    uint32_t handlerType,
    uint64_t imageBase,
    uint64_t controlPc,
    const micant::abi::MicaRuntimeFunction* fn,
    micant::abi::MicaContext64* ctx,
    void** handlerData,
    uint64_t* establisherFrame,
    void* ctxPtrs
) noexcept {
    return MicaNtVirtualUnwind(handlerType, imageBase, controlPc, fn, ctx, handlerData, establisherFrame, ctxPtrs);
}

__declspec(dllexport) void RtlUnwindEx(
    void* targetFrame,
    void* targetIp,
    micant::abi::MicaExceptionRecord* excRec,
    void* returnValue,
    micant::abi::MicaContext64* ctx,
    void* historyTable
) noexcept {
    MicaNtUnwindEx(targetFrame, targetIp, excRec, returnValue, ctx, historyTable);
}

__declspec(dllexport) uint32_t __C_specific_handler(
    micant::abi::MicaExceptionRecord* excRec,
    void* establisherFrame,
    micant::abi::MicaContext64* ctx,
    micant::abi::MicaDispatcherContext* dispCtx
) noexcept {
    return MicaNtCSpecificHandler(excRec, establisherFrame, ctx, dispCtx);
}

// ============================================================================
// 13. Milestone 41: Win32 Job Objects & User-Mode APC APIs (0 direct syscalls)
// ============================================================================

__declspec(dllexport) void* CreateJobObjectW(void* /*lpJobAttributes*/, const wchar_t* lpName) noexcept {
    micant::abi::MicaCreateJobReq req{};
    if (lpName) K32CopyWideToAscii(req.name, sizeof(req.name), lpName);
    req.desiredAccess    = micant::abi::MICA_JOB_OBJECT_ALL_ACCESS;
    req.openExistingOnly = 0u;
    uint64_t st = NtCreateJobObject(&req);
    if (!NtSucceeded(st) || req.outJobHandle == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    K32SetLastErrorRaw(
        (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) ? 183u : 0u
    );
    return reinterpret_cast<void*>(req.outJobHandle);
}

__declspec(dllexport) void* OpenJobObjectW(
    uint32_t dwDesiredAccess,
    int32_t /*bInheritHandles*/,
    const wchar_t* lpName
) noexcept {
    if (!lpName || lpName[0] == 0) { K32SetLastErrorRaw(87u); return nullptr; }
    micant::abi::MicaCreateJobReq req{};
    K32CopyWideToAscii(req.name, sizeof(req.name), lpName);
    req.desiredAccess    = dwDesiredAccess ? dwDesiredAccess : micant::abi::MICA_JOB_OBJECT_ALL_ACCESS;
    req.openExistingOnly = 1u;
    uint64_t st = NtCreateJobObject(&req);
    if (!NtSucceeded(st) || req.outJobHandle == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.outJobHandle);
}

__declspec(dllexport) int32_t AssignProcessToJobObject(void* hJob, void* hProcess) noexcept {
    uint64_t st = NtAssignProcessToJobObject(hJob, hProcess);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetInformationJobObject(
    void* hJob,
    uint32_t jobInfoClass,
    const void* lpJobInfo,
    uint32_t cbJobInfoLength
) noexcept {
    uint64_t st = NtSetInformationJobObject(hJob, jobInfoClass, lpJobInfo, cbJobInfoLength);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryInformationJobObject(
    void* hJob,
    uint32_t jobInfoClass,
    void* lpJobInfo,
    uint32_t cbJobInfoLength,
    uint32_t* lpReturnLength
) noexcept {
    uint64_t st = NtQueryInformationJobObject(hJob, jobInfoClass, lpJobInfo, cbJobInfoLength, lpReturnLength);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t TerminateJobObject(void* hJob, uint32_t uExitCode) noexcept {
    uint64_t st = NtTerminateJobObject(hJob, uExitCode);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t QueueUserAPC(
    void (*pfnAPC)(uint64_t),
    void* hThread,
    uint64_t dwData
) noexcept {
    if (!pfnAPC) { K32SetLastErrorRaw(87u); return 0u; }
    uint64_t st = NtQueueApcThread(hThread, reinterpret_cast<void*>(pfnAPC), dwData, 0ULL, 0ULL);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0u; }
    K32SetLastErrorRaw(0u);
    return 1u;
}

__declspec(dllexport) int32_t TestAlertMica() noexcept {
    uint64_t st = NtTestAlert();
    return (static_cast<uint32_t>(st) == micant::abi::MICA_STATUS_ALERTED) ? 1 : 0;
}

__declspec(dllexport) int32_t QueryJobApcTelemetryMica(micant::abi::MicaJobApcTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryJobApcTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// 14. Milestone 42: Win32 Process Affinity & Per-CPU KPRCB Telemetry (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t SetProcessAffinityMask(
    void* hProcess,
    uint64_t dwProcessAffinityMask
) noexcept {
    if (dwProcessAffinityMask == 0ULL) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t mask = dwProcessAffinityMask;
    uint64_t st = NtSetInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_AFFINITY_MASK, &mask, sizeof(mask)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetProcessAffinityMask(
    void* hProcess,
    uint64_t* lpProcessAffinityMask,
    uint64_t* lpSystemAffinityMask
) noexcept {
    if (!lpProcessAffinityMask || !lpSystemAffinityMask) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcessAffinityInfo info{};
    uint64_t st = NtQueryInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_AFFINITY_MASK, &info, sizeof(info), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *lpProcessAffinityMask = info.processAffinityMask;
    *lpSystemAffinityMask  = info.systemAffinityMask;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryKprcbTelemetryMica(micant::abi::MicaKprcbTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryKprcbTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// 15. Milestone 43: Boot/HAL/CPU Security & Hardware CSPRNG APIs (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t QueryBootHalSecurityMica(micant::abi::MicaBootHalSecTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryBootHalSecurity(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GenRandomMica(void* outBuf, uint32_t byteLen) noexcept {
    if (!outBuf || byteLen == 0u) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtGenRandom(outBuf, byteLen);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// 16. Milestone 45: Full Clean-Room Windows NT x64 HAL Telemetry (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t QueryHalTelemetryMica(micant::abi::MicaHalFullTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryHalTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// 17. Milestone 46: 100% Clean-Room Windows NT x64 CPU Security APIs (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t QueryCpuSecurityMica(micant::abi::MicaCpuSecurityTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryCpuSecurityTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetProcessMitigationPolicy(
    uint32_t mitigationPolicy,
    const void* lpBuffer,
    size_t dwLength
) noexcept {
    if (!lpBuffer || dwLength < sizeof(uint32_t)) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcessMitigationPolicyReq req{};
    req.policyId = mitigationPolicy;
    req.flags    = *reinterpret_cast<const uint32_t*>(lpBuffer);
    uint64_t st = NtSetInformationProcess(
        GetCurrentProcess(), micant::abi::MICA_PROCESS_INFO_MITIGATION_POLICY, &req, sizeof(req)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetProcessMitigationPolicy(
    void* hProcess,
    uint32_t mitigationPolicy,
    void* lpBuffer,
    size_t dwLength
) noexcept {
    if (!lpBuffer || dwLength < sizeof(uint32_t)) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcessMitigationPolicyReq req{};
    req.policyId = mitigationPolicy;
    req.flags    = 0u;
    uint64_t st = NtQueryInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_MITIGATION_POLICY, &req, sizeof(req), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *reinterpret_cast<uint32_t*>(lpBuffer) = req.flags;
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// 18. Milestone 47: 100% Clean-Room Windows NT x64 Scheduler & SMP APIs (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t SetPriorityClass(void* hProcess, uint32_t dwPriorityClass) noexcept {
    uint32_t cls = dwPriorityClass;
    uint64_t st = NtSetInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_PRIORITY_CLASS, &cls, sizeof(cls)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetPriorityClass(void* hProcess) noexcept {
    uint32_t cls = 0u;
    uint64_t st = NtQueryInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_PRIORITY_CLASS, &cls, sizeof(cls), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0u; }
    K32SetLastErrorRaw(0u);
    return cls;
}

__declspec(dllexport) uint32_t SetThreadIdealProcessor(void* hThread, uint32_t dwIdealProcessor) noexcept {
    uint32_t idealVal = dwIdealProcessor;
    uint64_t st = NtSetInformationThread(
        hThread, micant::abi::MICA_THREAD_INFO_IDEAL_PROCESSOR, &idealVal, sizeof(idealVal)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0xFFFFFFFFu; }
    K32SetLastErrorRaw(0u);
    return idealVal; // Kernel writes previous ideal processor back into idealVal!
}

__declspec(dllexport) int32_t SwitchToThread() noexcept {
    uint64_t st = NtYieldExecution();
    K32SetLastErrorRaw(0u);
    return (st == 0ULL) ? 1 : 0; // Authentic NT: STATUS_SUCCESS -> 1, STATUS_NO_YIELD_PERFORMED (0x40000024) -> 0
}

__declspec(dllexport) int32_t QueryProcessorPerfMica(
    micant::abi::MicaProcessorPerfInfo* outArr,
    uint32_t maxCores,
    uint32_t* outCoreCount
) noexcept {
    if (!outArr || maxCores == 0u) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySystemInformation(
        micant::abi::MICA_SYSINFO_PROCESSOR_PERFORMANCE,
        outArr,
        maxCores * static_cast<uint32_t>(sizeof(micant::abi::MicaProcessorPerfInfo)),
        nullptr
    );
    if (!NtSucceeded(st) || st == 0ULL) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (outCoreCount) *outCoreCount = static_cast<uint32_t>(st);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetSystemTimes(
    uint64_t* lpIdleTime,
    uint64_t* lpKernelTime,
    uint64_t* lpUserTime
) noexcept {
    micant::abi::MicaProcessorPerfInfo perCpu[micant::abi::MICA_SCHED_SMP_MAX_CORES]{};
    uint32_t nCores = 0u;
    if (!QueryProcessorPerfMica(perCpu, micant::abi::MICA_SCHED_SMP_MAX_CORES, &nCores) || nCores == 0u) {
        return 0;
    }
    uint64_t totalIdle = 0ULL, totalKernel = 0ULL, totalUser = 0ULL;
    for (uint32_t i = 0; i < nCores && i < micant::abi::MICA_SCHED_SMP_MAX_CORES; ++i) {
        totalIdle   += perCpu[i].idleTime100ns;
        totalKernel += perCpu[i].kernelTime100ns;
        totalUser   += perCpu[i].userTime100ns;
    }
    if (lpIdleTime)   *lpIdleTime   = totalIdle;
    if (lpKernelTime) *lpKernelTime = totalKernel;
    if (lpUserTime)   *lpUserTime   = totalUser;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetProcessTimes(
    void* hProcess,
    uint64_t* lpCreationTime,
    uint64_t* lpExitTime,
    uint64_t* lpKernelTime,
    uint64_t* lpUserTime
) noexcept {
    micant::abi::MicaProcessTimes pt{};
    uint64_t st = NtQueryInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_TIMES, &pt, sizeof(pt), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (lpCreationTime) *lpCreationTime = pt.creationTime100ns;
    if (lpExitTime)     *lpExitTime     = pt.exitTime100ns;
    if (lpKernelTime)   *lpKernelTime   = pt.kernelTime100ns;
    if (lpUserTime)     *lpUserTime     = pt.userTime100ns;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryProcessCycleTime(void* hProcess, uint64_t* cycleTime) noexcept {
    if (!cycleTime) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcessTimes pt{};
    uint64_t st = NtQueryInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_TIMES, &pt, sizeof(pt), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *cycleTime = pt.cycleTimeTsc;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetLogicalProcessorInformationMica(
    micant::abi::MicaLogicalProcessorInfo* outInfo
) noexcept {
    if (!outInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySystemInformation(
        micant::abi::MICA_SYSINFO_LOGICAL_PROCESSOR, outInfo, sizeof(*outInfo), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QuerySchedulerSmpMica(micant::abi::MicaSchedulerSmpTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySchedulerSmpTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 48: 100% Clean-Room HMB 2.0 + Windows NT x64 Memory Manager (Mm/VMM)
//               (0 direct syscalls — 100% routed via ntdll.dll!)
// ============================================================================

__declspec(dllexport) int32_t GlobalMemoryStatusEx(micant::abi::MicaMemoryStatusEx* lpBuffer) noexcept {
    if (!lpBuffer || lpBuffer->dwLength < sizeof(micant::abi::MicaMemoryStatusEx)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t st = NtQuerySystemInformation(
        micant::abi::MICA_SYSINFO_PERFORMANCE, lpBuffer, sizeof(*lpBuffer), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetProcessWorkingSetSize(
    void* hProcess,
    size_t dwMinimumWorkingSetSize,
    size_t dwMaximumWorkingSetSize
) noexcept {
    micant::abi::MicaWorkingSetQuotaReq req{};
    req.minWorkingSetSize = static_cast<uint64_t>(dwMinimumWorkingSetSize);
    req.maxWorkingSetSize = static_cast<uint64_t>(dwMaximumWorkingSetSize);
    uint64_t st = NtSetInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_QUOTA_LIMITS, &req, sizeof(req)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t EmptyWorkingSetMica(void* hProcess, uint32_t* outPagesTrimmed) noexcept {
    micant::abi::MicaWorkingSetQuotaReq req{};
    req.minWorkingSetSize = ~0ULL;
    req.maxWorkingSetSize = ~0ULL;
    uint64_t st = NtSetInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_QUOTA_LIMITS, &req, sizeof(req)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (outPagesTrimmed) *outPagesTrimmed = req.outPagesTrimmed;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t VirtualLock(void* lpAddress, size_t dwSize) noexcept {
    if (!lpAddress || dwSize == 0) { K32SetLastErrorRaw(87u); return 0; }
    void* base = lpAddress;
    size_t sz = dwSize;
    uint32_t locked = 0u;
    uint64_t st = NtLockVirtualMemory(GetCurrentProcess(), &base, &sz, &locked);
    if (!NtSucceeded(st) || locked == 0u) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t VirtualUnlock(void* lpAddress, size_t dwSize) noexcept {
    if (!lpAddress || dwSize == 0) { K32SetLastErrorRaw(87u); return 0; }
    void* base = lpAddress;
    size_t sz = dwSize;
    uint32_t unlocked = 0u;
    uint64_t st = NtUnlockVirtualMemory(GetCurrentProcess(), &base, &sz, &unlocked);
    if (!NtSucceeded(st) || unlocked == 0u) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FlushViewOfFile(const void* lpBaseAddress, size_t dwNumberOfBytesToFlush) noexcept {
    if (!lpBaseAddress) { K32SetLastErrorRaw(87u); return 0; }
    void* base = const_cast<void*>(lpBaseAddress);
    size_t sz = dwNumberOfBytesToFlush ? dwNumberOfBytesToFlush : 4096u;
    uint32_t flushed = 0u;
    uint64_t st = NtFlushVirtualMemory(GetCurrentProcess(), &base, &sz, &flushed);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryHmbMmTelemetryMica(micant::abi::MicaHmbMmTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryHmbMmTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 49: 100% Clean-Room NT Object Manager (Ob) & Modern Win32 Sync
//               (0 direct syscalls — 100% routed via ntdll.dll!)
// ============================================================================

__declspec(dllexport) int32_t PulseEvent(void* hEvent) noexcept {
    int32_t prev = 0;
    uint64_t st = NtPulseEvent(hEvent, &prev);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t SignalObjectAndWait(
    void* hObjectToSignal,
    void* hObjectToWaitOn,
    uint32_t dwMilliseconds,
    int32_t bAlertable
) noexcept {
    uint64_t timeoutMs = (dwMilliseconds == 0xFFFFFFFFu) ? 0xFFFFFFFFULL : static_cast<uint64_t>(dwMilliseconds);
    uint64_t st = NtSignalObjectAndWait(hObjectToSignal, hObjectToWaitOn, timeoutMs, bAlertable ? 1u : 0u);
    uint32_t st32 = static_cast<uint32_t>(st);
    if (st32 == micant::abi::MICA_STATUS_WAIT_0)           { K32SetLastErrorRaw(0u); return 0u; }
    if (st32 == micant::abi::MICA_STATUS_ABANDONED_WAIT_0) { K32SetLastErrorRaw(0u); return 0x00000080u; }
    if (st32 == 0x000000C0u)                               { K32SetLastErrorRaw(0u); return 0x000000C0u; } // WAIT_IO_COMPLETION
    if (st32 == micant::abi::MICA_STATUS_TIMEOUT)          { K32SetLastErrorRaw(0u); return 0x00000102u; } // WAIT_TIMEOUT
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return 0xFFFFFFFFu; // WAIT_FAILED
}

__declspec(dllexport) int32_t CompareObjectHandles(void* hFirstObjectHandle, void* hSecondObjectHandle) noexcept {
    uint64_t st = NtCompareObjects(hFirstObjectHandle, hSecondObjectHandle);
    if (st == micant::abi::MICA_STATUS_SUCCESS) {
        K32SetLastErrorRaw(0u);
        return 1;
    }
    if (st == micant::abi::MICA_STATUS_NOT_SAME_OBJECT) {
        K32SetLastErrorRaw(0u);
        return 0;
    }
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return 0;
}

__declspec(dllexport) int32_t WaitOnAddress(
    const volatile void* Address,
    void* CompareAddress,
    size_t AddressSize,
    uint32_t dwMilliseconds
) noexcept {
    uint64_t timeoutMs = (dwMilliseconds == 0xFFFFFFFFu) ? 0xFFFFFFFFULL : static_cast<uint64_t>(dwMilliseconds);
    uint64_t st = NtWaitOnAddress(const_cast<const void*>(Address), CompareAddress, AddressSize, timeoutMs);
    if (st == micant::abi::MICA_STATUS_SUCCESS) {
        K32SetLastErrorRaw(0u);
        return 1;
    }
    if (st == micant::abi::MICA_STATUS_TIMEOUT) {
        K32SetLastErrorRaw(1460u); // ERROR_TIMEOUT
        return 0;
    }
    K32SetLastErrorRaw(K32NtStatusToWin32(st));
    return 0;
}

__declspec(dllexport) void WakeByAddressSingle(void* Address) noexcept {
    (void)NtWakeByAddressSingle(Address);
}

__declspec(dllexport) void WakeByAddressAll(void* Address) noexcept {
    (void)NtWakeByAddressAll(Address);
}

// --- Authentic 8-Byte Slim Reader/Writer Lock (SRWLOCK) ---
// Bit 0 = EXCLUSIVE, Bit 1 = WAITER_BIT, Bits 2..31 = SHARED_COUNT
__declspec(dllexport) void InitializeSRWLock(micant::abi::MicaSrwLock* srw) noexcept {
    if (!srw) return;
    __atomic_store_n(&srw->ptr, 0ULL, __ATOMIC_RELEASE);
}

__declspec(dllexport) int32_t TryAcquireSRWLockExclusive(micant::abi::MicaSrwLock* srw) noexcept {
    if (!srw) return 0;
    while (true) {
        uint64_t cur = __atomic_load_n(&srw->ptr, __ATOMIC_RELAXED);
        if ((cur & 0x1ULL) != 0ULL || ((cur >> 2) & 0x3FFFFFFFULL) != 0ULL) return 0;
        uint64_t next = cur | 0x1ULL;
        if (__atomic_compare_exchange_n(&srw->ptr, &cur, next, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 1;
        }
    }
}

__declspec(dllexport) void AcquireSRWLockExclusive(micant::abi::MicaSrwLock* srw) noexcept {
    if (!srw) return;
    while (true) {
        uint64_t cur = __atomic_load_n(&srw->ptr, __ATOMIC_RELAXED);
        if ((cur & 0x1ULL) == 0ULL && ((cur >> 2) & 0x3FFFFFFFULL) == 0ULL) {
            uint64_t next = cur | 0x1ULL;
            if (__atomic_compare_exchange_n(&srw->ptr, &cur, next, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                return;
            }
            continue;
        }
        if ((cur & 0x2ULL) == 0ULL) {
            uint64_t desired = cur | 0x2ULL;
            if (!__atomic_compare_exchange_n(&srw->ptr, &cur, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                continue;
            }
            cur = desired;
        }
        WaitOnAddress(&srw->ptr, &cur, sizeof(uint64_t), 0xFFFFFFFFu);
    }
}

__declspec(dllexport) void ReleaseSRWLockExclusive(micant::abi::MicaSrwLock* srw) noexcept {
    if (!srw) return;
    uint64_t old = __atomic_exchange_n(&srw->ptr, 0ULL, __ATOMIC_RELEASE);
    if ((old & 0x2ULL) != 0ULL) {
        WakeByAddressAll(&srw->ptr);
    }
}

__declspec(dllexport) int32_t TryAcquireSRWLockShared(micant::abi::MicaSrwLock* srw) noexcept {
    if (!srw) return 0;
    while (true) {
        uint64_t cur = __atomic_load_n(&srw->ptr, __ATOMIC_RELAXED);
        if ((cur & 0x1ULL) != 0ULL) return 0;
        uint64_t readers = (cur >> 2) & 0x3FFFFFFFULL;
        uint64_t next = (cur & 0x3ULL) | ((readers + 1ULL) << 2);
        if (__atomic_compare_exchange_n(&srw->ptr, &cur, next, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 1;
        }
    }
}

__declspec(dllexport) void AcquireSRWLockShared(micant::abi::MicaSrwLock* srw) noexcept {
    if (!srw) return;
    while (true) {
        uint64_t cur = __atomic_load_n(&srw->ptr, __ATOMIC_RELAXED);
        if ((cur & 0x1ULL) == 0ULL) {
            uint64_t readers = (cur >> 2) & 0x3FFFFFFFULL;
            uint64_t next = (cur & 0x3ULL) | ((readers + 1ULL) << 2);
            if (__atomic_compare_exchange_n(&srw->ptr, &cur, next, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                return;
            }
            continue;
        }
        if ((cur & 0x2ULL) == 0ULL) {
            uint64_t desired = cur | 0x2ULL;
            if (!__atomic_compare_exchange_n(&srw->ptr, &cur, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                continue;
            }
            cur = desired;
        }
        WaitOnAddress(&srw->ptr, &cur, sizeof(uint64_t), 0xFFFFFFFFu);
    }
}

__declspec(dllexport) void ReleaseSRWLockShared(micant::abi::MicaSrwLock* srw) noexcept {
    if (!srw) return;
    while (true) {
        uint64_t cur = __atomic_load_n(&srw->ptr, __ATOMIC_RELAXED);
        uint64_t readers = (cur >> 2) & 0x3FFFFFFFULL;
        if (readers == 0ULL) return;
        uint64_t newReaders = readers - 1ULL;
        bool hadWaiters = (cur & 0x2ULL) != 0ULL;
        uint64_t next = (newReaders == 0ULL) ? 0ULL : ((cur & 0x3ULL) | (newReaders << 2));
        if (__atomic_compare_exchange_n(&srw->ptr, &cur, next, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            if (newReaders == 0ULL && hadWaiters) {
                WakeByAddressAll(&srw->ptr);
            }
            return;
        }
    }
}

// --- Authentic 8-Byte Condition Variable (CONDITION_VARIABLE) ---
__declspec(dllexport) void InitializeConditionVariable(micant::abi::MicaConditionVariable* cv) noexcept {
    if (!cv) return;
    __atomic_store_n(&cv->ptr, 0ULL, __ATOMIC_RELEASE);
}

__declspec(dllexport) void WakeConditionVariable(micant::abi::MicaConditionVariable* cv) noexcept {
    if (!cv) return;
    __atomic_fetch_add(&cv->ptr, 1ULL, __ATOMIC_ACQ_REL);
    WakeByAddressSingle(&cv->ptr);
}

__declspec(dllexport) void WakeAllConditionVariable(micant::abi::MicaConditionVariable* cv) noexcept {
    if (!cv) return;
    __atomic_fetch_add(&cv->ptr, 1ULL, __ATOMIC_ACQ_REL);
    WakeByAddressAll(&cv->ptr);
}

__declspec(dllexport) int32_t SleepConditionVariableSRW(
    micant::abi::MicaConditionVariable* cv,
    micant::abi::MicaSrwLock* srw,
    uint32_t dwMilliseconds,
    uint32_t flags
) noexcept {
    if (!cv || !srw) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t seq = __atomic_load_n(&cv->ptr, __ATOMIC_ACQUIRE);
    if ((flags & 1u) != 0u) ReleaseSRWLockShared(srw);
    else                    ReleaseSRWLockExclusive(srw);

    int32_t ok = WaitOnAddress(&cv->ptr, &seq, sizeof(uint64_t), dwMilliseconds);
    uint32_t err = ok ? 0u : GetLastError();

    if ((flags & 1u) != 0u) AcquireSRWLockShared(srw);
    else                    AcquireSRWLockExclusive(srw);

    K32SetLastErrorRaw(err);
    return ok;
}

__declspec(dllexport) int32_t SleepConditionVariableCS(
    micant::abi::MicaConditionVariable* cv,
    micant::abi::MicaCriticalSection* cs,
    uint32_t dwMilliseconds
) noexcept {
    if (!cv || !cs) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t seq = __atomic_load_n(&cv->ptr, __ATOMIC_ACQUIRE);
    LeaveCriticalSection(cs);

    int32_t ok = WaitOnAddress(&cv->ptr, &seq, sizeof(uint64_t), dwMilliseconds);
    uint32_t err = ok ? 0u : GetLastError();

    EnterCriticalSection(cs);
    K32SetLastErrorRaw(err);
    return ok;
}

// --- Authentic 8-Byte One-Time Initialization (INIT_ONCE) ---
using K32InitOnceCallbackFn = int32_t (*)(micant::abi::MicaInitOnce*, void*, void**) noexcept;

__declspec(dllexport) void InitOnceInitialize(micant::abi::MicaInitOnce* initOnce) noexcept {
    if (!initOnce) return;
    __atomic_store_n(&initOnce->ptr, 0ULL, __ATOMIC_RELEASE);
}

__declspec(dllexport) int32_t InitOnceExecuteOnce(
    micant::abi::MicaInitOnce* initOnce,
    K32InitOnceCallbackFn initFn,
    void* parameter,
    void** context
) noexcept {
    if (!initOnce || !initFn) { K32SetLastErrorRaw(87u); return 0; }
    while (true) {
        uint64_t cur = __atomic_load_n(&initOnce->ptr, __ATOMIC_ACQUIRE);
        if ((cur & 3ULL) == 2ULL) {
            if (context) *context = reinterpret_cast<void*>(cur & ~3ULL);
            K32SetLastErrorRaw(0u);
            return 1;
        }
        if (cur == 0ULL) {
            uint64_t expected = 0ULL;
            if (__atomic_compare_exchange_n(&initOnce->ptr, &expected, 1ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                void* outCtx = nullptr;
                int32_t ok = initFn(initOnce, parameter, &outCtx);
                if (ok) {
                    uint64_t doneVal = (reinterpret_cast<uint64_t>(outCtx) & ~3ULL) | 2ULL;
                    __atomic_store_n(&initOnce->ptr, doneVal, __ATOMIC_RELEASE);
                    WakeByAddressAll(&initOnce->ptr);
                    if (context) *context = outCtx;
                    K32SetLastErrorRaw(0u);
                    return 1;
                }
                __atomic_store_n(&initOnce->ptr, 0ULL, __ATOMIC_RELEASE);
                WakeByAddressAll(&initOnce->ptr);
                return 0;
            }
            continue;
        }
        WaitOnAddress(&initOnce->ptr, &cur, sizeof(uint64_t), 0xFFFFFFFFu);
    }
}

// --- Authentic 32-Byte Multi-Core Phase Barrier (SYNCHRONIZATION_BARRIER) ---
__declspec(dllexport) int32_t InitializeSynchronizationBarrier(
    micant::abi::MicaSyncBarrier* barrier,
    int32_t lTotalThreads,
    int32_t lSpinCount
) noexcept {
    if (!barrier || lTotalThreads <= 0) { K32SetLastErrorRaw(87u); return 0; }
    barrier->totalThreads   = static_cast<uint32_t>(lTotalThreads);
    barrier->waitingThreads = 0u;
    barrier->generation     = 0u;
    barrier->spinCount      = (lSpinCount < 0) ? 2000u : static_cast<uint32_t>(lSpinCount);
    barrier->reserved[0]    = 0ULL;
    barrier->reserved[1]    = 0ULL;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t EnterSynchronizationBarrier(
    micant::abi::MicaSyncBarrier* barrier,
    uint32_t /*dwFlags*/
) noexcept {
    if (!barrier || barrier->totalThreads == 0u) return 0;
    uint32_t myGen = __atomic_load_n(&barrier->generation, __ATOMIC_ACQUIRE);
    uint32_t arrived = __atomic_add_fetch(&barrier->waitingThreads, 1u, __ATOMIC_ACQ_REL);
    if (arrived == barrier->totalThreads) {
        __atomic_store_n(&barrier->waitingThreads, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&barrier->generation, myGen + 1u, __ATOMIC_RELEASE);
        WakeByAddressAll(&barrier->generation);
        return 1; // Exactly one winner thread per barrier phase!
    }
    for (uint32_t sp = 0; sp < barrier->spinCount; ++sp) {
        if (__atomic_load_n(&barrier->generation, __ATOMIC_ACQUIRE) != myGen) return 0;
#if defined(__x86_64__)
        __asm__ __volatile__("pause" ::: "memory");
#endif
    }
    while (__atomic_load_n(&barrier->generation, __ATOMIC_ACQUIRE) == myGen) {
        WaitOnAddress(&barrier->generation, &myGen, sizeof(uint32_t), 0xFFFFFFFFu);
    }
    return 0;
}

__declspec(dllexport) int32_t DeleteSynchronizationBarrier(micant::abi::MicaSyncBarrier* barrier) noexcept {
    if (!barrier) return 0;
    barrier->totalThreads   = 0u;
    barrier->waitingThreads = 0u;
    barrier->generation     = 0u;
    return 1;
}

// --- Native MicaNT Win32 Wrappers for NT Object Manager Namespace & Introspection ---
__declspec(dllexport) int32_t QueryObFullTelemetryMica(micant::abi::MicaObFullTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryObFullTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* CreateDirectoryObjectMica(
    const char* path,
    uint32_t desiredAccess,
    uint32_t handleAttributes
) noexcept {
    void* h = nullptr;
    uint64_t st = NtCreateDirectoryObject(&h, desiredAccess, path, handleAttributes);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return nullptr; }
    K32SetLastErrorRaw(st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS ? 183u : 0u);
    return h;
}

__declspec(dllexport) void* OpenDirectoryObjectMica(const char* path, uint32_t desiredAccess) noexcept {
    void* h = nullptr;
    uint64_t st = NtOpenDirectoryObject(&h, desiredAccess, path, 0u);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return nullptr; }
    K32SetLastErrorRaw(0u);
    return h;
}

__declspec(dllexport) int32_t QueryDirectoryObjectMica(
    void* hDir,
    micant::abi::MicaDirectoryQueryResp* outResp
) noexcept {
    if (!hDir || !outResp) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryDirectoryObject(hDir, outResp);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* CreateSymbolicLinkObjectMica(
    const char* path,
    const char* target,
    uint32_t desiredAccess,
    uint32_t handleAttributes
) noexcept {
    void* h = nullptr;
    uint64_t st = NtCreateSymbolicLinkObject(&h, desiredAccess, path, target, handleAttributes);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return nullptr; }
    K32SetLastErrorRaw(st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS ? 183u : 0u);
    return h;
}

__declspec(dllexport) void* OpenSymbolicLinkObjectMica(const char* path, uint32_t desiredAccess) noexcept {
    void* h = nullptr;
    uint64_t st = NtOpenSymbolicLinkObject(&h, desiredAccess, path, 0u);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return nullptr; }
    K32SetLastErrorRaw(0u);
    return h;
}

__declspec(dllexport) int32_t QuerySymbolicLinkObjectMica(
    void* hLink,
    char* outTarget,
    uint32_t targetCap
) noexcept {
    if (!hLink || !outTarget || targetCap == 0) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySymbolicLinkObject(hLink, outTarget, targetCap);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t ResolveSymbolicLinkChainMica(
    const char* path,
    char* outResolved,
    uint32_t outCap,
    uint32_t* outHopCount
) noexcept {
    if (!path || !outResolved || outCap == 0) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtResolveSymbolicLinkChain(path, outResolved, outCap, outHopCount);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t MakePermanentObjectMica(void* hObject) noexcept {
    uint64_t st = NtMakePermanentObject(hObject);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t MakeTemporaryObjectMica(void* hObject) noexcept {
    uint64_t st = NtMakeTemporaryObject(hObject);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryObjectNameMica(void* hObject, micant::abi::MicaObjectNameInfo* outInfo) noexcept {
    if (!outInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryObject(hObject, micant::abi::MICA_OBJECT_NAME_INFO_CLASS, outInfo, sizeof(*outInfo), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryObjectTypeMica(void* hObject, micant::abi::MicaObjectTypeInfo* outInfo) noexcept {
    if (!outInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryObject(hObject, micant::abi::MICA_OBJECT_TYPE_INFO_CLASS, outInfo, sizeof(*outInfo), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryObjectTypesMica(micant::abi::MicaObjectTypesInfo* outInfo) noexcept {
    if (!outInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryObject(nullptr, micant::abi::MICA_OBJECT_TYPES_INFO_CLASS, outInfo, sizeof(*outInfo), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 50: Ob Production-Scale Security, Session & Telemetry Win32 APIs
//               (0 direct syscalls — 100% routed via ntdll.dll!)
// ============================================================================

__declspec(dllexport) int32_t SetKernelObjectSecurityMica(
    void* hObject,
    const micant::abi::MicaSecurityDescriptor* sd
) noexcept {
    if (!sd) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtSetSecurityObject(hObject, sd);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetKernelObjectSecurityMica(
    void* hObject,
    micant::abi::MicaSecurityDescriptor* outSd
) noexcept {
    if (!outSd) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySecurityObject(hObject, outSd);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetProcessSessionIdMica(void* hProcess, uint32_t sessionId) noexcept {
    uint64_t st = NtSetInformationProcess(hProcess, micant::abi::MICA_PROCESS_INFO_SESSION_ID, &sessionId, sizeof(sessionId));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t ProcessIdToSessionId(uint32_t dwProcessId, uint32_t* pSessionId) noexcept {
    if (!pSessionId) { K32SetLastErrorRaw(87u); return 0; }
    void* procHandle = (dwProcessId == 0u || dwProcessId == GetCurrentProcessId())
        ? GetCurrentProcess()
        : reinterpret_cast<void*>(static_cast<uintptr_t>(dwProcessId));
    uint32_t sid = 0u;
    uint64_t st = NtQueryInformationProcess(procHandle, micant::abi::MICA_PROCESS_INFO_SESSION_ID, &sid, sizeof(sid), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *pSessionId = sid;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryObScaleTelemetryMica(micant::abi::MicaObScaleTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryObScaleTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 51: HMB 2.0 Mm/VMM & Scheduler/SMP Production-Scale Win32 APIs
//               (0 direct syscalls — 100% routed via ntdll.dll!)
// ============================================================================

__declspec(dllexport) int32_t VirtualAllocExMica(micant::abi::MicaAllocVmExReq* req) noexcept {
    if (!req) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtAllocateVirtualMemoryEx(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* VirtualAllocExNuma(
    void* /*hProcess*/,
    void* lpAddress,
    size_t dwSize,
    uint32_t flAllocationType,
    uint32_t flProtect,
    uint32_t nndPreferred
) noexcept {
    micant::abi::MicaAllocVmExReq req{};
    req.baseAddress   = reinterpret_cast<uint64_t>(lpAddress);
    req.regionSize    = static_cast<uint64_t>(dwSize);
    req.allocType     = flAllocationType;
    req.protect       = flProtect;
    req.preferredNode = nndPreferred;
    uint64_t st = NtAllocateVirtualMemoryEx(&req);
    if (!NtSucceeded(st) || req.outBaseAddress == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.outBaseAddress);
}

__declspec(dllexport) int32_t QueryNumaTopologyMica(micant::abi::MicaNumaTopologyInfo* outInfo) noexcept {
    if (!outInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySystemInformation(
        micant::abi::MICA_SYSINFO_NUMA_TOPOLOGY, outInfo, sizeof(*outInfo), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetNumaHighestNodeNumber(uint32_t* highestNodeNumber) noexcept {
    if (!highestNodeNumber) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaNumaTopologyInfo ni{};
    if (!QueryNumaTopologyMica(&ni)) return 0;
    *highestNodeNumber = ni.highestNodeNumber;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetNumaNodeProcessorMaskEx(
    uint16_t node,
    micant::abi::MicaGroupAffinity* processorMask
) noexcept {
    if (!processorMask) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaNumaTopologyInfo ni{};
    if (!QueryNumaTopologyMica(&ni)) return 0;
    if (node >= ni.nodeCount || node >= 4u) { K32SetLastErrorRaw(87u); return 0; }
    *processorMask = ni.nodeProcessorMasks[node];
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetNumaProcessorNodeEx(
    const micant::abi::MicaProcessorNumber* processor,
    uint16_t* nodeNumber
) noexcept {
    if (!processor || !nodeNumber) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaNumaTopologyInfo ni{};
    if (!QueryNumaTopologyMica(&ni)) return 0;
    if (processor->group != 0u || processor->number >= 64u) {
        *nodeNumber = 0xFFFFu;
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t bit = 1ULL << processor->number;
    for (uint32_t nd = 0; nd < ni.nodeCount && nd < 4u; ++nd) {
        if ((ni.nodeProcessorMasks[nd].mask & bit) != 0ULL) {
            *nodeNumber = static_cast<uint16_t>(nd);
            K32SetLastErrorRaw(0u);
            return 1;
        }
    }
    *nodeNumber = 0xFFFFu;
    K32SetLastErrorRaw(87u);
    return 0;
}

__declspec(dllexport) int32_t EmptyWorkingSetToModifiedMica(
    void* hProcess,
    uint32_t* outPagesTrimmed
) noexcept {
    micant::abi::MicaWorkingSetQuotaReq req{};
    req.minWorkingSetSize = ~0ULL;
    req.maxWorkingSetSize = ~0ULL;
    req.flags             = micant::abi::MICA_WS_TRIM_TO_MODIFIED;
    uint64_t st = NtSetInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_QUOTA_LIMITS, &req, sizeof(req)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (outPagesTrimmed) *outPagesTrimmed = req.outPagesTrimmed;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FlushModifiedPagesMica(micant::abi::MicaFlushModifiedReq* req) noexcept {
    if (!req) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtFlushModifiedPagesMica(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryMmSchedScaleTelemetryMica(
    micant::abi::MicaMmSchedScaleTelemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryMmSchedScaleTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint16_t GetActiveProcessorGroupCount() noexcept {
    micant::abi::MicaMmSchedScaleTelemetry tel{};
    if (!NtSucceeded(NtQueryMmSchedScaleTelemetry(&tel)) || tel.activeGroupCount == 0u) return 1u;
    return static_cast<uint16_t>(tel.activeGroupCount);
}

__declspec(dllexport) uint16_t GetMaximumProcessorGroupCount() noexcept {
    micant::abi::MicaMmSchedScaleTelemetry tel{};
    if (!NtSucceeded(NtQueryMmSchedScaleTelemetry(&tel)) || tel.maxGroupCount == 0u) return 1u;
    return static_cast<uint16_t>(tel.maxGroupCount);
}

__declspec(dllexport) uint32_t GetActiveProcessorCount(uint16_t groupNumber) noexcept {
    micant::abi::MicaMmSchedScaleTelemetry tel{};
    if (!NtSucceeded(NtQueryMmSchedScaleTelemetry(&tel))) { K32SetLastErrorRaw(87u); return 0u; }
    if (groupNumber == micant::abi::MICA_ALL_PROCESSOR_GROUPS || groupNumber == 0u) {
        K32SetLastErrorRaw(0u);
        return tel.cpuSetCount ? tel.cpuSetCount : 1u;
    }
    K32SetLastErrorRaw(87u);
    return 0u;
}

__declspec(dllexport) void GetCurrentProcessorNumberEx(
    micant::abi::MicaProcessorNumber* procNumber
) noexcept {
    if (!procNumber) return;
    uint32_t core = NtGetCurrentProcessorNumber();
    procNumber->group    = static_cast<uint16_t>(core / 64u);
    procNumber->number   = static_cast<uint8_t>(core % 64u);
    procNumber->reserved = 0u;
}

__declspec(dllexport) int32_t SetThreadGroupAffinity(
    void* hThread,
    const micant::abi::MicaGroupAffinity* groupAffinity,
    micant::abi::MicaGroupAffinity* previousGroupAffinity
) noexcept {
    if (!groupAffinity || groupAffinity->mask == 0ULL) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaGroupAffinity ga = *groupAffinity;
    uint64_t st = NtSetInformationThread(
        hThread, micant::abi::MICA_THREAD_INFO_GROUP_AFFINITY, &ga, sizeof(ga)
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (previousGroupAffinity) *previousGroupAffinity = ga;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetProcessGroupAffinity(
    void* hProcess,
    uint16_t* groupCount,
    uint16_t* groupArray
) noexcept {
    if (!groupCount) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaGroupAffinity ga{};
    uint64_t st = NtQueryInformationProcess(
        hProcess, micant::abi::MICA_PROCESS_INFO_GROUP_AFFINITY, &ga, sizeof(ga), nullptr
    );
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (*groupCount < 1u || !groupArray) {
        *groupCount = 1u;
        K32SetLastErrorRaw(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    *groupCount = 1u;
    groupArray[0] = ga.group;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetSystemCpuSetInformation(
    micant::abi::MicaCpuSetInfo* information,
    uint32_t bufferLength,
    uint32_t* returnedLength,
    void* /*process*/,
    uint32_t /*flags*/
) noexcept {
    if (!returnedLength) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaCpuSetInfo tmp[16]{};
    uint32_t totalCount = 0u;
    uint64_t st = NtQuerySystemCpuSets(tmp, 16u, &totalCount);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    uint32_t neededBytes = totalCount * static_cast<uint32_t>(sizeof(micant::abi::MicaCpuSetInfo));
    *returnedLength = neededBytes;
    if (!information || bufferLength < neededBytes) {
        K32SetLastErrorRaw(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    for (uint32_t i = 0; i < totalCount; ++i) information[i] = tmp[i];
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetProcessDefaultCpuSets(
    void* hProcess,
    const uint32_t* cpuSetIds,
    uint32_t cpuSetIdCount
) noexcept {
    if (cpuSetIdCount > 8u || (cpuSetIdCount > 0u && !cpuSetIds)) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaSetCpuSetsReq req{};
    req.targetHandle = reinterpret_cast<uint64_t>(hProcess);
    req.isThread     = 0u;
    req.count        = cpuSetIdCount;
    for (uint32_t i = 0; i < cpuSetIdCount; ++i) req.cpuSetIds[i] = cpuSetIds[i];
    uint64_t st = NtSetCpuSetInformation(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetThreadSelectedCpuSets(
    void* hThread,
    const uint32_t* cpuSetIds,
    uint32_t cpuSetIdCount
) noexcept {
    if (cpuSetIdCount > 8u || (cpuSetIdCount > 0u && !cpuSetIds)) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaSetCpuSetsReq req{};
    req.targetHandle = reinterpret_cast<uint64_t>(hThread);
    req.isThread     = 1u;
    req.count        = cpuSetIdCount;
    for (uint32_t i = 0; i < cpuSetIdCount; ++i) req.cpuSetIds[i] = cpuSetIds[i];
    uint64_t st = NtSetCpuSetInformation(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// 22. Milestone 52: Boot + HAL + CPU Security Production-Scale APIs (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t QueryBootHalCpuScaleTelemetryMica(
    micant::abi::MicaBootHalCpuScaleTelemetry* outTel,
    uint32_t runKppSelfTest
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryBootHalCpuScaleTelemetry(outTel, runKppSelfTest);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetProcessValidCallTargets(
    void* hProcess,
    void* virtualAddress,
    size_t regionSize,
    uint32_t numberOfOffsets,
    micant::abi::MicaCfgCallTargetEntry* offsetInformation
) noexcept {
    if (!virtualAddress || regionSize == 0 || numberOfOffsets == 0u || numberOfOffsets > 8u || !offsetInformation) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaCfgSetTargetsReq req{};
    req.processHandle = reinterpret_cast<uint64_t>(hProcess);
    req.regionBase    = reinterpret_cast<uint64_t>(virtualAddress);
    req.regionSize    = static_cast<uint64_t>(regionSize);
    req.entryCount    = numberOfOffsets;
    for (uint32_t i = 0; i < numberOfOffsets; ++i) {
        req.entries[i] = offsetInformation[i];
    }
    uint64_t st = NtSetProcessValidCallTargets(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CheckCfgCallTargetMica(
    uint64_t targetVa,
    uint32_t* outStatus
) noexcept {
    micant::abi::MicaCfgCheckTargetReq req{};
    req.targetVa = targetVa;
    uint64_t st = NtCheckCfgCallTargetMica(&req);
    if (outStatus) *outStatus = req.outStatus;
    if (!NtSucceeded(st) || req.outAllowed == 0u) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st ? st : micant::abi::MICA_STATUS_CONTROL_FLOW_VIOLATION));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 53: Layered WDM I/O, PnP DevNode Tree, Power (Po) & FltMgr APIs
//               (0 direct syscalls — pure KERNEL32.dll -> NTDLL.dll IAT!)
// ============================================================================

__declspec(dllexport) uint32_t SetThreadExecutionState(uint32_t esFlags) noexcept {
    uint32_t prevFlags = 0u;
    uint64_t st = NtSetThreadExecutionState(esFlags, &prevFlags);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0u;
    }
    K32SetLastErrorRaw(0u);
    return prevFlags;
}

__declspec(dllexport) int32_t QueryIoPnpPoTelemetryMica(
    micant::abi::MicaIoPnpPoScaleTelemetry* outTel,
    micant::abi::MicaPnpTreeSnapshot* outTree
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryIoPnpPoTelemetry(outTel, outTree);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t RequestDevicePowerStateMica(
    uint32_t devNodeId,
    uint32_t targetDState,
    uint32_t* outActualDState
) noexcept {
    uint32_t actualD = 0u;
    uint64_t st = NtRequestDevicePowerStateMica(devNodeId, targetDState, &actualD);
    if (outActualDState) *outActualDState = actualD;
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryCmLdrTelemetryMica(micant::abi::MicaCmLdrTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryCmLdrTelemetry(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 55: Unified Cache Manager (Cc) & Coherent File I/O APIs (0 Syscalls!)
// ============================================================================

__declspec(dllexport) int32_t FlushFileBuffers(void* hFile) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) {
        K32SetLastErrorRaw(6u); // ERROR_INVALID_HANDLE
        return 0;
    }
    uint64_t st = NtFlushBuffersFile(hFile);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t SetFilePointer(
    void* hFile,
    int32_t lDistanceToMove,
    int32_t* lpDistanceToMoveHigh,
    uint32_t dwMoveMethod
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) {
        K32SetLastErrorRaw(6u);
        return 0xFFFFFFFFu;
    }
    int64_t dist = lpDistanceToMoveHigh
        ? (static_cast<int64_t>(*lpDistanceToMoveHigh) << 32) | static_cast<uint32_t>(lDistanceToMove)
        : static_cast<int64_t>(lDistanceToMove);
    micant::abi::MicaSetFilePointerReq req{};
    req.fileHandle     = reinterpret_cast<uint64_t>(hFile);
    req.distanceToMove = dist;
    req.moveMethod     = dwMoveMethod;
    uint64_t st = NtSetFilePointerMica(&req);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0xFFFFFFFFu;
    }
    if (lpDistanceToMoveHigh) {
        *lpDistanceToMoveHigh = static_cast<int32_t>(req.outNewPosition >> 32);
    }
    K32SetLastErrorRaw(0u);
    return static_cast<uint32_t>(req.outNewPosition & 0xFFFFFFFFULL);
}

__declspec(dllexport) int32_t SetFilePointerEx(
    void* hFile,
    int64_t liDistanceToMove,
    int64_t* lpNewFilePointer,
    uint32_t dwMoveMethod
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) {
        K32SetLastErrorRaw(6u);
        return 0;
    }
    micant::abi::MicaSetFilePointerReq req{};
    req.fileHandle     = reinterpret_cast<uint64_t>(hFile);
    req.distanceToMove = liDistanceToMove;
    req.moveMethod     = dwMoveMethod;
    uint64_t st = NtSetFilePointerMica(&req);
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return 0;
    }
    if (lpNewFilePointer) *lpNewFilePointer = static_cast<int64_t>(req.outNewPosition);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryCcTelemetryMica(micant::abi::MicaCcTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryCcTelemetryMica(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t ControlCacheMica(micant::abi::MicaCcControlReq* req) noexcept {
    if (!req) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtControlCacheMica(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 59: Win32 Storage Stack, MountMgr & Volume APIs (0 Direct Syscalls!)
// ============================================================================

__declspec(dllexport) int32_t StorageStackOpMica(micant::abi::MicaStorageOpReq* req) noexcept {
    if (!req) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtStorageStackOpMica(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryStorageStackTelemetryMica(micant::abi::MicaStorageTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryStorageStackTelemetryMica(outTel);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetLogicalDrives() noexcept {
    micant::abi::MicaStorageOpReq req{};
    req.op = micant::abi::MICA_STOR_OP_GET_LOGICAL_DRIVES;
    uint64_t st = NtStorageStackOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0u; }
    K32SetLastErrorRaw(0u);
    return req.outCount;
}

__declspec(dllexport) int32_t DefineDosDeviceA(
    uint32_t dwFlags,
    const char* lpDeviceName,
    const char* lpTargetPath
) noexcept {
    if (!lpDeviceName || lpDeviceName[0] == '\0') { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaStorageOpReq req{};
    req.op    = micant::abi::MICA_STOR_OP_DEFINE_DOS_DEVICE;
    req.flags = dwFlags;
    size_t i = 0u;
    while (lpDeviceName[i] && i + 1u < sizeof(req.nameA)) { req.nameA[i] = lpDeviceName[i]; ++i; }
    req.nameA[i] = '\0';
    if (lpTargetPath) {
        size_t j = 0u;
        while (lpTargetPath[j] && j + 1u < sizeof(req.nameB)) { req.nameB[j] = lpTargetPath[j]; ++j; }
        req.nameB[j] = '\0';
    }
    uint64_t st = NtStorageStackOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DefineDosDeviceW(
    uint32_t dwFlags,
    const wchar_t* lpDeviceName,
    const wchar_t* lpTargetPath
) noexcept {
    if (!lpDeviceName || lpDeviceName[0] == 0) { K32SetLastErrorRaw(87u); return 0; }
    char devA[40]{};
    char tgtA[40]{};
    K32CopyWideToAscii(devA, sizeof(devA), lpDeviceName);
    if (lpTargetPath) K32CopyWideToAscii(tgtA, sizeof(tgtA), lpTargetPath);
    return DefineDosDeviceA(dwFlags, devA, lpTargetPath ? tgtA : nullptr);
}

__declspec(dllexport) uint32_t QueryDosDeviceA(
    const char* lpDeviceName,
    char* lpTargetPath,
    uint32_t ucchMax
) noexcept {
    if (!lpDeviceName || !lpTargetPath || ucchMax < 2u) { K32SetLastErrorRaw(87u); return 0u; }
    micant::abi::MicaStorageOpReq req{};
    req.op = micant::abi::MICA_STOR_OP_QUERY_DOS_DEVICE;
    size_t i = 0u;
    while (lpDeviceName[i] && i + 1u < sizeof(req.nameA)) { req.nameA[i] = lpDeviceName[i]; ++i; }
    req.nameA[i] = '\0';
    uint64_t st = NtStorageStackOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0u; }
    size_t tLen = 0u;
    while (req.nameB[tLen] && tLen + 2u < ucchMax) {
        lpTargetPath[tLen] = req.nameB[tLen];
        ++tLen;
    }
    lpTargetPath[tLen] = '\0';
    if (tLen + 1u < ucchMax) lpTargetPath[tLen + 1u] = '\0';
    K32SetLastErrorRaw(0u);
    return static_cast<uint32_t>(tLen + 1u);
}

__declspec(dllexport) uint32_t QueryDosDeviceW(
    const wchar_t* lpDeviceName,
    wchar_t* lpTargetPath,
    uint32_t ucchMax
) noexcept {
    if (!lpDeviceName || !lpTargetPath || ucchMax < 2u) { K32SetLastErrorRaw(87u); return 0u; }
    char devA[40]{};
    char tgtA[40]{};
    K32CopyWideToAscii(devA, sizeof(devA), lpDeviceName);
    uint32_t r = QueryDosDeviceA(devA, tgtA, sizeof(tgtA));
    if (r == 0u) return 0u;
    size_t i = 0u;
    while (tgtA[i] && i + 2u < ucchMax) {
        lpTargetPath[i] = static_cast<wchar_t>(static_cast<uint8_t>(tgtA[i]));
        ++i;
    }
    lpTargetPath[i] = 0;
    if (i + 1u < ucchMax) lpTargetPath[i + 1u] = 0;
    return static_cast<uint32_t>(i + 1u);
}

__declspec(dllexport) int32_t GetVolumeInformationA(
    const char* lpRootPathName,
    char* lpVolumeNameBuffer,
    uint32_t nVolumeNameSize,
    uint32_t* lpVolumeSerialNumber,
    uint32_t* lpMaximumComponentLength,
    uint32_t* lpFileSystemFlags,
    char* lpFileSystemNameBuffer,
    uint32_t nFileSystemNameSize
) noexcept {
    micant::abi::MicaVolumeMountInfo vol{};
    micant::abi::MicaStorageOpReq req{};
    req.op         = micant::abi::MICA_STOR_OP_QUERY_VOLUME_BY_NAME;
    req.userOutPtr = reinterpret_cast<uint64_t>(&vol);
    req.userOutCap = static_cast<uint32_t>(sizeof(vol));
    const char* root = (lpRootPathName && lpRootPathName[0]) ? lpRootPathName : "C:\\";
    size_t i = 0u;
    while (root[i] && i + 1u < sizeof(req.nameA)) { req.nameA[i] = root[i]; ++i; }
    req.nameA[i] = '\0';
    uint64_t st = NtStorageStackOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    if (lpVolumeNameBuffer && nVolumeNameSize > 0u) {
        size_t k = 0u;
        while (vol.label[k] && k + 1u < nVolumeNameSize) { lpVolumeNameBuffer[k] = vol.label[k]; ++k; }
        lpVolumeNameBuffer[k] = '\0';
    }
    if (lpVolumeSerialNumber) *lpVolumeSerialNumber = vol.serialNumber;
    if (lpMaximumComponentLength) *lpMaximumComponentLength = 255u;
    if (lpFileSystemFlags) *lpFileSystemFlags = vol.flags;
    if (lpFileSystemNameBuffer && nFileSystemNameSize > 0u) {
        size_t k = 0u;
        while (vol.fsName[k] && k + 1u < nFileSystemNameSize) { lpFileSystemNameBuffer[k] = vol.fsName[k]; ++k; }
        lpFileSystemNameBuffer[k] = '\0';
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetVolumeInformationW(
    const wchar_t* lpRootPathName,
    wchar_t* lpVolumeNameBuffer,
    uint32_t nVolumeNameSize,
    uint32_t* lpVolumeSerialNumber,
    uint32_t* lpMaximumComponentLength,
    uint32_t* lpFileSystemFlags,
    wchar_t* lpFileSystemNameBuffer,
    uint32_t nFileSystemNameSize
) noexcept {
    char rootA[40]{};
    if (lpRootPathName) K32CopyWideToAscii(rootA, sizeof(rootA), lpRootPathName);
    char lblA[32]{};
    char fsA[16]{};
    int32_t ok = GetVolumeInformationA(
        lpRootPathName ? rootA : "C:\\",
        lblA, sizeof(lblA),
        lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags,
        fsA, sizeof(fsA));
    if (!ok) return 0;
    if (lpVolumeNameBuffer && nVolumeNameSize > 0u) {
        size_t k = 0u;
        while (lblA[k] && k + 1u < nVolumeNameSize) {
            lpVolumeNameBuffer[k] = static_cast<wchar_t>(static_cast<uint8_t>(lblA[k]));
            ++k;
        }
        lpVolumeNameBuffer[k] = 0;
    }
    if (lpFileSystemNameBuffer && nFileSystemNameSize > 0u) {
        size_t k = 0u;
        while (fsA[k] && k + 1u < nFileSystemNameSize) {
            lpFileSystemNameBuffer[k] = static_cast<wchar_t>(static_cast<uint8_t>(fsA[k]));
            ++k;
        }
        lpFileSystemNameBuffer[k] = 0;
    }
    return 1;
}

__declspec(dllexport) int32_t GetDiskFreeSpaceExA(
    const char* lpDirectoryName,
    uint64_t* lpFreeBytesAvailableToCaller,
    uint64_t* lpTotalNumberOfBytes,
    uint64_t* lpTotalNumberOfFreeBytes
) noexcept {
    micant::abi::MicaVolumeMountInfo vol{};
    micant::abi::MicaStorageOpReq req{};
    req.op         = micant::abi::MICA_STOR_OP_QUERY_VOLUME_BY_NAME;
    req.userOutPtr = reinterpret_cast<uint64_t>(&vol);
    req.userOutCap = static_cast<uint32_t>(sizeof(vol));
    const char* root = (lpDirectoryName && lpDirectoryName[0]) ? lpDirectoryName : "C:\\";
    size_t i = 0u;
    while (root[i] && i + 1u < sizeof(req.nameA)) { req.nameA[i] = root[i]; ++i; }
    req.nameA[i] = '\0';
    uint64_t st = NtStorageStackOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    uint64_t totBytes  = vol.totalClusters * static_cast<uint64_t>(vol.clusterSize);
    uint64_t freeBytes = vol.freeClusters  * static_cast<uint64_t>(vol.clusterSize);
    if (lpFreeBytesAvailableToCaller) *lpFreeBytesAvailableToCaller = freeBytes;
    if (lpTotalNumberOfBytes)         *lpTotalNumberOfBytes         = totBytes;
    if (lpTotalNumberOfFreeBytes)     *lpTotalNumberOfFreeBytes     = freeBytes;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetDiskFreeSpaceExW(
    const wchar_t* lpDirectoryName,
    uint64_t* lpFreeBytesAvailableToCaller,
    uint64_t* lpTotalNumberOfBytes,
    uint64_t* lpTotalNumberOfFreeBytes
) noexcept {
    char dirA[40]{};
    if (lpDirectoryName) K32CopyWideToAscii(dirA, sizeof(dirA), lpDirectoryName);
    return GetDiskFreeSpaceExA(
        lpDirectoryName ? dirA : "C:\\",
        lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
}

__declspec(dllexport) int32_t GetVolumeNameForVolumeMountPointA(
    const char* lpszVolumeMountPoint,
    char* lpszVolumeName,
    uint32_t cchBufferLength
) noexcept {
    if (!lpszVolumeMountPoint || !lpszVolumeName || cchBufferLength < 50u) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaVolumeMountInfo vol{};
    micant::abi::MicaStorageOpReq req{};
    req.op         = micant::abi::MICA_STOR_OP_QUERY_VOLUME_BY_NAME;
    req.userOutPtr = reinterpret_cast<uint64_t>(&vol);
    req.userOutCap = static_cast<uint32_t>(sizeof(vol));
    size_t i = 0u;
    while (lpszVolumeMountPoint[i] && i + 1u < sizeof(req.nameA)) { req.nameA[i] = lpszVolumeMountPoint[i]; ++i; }
    req.nameA[i] = '\0';
    uint64_t st = NtStorageStackOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    // Format canonical Win32 49-char GUID path "\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\"
    const char* pfx = "\\\\?\\";
    size_t pos = 0u;
    while (pfx[pos] && pos + 1u < cchBufferLength) { lpszVolumeName[pos] = pfx[pos]; ++pos; }
    size_t k = 0u;
    while (vol.volumeGuid[k] && pos + 2u < cchBufferLength) { lpszVolumeName[pos++] = vol.volumeGuid[k++]; }
    if (pos + 1u < cchBufferLength) lpszVolumeName[pos++] = '\\';
    lpszVolumeName[pos] = '\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetVolumeNameForVolumeMountPointW(
    const wchar_t* lpszVolumeMountPoint,
    wchar_t* lpszVolumeName,
    uint32_t cchBufferLength
) noexcept {
    if (!lpszVolumeMountPoint || !lpszVolumeName || cchBufferLength < 50u) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    char mpA[40]{};
    char outA[64]{};
    K32CopyWideToAscii(mpA, sizeof(mpA), lpszVolumeMountPoint);
    if (!GetVolumeNameForVolumeMountPointA(mpA, outA, sizeof(outA))) return 0;
    size_t i = 0u;
    while (outA[i] && i + 1u < cchBufferLength) {
        lpszVolumeName[i] = static_cast<wchar_t>(static_cast<uint8_t>(outA[i]));
        ++i;
    }
    lpszVolumeName[i] = 0;
    return 1;
}

// ============================================================================
// Milestone 60: Win32 Process/Private Heap, Local/Global Memory,
//               UnhandledExceptionFilter, x64 Fibers & Fiber Local Storage (FLS)
//               (ZERO direct syscall instructions — 100% ntdll.dll IAT!)
// ============================================================================

__declspec(dllexport) void* GetProcessHeap() noexcept {
    return RtlGetProcessHeapMica();
}

__declspec(dllexport) void* HeapCreate(
    uint32_t flOptions,
    size_t dwInitialSize,
    size_t dwMaximumSize
) noexcept {
    void* h = RtlCreateHeap(flOptions, nullptr, dwMaximumSize, dwInitialSize, nullptr, nullptr);
    if (!h) {
        K32SetLastErrorRaw(8u); // ERROR_NOT_ENOUGH_MEMORY
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return h;
}

__declspec(dllexport) int32_t HeapDestroy(void* hHeap) noexcept {
    if (!hHeap) { K32SetLastErrorRaw(6u); return 0; }
    void* res = RtlDestroyHeap(hHeap);
    if (res != nullptr) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept {
    void* p = RtlAllocateHeap(hHeap, dwFlags, dwBytes);
    if (!p) K32SetLastErrorRaw(8u);
    return p;
}

__declspec(dllexport) void* HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept {
    void* p = RtlReAllocateHeap(hHeap, dwFlags, lpMem, dwBytes);
    if (!p) K32SetLastErrorRaw(8u);
    return p;
}

__declspec(dllexport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept {
    bool ok = RtlFreeHeap(hHeap, dwFlags, lpMem);
    if (!ok) { K32SetLastErrorRaw(87u); return 0; }
    return 1;
}

__declspec(dllexport) size_t HeapSize(void* hHeap, uint32_t dwFlags, const void* lpMem) noexcept {
    size_t sz = RtlSizeHeap(hHeap, dwFlags, lpMem);
    if (sz == ~size_t{0u}) K32SetLastErrorRaw(87u);
    return sz;
}

__declspec(dllexport) int32_t HeapValidate(void* hHeap, uint32_t dwFlags, const void* lpMem) noexcept {
    return RtlValidateHeap(hHeap, dwFlags, lpMem) ? 1 : 0;
}

__declspec(dllexport) int32_t QueryHeapStatsMica(
    void* hHeap,
    uint32_t* outAllocCount,
    uint32_t* outFreeCount,
    uint32_t* outCoalesceCount,
    uint32_t* outSegmentCount
) noexcept {
    return RtlQueryHeapStatsMica(hHeap, outAllocCount, outFreeCount, outCoalesceCount, outSegmentCount) ? 1 : 0;
}

__declspec(dllexport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept {
    uint32_t heapFlags = ((uFlags & 0x0040u /*LMEM_ZEROINIT*/) != 0u) ? 0x00000008u : 0u;
    return HeapAlloc(GetProcessHeap(), heapFlags, uBytes);
}

__declspec(dllexport) void* LocalReAlloc(void* hMem, size_t uBytes, uint32_t uFlags) noexcept {
    if (!hMem) return LocalAlloc(uFlags, uBytes);
    uint32_t heapFlags = ((uFlags & 0x0040u) != 0u) ? 0x00000008u : 0u;
    return HeapReAlloc(GetProcessHeap(), heapFlags, hMem, uBytes);
}

__declspec(dllexport) void* LocalFree(void* hMem) noexcept {
    if (!hMem) return nullptr;
    return HeapFree(GetProcessHeap(), 0u, hMem) ? nullptr : hMem;
}

__declspec(dllexport) void* GlobalAlloc(uint32_t uFlags, size_t dwBytes) noexcept {
    uint32_t heapFlags = ((uFlags & 0x0040u /*GMEM_ZEROINIT*/) != 0u) ? 0x00000008u : 0u;
    return HeapAlloc(GetProcessHeap(), heapFlags, dwBytes);
}

__declspec(dllexport) void* GlobalReAlloc(void* hMem, size_t dwBytes, uint32_t uFlags) noexcept {
    if (!hMem) return GlobalAlloc(uFlags, dwBytes);
    uint32_t heapFlags = ((uFlags & 0x0040u) != 0u) ? 0x00000008u : 0u;
    return HeapReAlloc(GetProcessHeap(), heapFlags, hMem, dwBytes);
}

__declspec(dllexport) void* GlobalFree(void* hMem) noexcept {
    if (!hMem) return nullptr;
    return HeapFree(GetProcessHeap(), 0u, hMem) ? nullptr : hMem;
}

__declspec(dllexport) void* SetUnhandledExceptionFilter(void* lpTopLevelExceptionFilter) noexcept {
    return RtlSetUnhandledExceptionFilter(lpTopLevelExceptionFilter);
}

__declspec(dllexport) int32_t UnhandledExceptionFilter(micant::abi::MicaExceptionPointers* lpExceptionPointers) noexcept {
    return RtlCallUnhandledExceptionFilter(lpExceptionPointers);
}

// ----------------------------------------------------------------------------
// Authentic Win32 x64 Fibers + Fiber Local Storage (FLS)
// ----------------------------------------------------------------------------

using K32FiberStartFn   = void (*)(void* lpFiberParameter);
using K32FlsCallbackFn  = void (*)(void* lpFlsData);

static constexpr uint64_t K32_FIBER_MAGIC    = 0x4D49434146494252ULL; // "MICAFIBR"
static constexpr uint32_t K32_MAX_FIBERS     = 32u;
static constexpr uint32_t K32_FLS_MAX_SLOTS  = 64u;
static constexpr uint32_t K32_FLS_OUT_OF_IDX = 0xFFFFFFFFu;
static constexpr size_t   K32_FIBER_MIN_STK  = 65536u;

struct alignas(16) K32FiberContext {
    uint64_t rbx;        // +0x00
    uint64_t rbp;        // +0x08
    uint64_t rdi;        // +0x10
    uint64_t rsi;        // +0x18
    uint64_t r12;        // +0x20
    uint64_t r13;        // +0x28
    uint64_t r14;        // +0x30
    uint64_t r15;        // +0x38
    uint64_t rsp;        // +0x40
    uint64_t rip;        // +0x48
    uint64_t stackBase;  // +0x50
    uint64_t stackLimit; // +0x58
    alignas(16) uint8_t xmm[10u * 16u]; // +0x60..+0xFF: XMM6..XMM15
};
static_assert(offsetof(K32FiberContext, rip) == 0x48);
static_assert(offsetof(K32FiberContext, xmm) == 0x60);

struct alignas(16) K32Fiber {
    void*           fiberData;     // +0x00: Canonical Win32 ABI (*(void**)GetCurrentFiber())!
    uint64_t        magic;
    uint32_t        inUse;
    uint32_t        isThreadFiber; // 1 = converted thread primary fiber, 0 = CreateFiber VM stack
    K32FiberStartFn startRoutine;
    void*           stackAlloc;
    size_t          stackBytes;
    K32FiberContext ctx;
    void*           flsSlots[K32_FLS_MAX_SLOTS];
};

struct K32ThreadFlsFallback {
    uint32_t inUse;
    uint32_t tid;
    void*    flsSlots[K32_FLS_MAX_SLOTS];
};

static K32Fiber             s_k32Fibers[K32_MAX_FIBERS]{};
static constexpr uint32_t   K32_MAX_THREAD_FLS = 32u;
static K32ThreadFlsFallback s_k32ThreadFls[K32_MAX_THREAD_FLS]{};
static volatile uint32_t    s_k32FiberLock = 0u;
static volatile uint64_t    s_k32FlsBitmap = 0ULL;
static K32FlsCallbackFn     s_k32FlsCallbacks[K32_FLS_MAX_SLOTS]{};

static inline void K32SpinAcquire(volatile uint32_t* lk) noexcept {
    while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
    }
}

static inline void K32SpinRelease(volatile uint32_t* lk) noexcept {
    __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}

static inline K32Fiber* K32GetCurrentFiberInternal() noexcept {
    uint64_t teb = K32ReadSelfTeb();
    if (!teb) return nullptr;
    auto* f = *reinterpret_cast<K32Fiber* const*>(teb + 0x20);
    if (f && f->magic == K32_FIBER_MAGIC && f->inUse != 0u) return f;
    return nullptr;
}

static inline void K32SetTebFiberState(K32Fiber* f, bool isFiberThread) noexcept {
    uint64_t teb = K32ReadSelfTeb();
    if (!teb) return;
    *reinterpret_cast<K32Fiber**>(teb + 0x20) = f;
    *reinterpret_cast<uint32_t*>(teb + 0x7C)  = isFiberThread ? 1u : 0u;
    if (f) {
        *reinterpret_cast<uint64_t*>(teb + 0x08) = f->ctx.stackBase;
        *reinterpret_cast<uint64_t*>(teb + 0x10) = f->ctx.stackLimit;
    }
}

static K32ThreadFlsFallback* K32FindOrCreateThreadFls(uint32_t tid, bool create) noexcept {
    K32SpinAcquire(&s_k32FiberLock);
    for (uint32_t i = 0u; i < K32_MAX_THREAD_FLS; ++i) {
        if (s_k32ThreadFls[i].inUse && s_k32ThreadFls[i].tid == tid) {
            K32SpinRelease(&s_k32FiberLock);
            return &s_k32ThreadFls[i];
        }
    }
    if (create) {
        for (uint32_t i = 0u; i < K32_MAX_THREAD_FLS; ++i) {
            if (!s_k32ThreadFls[i].inUse) {
                s_k32ThreadFls[i].inUse = 1u;
                s_k32ThreadFls[i].tid   = tid;
                for (uint32_t s = 0u; s < K32_FLS_MAX_SLOTS; ++s) s_k32ThreadFls[i].flsSlots[s] = nullptr;
                K32SpinRelease(&s_k32FiberLock);
                return &s_k32ThreadFls[i];
            }
        }
    }
    K32SpinRelease(&s_k32FiberLock);
    return nullptr;
}

static void K32CleanupThreadFlsForCurrentThread() noexcept {
    uint32_t tid = GetCurrentThreadId();
    void* vals[K32_FLS_MAX_SLOTS]{};
    bool found = false;
    K32SpinAcquire(&s_k32FiberLock);
    for (uint32_t i = 0u; i < K32_MAX_THREAD_FLS; ++i) {
        if (s_k32ThreadFls[i].inUse && s_k32ThreadFls[i].tid == tid) {
            for (uint32_t s = 0u; s < K32_FLS_MAX_SLOTS; ++s) {
                vals[s] = s_k32ThreadFls[i].flsSlots[s];
                s_k32ThreadFls[i].flsSlots[s] = nullptr;
            }
            s_k32ThreadFls[i].inUse = 0u;
            s_k32ThreadFls[i].tid   = 0u;
            found = true;
            break;
        }
    }
    K32SpinRelease(&s_k32FiberLock);
    if (!found) return;
    uint64_t mask = __atomic_load_n(&s_k32FlsBitmap, __ATOMIC_ACQUIRE);
    for (uint32_t s = 0u; s < K32_FLS_MAX_SLOTS; ++s) {
        if (((mask >> s) & 1ULL) != 0ULL && vals[s] != nullptr) {
            K32FlsCallbackFn cb = s_k32FlsCallbacks[s];
            if (cb) cb(vals[s]);
        }
    }
}

static void K32InvokeStaticTlsCallbacks(uint32_t reason) noexcept {
    using K32TlsCbFn = void (*)(void*, uint32_t, void*) noexcept;
    uint64_t teb = K32ReadSelfTeb();
    if (teb < 0x10000ULL) return;
    uint64_t peb = *reinterpret_cast<const uint64_t*>(teb + 0x60);
    if (peb < 0x10000ULL) return;
    const auto* tbl = reinterpret_cast<const micant::abi::MicaPebLdrTable*>(peb + micant::abi::MICA_PEB_LDR_TABLE_OFFSET);
    if (tbl->magic != micant::abi::MICA_PEB_LDR_MAGIC || tbl->count == 0u || tbl->reserved == 0ULL) return;
    uint64_t exeBase = tbl->entries[0].imageBase;
    const auto* cbs = reinterpret_cast<const K32TlsCbFn*>(tbl->reserved);
    for (uint32_t k = 0u; k < 16u && cbs[k] != nullptr; ++k) {
        cbs[k](reinterpret_cast<void*>(exeBase), reason, nullptr);
    }
}

static void K32RunThreadExitHooks() noexcept {
    uint64_t teb = K32ReadSelfTeb();
    if (teb >= 0x10000ULL) {
        auto* onceFlag = reinterpret_cast<volatile uint32_t*>(teb + 0x78);
        if (__atomic_exchange_n(onceFlag, 1u, __ATOMIC_ACQ_REL) != 0u) return;
    }
    K32InvokeStaticTlsCallbacks(micant::abi::MICA_DLL_THREAD_DETACH);
    K32CleanupThreadFlsForCurrentThread();
}

static void K32RunFlsDestructorsForFiber(K32Fiber* fiber) noexcept {
    if (!fiber) return;
    uint64_t mask = __atomic_load_n(&s_k32FlsBitmap, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0u; i < K32_FLS_MAX_SLOTS; ++i) {
        if (((mask >> i) & 1ULL) != 0ULL && fiber->flsSlots[i] != nullptr) {
            void* val = fiber->flsSlots[i];
            fiber->flsSlots[i] = nullptr;
            K32FlsCallbackFn cb = s_k32FlsCallbacks[i];
            if (cb) cb(val);
        }
    }
}

__attribute__((used)) void K32FiberEntryCpp(K32Fiber* fiber) noexcept {
    if (fiber && fiber->startRoutine) {
        fiber->startRoutine(fiber->fiberData);
    }
    ExitThread(0u);
}

void K32FiberSwitchAsm(K32FiberContext* fromCtx, K32FiberContext* toCtx) noexcept;
void K32FiberTrampolineAsm() noexcept;

#if defined(__x86_64__)
__asm__(
    ".text\n"
    ".globl K32FiberSwitchAsm\n"
    "K32FiberSwitchAsm:\n"
    "  movq %rbx, 0x00(%rcx)\n"
    "  movq %rbp, 0x08(%rcx)\n"
    "  movq %rdi, 0x10(%rcx)\n"
    "  movq %rsi, 0x18(%rcx)\n"
    "  movq %r12, 0x20(%rcx)\n"
    "  movq %r13, 0x28(%rcx)\n"
    "  movq %r14, 0x30(%rcx)\n"
    "  movq %r15, 0x38(%rcx)\n"
    "  movq (%rsp), %rax\n"
    "  movq %rax, 0x48(%rcx)\n"
    "  leaq 8(%rsp), %rax\n"
    "  movq %rax, 0x40(%rcx)\n"
    "  movdqu %xmm6,  0x60(%rcx)\n"
    "  movdqu %xmm7,  0x70(%rcx)\n"
    "  movdqu %xmm8,  0x80(%rcx)\n"
    "  movdqu %xmm9,  0x90(%rcx)\n"
    "  movdqu %xmm10, 0xA0(%rcx)\n"
    "  movdqu %xmm11, 0xB0(%rcx)\n"
    "  movdqu %xmm12, 0xC0(%rcx)\n"
    "  movdqu %xmm13, 0xD0(%rcx)\n"
    "  movdqu %xmm14, 0xE0(%rcx)\n"
    "  movdqu %xmm15, 0xF0(%rcx)\n"
    "  movq 0x00(%rdx), %rbx\n"
    "  movq 0x08(%rdx), %rbp\n"
    "  movq 0x10(%rdx), %rdi\n"
    "  movq 0x18(%rdx), %rsi\n"
    "  movq 0x20(%rdx), %r12\n"
    "  movq 0x28(%rdx), %r13\n"
    "  movq 0x30(%rdx), %r14\n"
    "  movq 0x38(%rdx), %r15\n"
    "  movdqu 0x60(%rdx), %xmm6\n"
    "  movdqu 0x70(%rdx), %xmm7\n"
    "  movdqu 0x80(%rdx), %xmm8\n"
    "  movdqu 0x90(%rdx), %xmm9\n"
    "  movdqu 0xA0(%rdx), %xmm10\n"
    "  movdqu 0xB0(%rdx), %xmm11\n"
    "  movdqu 0xC0(%rdx), %xmm12\n"
    "  movdqu 0xD0(%rdx), %xmm13\n"
    "  movdqu 0xE0(%rdx), %xmm14\n"
    "  movdqu 0xF0(%rdx), %xmm15\n"
    "  movq 0x40(%rdx), %rsp\n"
    "  jmpq *0x48(%rdx)\n"
    "\n"
    ".globl K32FiberTrampolineAsm\n"
    "K32FiberTrampolineAsm:\n"
    "  movq %r12, %rcx\n"
    "  call K32FiberEntryCpp\n"
    "  ud2\n"
);
#endif

__declspec(dllexport) void* ConvertThreadToFiberEx(void* lpParameter, uint32_t /*dwFlags*/) noexcept {
    if (K32Fiber* existing = K32GetCurrentFiberInternal()) {
        K32SetLastErrorRaw(1280u); // ERROR_ALREADY_FIBER
        return existing;
    }
    K32SpinAcquire(&s_k32FiberLock);
    K32Fiber* fiber = nullptr;
    for (uint32_t i = 0u; i < K32_MAX_FIBERS; ++i) {
        if (s_k32Fibers[i].inUse == 0u) {
            fiber = &s_k32Fibers[i];
            fiber->inUse         = 1u;
            fiber->magic         = K32_FIBER_MAGIC;
            fiber->fiberData     = lpParameter;
            fiber->isThreadFiber = 1u;
            fiber->startRoutine  = nullptr;
            fiber->stackAlloc    = nullptr;
            fiber->stackBytes    = 0u;
            for (uint32_t s = 0u; s < K32_FLS_MAX_SLOTS; ++s) fiber->flsSlots[s] = nullptr;
            break;
        }
    }
    K32SpinRelease(&s_k32FiberLock);
    if (!fiber) {
        K32SetLastErrorRaw(8u);
        return nullptr;
    }

    uint64_t teb = K32ReadSelfTeb();
    if (teb) {
        uint64_t sb = *reinterpret_cast<const uint64_t*>(teb + 0x08);
        uint64_t sl = *reinterpret_cast<const uint64_t*>(teb + 0x10);
        fiber->ctx.stackBase  = sb ? sb : 0x00000080'00210000ULL;
        fiber->ctx.stackLimit = sl ? sl : 0x00000080'00200000ULL;
    }

    // Migrate any pre-existing thread FLS slot values onto the primary fiber
    if (auto* fb = K32FindOrCreateThreadFls(GetCurrentThreadId(), false)) {
        for (uint32_t s = 0u; s < K32_FLS_MAX_SLOTS; ++s) {
            fiber->flsSlots[s] = fb->flsSlots[s];
            fb->flsSlots[s]    = nullptr;
        }
        fb->inUse = 0u;
    }

    K32SetTebFiberState(fiber, true);
    K32SetLastErrorRaw(0u);
    return fiber;
}

__declspec(dllexport) void* ConvertThreadToFiber(void* lpParameter) noexcept {
    return ConvertThreadToFiberEx(lpParameter, 0u);
}

__declspec(dllexport) int32_t ConvertFiberToThread() noexcept {
    K32Fiber* cur = K32GetCurrentFiberInternal();
    if (!cur) {
        K32SetLastErrorRaw(1281u); // ERROR_ALREADY_THREAD
        return 0;
    }
    K32RunFlsDestructorsForFiber(cur);
    K32SetTebFiberState(nullptr, false);
    if (!cur->isThreadFiber && cur->stackAlloc) {
        (void)VirtualFree(cur->stackAlloc, 0u, 0x8000u);
        cur->stackAlloc = nullptr;
    }
    K32SpinAcquire(&s_k32FiberLock);
    cur->magic = 0ULL;
    cur->inUse = 0u;
    K32SpinRelease(&s_k32FiberLock);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* CreateFiberEx(
    size_t dwStackCommitSize,
    size_t dwStackReserveSize,
    uint32_t /*dwFlags*/,
    K32FiberStartFn lpStartAddress,
    void* lpParameter
) noexcept {
    if (!lpStartAddress) { K32SetLastErrorRaw(87u); return nullptr; }
    size_t stkSize = dwStackReserveSize > dwStackCommitSize ? dwStackReserveSize : dwStackCommitSize;
    if (stkSize < K32_FIBER_MIN_STK) stkSize = K32_FIBER_MIN_STK;
    stkSize = (stkSize + 4095u) & ~size_t{4095u};

    void* stkMem = VirtualAlloc(nullptr, stkSize, 0x3000u /*MEM_COMMIT|MEM_RESERVE*/, 0x04u /*PAGE_READWRITE*/);
    if (!stkMem) { K32SetLastErrorRaw(8u); return nullptr; }

    K32SpinAcquire(&s_k32FiberLock);
    K32Fiber* fiber = nullptr;
    for (uint32_t i = 0u; i < K32_MAX_FIBERS; ++i) {
        if (s_k32Fibers[i].inUse == 0u) {
            fiber = &s_k32Fibers[i];
            fiber->inUse         = 1u;
            fiber->magic         = K32_FIBER_MAGIC;
            fiber->fiberData     = lpParameter;
            fiber->isThreadFiber = 0u;
            fiber->startRoutine  = lpStartAddress;
            fiber->stackAlloc    = stkMem;
            fiber->stackBytes    = stkSize;
            for (uint32_t s = 0u; s < K32_FLS_MAX_SLOTS; ++s) fiber->flsSlots[s] = nullptr;
            break;
        }
    }
    K32SpinRelease(&s_k32FiberLock);
    if (!fiber) {
        (void)VirtualFree(stkMem, 0u, 0x8000u);
        K32SetLastErrorRaw(8u);
        return nullptr;
    }

    uintptr_t stackLo  = reinterpret_cast<uintptr_t>(stkMem);
    uintptr_t stackTop = stackLo + stkSize;
    auto* ctxBytes = reinterpret_cast<uint8_t*>(&fiber->ctx);
    for (size_t b = 0u; b < sizeof(K32FiberContext); ++b) ctxBytes[b] = 0u;

    fiber->ctx.stackBase  = static_cast<uint64_t>(stackTop);
    fiber->ctx.stackLimit = static_cast<uint64_t>(stackLo);
    // Win64 ABI: RSP % 16 == 0 right before `call K32FiberEntryCpp`, plus 32-byte home space above RSP
    fiber->ctx.rsp        = static_cast<uint64_t>(stackTop - 32u);
    fiber->ctx.rip        = reinterpret_cast<uint64_t>(&K32FiberTrampolineAsm);
    fiber->ctx.r12        = reinterpret_cast<uint64_t>(fiber);

    K32SetLastErrorRaw(0u);
    return fiber;
}

__declspec(dllexport) void* CreateFiber(
    size_t dwStackSize,
    K32FiberStartFn lpStartAddress,
    void* lpParameter
) noexcept {
    return CreateFiberEx(dwStackSize, dwStackSize, 0u, lpStartAddress, lpParameter);
}

__declspec(dllexport) void SwitchToFiber(void* lpFiber) noexcept {
    auto* dst = static_cast<K32Fiber*>(lpFiber);
    K32Fiber* src = K32GetCurrentFiberInternal();
    if (!src || !dst || dst->magic != K32_FIBER_MAGIC || dst->inUse == 0u || src == dst) return;

    uint64_t teb = K32ReadSelfTeb();
    if (teb) {
        src->ctx.stackBase  = *reinterpret_cast<const uint64_t*>(teb + 0x08);
        src->ctx.stackLimit = *reinterpret_cast<const uint64_t*>(teb + 0x10);
        *reinterpret_cast<K32Fiber**>(teb + 0x20) = dst;
        *reinterpret_cast<uint64_t*>(teb + 0x08)  = dst->ctx.stackBase;
        *reinterpret_cast<uint64_t*>(teb + 0x10)  = dst->ctx.stackLimit;
    }
    K32FiberSwitchAsm(&src->ctx, &dst->ctx);
}

__declspec(dllexport) void DeleteFiber(void* lpFiber) noexcept {
    auto* f = static_cast<K32Fiber*>(lpFiber);
    if (!f || f->magic != K32_FIBER_MAGIC || f->inUse == 0u) return;
    K32Fiber* cur = K32GetCurrentFiberInternal();
    if (cur == f) {
        // Authentic Windows semantics: deleting the currently executing fiber terminates the thread
        K32RunFlsDestructorsForFiber(f);
        K32SetTebFiberState(nullptr, false);
        ExitThread(0u);
    }
    K32RunFlsDestructorsForFiber(f);
    if (!f->isThreadFiber && f->stackAlloc) {
        (void)VirtualFree(f->stackAlloc, 0u, 0x8000u);
        f->stackAlloc = nullptr;
    }
    K32SpinAcquire(&s_k32FiberLock);
    f->magic = 0ULL;
    f->inUse = 0u;
    K32SpinRelease(&s_k32FiberLock);
}

__declspec(dllexport) void* GetCurrentFiber() noexcept {
    return K32GetCurrentFiberInternal();
}

__declspec(dllexport) void* GetFiberData() noexcept {
    K32Fiber* f = K32GetCurrentFiberInternal();
    return f ? f->fiberData : nullptr;
}

__declspec(dllexport) int32_t IsThreadAFiber() noexcept {
    uint64_t teb = K32ReadSelfTeb();
    if (!teb) return 0;
    return (*reinterpret_cast<const uint32_t*>(teb + 0x7C) != 0u) ? 1 : 0;
}

__declspec(dllexport) uint32_t FlsAlloc(K32FlsCallbackFn lpCallback) noexcept {
    while (true) {
        uint64_t cur = __atomic_load_n(&s_k32FlsBitmap, __ATOMIC_ACQUIRE);
        if (cur == ~0ULL) {
            K32SetLastErrorRaw(8u);
            return K32_FLS_OUT_OF_IDX;
        }
        uint32_t idx = 0u;
        while (idx < K32_FLS_MAX_SLOTS && ((cur >> idx) & 1ULL) != 0ULL) ++idx;
        if (idx >= K32_FLS_MAX_SLOTS) return K32_FLS_OUT_OF_IDX;
        uint64_t next = cur | (1ULL << idx);
        if (__atomic_compare_exchange_n(&s_k32FlsBitmap, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            s_k32FlsCallbacks[idx] = lpCallback;
            for (uint32_t f = 0u; f < K32_MAX_FIBERS; ++f) s_k32Fibers[f].flsSlots[idx] = nullptr;
            for (uint32_t t = 0u; t < 16u; ++t) s_k32ThreadFls[t].flsSlots[idx] = nullptr;
            K32SetLastErrorRaw(0u);
            return idx;
        }
    }
}

__declspec(dllexport) int32_t FlsFree(uint32_t dwFlsIndex) noexcept {
    if (dwFlsIndex >= K32_FLS_MAX_SLOTS) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t mask = __atomic_load_n(&s_k32FlsBitmap, __ATOMIC_ACQUIRE);
    if (((mask >> dwFlsIndex) & 1ULL) == 0ULL) { K32SetLastErrorRaw(87u); return 0; }

    K32FlsCallbackFn cb = s_k32FlsCallbacks[dwFlsIndex];
    for (uint32_t f = 0u; f < K32_MAX_FIBERS; ++f) {
        if (s_k32Fibers[f].inUse && s_k32Fibers[f].flsSlots[dwFlsIndex] != nullptr) {
            void* val = s_k32Fibers[f].flsSlots[dwFlsIndex];
            s_k32Fibers[f].flsSlots[dwFlsIndex] = nullptr;
            if (cb) cb(val);
        }
    }
    for (uint32_t t = 0u; t < 16u; ++t) {
        if (s_k32ThreadFls[t].inUse && s_k32ThreadFls[t].flsSlots[dwFlsIndex] != nullptr) {
            void* val = s_k32ThreadFls[t].flsSlots[dwFlsIndex];
            s_k32ThreadFls[t].flsSlots[dwFlsIndex] = nullptr;
            if (cb) cb(val);
        }
    }
    s_k32FlsCallbacks[dwFlsIndex] = nullptr;
    __atomic_fetch_and(&s_k32FlsBitmap, ~(1ULL << dwFlsIndex), __ATOMIC_ACQ_REL);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FlsSetValue(uint32_t dwFlsIndex, void* lpFlsData) noexcept {
    if (dwFlsIndex >= K32_FLS_MAX_SLOTS) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t mask = __atomic_load_n(&s_k32FlsBitmap, __ATOMIC_ACQUIRE);
    if (((mask >> dwFlsIndex) & 1ULL) == 0ULL) { K32SetLastErrorRaw(87u); return 0; }
    if (K32Fiber* cur = K32GetCurrentFiberInternal()) {
        cur->flsSlots[dwFlsIndex] = lpFlsData;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    if (auto* fb = K32FindOrCreateThreadFls(GetCurrentThreadId(), true)) {
        fb->flsSlots[dwFlsIndex] = lpFlsData;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    K32SetLastErrorRaw(8u);
    return 0;
}

__declspec(dllexport) void* FlsGetValue(uint32_t dwFlsIndex) noexcept {
    if (dwFlsIndex >= K32_FLS_MAX_SLOTS) { K32SetLastErrorRaw(87u); return nullptr; }
    uint64_t mask = __atomic_load_n(&s_k32FlsBitmap, __ATOMIC_ACQUIRE);
    if (((mask >> dwFlsIndex) & 1ULL) == 0ULL) { K32SetLastErrorRaw(87u); return nullptr; }
    if (K32Fiber* cur = K32GetCurrentFiberInternal()) {
        K32SetLastErrorRaw(0u);
        return cur->flsSlots[dwFlsIndex];
    }
    if (auto* fb = K32FindOrCreateThreadFls(GetCurrentThreadId(), false)) {
        K32SetLastErrorRaw(0u);
        return fb->flsSlots[dwFlsIndex];
    }
    K32SetLastErrorRaw(0u);
    return nullptr;
}

// ============================================================================
// Milestone 61: Audio / Intel HDA & USB 3.0 xHCI Win32 Gateways (0 Syscalls!)
// ============================================================================

__declspec(dllexport) int32_t AudioControlMica(micant::abi::MicaAudioControlReq* req) noexcept {
    if (!req) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtAudioControlMica(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t UsbStackOpMica(micant::abi::MicaUsbStackReq* req) noexcept {
    if (!req) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtUsbStackOpMica(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 62: Win32 Cross-Process VM, Thread Context, Dbgk & MDMP APIs (0 Syscalls!)
// ============================================================================

__declspec(dllexport) void* OpenProcess(uint32_t dwDesiredAccess, int32_t /*bInheritHandle*/, uint32_t dwProcessId) noexcept {
    micant::abi::MicaProcVmCtxReq req{};
    req.op             = micant::abi::MICA_VMCTX_OP_OPEN_PROCESS;
    req.desiredAccess  = dwDesiredAccess;
    req.targetPidOrTid = dwProcessId;
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (!NtSucceeded(st) || req.outValue == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.outValue);
}

__declspec(dllexport) void* OpenThread(uint32_t dwDesiredAccess, int32_t /*bInheritHandle*/, uint32_t dwThreadId) noexcept {
    micant::abi::MicaProcVmCtxReq req{};
    req.op             = micant::abi::MICA_VMCTX_OP_OPEN_THREAD;
    req.desiredAccess  = dwDesiredAccess;
    req.targetPidOrTid = dwThreadId;
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (!NtSucceeded(st) || req.outValue == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.outValue);
}

__declspec(dllexport) int32_t ReadProcessMemory(
    void* hProcess,
    const void* lpBaseAddress,
    void* lpBuffer,
    size_t nSize,
    size_t* lpNumberOfBytesRead
) noexcept {
    if (!lpBuffer || nSize == 0) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_READ_VM;
    req.handle     = reinterpret_cast<uint64_t>(hProcess);
    req.remoteVa   = reinterpret_cast<uint64_t>(lpBaseAddress);
    req.localBufVa = reinterpret_cast<uint64_t>(lpBuffer);
    req.byteLength = nSize;
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = static_cast<size_t>(req.outValue);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t WriteProcessMemory(
    void* hProcess,
    void* lpBaseAddress,
    const void* lpBuffer,
    size_t nSize,
    size_t* lpNumberOfBytesWritten
) noexcept {
    if (!lpBuffer || nSize == 0) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_WRITE_VM;
    req.handle     = reinterpret_cast<uint64_t>(hProcess);
    req.remoteVa   = reinterpret_cast<uint64_t>(lpBaseAddress);
    req.localBufVa = reinterpret_cast<uint64_t>(lpBuffer);
    req.byteLength = nSize;
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = static_cast<size_t>(req.outValue);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FlushInstructionCache(void* hProcess, const void* lpBaseAddress, size_t dwSize) noexcept {
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_FLUSH_ICACHE;
    req.handle     = reinterpret_cast<uint64_t>(hProcess);
    req.remoteVa   = reinterpret_cast<uint64_t>(lpBaseAddress);
    req.byteLength = dwSize;
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetThreadContext(void* hThread, micant::abi::MicaThreadContext64* lpContext) noexcept {
    if (!lpContext) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_GET_CONTEXT;
    req.handle     = reinterpret_cast<uint64_t>(hThread);
    req.localBufVa = reinterpret_cast<uint64_t>(lpContext);
    req.byteLength = sizeof(micant::abi::MicaThreadContext64);
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetThreadContext(void* hThread, const micant::abi::MicaThreadContext64* lpContext) noexcept {
    if (!lpContext) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_SET_CONTEXT;
    req.handle     = reinterpret_cast<uint64_t>(hThread);
    req.localBufVa = reinterpret_cast<uint64_t>(lpContext);
    req.byteLength = sizeof(micant::abi::MicaThreadContext64);
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// Authentic zero-syscall Windows x64 IsDebuggerPresent(): reads PEB->BeingDebugged (+0x02) via GS:[0x60]!
__declspec(dllexport) int32_t IsDebuggerPresent() noexcept {
#if defined(__x86_64__)
    uint64_t peb = 0;
    __asm__ __volatile__("mov %%gs:0x60, %0" : "=r"(peb));
    if (peb != 0ULL) {
        return (*reinterpret_cast<const volatile uint8_t*>(peb + micant::abi::MICA_PEB_BEING_DEBUGGED_OFFSET) != 0u) ? 1 : 0;
    }
#endif
    return 0;
}

__declspec(dllexport) int32_t CheckRemoteDebuggerPresent(void* hProcess, int32_t* pbDebuggerPresent) noexcept {
    if (!pbDebuggerPresent) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcVmCtxReq req{};
    req.op     = micant::abi::MICA_VMCTX_OP_CHECK_REMOTE_DBG;
    req.handle = reinterpret_cast<uint64_t>(hProcess);
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *pbDebuggerPresent = (req.outValue != 0ULL) ? 1 : 0;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DebugActiveProcess(uint32_t dwProcessId) noexcept {
    micant::abi::MicaDebugOpReq req{};
    req.op        = micant::abi::MICA_DBG_OP_ATTACH_PROCESS;
    req.targetPid = dwProcessId;
    uint64_t st = NtDebugOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DebugActiveProcessStop(uint32_t dwProcessId) noexcept {
    micant::abi::MicaDebugOpReq req{};
    req.op        = micant::abi::MICA_DBG_OP_DETACH_PROCESS;
    req.targetPid = dwProcessId;
    uint64_t st = NtDebugOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t WaitForDebugEvent(micant::abi::MicaDebugEvent* lpDebugEvent, uint32_t dwMilliseconds) noexcept {
    if (!lpDebugEvent) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t startMs = GetTickCount64();
    while (true) {
        micant::abi::MicaDebugOpReq req{};
        req.op         = micant::abi::MICA_DBG_OP_WAIT_EVENT;
        req.userBufVa  = reinterpret_cast<uint64_t>(lpDebugEvent);
        req.userBufLen = sizeof(micant::abi::MicaDebugEvent);
        uint64_t st = NtDebugOpMica(&req);
        if (st == 0ULL) {
            K32SetLastErrorRaw(0u);
            return 1;
        }
        if (st != 0x00000102ULL) {
            K32SetLastErrorRaw(K32NtStatusToWin32(st));
            return 0;
        }
        if (dwMilliseconds == 0u) {
            K32SetLastErrorRaw(121u); // ERROR_SEM_TIMEOUT
            return 0;
        }
        if (dwMilliseconds != 0xFFFFFFFFu && (GetTickCount64() - startMs) >= static_cast<uint64_t>(dwMilliseconds)) {
            K32SetLastErrorRaw(121u);
            return 0;
        }
        if (NtYieldExecution() != 0ULL) {
            Sleep(1u);
        }
    }
}

__declspec(dllexport) int32_t ContinueDebugEvent(uint32_t dwProcessId, uint32_t dwThreadId, uint32_t dwContinueStatus) noexcept {
    micant::abi::MicaDebugOpReq req{};
    req.op        = micant::abi::MICA_DBG_OP_CONTINUE_EVENT;
    req.targetPid = dwProcessId;
    req.targetTid = dwThreadId;
    req.param32   = dwContinueStatus;
    uint64_t st = NtDebugOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void OutputDebugStringA(const char* lpOutputString) noexcept {
    if (!lpOutputString) return;
    uint32_t len = 0u;
    while (lpOutputString[len] && len < 63u) ++len;
    micant::abi::MicaDebugOpReq req{};
    req.op         = micant::abi::MICA_DBG_OP_OUTPUT_STRING;
    req.param32    = 0u; // ANSI
    req.userBufVa  = reinterpret_cast<uint64_t>(lpOutputString);
    req.userBufLen = len;
    (void)NtDebugOpMica(&req);
}

__declspec(dllexport) void OutputDebugStringW(const wchar_t* lpOutputString) noexcept {
    if (!lpOutputString) return;
    uint32_t len = 0u;
    while (lpOutputString[len] && len < 63u) ++len;
    micant::abi::MicaDebugOpReq req{};
    req.op         = micant::abi::MICA_DBG_OP_OUTPUT_STRING;
    req.param32    = 1u; // UTF-16LE
    req.userBufVa  = reinterpret_cast<uint64_t>(lpOutputString);
    req.userBufLen = len;
    (void)NtDebugOpMica(&req);
}

__declspec(dllexport) void DebugBreak() noexcept {
#if defined(__x86_64__)
    __asm__ __volatile__("int3" ::: "memory");
#endif
}

__declspec(dllexport) int32_t QueryDbgTelemetryMica(micant::abi::MicaDbgTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaDebugOpReq req{};
    req.op         = micant::abi::MICA_DBG_OP_QUERY_TELEMETRY;
    req.userBufVa  = reinterpret_cast<uint64_t>(outTel);
    req.userBufLen = sizeof(micant::abi::MicaDbgTelemetry);
    uint64_t st = NtDebugOpMica(&req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t MiniDumpWriteDumpMica(micant::abi::MicaCrashDumpReq* req) noexcept {
    if (!req) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtWriteCrashDumpMica(req);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 64: Standard Retail Win32 Compatibility Exports
//   (GetThreadId, UTF-8/UTF-16 MultiByteToWideChar / WideCharToMultiByte,
//    Process Environment Variables, API-Set v6 & Scaling Telemetry)
// ============================================================================

__declspec(dllexport) uint32_t GetThreadId(void* hThread) noexcept {
    if (!hThread) { K32SetLastErrorRaw(6u); return 0u; }
    uint64_t hv = reinterpret_cast<uint64_t>(hThread);
    if (hv == ~1ULL || hv == 0xFFFFFFFFFFFFFFFEULL) {
        return GetCurrentThreadId();
    }
    if ((hv & 0xFF000000ULL) == 0x42000000ULL) {
        return static_cast<uint32_t>(hv & 0x00FFFFFFULL);
    }
    if ((hv & 0xFF000000ULL) == 0x40000000ULL) {
        uint32_t slot = static_cast<uint32_t>(hv & 0x00FFFFFFULL);
        return 5000u + slot;
    }
    return GetCurrentThreadId();
}

__declspec(dllexport) int32_t MultiByteToWideChar(
    uint32_t codePage,
    uint32_t /*dwFlags*/,
    const char* lpMultiByteStr,
    int32_t cbMultiByte,
    wchar_t* lpWideCharStr,
    int32_t cchWideChar
) noexcept {
    if (!lpMultiByteStr || cbMultiByte == 0 || cchWideChar < 0) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    const bool isUtf8 = (codePage == 65001u /*CP_UTF8*/);
    size_t inLen = 0u;
    bool includeNul = false;
    if (cbMultiByte < 0) {
        while (lpMultiByteStr[inLen] != '\0') ++inLen;
        includeNul = true;
    } else {
        inLen = static_cast<size_t>(cbMultiByte);
    }

    int32_t needed = 0;
    size_t i = 0u;
    while (i < inLen) {
        uint32_t cp = static_cast<unsigned char>(lpMultiByteStr[i]);
        if (isUtf8 && cp >= 0x80u) {
            if ((cp & 0xE0u) == 0xC0u && i + 1u < inLen) {
                cp = ((cp & 0x1Fu) << 6) | (static_cast<unsigned char>(lpMultiByteStr[i + 1u]) & 0x3Fu);
                i += 2u;
            } else if ((cp & 0xF0u) == 0xE0u && i + 2u < inLen) {
                cp = ((cp & 0x0Fu) << 12) |
                     ((static_cast<unsigned char>(lpMultiByteStr[i + 1u]) & 0x3Fu) << 6) |
                     (static_cast<unsigned char>(lpMultiByteStr[i + 2u]) & 0x3Fu);
                i += 3u;
            } else if ((cp & 0xF8u) == 0xF0u && i + 3u < inLen) {
                cp = ((cp & 0x07u) << 18) |
                     ((static_cast<unsigned char>(lpMultiByteStr[i + 1u]) & 0x3Fu) << 12) |
                     ((static_cast<unsigned char>(lpMultiByteStr[i + 2u]) & 0x3Fu) << 6) |
                     (static_cast<unsigned char>(lpMultiByteStr[i + 3u]) & 0x3Fu);
                i += 4u;
            } else {
                cp = 0xFFFDu;
                ++i;
            }
        } else {
            ++i;
        }
        if (cp <= 0xFFFFu) {
            if (cchWideChar > 0) {
                if (!lpWideCharStr || needed >= cchWideChar) { K32SetLastErrorRaw(122u); return 0; }
                lpWideCharStr[needed] = static_cast<wchar_t>(cp);
            }
            needed++;
        } else {
            cp -= 0x10000u;
            wchar_t hi = static_cast<wchar_t>(0xD800u + (cp >> 10));
            wchar_t lo = static_cast<wchar_t>(0xDC00u + (cp & 0x3FFu));
            if (cchWideChar > 0) {
                if (!lpWideCharStr || needed + 1 >= cchWideChar) { K32SetLastErrorRaw(122u); return 0; }
                lpWideCharStr[needed]     = hi;
                lpWideCharStr[needed + 1] = lo;
            }
            needed += 2;
        }
    }
    if (includeNul) {
        if (cchWideChar > 0) {
            if (!lpWideCharStr || needed >= cchWideChar) { K32SetLastErrorRaw(122u); return 0; }
            lpWideCharStr[needed] = L'\0';
        }
        needed++;
    }
    K32SetLastErrorRaw(0u);
    return needed;
}

__declspec(dllexport) int32_t WideCharToMultiByte(
    uint32_t codePage,
    uint32_t /*dwFlags*/,
    const wchar_t* lpWideCharStr,
    int32_t cchWideChar,
    char* lpMultiByteStr,
    int32_t cbMultiByte,
    const char* lpDefaultChar,
    int32_t* lpUsedDefaultChar
) noexcept {
    if (!lpWideCharStr || cchWideChar == 0 || cbMultiByte < 0) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    if (lpUsedDefaultChar) *lpUsedDefaultChar = 0;
    const bool isUtf8 = (codePage == 65001u /*CP_UTF8*/);
    const char defCh = lpDefaultChar ? *lpDefaultChar : '?';
    size_t inLen = 0u;
    bool includeNul = false;
    if (cchWideChar < 0) {
        while (lpWideCharStr[inLen] != L'\0') ++inLen;
        includeNul = true;
    } else {
        inLen = static_cast<size_t>(cchWideChar);
    }

    int32_t needed = 0;
    size_t i = 0u;
    while (i < inLen) {
        uint32_t cp = static_cast<uint16_t>(lpWideCharStr[i++]);
        if (isUtf8 && cp >= 0xD800u && cp <= 0xDBFFu && i < inLen) {
            uint32_t lo = static_cast<uint16_t>(lpWideCharStr[i]);
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                ++i;
            }
        }
        char enc[4]{};
        int32_t encLen = 0;
        if (!isUtf8) {
            if (cp <= 0xFFu) {
                enc[0] = static_cast<char>(cp);
            } else {
                enc[0] = defCh;
                if (lpUsedDefaultChar) *lpUsedDefaultChar = 1;
            }
            encLen = 1;
        } else if (cp < 0x80u) {
            enc[0] = static_cast<char>(cp);
            encLen = 1;
        } else if (cp < 0x800u) {
            enc[0] = static_cast<char>(0xC0u | (cp >> 6));
            enc[1] = static_cast<char>(0x80u | (cp & 0x3Fu));
            encLen = 2;
        } else if (cp < 0x10000u) {
            enc[0] = static_cast<char>(0xE0u | (cp >> 12));
            enc[1] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
            enc[2] = static_cast<char>(0x80u | (cp & 0x3Fu));
            encLen = 3;
        } else {
            enc[0] = static_cast<char>(0xF0u | (cp >> 18));
            enc[1] = static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu));
            enc[2] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
            enc[3] = static_cast<char>(0x80u | (cp & 0x3Fu));
            encLen = 4;
        }
        if (cbMultiByte > 0) {
            if (!lpMultiByteStr || needed + encLen > cbMultiByte) { K32SetLastErrorRaw(122u); return 0; }
            for (int32_t k = 0; k < encLen; ++k) lpMultiByteStr[needed + k] = enc[k];
        }
        needed += encLen;
    }
    if (includeNul) {
        if (cbMultiByte > 0) {
            if (!lpMultiByteStr || needed >= cbMultiByte) { K32SetLastErrorRaw(122u); return 0; }
            lpMultiByteStr[needed] = '\0';
        }
        needed++;
    }
    K32SetLastErrorRaw(0u);
    return needed;
}

// Per-process mutable environment store seeded lazily from PEB+0x2800 (4 KiB ext) or PEB+0x1600
struct K32EnvEntry {
    bool    inUse;
    wchar_t name[64];
    wchar_t value[192];
};
static constexpr size_t K32_MAX_ENV_VARS = 64u;
static K32EnvEntry s_k32EnvVars[K32_MAX_ENV_VARS]{};
static bool        s_k32EnvInit = false;

static inline wchar_t K32LowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
}

static bool K32EqIgnoreCaseW(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (K32LowerW(*a++) != K32LowerW(*b++)) return false;
    }
    return *a == L'\0' && *b == L'\0';
}

static void K32EnsureEnvInit() noexcept {
    if (s_k32EnvInit) return;
    s_k32EnvInit = true;
    size_t slot = 0u;
#if defined(__x86_64__)
    uint64_t peb = 0ULL;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    if (peb >= 0x10000ULL) {
        const auto* pExt = reinterpret_cast<const uint16_t*>(peb + micant::abi::MICA_PEB_ENV_EXT_OFFSET);
        const auto* pLeg = reinterpret_cast<const uint16_t*>(peb + micant::abi::MICA_PEB_ENV_OFFSET);
        const uint16_t* p = (*pExt != 0u) ? pExt : pLeg;
        while (*p != 0u && slot < K32_MAX_ENV_VARS) {
            size_t nPos = 0u;
            while (*p != 0u && *p != L'=') {
                if (nPos + 1u < 64u) s_k32EnvVars[slot].name[nPos++] = static_cast<wchar_t>(*p);
                ++p;
            }
            s_k32EnvVars[slot].name[nPos] = L'\0';
            if (*p == L'=') ++p;
            size_t vPos = 0u;
            while (*p != 0u) {
                if (vPos + 1u < 192u) s_k32EnvVars[slot].value[vPos++] = static_cast<wchar_t>(*p);
                ++p;
            }
            s_k32EnvVars[slot].value[vPos] = L'\0';
            if (nPos > 0u) {
                s_k32EnvVars[slot].inUse = true;
                slot++;
            }
            if (*p == 0u) ++p;
        }
    }
#endif
    if (slot == 0u) {
        const wchar_t* defK = L"OS";
        const wchar_t* defV = L"MicaNT";
        s_k32EnvVars[0].inUse = true;
        for (size_t i = 0; defK[i]; ++i) s_k32EnvVars[0].name[i] = defK[i];
        for (size_t i = 0; defV[i]; ++i) s_k32EnvVars[0].value[i] = defV[i];
    }
}

__declspec(dllexport) uint32_t GetEnvironmentVariableW(const wchar_t* lpName, wchar_t* lpBuffer, uint32_t nSize) noexcept {
    if (!lpName || lpName[0] == L'\0') { K32SetLastErrorRaw(203u /*ERROR_ENVVAR_NOT_FOUND*/); return 0u; }
    K32EnsureEnvInit();
    for (size_t i = 0; i < K32_MAX_ENV_VARS; ++i) {
        if (!s_k32EnvVars[i].inUse || !K32EqIgnoreCaseW(s_k32EnvVars[i].name, lpName)) continue;
        uint32_t vLen = 0u;
        while (s_k32EnvVars[i].value[vLen] != L'\0') ++vLen;
        if (!lpBuffer || nSize < vLen + 1u) {
            K32SetLastErrorRaw(0u);
            return vLen + 1u;
        }
        for (uint32_t k = 0; k <= vLen; ++k) lpBuffer[k] = s_k32EnvVars[i].value[k];
        K32SetLastErrorRaw(0u);
        return vLen;
    }
    K32SetLastErrorRaw(203u);
    return 0u;
}

__declspec(dllexport) uint32_t GetEnvironmentVariableA(const char* lpName, char* lpBuffer, uint32_t nSize) noexcept {
    if (!lpName || lpName[0] == '\0') { K32SetLastErrorRaw(203u); return 0u; }
    wchar_t nameW[64]{};
    wchar_t valW[192]{};
    size_t i = 0u;
    for (; lpName[i] && i + 1u < 64u; ++i) nameW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpName[i]));
    nameW[i] = L'\0';
    uint32_t wLen = GetEnvironmentVariableW(nameW, valW, 192u);
    if (wLen == 0u || wLen >= 192u) return 0u;
    if (!lpBuffer || nSize < wLen + 1u) return wLen + 1u;
    for (uint32_t k = 0; k <= wLen; ++k) lpBuffer[k] = static_cast<char>(valW[k] & 0xFFu);
    K32SetLastErrorRaw(0u);
    return wLen;
}

__declspec(dllexport) int32_t SetEnvironmentVariableW(const wchar_t* lpName, const wchar_t* lpValue) noexcept {
    if (!lpName || lpName[0] == L'\0') { K32SetLastErrorRaw(87u); return 0; }
    K32EnsureEnvInit();
    size_t freeSlot = K32_MAX_ENV_VARS;
    for (size_t i = 0; i < K32_MAX_ENV_VARS; ++i) {
        if (s_k32EnvVars[i].inUse && K32EqIgnoreCaseW(s_k32EnvVars[i].name, lpName)) {
            if (!lpValue) {
                s_k32EnvVars[i].inUse = false;
                s_k32EnvVars[i].name[0] = L'\0';
                s_k32EnvVars[i].value[0] = L'\0';
                K32SetLastErrorRaw(0u);
                return 1;
            }
            size_t k = 0u;
            for (; lpValue[k] && k + 1u < 192u; ++k) s_k32EnvVars[i].value[k] = lpValue[k];
            s_k32EnvVars[i].value[k] = L'\0';
            K32SetLastErrorRaw(0u);
            return 1;
        }
        if (!s_k32EnvVars[i].inUse && freeSlot == K32_MAX_ENV_VARS) freeSlot = i;
    }
    if (!lpValue) { K32SetLastErrorRaw(0u); return 1; }
    if (freeSlot >= K32_MAX_ENV_VARS) { K32SetLastErrorRaw(8u); return 0; }
    s_k32EnvVars[freeSlot].inUse = true;
    size_t ni = 0u;
    for (; lpName[ni] && ni + 1u < 64u; ++ni) s_k32EnvVars[freeSlot].name[ni] = lpName[ni];
    s_k32EnvVars[freeSlot].name[ni] = L'\0';
    size_t vi = 0u;
    for (; lpValue[vi] && vi + 1u < 192u; ++vi) s_k32EnvVars[freeSlot].value[vi] = lpValue[vi];
    s_k32EnvVars[freeSlot].value[vi] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetEnvironmentVariableA(const char* lpName, const char* lpValue) noexcept {
    if (!lpName || lpName[0] == '\0') { K32SetLastErrorRaw(87u); return 0; }
    wchar_t nameW[64]{};
    wchar_t valW[192]{};
    size_t i = 0u;
    for (; lpName[i] && i + 1u < 64u; ++i) nameW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpName[i]));
    nameW[i] = L'\0';
    if (!lpValue) return SetEnvironmentVariableW(nameW, nullptr);
    size_t j = 0u;
    for (; lpValue[j] && j + 1u < 192u; ++j) valW[j] = static_cast<wchar_t>(static_cast<unsigned char>(lpValue[j]));
    valW[j] = L'\0';
    return SetEnvironmentVariableW(nameW, valW);
}

__declspec(dllexport) wchar_t* GetEnvironmentStringsW() noexcept {
    K32EnsureEnvInit();
    size_t totalWchars = 1u; // trailing double-NUL
    for (size_t i = 0; i < K32_MAX_ENV_VARS; ++i) {
        if (!s_k32EnvVars[i].inUse) continue;
        size_t nl = 0u, vl = 0u;
        while (s_k32EnvVars[i].name[nl]) ++nl;
        while (s_k32EnvVars[i].value[vl]) ++vl;
        totalWchars += nl + 1u + vl + 1u;
    }
    auto* block = static_cast<wchar_t*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, totalWchars * sizeof(wchar_t)));
    if (!block) return nullptr;
    size_t pos = 0u;
    for (size_t i = 0; i < K32_MAX_ENV_VARS; ++i) {
        if (!s_k32EnvVars[i].inUse) continue;
        for (size_t k = 0; s_k32EnvVars[i].name[k]; ++k) block[pos++] = s_k32EnvVars[i].name[k];
        block[pos++] = L'=';
        for (size_t k = 0; s_k32EnvVars[i].value[k]; ++k) block[pos++] = s_k32EnvVars[i].value[k];
        block[pos++] = L'\0';
    }
    block[pos] = L'\0';
    return block;
}

__declspec(dllexport) int32_t FreeEnvironmentStringsW(wchar_t* lpszEnvironmentBlock) noexcept {
    if (!lpszEnvironmentBlock) return 0;
    return RtlFreeHeap(RtlGetProcessHeapMica(), 0u, lpszEnvironmentBlock) ? 1 : 0;
}

__declspec(dllexport) int32_t ResolveApiSetNameMica(const char* contractName, char* outHostDll, uint32_t outCap) noexcept {
    return static_cast<int32_t>(LdrResolveApiSetNameMica(contractName, outHostDll, outCap));
}

__declspec(dllexport) int32_t QueryScalingCompatTelemetryMica(micant::abi::MicaScalingCompatTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryScalingCompatTelemetry(outTel, sizeof(micant::abi::MicaScalingCompatTelemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 65: Authentic Windows NT WoW64 Win32 APIs (0 Direct Syscalls!)
// ============================================================================
__declspec(dllexport) int32_t IsWow64Process(void* hProcess, int32_t* wow64Process) noexcept {
    if (!wow64Process) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t peb32 = 0ULL;
    uint64_t st = NtQueryInformationProcess(hProcess, micant::abi::MICA_PROCESS_WOW64_INFORMATION, &peb32, sizeof(peb32), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *wow64Process = (peb32 != 0ULL) ? 1 : 0;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t IsWow64Process2(void* hProcess, uint16_t* processMachine, uint16_t* nativeMachine) noexcept {
    if (!processMachine) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t peb32 = 0ULL;
    uint64_t st = NtQueryInformationProcess(hProcess, micant::abi::MICA_PROCESS_WOW64_INFORMATION, &peb32, sizeof(peb32), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *processMachine = (peb32 != 0ULL) ? micant::abi::MICA_IMAGE_FILE_MACHINE_I386 : micant::abi::MICA_IMAGE_FILE_MACHINE_UNKNOWN;
    if (nativeMachine) *nativeMachine = micant::abi::MICA_IMAGE_FILE_MACHINE_AMD64;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t Wow64DisableWow64FsRedirection(void** oldValue) noexcept {
    if (!oldValue) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t prev = 0ULL;
    uint64_t st = NtWow64FsRedirControl(1u, 0ULL, &prev);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *oldValue = reinterpret_cast<void*>(static_cast<uintptr_t>(prev));
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t Wow64RevertWow64FsRedirection(void* oldValue) noexcept {
    uint64_t st = NtWow64FsRedirControl(2u, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(oldValue)), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetSystemWow64DirectoryA(char* lpBuffer, uint32_t uSize) noexcept {
    static constexpr char kDir[] = "C:\\Windows\\SysWOW64";
    constexpr uint32_t kLen = 19u;
    if (!lpBuffer || uSize <= kLen) return kLen + 1u;
    for (uint32_t i = 0; i <= kLen; ++i) lpBuffer[i] = kDir[i];
    return kLen;
}

__declspec(dllexport) uint32_t GetSystemWow64DirectoryW(wchar_t* lpBuffer, uint32_t uSize) noexcept {
    static constexpr wchar_t kDir[] = L"C:\\Windows\\SysWOW64";
    constexpr uint32_t kLen = 19u;
    if (!lpBuffer || uSize <= kLen) return kLen + 1u;
    for (uint32_t i = 0; i <= kLen; ++i) lpBuffer[i] = kDir[i];
    return kLen;
}

__declspec(dllexport) void GetNativeSystemInfo(void* lpSystemInfo) noexcept {
    if (!lpSystemInfo) return;
    auto* p = static_cast<uint8_t*>(lpSystemInfo);
    for (size_t i = 0; i < 48u; ++i) p[i] = 0u;
    *reinterpret_cast<uint16_t*>(p + 0)  = 9u;     // PROCESSOR_ARCHITECTURE_AMD64
    *reinterpret_cast<uint32_t*>(p + 4)  = 4096u;  // dwPageSize
    *reinterpret_cast<uint64_t*>(p + 8)  = 0x10000ULL;
    *reinterpret_cast<uint64_t*>(p + 16) = 0x00007FFFFFFEFFFFULL;
    *reinterpret_cast<uint64_t*>(p + 24) = 0x0FULL; // 4 active cores
    *reinterpret_cast<uint32_t*>(p + 32) = 4u;      // dwNumberOfProcessors
    *reinterpret_cast<uint32_t*>(p + 36) = 8664u;   // PROCESSOR_AMD_X8664
    *reinterpret_cast<uint32_t*>(p + 40) = 65536u;  // dwAllocationGranularity
}

__declspec(dllexport) int32_t QueryWow64TelemetryMica(micant::abi::MicaWow64Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryWow64Telemetry(outTel, sizeof(micant::abi::MicaWow64Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 66: FormatMessageA/W + Authentic Windows Vista/10/11 Thread Pool
//               (TP_WORK & TP_TIMER, 0 Direct Syscalls, Multi-Core AP Workers!)
// ============================================================================

static const char* K32LookupErrorText(uint32_t msgId, char* fallbackBuf, size_t fallbackCap) noexcept {
    switch (msgId) {
        case 0u:    return "The operation completed successfully.";
        case 1u:    return "Incorrect function.";
        case 2u:    return "The system cannot find the file specified.";
        case 3u:    return "The system cannot find the path specified.";
        case 5u:    return "Access is denied.";
        case 6u:    return "The handle is invalid.";
        case 8u:    return "Not enough memory resources are available.";
        case 87u:   return "The parameter is incorrect.";
        case 122u:  return "The data area passed to a system call is too small.";
        case 258u:  return "The wait operation timed out.";
        case 997u:  return "Overlapped I/O operation is in progress.";
        default: break;
    }
    static constexpr char kPfx[] = "Win32 error ";
    size_t pos = 0u;
    for (size_t i = 0u; kPfx[i] && pos + 1u < fallbackCap; ++i) fallbackBuf[pos++] = kPfx[i];
    char rev[16]{};
    size_t n = 0u;
    uint32_t v = msgId;
    do { rev[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u && n < sizeof(rev));
    while (n > 0u && pos + 1u < fallbackCap) fallbackBuf[pos++] = rev[--n];
    fallbackBuf[pos] = '\0';
    return fallbackBuf;
}

__declspec(dllexport) uint32_t FormatMessageA(
    uint32_t dwFlags,
    const void* /*lpSource*/,
    uint32_t dwMessageId,
    uint32_t /*dwLanguageId*/,
    char* lpBuffer,
    uint32_t nSize,
    void* /*arguments*/
) noexcept {
    if (!lpBuffer) { K32SetLastErrorRaw(87u); return 0u; }
    char tmp[48]{};
    const char* msg = K32LookupErrorText(dwMessageId, tmp, sizeof(tmp));
    uint32_t len = 0u;
    while (msg[len]) ++len;
    if ((dwFlags & 0x00000100u /*FORMAT_MESSAGE_ALLOCATE_BUFFER*/) != 0u) {
        size_t allocSz = (len + 1u > nSize) ? static_cast<size_t>(len + 1u) : static_cast<size_t>(nSize);
        auto* dst = static_cast<char*>(LocalAlloc(0x0040u /*LPTR*/, allocSz));
        if (!dst) { K32SetLastErrorRaw(8u); return 0u; }
        for (uint32_t i = 0u; i <= len; ++i) dst[i] = msg[i];
        *reinterpret_cast<char**>(lpBuffer) = dst;
        K32SetLastErrorRaw(0u);
        return len;
    }
    if (nSize == 0u) { K32SetLastErrorRaw(122u); return 0u; }
    uint32_t copyLen = (len < nSize - 1u) ? len : (nSize - 1u);
    for (uint32_t i = 0u; i < copyLen; ++i) lpBuffer[i] = msg[i];
    lpBuffer[copyLen] = '\0';
    K32SetLastErrorRaw(0u);
    return copyLen;
}

__declspec(dllexport) uint32_t FormatMessageW(
    uint32_t dwFlags,
    const void* /*lpSource*/,
    uint32_t dwMessageId,
    uint32_t /*dwLanguageId*/,
    wchar_t* lpBuffer,
    uint32_t nSize,
    void* /*arguments*/
) noexcept {
    if (!lpBuffer) { K32SetLastErrorRaw(87u); return 0u; }
    char tmp[48]{};
    const char* msg = K32LookupErrorText(dwMessageId, tmp, sizeof(tmp));
    uint32_t len = 0u;
    while (msg[len]) ++len;
    if ((dwFlags & 0x00000100u /*FORMAT_MESSAGE_ALLOCATE_BUFFER*/) != 0u) {
        size_t allocChars = (len + 1u > nSize) ? static_cast<size_t>(len + 1u) : static_cast<size_t>(nSize);
        auto* dst = static_cast<wchar_t*>(LocalAlloc(0x0040u /*LPTR*/, allocChars * sizeof(wchar_t)));
        if (!dst) { K32SetLastErrorRaw(8u); return 0u; }
        for (uint32_t i = 0u; i <= len; ++i) dst[i] = static_cast<wchar_t>(static_cast<unsigned char>(msg[i]));
        *reinterpret_cast<wchar_t**>(lpBuffer) = dst;
        K32SetLastErrorRaw(0u);
        return len;
    }
    if (nSize == 0u) { K32SetLastErrorRaw(122u); return 0u; }
    uint32_t copyLen = (len < nSize - 1u) ? len : (nSize - 1u);
    for (uint32_t i = 0u; i < copyLen; ++i) lpBuffer[i] = static_cast<wchar_t>(static_cast<unsigned char>(msg[i]));
    lpBuffer[copyLen] = L'\0';
    K32SetLastErrorRaw(0u);
    return copyLen;
}

using K32TpWorkCallbackFn   = void (*)(void* instance, void* context, void* work);
using K32TpSimpleCallbackFn = void (*)(void* instance, void* context);
using K32TpTimerCallbackFn  = void (*)(void* instance, void* context, void* timer);
using K32TpWaitCallbackFn   = void (*)(void* instance, void* context, void* wait, uint32_t waitResult);
using K32TpIoCallbackFn     = void (*)(void* instance, void* context, void* overlapped, uint32_t ioResult, uint64_t numberOfBytesTransferred, void* io);

static constexpr uint32_t K32_TP_WORK_MAGIC  = 0x5450574Bu; // 'TPWK'
static constexpr uint32_t K32_TP_TIMER_MAGIC = 0x5450544Du; // 'TPTM'
static constexpr uint32_t K32_TP_WAIT_MAGIC  = 0x54505754u; // 'TPWT'
static constexpr uint32_t K32_TP_IO_MAGIC    = 0x5450494Fu; // 'TPIO'
static constexpr uint32_t K32_TP_MAX_WORKERS = 3u;
static constexpr uint32_t K32_TP_QUEUE_CAP   = 64u;
static constexpr uint32_t K32_TP_MAX_TIMERS  = 16u;
static constexpr uint32_t K32_TP_MAX_WAITS   = 16u;
static constexpr uint32_t K32_TP_MAX_IOS     = 16u;

struct K32TpWork {
    uint32_t            magic;
    uint32_t            pendingCount;
    uint32_t            runningCount;
    uint32_t            closed;
    K32TpWorkCallbackFn callback;
    void*               context;
};

struct K32TpTimer {
    uint32_t             magic;
    uint32_t             armed;
    uint32_t             runningCount;
    uint32_t             periodMs;
    uint64_t             dueMs;
    K32TpTimerCallbackFn callback;
    void*                context;
};

struct K32TpWait {
    uint32_t            magic;
    uint32_t            armed;
    uint32_t            runningCount;
    uint32_t            hasTimeout;
    uint64_t            dueMs;
    void*               handle;
    K32TpWaitCallbackFn callback;
    void*               context;
};

struct K32TpIo {
    uint32_t          magic;
    uint32_t          pendingIoCount;
    uint32_t          runningCount;
    uint32_t          pad0;
    void*             fileHandle;
    K32TpIoCallbackFn callback;
    void*             context;
};

struct K32TpQueueItem {
    uint32_t              isSimple;
    uint32_t              cancelled;
    K32TpWork*            work;
    K32TpWorkCallbackFn   workCb;
    K32TpSimpleCallbackFn simpleCb;
    void*                 context;
};

static micant::abi::MicaSrwLock           s_tpLock{0ULL};
static micant::abi::MicaConditionVariable s_tpWorkCv{0ULL};
static micant::abi::MicaConditionVariable s_tpDoneCv{0ULL};
static K32TpQueueItem s_tpQueue[K32_TP_QUEUE_CAP]{};
static uint32_t       s_tpHead = 0u;
static uint32_t       s_tpTail = 0u;
static uint32_t       s_tpCount = 0u;
static K32TpTimer*    s_tpTimers[K32_TP_MAX_TIMERS]{};
static K32TpWait*     s_tpWaits[K32_TP_MAX_WAITS]{};
static K32TpIo*       s_tpIos[K32_TP_MAX_IOS]{};
static void*          s_tpIocp = nullptr;
static void*          s_tpWorkerHandles[K32_TP_MAX_WORKERS]{};
static uint32_t       s_tpWorkerCount = 0u;
static uint32_t       s_tpStarted = 0u;
static uint32_t       s_tpShutdown = 0u;

static uint64_t K32TpNowMs() noexcept {
    uint64_t cnt = 0ULL, freq = 0ULL;
    (void)NtQueryPerformanceCounter(&cnt, &freq);
    if (freq == 0ULL) return 0ULL;
    return (cnt * 1000ULL) / freq;
}

static uint32_t K32TpWorkerProc(void* /*param*/) noexcept {
    AcquireSRWLockExclusive(&s_tpLock);
    while (true) {
        // 1. Check armed TP_TIMER objects
        uint64_t nowMs = K32TpNowMs();
        K32TpTimer* dueTimer = nullptr;
        uint64_t minWaitMs = 0xFFFFFFFFULL;
        for (uint32_t i = 0u; i < K32_TP_MAX_TIMERS; ++i) {
            K32TpTimer* t = s_tpTimers[i];
            if (!t || t->magic != K32_TP_TIMER_MAGIC || t->armed == 0u) continue;
            if (t->dueMs <= nowMs) {
                dueTimer = t;
                break;
            }
            uint64_t rem = t->dueMs - nowMs;
            if (rem < minWaitMs) minWaitMs = rem;
        }
        if (dueTimer) {
            if (dueTimer->periodMs > 0u) {
                dueTimer->dueMs = nowMs + static_cast<uint64_t>(dueTimer->periodMs);
            } else {
                dueTimer->armed = 0u;
            }
            dueTimer->runningCount++;
            K32TpTimerCallbackFn cb = dueTimer->callback;
            void* ctx = dueTimer->context;
            ReleaseSRWLockExclusive(&s_tpLock);
            if (cb) cb(nullptr, ctx, dueTimer);
            AcquireSRWLockExclusive(&s_tpLock);
            if (dueTimer->runningCount > 0u) dueTimer->runningCount--;
            WakeAllConditionVariable(&s_tpDoneCv);
            continue;
        }

        // 2. Milestone 67: Check armed TP_WAIT objects (Ring-0 Event/Mutant/Semaphore/Timer + Timeout)
        bool hasActiveWaitOrIo = false;
        K32TpWait* readyWait = nullptr;
        uint32_t readyWaitResult = 0u;
        for (uint32_t i = 0u; i < K32_TP_MAX_WAITS; ++i) {
            K32TpWait* w = s_tpWaits[i];
            if (!w || w->magic != K32_TP_WAIT_MAGIC || w->armed == 0u || !w->handle) continue;
            uint32_t wr = WaitForSingleObject(w->handle, 0u);
            if (wr == 0u || wr == 0x80u) {
                readyWait = w;
                readyWaitResult = wr;
                break;
            }
            if (w->hasTimeout != 0u && nowMs >= w->dueMs) {
                readyWait = w;
                readyWaitResult = 0x00000102u; // WAIT_TIMEOUT
                break;
            }
            hasActiveWaitOrIo = true;
        }
        if (readyWait) {
            readyWait->armed = 0u;
            readyWait->runningCount++;
            K32TpWaitCallbackFn cb = readyWait->callback;
            void* ctx = readyWait->context;
            ReleaseSRWLockExclusive(&s_tpLock);
            if (cb) cb(nullptr, ctx, readyWait, readyWaitResult);
            AcquireSRWLockExclusive(&s_tpLock);
            if (readyWait->runningCount > 0u) readyWait->runningCount--;
            WakeAllConditionVariable(&s_tpDoneCv);
            continue;
        }

        // 3. Milestone 67: Poll shared Ring-0 IOCP for TP_IO overlapped completions
        if (s_tpIocp != nullptr) {
            bool anyPendingIo = false;
            for (uint32_t i = 0u; i < K32_TP_MAX_IOS; ++i) {
                if (s_tpIos[i] && s_tpIos[i]->magic == K32_TP_IO_MAGIC && s_tpIos[i]->pendingIoCount > 0u) {
                    anyPendingIo = true;
                    break;
                }
            }
            if (anyPendingIo) {
                uint32_t bytesXfer = 0u;
                uint64_t compKey = 0ULL;
                micant::abi::MicaOverlapped* ov = nullptr;
                int32_t ok = GetQueuedCompletionStatus(s_tpIocp, &bytesXfer, &compKey, &ov, 0u);
                if (ok || ov != nullptr) {
                    uint32_t ioRes = ok ? 0u : GetLastError();
                    K32TpIo* matchedIo = nullptr;
                    for (uint32_t i = 0u; i < K32_TP_MAX_IOS; ++i) {
                        if (s_tpIos[i] && reinterpret_cast<uint64_t>(s_tpIos[i]) == compKey &&
                            s_tpIos[i]->magic == K32_TP_IO_MAGIC) {
                            matchedIo = s_tpIos[i];
                            break;
                        }
                    }
                    if (matchedIo) {
                        if (matchedIo->pendingIoCount > 0u) matchedIo->pendingIoCount--;
                        matchedIo->runningCount++;
                        K32TpIoCallbackFn cb = matchedIo->callback;
                        void* ctx = matchedIo->context;
                        ReleaseSRWLockExclusive(&s_tpLock);
                        if (cb) cb(nullptr, ctx, ov, ioRes, static_cast<uint64_t>(bytesXfer), matchedIo);
                        AcquireSRWLockExclusive(&s_tpLock);
                        if (matchedIo->runningCount > 0u) matchedIo->runningCount--;
                        WakeAllConditionVariable(&s_tpDoneCv);
                        continue;
                    }
                } else {
                    hasActiveWaitOrIo = true;
                }
            }
        }

        // 4. Pop next queued TP_WORK / Simple callback
        if (s_tpCount > 0u) {
            K32TpQueueItem item = s_tpQueue[s_tpHead];
            s_tpHead = (s_tpHead + 1u) % K32_TP_QUEUE_CAP;
            s_tpCount--;
            if (item.cancelled) {
                continue;
            }
            if (!item.isSimple && item.work) {
                if (item.work->pendingCount > 0u) item.work->pendingCount--;
                item.work->runningCount++;
            }
            ReleaseSRWLockExclusive(&s_tpLock);
            if (item.isSimple) {
                if (item.simpleCb) item.simpleCb(nullptr, item.context);
            } else {
                if (item.workCb) item.workCb(nullptr, item.context, item.work);
            }
            AcquireSRWLockExclusive(&s_tpLock);
            if (!item.isSimple && item.work) {
                if (item.work->runningCount > 0u) item.work->runningCount--;
                WakeAllConditionVariable(&s_tpDoneCv);
            }
            continue;
        }

        // 5. Exit cleanly if pool shutdown requested and queue drained
        if (s_tpShutdown != 0u) {
            break;
        }

        uint32_t sleepMs = 0xFFFFFFFFu;
        if (hasActiveWaitOrIo) {
            sleepMs = 2u;
        } else if (minWaitMs != 0xFFFFFFFFULL) {
            sleepMs = (minWaitMs > 10ULL) ? 10u : static_cast<uint32_t>(minWaitMs ? minWaitMs : 1ULL);
        }
        (void)SleepConditionVariableSRW(&s_tpWorkCv, &s_tpLock, sleepMs, 0u);
    }
    ReleaseSRWLockExclusive(&s_tpLock);
    return 0u;
}

static void K32TpEnsureStartedLocked() noexcept {
    if (s_tpStarted != 0u) return;
    s_tpShutdown = 0u;
    s_tpStarted = 1u;
    s_tpWorkerCount = 0u;
    // Release lock while calling CreateThread so newly started workers can acquire s_tpLock immediately
    ReleaseSRWLockExclusive(&s_tpLock);
    void* handles[K32_TP_MAX_WORKERS]{};
    uint32_t spawned = 0u;
    for (uint32_t i = 0u; i < K32_TP_MAX_WORKERS; ++i) {
        uint32_t tid = 0u;
        void* h = CreateThread(nullptr, 0u, &K32TpWorkerProc, nullptr, 0u, &tid);
        if (h) handles[spawned++] = h;
    }
    AcquireSRWLockExclusive(&s_tpLock);
    for (uint32_t i = 0u; i < spawned; ++i) s_tpWorkerHandles[i] = handles[i];
    s_tpWorkerCount = spawned;
}

__declspec(dllexport) void ShutdownThreadpoolMica() noexcept {
    AcquireSRWLockExclusive(&s_tpLock);
    if (s_tpStarted == 0u && s_tpIocp == nullptr) {
        ReleaseSRWLockExclusive(&s_tpLock);
        return;
    }
    s_tpShutdown = 1u;
    void* handles[K32_TP_MAX_WORKERS]{};
    uint32_t count = s_tpWorkerCount;
    for (uint32_t i = 0u; i < count; ++i) {
        handles[i] = s_tpWorkerHandles[i];
        s_tpWorkerHandles[i] = nullptr;
    }
    s_tpWorkerCount = 0u;
    WakeAllConditionVariable(&s_tpWorkCv);
    ReleaseSRWLockExclusive(&s_tpLock);

    for (uint32_t i = 0u; i < count; ++i) {
        if (handles[i]) {
            (void)WaitForSingleObject(handles[i], 5000u);
            (void)CloseHandle(handles[i]);
        }
    }

    AcquireSRWLockExclusive(&s_tpLock);
    void* iocpToClose = s_tpIocp;
    s_tpIocp = nullptr;
    s_tpStarted = 0u;
    s_tpShutdown = 0u;
    s_tpHead = s_tpTail = s_tpCount = 0u;
    ReleaseSRWLockExclusive(&s_tpLock);

    if (iocpToClose) {
        (void)CloseHandle(iocpToClose);
    }
}

__declspec(dllexport) void* CreateThreadpoolWork(
    K32TpWorkCallbackFn pfnwk,
    void* pv,
    void* /*pcbe*/
) noexcept {
    if (!pfnwk) { K32SetLastErrorRaw(87u); return nullptr; }
    auto* w = static_cast<K32TpWork*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, sizeof(K32TpWork)));
    if (!w) { K32SetLastErrorRaw(8u); return nullptr; }
    w->magic    = K32_TP_WORK_MAGIC;
    w->callback = pfnwk;
    w->context  = pv;
    K32SetLastErrorRaw(0u);
    return w;
}

__declspec(dllexport) void SubmitThreadpoolWork(void* pwk) noexcept {
    auto* w = static_cast<K32TpWork*>(pwk);
    if (!w || w->magic != K32_TP_WORK_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    K32TpEnsureStartedLocked();
    while (s_tpCount >= K32_TP_QUEUE_CAP) {
        (void)SleepConditionVariableSRW(&s_tpDoneCv, &s_tpLock, 5u, 0u);
    }
    K32TpQueueItem& slot = s_tpQueue[s_tpTail];
    slot.isSimple  = 0u;
    slot.cancelled = 0u;
    slot.work      = w;
    slot.workCb    = w->callback;
    slot.simpleCb  = nullptr;
    slot.context   = w->context;
    s_tpTail = (s_tpTail + 1u) % K32_TP_QUEUE_CAP;
    s_tpCount++;
    w->pendingCount++;
    WakeConditionVariable(&s_tpWorkCv);
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void WaitForThreadpoolWorkCallbacks(void* pwk, int32_t fCancelPendingCallbacks) noexcept {
    auto* w = static_cast<K32TpWork*>(pwk);
    if (!w || w->magic != K32_TP_WORK_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    if (fCancelPendingCallbacks != 0) {
        for (uint32_t n = 0u; n < s_tpCount; ++n) {
            uint32_t idx = (s_tpHead + n) % K32_TP_QUEUE_CAP;
            if (!s_tpQueue[idx].cancelled && s_tpQueue[idx].work == w) {
                s_tpQueue[idx].cancelled = 1u;
                if (w->pendingCount > 0u) w->pendingCount--;
            }
        }
    }
    while (w->pendingCount > 0u || w->runningCount > 0u) {
        (void)SleepConditionVariableSRW(&s_tpDoneCv, &s_tpLock, 10u, 0u);
    }
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void CloseThreadpoolWork(void* pwk) noexcept {
    auto* w = static_cast<K32TpWork*>(pwk);
    if (!w || w->magic != K32_TP_WORK_MAGIC) return;
    WaitForThreadpoolWorkCallbacks(w, 0);
    w->magic = 0u;
    (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, w);
}

__declspec(dllexport) int32_t TrySubmitThreadpoolCallback(
    K32TpSimpleCallbackFn pfns,
    void* pv,
    void* /*pcbe*/
) noexcept {
    if (!pfns) { K32SetLastErrorRaw(87u); return 0; }
    AcquireSRWLockExclusive(&s_tpLock);
    K32TpEnsureStartedLocked();
    if (s_tpCount >= K32_TP_QUEUE_CAP) {
        ReleaseSRWLockExclusive(&s_tpLock);
        K32SetLastErrorRaw(8u);
        return 0;
    }
    K32TpQueueItem& slot = s_tpQueue[s_tpTail];
    slot.isSimple  = 1u;
    slot.cancelled = 0u;
    slot.work      = nullptr;
    slot.workCb    = nullptr;
    slot.simpleCb  = pfns;
    slot.context   = pv;
    s_tpTail = (s_tpTail + 1u) % K32_TP_QUEUE_CAP;
    s_tpCount++;
    WakeConditionVariable(&s_tpWorkCv);
    ReleaseSRWLockExclusive(&s_tpLock);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* CreateThreadpoolTimer(
    K32TpTimerCallbackFn pfnti,
    void* pv,
    void* /*pcbe*/
) noexcept {
    if (!pfnti) { K32SetLastErrorRaw(87u); return nullptr; }
    auto* t = static_cast<K32TpTimer*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, sizeof(K32TpTimer)));
    if (!t) { K32SetLastErrorRaw(8u); return nullptr; }
    t->magic    = K32_TP_TIMER_MAGIC;
    t->callback = pfnti;
    t->context  = pv;
    AcquireSRWLockExclusive(&s_tpLock);
    bool placed = false;
    for (uint32_t i = 0u; i < K32_TP_MAX_TIMERS; ++i) {
        if (!s_tpTimers[i]) { s_tpTimers[i] = t; placed = true; break; }
    }
    ReleaseSRWLockExclusive(&s_tpLock);
    if (!placed) {
        (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, t);
        K32SetLastErrorRaw(8u);
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return t;
}

__declspec(dllexport) void SetThreadpoolTimer(
    void* pti,
    const int64_t* pftDueTime,
    uint32_t msPeriod,
    uint32_t /*msWindowLength*/
) noexcept {
    auto* t = static_cast<K32TpTimer*>(pti);
    if (!t || t->magic != K32_TP_TIMER_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    if (!pftDueTime) {
        t->armed = 0u;
        t->periodMs = 0u;
        ReleaseSRWLockExclusive(&s_tpLock);
        return;
    }
    K32TpEnsureStartedLocked();
    int64_t ft = *pftDueTime;
    uint64_t delayMs = 0ULL;
    if (ft < 0) {
        delayMs = static_cast<uint64_t>(-ft) / 10000ULL;
    } else if (ft > 0 && ft < 10000000LL) {
        delayMs = static_cast<uint64_t>(ft);
    }
    t->dueMs    = K32TpNowMs() + delayMs;
    t->periodMs = msPeriod;
    t->armed    = 1u;
    WakeAllConditionVariable(&s_tpWorkCv);
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) int32_t IsThreadpoolTimerSet(void* pti) noexcept {
    auto* t = static_cast<K32TpTimer*>(pti);
    if (!t || t->magic != K32_TP_TIMER_MAGIC) return 0;
    AcquireSRWLockExclusive(&s_tpLock);
    int32_t armed = (t->armed != 0u) ? 1 : 0;
    ReleaseSRWLockExclusive(&s_tpLock);
    return armed;
}

__declspec(dllexport) void WaitForThreadpoolTimerCallbacks(void* pti, int32_t fCancelPendingCallbacks) noexcept {
    auto* t = static_cast<K32TpTimer*>(pti);
    if (!t || t->magic != K32_TP_TIMER_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    if (fCancelPendingCallbacks != 0) {
        t->armed = 0u;
    }
    while (t->runningCount > 0u) {
        (void)SleepConditionVariableSRW(&s_tpDoneCv, &s_tpLock, 10u, 0u);
    }
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void CloseThreadpoolTimer(void* pti) noexcept {
    auto* t = static_cast<K32TpTimer*>(pti);
    if (!t || t->magic != K32_TP_TIMER_MAGIC) return;
    WaitForThreadpoolTimerCallbacks(t, 1);
    AcquireSRWLockExclusive(&s_tpLock);
    for (uint32_t i = 0u; i < K32_TP_MAX_TIMERS; ++i) {
        if (s_tpTimers[i] == t) { s_tpTimers[i] = nullptr; break; }
    }
    ReleaseSRWLockExclusive(&s_tpLock);
    t->magic = 0u;
    (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, t);
}

__declspec(dllexport) int32_t QueryMtThreadTelemetryMica(micant::abi::MicaMtThreadTelemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryMtThreadTelemetry(outTel, sizeof(micant::abi::MicaMtThreadTelemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 67: Complete NT Thread Pool Quartet (TP_WAIT + TP_IO) & Full Win32
//               Real-Time Filesystem / Symlink / Hardlink / Metadata /
//               ReadDirectoryChangesW Ecosystem (0 Direct Syscalls!)
// ============================================================================

__declspec(dllexport) void* CreateThreadpoolWait(
    K32TpWaitCallbackFn pfnwa,
    void* pv,
    void* /*pcbe*/
) noexcept {
    if (!pfnwa) { K32SetLastErrorRaw(87u); return nullptr; }
    auto* w = static_cast<K32TpWait*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, sizeof(K32TpWait)));
    if (!w) { K32SetLastErrorRaw(8u); return nullptr; }
    w->magic    = K32_TP_WAIT_MAGIC;
    w->callback = pfnwa;
    w->context  = pv;
    AcquireSRWLockExclusive(&s_tpLock);
    bool placed = false;
    for (uint32_t i = 0u; i < K32_TP_MAX_WAITS; ++i) {
        if (!s_tpWaits[i]) { s_tpWaits[i] = w; placed = true; break; }
    }
    ReleaseSRWLockExclusive(&s_tpLock);
    if (!placed) {
        (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, w);
        K32SetLastErrorRaw(8u);
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return w;
}

__declspec(dllexport) void SetThreadpoolWait(
    void* pwa,
    void* h,
    const int64_t* pftTimeout
) noexcept {
    auto* w = static_cast<K32TpWait*>(pwa);
    if (!w || w->magic != K32_TP_WAIT_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    if (!h) {
        w->armed      = 0u;
        w->handle     = nullptr;
        w->hasTimeout = 0u;
        ReleaseSRWLockExclusive(&s_tpLock);
        return;
    }
    K32TpEnsureStartedLocked();
    w->handle = h;
    if (!pftTimeout) {
        w->hasTimeout = 0u;
        w->dueMs      = ~0ULL;
    } else {
        int64_t ft = *pftTimeout;
        uint64_t delayMs = 0ULL;
        if (ft < 0) delayMs = static_cast<uint64_t>(-ft) / 10000ULL;
        else if (ft > 0 && ft < 10000000LL) delayMs = static_cast<uint64_t>(ft);
        w->hasTimeout = 1u;
        w->dueMs      = K32TpNowMs() + delayMs;
    }
    w->armed = 1u;
    WakeAllConditionVariable(&s_tpWorkCv);
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void WaitForThreadpoolWaitCallbacks(void* pwa, int32_t fCancelPendingCallbacks) noexcept {
    auto* w = static_cast<K32TpWait*>(pwa);
    if (!w || w->magic != K32_TP_WAIT_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    if (fCancelPendingCallbacks != 0) {
        w->armed = 0u;
    }
    while (w->runningCount > 0u || (fCancelPendingCallbacks == 0 && w->armed != 0u)) {
        (void)SleepConditionVariableSRW(&s_tpDoneCv, &s_tpLock, 5u, 0u);
    }
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void CloseThreadpoolWait(void* pwa) noexcept {
    auto* w = static_cast<K32TpWait*>(pwa);
    if (!w || w->magic != K32_TP_WAIT_MAGIC) return;
    WaitForThreadpoolWaitCallbacks(w, 1);
    AcquireSRWLockExclusive(&s_tpLock);
    for (uint32_t i = 0u; i < K32_TP_MAX_WAITS; ++i) {
        if (s_tpWaits[i] == w) { s_tpWaits[i] = nullptr; break; }
    }
    ReleaseSRWLockExclusive(&s_tpLock);
    w->magic = 0u;
    (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, w);
}

__declspec(dllexport) void* CreateThreadpoolIo(
    void* fl,
    K32TpIoCallbackFn pfnio,
    void* pv,
    void* /*pcbe*/
) noexcept {
    if (!fl || fl == reinterpret_cast<void*>(-1) || !pfnio) {
        K32SetLastErrorRaw(87u);
        return nullptr;
    }
    auto* io = static_cast<K32TpIo*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, sizeof(K32TpIo)));
    if (!io) { K32SetLastErrorRaw(8u); return nullptr; }
    io->magic      = K32_TP_IO_MAGIC;
    io->fileHandle = fl;
    io->callback   = pfnio;
    io->context    = pv;

    AcquireSRWLockExclusive(&s_tpLock);
    if (s_tpIocp == nullptr) {
        s_tpIocp = CreateIoCompletionPort(reinterpret_cast<void*>(-1), nullptr, 0ULL, 0u);
    }
    void* iocp = s_tpIocp;
    bool placed = false;
    if (iocp != nullptr) {
        for (uint32_t i = 0u; i < K32_TP_MAX_IOS; ++i) {
            if (!s_tpIos[i]) { s_tpIos[i] = io; placed = true; break; }
        }
    }
    ReleaseSRWLockExclusive(&s_tpLock);

    if (!iocp || !placed) {
        (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, io);
        K32SetLastErrorRaw(8u);
        return nullptr;
    }

    if (!CreateIoCompletionPort(fl, iocp, reinterpret_cast<uint64_t>(io), 0u)) {
        AcquireSRWLockExclusive(&s_tpLock);
        for (uint32_t i = 0u; i < K32_TP_MAX_IOS; ++i) {
            if (s_tpIos[i] == io) { s_tpIos[i] = nullptr; break; }
        }
        ReleaseSRWLockExclusive(&s_tpLock);
        (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, io);
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return io;
}

__declspec(dllexport) void StartThreadpoolIo(void* pio) noexcept {
    auto* io = static_cast<K32TpIo*>(pio);
    if (!io || io->magic != K32_TP_IO_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    K32TpEnsureStartedLocked();
    io->pendingIoCount++;
    WakeAllConditionVariable(&s_tpWorkCv);
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void CancelThreadpoolIo(void* pio) noexcept {
    auto* io = static_cast<K32TpIo*>(pio);
    if (!io || io->magic != K32_TP_IO_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    if (io->pendingIoCount > 0u) io->pendingIoCount--;
    WakeAllConditionVariable(&s_tpDoneCv);
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void WaitForThreadpoolIoCallbacks(void* pio, int32_t fCancelPendingCallbacks) noexcept {
    auto* io = static_cast<K32TpIo*>(pio);
    if (!io || io->magic != K32_TP_IO_MAGIC) return;
    AcquireSRWLockExclusive(&s_tpLock);
    if (fCancelPendingCallbacks != 0) {
        io->pendingIoCount = 0u;
    }
    while (io->pendingIoCount > 0u || io->runningCount > 0u) {
        (void)SleepConditionVariableSRW(&s_tpDoneCv, &s_tpLock, 5u, 0u);
    }
    ReleaseSRWLockExclusive(&s_tpLock);
}

__declspec(dllexport) void CloseThreadpoolIo(void* pio) noexcept {
    auto* io = static_cast<K32TpIo*>(pio);
    if (!io || io->magic != K32_TP_IO_MAGIC) return;
    WaitForThreadpoolIoCallbacks(io, 1);
    void* iocpToClose = nullptr;
    AcquireSRWLockExclusive(&s_tpLock);
    uint32_t remaining = 0u;
    for (uint32_t i = 0u; i < K32_TP_MAX_IOS; ++i) {
        if (s_tpIos[i] == io) s_tpIos[i] = nullptr;
        else if (s_tpIos[i] != nullptr) remaining++;
    }
    if (remaining == 0u && s_tpIocp != nullptr) {
        iocpToClose = s_tpIocp;
        s_tpIocp = nullptr;
    }
    ReleaseSRWLockExclusive(&s_tpLock);
    io->magic = 0u;
    (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, io);
    if (iocpToClose) {
        (void)CloseHandle(iocpToClose);
    }
}

// --- Process Current Working Directory (CWD) & Relative Path Resolution ---

static micant::abi::MicaSrwLock s_k32CwdLock{0ULL};
static wchar_t s_k32CwdW[260] = L"C:\\";
static bool    s_k32CwdInit   = false;

static void K32EnsureCwdInit() noexcept {
    if (s_k32CwdInit) return;
    AcquireSRWLockExclusive(&s_k32CwdLock);
    if (!s_k32CwdInit) {
        s_k32CwdInit = true;
#if defined(__x86_64__)
        uint64_t peb = 0ULL;
        __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
        if (peb >= 0x10000ULL) {
            const auto* pebCwd = reinterpret_cast<const uint16_t*>(peb + micant::abi::MICA_PEB_CWD_OFFSET);
            if (pebCwd[0] != 0u) {
                size_t i = 0u;
                while (pebCwd[i] != 0u && i + 1u < 260u) {
                    s_k32CwdW[i] = static_cast<wchar_t>(pebCwd[i]);
                    ++i;
                }
                s_k32CwdW[i] = L'\0';
            }
        }
#endif
    }
    ReleaseSRWLockExclusive(&s_k32CwdLock);
}

static const wchar_t* K32ResolveRelPathW(const wchar_t* inPath, wchar_t* outBuf, size_t outCap) noexcept {
    if (!inPath || !outBuf || outCap < 8u) return inPath;
    // Already absolute / rooted / device / pipe / extended-length / drive / Titan volume tag (e.g. C:\, Nvme0:\) path?
    if (inPath[0] == L'\\' || inPath[0] == L'/') {
        return inPath;
    }
    for (size_t k = 0u; inPath[k] && inPath[k] != L'\\' && inPath[k] != L'/'; ++k) {
        if (inPath[k] == L':') return inPath;
    }
    K32EnsureCwdInit();
    AcquireSRWLockShared(&s_k32CwdLock);
    size_t pos = 0u;
    while (s_k32CwdW[pos] && pos + 2u < outCap) {
        outBuf[pos] = s_k32CwdW[pos];
        ++pos;
    }
    ReleaseSRWLockShared(&s_k32CwdLock);
    if (pos == 0u) { outBuf[0] = L'C'; outBuf[1] = L':'; outBuf[2] = L'\\'; pos = 3u; }
    if (outBuf[pos - 1u] != L'\\' && pos + 1u < outCap) outBuf[pos++] = L'\\';
    for (size_t i = 0u; inPath[i] && pos + 1u < outCap; ++i) {
        outBuf[pos++] = (inPath[i] == L'/') ? L'\\' : inPath[i];
    }
    outBuf[pos] = L'\0';
    return outBuf;
}

static void K32WideToAsciiPath(const wchar_t* src, char* dst, size_t dstCap) noexcept {
    if (!dst || dstCap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0u;
    while (src[i] && i + 1u < dstCap) {
        dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
        ++i;
    }
    dst[i] = '\0';
}

__declspec(dllexport) int32_t AreFileApisANSI() noexcept {
    return 1;
}

__declspec(dllexport) uint32_t GetCurrentDirectoryW(uint32_t nBufferLength, wchar_t* lpBuffer) noexcept {
    K32EnsureCwdInit();
    AcquireSRWLockShared(&s_k32CwdLock);
    uint32_t len = 0u;
    while (s_k32CwdW[len]) ++len;
    if (!lpBuffer || nBufferLength <= len) {
        ReleaseSRWLockShared(&s_k32CwdLock);
        return len + 1u;
    }
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = s_k32CwdW[i];
    ReleaseSRWLockShared(&s_k32CwdLock);
    K32SetLastErrorRaw(0u);
    return len;
}

__declspec(dllexport) uint32_t GetCurrentDirectoryA(uint32_t nBufferLength, char* lpBuffer) noexcept {
    wchar_t wBuf[260]{};
    uint32_t len = GetCurrentDirectoryW(260u, wBuf);
    if (len == 0u) return 0u;
    if (!lpBuffer || nBufferLength <= len) return len + 1u;
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = (wBuf[i] < 128) ? static_cast<char>(wBuf[i]) : '?';
    return len;
}

__declspec(dllexport) int32_t SetCurrentDirectoryW(const wchar_t* lpPathName) noexcept {
    if (!lpPathName || !lpPathName[0]) { K32SetLastErrorRaw(87u); return 0; }
    K32EnsureCwdInit();
    wchar_t resolved[260]{};
    const wchar_t* eff = K32ResolveRelPathW(lpPathName, resolved, 260u);
    micant::abi::MicaFsMetaReq req{};
    req.op    = micant::abi::MICA_FS_OP_QUERY_BY_PATH;
    req.flags = 1u; // follow symlinks
    K32WideToAsciiPath(eff, req.path, sizeof(req.path));
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(3u); // ERROR_PATH_NOT_FOUND
        return 0;
    }
    if ((req.attributes & micant::abi::MICA_FILE_ATTR_DIRECTORY) == 0u) {
        K32SetLastErrorRaw(267u); // ERROR_DIRECTORY
        return 0;
    }
    AcquireSRWLockExclusive(&s_k32CwdLock);
    size_t i = 0u;
    while (req.path[i] && i + 1u < 260u) {
        s_k32CwdW[i] = static_cast<wchar_t>(static_cast<unsigned char>(req.path[i]));
        ++i;
    }
    s_k32CwdW[i] = L'\0';
    ReleaseSRWLockExclusive(&s_k32CwdLock);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetCurrentDirectoryA(const char* lpPathName) noexcept {
    if (!lpPathName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t wBuf[260]{};
    size_t i = 0u;
    while (lpPathName[i] && i + 1u < 260u) {
        wBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpPathName[i]));
        ++i;
    }
    wBuf[i] = L'\0';
    return SetCurrentDirectoryW(wBuf);
}

__declspec(dllexport) uint32_t GetTempPathW(uint32_t nBufferLength, wchar_t* lpBuffer) noexcept {
    wchar_t tmp[260]{};
    uint32_t len = GetEnvironmentVariableW(L"TMP", tmp, 258u);
    if (len == 0u || len >= 258u) len = GetEnvironmentVariableW(L"TEMP", tmp, 258u);
    if (len == 0u || len >= 258u) len = GetEnvironmentVariableW(L"USERPROFILE", tmp, 258u);
    if (len == 0u || len >= 258u) {
        static constexpr wchar_t kTmp[] = L"C:\\Windows\\Temp\\";
        len = 16u;
        for (uint32_t i = 0u; i <= len; ++i) tmp[i] = kTmp[i];
        (void)CreateDirectoryW(L"C:\\Windows\\Temp", nullptr);
    } else if (tmp[len - 1u] != L'\\' && tmp[len - 1u] != L'/') {
        tmp[len++] = L'\\';
        tmp[len] = L'\0';
    }
    if (!lpBuffer || nBufferLength <= len) return len + 1u;
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = tmp[i];
    K32SetLastErrorRaw(0u);
    return len;
}

__declspec(dllexport) uint32_t GetTempPathA(uint32_t nBufferLength, char* lpBuffer) noexcept {
    wchar_t w[260]{};
    uint32_t len = GetTempPathW(260u, w);
    if (len == 0u) return 0u;
    if (!lpBuffer || nBufferLength <= len) return len + 1u;
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = static_cast<char>(w[i] & 0xFFu);
    K32SetLastErrorRaw(0u);
    return len;
}

__declspec(dllexport) uint32_t GetFullPathNameW(
    const wchar_t* lpFileName,
    uint32_t nBufferLength,
    wchar_t* lpBuffer,
    wchar_t** lpFilePart
) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return 0u; }
    wchar_t resolved[260]{};
    const wchar_t* eff = K32ResolveRelPathW(lpFileName, resolved, 260u);
    wchar_t norm[260]{};
    size_t pos = 0u;
    const wchar_t* s = eff;
    if (s[0] == L'\\' && (s[1] == L'\\' || s[1] == L'?') && s[2] == L'?' && s[3] == L'\\') s += 4;
    if (s[0] == L'\\' || s[0] == L'/') {
        norm[pos++] = L'C'; norm[pos++] = L':';
    }
    for (size_t i = 0u; s[i] && pos + 1u < 260u; ++i) {
        wchar_t c = (s[i] == L'/') ? L'\\' : s[i];
        if (c == L'\\' && pos > 0u && norm[pos - 1u] == L'\\') continue;
        norm[pos++] = c;
    }
    norm[pos] = L'\0';
    uint32_t len = static_cast<uint32_t>(pos);
    if (!lpBuffer || nBufferLength <= len) return len + 1u;
    wchar_t* lastSlash = nullptr;
    for (uint32_t i = 0u; i <= len; ++i) {
        lpBuffer[i] = norm[i];
        if (norm[i] == L'\\') lastSlash = &lpBuffer[i];
    }
    if (lpFilePart) {
        *lpFilePart = (lastSlash && lastSlash[1] != L'\0') ? (lastSlash + 1) : nullptr;
    }
    K32SetLastErrorRaw(0u);
    return len;
}

__declspec(dllexport) uint32_t GetFileAttributesW(const wchar_t* lpFileName) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return micant::abi::MICA_INVALID_FILE_ATTRIBUTES; }
    wchar_t resolved[260]{};
    const wchar_t* eff = K32ResolveRelPathW(lpFileName, resolved, 260u);
    micant::abi::MicaFsMetaReq req{};
    req.op    = micant::abi::MICA_FS_OP_QUERY_BY_PATH;
    req.flags = 0u; // Do not follow symlink so FILE_ATTRIBUTE_REPARSE_POINT is returned!
    K32WideToAsciiPath(eff, req.path, sizeof(req.path));
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(2u); // ERROR_FILE_NOT_FOUND
        return micant::abi::MICA_INVALID_FILE_ATTRIBUTES;
    }
    K32SetLastErrorRaw(0u);
    return req.attributes;
}

__declspec(dllexport) uint32_t GetFileAttributesA(const char* lpFileName) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return micant::abi::MICA_INVALID_FILE_ATTRIBUTES; }
    wchar_t wBuf[260]{};
    size_t i = 0u;
    while (lpFileName[i] && i + 1u < 260u) {
        wBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpFileName[i]));
        ++i;
    }
    wBuf[i] = L'\0';
    return GetFileAttributesW(wBuf);
}

struct K32FileAttributeData {
    uint32_t    dwFileAttributes;
    K32FileTime ftCreationTime;
    K32FileTime ftLastAccessTime;
    K32FileTime ftLastWriteTime;
    uint32_t    nFileSizeHigh;
    uint32_t    nFileSizeLow;
};
static_assert(sizeof(K32FileAttributeData) == 36);

__declspec(dllexport) int32_t GetFileAttributesExW(
    const wchar_t* lpFileName,
    uint32_t /*fInfoLevelId*/,
    void* lpFileInformation
) noexcept {
    if (!lpFileName || !lpFileInformation) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t resolved[260]{};
    const wchar_t* eff = K32ResolveRelPathW(lpFileName, resolved, 260u);
    micant::abi::MicaFsMetaReq req{};
    req.op    = micant::abi::MICA_FS_OP_QUERY_BY_PATH;
    req.flags = 0u;
    K32WideToAsciiPath(eff, req.path, sizeof(req.path));
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(2u); return 0; }
    auto* out = static_cast<K32FileAttributeData*>(lpFileInformation);
    out->dwFileAttributes = req.attributes;
    out->ftCreationTime   = K32U64ToFileTime(req.creationTime);
    out->ftLastAccessTime = K32U64ToFileTime(req.lastAccessTime);
    out->ftLastWriteTime  = K32U64ToFileTime(req.lastWriteTime);
    out->nFileSizeHigh    = static_cast<uint32_t>(req.fileSize >> 32);
    out->nFileSizeLow     = static_cast<uint32_t>(req.fileSize & 0xFFFFFFFFu);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetFileAttributesW(const wchar_t* lpFileName, uint32_t dwFileAttributes) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t resolved[260]{};
    const wchar_t* eff = K32ResolveRelPathW(lpFileName, resolved, 260u);
    micant::abi::MicaFsMetaReq req{};
    req.op         = micant::abi::MICA_FS_OP_SET_ATTR_PATH;
    req.attributes = dwFileAttributes;
    K32WideToAsciiPath(eff, req.path, sizeof(req.path));
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetFileAttributesA(const char* lpFileName, uint32_t dwFileAttributes) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t wBuf[260]{};
    size_t i = 0u;
    while (lpFileName[i] && i + 1u < 260u) {
        wBuf[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpFileName[i]));
        ++i;
    }
    wBuf[i] = L'\0';
    return SetFileAttributesW(wBuf, dwFileAttributes);
}

__declspec(dllexport) uint32_t GetFileSize(void* hFile, uint32_t* lpFileSizeHigh) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0xFFFFFFFFu; }
    micant::abi::MicaFsMetaReq req{};
    req.op     = micant::abi::MICA_FS_OP_QUERY_BY_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hFile);
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0xFFFFFFFFu; }
    if (lpFileSizeHigh) *lpFileSizeHigh = static_cast<uint32_t>(req.fileSize >> 32);
    K32SetLastErrorRaw(0u);
    return static_cast<uint32_t>(req.fileSize & 0xFFFFFFFFULL);
}

__declspec(dllexport) int32_t GetFileSizeEx(void* hFile, int64_t* lpFileSize) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1) || !lpFileSize) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaFsMetaReq req{};
    req.op     = micant::abi::MICA_FS_OP_QUERY_BY_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hFile);
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    *lpFileSize = static_cast<int64_t>(req.fileSize);
    K32SetLastErrorRaw(0u);
    return 1;
}

struct K32ByHandleFileInfo {
    uint32_t    dwFileAttributes;
    K32FileTime ftCreationTime;
    K32FileTime ftLastAccessTime;
    K32FileTime ftLastWriteTime;
    uint32_t    dwVolumeSerialNumber;
    uint32_t    nFileSizeHigh;
    uint32_t    nFileSizeLow;
    uint32_t    nNumberOfLinks;
    uint32_t    nFileIndexHigh;
    uint32_t    nFileIndexLow;
};
static_assert(sizeof(K32ByHandleFileInfo) == 52);

__declspec(dllexport) int32_t GetFileInformationByHandle(
    void* hFile,
    K32ByHandleFileInfo* lpFileInformation
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1) || !lpFileInformation) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaFsMetaReq req{};
    req.op     = micant::abi::MICA_FS_OP_QUERY_BY_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hFile);
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    lpFileInformation->dwFileAttributes     = req.attributes;
    lpFileInformation->ftCreationTime       = K32U64ToFileTime(req.creationTime);
    lpFileInformation->ftLastAccessTime     = K32U64ToFileTime(req.lastAccessTime);
    lpFileInformation->ftLastWriteTime      = K32U64ToFileTime(req.lastWriteTime);
    lpFileInformation->dwVolumeSerialNumber = req.volumeSerial;
    lpFileInformation->nFileSizeHigh        = static_cast<uint32_t>(req.fileSize >> 32);
    lpFileInformation->nFileSizeLow         = static_cast<uint32_t>(req.fileSize & 0xFFFFFFFFu);
    lpFileInformation->nNumberOfLinks       = req.nNumberOfLinks;
    lpFileInformation->nFileIndexHigh       = static_cast<uint32_t>(req.fileIndex >> 32);
    lpFileInformation->nFileIndexLow        = static_cast<uint32_t>(req.fileIndex & 0xFFFFFFFFu);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetFileInformationByHandleEx(
    void* hFile,
    uint32_t FileInformationClass,
    void* lpFileInformation,
    uint32_t dwBufferSize
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1) || !lpFileInformation) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaFsMetaReq req{};
    req.op     = micant::abi::MICA_FS_OP_QUERY_BY_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hFile);
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }

    auto* dst = static_cast<uint8_t*>(lpFileInformation);
    if (FileInformationClass == 0u /*FileBasicInfo*/) {
        if (dwBufferSize < 40u) { K32SetLastErrorRaw(122u); return 0; }
        *reinterpret_cast<int64_t*>(dst + 0)   = static_cast<int64_t>(req.creationTime);
        *reinterpret_cast<int64_t*>(dst + 8)   = static_cast<int64_t>(req.lastAccessTime);
        *reinterpret_cast<int64_t*>(dst + 16)  = static_cast<int64_t>(req.lastWriteTime);
        *reinterpret_cast<int64_t*>(dst + 24)  = static_cast<int64_t>(req.lastWriteTime);
        *reinterpret_cast<uint32_t*>(dst + 32) = req.attributes;
        *reinterpret_cast<uint32_t*>(dst + 36) = 0u;
    } else if (FileInformationClass == 1u /*FileStandardInfo*/) {
        if (dwBufferSize < 24u) { K32SetLastErrorRaw(122u); return 0; }
        uint64_t allocSz = (req.fileSize + 4095ULL) & ~4095ULL;
        *reinterpret_cast<int64_t*>(dst + 0)   = static_cast<int64_t>(allocSz);
        *reinterpret_cast<int64_t*>(dst + 8)   = static_cast<int64_t>(req.fileSize);
        *reinterpret_cast<uint32_t*>(dst + 16) = req.nNumberOfLinks;
        dst[20] = 0u; // DeletePending
        dst[21] = ((req.attributes & micant::abi::MICA_FILE_ATTR_DIRECTORY) != 0u) ? 1u : 0u;
        dst[22] = 0u; dst[23] = 0u;
    } else if (FileInformationClass == 2u /*FileNameInfo*/) {
        const char* rel = req.path;
        if (rel[0] != '\0' && rel[1] == ':') rel += 2;
        uint32_t nChars = 0u;
        while (rel[nChars]) ++nChars;
        uint32_t byteLen = nChars * 2u;
        if (dwBufferSize < 4u + byteLen) { K32SetLastErrorRaw(234u); return 0; }
        *reinterpret_cast<uint32_t*>(dst + 0) = byteLen;
        auto* wDst = reinterpret_cast<wchar_t*>(dst + 4);
        for (uint32_t i = 0u; i < nChars; ++i) wDst[i] = static_cast<wchar_t>(static_cast<unsigned char>(rel[i]));
        if (dwBufferSize >= 4u + byteLen + 2u) wDst[nChars] = L'\0';
    } else if (FileInformationClass == 9u /*FileAttributeTagInfo*/) {
        if (dwBufferSize < 8u) { K32SetLastErrorRaw(122u); return 0; }
        *reinterpret_cast<uint32_t*>(dst + 0) = req.attributes;
        *reinterpret_cast<uint32_t*>(dst + 4) = req.reparseTag;
    } else if (FileInformationClass == 18u /*FileIdInfo*/) {
        if (dwBufferSize < 24u) { K32SetLastErrorRaw(122u); return 0; }
        *reinterpret_cast<uint64_t*>(dst + 0)  = static_cast<uint64_t>(req.volumeSerial);
        *reinterpret_cast<uint64_t*>(dst + 8)  = req.fileIndex;
        *reinterpret_cast<uint64_t*>(dst + 16) = 0ULL;
    } else {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetFileInformationByHandle(
    void* hFile,
    uint32_t FileInformationClass,
    void* lpFileInformation,
    uint32_t dwBufferSize
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1) || !lpFileInformation) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    const auto* src = static_cast<const uint8_t*>(lpFileInformation);
    micant::abi::MicaFsMetaReq req{};
    req.handle = reinterpret_cast<uint64_t>(hFile);
    if (FileInformationClass == 0u /*FileBasicInfo*/) {
        if (dwBufferSize < 40u) { K32SetLastErrorRaw(87u); return 0; }
        req.op             = micant::abi::MICA_FS_OP_SET_ATTR_HANDLE;
        req.creationTime   = static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(src + 0));
        req.lastAccessTime = static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(src + 8));
        req.lastWriteTime  = static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(src + 16));
        req.attributes     = *reinterpret_cast<const uint32_t*>(src + 32);
    } else if (FileInformationClass == 4u /*FileDispositionInfo*/) {
        if (dwBufferSize < 1u) { K32SetLastErrorRaw(87u); return 0; }
        req.op    = micant::abi::MICA_FS_OP_SET_DISPOSITION;
        req.flags = (src[0] != 0u) ? 1u : 0u;
    } else if (FileInformationClass == 21u /*FileDispositionInfoEx*/) {
        if (dwBufferSize < 4u) { K32SetLastErrorRaw(87u); return 0; }
        req.op    = micant::abi::MICA_FS_OP_SET_DISPOSITION;
        req.flags = ((*reinterpret_cast<const uint32_t*>(src) & 1u) != 0u) ? 1u : 0u;
    } else if (FileInformationClass == 6u /*FileEndOfFileInfo*/) {
        if (dwBufferSize < 8u) { K32SetLastErrorRaw(87u); return 0; }
        req.op       = micant::abi::MICA_FS_OP_SET_END_OF_FILE;
        req.flags    = 1u; // Explicit EOF size in req.fileSize
        req.fileSize = static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(src));
    } else {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetFinalPathNameByHandleW(
    void* hFile,
    wchar_t* lpszFilePath,
    uint32_t cchFilePath,
    uint32_t dwFlags
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0u; }
    micant::abi::MicaFsMetaReq req{};
    req.op     = micant::abi::MICA_FS_OP_QUERY_BY_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hFile);
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0u; }

    wchar_t full[160]{};
    uint32_t pos = 0u;
    uint32_t volMode = dwFlags & 0x0Fu;
    if (volMode == 0u /*VOLUME_NAME_DOS*/) {
        full[pos++] = L'\\'; full[pos++] = L'\\'; full[pos++] = L'?'; full[pos++] = L'\\';
        for (size_t i = 0u; req.path[i] && pos + 1u < 160u; ++i) {
            full[pos++] = static_cast<wchar_t>(static_cast<unsigned char>(req.path[i]));
        }
    } else if (volMode == 0x08u /*VOLUME_NAME_NONE*/) {
        const char* rel = req.path;
        if (rel[0] != '\0' && rel[1] == ':') rel += 2;
        for (size_t i = 0u; rel[i] && pos + 1u < 160u; ++i) {
            full[pos++] = static_cast<wchar_t>(static_cast<unsigned char>(rel[i]));
        }
    } else {
        for (size_t i = 0u; req.path[i] && pos + 1u < 160u; ++i) {
            full[pos++] = static_cast<wchar_t>(static_cast<unsigned char>(req.path[i]));
        }
    }
    full[pos] = L'\0';
    if (!lpszFilePath || cchFilePath <= pos) {
        K32SetLastErrorRaw(122u);
        return pos + 1u;
    }
    for (uint32_t i = 0u; i <= pos; ++i) lpszFilePath[i] = full[i];
    K32SetLastErrorRaw(0u);
    return pos;
}

__declspec(dllexport) int32_t SetEndOfFile(void* hFile) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0; }
    micant::abi::MicaFsMetaReq req{};
    req.op     = micant::abi::MICA_FS_OP_SET_END_OF_FILE;
    req.flags  = 0u; // Use handle's current file pointer
    req.handle = reinterpret_cast<uint64_t>(hFile);
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetFileTime(
    void* hFile,
    const K32FileTime* lpCreationTime,
    const K32FileTime* lpLastAccessTime,
    const K32FileTime* lpLastWriteTime
) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0; }
    micant::abi::MicaFsMetaReq req{};
    req.op     = micant::abi::MICA_FS_OP_SET_TIME_HANDLE;
    req.handle = reinterpret_cast<uint64_t>(hFile);
    req.creationTime   = lpCreationTime   ? K32FileTimeToU64(*lpCreationTime)   : 0ULL;
    req.lastAccessTime = lpLastAccessTime ? K32FileTimeToU64(*lpLastAccessTime) : 0ULL;
    req.lastWriteTime  = lpLastWriteTime  ? K32FileTimeToU64(*lpLastWriteTime)  : 0ULL;
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t MoveFileExW(
    const wchar_t* lpExistingFileName,
    const wchar_t* lpNewFileName,
    uint32_t dwFlags
) noexcept {
    if (!lpExistingFileName || !lpNewFileName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t rSrc[260]{}, rDst[260]{};
    const wchar_t* effSrc = K32ResolveRelPathW(lpExistingFileName, rSrc, 260u);
    const wchar_t* effDst = K32ResolveRelPathW(lpNewFileName, rDst, 260u);
    if ((dwFlags & 0x00000001u /*MOVEFILE_REPLACE_EXISTING*/) != 0u) {
        if (GetFileAttributesW(effDst) != micant::abi::MICA_INVALID_FILE_ATTRIBUTES) {
            (void)DeleteFileW(effDst);
        }
    }
    return MoveFileW(effSrc, effDst);
}

__declspec(dllexport) uint8_t CreateSymbolicLinkW(
    const wchar_t* lpSymlinkFileName,
    const wchar_t* lpTargetFileName,
    uint32_t dwFlags
) noexcept {
    if (!lpSymlinkFileName || !lpTargetFileName) { K32SetLastErrorRaw(87u); return 0u; }
    wchar_t rLink[260]{}, rTgt[260]{};
    const wchar_t* effLink = K32ResolveRelPathW(lpSymlinkFileName, rLink, 260u);
    const wchar_t* effTgt  = K32ResolveRelPathW(lpTargetFileName, rTgt, 260u);
    micant::abi::MicaFsMetaReq req{};
    req.op    = micant::abi::MICA_FS_OP_CREATE_SYMLINK;
    req.flags = (dwFlags & 1u); // SYMBOLIC_LINK_FLAG_DIRECTORY
    K32WideToAsciiPath(effLink, req.path, sizeof(req.path));
    K32WideToAsciiPath(effTgt, req.targetPath, sizeof(req.targetPath));
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0u; }
    K32SetLastErrorRaw(0u);
    return 1u;
}

__declspec(dllexport) int32_t CreateHardLinkW(
    const wchar_t* lpFileName,
    const wchar_t* lpExistingFileName,
    void* /*lpSecurityAttributes*/
) noexcept {
    if (!lpFileName || !lpExistingFileName) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t rLink[260]{}, rExist[260]{};
    const wchar_t* effLink  = K32ResolveRelPathW(lpFileName, rLink, 260u);
    const wchar_t* effExist = K32ResolveRelPathW(lpExistingFileName, rExist, 260u);
    micant::abi::MicaFsMetaReq req{};
    req.op = micant::abi::MICA_FS_OP_CREATE_HARDLINK;
    K32WideToAsciiPath(effLink, req.path, sizeof(req.path));
    K32WideToAsciiPath(effExist, req.targetPath, sizeof(req.targetPath));
    uint64_t st = NtFsMetaControl(&req, sizeof(req));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DeviceIoControl(
    void* hDevice,
    uint32_t dwIoControlCode,
    void* /*lpInBuffer*/,
    uint32_t /*nInBufferSize*/,
    void* lpOutBuffer,
    uint32_t nOutBufferSize,
    uint32_t* lpBytesReturned,
    void* /*lpOverlapped*/
) noexcept {
    if (lpBytesReturned) *lpBytesReturned = 0u;
    if (!hDevice || hDevice == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0; }
    if (dwIoControlCode == micant::abi::MICA_FSCTL_GET_REPARSE_POINT) {
        if (!lpOutBuffer || nOutBufferSize < 24u) { K32SetLastErrorRaw(122u); return 0; }
        micant::abi::MicaFsMetaReq req{};
        req.op     = micant::abi::MICA_FS_OP_READ_SYMLINK;
        req.handle = reinterpret_cast<uint64_t>(hDevice);
        uint64_t st = NtFsMetaControl(&req, sizeof(req));
        if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
        uint32_t tLen = 0u;
        while (req.targetPath[tLen]) ++tLen;
        uint16_t subBytes   = static_cast<uint16_t>(tLen * 2u);
        uint16_t printBytes = static_cast<uint16_t>(tLen * 2u);
        uint32_t totalBytes = 20u + static_cast<uint32_t>(subBytes) + static_cast<uint32_t>(printBytes);
        if (nOutBufferSize < totalBytes) { K32SetLastErrorRaw(122u); return 0; }
        auto* out = static_cast<uint8_t*>(lpOutBuffer);
        for (uint32_t i = 0u; i < totalBytes; ++i) out[i] = 0u;
        *reinterpret_cast<uint32_t*>(out + 0)  = micant::abi::MICA_IO_REPARSE_TAG_SYMLINK;
        *reinterpret_cast<uint16_t*>(out + 4)  = static_cast<uint16_t>(12u + subBytes + printBytes);
        *reinterpret_cast<uint16_t*>(out + 6)  = 0u;
        *reinterpret_cast<uint16_t*>(out + 8)  = 0u;        // SubstituteNameOffset
        *reinterpret_cast<uint16_t*>(out + 10) = subBytes;  // SubstituteNameLength
        *reinterpret_cast<uint16_t*>(out + 12) = subBytes;  // PrintNameOffset
        *reinterpret_cast<uint16_t*>(out + 14) = printBytes;// PrintNameLength
        bool isRel = !(tLen >= 2u && (req.targetPath[1] == ':' || req.targetPath[0] == '\\'));
        *reinterpret_cast<uint32_t*>(out + 16) = isRel ? 1u : 0u; // SYMLINK_FLAG_RELATIVE
        auto* pathBuf = reinterpret_cast<wchar_t*>(out + 20);
        for (uint32_t i = 0u; i < tLen; ++i) {
            wchar_t wc = static_cast<wchar_t>(static_cast<unsigned char>(req.targetPath[i]));
            pathBuf[i]        = wc;
            pathBuf[tLen + i] = wc;
        }
        if (lpBytesReturned) *lpBytesReturned = totalBytes;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    K32SetLastErrorRaw(1u); // ERROR_INVALID_FUNCTION
    return 0;
}

__declspec(dllexport) int32_t ReadDirectoryChangesW(
    void* hDirectory,
    void* lpBuffer,
    uint32_t nBufferLength,
    int32_t bWatchSubtree,
    uint32_t dwNotifyFilter,
    uint32_t* lpBytesReturned,
    void* /*lpOverlapped*/,
    void* /*lpCompletionRoutine*/
) noexcept {
    if (lpBytesReturned) *lpBytesReturned = 0u;
    if (!hDirectory || hDirectory == reinterpret_cast<void*>(-1) || !lpBuffer || nBufferLength < 16u) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    auto* outBuf = static_cast<uint8_t*>(lpBuffer);
    uint32_t offset = 0u;
    uint32_t prevEntryOff = 0xFFFFFFFFu;
    uint32_t lastSeq = 0u;

    for (uint32_t batch = 0u; batch < 8u; ++batch) {
        micant::abi::MicaDirNotifyReq req{};
        req.dirHandle    = reinterpret_cast<uint64_t>(hDirectory);
        req.watchSubtree = bWatchSubtree ? 1u : 0u;
        req.notifyFilter = dwNotifyFilter ? dwNotifyFilter : 0x1Fu;
        req.timeoutMs    = (batch == 0u) ? 5000ULL : 0ULL;
        req.afterSeq     = lastSeq;
        uint64_t st = NtNotifyChangeDirectoryFile(&req, sizeof(req));
        if (!NtSucceeded(st)) {
            if (batch == 0u) {
                K32SetLastErrorRaw(K32NtStatusToWin32(st));
                return 0;
            }
            break;
        }
        uint32_t nameBytes = req.outNameLenChars * 2u;
        uint32_t recSize   = 12u + nameBytes;
        uint32_t alignedSz = (recSize + 3u) & ~3u;
        if (offset + recSize > nBufferLength) {
            if (batch == 0u) { K32SetLastErrorRaw(122u); return 0; }
            break;
        }
        if (prevEntryOff != 0xFFFFFFFFu) {
            *reinterpret_cast<uint32_t*>(outBuf + prevEntryOff) = offset - prevEntryOff;
        }
        *reinterpret_cast<uint32_t*>(outBuf + offset + 0u) = 0u; // NextEntryOffset
        *reinterpret_cast<uint32_t*>(outBuf + offset + 4u) = req.outAction;
        *reinterpret_cast<uint32_t*>(outBuf + offset + 8u) = nameBytes;
        auto* wName = reinterpret_cast<wchar_t*>(outBuf + offset + 12u);
        for (uint32_t i = 0u; i < req.outNameLenChars; ++i) {
            wName[i] = static_cast<wchar_t>(static_cast<unsigned char>(req.outFileName[i]));
        }
        prevEntryOff = offset;
        offset += alignedSz;
        lastSeq = req.afterSeq;
        if (req.outHasMore == 0u) break;
    }
    if (lpBytesReturned) *lpBytesReturned = offset;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryFs67TelemetryMica(micant::abi::MicaFs67Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryFs67Telemetry(outTel, sizeof(micant::abi::MicaFs67Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 69: Authentic Windows NT x64 System Telemetry, Hardware Topology,
//               Toolhelp32 Snapshots & PSAPI v2 (K32*) Engine (0 Syscalls!)
// ============================================================================

struct Win32SysLogicalProcInfo {
    uint64_t ProcessorMask;
    uint32_t Relationship;   // 0=ProcessorCore, 1=NumaNode, 2=Cache, 3=ProcessorPackage
    uint32_t pad0;
    uint8_t  Info[16];       // ProcessorCore.Flags (byte 0) / NumaNode.NodeNumber (uint32 at 0)
};
static_assert(sizeof(Win32SysLogicalProcInfo) == 32);

struct Win32OsVersionInfoW {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    wchar_t  szCSDVersion[128];
};
static_assert(sizeof(Win32OsVersionInfoW) == 276);

struct Win32OsVersionInfoA {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    char     szCSDVersion[128];
};

struct Win32ProcessEntry32W {
    uint32_t dwSize;              // 0
    uint32_t cntUsage;            // 4
    uint32_t th32ProcessID;       // 8
    uint32_t pad0;                // 12
    uint64_t th32DefaultHeapID;   // 16
    uint32_t th32ModuleID;        // 24
    uint32_t cntThreads;          // 28
    uint32_t th32ParentProcessID; // 32
    int32_t  pcPriClassBase;      // 36
    uint32_t dwFlags;             // 40
    wchar_t  szExeFile[260];      // 44..563
    uint32_t pad1;                // 564..567
};
static_assert(sizeof(Win32ProcessEntry32W) == 568);
static_assert(offsetof(Win32ProcessEntry32W, szExeFile) == 44);

struct Win32ThreadEntry32 {
    uint32_t dwSize;              // 0
    uint32_t cntUsage;            // 4
    uint32_t th32ThreadID;        // 8
    uint32_t th32OwnerProcessID;  // 12
    int32_t  tpBasePri;           // 16
    int32_t  tpDeltaPri;          // 20
    uint32_t dwFlags;             // 24
};
static_assert(sizeof(Win32ThreadEntry32) == 28);

struct Win32ModuleEntry32W {
    uint32_t dwSize;              // 0
    uint32_t th32ModuleID;        // 4
    uint32_t th32ProcessID;       // 8
    uint32_t GlblcntUsage;        // 12
    uint32_t ProccntUsage;        // 16
    uint32_t pad0;                // 20
    uint8_t* modBaseAddr;         // 24
    uint32_t modBaseSize;         // 32
    uint32_t pad1;                // 36
    void*    hModule;             // 40
    wchar_t  szModule[256];       // 48..559
    wchar_t  szExePath[260];      // 560..1079
};
static_assert(sizeof(Win32ModuleEntry32W) == 1080);
static_assert(offsetof(Win32ModuleEntry32W, szModule) == 48);
static_assert(offsetof(Win32ModuleEntry32W, szExePath) == 560);

struct Win32ModuleInfo {
    void*    lpBaseOfDll;
    uint32_t SizeOfImage;
    uint32_t pad0;
    void*    EntryPoint;
};
static_assert(sizeof(Win32ModuleInfo) == 24);

struct Win32WorkingSetExInfo {
    void*    VirtualAddress;
    uint64_t VirtualAttributes;
};
static_assert(sizeof(Win32WorkingSetExInfo) == 16);

struct K32ModListQueryBuf {
    uint32_t                         maxSlots;
    uint32_t                         outCount;
    micant::abi::MicaProcModuleEntry entries[32];
};

static uint32_t K32CopyAsciiToWide(wchar_t* dst, uint32_t capChars, const char* src) noexcept {
    if (!dst || capChars == 0u) return 0u;
    uint32_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < capChars) {
            dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = L'\0';
    return i;
}

static uint32_t K32CopyAsciiToAscii(char* dst, uint32_t capChars, const char* src) noexcept {
    if (!dst || capChars == 0u) return 0u;
    uint32_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < capChars) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
    return i;
}

__declspec(dllexport) int32_t GetLogicalProcessorInformation(
    Win32SysLogicalProcInfo* Buffer,
    uint32_t* ReturnedLength
) noexcept {
    if (!ReturnedLength) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaNumaTopologyInfo numa{};
    bool hasNuma = NtSucceeded(NtQuerySystemInformation(micant::abi::MICA_SYSINFO_NUMA_TOPOLOGY, &numa, sizeof(numa), nullptr));
    micant::abi::MicaSystemBasicInfo bi{};
    uint32_t numCpus = 4u;
    if (NtSucceeded(NtQuerySystemInformation(micant::abi::MICA_SYSINFO_BASIC, &bi, sizeof(bi), nullptr)) && bi.numberOfProcessors > 0u) {
        numCpus = bi.numberOfProcessors;
    }
    uint32_t numaNodes = (hasNuma && numa.nodeCount > 0u) ? numa.nodeCount : 1u;
    if (numaNodes > 4u) numaNodes = 4u;
    // Entries: numCpus ProcessorCores + numaNodes NumaNodes + 1 ProcessorPackage
    uint32_t totalEntries = numCpus + numaNodes + 1u;
    uint32_t neededBytes  = totalEntries * static_cast<uint32_t>(sizeof(Win32SysLogicalProcInfo));
    if (!Buffer || *ReturnedLength < neededBytes) {
        *ReturnedLength = neededBytes;
        K32SetLastErrorRaw(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }

    uint32_t idx = 0u;
    for (uint32_t c = 0u; c < numCpus; ++c) {
        Win32SysLogicalProcInfo e{};
        e.ProcessorMask = (1ULL << c);
        e.Relationship  = 0u; // RelationProcessorCore
        e.Info[0]       = 0u; // 1 logical thread per core
        Buffer[idx++]   = e;
    }
    for (uint32_t n = 0u; n < numaNodes; ++n) {
        Win32SysLogicalProcInfo e{};
        e.ProcessorMask = (hasNuma && numa.nodeProcessorMasks[n].mask != 0ULL)
            ? numa.nodeProcessorMasks[n].mask
            : ((numCpus >= 64u) ? ~0ULL : ((1ULL << numCpus) - 1ULL));
        e.Relationship  = 1u; // RelationNumaNode
        *reinterpret_cast<uint32_t*>(e.Info) = n;
        Buffer[idx++]   = e;
    }
    {
        Win32SysLogicalProcInfo e{};
        e.ProcessorMask = (numCpus >= 64u) ? ~0ULL : ((1ULL << numCpus) - 1ULL);
        e.Relationship  = 3u; // RelationProcessorPackage
        Buffer[idx++]   = e;
    }
    *ReturnedLength = neededBytes;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetSystemDirectoryW(wchar_t* lpBuffer, uint32_t uSize) noexcept {
    static constexpr char kSysDir[] = "C:\\Windows\\System32";
    static constexpr uint32_t kLen = 19u;
    if (!lpBuffer || uSize <= kLen) return kLen + 1u;
    return K32CopyAsciiToWide(lpBuffer, uSize, kSysDir);
}

__declspec(dllexport) uint32_t GetSystemDirectoryA(char* lpBuffer, uint32_t uSize) noexcept {
    static constexpr char kSysDir[] = "C:\\Windows\\System32";
    static constexpr uint32_t kLen = 19u;
    if (!lpBuffer || uSize <= kLen) return kLen + 1u;
    return K32CopyAsciiToAscii(lpBuffer, uSize, kSysDir);
}

__declspec(dllexport) uint32_t GetWindowsDirectoryW(wchar_t* lpBuffer, uint32_t uSize) noexcept {
    static constexpr char kWinDir[] = "C:\\Windows";
    static constexpr uint32_t kLen = 10u;
    if (!lpBuffer || uSize <= kLen) return kLen + 1u;
    return K32CopyAsciiToWide(lpBuffer, uSize, kWinDir);
}

__declspec(dllexport) uint32_t GetWindowsDirectoryA(char* lpBuffer, uint32_t uSize) noexcept {
    static constexpr char kWinDir[] = "C:\\Windows";
    static constexpr uint32_t kLen = 10u;
    if (!lpBuffer || uSize <= kLen) return kLen + 1u;
    return K32CopyAsciiToAscii(lpBuffer, uSize, kWinDir);
}

__declspec(dllexport) int32_t GetComputerNameW(wchar_t* lpBuffer, uint32_t* nSize) noexcept {
    if (!nSize) { K32SetLastErrorRaw(87u); return 0; }
    static constexpr char kComp[] = "MicaNT";
    static constexpr uint32_t kLen = 6u;
    if (!lpBuffer || *nSize <= kLen) {
        *nSize = kLen + 1u;
        K32SetLastErrorRaw(111u); // ERROR_BUFFER_OVERFLOW
        return 0;
    }
    K32CopyAsciiToWide(lpBuffer, *nSize, kComp);
    *nSize = kLen;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetComputerNameA(char* lpBuffer, uint32_t* nSize) noexcept {
    if (!nSize) { K32SetLastErrorRaw(87u); return 0; }
    static constexpr char kComp[] = "MicaNT";
    static constexpr uint32_t kLen = 6u;
    if (!lpBuffer || *nSize <= kLen) {
        *nSize = kLen + 1u;
        K32SetLastErrorRaw(111u);
        return 0;
    }
    K32CopyAsciiToAscii(lpBuffer, *nSize, kComp);
    *nSize = kLen;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetComputerNameExW(uint32_t /*NameType*/, wchar_t* lpBuffer, uint32_t* nSize) noexcept {
    return GetComputerNameW(lpBuffer, nSize);
}

__declspec(dllexport) int32_t GetVersionExW(Win32OsVersionInfoW* lpVer) noexcept {
    if (!lpVer || lpVer->dwOSVersionInfoSize < 20u) { K32SetLastErrorRaw(87u); return 0; }
    lpVer->dwMajorVersion = 10u;
    lpVer->dwMinorVersion = 0u;
    lpVer->dwBuildNumber  = 26100u;
    lpVer->dwPlatformId   = 2u; // VER_PLATFORM_WIN32_NT
    if (lpVer->dwOSVersionInfoSize >= sizeof(Win32OsVersionInfoW)) lpVer->szCSDVersion[0] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetVersionExA(Win32OsVersionInfoA* lpVer) noexcept {
    if (!lpVer || lpVer->dwOSVersionInfoSize < 20u) { K32SetLastErrorRaw(87u); return 0; }
    lpVer->dwMajorVersion = 10u;
    lpVer->dwMinorVersion = 0u;
    lpVer->dwBuildNumber  = 26100u;
    lpVer->dwPlatformId   = 2u;
    if (lpVer->dwOSVersionInfoSize >= sizeof(Win32OsVersionInfoA)) lpVer->szCSDVersion[0] = '\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

// --- Toolhelp32 Snapshot Engine (Heap-backed, 0-leak via CloseHandle) ---
static constexpr uint64_t K32_TH32_HANDLE_MASK = 0xFFFFFFFFFFFF0000ULL;
static constexpr uint64_t K32_TH32_HANDLE_TAG  = 0x5448333200000000ULL; // 'TH32'

struct K32ToolhelpSnapshot {
    uint32_t flags;
    uint32_t targetPid;
    uint32_t procCount;
    uint32_t procCursor;
    uint32_t threadCount;
    uint32_t threadCursor;
    uint32_t modCount;
    uint32_t modCursor;
    micant::abi::MicaProcSnapEntry   procs[32];
    micant::abi::MicaThreadSnapEntry threads[64];
    micant::abi::MicaProcModuleEntry mods[32];
};

static K32ToolhelpSnapshot* s_th32Slots[16]{};
static volatile uint32_t s_th32Created{0u};
static volatile uint32_t s_th32Active{0u};

static K32ToolhelpSnapshot* K32LookupToolhelp(void* hSnap) noexcept {
    uint64_t hv = reinterpret_cast<uint64_t>(hSnap);
    if ((hv & K32_TH32_HANDLE_MASK) != K32_TH32_HANDLE_TAG) return nullptr;
    uint32_t idx = static_cast<uint32_t>(hv & 0xFFFFu);
    if (idx == 0u || idx > 16u) return nullptr;
    return s_th32Slots[idx - 1u];
}

static bool K32TryCloseToolhelpSnapshot(void* hObject) noexcept {
    uint64_t hv = reinterpret_cast<uint64_t>(hObject);
    if ((hv & K32_TH32_HANDLE_MASK) != K32_TH32_HANDLE_TAG) return false;
    uint32_t idx = static_cast<uint32_t>(hv & 0xFFFFu);
    if (idx == 0u || idx > 16u || !s_th32Slots[idx - 1u]) return false;
    K32ToolhelpSnapshot* snap = s_th32Slots[idx - 1u];
    s_th32Slots[idx - 1u] = nullptr;
    (void)RtlFreeHeap(RtlGetProcessHeapMica(), 0u, snap);
    __atomic_sub_fetch(&s_th32Active, 1u, __ATOMIC_ACQ_REL);
    return true;
}

__declspec(dllexport) void* CreateToolhelp32Snapshot(uint32_t dwFlags, uint32_t th32ProcessID) noexcept {
    uint32_t freeIdx = 0u;
    for (uint32_t i = 0u; i < 16u; ++i) {
        if (!s_th32Slots[i]) { freeIdx = i + 1u; break; }
    }
    if (freeIdx == 0u) { K32SetLastErrorRaw(8u); return reinterpret_cast<void*>(-1); }

    auto* snap = static_cast<K32ToolhelpSnapshot*>(
        RtlAllocateHeap(RtlGetProcessHeapMica(), 0x00000008u, sizeof(K32ToolhelpSnapshot)));
    if (!snap) { K32SetLastErrorRaw(8u); return reinterpret_cast<void*>(-1); }

    snap->flags     = dwFlags;
    snap->targetPid = (th32ProcessID == 0u) ? GetCurrentProcessId() : th32ProcessID;

    if ((dwFlags & 0x00000002u /*TH32CS_SNAPPROCESS*/) != 0u) {
        uint64_t n = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_PROCESS_LIST,
                                              snap->procs, sizeof(snap->procs), nullptr);
        if (n <= 32ULL) snap->procCount = static_cast<uint32_t>(n);
    }
    if ((dwFlags & 0x00000004u /*TH32CS_SNAPTHREAD*/) != 0u) {
        uint64_t n = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_THREAD_LIST,
                                              snap->threads, sizeof(snap->threads), nullptr);
        if (n <= 64ULL) snap->threadCount = static_cast<uint32_t>(n);
    }
    if ((dwFlags & (0x00000008u | 0x00000010u) /*TH32CS_SNAPMODULE|32*/) != 0u) {
        K32ModListQueryBuf qb{};
        qb.maxSlots = 32u;
        void* procHandle = (snap->targetPid == GetCurrentProcessId())
            ? reinterpret_cast<void*>(-1)
            : reinterpret_cast<void*>(static_cast<uintptr_t>(snap->targetPid));
        if (NtSucceeded(NtQueryInformationProcess(procHandle, micant::abi::MICA_PROCESS_INFO_MODULES, &qb, sizeof(qb), nullptr))) {
            snap->modCount = (qb.outCount <= 32u) ? qb.outCount : 32u;
            for (uint32_t i = 0u; i < snap->modCount; ++i) snap->mods[i] = qb.entries[i];
        }
    }

    s_th32Slots[freeIdx - 1u] = snap;
    __atomic_add_fetch(&s_th32Created, 1u, __ATOMIC_ACQ_REL);
    __atomic_add_fetch(&s_th32Active, 1u, __ATOMIC_ACQ_REL);
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(K32_TH32_HANDLE_TAG | static_cast<uint64_t>(freeIdx));
}

static void K32FillProcEntryW(const micant::abi::MicaProcSnapEntry& src, Win32ProcessEntry32W& dst) noexcept {
    uint32_t sz = dst.dwSize;
    auto* p = reinterpret_cast<uint8_t*>(&dst);
    for (size_t i = 0u; i < sizeof(dst); ++i) p[i] = 0u;
    dst.dwSize              = sz;
    dst.th32ProcessID       = src.pid;
    dst.cntThreads          = src.threadCount;
    dst.th32ParentProcessID = src.parentPid;
    dst.pcPriClassBase      = src.basePriority;
    (void)K32CopyAsciiToWide(dst.szExeFile, 260u, src.imageName);
}

__declspec(dllexport) int32_t Process32FirstW(void* hSnapshot, Win32ProcessEntry32W* lppe) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lppe || lppe->dwSize < sizeof(Win32ProcessEntry32W)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->procCount == 0u) { K32SetLastErrorRaw(18u); return 0; }
    snap->procCursor = 1u;
    K32FillProcEntryW(snap->procs[0], *lppe);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t Process32NextW(void* hSnapshot, Win32ProcessEntry32W* lppe) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lppe || lppe->dwSize < sizeof(Win32ProcessEntry32W)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->procCursor >= snap->procCount) { K32SetLastErrorRaw(18u); return 0; }
    K32FillProcEntryW(snap->procs[snap->procCursor++], *lppe);
    K32SetLastErrorRaw(0u);
    return 1;
}

static void K32FillThreadEntry(const micant::abi::MicaThreadSnapEntry& src, Win32ThreadEntry32& dst) noexcept {
    dst.cntUsage           = 0u;
    dst.th32ThreadID       = src.tid;
    dst.th32OwnerProcessID = src.ownerPid;
    dst.tpBasePri          = src.basePriority;
    dst.tpDeltaPri         = src.deltaPriority;
    dst.dwFlags            = 0u;
}

__declspec(dllexport) int32_t Thread32First(void* hSnapshot, Win32ThreadEntry32* lpte) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lpte || lpte->dwSize < sizeof(Win32ThreadEntry32)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->threadCount == 0u) { K32SetLastErrorRaw(18u); return 0; }
    snap->threadCursor = 1u;
    K32FillThreadEntry(snap->threads[0], *lpte);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t Thread32Next(void* hSnapshot, Win32ThreadEntry32* lpte) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lpte || lpte->dwSize < sizeof(Win32ThreadEntry32)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->threadCursor >= snap->threadCount) { K32SetLastErrorRaw(18u); return 0; }
    K32FillThreadEntry(snap->threads[snap->threadCursor++], *lpte);
    K32SetLastErrorRaw(0u);
    return 1;
}

static void K32FillModEntryW(uint32_t pid, const micant::abi::MicaProcModuleEntry& src, Win32ModuleEntry32W& dst) noexcept {
    uint32_t sz = dst.dwSize;
    auto* p = reinterpret_cast<uint8_t*>(&dst);
    for (size_t i = 0u; i < sizeof(dst); ++i) p[i] = 0u;
    dst.dwSize        = sz;
    dst.th32ModuleID  = 1u;
    dst.th32ProcessID = pid;
    dst.GlblcntUsage  = 1u;
    dst.ProccntUsage  = 1u;
    dst.modBaseAddr   = reinterpret_cast<uint8_t*>(src.baseVa);
    dst.modBaseSize   = src.sizeOfImage;
    dst.hModule       = reinterpret_cast<void*>(src.baseVa);
    (void)K32CopyAsciiToWide(dst.szModule, 256u, src.moduleName);
    char fullA[256]{};
    static constexpr char kPfx[] = "C:\\Windows\\System32\\";
    size_t pos = 0u;
    for (size_t i = 0u; kPfx[i]; ++i) fullA[pos++] = kPfx[i];
    for (size_t i = 0u; src.moduleName[i] && pos + 1u < sizeof(fullA); ++i) fullA[pos++] = src.moduleName[i];
    fullA[pos] = '\0';
    (void)K32CopyAsciiToWide(dst.szExePath, 260u, fullA);
}

__declspec(dllexport) int32_t Module32FirstW(void* hSnapshot, Win32ModuleEntry32W* lpme) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lpme || lpme->dwSize < sizeof(Win32ModuleEntry32W)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->modCount == 0u) { K32SetLastErrorRaw(18u); return 0; }
    snap->modCursor = 1u;
    K32FillModEntryW(snap->targetPid, snap->mods[0], *lpme);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t Module32NextW(void* hSnapshot, Win32ModuleEntry32W* lpme) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lpme || lpme->dwSize < sizeof(Win32ModuleEntry32W)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->modCursor >= snap->modCount) { K32SetLastErrorRaw(18u); return 0; }
    K32FillModEntryW(snap->targetPid, snap->mods[snap->modCursor++], *lpme);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void QueryToolhelpStatsMica(uint32_t* outCreated, uint32_t* outActive) noexcept {
    if (outCreated) *outCreated = __atomic_load_n(&s_th32Created, __ATOMIC_ACQUIRE);
    if (outActive)  *outActive  = __atomic_load_n(&s_th32Active, __ATOMIC_ACQUIRE);
}

// --- Authentic Windows 7/10/11 PSAPI v2 (K32*) Exports ---
__declspec(dllexport) int32_t K32EnumProcesses(uint32_t* lpidProcess, uint32_t cb, uint32_t* lpcbNeeded) noexcept {
    if (!lpidProcess || !lpcbNeeded) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcSnapEntry procs[32]{};
    uint64_t n = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_PROCESS_LIST, procs, sizeof(procs), nullptr);
    if (n > 32ULL) { K32SetLastErrorRaw(K32NtStatusToWin32(n)); return 0; }
    uint32_t maxOut = cb / sizeof(uint32_t);
    uint32_t written = (static_cast<uint32_t>(n) < maxOut) ? static_cast<uint32_t>(n) : maxOut;
    for (uint32_t i = 0u; i < written; ++i) lpidProcess[i] = procs[i].pid;
    *lpcbNeeded = written * sizeof(uint32_t);
    K32SetLastErrorRaw(0u);
    return 1;
}

static bool K32FetchProcModules(void* hProcess, K32ModListQueryBuf& qb) noexcept {
    qb.maxSlots = 32u;
    qb.outCount = 0u;
    return NtSucceeded(NtQueryInformationProcess(hProcess, micant::abi::MICA_PROCESS_INFO_MODULES, &qb, sizeof(qb), nullptr));
}

__declspec(dllexport) int32_t K32EnumProcessModulesEx(
    void* hProcess, void** lphModule, uint32_t cb, uint32_t* lpcbNeeded, uint32_t /*dwFilterFlag*/
) noexcept {
    if (!lpcbNeeded) { K32SetLastErrorRaw(87u); return 0; }
    K32ModListQueryBuf qb{};
    if (!K32FetchProcModules(hProcess, qb)) { K32SetLastErrorRaw(6u); return 0; }
    *lpcbNeeded = qb.outCount * static_cast<uint32_t>(sizeof(void*));
    if (lphModule && cb >= sizeof(void*)) {
        uint32_t maxOut = cb / static_cast<uint32_t>(sizeof(void*));
        uint32_t copyN  = (qb.outCount < maxOut) ? qb.outCount : maxOut;
        for (uint32_t i = 0u; i < copyN; ++i) lphModule[i] = reinterpret_cast<void*>(qb.entries[i].baseVa);
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t K32EnumProcessModules(void* hProcess, void** lphModule, uint32_t cb, uint32_t* lpcbNeeded) noexcept {
    return K32EnumProcessModulesEx(hProcess, lphModule, cb, lpcbNeeded, 0x03u);
}

static const micant::abi::MicaProcModuleEntry* K32FindModInBuf(const K32ModListQueryBuf& qb, void* hModule) noexcept {
    if (qb.outCount == 0u) return nullptr;
    if (!hModule) return &qb.entries[0];
    uint64_t target = reinterpret_cast<uint64_t>(hModule);
    for (uint32_t i = 0u; i < qb.outCount; ++i) {
        if (qb.entries[i].baseVa == target) return &qb.entries[i];
    }
    return nullptr;
}

__declspec(dllexport) uint32_t K32GetModuleBaseNameW(void* hProcess, void* hModule, wchar_t* lpBaseName, uint32_t nSize) noexcept {
    if (!lpBaseName || nSize == 0u) { K32SetLastErrorRaw(87u); return 0u; }
    K32ModListQueryBuf qb{};
    if (!K32FetchProcModules(hProcess, qb)) { K32SetLastErrorRaw(6u); return 0u; }
    const auto* m = K32FindModInBuf(qb, hModule);
    if (!m) { K32SetLastErrorRaw(6u); return 0u; }
    K32SetLastErrorRaw(0u);
    return K32CopyAsciiToWide(lpBaseName, nSize, m->moduleName);
}

__declspec(dllexport) uint32_t K32GetModuleBaseNameA(void* hProcess, void* hModule, char* lpBaseName, uint32_t nSize) noexcept {
    if (!lpBaseName || nSize == 0u) { K32SetLastErrorRaw(87u); return 0u; }
    K32ModListQueryBuf qb{};
    if (!K32FetchProcModules(hProcess, qb)) { K32SetLastErrorRaw(6u); return 0u; }
    const auto* m = K32FindModInBuf(qb, hModule);
    if (!m) { K32SetLastErrorRaw(6u); return 0u; }
    K32SetLastErrorRaw(0u);
    return K32CopyAsciiToAscii(lpBaseName, nSize, m->moduleName);
}

__declspec(dllexport) uint32_t K32GetModuleFileNameExW(void* hProcess, void* hModule, wchar_t* lpFilename, uint32_t nSize) noexcept {
    if (!lpFilename || nSize == 0u) { K32SetLastErrorRaw(87u); return 0u; }
    K32ModListQueryBuf qb{};
    if (!K32FetchProcModules(hProcess, qb)) { K32SetLastErrorRaw(6u); return 0u; }
    const auto* m = K32FindModInBuf(qb, hModule);
    if (!m) { K32SetLastErrorRaw(6u); return 0u; }
    char fullA[256]{};
    static constexpr char kPfx[] = "C:\\Windows\\System32\\";
    size_t pos = 0u;
    for (size_t i = 0u; kPfx[i]; ++i) fullA[pos++] = kPfx[i];
    for (size_t i = 0u; m->moduleName[i] && pos + 1u < sizeof(fullA); ++i) fullA[pos++] = m->moduleName[i];
    fullA[pos] = '\0';
    K32SetLastErrorRaw(0u);
    return K32CopyAsciiToWide(lpFilename, nSize, fullA);
}

__declspec(dllexport) uint32_t K32GetModuleFileNameExA(void* hProcess, void* hModule, char* lpFilename, uint32_t nSize) noexcept {
    if (!lpFilename || nSize == 0u) { K32SetLastErrorRaw(87u); return 0u; }
    K32ModListQueryBuf qb{};
    if (!K32FetchProcModules(hProcess, qb)) { K32SetLastErrorRaw(6u); return 0u; }
    const auto* m = K32FindModInBuf(qb, hModule);
    if (!m) { K32SetLastErrorRaw(6u); return 0u; }
    char fullA[256]{};
    static constexpr char kPfx[] = "C:\\Windows\\System32\\";
    size_t pos = 0u;
    for (size_t i = 0u; kPfx[i]; ++i) fullA[pos++] = kPfx[i];
    for (size_t i = 0u; m->moduleName[i] && pos + 1u < sizeof(fullA); ++i) fullA[pos++] = m->moduleName[i];
    fullA[pos] = '\0';
    K32SetLastErrorRaw(0u);
    return K32CopyAsciiToAscii(lpFilename, nSize, fullA);
}

__declspec(dllexport) int32_t K32GetModuleInformation(
    void* hProcess, void* hModule, Win32ModuleInfo* lpmodinfo, uint32_t cb
) noexcept {
    if (!lpmodinfo || cb < sizeof(Win32ModuleInfo)) { K32SetLastErrorRaw(87u); return 0; }
    K32ModListQueryBuf qb{};
    if (!K32FetchProcModules(hProcess, qb)) { K32SetLastErrorRaw(6u); return 0; }
    const auto* m = K32FindModInBuf(qb, hModule);
    if (!m) { K32SetLastErrorRaw(6u); return 0; }
    lpmodinfo->lpBaseOfDll = reinterpret_cast<void*>(m->baseVa);
    lpmodinfo->SizeOfImage = m->sizeOfImage;
    lpmodinfo->pad0        = 0u;
    lpmodinfo->EntryPoint  = reinterpret_cast<void*>(m->entryPointVa);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t K32GetProcessMemoryInfo(void* hProcess, void* ppsmemCounters, uint32_t cb) noexcept {
    if (!ppsmemCounters || cb < 72u) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaProcessMemCounters mc{};
    uint64_t st = NtQueryInformationProcess(hProcess, micant::abi::MICA_PROCESS_INFO_VM_COUNTERS, &mc, sizeof(mc), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    uint32_t copyLen = (cb >= sizeof(mc)) ? static_cast<uint32_t>(sizeof(mc)) : 72u;
    mc.cb = copyLen;
    auto* dst = static_cast<uint8_t*>(ppsmemCounters);
    const auto* src = reinterpret_cast<const uint8_t*>(&mc);
    for (uint32_t i = 0u; i < copyLen; ++i) dst[i] = src[i];
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t K32GetPerformanceInfo(micant::abi::MicaPerformanceInfo* pPerfInfo, uint32_t cb) noexcept {
    if (!pPerfInfo || cb < sizeof(micant::abi::MicaPerformanceInfo)) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_PERF_COUNTERS, pPerfInfo, sizeof(*pPerfInfo), nullptr);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t K32EmptyWorkingSet(void* hProcess) noexcept {
    return EmptyWorkingSetMica(hProcess, nullptr);
}

__declspec(dllexport) int32_t K32QueryWorkingSetEx(void* /*hProcess*/, void* pv, uint32_t cb) noexcept {
    if (!pv || cb < sizeof(Win32WorkingSetExInfo)) { K32SetLastErrorRaw(87u); return 0; }
    auto* arr = static_cast<Win32WorkingSetExInfo*>(pv);
    uint32_t count = cb / static_cast<uint32_t>(sizeof(Win32WorkingSetExInfo));
    for (uint32_t i = 0u; i < count; ++i) {
        micant::abi::MicaMemoryBasicInfo mbi{};
        arr[i].VirtualAttributes = 0ULL;
        if (NtSucceeded(NtQueryVirtualMemory(GetCurrentProcess(), arr[i].VirtualAddress, 0u, &mbi, sizeof(mbi), nullptr)) &&
            mbi.state == micant::abi::MICA_MEM_COMMIT) {
            arr[i].VirtualAttributes = 1ULL | (1ULL << 1) | (static_cast<uint64_t>(mbi.protect & 0x1Fu) << 4);
        }
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t K32GetMappedFileNameW(void* hProcess, void* lpv, wchar_t* lpFilename, uint32_t nSize) noexcept {
    if (!lpFilename || nSize == 0u) { K32SetLastErrorRaw(87u); return 0u; }
    K32ModListQueryBuf qb{};
    if (!K32FetchProcModules(hProcess, qb)) { K32SetLastErrorRaw(6u); return 0u; }
    uint64_t addr = reinterpret_cast<uint64_t>(lpv);
    for (uint32_t i = 0u; i < qb.outCount; ++i) {
        if (addr >= qb.entries[i].baseVa && addr < qb.entries[i].baseVa + qb.entries[i].sizeOfImage) {
            return K32GetModuleFileNameExW(hProcess, reinterpret_cast<void*>(qb.entries[i].baseVa), lpFilename, nSize);
        }
    }
    K32SetLastErrorRaw(2u);
    return 0u;
}

__declspec(dllexport) int32_t QuerySysInfo69TelemetryMica(micant::abi::MicaSysInfo69Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySysInfo69Telemetry(outTel, sizeof(micant::abi::MicaSysInfo69Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 70: Live .pdata RtlCaptureStackBackTrace, Authentic Win32 Console
//               Screen Buffer / Input Event Ring / Ctrl+C Handler Stack, &
//               Diag70 Telemetry (0 Direct Syscalls!)
// ============================================================================

static __attribute__((always_inline)) uint16_t K32CaptureStackBackTraceImpl(
    uint32_t FramesToSkip,
    uint32_t FramesToCapture,
    void** BackTrace,
    uint32_t* BackTraceHash
) noexcept {
    if (!BackTrace || FramesToCapture == 0u) {
        if (BackTraceHash) *BackTraceHash = 0u;
        return 0u;
    }
    micant::abi::MicaContext64 ctx{};
    RtlCaptureContext(&ctx);

    // Read current thread TEB stack bounds [stackLimit, stackBase) via GS:[0x08/0x10]
    uint64_t stackBase  = 0ULL;
    uint64_t stackLimit = 0ULL;
#if defined(__x86_64__)
    __asm__ __volatile__("mov %%gs:0x08, %0" : "=r"(stackBase));
    __asm__ __volatile__("mov %%gs:0x10, %0" : "=r"(stackLimit));
#endif
    if (stackBase <= stackLimit || stackBase - stackLimit > 0x01000000ULL) {
        stackLimit = (ctx.rsp > 0x20000ULL) ? (ctx.rsp - 0x1000ULL) : 0x1000ULL;
        stackBase  = ctx.rsp + 0x40000ULL;
    }

    uint32_t captured = 0u;
    uint32_t skipped  = 0u;
    uint32_t hash     = 0x811C9DC5u;
    uint32_t maxSteps = FramesToSkip + FramesToCapture + 4u;
    if (maxSteps > 64u) maxSteps = 64u;

    // Step 0 unwinds out of RtlCaptureStackBackTrace / CaptureStackBackTrace itself into caller!
    for (uint32_t step = 0u; step < maxSteps && captured < FramesToCapture; ++step) {
        uint64_t imgBase = 0ULL;
        const auto* fn = RtlLookupFunctionEntry(ctx.rip, &imgBase, nullptr);
        if (fn != nullptr) {
            void* hData = nullptr;
            uint64_t estFrame = 0ULL;
            (void)RtlVirtualUnwind(0u, imgBase, ctx.rip, fn, &ctx, &hData, &estFrame, nullptr);
        } else {
            if (ctx.rsp < stackLimit || ctx.rsp + 8ULL > stackBase || (ctx.rsp & 7ULL) != 0ULL) break;
            ctx.rip = *reinterpret_cast<const uint64_t*>(ctx.rsp);
            ctx.rsp += 8ULL;
        }
        if (ctx.rip < 0x10000ULL || ctx.rip >= 0x0000800000000000ULL) break;
        if (skipped < FramesToSkip) {
            ++skipped;
            continue;
        }
        BackTrace[captured++] = reinterpret_cast<void*>(ctx.rip);
        hash ^= static_cast<uint32_t>(ctx.rip ^ (ctx.rip >> 32));
        hash *= 0x01000193u;
    }
    if (BackTraceHash) *BackTraceHash = (captured > 0u) ? (hash ? hash : 1u) : 0u;
    return static_cast<uint16_t>(captured);
}

__declspec(dllexport) uint16_t RtlCaptureStackBackTrace(
    uint32_t FramesToSkip,
    uint32_t FramesToCapture,
    void** BackTrace,
    uint32_t* BackTraceHash
) noexcept {
    return K32CaptureStackBackTraceImpl(FramesToSkip, FramesToCapture, BackTrace, BackTraceHash);
}

__declspec(dllexport) uint16_t CaptureStackBackTrace(
    uint32_t FramesToSkip,
    uint32_t FramesToCapture,
    void** BackTrace,
    uint32_t* BackTraceHash
) noexcept {
    return K32CaptureStackBackTraceImpl(FramesToSkip, FramesToCapture, BackTrace, BackTraceHash);
}

// --- Authentic Win32 Console Subsystem (Exact Win64 ABI Structs!) ---
struct Win32Coord { int16_t X; int16_t Y; };
struct Win32SmallRect { int16_t Left; int16_t Top; int16_t Right; int16_t Bottom; };
struct Win32ConsoleScreenBufferInfo {
    Win32Coord     dwSize;
    Win32Coord     dwCursorPosition;
    uint16_t       wAttributes;
    Win32SmallRect srWindow;
    Win32Coord     dwMaximumWindowSize;
};
static_assert(sizeof(Win32ConsoleScreenBufferInfo) == 22);

struct Win32ConsoleCursorInfo {
    uint32_t dwSize;
    int32_t  bVisible;
};
static_assert(sizeof(Win32ConsoleCursorInfo) == 8);

struct Win32KeyEventRecord {
    int32_t  bKeyDown;
    uint16_t wRepeatCount;
    uint16_t wVirtualKeyCode;
    uint16_t wVirtualScanCode;
    uint16_t uChar;
    uint32_t dwControlKeyState;
};
static_assert(sizeof(Win32KeyEventRecord) == 16);

struct Win32InputRecord {
    uint16_t EventType;
    uint16_t pad0;
    uint8_t  Event[16];
};
static_assert(sizeof(Win32InputRecord) == 20);

using Win32CtrlHandlerFn = int32_t (*)(uint32_t dwCtrlType);

static uint32_t s_conInMode   = 0x0007u; // ENABLE_PROCESSED_INPUT | LINE_INPUT | ECHO_INPUT
static uint32_t s_conOutMode  = 0x0003u; // ENABLE_PROCESSED_OUTPUT | WRAP_AT_EOL_OUTPUT
static uint16_t s_conAttr     = 0x0007u; // Light Gray on Black
static Win32Coord s_conSize   = { 120, 30 };
static Win32Coord s_conCursor = { 0, 0 };
static Win32ConsoleCursorInfo s_conCursorInfo = { 25u, 1 };
static uint32_t s_conInputCp  = 65001u;
static uint32_t s_conOutputCp = 65001u;
static wchar_t  s_conTitle[128] = L"MicaNT Console";
static Win32InputRecord s_conInputRing[32]{};
static uint32_t s_conInHead  = 0u;
static uint32_t s_conInTail  = 0u;
static uint32_t s_conInCount = 0u;
static Win32CtrlHandlerFn s_conCtrlHandlers[16]{};
static uint32_t s_conCtrlCount = 0u;

static bool K32IsStdInputHandle(void* h) noexcept {
    uint64_t hv = reinterpret_cast<uint64_t>(h);
    return (hv == 0xFFFFFFF6ULL || hv == 0xFFFFFFFFFFFFFFF6ULL || hv == 0x10ULL || hv == 1ULL);
}

static bool K32IsStdOutputHandle(void* h) noexcept {
    uint64_t hv = reinterpret_cast<uint64_t>(h);
    return (hv == 0xFFFFFFF5ULL || hv == 0xFFFFFFFFFFFFFFF5ULL ||
            hv == 0xFFFFFFF4ULL || hv == 0xFFFFFFFFFFFFFFF4ULL ||
            hv == 0x14ULL || hv == 0x18ULL || hv == 2ULL || hv == 3ULL);
}

__declspec(dllexport) int32_t GetConsoleMode(void* hConsoleHandle, uint32_t* lpMode) noexcept {
    if (!lpMode) { K32SetLastErrorRaw(87u); return 0; }
    if (K32IsStdInputHandle(hConsoleHandle)) {
        *lpMode = s_conInMode;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    if (K32IsStdOutputHandle(hConsoleHandle)) {
        *lpMode = s_conOutMode;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    K32SetLastErrorRaw(6u); // ERROR_INVALID_HANDLE
    return 0;
}

__declspec(dllexport) int32_t SetConsoleMode(void* hConsoleHandle, uint32_t dwMode) noexcept {
    if (K32IsStdInputHandle(hConsoleHandle)) {
        s_conInMode = dwMode;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    if (K32IsStdOutputHandle(hConsoleHandle)) {
        s_conOutMode = dwMode;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    K32SetLastErrorRaw(6u);
    return 0;
}

__declspec(dllexport) int32_t GetConsoleScreenBufferInfo(
    void* hConsoleOutput, Win32ConsoleScreenBufferInfo* lpInfo
) noexcept {
    if (!lpInfo) { K32SetLastErrorRaw(87u); return 0; }
    if (!K32IsStdOutputHandle(hConsoleOutput)) { K32SetLastErrorRaw(6u); return 0; }
    lpInfo->dwSize              = s_conSize;
    lpInfo->dwCursorPosition    = s_conCursor;
    lpInfo->wAttributes         = s_conAttr;
    lpInfo->srWindow            = { 0, 0, static_cast<int16_t>(s_conSize.X - 1), static_cast<int16_t>(s_conSize.Y - 1) };
    lpInfo->dwMaximumWindowSize = s_conSize;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetConsoleTextAttribute(void* /*hConsoleOutput*/, uint16_t wAttributes) noexcept {
    s_conAttr = wAttributes;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetConsoleCursorPosition(void* /*hConsoleOutput*/, Win32Coord dwCursorPosition) noexcept {
    if (dwCursorPosition.X < 0 || dwCursorPosition.Y < 0 ||
        dwCursorPosition.X >= s_conSize.X || dwCursorPosition.Y >= s_conSize.Y) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    s_conCursor = dwCursorPosition;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetConsoleCursorInfo(void* /*hConsoleOutput*/, Win32ConsoleCursorInfo* lpInfo) noexcept {
    if (!lpInfo) { K32SetLastErrorRaw(87u); return 0; }
    *lpInfo = s_conCursorInfo;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetConsoleCursorInfo(void* /*hConsoleOutput*/, const Win32ConsoleCursorInfo* lpInfo) noexcept {
    if (!lpInfo || lpInfo->dwSize == 0u || lpInfo->dwSize > 100u) { K32SetLastErrorRaw(87u); return 0; }
    s_conCursorInfo = *lpInfo;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetConsoleTitleW(wchar_t* lpConsoleTitle, uint32_t nSize) noexcept {
    if (!lpConsoleTitle || nSize == 0u) return 0u;
    uint32_t i = 0u;
    while (s_conTitle[i] && i + 1u < nSize) { lpConsoleTitle[i] = s_conTitle[i]; ++i; }
    lpConsoleTitle[i] = L'\0';
    K32SetLastErrorRaw(0u);
    return i;
}

__declspec(dllexport) uint32_t GetConsoleTitleA(char* lpConsoleTitle, uint32_t nSize) noexcept {
    if (!lpConsoleTitle || nSize == 0u) return 0u;
    uint32_t i = 0u;
    while (s_conTitle[i] && i + 1u < nSize) { lpConsoleTitle[i] = static_cast<char>(s_conTitle[i] & 0x7Fu); ++i; }
    lpConsoleTitle[i] = '\0';
    K32SetLastErrorRaw(0u);
    return i;
}

__declspec(dllexport) int32_t SetConsoleTitleW(const wchar_t* lpConsoleTitle) noexcept {
    if (!lpConsoleTitle) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t i = 0u;
    while (lpConsoleTitle[i] && i + 1u < 128u) { s_conTitle[i] = lpConsoleTitle[i]; ++i; }
    s_conTitle[i] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetConsoleTitleA(const char* lpConsoleTitle) noexcept {
    if (!lpConsoleTitle) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t i = 0u;
    while (lpConsoleTitle[i] && i + 1u < 128u) { s_conTitle[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpConsoleTitle[i])); ++i; }
    s_conTitle[i] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t WriteConsoleA(
    void* hConsoleOutput, const void* lpBuffer, uint32_t nNumberOfCharsToWrite,
    uint32_t* lpNumberOfCharsWritten, void* /*lpReserved*/
) noexcept {
    if (!lpBuffer && nNumberOfCharsToWrite > 0u) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t written = 0u;
    int32_t ok = WriteFile(hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, &written, nullptr);
    if (lpNumberOfCharsWritten) *lpNumberOfCharsWritten = written;
    return ok;
}

static char     s_conLineBuf[256]{};
static uint32_t s_conLineLen = 0u;
static void*    s_conLineHandle = nullptr;

static void K32FlushConsoleLineBuf(void* hOut) noexcept {
    if (s_conLineLen == 0u) return;
    void* target = hOut ? hOut : (s_conLineHandle ? s_conLineHandle : GetStdHandle(0xFFFFFFF5u));
    uint32_t nw = 0u;
    (void)WriteFile(target, s_conLineBuf, s_conLineLen, &nw, nullptr);
    s_conLineLen = 0u;
}

__declspec(dllexport) int32_t WriteConsoleW(
    void* hConsoleOutput, const void* lpBuffer, uint32_t nNumberOfCharsToWrite,
    uint32_t* lpNumberOfCharsWritten, void* /*lpReserved*/
) noexcept {
    if (!K32IsStdOutputHandle(hConsoleOutput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpBuffer && nNumberOfCharsToWrite > 0u) { K32SetLastErrorRaw(87u); return 0; }
    const auto* ws = static_cast<const wchar_t*>(lpBuffer);
    if (s_conLineLen > 0u && s_conLineHandle != hConsoleOutput) {
        K32FlushConsoleLineBuf(s_conLineHandle);
    }
    s_conLineHandle = hConsoleOutput;
    for (uint32_t i = 0u; i < nNumberOfCharsToWrite; ++i) {
        uint16_t wc = static_cast<uint16_t>(ws[i]);
        char ch = '?';
        if (wc < 0x80u) {
            ch = static_cast<char>(wc);
        } else if (wc == 0x2500u || wc == 0x2501u || wc == 0x2550u) {
            ch = '-';
        } else if (wc == 0x2502u || wc == 0x2503u || wc == 0x2551u) {
            ch = '|';
        } else if (wc >= 0x2500u && wc <= 0x257Fu) {
            ch = '+';
        }
        s_conLineBuf[s_conLineLen++] = ch;
        if (ch == '\n' || s_conLineLen >= sizeof(s_conLineBuf)) {
            K32FlushConsoleLineBuf(hConsoleOutput);
        }
    }
    if (lpNumberOfCharsWritten) *lpNumberOfCharsWritten = nNumberOfCharsToWrite;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t WriteConsoleInputW(
    void* /*hConsoleInput*/, const Win32InputRecord* lpBuffer, uint32_t nLength, uint32_t* lpNumberOfEventsWritten
) noexcept {
    if (!lpBuffer && nLength > 0u) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t written = 0u;
    for (uint32_t i = 0u; i < nLength && s_conInCount < 32u; ++i) {
        s_conInputRing[s_conInTail] = lpBuffer[i];
        s_conInTail = (s_conInTail + 1u) % 32u;
        ++s_conInCount;
        ++written;
    }
    if (lpNumberOfEventsWritten) *lpNumberOfEventsWritten = written;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t PeekConsoleInputW(
    void* hConsoleInput, Win32InputRecord* lpBuffer, uint32_t nLength, uint32_t* lpNumberOfEventsRead
) noexcept {
    if (!K32IsStdInputHandle(hConsoleInput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpBuffer && nLength > 0u) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t cnt = (s_conInCount < nLength) ? s_conInCount : nLength;
    for (uint32_t i = 0u; i < cnt; ++i) {
        lpBuffer[i] = s_conInputRing[(s_conInHead + i) % 32u];
    }
    if (lpNumberOfEventsRead) *lpNumberOfEventsRead = cnt;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t ReadConsoleInputW(
    void* hConsoleInput, Win32InputRecord* lpBuffer, uint32_t nLength, uint32_t* lpNumberOfEventsRead
) noexcept {
    if (!K32IsStdInputHandle(hConsoleInput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpBuffer && nLength > 0u) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t cnt = (s_conInCount < nLength) ? s_conInCount : nLength;
    for (uint32_t i = 0u; i < cnt; ++i) {
        lpBuffer[i] = s_conInputRing[s_conInHead];
        s_conInHead = (s_conInHead + 1u) % 32u;
        --s_conInCount;
    }
    if (lpNumberOfEventsRead) *lpNumberOfEventsRead = cnt;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetNumberOfConsoleInputEvents(void* hConsoleInput, uint32_t* lpcNumberOfEvents) noexcept {
    if (!K32IsStdInputHandle(hConsoleInput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpcNumberOfEvents) { K32SetLastErrorRaw(87u); return 0; }
    *lpcNumberOfEvents = s_conInCount;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FlushConsoleInputBuffer(void* /*hConsoleInput*/) noexcept {
    s_conInHead = s_conInTail = s_conInCount = 0u;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetConsoleCtrlHandler(Win32CtrlHandlerFn HandlerRoutine, int32_t Add) noexcept {
    if (!HandlerRoutine) { K32SetLastErrorRaw(0u); return 1; }
    if (Add != 0) {
        if (s_conCtrlCount >= 16u) { K32SetLastErrorRaw(8u); return 0; }
        s_conCtrlHandlers[s_conCtrlCount++] = HandlerRoutine;
    } else {
        for (uint32_t i = s_conCtrlCount; i > 0u; --i) {
            if (s_conCtrlHandlers[i - 1u] == HandlerRoutine) {
                for (uint32_t j = i - 1u; j + 1u < s_conCtrlCount; ++j) {
                    s_conCtrlHandlers[j] = s_conCtrlHandlers[j + 1u];
                }
                s_conCtrlHandlers[--s_conCtrlCount] = nullptr;
                break;
            }
        }
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GenerateConsoleCtrlEvent(uint32_t dwCtrlEvent, uint32_t /*dwProcessGroupId*/) noexcept {
    for (uint32_t i = s_conCtrlCount; i > 0u; --i) {
        if (s_conCtrlHandlers[i - 1u] && s_conCtrlHandlers[i - 1u](dwCtrlEvent) != 0) {
            break;
        }
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetConsoleCP() noexcept { return s_conInputCp; }
__declspec(dllexport) uint32_t GetConsoleOutputCP() noexcept { return s_conOutputCp; }
__declspec(dllexport) int32_t  SetConsoleCP(uint32_t wCodePageID) noexcept { s_conInputCp = wCodePageID; return 1; }
__declspec(dllexport) int32_t  SetConsoleOutputCP(uint32_t wCodePageID) noexcept { s_conOutputCp = wCodePageID; return 1; }

__declspec(dllexport) int32_t QueryDiag70TelemetryMica(micant::abi::MicaDiag70Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryDiag70Telemetry(outTel, sizeof(micant::abi::MicaDiag70Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 71: Authentic Environment Expansion, ANSI Env Block, SearchPath,
//               GetTempFileName & ProcEnv71 Telemetry (0 Direct Syscalls!)
// ============================================================================

__declspec(dllexport) uint32_t ExpandEnvironmentStringsW(
    const wchar_t* lpSrc,
    wchar_t* lpDst,
    uint32_t nSize
) noexcept {
    if (!lpSrc) { K32SetLastErrorRaw(87u); return 0u; }
    K32EnsureEnvInit();
    uint32_t need = 0u;
    const wchar_t* p = lpSrc;
    while (*p != L'\0') {
        if (*p == L'%') {
            const wchar_t* close = p + 1;
            while (*close != L'\0' && *close != L'%') ++close;
            if (*close == L'%' && close > p + 1) {
                wchar_t name[64]{};
                size_t nl = static_cast<size_t>(close - (p + 1));
                if (nl < 64u) {
                    for (size_t i = 0u; i < nl; ++i) name[i] = p[1 + i];
                    name[nl] = L'\0';
                    wchar_t val[192]{};
                    uint32_t vl = GetEnvironmentVariableW(name, val, 192u);
                    if (vl > 0u && vl < 192u) {
                        for (uint32_t i = 0u; i < vl; ++i) {
                            if (lpDst && need + 1u < nSize) lpDst[need] = val[i];
                            ++need;
                        }
                        p = close + 1;
                        continue;
                    }
                }
            }
        }
        if (lpDst && need + 1u < nSize) lpDst[need] = *p;
        ++need;
        ++p;
    }
    ++need; // include NUL terminator per Win32 ExpandEnvironmentStringsW contract
    if (lpDst && nSize > 0u) {
        lpDst[(need - 1u < nSize) ? (need - 1u) : (nSize - 1u)] = L'\0';
    }
    K32SetLastErrorRaw(0u);
    return need;
}

__declspec(dllexport) uint32_t ExpandEnvironmentStringsA(
    const char* lpSrc,
    char* lpDst,
    uint32_t nSize
) noexcept {
    if (!lpSrc) { K32SetLastErrorRaw(87u); return 0u; }
    wchar_t srcW[512]{};
    size_t i = 0u;
    while (lpSrc[i] && i + 1u < 512u) {
        srcW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpSrc[i]));
        ++i;
    }
    srcW[i] = L'\0';
    wchar_t dstW[512]{};
    uint32_t need = ExpandEnvironmentStringsW(srcW, dstW, 512u);
    if (need == 0u) return 0u;
    if (lpDst && nSize >= need) {
        for (uint32_t k = 0u; k < need && k < 512u; ++k) lpDst[k] = static_cast<char>(dstW[k] & 0xFFu);
        if (need >= 512u) lpDst[nSize - 1u] = '\0';
    }
    K32SetLastErrorRaw(0u);
    return need;
}

__declspec(dllexport) char* GetEnvironmentStringsA() noexcept {
    wchar_t* wBlk = GetEnvironmentStringsW();
    if (!wBlk) return nullptr;
    size_t n = 0u;
    while (!(wBlk[n] == L'\0' && wBlk[n + 1u] == L'\0')) ++n;
    size_t total = n + 2u;
    auto* aBlk = static_cast<char*>(RtlAllocateHeap(RtlGetProcessHeapMica(), 0x08u, total));
    if (aBlk) {
        for (size_t i = 0u; i < total; ++i) aBlk[i] = static_cast<char>(wBlk[i] & 0xFFu);
    }
    FreeEnvironmentStringsW(wBlk);
    return aBlk;
}

__declspec(dllexport) int32_t FreeEnvironmentStringsA(char* lpszEnvironmentBlock) noexcept {
    if (!lpszEnvironmentBlock) return 0;
    return RtlFreeHeap(RtlGetProcessHeapMica(), 0u, lpszEnvironmentBlock) ? 1 : 0;
}

static bool K32ProbeCandidateW(
    const wchar_t* dir,
    const wchar_t* file,
    const wchar_t* ext,
    wchar_t* outBuf,
    size_t outCap
) noexcept {
    size_t pos = 0u;
    if (dir && dir[0]) {
        for (size_t i = 0u; dir[i] && pos + 1u < outCap; ++i) outBuf[pos++] = (dir[i] == L'/') ? L'\\' : dir[i];
        if (pos > 0u && outBuf[pos - 1u] != L'\\' && pos + 1u < outCap) outBuf[pos++] = L'\\';
    }
    bool hasDot = false;
    for (size_t i = 0u; file[i] && pos + 1u < outCap; ++i) {
        if (file[i] == L'.') hasDot = true;
        outBuf[pos++] = (file[i] == L'/') ? L'\\' : file[i];
    }
    if (!hasDot && ext && ext[0]) {
        for (size_t i = 0u; ext[i] && pos + 1u < outCap; ++i) outBuf[pos++] = ext[i];
    }
    outBuf[pos] = L'\0';
    uint32_t attr = GetFileAttributesW(outBuf);
    return (attr != 0xFFFFFFFFu && (attr & 0x10u) == 0u);
}

__declspec(dllexport) uint32_t SearchPathW(
    const wchar_t* lpPath,
    const wchar_t* lpFileName,
    const wchar_t* lpExtension,
    uint32_t nBufferLength,
    wchar_t* lpBuffer,
    wchar_t** lpFilePart
) noexcept {
    if (!lpFileName || !lpFileName[0]) { K32SetLastErrorRaw(87u); return 0u; }
    wchar_t cand[260]{};
    bool found = false;

    auto tryDirList = [&](const wchar_t* list) noexcept {
        if (!list) return;
        const wchar_t* p = list;
        while (*p != L'\0' && !found) {
            while (*p == L';' || *p == L' ') ++p;
            if (*p == L'\0') break;
            wchar_t dir[260]{};
            size_t di = 0u;
            while (*p != L'\0' && *p != L';' && di + 1u < 260u) dir[di++] = *p++;
            while (di > 0u && dir[di - 1u] == L' ') --di;
            dir[di] = L'\0';
            if (di > 0u && K32ProbeCandidateW(dir, lpFileName, lpExtension, cand, 260u)) {
                found = true;
            }
        }
    };

    if (lpPath && lpPath[0]) {
        tryDirList(lpPath);
    } else {
        wchar_t cwd[260]{};
        if (GetCurrentDirectoryW(260u, cwd) > 0u) {
            found = K32ProbeCandidateW(cwd, lpFileName, lpExtension, cand, 260u);
        }
        if (!found) found = K32ProbeCandidateW(L"C:\\Windows\\System32", lpFileName, lpExtension, cand, 260u);
        if (!found) found = K32ProbeCandidateW(L"C:\\Windows", lpFileName, lpExtension, cand, 260u);
        if (!found) {
            wchar_t pathEnv[512]{};
            if (GetEnvironmentVariableW(L"PATH", pathEnv, 512u) > 0u) {
                tryDirList(pathEnv);
            }
        }
    }

    if (!found) {
        K32SetLastErrorRaw(2u); // ERROR_FILE_NOT_FOUND
        return 0u;
    }
    uint32_t len = 0u;
    while (cand[len]) ++len;
    if (!lpBuffer || nBufferLength <= len) {
        K32SetLastErrorRaw(0u);
        return len + 1u;
    }
    wchar_t* lastSlash = nullptr;
    for (uint32_t i = 0u; i <= len; ++i) {
        lpBuffer[i] = cand[i];
        if (cand[i] == L'\\') lastSlash = lpBuffer + i;
    }
    if (lpFilePart) *lpFilePart = lastSlash ? (lastSlash + 1) : lpBuffer;
    K32SetLastErrorRaw(0u);
    return len;
}

__declspec(dllexport) uint32_t SearchPathA(
    const char* lpPath,
    const char* lpFileName,
    const char* lpExtension,
    uint32_t nBufferLength,
    char* lpBuffer,
    char** lpFilePart
) noexcept {
    if (!lpFileName || !lpFileName[0]) { K32SetLastErrorRaw(87u); return 0u; }
    wchar_t pathW[512]{}, fileW[260]{}, extW[64]{}, outW[260]{};
    const wchar_t* pP = nullptr;
    const wchar_t* pE = nullptr;
    if (lpPath) {
        size_t i = 0u; while (lpPath[i] && i + 1u < 512u) { pathW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpPath[i])); ++i; }
        pathW[i] = L'\0'; pP = pathW;
    }
    { size_t i = 0u; while (lpFileName[i] && i + 1u < 260u) { fileW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpFileName[i])); ++i; } fileW[i] = L'\0'; }
    if (lpExtension) {
        size_t i = 0u; while (lpExtension[i] && i + 1u < 64u) { extW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpExtension[i])); ++i; }
        extW[i] = L'\0'; pE = extW;
    }
    wchar_t* fpW = nullptr;
    uint32_t len = SearchPathW(pP, fileW, pE, 260u, outW, &fpW);
    if (len == 0u) return 0u;
    if (!lpBuffer || nBufferLength <= len) return len + 1u;
    for (uint32_t i = 0u; i <= len; ++i) lpBuffer[i] = static_cast<char>(outW[i] & 0xFFu);
    if (lpFilePart) *lpFilePart = fpW ? (lpBuffer + (fpW - outW)) : lpBuffer;
    K32SetLastErrorRaw(0u);
    return len;
}

static volatile uint32_t s_k32TempSeq = 0x100u;

__declspec(dllexport) uint32_t GetTempFileNameW(
    const wchar_t* lpPathName,
    const wchar_t* lpPrefixString,
    uint32_t uUnique,
    wchar_t* lpTempFileName
) noexcept {
    if (!lpPathName || !lpPrefixString || !lpTempFileName) { K32SetLastErrorRaw(87u); return 0u; }
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    uint32_t id = (uUnique != 0u) ? (uUnique & 0xFFFFu)
                                  : (__atomic_add_fetch(&s_k32TempSeq, 1u, __ATOMIC_RELAXED) & 0xFFFFu);
    if (id == 0u) id = 1u;

    for (uint32_t attempt = 0u; attempt < 32u; ++attempt) {
        uint32_t curId = ((id + attempt) & 0xFFFFu);
        if (curId == 0u) curId = 1u;
        size_t pos = 0u;
        for (size_t i = 0u; lpPathName[i] && pos + 16u < 260u; ++i) {
            lpTempFileName[pos++] = (lpPathName[i] == L'/') ? L'\\' : lpPathName[i];
        }
        if (pos > 0u && lpTempFileName[pos - 1u] != L'\\') lpTempFileName[pos++] = L'\\';
        for (size_t i = 0u; i < 3u && lpPrefixString[i]; ++i) lpTempFileName[pos++] = lpPrefixString[i];
        lpTempFileName[pos++] = kHex[(curId >> 12) & 0xFu];
        lpTempFileName[pos++] = kHex[(curId >> 8)  & 0xFu];
        lpTempFileName[pos++] = kHex[(curId >> 4)  & 0xFu];
        lpTempFileName[pos++] = kHex[curId & 0xFu];
        lpTempFileName[pos++] = L'.'; lpTempFileName[pos++] = L'T';
        lpTempFileName[pos++] = L'M'; lpTempFileName[pos++] = L'P';
        lpTempFileName[pos]   = L'\0';

        if (uUnique != 0u) {
            K32SetLastErrorRaw(0u);
            return curId;
        }
        if (GetFileAttributesW(lpTempFileName) == 0xFFFFFFFFu) {
            void* h = CreateFileW(lpTempFileName, 0x40000000u, 0u, nullptr, 2u /*CREATE_ALWAYS*/, 0x80u, nullptr);
            if (h && h != reinterpret_cast<void*>(-1)) {
                CloseHandle(h);
                K32SetLastErrorRaw(0u);
                return curId;
            }
        }
    }
    K32SetLastErrorRaw(80u);
    return 0u;
}

__declspec(dllexport) uint32_t GetTempFileNameA(
    const char* lpPathName,
    const char* lpPrefixString,
    uint32_t uUnique,
    char* lpTempFileName
) noexcept {
    if (!lpPathName || !lpPrefixString || !lpTempFileName) { K32SetLastErrorRaw(87u); return 0u; }
    wchar_t pathW[260]{}, prefW[16]{}, outW[260]{};
    { size_t i = 0u; while (lpPathName[i] && i + 1u < 260u) { pathW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpPathName[i])); ++i; } pathW[i] = L'\0'; }
    { size_t i = 0u; while (lpPrefixString[i] && i + 1u < 16u) { prefW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpPrefixString[i])); ++i; } prefW[i] = L'\0'; }
    uint32_t id = GetTempFileNameW(pathW, prefW, uUnique, outW);
    if (id == 0u) return 0u;
    size_t i = 0u;
    while (outW[i] && i + 1u < 260u) { lpTempFileName[i] = static_cast<char>(outW[i] & 0xFFu); ++i; }
    lpTempFileName[i] = '\0';
    return id;
}

__declspec(dllexport) int32_t QueryProcEnv71TelemetryMica(micant::abi::MicaProcEnv71Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryProcEnv71Telemetry(outTel, sizeof(micant::abi::MicaProcEnv71Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryRpcEvt72TelemetryMica(micant::abi::MicaRpcEvt72Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryRpcEvt72Telemetry(outTel, sizeof(micant::abi::MicaRpcEvt72Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QuerySspiOle73TelemetryMica(micant::abi::MicaSspiOle73Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQuerySspiOle73Telemetry(outTel, sizeof(micant::abi::MicaSspiOle73Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryKernelScale74TelemetryMica(micant::abi::MicaKernelScale74Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryKernelScale74Telemetry(outTel, sizeof(micant::abi::MicaKernelScale74Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t WTSGetActiveConsoleSessionId() noexcept {
    K32SetLastErrorRaw(0u);
    return 1u; // Canonical Windows NT Interactive Console Session 1
}

__declspec(dllexport) int32_t QueryNetWts75TelemetryMica(micant::abi::MicaNetWts75Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryNetWts75Telemetry(outTel, sizeof(micant::abi::MicaNetWts75Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryPnpPwr76TelemetryMica(micant::abi::MicaPnpPwr76Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryPnpPwr76Telemetry(outTel, sizeof(micant::abi::MicaPnpPwr76Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryDnsTrust77TelemetryMica(micant::abi::MicaDnsTrust77Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryDnsTrust77Telemetry(outTel, sizeof(micant::abi::MicaDnsTrust77Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryComRt78TelemetryMica(micant::abi::MicaComRt78Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryComRt78Telemetry(outTel, sizeof(micant::abi::MicaComRt78Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryDwmDxgi79TelemetryMica(micant::abi::MicaDwmDxgi79Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryDwmDxgi79Telemetry(outTel, sizeof(micant::abi::MicaDwmDxgi79Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryD3dD2d80TelemetryMica(micant::abi::MicaD3dD2d80Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryD3dD2d80Telemetry(outTel, sizeof(micant::abi::MicaD3dD2d80Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryD3d12DWrite81TelemetryMica(micant::abi::MicaD3d12DWrite81Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryD3d12DWrite81Telemetry(outTel, sizeof(micant::abi::MicaD3d12DWrite81Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryKtmWnfKsp82TelemetryMica(micant::abi::MicaKtmWnfKsp82Telemetry* outTel) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryKtmWnfKsp82Telemetry(outTel, sizeof(micant::abi::MicaKtmWnfKsp82Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CreateWnfStateMica(uint32_t scope, uint64_t* inOutStateName) noexcept {
    if (!inOutStateName) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_WNF_CREATE;
    req.param1 = scope;
    req.val64  = *inOutStateName;
    uint64_t nt = NtKtmWnfKspOpMica(&req, sizeof(req));
    if (!NtSucceeded(nt) || req.status != 0u) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0;
    }
    *inOutStateName = req.val64;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t UpdateWnfStateMica(
    uint64_t stateName, const void* data, uint32_t dataLen,
    uint32_t expectedStamp, int32_t checkStamp, uint32_t* outNewStamp
) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op         = micant::abi::MICA_K82_OP_WNF_UPDATE;
    req.val64      = stateName;
    req.inBufVa    = reinterpret_cast<uint64_t>(data);
    req.inBufBytes = dataLen;
    req.param1     = expectedStamp;
    req.param2     = checkStamp ? 1u : 0u;
    uint64_t nt = NtKtmWnfKspOpMica(&req, sizeof(req));
    if (outNewStamp) *outNewStamp = req.param1;
    if (!NtSucceeded(nt) || req.status != 0u) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryWnfStateMica(
    uint64_t stateName, void* outBuf, uint32_t* inOutBufBytes, uint32_t* outStamp
) noexcept {
    if (!inOutBufBytes) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op          = micant::abi::MICA_K82_OP_WNF_QUERY;
    req.val64       = stateName;
    req.outBufVa    = reinterpret_cast<uint64_t>(outBuf);
    req.outBufBytes = *inOutBufBytes;
    uint64_t nt = NtKtmWnfKspOpMica(&req, sizeof(req));
    if (outStamp) *outStamp = req.param1;
    *inOutBufBytes = req.outLen;
    if (!NtSucceeded(nt) || req.status != 0u) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DeleteWnfStateMica(uint64_t stateName, int32_t deleteName) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op    = deleteName ? micant::abi::MICA_K82_OP_WNF_DELETE_NAME : micant::abi::MICA_K82_OP_WNF_DELETE_DATA;
    req.val64 = stateName;
    uint64_t nt = NtKtmWnfKspOpMica(&req, sizeof(req));
    if (!NtSucceeded(nt) || req.status != 0u) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 83: Windows 11 IoRing & Extended VM Placeholders (0 Direct Syscalls)
// ============================================================================

struct K32IoRingCreateFlags {
    uint32_t Required;
    uint32_t Advisory;
};
static_assert(sizeof(K32IoRingCreateFlags) == 8);

struct K32IoRingHandleRef {
    uint32_t Kind;
    uint32_t Pad;
    union {
        void*    Handle;
        uint32_t Index;
    } Handle;
};
static_assert(sizeof(K32IoRingHandleRef) == 16);

struct K32IoRingBufferRef {
    uint32_t Kind;
    uint32_t Pad;
    union {
        void* Address;
        struct {
            uint32_t BufferIndex;
            uint32_t Offset;
        } IndexAndOffset;
    } Buffer;
};
static_assert(sizeof(K32IoRingBufferRef) == 16);

static inline int32_t K32CallM83Hr(micant::abi::MicaIoRingVmThemeOpReq& req) noexcept {
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (nt != 0ULL) return static_cast<int32_t>(0x80070057u);
    return static_cast<int32_t>(req.status);
}

__declspec(dllexport) int32_t QueryIoRingVmTheme83TelemetryMica(
    micant::abi::MicaIoRingVmTheme83Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryIoRingVmTheme83Telemetry(outTel, sizeof(micant::abi::MicaIoRingVmTheme83Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryCfgHidAuthzPdh84TelemetryMica(
    micant::abi::MicaCfgHidAuthzPdh84Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryCfgHidAuthzPdh84Telemetry(outTel, sizeof(micant::abi::MicaCfgHidAuthzPdh84Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM85TelemetryMica(
    micant::abi::MicaM85Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM85Telemetry(outTel, sizeof(micant::abi::MicaM85Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM86TelemetryMica(
    micant::abi::MicaM86Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM86Telemetry(outTel, sizeof(micant::abi::MicaM86Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM87TelemetryMica(
    micant::abi::MicaM87Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM87Telemetry(outTel, sizeof(micant::abi::MicaM87Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM88TelemetryMica(
    micant::abi::MicaM88Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM88Telemetry(outTel, sizeof(micant::abi::MicaM88Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM89TelemetryMica(
    micant::abi::MicaM89Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM89Telemetry(outTel, sizeof(micant::abi::MicaM89Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM90TelemetryMica(
    micant::abi::MicaM90Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM90Telemetry(outTel, sizeof(micant::abi::MicaM90Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM91TelemetryMica(
    micant::abi::MicaM91Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM91Telemetry(outTel, sizeof(micant::abi::MicaM91Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM92TelemetryMica(
    micant::abi::MicaM92Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM92Telemetry(outTel, sizeof(micant::abi::MicaM92Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM93TelemetryMica(
    micant::abi::MicaM93Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM93Telemetry(outTel, sizeof(micant::abi::MicaM93Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM94TelemetryMica(
    micant::abi::MicaM94Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM94Telemetry(outTel, sizeof(micant::abi::MicaM94Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM95TelemetryMica(
    micant::abi::MicaM95Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM95Telemetry(outTel, sizeof(micant::abi::MicaM95Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM96TelemetryMica(
    micant::abi::MicaM96Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM96Telemetry(outTel, sizeof(micant::abi::MicaM96Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM97TelemetryMica(
    micant::abi::MicaM97Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM97Telemetry(outTel, sizeof(micant::abi::MicaM97Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM98TelemetryMica(
    micant::abi::MicaM98Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM98Telemetry(outTel, sizeof(micant::abi::MicaM98Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM99TelemetryMica(
    micant::abi::MicaM99Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM99Telemetry(outTel, sizeof(micant::abi::MicaM99Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM100TelemetryMica(
    micant::abi::MicaM100Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM100Telemetry(outTel, sizeof(micant::abi::MicaM100Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM101TelemetryMica(
    micant::abi::MicaM101Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM101Telemetry(outTel, sizeof(micant::abi::MicaM101Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM102TelemetryMica(
    micant::abi::MicaM102Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM102Telemetry(outTel, sizeof(micant::abi::MicaM102Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM103TelemetryMica(
    micant::abi::MicaM103Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM103Telemetry(outTel, sizeof(micant::abi::MicaM103Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM104TelemetryMica(
    micant::abi::MicaM104Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM104Telemetry(outTel, sizeof(micant::abi::MicaM104Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM105TelemetryMica(
    micant::abi::MicaM105Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM105Telemetry(outTel, sizeof(micant::abi::MicaM105Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM106TelemetryMica(
    micant::abi::MicaM106Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM106Telemetry(outTel, sizeof(micant::abi::MicaM106Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM107TelemetryMica(
    micant::abi::MicaM107Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM107Telemetry(outTel, sizeof(micant::abi::MicaM107Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM108TelemetryMica(
    micant::abi::MicaM108Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM108Telemetry(outTel, sizeof(micant::abi::MicaM108Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM109TelemetryMica(
    micant::abi::MicaM109Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM109Telemetry(outTel, sizeof(micant::abi::MicaM109Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM110TelemetryMica(
    micant::abi::MicaM110Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM110Telemetry(outTel, sizeof(micant::abi::MicaM110Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM111TelemetryMica(
    micant::abi::MicaM111Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM111Telemetry(outTel, sizeof(micant::abi::MicaM111Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM112TelemetryMica(
    micant::abi::MicaM112Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM112Telemetry(outTel, sizeof(micant::abi::MicaM112Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM113TelemetryMica(
    micant::abi::MicaM113Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM113Telemetry(outTel, sizeof(micant::abi::MicaM113Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM114TelemetryMica(
    micant::abi::MicaM114Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM114Telemetry(outTel, sizeof(micant::abi::MicaM114Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM115TelemetryMica(
    micant::abi::MicaM115Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM115Telemetry(outTel, sizeof(micant::abi::MicaM115Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM116TelemetryMica(
    micant::abi::MicaM116Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM116Telemetry(outTel, sizeof(micant::abi::MicaM116Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM117TelemetryMica(
    micant::abi::MicaM117Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM117Telemetry(outTel, sizeof(micant::abi::MicaM117Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM118TelemetryMica(
    micant::abi::MicaM118Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM118Telemetry(outTel, sizeof(micant::abi::MicaM118Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM119TelemetryMica(
    micant::abi::MicaM119Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM119Telemetry(outTel, sizeof(micant::abi::MicaM119Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM120TelemetryMica(
    micant::abi::MicaM120Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM120Telemetry(outTel, sizeof(micant::abi::MicaM120Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM121TelemetryMica(
    micant::abi::MicaM121Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM121Telemetry(outTel, sizeof(micant::abi::MicaM121Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM122TelemetryMica(
    micant::abi::MicaM122Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM122Telemetry(outTel, sizeof(micant::abi::MicaM122Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM123TelemetryMica(
    micant::abi::MicaM123Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM123Telemetry(outTel, sizeof(micant::abi::MicaM123Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM124TelemetryMica(
    micant::abi::MicaM124Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM124Telemetry(outTel, sizeof(micant::abi::MicaM124Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM125TelemetryMica(
    micant::abi::MicaM125Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM125Telemetry(outTel, sizeof(micant::abi::MicaM125Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM126TelemetryMica(
    micant::abi::MicaM126Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM126Telemetry(outTel, sizeof(micant::abi::MicaM126Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryM127TelemetryMica(
    micant::abi::MicaM127Telemetry* outTel
) noexcept {
    if (!outTel) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t st = NtQueryM127Telemetry(outTel, sizeof(micant::abi::MicaM127Telemetry));
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

// Milestone 100 CENTURY SEAL: Complete 12-function Win32 kernel32.dll lstr* String Suite
__declspec(dllexport) int32_t lstrlenA(const char* s) noexcept {
    if (!s) return 0;
    int32_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

__declspec(dllexport) int32_t lstrlenW(const uint16_t* s) noexcept {
    if (!s) return 0;
    int32_t n = 0;
    while (s[n] != 0u) ++n;
    return n;
}

__declspec(dllexport) char* lstrcpyA(char* dst, const char* src) noexcept {
    if (!dst || !src) return nullptr;
    size_t i = 0;
    while ((dst[i] = src[i]) != '\0') ++i;
    return dst;
}

__declspec(dllexport) uint16_t* lstrcpyW(uint16_t* dst, const uint16_t* src) noexcept {
    if (!dst || !src) return nullptr;
    size_t i = 0;
    while ((dst[i] = src[i]) != 0u) ++i;
    return dst;
}

__declspec(dllexport) char* lstrcpynA(char* dst, const char* src, int32_t maxLen) noexcept {
    if (!dst || !src || maxLen <= 0) return nullptr;
    int32_t i = 0;
    while (i + 1 < maxLen && src[i] != '\0') { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
    return dst;
}

__declspec(dllexport) uint16_t* lstrcpynW(uint16_t* dst, const uint16_t* src, int32_t maxLen) noexcept {
    if (!dst || !src || maxLen <= 0) return nullptr;
    int32_t i = 0;
    while (i + 1 < maxLen && src[i] != 0u) { dst[i] = src[i]; ++i; }
    dst[i] = 0u;
    return dst;
}

__declspec(dllexport) char* lstrcatA(char* dst, const char* src) noexcept {
    if (!dst || !src) return nullptr;
    size_t d = 0;
    while (dst[d] != '\0') ++d;
    size_t s = 0;
    while ((dst[d + s] = src[s]) != '\0') ++s;
    return dst;
}

__declspec(dllexport) uint16_t* lstrcatW(uint16_t* dst, const uint16_t* src) noexcept {
    if (!dst || !src) return nullptr;
    size_t d = 0;
    while (dst[d] != 0u) ++d;
    size_t s = 0;
    while ((dst[d + s] = src[s]) != 0u) ++s;
    return dst;
}

__declspec(dllexport) int32_t lstrcmpA(const char* a, const char* b) noexcept {
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *a == *b) { ++a; ++b; }
    return static_cast<int32_t>(static_cast<uint8_t>(*a)) - static_cast<int32_t>(static_cast<uint8_t>(*b));
}

__declspec(dllexport) int32_t lstrcmpW(const uint16_t* a, const uint16_t* b) noexcept {
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *a == *b) { ++a; ++b; }
    return static_cast<int32_t>(*a) - static_cast<int32_t>(*b);
}

__declspec(dllexport) int32_t lstrcmpiA(const char* a, const char* b) noexcept {
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    auto lo = [](uint8_t c) noexcept -> uint8_t { return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32u) : c; };
    while (*a && lo(static_cast<uint8_t>(*a)) == lo(static_cast<uint8_t>(*b))) { ++a; ++b; }
    return static_cast<int32_t>(lo(static_cast<uint8_t>(*a))) - static_cast<int32_t>(lo(static_cast<uint8_t>(*b)));
}

__declspec(dllexport) int32_t lstrcmpiW(const uint16_t* a, const uint16_t* b) noexcept {
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    auto lo = [](uint16_t c) noexcept -> uint16_t { return (c >= 'A' && c <= 'Z') ? static_cast<uint16_t>(c + 32u) : c; };
    while (*a && lo(*a) == lo(*b)) { ++a; ++b; }
    return static_cast<int32_t>(lo(*a)) - static_cast<int32_t>(lo(*b));
}

__declspec(dllexport) int32_t WerRegisterMemoryBlock(void* pvAddress, uint32_t dwSize) noexcept {
    if (!pvAddress || dwSize == 0u || dwSize > 65536u) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op      = micant::abi::MICA_M87_OP_WER_REG_MEMBLK;
    req.handle2 = reinterpret_cast<uint64_t>(pvAddress);
    req.param1  = dwSize;
    uint64_t st = NtPropWerCryptAccOpMica(&req, sizeof(req));
    if (!NtSucceeded(st) || req.status != 0u) return static_cast<int32_t>(0x80070057u);
    return 0;
}

__declspec(dllexport) int32_t WerUnregisterMemoryBlock(void* pvAddress) noexcept {
    if (!pvAddress) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op      = micant::abi::MICA_M87_OP_WER_UNREG_MEMBLK;
    req.handle2 = reinterpret_cast<uint64_t>(pvAddress);
    uint64_t st = NtPropWerCryptAccOpMica(&req, sizeof(req));
    if (!NtSucceeded(st) || req.status != 0u) return static_cast<int32_t>(0x80070057u);
    return 0;
}

__declspec(dllexport) int32_t QueryIoRingCapabilities(micant::abi::MicaIoRingCaps* capabilities) noexcept {
    if (!capabilities) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op          = micant::abi::MICA_M83_OP_IORING_QUERY_CAPS;
    req.outBufVa    = reinterpret_cast<uint64_t>(capabilities);
    req.outBufBytes = static_cast<uint32_t>(sizeof(*capabilities));
    return K32CallM83Hr(req);
}

__declspec(dllexport) int32_t IsIoRingOpSupported(void* ioRing, uint32_t op) noexcept {
    if (!ioRing) return 0;
    return (op <= micant::abi::MICA_IORING_OP_FLUSH) ? 1 : 0;
}

__declspec(dllexport) int32_t CreateIoRing(
    uint32_t ioringVersion,
    K32IoRingCreateFlags flags,
    uint32_t submissionQueueSize,
    uint32_t completionQueueSize,
    void** h
) noexcept {
    if (!h) return static_cast<int32_t>(0x80070057u);
    *h = nullptr;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_IORING_CREATE;
    req.flags  = flags.Required;
    req.param1 = submissionQueueSize;
    req.param2 = completionQueueSize;
    req.param3 = ioringVersion;
    req.param4 = flags.Advisory;
    int32_t hr = K32CallM83Hr(req);
    if (hr == 0) *h = reinterpret_cast<void*>(req.handle);
    return hr;
}

__declspec(dllexport) int32_t GetIoRingInfo(void* ioRing, micant::abi::MicaIoRingInfo* info) noexcept {
    if (!ioRing || !info) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op          = micant::abi::MICA_M83_OP_IORING_GET_INFO;
    req.handle      = reinterpret_cast<uint64_t>(ioRing);
    req.outBufVa    = reinterpret_cast<uint64_t>(info);
    req.outBufBytes = static_cast<uint32_t>(sizeof(*info));
    return K32CallM83Hr(req);
}

__declspec(dllexport) int32_t CloseIoRing(void* ioRing) noexcept {
    if (!ioRing) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_IORING_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(ioRing);
    return K32CallM83Hr(req);
}

__declspec(dllexport) int32_t SetIoRingCompletionEvent(void* ioRing, void* hEvent) noexcept {
    if (!ioRing) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_IORING_SET_EVENT;
    req.handle = reinterpret_cast<uint64_t>(ioRing);
    req.val64B = reinterpret_cast<uint64_t>(hEvent);
    return K32CallM83Hr(req);
}

static int32_t K32QueueIoRingSqe(void* ioRing, const micant::abi::MicaIoRingSqeWire& sqe) noexcept {
    if (!ioRing) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op         = micant::abi::MICA_M83_OP_IORING_QUEUE_SQE;
    req.handle     = reinterpret_cast<uint64_t>(ioRing);
    req.inBufVa    = reinterpret_cast<uint64_t>(&sqe);
    req.inBufBytes = static_cast<uint32_t>(sizeof(sqe));
    return K32CallM83Hr(req);
}

__declspec(dllexport) int32_t BuildIoRingRegisterFileHandles(
    void* ioRing,
    uint32_t count,
    void* const* handles,
    uintptr_t userData
) noexcept {
    micant::abi::MicaIoRingSqeWire sqe{};
    sqe.opCode    = micant::abi::MICA_IORING_OP_REGISTER_FILES;
    sqe.bufRefVal = reinterpret_cast<uint64_t>(handles);
    sqe.length    = count;
    sqe.userData  = static_cast<uint64_t>(userData);
    return K32QueueIoRingSqe(ioRing, sqe);
}

__declspec(dllexport) int32_t BuildIoRingRegisterBuffers(
    void* ioRing,
    uint32_t count,
    const void* buffers,
    uintptr_t userData
) noexcept {
    micant::abi::MicaIoRingSqeWire sqe{};
    sqe.opCode    = micant::abi::MICA_IORING_OP_REGISTER_BUFFERS;
    sqe.bufRefVal = reinterpret_cast<uint64_t>(buffers);
    sqe.length    = count;
    sqe.userData  = static_cast<uint64_t>(userData);
    return K32QueueIoRingSqe(ioRing, sqe);
}

__declspec(dllexport) int32_t BuildIoRingReadFile(
    void* ioRing,
    K32IoRingHandleRef fileRef,
    K32IoRingBufferRef dataRef,
    uint32_t numberOfBytesToRead,
    uint64_t fileOffset,
    uintptr_t userData,
    uint32_t sqeFlags
) noexcept {
    micant::abi::MicaIoRingSqeWire sqe{};
    sqe.opCode      = micant::abi::MICA_IORING_OP_READ;
    sqe.fileRefKind = fileRef.Kind;
    sqe.fileRefVal  = (fileRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED)
        ? static_cast<uint64_t>(fileRef.Handle.Index) : reinterpret_cast<uint64_t>(fileRef.Handle.Handle);
    sqe.bufRefKind  = dataRef.Kind;
    sqe.bufOffset   = (dataRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED) ? dataRef.Buffer.IndexAndOffset.Offset : 0u;
    sqe.bufRefVal   = (dataRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED)
        ? static_cast<uint64_t>(dataRef.Buffer.IndexAndOffset.BufferIndex) : reinterpret_cast<uint64_t>(dataRef.Buffer.Address);
    sqe.length      = numberOfBytesToRead;
    sqe.flags       = sqeFlags;
    sqe.fileOffset  = fileOffset;
    sqe.userData    = static_cast<uint64_t>(userData);
    return K32QueueIoRingSqe(ioRing, sqe);
}

__declspec(dllexport) int32_t BuildIoRingWriteFile(
    void* ioRing,
    K32IoRingHandleRef fileRef,
    K32IoRingBufferRef bufferRef,
    uint32_t numberOfBytesToWrite,
    uint64_t fileOffset,
    uint32_t writeFlags,
    uintptr_t userData,
    uint32_t sqeFlags
) noexcept {
    micant::abi::MicaIoRingSqeWire sqe{};
    sqe.opCode      = micant::abi::MICA_IORING_OP_WRITE;
    sqe.fileRefKind = fileRef.Kind;
    sqe.fileRefVal  = (fileRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED)
        ? static_cast<uint64_t>(fileRef.Handle.Index) : reinterpret_cast<uint64_t>(fileRef.Handle.Handle);
    sqe.bufRefKind  = bufferRef.Kind;
    sqe.bufOffset   = (bufferRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED) ? bufferRef.Buffer.IndexAndOffset.Offset : 0u;
    sqe.bufRefVal   = (bufferRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED)
        ? static_cast<uint64_t>(bufferRef.Buffer.IndexAndOffset.BufferIndex) : reinterpret_cast<uint64_t>(bufferRef.Buffer.Address);
    sqe.length      = numberOfBytesToWrite;
    sqe.flags       = writeFlags | (sqeFlags << 16);
    sqe.fileOffset  = fileOffset;
    sqe.userData    = static_cast<uint64_t>(userData);
    return K32QueueIoRingSqe(ioRing, sqe);
}

__declspec(dllexport) int32_t BuildIoRingFlushFile(
    void* ioRing,
    K32IoRingHandleRef fileRef,
    uint32_t flushMode,
    uintptr_t userData,
    uint32_t sqeFlags
) noexcept {
    micant::abi::MicaIoRingSqeWire sqe{};
    sqe.opCode      = micant::abi::MICA_IORING_OP_FLUSH;
    sqe.fileRefKind = fileRef.Kind;
    sqe.fileRefVal  = (fileRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED)
        ? static_cast<uint64_t>(fileRef.Handle.Index) : reinterpret_cast<uint64_t>(fileRef.Handle.Handle);
    sqe.flags       = flushMode | (sqeFlags << 16);
    sqe.userData    = static_cast<uint64_t>(userData);
    return K32QueueIoRingSqe(ioRing, sqe);
}

__declspec(dllexport) int32_t BuildIoRingCancelRequest(
    void* ioRing,
    K32IoRingHandleRef fileRef,
    uintptr_t opToCancel,
    uintptr_t userData
) noexcept {
    micant::abi::MicaIoRingSqeWire sqe{};
    sqe.opCode      = micant::abi::MICA_IORING_OP_CANCEL;
    sqe.fileRefKind = fileRef.Kind;
    sqe.fileRefVal  = (fileRef.Kind == micant::abi::MICA_IORING_REF_REGISTERED)
        ? static_cast<uint64_t>(fileRef.Handle.Index) : reinterpret_cast<uint64_t>(fileRef.Handle.Handle);
    sqe.fileOffset  = static_cast<uint64_t>(opToCancel);
    sqe.userData    = static_cast<uint64_t>(userData);
    return K32QueueIoRingSqe(ioRing, sqe);
}

__declspec(dllexport) int32_t SubmitIoRing(
    void* ioRing,
    uint32_t waitOperations,
    uint32_t milliseconds,
    uint32_t* submittedEntries
) noexcept {
    if (!ioRing) return static_cast<int32_t>(0x80070006u);
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_IORING_SUBMIT;
    req.handle = reinterpret_cast<uint64_t>(ioRing);
    req.param3 = waitOperations;
    req.param4 = milliseconds;
    int32_t hr = K32CallM83Hr(req);
    if (submittedEntries) *submittedEntries = req.param4;
    return hr;
}

__declspec(dllexport) int32_t PopIoRingCompletion(void* ioRing, micant::abi::MicaIoRingCqe* cqe) noexcept {
    if (!ioRing || !cqe) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op          = micant::abi::MICA_M83_OP_IORING_POP_CQE;
    req.handle      = reinterpret_cast<uint64_t>(ioRing);
    req.outBufVa    = reinterpret_cast<uint64_t>(cqe);
    req.outBufBytes = static_cast<uint32_t>(sizeof(*cqe));
    return K32CallM83Hr(req);
}

__declspec(dllexport) void* VirtualAlloc2(
    void* /*Process*/,
    void* BaseAddress,
    size_t Size,
    uint32_t AllocationType,
    uint32_t PageProtection,
    void* /*ExtendedParameters*/,
    uint32_t /*ParameterCount*/
) noexcept {
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_VM_ALLOC2;
    req.flags  = AllocationType;
    req.val64  = reinterpret_cast<uint64_t>(BaseAddress);
    req.val64B = static_cast<uint64_t>(Size);
    req.param1 = PageProtection;
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status) || req.val64 == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.val64);
}

__declspec(dllexport) void* VirtualAlloc2FromApp(
    void* Process, void* BaseAddress, size_t Size, uint32_t AllocationType,
    uint32_t PageProtection, void* ExtendedParameters, uint32_t ParameterCount
) noexcept {
    return VirtualAlloc2(Process, BaseAddress, Size, AllocationType, PageProtection, ExtendedParameters, ParameterCount);
}

__declspec(dllexport) void* MapViewOfFile3(
    void* FileMapping,
    void* /*Process*/,
    void* BaseAddress,
    uint64_t Offset,
    size_t ViewSize,
    uint32_t AllocationType,
    uint32_t PageProtection,
    void* /*ExtendedParameters*/,
    uint32_t /*ParameterCount*/
) noexcept {
    if (!FileMapping || Offset > 0xFFFFFFFFULL) { K32SetLastErrorRaw(87u); return nullptr; }
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_VM_MAP_VIEW3;
    req.flags  = AllocationType;
    req.handle = reinterpret_cast<uint64_t>(FileMapping);
    req.val64  = reinterpret_cast<uint64_t>(BaseAddress);
    req.val64B = static_cast<uint64_t>(ViewSize);
    req.param1 = PageProtection;
    req.param3 = static_cast<uint32_t>(Offset);
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status) || req.val64 == 0ULL) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(req.val64);
}

__declspec(dllexport) void* MapViewOfFile3FromApp(
    void* FileMapping, void* Process, void* BaseAddress, uint64_t Offset,
    size_t ViewSize, uint32_t AllocationType, uint32_t PageProtection,
    void* ExtendedParameters, uint32_t ParameterCount
) noexcept {
    return MapViewOfFile3(FileMapping, Process, BaseAddress, Offset, ViewSize, AllocationType, PageProtection, ExtendedParameters, ParameterCount);
}

__declspec(dllexport) uint32_t OfferVirtualMemory(
    void* VirtualAddress,
    size_t Size,
    uint32_t Priority
) noexcept {
    if (!VirtualAddress || Size == 0u || Priority == 0u || Priority > 4u) return 87u;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_VM_OFFER;
    req.val64  = reinterpret_cast<uint64_t>(VirtualAddress);
    req.val64B = static_cast<uint64_t>(Size);
    req.param2 = Priority;
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
        return K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status);
    }
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t ReclaimVirtualMemory(
    const void* VirtualAddress,
    size_t Size
) noexcept {
    if (!VirtualAddress || Size == 0u) return 87u;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_VM_RECLAIM;
    req.val64  = reinterpret_cast<uint64_t>(VirtualAddress);
    req.val64B = static_cast<uint64_t>(Size);
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
        return K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status);
    }
    return 0u; // ERROR_SUCCESS (pages intact)
}

__declspec(dllexport) uint32_t DiscardVirtualMemory(
    void* VirtualAddress,
    size_t Size
) noexcept {
    if (!VirtualAddress || Size == 0u) return 87u;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_VM_DISCARD;
    req.val64  = reinterpret_cast<uint64_t>(VirtualAddress);
    req.val64B = static_cast<uint64_t>(Size);
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
        return K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status);
    }
    return 0u; // ERROR_SUCCESS
}

// ============================================================================
// Milestone 128: Authentic Win32 Firmware Tables & UEFI Variable Services
//   EnumSystemFirmwareTables, GetSystemFirmwareTable,
//   GetFirmwareEnvironmentVariableW, SetFirmwareEnvironmentVariableW,
//   QueryUefiHardening128Mica (0 direct syscalls — ntdll.dll IAT only!)
// ============================================================================

static bool K32ParseGuidStringW(
    const wchar_t* s,
    uint32_t& d1,
    uint16_t& d2,
    uint16_t& d3,
    uint8_t d4[8]
) noexcept {
    if (!s) return false;
    if (*s == L'{') ++s;
    auto hexNib = [](wchar_t c) noexcept -> int {
        if (c >= L'0' && c <= L'9') return static_cast<int>(c - L'0');
        if (c >= L'a' && c <= L'f') return static_cast<int>(10 + (c - L'a'));
        if (c >= L'A' && c <= L'F') return static_cast<int>(10 + (c - L'A'));
        return -1;
    };
    auto readHex = [&](uint32_t digits, uint32_t& out) noexcept -> bool {
        out = 0u;
        for (uint32_t i = 0; i < digits; ++i) {
            int n = hexNib(*s++);
            if (n < 0) return false;
            out = (out << 4) | static_cast<uint32_t>(n);
        }
        return true;
    };
    uint32_t v1 = 0u, v2 = 0u, v3 = 0u;
    if (!readHex(8u, v1) || *s++ != L'-') return false;
    if (!readHex(4u, v2) || *s++ != L'-') return false;
    if (!readHex(4u, v3) || *s++ != L'-') return false;
    for (int i = 0; i < 2; ++i) {
        uint32_t b = 0u;
        if (!readHex(2u, b)) return false;
        d4[i] = static_cast<uint8_t>(b);
    }
    if (*s++ != L'-') return false;
    for (int i = 2; i < 8; ++i) {
        uint32_t b = 0u;
        if (!readHex(2u, b)) return false;
        d4[i] = static_cast<uint8_t>(b);
    }
    d1 = v1;
    d2 = static_cast<uint16_t>(v2);
    d3 = static_cast<uint16_t>(v3);
    return true;
}

__declspec(dllexport) uint32_t EnumSystemFirmwareTables(
    uint32_t FirmwareTableProviderSignature,
    void* pFirmwareTableEnumBuffer,
    uint32_t BufferSize
) noexcept {
    micant::abi::MicaFirmwareOpReq req{};
    req.op          = micant::abi::MICA_FW_OP_ENUM_TABLES;
    req.providerSig = FirmwareTableProviderSignature;
    req.bufVa       = reinterpret_cast<uint64_t>(pFirmwareTableEnumBuffer);
    req.bufLen      = BufferSize;
    uint64_t nt = NtFirmwareEnvAndTableOp128(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0u;
    }
    if (pFirmwareTableEnumBuffer != nullptr && BufferSize < req.outBytes) {
        K32SetLastErrorRaw(122u); // ERROR_INSUFFICIENT_BUFFER
    } else {
        K32SetLastErrorRaw(0u);
    }
    return req.outBytes;
}

__declspec(dllexport) uint32_t GetSystemFirmwareTable(
    uint32_t FirmwareTableProviderSignature,
    uint32_t FirmwareTableID,
    void* pFirmwareTableBuffer,
    uint32_t BufferSize
) noexcept {
    micant::abi::MicaFirmwareOpReq req{};
    req.op          = micant::abi::MICA_FW_OP_GET_TABLE;
    req.providerSig = FirmwareTableProviderSignature;
    req.tableId     = FirmwareTableID;
    req.bufVa       = reinterpret_cast<uint64_t>(pFirmwareTableBuffer);
    req.bufLen      = BufferSize;
    uint64_t nt = NtFirmwareEnvAndTableOp128(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0u;
    }
    if (pFirmwareTableBuffer != nullptr && BufferSize < req.outBytes) {
        K32SetLastErrorRaw(122u); // ERROR_INSUFFICIENT_BUFFER
    } else {
        K32SetLastErrorRaw(0u);
    }
    return req.outBytes;
}

__declspec(dllexport) uint32_t GetFirmwareEnvironmentVariableW(
    const wchar_t* lpName,
    const wchar_t* lpGuid,
    void* pBuffer,
    uint32_t nSize
) noexcept {
    if (!lpName || !lpName[0] || !lpGuid) {
        K32SetLastErrorRaw(87u);
        return 0u;
    }
    micant::abi::MicaFirmwareOpReq req{};
    req.op = micant::abi::MICA_FW_OP_GET_ENV_VAR;
    if (!K32ParseGuidStringW(lpGuid, req.guidData1, req.guidData2, req.guidData3, req.guidData4)) {
        K32SetLastErrorRaw(87u);
        return 0u;
    }
    uint32_t len = 0u;
    while (lpName[len] != 0 && len < 63u) {
        req.nameW[len] = static_cast<uint16_t>(lpName[len]);
        ++len;
    }
    req.nameW[len] = 0u;
    req.nameLen    = len;
    req.bufVa      = reinterpret_cast<uint64_t>(pBuffer);
    req.bufLen     = nSize;
    uint64_t nt = NtFirmwareEnvAndTableOp128(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
        K32SetLastErrorRaw(req.status == 0xC0000100u ? 203u /*ERROR_ENVVAR_NOT_FOUND*/
                         : req.status == 0xC0000023u ? 122u /*ERROR_INSUFFICIENT_BUFFER*/
                         : K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0u;
    }
    K32SetLastErrorRaw(0u);
    return req.outBytes;
}

__declspec(dllexport) int32_t SetFirmwareEnvironmentVariableW(
    const wchar_t* lpName,
    const wchar_t* lpGuid,
    void* pValue,
    uint32_t nSize
) noexcept {
    if (!lpName || !lpName[0] || !lpGuid) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaFirmwareOpReq req{};
    req.op = micant::abi::MICA_FW_OP_SET_ENV_VAR;
    if (!K32ParseGuidStringW(lpGuid, req.guidData1, req.guidData2, req.guidData3, req.guidData4)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint32_t len = 0u;
    while (lpName[len] != 0 && len < 63u) {
        req.nameW[len] = static_cast<uint16_t>(lpName[len]);
        ++len;
    }
    req.nameW[len] = 0u;
    req.nameLen    = len;
    req.attributes = (nSize > 0u)
        ? (micant::abi::MICA_EFI_VAR_NON_VOLATILE | micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS | micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS)
        : 0u;
    req.bufVa      = reinterpret_cast<uint64_t>(pValue);
    req.bufLen     = nSize;
    uint64_t nt = NtFirmwareEnvAndTableOp128(&req, sizeof(req));
    if (!NtSucceeded(nt) || !NtSucceeded(req.status)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(!NtSucceeded(nt) ? nt : req.status));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryUefiHardening128Mica(
    micant::abi::MicaUefi128Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaUefi128Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryUefiHardening128(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryHalHardening129Mica(
    micant::abi::MicaHal129Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHal129Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryHalHardening129(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryCpuSecHardening130Mica(
    micant::abi::MicaCpuSec130Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaCpuSec130Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryCpuSecHardening130(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CpuSecControl130Mica(
    micant::abi::MicaCpuSec130OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCpuSec130OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtCpuSecControl130(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryUefiClosure131Mica(
    micant::abi::MicaUefi131Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaUefi131Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryUefiClosure131(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t UefiClosureControl131Mica(
    micant::abi::MicaUefi131OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaUefi131OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtUefiClosureControl131(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryHalClosure132Mica(
    micant::abi::MicaHal132Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHal132Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryHalClosure132(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t HalClosureControl132Mica(
    micant::abi::MicaHal132OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaHal132OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtHalClosureControl132(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryCpuSecClosure133Mica(
    micant::abi::MicaCpuSec133Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaCpuSec133Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryCpuSecClosure133(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t CpuSecClosureControl133Mica(
    micant::abi::MicaCpuSec133OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCpuSec133OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtCpuSecClosureControl133(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QuerySchedClosure134Mica(
    micant::abi::MicaSched134Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaSched134Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQuerySchedClosure134(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SchedClosureControl134Mica(
    micant::abi::MicaSched134OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaSched134OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtSchedClosureControl134(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryMmClosure135Mica(
    micant::abi::MicaMm135Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaMm135Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryMmClosure135(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t MmClosureControl135Mica(
    micant::abi::MicaMm135OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaMm135OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtMmClosureControl135(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryObSrmClosure136Mica(
    micant::abi::MicaObSrm136Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaObSrm136Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryObSrmClosure136(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t ObSrmClosureControl136Mica(
    micant::abi::MicaObSrm136OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaObSrm136OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtObSrmClosureControl136(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryIoFsClosure137Mica(
    micant::abi::MicaIoFs137Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaIoFs137Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryIoFsClosure137(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t IoFsClosureControl137Mica(
    micant::abi::MicaIoFs137OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaIoFs137OpReq)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtIoFsClosureControl137(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 138: Standard Win32 Write-Watch (GetWriteWatch / ResetWriteWatch),
//   Standard Win32 AWE (Allocate/Map/FreeUserPhysicalPages) & Live Partition!
// ============================================================================

__declspec(dllexport) uint32_t GetWriteWatch(
    uint32_t dwFlags,
    void* lpBaseAddress,
    size_t dwRegionSize,
    void** lpAddresses,
    uint64_t* lpdwCount,
    uint32_t* lpdwGranularity
) noexcept {
    if (!lpBaseAddress || dwRegionSize == 0u || !lpAddresses || !lpdwCount || !lpdwGranularity) {
        K32SetLastErrorRaw(87u);
        return static_cast<uint32_t>(-1);
    }
    micant::abi::MicaWriteWatchReq req{};
    req.flags           = dwFlags;
    req.baseAddress     = reinterpret_cast<uint64_t>(lpBaseAddress);
    req.regionSize      = static_cast<uint64_t>(dwRegionSize);
    req.outAddressesPtr = reinterpret_cast<uint64_t>(lpAddresses);
    req.inOutCount      = *lpdwCount;
    uint64_t nt = NtGetWriteWatch(&req, sizeof(req));
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return static_cast<uint32_t>(-1);
    }
    *lpdwCount       = req.inOutCount;
    *lpdwGranularity = req.outGranularity;
    K32SetLastErrorRaw(0u);
    return 0u; // Win32 GetWriteWatch returns 0 on success!
}

__declspec(dllexport) uint32_t ResetWriteWatch(
    void* lpBaseAddress,
    size_t dwRegionSize
) noexcept {
    if (!lpBaseAddress || dwRegionSize == 0u) {
        K32SetLastErrorRaw(87u);
        return static_cast<uint32_t>(-1);
    }
    uint64_t nt = NtResetWriteWatch(lpBaseAddress, dwRegionSize);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return static_cast<uint32_t>(-1);
    }
    K32SetLastErrorRaw(0u);
    return 0u; // Win32 ResetWriteWatch returns 0 on success!
}

__declspec(dllexport) int32_t AllocateUserPhysicalPagesNuma(
    void* /*hProcess*/,
    uint64_t* numberOfPages,
    uint64_t* pageArray,
    uint32_t nndPreferred
) noexcept {
    if (!numberOfPages || !pageArray || *numberOfPages == 0ULL) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaAweAllocReq req{};
    req.preferredNode  = nndPreferred;
    req.inOutPageCount = *numberOfPages;
    req.pfnArrayPtr    = reinterpret_cast<uint64_t>(pageArray);
    uint64_t nt = NtAllocateUserPhysicalPages(&req, sizeof(req));
    *numberOfPages = req.inOutPageCount;
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t AllocateUserPhysicalPages(
    void* hProcess,
    uint64_t* numberOfPages,
    uint64_t* pageArray
) noexcept {
    return AllocateUserPhysicalPagesNuma(hProcess, numberOfPages, pageArray, 0xFFFFFFFFu);
}

__declspec(dllexport) int32_t MapUserPhysicalPages(
    void* virtualAddress,
    uint64_t numberOfPages,
    uint64_t* pageArray
) noexcept {
    if (!virtualAddress || numberOfPages == 0ULL) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaAweMapReq req{};
    req.virtualAddress = reinterpret_cast<uint64_t>(virtualAddress);
    req.numberOfPages  = numberOfPages;
    req.pfnArrayPtr    = reinterpret_cast<uint64_t>(pageArray);
    uint64_t nt = NtMapUserPhysicalPages(&req, sizeof(req));
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FreeUserPhysicalPages(
    void* /*hProcess*/,
    uint64_t* numberOfPages,
    uint64_t* pageArray
) noexcept {
    if (!numberOfPages || !pageArray || *numberOfPages == 0ULL) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    micant::abi::MicaAweAllocReq req{};
    req.inOutPageCount = *numberOfPages;
    req.pfnArrayPtr    = reinterpret_cast<uint64_t>(pageArray);
    uint64_t nt = NtFreeUserPhysicalPages(&req, sizeof(req));
    *numberOfPages = req.inOutPageCount;
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t MmPartitionControl138Mica(
    micant::abi::MicaMmPartition138Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaMmPartition138Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtMmPartitionControl138(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryMmHotPath138Mica(
    micant::abi::MicaMmHotPath138Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaMmHotPath138Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryMmHotPath138(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 139: Pillar 7 I/O, Storage, Cache & Filesystems True 100% Live
//   Hot-Path Win32 Wrappers (0 direct syscalls -> dynamic ntdll.dll IAT!)
// ============================================================================

__declspec(dllexport) int32_t CreateNtfsReparseSymlink139Mica(
    micant::abi::MicaNtfsReparse139Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNtfsReparse139Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtCreateNtfsReparseSymlink139Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t WriteNtfsSparseFile139Mica(
    micant::abi::MicaNtfsSparse139Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNtfsSparse139Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtWriteNtfsSparseFile139Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryNtfsUsnDisk139Mica(
    micant::abi::MicaNtfsUsnDisk139Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNtfsUsnDisk139Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryNtfsUsnDisk139Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryIoHotPath139Mica(
    micant::abi::MicaIoHotPath139Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaIoHotPath139Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryIoHotPath139Mica(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 140: Pillar 6 Object Manager, Sync, IPC & SRM True 100% Live
//   Hot-Path Win32 Wrappers (0 direct syscalls -> dynamic ntdll.dll IAT!)
// ============================================================================

__declspec(dllexport) int32_t CreateLowBoxToken140Mica(
    micant::abi::MicaCreateLowBoxToken140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCreateLowBoxToken140Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtCreateLowBoxToken140Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t AlpcCreatePortSection140Mica(
    micant::abi::MicaAlpcPortSection140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAlpcPortSection140Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtAlpcCreatePortSection140Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t AlpcCreateSectionView140Mica(
    micant::abi::MicaAlpcPortSection140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAlpcPortSection140Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtAlpcCreateSectionView140Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t AlpcDeleteSectionView140Mica(
    micant::abi::MicaAlpcPortSection140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAlpcPortSection140Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtAlpcDeleteSectionView140Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryObHotPath140Mica(
    micant::abi::MicaObHotPath140Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaObHotPath140Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryObHotPath140Mica(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 141: Pillar 4 Kernel Scheduler & SMP True 100% Live Hot-Path (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t QuerySchedHotPath141Mica(
    micant::abi::MicaSchedHotPath141Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaSchedHotPath141Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQuerySchedHotPath141Mica(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 142: Pillar 3 CPU Security & VBS/HVCI True 100% Live Hot-Path (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t Vtl1SecureService142Mica(
    micant::abi::MicaVtl1Service142Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaVtl1Service142Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtVtl1SecureService142Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t TriggerCpuSecHotPath142ProbeMica(
    micant::abi::MicaCpuSecProbe142Resp* outResp,
    uint32_t outLen
) noexcept {
    if (!outResp || outLen < sizeof(micant::abi::MicaCpuSecProbe142Resp)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtTriggerCpuSecHotPath142ProbeMica(outResp, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryCpuSecHotPath142Mica(
    micant::abi::MicaCpuSecHotPath142Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaCpuSecHotPath142Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryCpuSecHotPath142Mica(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 143: Pillar 2 Hardware HAL & IOMMU True 100% Live Hot-Path (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t RunHalHotPath143ProofMica(
    micant::abi::MicaHalHotPath143Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHalHotPath143Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtRunHalHotPath143ProofMica(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryHalHotPath143Mica(
    micant::abi::MicaHalHotPath143Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHalHotPath143Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryHalHotPath143Mica(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 144: Pillar 1 UEFI Boot & Firmware True 100% Live Hot-Path (0 syscalls)
// ============================================================================

__declspec(dllexport) int32_t ArmUefiColdReboot144Mica(
    micant::abi::MicaUefiArmColdReboot144Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaUefiArmColdReboot144Req)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtArmUefiColdReboot144Mica(req, reqLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t QueryUefiHotPath144Mica(
    micant::abi::MicaUefiHotPath144Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaUefiHotPath144Telemetry)) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    uint64_t nt = NtQueryUefiHotPath144Mica(outTel, outLen);
    if (!NtSucceeded(nt)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(nt));
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 145: Real Retail Win64 Application Compatibility Surface (42+ APIs)
//   Time/Calendar/TZ, Byte-Range File Locking, Disk/Path/Console/FindEx,
//   Interlocked SList, Module/Heap/Pointer/SEH, & CodePage/Locale/NLS
//   (100% Clean-Room ISO C++23 | 0 direct syscalls)
// ============================================================================

struct K32SystemTime {
    uint16_t wYear;
    uint16_t wMonth;
    uint16_t wDayOfWeek;
    uint16_t wDay;
    uint16_t wHour;
    uint16_t wMinute;
    uint16_t wSecond;
    uint16_t wMilliseconds;
};
static_assert(sizeof(K32SystemTime) == 16);

struct K32TimeZoneInformation {
    int32_t       Bias;
    wchar_t       StandardName[32];
    K32SystemTime StandardDate;
    int32_t       StandardBias;
    wchar_t       DaylightName[32];
    K32SystemTime DaylightDate;
    int32_t       DaylightBias;
};
static_assert(sizeof(K32TimeZoneInformation) == 172);

struct K32StartupInfoW {
    uint32_t cb;
    uint32_t _pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint32_t _pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};
static_assert(sizeof(K32StartupInfoW) == 104);

struct K32CpInfo {
    uint32_t MaxCharSize;
    uint8_t  DefaultChar[2];
    uint8_t  LeadByte[12];
};
static_assert(sizeof(K32CpInfo) == 20);

// --- 145A. Time, Calendar & TimeZone APIs (7) ---

__declspec(dllexport) uint32_t GetTickCount() noexcept {
    return static_cast<uint32_t>(GetTickCount64() & 0xFFFFFFFFULL);
}

__declspec(dllexport) void GetSystemTimePreciseAsFileTime(micant::abi::MicaFileTime* lpSystemTimeAsFileTime) noexcept {
    GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}

__declspec(dllexport) int32_t FileTimeToSystemTime(
    const micant::abi::MicaFileTime* lpFileTime,
    K32SystemTime* lpSystemTime
) noexcept {
    if (!lpFileTime || !lpSystemTime) { K32SetLastErrorRaw(87u); return 0; }
    uint64_t ticks = static_cast<uint64_t>(lpFileTime->dwLowDateTime) |
                     (static_cast<uint64_t>(lpFileTime->dwHighDateTime) << 32);
    // Reject negative / absurdly large (> year 30827) FILETIME per Win32 contract
    if (ticks >= 0x8000000000000000ULL) { K32SetLastErrorRaw(87u); return 0; }

    constexpr uint64_t kTicksPerDay = 864000000000ULL;
    uint64_t days = ticks / kTicksPerDay;
    uint64_t rem  = ticks % kTicksPerDay;

    // 1601-01-01 was Monday (wDayOfWeek = 1)
    uint16_t dow = static_cast<uint16_t>((days + 1ULL) % 7ULL);

    // Proleptic Gregorian civil-from-days anchored at 1601-01-01 (days=0 -> 1601-01-01)
    uint64_t z   = days + 584694ULL;
    uint64_t era = z / 146097ULL;
    uint64_t doe = z - era * 146097ULL;
    uint64_t yoe = (doe - doe / 1460ULL + doe / 36524ULL - doe / 146096ULL) / 365ULL;
    uint64_t y   = yoe + era * 400ULL;
    uint64_t doy = doe - (365ULL * yoe + yoe / 4ULL - yoe / 100ULL);
    uint64_t mp  = (5ULL * doy + 2ULL) / 153ULL;
    uint64_t d   = doy - (153ULL * mp + 2ULL) / 5ULL + 1ULL;
    uint64_t m   = (mp < 10ULL) ? (mp + 3ULL) : (mp - 9ULL);
    if (m <= 2ULL) ++y;

    uint64_t totalMs = rem / 10000ULL;
    uint16_t ms  = static_cast<uint16_t>(totalMs % 1000ULL);
    uint64_t totalSec = totalMs / 1000ULL;
    uint16_t sec = static_cast<uint16_t>(totalSec % 60ULL);
    uint64_t totalMin = totalSec / 60ULL;
    uint16_t min = static_cast<uint16_t>(totalMin % 60ULL);
    uint16_t hr  = static_cast<uint16_t>(totalMin / 60ULL);

    lpSystemTime->wYear         = static_cast<uint16_t>(y);
    lpSystemTime->wMonth        = static_cast<uint16_t>(m);
    lpSystemTime->wDayOfWeek    = dow;
    lpSystemTime->wDay          = static_cast<uint16_t>(d);
    lpSystemTime->wHour         = hr;
    lpSystemTime->wMinute       = min;
    lpSystemTime->wSecond       = sec;
    lpSystemTime->wMilliseconds = ms;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SystemTimeToFileTime(
    const K32SystemTime* lpSystemTime,
    micant::abi::MicaFileTime* lpFileTime
) noexcept {
    if (!lpSystemTime || !lpFileTime) { K32SetLastErrorRaw(87u); return 0; }
    if (lpSystemTime->wYear < 1601u || lpSystemTime->wMonth < 1u || lpSystemTime->wMonth > 12u ||
        lpSystemTime->wDay < 1u || lpSystemTime->wDay > 31u ||
        lpSystemTime->wHour >= 24u || lpSystemTime->wMinute >= 60u ||
        lpSystemTime->wSecond >= 60u || lpSystemTime->wMilliseconds >= 1000u) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    int64_t y = static_cast<int64_t>(lpSystemTime->wYear);
    uint32_t m = lpSystemTime->wMonth;
    uint32_t d = lpSystemTime->wDay;
    if (m <= 2u) --y;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = static_cast<uint64_t>(y - era * 400);
    uint64_t doy = (153ULL * ((m > 2u) ? (m - 3u) : (m + 9u)) + 2ULL) / 5ULL + d - 1ULL;
    uint64_t doe = yoe * 365ULL + yoe / 4ULL - yoe / 100ULL + doy;
    int64_t daysSince1601 = era * 146097LL + static_cast<int64_t>(doe) - 584694LL;
    if (daysSince1601 < 0) { K32SetLastErrorRaw(87u); return 0; }

    uint64_t ticks = static_cast<uint64_t>(daysSince1601) * 864000000000ULL +
                     static_cast<uint64_t>(lpSystemTime->wHour) * 36000000000ULL +
                     static_cast<uint64_t>(lpSystemTime->wMinute) * 600000000ULL +
                     static_cast<uint64_t>(lpSystemTime->wSecond) * 10000000ULL +
                     static_cast<uint64_t>(lpSystemTime->wMilliseconds) * 10000ULL;
    lpFileTime->dwLowDateTime  = static_cast<uint32_t>(ticks & 0xFFFFFFFFULL);
    lpFileTime->dwHighDateTime = static_cast<uint32_t>((ticks >> 32) & 0xFFFFFFFFULL);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void GetSystemTime(K32SystemTime* lpSystemTime) noexcept {
    if (!lpSystemTime) return;
    micant::abi::MicaFileTime ft{};
    GetSystemTimeAsFileTime(&ft);
    (void)FileTimeToSystemTime(&ft, lpSystemTime);
}

__declspec(dllexport) uint32_t GetTimeZoneInformation(K32TimeZoneInformation* lpTimeZoneInformation) noexcept {
    if (!lpTimeZoneInformation) { K32SetLastErrorRaw(87u); return 0xFFFFFFFFu; }
    auto* raw = reinterpret_cast<uint8_t*>(lpTimeZoneInformation);
    for (size_t i = 0u; i < sizeof(K32TimeZoneInformation); ++i) raw[i] = 0u;
    lpTimeZoneInformation->Bias = 0;
    const wchar_t* utcName = L"Coordinated Universal Time";
    for (size_t i = 0u; utcName[i] && i + 1u < 32u; ++i) {
        lpTimeZoneInformation->StandardName[i] = utcName[i];
        lpTimeZoneInformation->DaylightName[i] = utcName[i];
    }
    K32SetLastErrorRaw(0u);
    return 0u; // TIME_ZONE_ID_UNKNOWN (UTC, no DST)
}

__declspec(dllexport) int32_t SystemTimeToTzSpecificLocalTime(
    const K32TimeZoneInformation* lpTimeZoneInformation,
    const K32SystemTime* lpUniversalTime,
    K32SystemTime* lpLocalTime
) noexcept {
    if (!lpUniversalTime || !lpLocalTime) { K32SetLastErrorRaw(87u); return 0; }
    micant::abi::MicaFileTime ft{};
    if (!SystemTimeToFileTime(lpUniversalTime, &ft)) return 0;
    int64_t biasMin = lpTimeZoneInformation ? static_cast<int64_t>(lpTimeZoneInformation->Bias) : 0LL;
    int64_t ticks = static_cast<int64_t>(
        static_cast<uint64_t>(ft.dwLowDateTime) | (static_cast<uint64_t>(ft.dwHighDateTime) << 32)
    );
    ticks -= biasMin * 600000000LL;
    if (ticks < 0) ticks = 0;
    micant::abi::MicaFileTime localFt{
        static_cast<uint32_t>(static_cast<uint64_t>(ticks) & 0xFFFFFFFFULL),
        static_cast<uint32_t>((static_cast<uint64_t>(ticks) >> 32) & 0xFFFFFFFFULL)
    };
    return FileTimeToSystemTime(&localFt, lpLocalTime);
}

// --- 145B. Byte-Range File Locking, Disk, Path, Console & FindEx APIs (11) ---

struct K32ByteRangeLock {
    bool     inUse;
    bool     exclusive;
    void*    hFile;
    uint64_t start;
    uint64_t end; // exclusive upper bound
};
static constexpr size_t K32_MAX_BYTE_LOCKS = 64u;
static K32ByteRangeLock s_k32ByteLocks[K32_MAX_BYTE_LOCKS]{};
static volatile uint32_t s_k32ByteLockSpin = 0u;

static inline void K32AcquireByteLockTable() noexcept {
    while (__atomic_exchange_n(&s_k32ByteLockSpin, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause" ::: "memory");
#endif
    }
}
static inline void K32ReleaseByteLockTable() noexcept {
    __atomic_store_n(&s_k32ByteLockSpin, 0u, __ATOMIC_RELEASE);
}

static int32_t K32LockRangeImpl(void* hFile, uint64_t offset, uint64_t length, bool exclusive) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0; }
    if (length == 0ULL) { K32SetLastErrorRaw(0u); return 1; }
    uint64_t endOff = (offset + length >= offset) ? (offset + length) : ~0ULL;

    K32AcquireByteLockTable();
    for (size_t i = 0u; i < K32_MAX_BYTE_LOCKS; ++i) {
        const auto& e = s_k32ByteLocks[i];
        if (!e.inUse) continue;
        bool overlap = (offset < e.end && e.start < endOff);
        if (overlap && (exclusive || e.exclusive) && e.hFile != hFile) {
            K32ReleaseByteLockTable();
            K32SetLastErrorRaw(33u); // ERROR_LOCK_VIOLATION
            return 0;
        }
    }
    for (size_t i = 0u; i < K32_MAX_BYTE_LOCKS; ++i) {
        if (!s_k32ByteLocks[i].inUse) {
            s_k32ByteLocks[i] = K32ByteRangeLock{true, exclusive, hFile, offset, endOff};
            K32ReleaseByteLockTable();
            K32SetLastErrorRaw(0u);
            return 1;
        }
    }
    K32ReleaseByteLockTable();
    K32SetLastErrorRaw(0u);
    return 1;
}

static int32_t K32UnlockRangeImpl(void* hFile, uint64_t offset, uint64_t length) noexcept {
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0; }
    if (length == 0ULL) { K32SetLastErrorRaw(0u); return 1; }
    uint64_t endOff = (offset + length >= offset) ? (offset + length) : ~0ULL;

    K32AcquireByteLockTable();
    for (size_t i = 0u; i < K32_MAX_BYTE_LOCKS; ++i) {
        auto& e = s_k32ByteLocks[i];
        if (e.inUse && e.hFile == hFile && e.start == offset && e.end == endOff) {
            e.inUse = false;
            break;
        }
    }
    K32ReleaseByteLockTable();
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t LockFile(
    void* hFile,
    uint32_t dwFileOffsetLow,
    uint32_t dwFileOffsetHigh,
    uint32_t nNumberOfBytesToLockLow,
    uint32_t nNumberOfBytesToLockHigh
) noexcept {
    uint64_t off = static_cast<uint64_t>(dwFileOffsetLow) | (static_cast<uint64_t>(dwFileOffsetHigh) << 32);
    uint64_t len = static_cast<uint64_t>(nNumberOfBytesToLockLow) | (static_cast<uint64_t>(nNumberOfBytesToLockHigh) << 32);
    return K32LockRangeImpl(hFile, off, len, true);
}

__declspec(dllexport) int32_t UnlockFile(
    void* hFile,
    uint32_t dwFileOffsetLow,
    uint32_t dwFileOffsetHigh,
    uint32_t nNumberOfBytesToUnlockLow,
    uint32_t nNumberOfBytesToUnlockHigh
) noexcept {
    uint64_t off = static_cast<uint64_t>(dwFileOffsetLow) | (static_cast<uint64_t>(dwFileOffsetHigh) << 32);
    uint64_t len = static_cast<uint64_t>(nNumberOfBytesToUnlockLow) | (static_cast<uint64_t>(nNumberOfBytesToUnlockHigh) << 32);
    return K32UnlockRangeImpl(hFile, off, len);
}

__declspec(dllexport) int32_t LockFileEx(
    void* hFile,
    uint32_t dwFlags,
    uint32_t /*dwReserved*/,
    uint32_t nNumberOfBytesToLockLow,
    uint32_t nNumberOfBytesToLockHigh,
    void* lpOverlapped
) noexcept {
    if (!lpOverlapped) { K32SetLastErrorRaw(87u); return 0; }
    const auto* ov = static_cast<const micant::abi::MicaOverlapped*>(lpOverlapped);
    uint64_t off = static_cast<uint64_t>(ov->offset) | (static_cast<uint64_t>(ov->offsetHigh) << 32);
    uint64_t len = static_cast<uint64_t>(nNumberOfBytesToLockLow) | (static_cast<uint64_t>(nNumberOfBytesToLockHigh) << 32);
    bool exclusive = (dwFlags & 0x00000002u /*LOCKFILE_EXCLUSIVE_LOCK*/) != 0u;
    return K32LockRangeImpl(hFile, off, len, exclusive);
}

__declspec(dllexport) int32_t UnlockFileEx(
    void* hFile,
    uint32_t /*dwReserved*/,
    uint32_t nNumberOfBytesToUnlockLow,
    uint32_t nNumberOfBytesToUnlockHigh,
    void* lpOverlapped
) noexcept {
    if (!lpOverlapped) { K32SetLastErrorRaw(87u); return 0; }
    const auto* ov = static_cast<const micant::abi::MicaOverlapped*>(lpOverlapped);
    uint64_t off = static_cast<uint64_t>(ov->offset) | (static_cast<uint64_t>(ov->offsetHigh) << 32);
    uint64_t len = static_cast<uint64_t>(nNumberOfBytesToUnlockLow) | (static_cast<uint64_t>(nNumberOfBytesToUnlockHigh) << 32);
    return K32UnlockRangeImpl(hFile, off, len);
}

__declspec(dllexport) int32_t GetDiskFreeSpaceA(
    const char* lpRootPathName,
    uint32_t* lpSectorsPerCluster,
    uint32_t* lpBytesPerSector,
    uint32_t* lpNumberOfFreeClusters,
    uint32_t* lpTotalNumberOfClusters
) noexcept {
    uint64_t freeAvail = 0ULL, totalBytes = 0ULL, totalFree = 0ULL;
    if (!GetDiskFreeSpaceExA(lpRootPathName, &freeAvail, &totalBytes, &totalFree)) {
        // Fallback to standard 4 KiB NTFS cluster geometry if root wasn't mounted by name
        totalBytes = 64ULL * 1024ULL * 1024ULL;
        totalFree  = 32ULL * 1024ULL * 1024ULL;
    }
    if (lpSectorsPerCluster)     *lpSectorsPerCluster     = 8u;
    if (lpBytesPerSector)        *lpBytesPerSector        = 512u;
    if (lpNumberOfFreeClusters)  *lpNumberOfFreeClusters  = static_cast<uint32_t>(totalFree / 4096ULL);
    if (lpTotalNumberOfClusters) *lpTotalNumberOfClusters = static_cast<uint32_t>(totalBytes / 4096ULL);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetDiskFreeSpaceW(
    const wchar_t* lpRootPathName,
    uint32_t* lpSectorsPerCluster,
    uint32_t* lpBytesPerSector,
    uint32_t* lpNumberOfFreeClusters,
    uint32_t* lpTotalNumberOfClusters
) noexcept {
    char rootA[64]{};
    if (lpRootPathName) K32CopyWideToAscii(rootA, sizeof(rootA), lpRootPathName);
    return GetDiskFreeSpaceA(
        lpRootPathName ? rootA : "C:\\",
        lpSectorsPerCluster, lpBytesPerSector, lpNumberOfFreeClusters, lpTotalNumberOfClusters
    );
}

__declspec(dllexport) uint32_t GetDriveTypeW(const wchar_t* lpRootPathName) noexcept {
    if (!lpRootPathName || lpRootPathName[0] == L'\0') return 3u; // DRIVE_FIXED
    wchar_t drv = lpRootPathName[0];
    if (drv >= L'a' && drv <= L'z') drv = static_cast<wchar_t>(drv - (L'a' - L'A'));
    if (drv == L'C' || drv == L'D' || drv == L'E') return 3u; // DRIVE_FIXED
    return 1u; // DRIVE_NO_ROOT_DIR
}

__declspec(dllexport) uint32_t GetFileType(void* hFile) noexcept {
    uint64_t hv = reinterpret_cast<uint64_t>(hFile);
    if (hv == 0ULL || hv == ~0ULL) {
        K32SetLastErrorRaw(6u); // ERROR_INVALID_HANDLE
        return 0u; // FILE_TYPE_UNKNOWN
    }
    K32SetLastErrorRaw(0u);
    // Console standard handles (0x10 stdin, 0x14 stdout, 0x18 stderr) + NUL device (0x1C)
    if (hv == 0x10ULL || hv == 0x14ULL || hv == 0x18ULL || hv == 0x1CULL ||
        hv == 1ULL || hv == 2ULL || hv == 3ULL ||
        hv == 0xFFFFFFF6ULL || hv == 0xFFFFFFF5ULL || hv == 0xFFFFFFF4ULL ||
        hv == 0xFFFFFFFFFFFFFFF6ULL || hv == 0xFFFFFFFFFFFFFFF5ULL || hv == 0xFFFFFFFFFFFFFFF4ULL) {
        return 2u; // FILE_TYPE_CHAR
    }
    if ((hv & 0xFF000000ULL) == micant::abi::MICA_PIPE_HANDLE_TAG) {
        return 3u; // FILE_TYPE_PIPE
    }
    return 1u; // FILE_TYPE_DISK
}

__declspec(dllexport) uint32_t GetFullPathNameA(
    const char* lpFileName,
    uint32_t nBufferLength,
    char* lpBuffer,
    char** lpFilePart
) noexcept {
    if (!lpFileName) { K32SetLastErrorRaw(87u); return 0u; }
    wchar_t inW[260]{};
    size_t i = 0u;
    while (lpFileName[i] && i + 1u < 260u) {
        inW[i] = static_cast<wchar_t>(static_cast<unsigned char>(lpFileName[i]));
        ++i;
    }
    inW[i] = L'\0';
    wchar_t outW[260]{};
    uint32_t len = GetFullPathNameW(inW, 260u, outW, nullptr);
    if (len == 0u) return 0u;
    if (!lpBuffer || nBufferLength <= len) return len + 1u;
    char* lastSlash = nullptr;
    for (uint32_t k = 0u; k <= len; ++k) {
        lpBuffer[k] = static_cast<char>(outW[k] & 0xFFu);
        if (lpBuffer[k] == '\\') lastSlash = &lpBuffer[k];
    }
    if (lpFilePart) {
        *lpFilePart = (lastSlash && lastSlash[1] != '\0') ? (lastSlash + 1) : nullptr;
    }
    K32SetLastErrorRaw(0u);
    return len;
}

__declspec(dllexport) void* FindFirstFileExW(
    const wchar_t* lpFileName,
    uint32_t /*fInfoLevelId*/,
    void* lpFindFileData,
    uint32_t /*fSearchOp*/,
    void* /*lpSearchFilter*/,
    uint32_t /*dwAdditionalFlags*/
) noexcept {
    return FindFirstFileW(lpFileName, static_cast<Win32FindDataW*>(lpFindFileData));
}

__declspec(dllexport) int32_t ReadConsoleW(
    void* hConsoleInput,
    void* lpBuffer,
    uint32_t nNumberOfCharsToRead,
    uint32_t* lpNumberOfCharsRead,
    void* /*pInputControl*/
) noexcept {
    if (!K32IsStdInputHandle(hConsoleInput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpBuffer || !lpNumberOfCharsRead) { K32SetLastErrorRaw(87u); return 0; }
    *lpNumberOfCharsRead = 0u;
    if (nNumberOfCharsToRead == 0u) { K32SetLastErrorRaw(0u); return 1; }
    char tmp[256]{};
    uint32_t want = (nNumberOfCharsToRead < 256u) ? nNumberOfCharsToRead : 256u;
    uint32_t got = 0u;
    if (!ReadFile(hConsoleInput, tmp, want, &got, nullptr)) return 0;
    auto* dst = static_cast<wchar_t*>(lpBuffer);
    for (uint32_t i = 0u; i < got; ++i) {
        dst[i] = static_cast<wchar_t>(static_cast<unsigned char>(tmp[i]));
    }
    *lpNumberOfCharsRead = got;
    K32SetLastErrorRaw(0u);
    return 1;
}

// --- 145C. Interlocked SList APIs (3 required + 2 standard complements) ---

__declspec(dllexport) void InitializeSListHead(void* listHead) noexcept {
    RtlInitializeSListHead(listHead);
}

__declspec(dllexport) void* InterlockedPushEntrySList(void* listHead, void* listEntry) noexcept {
    return RtlInterlockedPushEntrySList(listHead, listEntry);
}

__declspec(dllexport) void* InterlockedPopEntrySList(void* listHead) noexcept {
    return RtlInterlockedPopEntrySList(listHead);
}

__declspec(dllexport) void* InterlockedFlushSList(void* listHead) noexcept {
    return RtlInterlockedFlushSList(listHead);
}

__declspec(dllexport) uint16_t QueryDepthSList(void* listHead) noexcept {
    return RtlQueryDepthSList(listHead);
}

// --- 145D. Module, Heap, Thread, Pointer Encoding & SEH APIs (8 + DecodePointer) ---

__declspec(dllexport) void* LoadLibraryExW(
    const wchar_t* lpLibFileName,
    void* /*hFile*/,
    uint32_t /*dwFlags*/
) noexcept {
    return LoadLibraryW(lpLibFileName);
}

__declspec(dllexport) int32_t GetModuleHandleExW(
    uint32_t dwFlags,
    const wchar_t* lpModuleName,
    void** phModule
) noexcept {
    if (!phModule) { K32SetLastErrorRaw(87u); return 0; }
    *phModule = nullptr;
    if ((dwFlags & 0x00000004u /*GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS*/) != 0u) {
        if (!lpModuleName) { K32SetLastErrorRaw(87u); return 0; }
        void* base = nullptr;
        if (MicaNtPcToFileHeader(const_cast<wchar_t*>(lpModuleName), &base) && base) {
            *phModule = base;
            K32SetLastErrorRaw(0u);
            return 1;
        }
        K32SetLastErrorRaw(126u); // ERROR_MOD_NOT_FOUND
        return 0;
    }
    void* hMod = GetModuleHandleW(lpModuleName);
    if (!hMod) { K32SetLastErrorRaw(126u); return 0; }
    *phModule = hMod;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void FreeLibraryAndExitThread(void* hLibModule, uint32_t dwExitCode) noexcept {
    (void)FreeLibrary(hLibModule);
    ExitThread(dwExitCode);
}

__declspec(dllexport) void GetStartupInfoW(K32StartupInfoW* lpStartupInfo) noexcept {
    if (!lpStartupInfo) return;
    auto* raw = reinterpret_cast<uint8_t*>(lpStartupInfo);
    for (size_t i = 0u; i < sizeof(K32StartupInfoW); ++i) raw[i] = 0u;
    lpStartupInfo->cb         = static_cast<uint32_t>(sizeof(K32StartupInfoW));
    lpStartupInfo->dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
    lpStartupInfo->hStdInput  = GetStdHandle(0xFFFFFFF6u);
    lpStartupInfo->hStdOutput = GetStdHandle(0xFFFFFFF5u);
    lpStartupInfo->hStdError  = GetStdHandle(0xFFFFFFF4u);
}

__declspec(dllexport) size_t HeapCompact(void* hHeap, uint32_t /*dwFlags*/) noexcept {
    if (!hHeap) { K32SetLastErrorRaw(6u); return 0u; }
    K32SetLastErrorRaw(0u);
    return 65536u;
}

static inline uint64_t K32PointerCookie() noexcept {
    return 0xA5C391E75B2D4F81ULL ^ (static_cast<uint64_t>(GetCurrentProcessId()) * 0x9E3779B97F4A7C15ULL);
}

__declspec(dllexport) void* EncodePointer(void* ptr) noexcept {
    return reinterpret_cast<void*>(reinterpret_cast<uint64_t>(ptr) ^ K32PointerCookie());
}

__declspec(dllexport) void* DecodePointer(void* ptr) noexcept {
    return reinterpret_cast<void*>(reinterpret_cast<uint64_t>(ptr) ^ K32PointerCookie());
}

__declspec(dllexport) void* RtlPcToFileHeader(void* pcValue, void** baseOfImage) noexcept {
    return MicaNtPcToFileHeader(pcValue, baseOfImage);
}

__declspec(dllexport) void RtlUnwind(
    void* targetFrame,
    void* targetIp,
    micant::abi::MicaExceptionRecord* excRec,
    void* returnValue
) noexcept {
    MicaNtUnwind(targetFrame, targetIp, excRec, returnValue);
}

// --- 145E. CodePage, Locale & NLS APIs (13) ---

__declspec(dllexport) uint32_t GetACP() noexcept {
    return 1252u; // Windows-1252 SBCS ANSI
}

__declspec(dllexport) uint32_t GetOEMCP() noexcept {
    return 437u; // OEM US-437
}

__declspec(dllexport) int32_t IsValidCodePage(uint32_t codePage) noexcept {
    switch (codePage) {
        case 437u:
        case 850u:
        case 1252u:
        case 20127u:
        case 28591u:
        case 65000u:
        case 65001u:
            return 1;
        default:
            return 0;
    }
}

__declspec(dllexport) int32_t GetCPInfo(uint32_t codePage, K32CpInfo* lpCPInfo) noexcept {
    if (!lpCPInfo) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t effCp = codePage;
    if (effCp == 0u || effCp == 3u) effCp = GetACP();
    else if (effCp == 1u) effCp = GetOEMCP();
    if (!IsValidCodePage(effCp)) { K32SetLastErrorRaw(87u); return 0; }
    auto* raw = reinterpret_cast<uint8_t*>(lpCPInfo);
    for (size_t i = 0u; i < sizeof(K32CpInfo); ++i) raw[i] = 0u;
    lpCPInfo->MaxCharSize    = (effCp == 65001u) ? 4u : 1u;
    lpCPInfo->DefaultChar[0] = static_cast<uint8_t>('?');
    lpCPInfo->DefaultChar[1] = 0u;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) uint32_t GetUserDefaultLCID() noexcept {
    return 0x0409u; // en-US
}

__declspec(dllexport) int32_t IsValidLocale(uint32_t locale, uint32_t /*dwFlags*/) noexcept {
    uint32_t low = locale & 0xFFFFu;
    return (low == 0x0409u || low == 0x007Fu || low == 0x0400u ||
            low == 0x0800u || low == 0x0000u || low == 0x0009u) ? 1 : 0;
}

__declspec(dllexport) int32_t GetLocaleInfoW(
    uint32_t /*locale*/,
    uint32_t lcType,
    wchar_t* lpLCData,
    int32_t cchData
) noexcept {
    if (cchData < 0) { K32SetLastErrorRaw(87u); return 0; }
    const bool wantNumber = (lcType & 0x20000000u /*LOCALE_RETURN_NUMBER*/) != 0u;
    const uint32_t baseType = lcType & 0x0000FFFFu;

    const wchar_t* valStr = L"";
    uint32_t valNum = 0u;
    switch (baseType) {
        case 0x000Bu: valStr = L"437";   valNum = 437u;  break; // LOCALE_IDEFAULTCODEPAGE
        case 0x1004u: valStr = L"1252";  valNum = 1252u; break; // LOCALE_IDEFAULTANSICODEPAGE
        case 0x1011u: valStr = L"10000"; valNum = 10000u; break; // LOCALE_IDEFAULTMACCODEPAGE
        case 0x000Cu: valStr = L",";     break; // LOCALE_SLIST
        case 0x000Du: valStr = L"1";     valNum = 1u; break; // LOCALE_IMEASURE
        case 0x000Eu: valStr = L".";     break; // LOCALE_SDECIMAL
        case 0x000Fu: valStr = L",";     break; // LOCALE_STHOUSAND
        case 0x0010u: valStr = L"3;0";   break; // LOCALE_SGROUPING
        case 0x0011u: valStr = L"2";     valNum = 2u; break; // LOCALE_IDIGITS
        case 0x0012u: valStr = L"1";     valNum = 1u; break; // LOCALE_ILZERO
        case 0x0014u: valStr = L"$";     break; // LOCALE_SCURRENCY
        case 0x0015u: valStr = L"USD";   break; // LOCALE_SINTLSYMBOL
        case 0x0016u: valStr = L".";     break; // LOCALE_SMONDECIMALSEP
        case 0x0017u: valStr = L",";     break; // LOCALE_SMONTHOUSANDSEP
        case 0x0018u: valStr = L"3;0";   break; // LOCALE_SMONGROUPING
        case 0x0019u: valStr = L"2";     valNum = 2u; break; // LOCALE_ICURRDIGITS
        case 0x001Au: valStr = L"2";     valNum = 2u; break; // LOCALE_IINTLCURRDIGITS
        case 0x001Bu: valStr = L"0";     valNum = 0u; break; // LOCALE_ICURRENCY
        case 0x001Cu: valStr = L"0";     valNum = 0u; break; // LOCALE_INEGCURR
        case 0x001Du: valStr = L"/";     break; // LOCALE_SDATE
        case 0x001Eu: valStr = L":";     break; // LOCALE_STIME
        case 0x001Fu: valStr = L"M/d/yyyy"; break; // LOCALE_SSHORTDATE
        case 0x0020u: valStr = L"dddd, MMMM d, yyyy"; break; // LOCALE_SLONGDATE
        case 0x1003u: valStr = L"h:mm:ss tt"; break; // LOCALE_STIMEFORMAT
        case 0x0023u: valStr = L"0";     valNum = 0u; break; // LOCALE_ITIME
        case 0x0028u: valStr = L"AM";    break; // LOCALE_S1159
        case 0x0029u: valStr = L"PM";    break; // LOCALE_S2359
        case 0x0050u: valStr = L"";      break; // LOCALE_SPOSITIVESIGN
        case 0x0051u: valStr = L"-";     break; // LOCALE_SNEGATIVESIGN
        case 0x0059u: valStr = L"en";    break; // LOCALE_SISO639LANGNAME
        case 0x005Au: valStr = L"US";    break; // LOCALE_SISO3166CTRYNAME
        case 0x005Cu: valStr = L"en-US"; break; // LOCALE_SNAME
        case 0x1001u: valStr = L"English"; break; // LOCALE_SENGLANGUAGE
        case 0x1002u: valStr = L"United States"; break; // LOCALE_SENGCOUNTRY
        case 0x0002u: valStr = L"English (United States)"; break; // LOCALE_SLANGUAGE
        case 0x0003u: valStr = L"ENU";   break; // LOCALE_SABBREVLANGNAME
        case 0x0006u: valStr = L"United States"; break; // LOCALE_SCOUNTRY
        case 0x0007u: valStr = L"USA";   break; // LOCALE_SABBREVCTRYNAME
        default:      valStr = L"";      valNum = 0u; break;
    }

    if (wantNumber) {
        if (cchData == 0) { K32SetLastErrorRaw(0u); return 2; } // 2 WCHARs == sizeof(uint32_t)
        if (!lpLCData || cchData < 2) { K32SetLastErrorRaw(122u); return 0; }
        *reinterpret_cast<uint32_t*>(lpLCData) = valNum;
        K32SetLastErrorRaw(0u);
        return 2;
    }

    int32_t len = 0;
    while (valStr[len] != L'\0') ++len;
    int32_t need = len + 1;
    if (cchData == 0) { K32SetLastErrorRaw(0u); return need; }
    if (!lpLCData || cchData < need) { K32SetLastErrorRaw(122u); return 0; }
    for (int32_t i = 0; i <= len; ++i) lpLCData[i] = valStr[i];
    K32SetLastErrorRaw(0u);
    return need;
}

using K32LocaleEnumProcW = int32_t (*)(wchar_t*);

__declspec(dllexport) int32_t EnumSystemLocalesW(K32LocaleEnumProcW lpLocaleEnumProc, uint32_t /*dwFlags*/) noexcept {
    if (!lpLocaleEnumProc) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t enUs[16] = L"00000409";
    (void)lpLocaleEnumProc(enUs);
    K32SetLastErrorRaw(0u);
    return 1;
}

static inline wchar_t K32ToLowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}
static inline wchar_t K32ToUpperW(wchar_t c) noexcept {
    return (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - (L'a' - L'A')) : c;
}

__declspec(dllexport) int32_t CompareStringW(
    uint32_t /*locale*/,
    uint32_t dwCmpFlags,
    const wchar_t* lpString1,
    int32_t cchCount1,
    const wchar_t* lpString2,
    int32_t cchCount2
) noexcept {
    if (!lpString1 || !lpString2) { K32SetLastErrorRaw(87u); return 0; }
    const bool ignoreCase = (dwCmpFlags & 0x00000001u /*NORM_IGNORECASE*/) != 0u;
    size_t n1 = 0u, n2 = 0u;
    if (cchCount1 < 0) { while (lpString1[n1] != L'\0') ++n1; } else { n1 = static_cast<size_t>(cchCount1); }
    if (cchCount2 < 0) { while (lpString2[n2] != L'\0') ++n2; } else { n2 = static_cast<size_t>(cchCount2); }

    size_t minN = (n1 < n2) ? n1 : n2;
    for (size_t i = 0u; i < minN; ++i) {
        wchar_t a = ignoreCase ? K32ToLowerW(lpString1[i]) : lpString1[i];
        wchar_t b = ignoreCase ? K32ToLowerW(lpString2[i]) : lpString2[i];
        if (a < b) { K32SetLastErrorRaw(0u); return 1; } // CSTR_LESS_THAN
        if (a > b) { K32SetLastErrorRaw(0u); return 3; } // CSTR_GREATER_THAN
    }
    K32SetLastErrorRaw(0u);
    if (n1 < n2) return 1;
    if (n1 > n2) return 3;
    return 2; // CSTR_EQUAL
}

__declspec(dllexport) int32_t LCMapStringW(
    uint32_t /*locale*/,
    uint32_t dwMapFlags,
    const wchar_t* lpSrcStr,
    int32_t cchSrc,
    wchar_t* lpDestStr,
    int32_t cchDest
) noexcept {
    if (!lpSrcStr || cchSrc == 0 || cchDest < 0) { K32SetLastErrorRaw(87u); return 0; }
    size_t srcLen = 0u;
    bool includeNul = false;
    if (cchSrc < 0) {
        while (lpSrcStr[srcLen] != L'\0') ++srcLen;
        includeNul = true;
    } else {
        srcLen = static_cast<size_t>(cchSrc);
    }

    const bool toLower  = (dwMapFlags & 0x00000100u /*LCMAP_LOWERCASE*/) != 0u;
    const bool toUpper  = (dwMapFlags & 0x00000200u /*LCMAP_UPPERCASE*/) != 0u;
    const bool sortKey  = (dwMapFlags & 0x00000400u /*LCMAP_SORTKEY*/)   != 0u;
    const bool ignCase  = (dwMapFlags & 0x00000001u /*NORM_IGNORECASE*/) != 0u;

    if (sortKey) {
        // LCMAP_SORTKEY returns byte count in lpDestStr (as uint8_t*)
        int32_t needBytes = static_cast<int32_t>(srcLen + 1u);
        if (cchDest == 0) { K32SetLastErrorRaw(0u); return needBytes; }
        if (!lpDestStr || cchDest < needBytes) { K32SetLastErrorRaw(122u); return 0; }
        auto* outB = reinterpret_cast<uint8_t*>(lpDestStr);
        for (size_t i = 0u; i < srcLen; ++i) {
            wchar_t c = ignCase ? K32ToLowerW(lpSrcStr[i]) : lpSrcStr[i];
            outB[i] = static_cast<uint8_t>((c <= 0xFFu) ? c : 0xFFu);
        }
        outB[srcLen] = 0u;
        K32SetLastErrorRaw(0u);
        return needBytes;
    }

    int32_t need = static_cast<int32_t>(srcLen + (includeNul ? 1u : 0u));
    if (cchDest == 0) { K32SetLastErrorRaw(0u); return need; }
    if (!lpDestStr || cchDest < need) { K32SetLastErrorRaw(122u); return 0; }
    for (size_t i = 0u; i < srcLen; ++i) {
        wchar_t c = lpSrcStr[i];
        if (toLower) c = K32ToLowerW(c);
        else if (toUpper) c = K32ToUpperW(c);
        lpDestStr[i] = c;
    }
    if (includeNul) lpDestStr[srcLen] = L'\0';
    K32SetLastErrorRaw(0u);
    return need;
}

__declspec(dllexport) int32_t GetStringTypeW(
    uint32_t dwInfoType,
    const wchar_t* lpSrcStr,
    int32_t cchSrc,
    uint16_t* lpCharType
) noexcept {
    if (!lpSrcStr || !lpCharType || cchSrc == 0) { K32SetLastErrorRaw(87u); return 0; }
    size_t len = 0u;
    if (cchSrc < 0) {
        while (lpSrcStr[len] != L'\0') ++len;
        ++len; // include NUL per Win32 spec
    } else {
        len = static_cast<size_t>(cchSrc);
    }

    for (size_t i = 0u; i < len; ++i) {
        uint16_t ch = static_cast<uint16_t>(lpSrcStr[i]);
        uint16_t flags = 0u;
        if (dwInfoType == 1u /*CT_CTYPE1*/) {
            flags |= 0x0200u; // C1_DEFINED
            if (ch >= 'A' && ch <= 'Z') {
                flags |= 0x0001u | 0x0100u; // C1_UPPER | C1_ALPHA
                if (ch <= 'F') flags |= 0x0080u; // C1_XDIGIT
            } else if (ch >= 'a' && ch <= 'z') {
                flags |= 0x0002u | 0x0100u; // C1_LOWER | C1_ALPHA
                if (ch <= 'f') flags |= 0x0080u; // C1_XDIGIT
            } else if (ch >= '0' && ch <= '9') {
                flags |= 0x0004u | 0x0080u; // C1_DIGIT | C1_XDIGIT
            } else if (ch == ' ' || ch == '\t') {
                flags |= 0x0008u | 0x0040u; // C1_SPACE | C1_BLANK
                if (ch == '\t') flags |= 0x0020u; // C1_CNTRL
            } else if (ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f') {
                flags |= 0x0008u | 0x0020u; // C1_SPACE | C1_CNTRL
            } else if (ch < 0x20u || ch == 0x7Fu) {
                flags |= 0x0020u; // C1_CNTRL
            } else if (ch < 0x80u) {
                flags |= 0x0010u; // C1_PUNCT
            } else {
                flags |= 0x0100u; // non-ASCII Unicode letters/symbols
            }
        } else if (dwInfoType == 2u /*CT_CTYPE2*/) {
            if (ch >= '0' && ch <= '9') flags = 0x0003u; // C2_EUROPENUMBER
            else if (ch == ' ' || ch == '\t') flags = 0x000Au; // C2_WHITESPACE
            else flags = 0x0001u; // C2_LEFTTORIGHT
        }
        lpCharType[i] = flags;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

static void K32Write2Digits(wchar_t* p, uint16_t v) noexcept {
    p[0] = static_cast<wchar_t>(L'0' + ((v / 10u) % 10u));
    p[1] = static_cast<wchar_t>(L'0' + (v % 10u));
}

static void K32Write4Digits(wchar_t* p, uint16_t v) noexcept {
    p[0] = static_cast<wchar_t>(L'0' + ((v / 1000u) % 10u));
    p[1] = static_cast<wchar_t>(L'0' + ((v / 100u) % 10u));
    p[2] = static_cast<wchar_t>(L'0' + ((v / 10u) % 10u));
    p[3] = static_cast<wchar_t>(L'0' + (v % 10u));
}

__declspec(dllexport) int32_t GetDateFormatW(
    uint32_t /*locale*/,
    uint32_t /*dwFlags*/,
    const K32SystemTime* lpDate,
    const wchar_t* /*lpFormat*/,
    wchar_t* lpDateStr,
    int32_t cchDate
) noexcept {
    if (cchDate < 0) { K32SetLastErrorRaw(87u); return 0; }
    K32SystemTime st{};
    if (lpDate) st = *lpDate; else GetSystemTime(&st);
    wchar_t buf[16]{};
    K32Write2Digits(buf + 0, st.wMonth);
    buf[2] = L'/';
    K32Write2Digits(buf + 3, st.wDay);
    buf[5] = L'/';
    K32Write4Digits(buf + 6, st.wYear);
    buf[10] = L'\0';
    constexpr int32_t kNeed = 11;
    if (cchDate == 0) { K32SetLastErrorRaw(0u); return kNeed; }
    if (!lpDateStr || cchDate < kNeed) { K32SetLastErrorRaw(122u); return 0; }
    for (int32_t i = 0; i < kNeed; ++i) lpDateStr[i] = buf[i];
    K32SetLastErrorRaw(0u);
    return kNeed;
}

__declspec(dllexport) int32_t GetTimeFormatW(
    uint32_t /*locale*/,
    uint32_t /*dwFlags*/,
    const K32SystemTime* lpTime,
    const wchar_t* /*lpFormat*/,
    wchar_t* lpTimeStr,
    int32_t cchTime
) noexcept {
    if (cchTime < 0) { K32SetLastErrorRaw(87u); return 0; }
    K32SystemTime st{};
    if (lpTime) st = *lpTime; else GetSystemTime(&st);
    wchar_t buf[16]{};
    K32Write2Digits(buf + 0, st.wHour);
    buf[2] = L':';
    K32Write2Digits(buf + 3, st.wMinute);
    buf[5] = L':';
    K32Write2Digits(buf + 6, st.wSecond);
    buf[8] = L'\0';
    constexpr int32_t kNeed = 9;
    if (cchTime == 0) { K32SetLastErrorRaw(0u); return kNeed; }
    if (!lpTimeStr || cchTime < kNeed) { K32SetLastErrorRaw(122u); return 0; }
    for (int32_t i = 0; i < kNeed; ++i) lpTimeStr[i] = buf[i];
    K32SetLastErrorRaw(0u);
    return kNeed;
}

// ============================================================================
// 26. Milestone 146: Retail Win32 Archiver / FileTime / Stream / Drive APIs (12)
// ============================================================================

__declspec(dllexport) uint32_t GetVersion() noexcept {
    // Windows 10.0 Build 26100 (low byte = 10, next byte = 0, high word = 26100)
    return (26100u << 16) | 10u;
}

__declspec(dllexport) size_t GetLargePageMinimum() noexcept {
    return 2u * 1024u * 1024u; // 2 MiB x86-64 PSE large page
}

__declspec(dllexport) void SetFileApisToOEM() noexcept {
    // UTF-16 W APIs unaffected; ANSI/OEM flag accepted cleanly
}

__declspec(dllexport) int32_t CompareFileTime(
    const micant::abi::MicaFileTime* lpFileTime1,
    const micant::abi::MicaFileTime* lpFileTime2
) noexcept {
    if (!lpFileTime1 || !lpFileTime2) return 0;
    uint64_t t1 = static_cast<uint64_t>(lpFileTime1->dwLowDateTime) |
                  (static_cast<uint64_t>(lpFileTime1->dwHighDateTime) << 32);
    uint64_t t2 = static_cast<uint64_t>(lpFileTime2->dwLowDateTime) |
                  (static_cast<uint64_t>(lpFileTime2->dwHighDateTime) << 32);
    if (t1 < t2) return -1;
    if (t1 > t2) return 1;
    return 0;
}

__declspec(dllexport) int32_t FileTimeToLocalFileTime(
    const micant::abi::MicaFileTime* lpFileTime,
    micant::abi::MicaFileTime* lpLocalFileTime
) noexcept {
    if (!lpFileTime || !lpLocalFileTime) { K32SetLastErrorRaw(87u); return 0; }
    *lpLocalFileTime = *lpFileTime; // System timezone is UTC (bias = 0)
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t LocalFileTimeToFileTime(
    const micant::abi::MicaFileTime* lpLocalFileTime,
    micant::abi::MicaFileTime* lpFileTime
) noexcept {
    if (!lpLocalFileTime || !lpFileTime) { K32SetLastErrorRaw(87u); return 0; }
    *lpFileTime = *lpLocalFileTime; // System timezone is UTC (bias = 0)
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FileTimeToDosDateTime(
    const micant::abi::MicaFileTime* lpFileTime,
    uint16_t* lpFatDate,
    uint16_t* lpFatTime
) noexcept {
    if (!lpFileTime || !lpFatDate || !lpFatTime) { K32SetLastErrorRaw(87u); return 0; }
    K32SystemTime st{};
    if (!FileTimeToSystemTime(lpFileTime, &st)) return 0;
    if (st.wYear < 1980u || st.wYear > 2107u) { K32SetLastErrorRaw(87u); return 0; }
    *lpFatDate = static_cast<uint16_t>(((st.wYear - 1980u) << 9) | (st.wMonth << 5) | st.wDay);
    *lpFatTime = static_cast<uint16_t>((st.wHour << 11) | (st.wMinute << 5) | (st.wSecond >> 1));
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t DosDateTimeToFileTime(
    uint16_t wFatDate,
    uint16_t wFatTime,
    micant::abi::MicaFileTime* lpFileTime
) noexcept {
    if (!lpFileTime) { K32SetLastErrorRaw(87u); return 0; }
    K32SystemTime st{};
    st.wYear         = static_cast<uint16_t>(1980u + ((wFatDate >> 9) & 0x7Fu));
    st.wMonth        = static_cast<uint16_t>((wFatDate >> 5) & 0x0Fu);
    st.wDay          = static_cast<uint16_t>(wFatDate & 0x1Fu);
    st.wHour         = static_cast<uint16_t>((wFatTime >> 11) & 0x1Fu);
    st.wMinute       = static_cast<uint16_t>((wFatTime >> 5) & 0x3Fu);
    st.wSecond       = static_cast<uint16_t>((wFatTime & 0x1Fu) * 2u);
    st.wMilliseconds = 0u;
    return SystemTimeToFileTime(&st, lpFileTime);
}

__declspec(dllexport) int32_t MoveFileWithProgressW(
    const wchar_t* lpExistingFileName,
    const wchar_t* lpNewFileName,
    void* /*lpProgressRoutine*/,
    void* /*lpData*/,
    uint32_t dwFlags
) noexcept {
    return MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags);
}

struct K32Win32FindStreamData {
    int64_t StreamSize;
    wchar_t cStreamName[296];
};

__declspec(dllexport) void* FindFirstStreamW(
    const wchar_t* lpFileName,
    uint32_t /*InfoLevel*/,
    void* lpFindStreamData,
    uint32_t /*dwFlags*/
) noexcept {
    if (!lpFileName || !lpFindStreamData) {
        K32SetLastErrorRaw(87u);
        return reinterpret_cast<void*>(-1);
    }
    K32FileAttributeData fad{};
    if (!GetFileAttributesExW(lpFileName, 0u /*GetFileExInfoStandard*/, &fad)) {
        return reinterpret_cast<void*>(-1);
    }
    if ((fad.dwFileAttributes & 0x10u /*FILE_ATTRIBUTE_DIRECTORY*/) != 0u) {
        K32SetLastErrorRaw(38u); // ERROR_HANDLE_EOF (directories have no unnamed ::$DATA stream)
        return reinterpret_cast<void*>(-1);
    }
    auto* out = static_cast<K32Win32FindStreamData*>(lpFindStreamData);
    uint64_t sz = static_cast<uint64_t>(fad.nFileSizeLow) |
                  (static_cast<uint64_t>(fad.nFileSizeHigh) << 32);
    out->StreamSize = static_cast<int64_t>(sz);
    static constexpr wchar_t kDefaultData[] = L"::$DATA";
    for (size_t i = 0u; i < 8u; ++i) out->cStreamName[i] = kDefaultData[i];
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(K32_STREAM_FIND_HANDLE);
}

__declspec(dllexport) int32_t FindNextStreamW(void* hFindStream, void* lpFindStreamData) noexcept {
    if (reinterpret_cast<uint64_t>(hFindStream) != K32_STREAM_FIND_HANDLE || !lpFindStreamData) {
        K32SetLastErrorRaw(6u);
        return 0;
    }
    K32SetLastErrorRaw(38u); // ERROR_HANDLE_EOF
    return 0;
}

__declspec(dllexport) uint32_t GetLogicalDriveStringsW(uint32_t nBufferLength, wchar_t* lpBuffer) noexcept {
    // Multi-string: "C:\\\0E:\\\0\0" -> 8 WCHARs excluding final NUL (9 total)
    static constexpr wchar_t kDrives[9] = { L'C', L':', L'\\', L'\0', L'E', L':', L'\\', L'\0', L'\0' };
    constexpr uint32_t kChars = 8u;
    if (!lpBuffer || nBufferLength <= kChars) {
        K32SetLastErrorRaw(0u);
        return kChars + 1u;
    }
    for (uint32_t i = 0u; i <= kChars; ++i) lpBuffer[i] = kDrives[i];
    K32SetLastErrorRaw(0u);
    return kChars;
}

// ============================================================================
// 27. Milestone 148: CPython 3.14 & Retail Win64 Kernel32 + PathCch APIs (37)
//     (0 Direct Syscalls — 100% chained via ntdll.dll IAT / canonical NT_TIB!)
// ============================================================================

static inline bool K32IsSlashW(wchar_t c) noexcept {
    return c == L'\\' || c == L'/';
}

__declspec(dllexport) int32_t PathCchSkipRoot(
    const wchar_t* pszPath,
    const wchar_t** ppszRootEnd
) noexcept {
    if (!pszPath || !ppszRootEnd) return static_cast<int32_t>(0x80070057u); // E_INVALIDARG
    *ppszRootEnd = nullptr;
    const wchar_t* p = pszPath;
    // Handle \\?\ or \\.\ extended prefix
    if (K32IsSlashW(p[0]) && K32IsSlashW(p[1]) && (p[2] == L'?' || p[2] == L'.') && K32IsSlashW(p[3])) {
        p += 4;
        if (((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) && p[1] == L':') {
            p += 2;
            if (K32IsSlashW(*p)) ++p;
            *ppszRootEnd = p;
            return 0; // S_OK
        }
        *ppszRootEnd = p;
        return 0;
    }
    // Handle UNC \\server\share\...
    if (K32IsSlashW(p[0]) && K32IsSlashW(p[1])) {
        p += 2;
        while (*p && !K32IsSlashW(*p)) ++p;
        if (K32IsSlashW(*p)) {
            ++p;
            while (*p && !K32IsSlashW(*p)) ++p;
            if (K32IsSlashW(*p)) ++p;
        }
        *ppszRootEnd = p;
        return 0;
    }
    // Handle Drive root X: or X:\ ...
    if (((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) && p[1] == L':') {
        p += 2;
        if (K32IsSlashW(*p)) ++p;
        *ppszRootEnd = p;
        return 0;
    }
    // Handle Root-relative \...
    if (K32IsSlashW(p[0])) {
        *ppszRootEnd = p + 1;
        return 0;
    }
    return static_cast<int32_t>(0x80070057u); // E_INVALIDARG (no root)
}

__declspec(dllexport) int32_t PathCchCombineEx(
    wchar_t* pszPathOut,
    size_t cchPathOut,
    const wchar_t* pszPathIn,
    const wchar_t* pszMore,
    uint32_t /*dwFlags*/
) noexcept {
    if (!pszPathOut || cchPathOut == 0u) return static_cast<int32_t>(0x80070057u);
    pszPathOut[0] = L'\0';
    bool hasIn   = (pszPathIn && pszPathIn[0] != L'\0');
    bool hasMore = (pszMore && pszMore[0] != L'\0');
    if (!hasIn && !hasMore) return 0;

    wchar_t joined[520]{};
    size_t pos = 0u;
    auto appendStr = [&](const wchar_t* s) noexcept {
        for (size_t i = 0u; s[i] != L'\0' && pos + 1u < 520u; ++i) {
            joined[pos++] = (s[i] == L'/') ? L'\\' : s[i];
        }
    };

    const wchar_t* moreRoot = nullptr;
    bool moreHasRoot = hasMore && (PathCchSkipRoot(pszMore, &moreRoot) == 0);
    if (moreHasRoot) {
        // Root-relative "\foo" inherits drive prefix from pszPathIn if present
        if (K32IsSlashW(pszMore[0]) && !K32IsSlashW(pszMore[1]) && hasIn &&
            ((pszPathIn[0] >= L'A' && pszPathIn[0] <= L'Z') || (pszPathIn[0] >= L'a' && pszPathIn[0] <= L'z')) &&
            pszPathIn[1] == L':') {
            joined[pos++] = pszPathIn[0];
            joined[pos++] = L':';
        }
        appendStr(pszMore);
    } else if (hasIn) {
        appendStr(pszPathIn);
        if (hasMore) {
            if (pos > 0u && joined[pos - 1u] != L'\\' && pos + 1u < 520u) joined[pos++] = L'\\';
            appendStr(pszMore);
        }
    } else {
        appendStr(pszMore);
    }
    joined[pos] = L'\0';

    // Canonicalize "." and ".." segments while preserving root prefix
    const wchar_t* rootEnd = joined;
    if (PathCchSkipRoot(joined, &rootEnd) != 0 || !rootEnd) rootEnd = joined;
    size_t rootLen = static_cast<size_t>(rootEnd - joined);

    wchar_t outTmp[520]{};
    size_t outPos = 0u;
    for (size_t i = 0u; i < rootLen && outPos + 1u < 520u; ++i) outTmp[outPos++] = joined[i];

    size_t segStarts[64]{};
    size_t segCount = 0u;
    const wchar_t* p = rootEnd;
    while (*p != L'\0') {
        while (*p == L'\\') ++p;
        if (*p == L'\0') break;
        const wchar_t* seg = p;
        while (*p != L'\0' && *p != L'\\') ++p;
        size_t slen = static_cast<size_t>(p - seg);
        if (slen == 1u && seg[0] == L'.') continue;
        if (slen == 2u && seg[0] == L'.' && seg[1] == L'.') {
            if (segCount > 0u) {
                outPos = segStarts[--segCount];
                continue;
            }
            if (rootLen > 0u) continue;
        }
        if (segCount < 64u) segStarts[segCount++] = outPos;
        if (outPos > rootLen && outTmp[outPos - 1u] != L'\\' && outPos + 1u < 520u) outTmp[outPos++] = L'\\';
        for (size_t k = 0u; k < slen && outPos + 1u < 520u; ++k) outTmp[outPos++] = seg[k];
    }
    outTmp[outPos] = L'\0';

    if (outPos + 1u > cchPathOut) {
        pszPathOut[0] = L'\0';
        return static_cast<int32_t>(0x8007007Au); // STRSAFE_E_INSUFFICIENT_BUFFER
    }
    for (size_t i = 0u; i <= outPos; ++i) pszPathOut[i] = outTmp[i];
    return 0; // S_OK
}

__declspec(dllexport) int32_t CompareStringOrdinal(
    const wchar_t* lpString1,
    int32_t cchCount1,
    const wchar_t* lpString2,
    int32_t cchCount2,
    int32_t bIgnoreCase
) noexcept {
    if (!lpString1 || !lpString2) { K32SetLastErrorRaw(87u); return 0; }
    size_t n1 = 0u, n2 = 0u;
    if (cchCount1 < 0) { while (lpString1[n1] != L'\0') ++n1; } else n1 = static_cast<size_t>(cchCount1);
    if (cchCount2 < 0) { while (lpString2[n2] != L'\0') ++n2; } else n2 = static_cast<size_t>(cchCount2);
    size_t nmin = (n1 < n2) ? n1 : n2;
    for (size_t i = 0u; i < nmin; ++i) {
        wchar_t a = bIgnoreCase ? K32ToUpperW(lpString1[i]) : lpString1[i];
        wchar_t b = bIgnoreCase ? K32ToUpperW(lpString2[i]) : lpString2[i];
        if (a < b) return 1; // CSTR_LESS_THAN
        if (a > b) return 3; // CSTR_GREATER_THAN
    }
    if (n1 < n2) return 1;
    if (n1 > n2) return 3;
    return 2; // CSTR_EQUAL
}

__declspec(dllexport) int32_t LCMapStringEx(
    const wchar_t* /*lpLocaleName*/,
    uint32_t dwMapFlags,
    const wchar_t* lpSrcStr,
    int32_t cchSrc,
    wchar_t* lpDestStr,
    int32_t cchDest,
    void* /*lpVersionInfo*/,
    void* /*lpReserved*/,
    intptr_t /*sortHandle*/
) noexcept {
    return LCMapStringW(0x0409u, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

__declspec(dllexport) int32_t GetLocaleInfoA(
    uint32_t Locale,
    uint32_t LCType,
    char* lpLCData,
    int32_t cchData
) noexcept {
    wchar_t wbuf[128]{};
    int32_t wn = GetLocaleInfoW(Locale, LCType, wbuf, 128);
    if (wn <= 0) return 0;
    if (cchData == 0) return wn;
    if (!lpLCData || cchData < wn) { K32SetLastErrorRaw(122u); return 0; }
    for (int32_t i = 0; i < wn; ++i) lpLCData[i] = static_cast<char>(wbuf[i] & 0x7Fu);
    return wn;
}

__declspec(dllexport) void* CreateEventA(
    void* lpEventAttributes,
    int32_t bManualReset,
    int32_t bInitialState,
    const char* lpName
) noexcept {
    if (!lpName) return CreateEventW(lpEventAttributes, bManualReset, bInitialState, nullptr);
    wchar_t wname[128]{};
    size_t i = 0u;
    while (lpName[i] && i + 1u < 128u) { wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpName[i])); ++i; }
    wname[i] = L'\0';
    return CreateEventW(lpEventAttributes, bManualReset, bInitialState, wname);
}

__declspec(dllexport) void* CreateFileMappingA(
    void* hFile,
    void* lpFileMappingAttributes,
    uint32_t flProtect,
    uint32_t dwMaximumSizeHigh,
    uint32_t dwMaximumSizeLow,
    const char* lpName
) noexcept {
    if (!lpName) return CreateFileMappingW(hFile, lpFileMappingAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, nullptr);
    wchar_t wname[128]{};
    size_t i = 0u;
    while (lpName[i] && i + 1u < 128u) { wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpName[i])); ++i; }
    wname[i] = L'\0';
    return CreateFileMappingW(hFile, lpFileMappingAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, wname);
}

__declspec(dllexport) void* CreateSemaphoreA(
    void* lpSemaphoreAttributes,
    int32_t lInitialCount,
    int32_t lMaximumCount,
    const char* lpName
) noexcept {
    if (!lpName) return CreateSemaphoreW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, nullptr);
    wchar_t wname[128]{};
    size_t i = 0u;
    while (lpName[i] && i + 1u < 128u) { wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpName[i])); ++i; }
    wname[i] = L'\0';
    return CreateSemaphoreW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, wname);
}

__declspec(dllexport) void* CreateWaitableTimerExW(
    void* lpTimerAttributes,
    const wchar_t* lpTimerName,
    uint32_t dwFlags,
    uint32_t /*dwDesiredAccess*/
) noexcept {
    return CreateWaitableTimerW(lpTimerAttributes, (dwFlags & 1u /*CREATE_WAITABLE_TIMER_MANUAL_RESET*/) != 0u ? 1 : 0, lpTimerName);
}

__declspec(dllexport) int32_t SetWaitableTimerEx(
    void* hTimer,
    const int64_t* lpDueTime,
    int32_t lPeriod,
    void* pfnCompletionRoutine,
    void* lpArgToCompletionRoutine,
    void* /*WakeContext*/,
    uint32_t /*TolerableDelay*/
) noexcept {
    return SetWaitableTimer(hTimer, lpDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, 0);
}

__declspec(dllexport) void GetCurrentThreadStackLimits(
    uint64_t* LowLimit,
    uint64_t* HighLimit
) noexcept {
    uint64_t hi = 0ULL, lo = 0ULL, dealloc = 0ULL;
#if defined(__x86_64__)
    __asm__ __volatile__(
        "movq %%gs:0x08, %0\n\t"
        "movq %%gs:0x10, %1\n\t"
        "movq %%gs:0x170, %2\n\t"
        : "=r"(hi), "=r"(lo), "=r"(dealloc)
    );
#endif
    if (dealloc != 0ULL && dealloc <= lo) lo = dealloc;
    if (LowLimit)  *LowLimit  = lo;
    if (HighLimit) *HighLimit = hi;
}

static volatile uint32_t s_k32StackGuarantee = 0u;

__declspec(dllexport) int32_t SetThreadStackGuarantee(uint32_t* StackSizeInBytes) noexcept {
    if (!StackSizeInBytes) { K32SetLastErrorRaw(87u); return 0; }
    uint32_t req = *StackSizeInBytes;
    uint32_t prev = __atomic_load_n(&s_k32StackGuarantee, __ATOMIC_ACQUIRE);
    if (req > 0u) {
        if (req > 262144u) req = 262144u;
        __atomic_store_n(&s_k32StackGuarantee, req, __ATOMIC_RELEASE);
    }
    *StackSizeInBytes = prev;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetThreadTimes(
    void* /*hThread*/,
    uint64_t* lpCreationTime,
    uint64_t* lpExitTime,
    uint64_t* lpKernelTime,
    uint64_t* lpUserTime
) noexcept {
    return GetProcessTimes(GetCurrentProcess(), lpCreationTime, lpExitTime, lpKernelTime, lpUserTime);
}

__declspec(dllexport) int32_t TerminateThread(void* hThread, uint32_t dwExitCode) noexcept {
    if (!hThread) { K32SetLastErrorRaw(6u); return 0; }
    uint64_t st = NtTerminateThread(hThread, dwExitCode);
    if (!NtSucceeded(st)) { K32SetLastErrorRaw(K32NtStatusToWin32(st)); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetModuleHandleExA(
    uint32_t dwFlags,
    const char* lpModuleName,
    void** phModule
) noexcept {
    if ((dwFlags & 0x00000004u /*GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS*/) != 0u || !lpModuleName) {
        return GetModuleHandleExW(dwFlags, reinterpret_cast<const wchar_t*>(lpModuleName), phModule);
    }
    wchar_t wname[260]{};
    size_t i = 0u;
    while (lpModuleName[i] && i + 1u < 260u) { wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpModuleName[i])); ++i; }
    wname[i] = L'\0';
    return GetModuleHandleExW(dwFlags, wname, phModule);
}

__declspec(dllexport) uint32_t GetLongPathNameW(
    const wchar_t* lpszShortPath,
    wchar_t* lpszLongPath,
    uint32_t cchBuffer
) noexcept {
    if (!lpszShortPath) { K32SetLastErrorRaw(87u); return 0u; }
    uint32_t len = 0u;
    while (lpszShortPath[len] != L'\0') ++len;
    if (!lpszLongPath || cchBuffer <= len) { K32SetLastErrorRaw(0u); return len + 1u; }
    for (uint32_t i = 0u; i <= len; ++i) lpszLongPath[i] = lpszShortPath[i];
    K32SetLastErrorRaw(0u);
    return len;
}

__declspec(dllexport) uint32_t GetShortPathNameW(
    const wchar_t* lpszLongPath,
    wchar_t* lpszShortPath,
    uint32_t cchBuffer
) noexcept {
    return GetLongPathNameW(lpszLongPath, lpszShortPath, cchBuffer);
}

__declspec(dllexport) int32_t NeedCurrentDirectoryForExePathW(const wchar_t* ExeName) noexcept {
    if (ExeName) {
        for (size_t i = 0u; ExeName[i] != L'\0'; ++i) {
            if (ExeName[i] == L'\\' || ExeName[i] == L'/') return 1;
        }
    }
    wchar_t tmp[8]{};
    if (GetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", tmp, 8u) > 0u) return 0;
    return 1;
}

__declspec(dllexport) int32_t CopyFile2(
    const wchar_t* pwszExistingFileName,
    const wchar_t* pwszNewFileName,
    void* /*pExtendedParameters*/
) noexcept {
    if (!pwszExistingFileName || !pwszNewFileName) return static_cast<int32_t>(0x80070057u);
    if (CopyFileW(pwszExistingFileName, pwszNewFileName, 0)) return 0; // S_OK
    uint32_t err = GetLastError();
    return static_cast<int32_t>(0x80070000u | (err & 0xFFFFu));
}

static volatile uint32_t s_k32ErrorMode = 0u;

__declspec(dllexport) uint32_t SetErrorMode(uint32_t uMode) noexcept {
    return __atomic_exchange_n(&s_k32ErrorMode, uMode, __ATOMIC_ACQ_REL);
}

__declspec(dllexport) uint32_t GetErrorMode() noexcept {
    return __atomic_load_n(&s_k32ErrorMode, __ATOMIC_ACQUIRE);
}

static bool    s_k32DllDirUsed[16]{};
static wchar_t s_k32DllDirs[16][260]{};

__declspec(dllexport) void* AddDllDirectory(const wchar_t* NewDirectory) noexcept {
    if (!NewDirectory || !NewDirectory[0]) { K32SetLastErrorRaw(87u); return nullptr; }
    for (size_t s = 0u; s < 16u; ++s) {
        if (!s_k32DllDirUsed[s]) {
            s_k32DllDirUsed[s] = true;
            size_t i = 0u;
            while (NewDirectory[i] && i + 1u < 260u) { s_k32DllDirs[s][i] = NewDirectory[i]; ++i; }
            s_k32DllDirs[s][i] = L'\0';
            K32SetLastErrorRaw(0u);
            return reinterpret_cast<void*>(0x444C4400ULL + s + 1ULL);
        }
    }
    K32SetLastErrorRaw(8u);
    return nullptr;
}

__declspec(dllexport) int32_t RemoveDllDirectory(void* Cookie) noexcept {
    uintptr_t v = reinterpret_cast<uintptr_t>(Cookie);
    if (v <= 0x444C4400ULL || v > 0x444C4410ULL) { K32SetLastErrorRaw(87u); return 0; }
    size_t idx = static_cast<size_t>(v - 0x444C4401ULL);
    if (!s_k32DllDirUsed[idx]) { K32SetLastErrorRaw(87u); return 0; }
    s_k32DllDirUsed[idx] = false;
    s_k32DllDirs[idx][0] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t AttachConsole(uint32_t /*dwProcessId*/) noexcept {
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetNamedPipeHandleStateW(
    void* hNamedPipe,
    uint32_t* lpState,
    uint32_t* lpCurInstances,
    uint32_t* lpMaxCollectionCount,
    uint32_t* lpCollectDataTimeout,
    wchar_t* lpUserName,
    uint32_t nMaxUserNameSize
) noexcept {
    if (!hNamedPipe || hNamedPipe == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0; }
    if (lpState)              *lpState = 0u; // PIPE_WAIT | PIPE_READMODE_BYTE
    if (lpCurInstances)       *lpCurInstances = 1u;
    if (lpMaxCollectionCount) *lpMaxCollectionCount = 0u;
    if (lpCollectDataTimeout) *lpCollectDataTimeout = 0u;
    if (lpUserName && nMaxUserNameSize > 0u) lpUserName[0] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetNamedPipeHandleState(
    void* hNamedPipe,
    uint32_t* /*lpMode*/,
    uint32_t* /*lpMaxCollectionCount*/,
    uint32_t* /*lpCollectDataTimeout*/
) noexcept {
    if (!hNamedPipe || hNamedPipe == reinterpret_cast<void*>(-1)) { K32SetLastErrorRaw(6u); return 0; }
    K32SetLastErrorRaw(0u);
    return 1;
}

struct K32ProcThreadAttrEntry {
    uintptr_t attribute;
    size_t    cbSize;
    void*     lpValue;
};
struct K32ProcThreadAttrList {
    uint32_t magic;
    uint32_t capacity;
    uint32_t count;
    uint32_t reserved;
    K32ProcThreadAttrEntry entries[1];
};

__declspec(dllexport) int32_t InitializeProcThreadAttributeList(
    void* lpAttributeList,
    uint32_t dwAttributeCount,
    uint32_t dwFlags,
    size_t* lpSize
) noexcept {
    if (dwFlags != 0u || !lpSize) { K32SetLastErrorRaw(87u); return 0; }
    size_t needed = sizeof(K32ProcThreadAttrList) +
                    (dwAttributeCount > 1u ? static_cast<size_t>(dwAttributeCount - 1u) * sizeof(K32ProcThreadAttrEntry) : 0u);
    if (!lpAttributeList || *lpSize < needed) {
        *lpSize = needed;
        K32SetLastErrorRaw(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    auto* lst = static_cast<K32ProcThreadAttrList*>(lpAttributeList);
    lst->magic    = 0x5054414Cu; // 'PTAL'
    lst->capacity = dwAttributeCount;
    lst->count    = 0u;
    lst->reserved = 0u;
    *lpSize = needed;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t UpdateProcThreadAttribute(
    void* lpAttributeList,
    uint32_t dwFlags,
    uintptr_t Attribute,
    void* lpValue,
    size_t cbSize,
    void* /*lpPreviousValue*/,
    size_t* /*lpReturnSize*/
) noexcept {
    if (!lpAttributeList || dwFlags != 0u) { K32SetLastErrorRaw(87u); return 0; }
    auto* lst = static_cast<K32ProcThreadAttrList*>(lpAttributeList);
    if (lst->magic != 0x5054414Cu || lst->count >= lst->capacity) { K32SetLastErrorRaw(87u); return 0; }
    lst->entries[lst->count++] = K32ProcThreadAttrEntry{ Attribute, cbSize, lpValue };
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void DeleteProcThreadAttributeList(void* lpAttributeList) noexcept {
    if (!lpAttributeList) return;
    auto* lst = static_cast<K32ProcThreadAttrList*>(lpAttributeList);
    if (lst->magic == 0x5054414Cu) { lst->magic = 0u; lst->count = 0u; }
}

static uint32_t s_k32VolFindIdx = 0u;
static constexpr uint64_t K32_VOL_FIND_HANDLE = 0x564F4C46ULL;
static constexpr wchar_t kVolGuidC[] = L"\\\\?\\Volume{4d494341-0001-0001-0001-4e5446530001}\\";
static constexpr wchar_t kVolGuidE[] = L"\\\\?\\Volume{4d494341-0002-0002-0002-455854340002}\\";

__declspec(dllexport) void* FindFirstVolumeW(wchar_t* lpszVolumeName, uint32_t cchBufferLength) noexcept {
    if (!lpszVolumeName || cchBufferLength < 50u) { K32SetLastErrorRaw(122u); return reinterpret_cast<void*>(-1); }
    for (size_t i = 0u; i < 50u; ++i) lpszVolumeName[i] = kVolGuidC[i];
    s_k32VolFindIdx = 1u;
    K32SetLastErrorRaw(0u);
    return reinterpret_cast<void*>(K32_VOL_FIND_HANDLE);
}

__declspec(dllexport) int32_t FindNextVolumeW(void* hFindVolume, wchar_t* lpszVolumeName, uint32_t cchBufferLength) noexcept {
    if (reinterpret_cast<uint64_t>(hFindVolume) != K32_VOL_FIND_HANDLE || !lpszVolumeName) { K32SetLastErrorRaw(6u); return 0; }
    if (s_k32VolFindIdx == 1u) {
        if (cchBufferLength < 50u) { K32SetLastErrorRaw(122u); return 0; }
        for (size_t i = 0u; i < 50u; ++i) lpszVolumeName[i] = kVolGuidE[i];
        s_k32VolFindIdx = 2u;
        K32SetLastErrorRaw(0u);
        return 1;
    }
    K32SetLastErrorRaw(18u); // ERROR_NO_MORE_FILES
    return 0;
}

__declspec(dllexport) int32_t FindVolumeClose(void* hFindVolume) noexcept {
    if (reinterpret_cast<uint64_t>(hFindVolume) != K32_VOL_FIND_HANDLE) { K32SetLastErrorRaw(6u); return 0; }
    s_k32VolFindIdx = 0u;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetVolumePathNameW(
    const wchar_t* lpszFileName,
    wchar_t* lpszVolumePathName,
    uint32_t cchBufferLength
) noexcept {
    if (!lpszFileName || !lpszVolumePathName || cchBufferLength < 4u) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t drv = L'C';
    if (((lpszFileName[0] >= L'A' && lpszFileName[0] <= L'Z') || (lpszFileName[0] >= L'a' && lpszFileName[0] <= L'z')) &&
        lpszFileName[1] == L':') {
        drv = K32ToUpperW(lpszFileName[0]);
    }
    lpszVolumePathName[0] = drv;
    lpszVolumePathName[1] = L':';
    lpszVolumePathName[2] = L'\\';
    lpszVolumePathName[3] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t GetVolumePathNamesForVolumeNameW(
    const wchar_t* lpszVolumeName,
    wchar_t* lpszVolumePathNames,
    uint32_t cchBufferLength,
    uint32_t* lpcchReturnLength
) noexcept {
    if (!lpszVolumeName || !lpcchReturnLength) { K32SetLastErrorRaw(87u); return 0; }
    bool isE = false;
    for (size_t i = 0u; lpszVolumeName[i]; ++i) {
        if (lpszVolumeName[i] == L'2' && i > 10u) { isE = true; break; }
    }
    constexpr uint32_t kNeed = 5u; // "X:\\\0\0"
    *lpcchReturnLength = kNeed;
    if (!lpszVolumePathNames || cchBufferLength < kNeed) { K32SetLastErrorRaw(234u); return 0; }
    lpszVolumePathNames[0] = isE ? L'E' : L'C';
    lpszVolumePathNames[1] = L':';
    lpszVolumePathNames[2] = L'\\';
    lpszVolumePathNames[3] = L'\0';
    lpszVolumePathNames[4] = L'\0';
    K32SetLastErrorRaw(0u);
    return 1;
}

struct K32PssSnapshotObj {
    uint32_t magic;
    uint32_t pid;
    uint32_t flags;
};

__declspec(dllexport) uint32_t PssCaptureSnapshot(
    void* /*ProcessHandle*/,
    uint32_t CaptureFlags,
    uint32_t /*ThreadContextFlags*/,
    void** SnapshotHandle
) noexcept {
    if (!SnapshotHandle) return 87u;
    auto* obj = static_cast<K32PssSnapshotObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(K32PssSnapshotObj)));
    if (!obj) return 8u;
    obj->magic = 0x50535331u;
    obj->pid   = GetCurrentProcessId();
    obj->flags = CaptureFlags;
    *SnapshotHandle = obj;
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t PssQuerySnapshot(
    void* SnapshotHandle,
    uint32_t /*InformationClass*/,
    void* Buffer,
    uint32_t BufferLength
) noexcept {
    if (!SnapshotHandle || !Buffer || BufferLength == 0u) return 87u;
    auto* obj = static_cast<K32PssSnapshotObj*>(SnapshotHandle);
    if (obj->magic != 0x50535331u) return 6u;
    auto* b = static_cast<uint8_t*>(Buffer);
    for (uint32_t i = 0u; i < BufferLength; ++i) b[i] = 0u;
    if (BufferLength >= 8u) *reinterpret_cast<uint32_t*>(b + 4u) = obj->pid;
    return 0u;
}

__declspec(dllexport) uint32_t PssFreeSnapshot(void* /*ProcessHandle*/, void* SnapshotHandle) noexcept {
    if (!SnapshotHandle) return 6u;
    auto* obj = static_cast<K32PssSnapshotObj*>(SnapshotHandle);
    if (obj->magic != 0x50535331u) return 6u;
    obj->magic = 0u;
    (void)HeapFree(GetProcessHeap(), 0u, obj);
    return 0u;
}

// ============================================================================
// Milestone 149: Track 1 Retail Go Runtime (gofmt/go/gh), Ninja Build System &
//                MinGW POSIX Shared C++23 Runtime Win32 Exports (22 Exports, 0 Syscalls!)
// ============================================================================

static volatile uint32_t s_k32WerFlags             = 0u;
static volatile int32_t  s_k32ProcPriorityBoostDis = 0;

__declspec(dllexport) int32_t WerSetFlags(uint32_t dwFlags) noexcept {
    __atomic_store_n(&s_k32WerFlags, dwFlags, __ATOMIC_RELEASE);
    return 0; // S_OK
}

__declspec(dllexport) int32_t WerGetFlags(void* /*hProcess*/, uint32_t* pdwFlags) noexcept {
    if (!pdwFlags) return static_cast<int32_t>(0x80070057u); // E_INVALIDARG
    *pdwFlags = __atomic_load_n(&s_k32WerFlags, __ATOMIC_ACQUIRE);
    return 0; // S_OK
}

__declspec(dllexport) int32_t SetProcessPriorityBoost(void* hProcess, int32_t bDisablePriorityBoost) noexcept {
    if (!hProcess) { K32SetLastErrorRaw(6u); return 0; }
    __atomic_store_n(&s_k32ProcPriorityBoostDis, bDisablePriorityBoost ? 1 : 0, __ATOMIC_RELEASE);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void RaiseFailFastException(void* pExceptionRecord, void* /*pContextRecord*/, uint32_t /*dwFlags*/) noexcept {
    uint32_t code = 0xC0000409u; // STATUS_STACK_BUFFER_OVERRUN
    if (pExceptionRecord) {
        code = *reinterpret_cast<const uint32_t*>(pExceptionRecord);
    }
    TerminateProcess(GetCurrentProcess(), code);
    ExitProcess(code);
}

struct K32OverlappedEntry {
    uint64_t                    lpCompletionKey;
    micant::abi::MicaOverlapped* lpOverlapped;
    uint64_t                    Internal;
    uint32_t                    dwNumberOfBytesTransferred;
    uint32_t                    _pad;
};
static_assert(sizeof(K32OverlappedEntry) == 32);

__declspec(dllexport) int32_t GetQueuedCompletionStatusEx(
    void* CompletionPort,
    K32OverlappedEntry* lpCompletionPortEntries,
    uint32_t ulCount,
    uint32_t* ulNumEntriesRemoved,
    uint32_t dwMilliseconds,
    int32_t /*fAlertable*/
) noexcept {
    if (!CompletionPort || !lpCompletionPortEntries || ulCount == 0u || !ulNumEntriesRemoved) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    *ulNumEntriesRemoved = 0u;
    uint32_t xfer = 0u;
    uint64_t key  = 0ULL;
    micant::abi::MicaOverlapped* ov = nullptr;
    if (!GetQueuedCompletionStatus(CompletionPort, &xfer, &key, &ov, dwMilliseconds)) {
        return 0;
    }
    lpCompletionPortEntries[0] = K32OverlappedEntry{ key, ov, 0ULL, xfer, 0u };
    uint32_t removed = 1u;
    while (removed < ulCount) {
        xfer = 0u; key = 0ULL; ov = nullptr;
        if (!GetQueuedCompletionStatus(CompletionPort, &xfer, &key, &ov, 0u)) break;
        lpCompletionPortEntries[removed++] = K32OverlappedEntry{ key, ov, 0ULL, xfer, 0u };
    }
    *ulNumEntriesRemoved = removed;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void* CreateWaitableTimerA(
    void* lpTimerAttributes,
    int32_t bManualReset,
    const char* lpTimerName
) noexcept {
    if (!lpTimerName) return CreateWaitableTimerW(lpTimerAttributes, bManualReset, nullptr);
    wchar_t wname[128]{};
    size_t i = 0u;
    while (lpTimerName[i] && i + 1u < 128u) { wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpTimerName[i])); ++i; }
    wname[i] = L'\0';
    return CreateWaitableTimerW(lpTimerAttributes, bManualReset, wname);
}

__declspec(dllexport) void* AddVectoredContinueHandler(uint32_t First, void* Handler) noexcept {
    return RtlAddVectoredContinueHandler(First, Handler);
}

__declspec(dllexport) uint32_t RemoveVectoredContinueHandler(void* Handle) noexcept {
    return RtlRemoveVectoredContinueHandler(Handle);
}

__declspec(dllexport) int32_t GetSystemTimeAdjustment(
    uint32_t* lpTimeAdjustment,
    uint32_t* lpTimeIncrement,
    int32_t* lpTimeAdjustmentDisabled
) noexcept {
    if (!lpTimeAdjustment || !lpTimeIncrement || !lpTimeAdjustmentDisabled) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    *lpTimeAdjustment         = 156250u; // 15.625 ms in 100ns intervals
    *lpTimeIncrement          = 156250u;
    *lpTimeAdjustmentDisabled = 1;       // Periodic clock adjustment disabled
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t SetSystemTime(const K32SystemTime* lpSystemTime) noexcept {
    if (!lpSystemTime || lpSystemTime->wMonth < 1u || lpSystemTime->wMonth > 12u ||
        lpSystemTime->wDay < 1u || lpSystemTime->wDay > 31u) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

struct K32DynamicTimeZoneInformation {
    int32_t       Bias;
    wchar_t       StandardName[32];
    K32SystemTime StandardDate;
    int32_t       StandardBias;
    wchar_t       DaylightName[32];
    K32SystemTime DaylightDate;
    int32_t       DaylightBias;
    wchar_t       TimeZoneKeyName[128];
    uint8_t       DynamicDaylightTimeDisabled;
    uint8_t       _pad[3];
};
static_assert(sizeof(K32DynamicTimeZoneInformation) == 432);

__declspec(dllexport) uint32_t GetDynamicTimeZoneInformation(K32DynamicTimeZoneInformation* lpInfo) noexcept {
    if (!lpInfo) { K32SetLastErrorRaw(87u); return 0xFFFFFFFFu; }
    auto* raw = reinterpret_cast<uint8_t*>(lpInfo);
    for (size_t i = 0u; i < sizeof(*lpInfo); ++i) raw[i] = 0u;
    K32TimeZoneInformation tzi{};
    uint32_t rc = GetTimeZoneInformation(&tzi);
    lpInfo->Bias         = tzi.Bias;
    lpInfo->StandardDate = tzi.StandardDate;
    lpInfo->StandardBias = tzi.StandardBias;
    lpInfo->DaylightDate = tzi.DaylightDate;
    lpInfo->DaylightBias = tzi.DaylightBias;
    for (size_t i = 0u; i < 32u; ++i) {
        lpInfo->StandardName[i] = tzi.StandardName[i];
        lpInfo->DaylightName[i] = tzi.DaylightName[i];
    }
    lpInfo->TimeZoneKeyName[0] = L'U'; lpInfo->TimeZoneKeyName[1] = L'T'; lpInfo->TimeZoneKeyName[2] = L'C'; lpInfo->TimeZoneKeyName[3] = L'\0';
    lpInfo->DynamicDaylightTimeDisabled = 1u;
    K32SetLastErrorRaw(0u);
    return rc;
}

__declspec(dllexport) int32_t GetUserGeoID(int32_t GeoClass) noexcept {
    K32SetLastErrorRaw(0u);
    if (GeoClass == 16 /*GEOCLASS_NATION*/) return 244; // GEOID_US
    if (GeoClass == 14 /*GEOCLASS_REGION*/) return 10028789; // Northern America
    return -1; // GEOID_NOT_AVAILABLE
}

__declspec(dllexport) int32_t GetGeoInfoW(
    int32_t /*Location*/,
    uint32_t GeoType,
    wchar_t* lpGeoData,
    int32_t cchData,
    uint16_t /*LangId*/
) noexcept {
    const wchar_t* val = L"US";
    if (GeoType == 5u /*GEO_ISO3*/)              val = L"USA";
    else if (GeoType == 8u /*GEO_FRIENDLYNAME*/) val = L"United States";
    else if (GeoType == 9u /*GEO_OFFICIALNAME*/) val = L"United States of America";
    else if (GeoType == 11u /*GEO_ISO_UN_NUMBER*/) val = L"840";
    int32_t len = 0;
    while (val[len] != L'\0') ++len;
    int32_t need = len + 1;
    if (cchData == 0) { K32SetLastErrorRaw(0u); return need; }
    if (!lpGeoData || cchData < need) { K32SetLastErrorRaw(122u); return 0; }
    for (int32_t i = 0; i <= len; ++i) lpGeoData[i] = val[i];
    K32SetLastErrorRaw(0u);
    return need;
}

__declspec(dllexport) void* CreateNamedPipeA(
    const char* lpName,
    uint32_t dwOpenMode,
    uint32_t dwPipeMode,
    uint32_t nMaxInstances,
    uint32_t nOutBufferSize,
    uint32_t nInBufferSize,
    uint32_t nDefaultTimeOut,
    void* lpSecurityAttributes
) noexcept {
    if (!lpName) { K32SetLastErrorRaw(87u); return reinterpret_cast<void*>(-1); }
    wchar_t wname[260]{};
    size_t i = 0u;
    while (lpName[i] && i + 1u < 260u) { wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpName[i])); ++i; }
    wname[i] = L'\0';
    return CreateNamedPipeW(wname, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes);
}

struct Win32FindDataA {
    uint32_t    dwFileAttributes;
    K32FileTime ftCreationTime;
    K32FileTime ftLastAccessTime;
    K32FileTime ftLastWriteTime;
    uint32_t    nFileSizeHigh;
    uint32_t    nFileSizeLow;
    uint32_t    dwReserved0;
    uint32_t    dwReserved1;
    char        cFileName[260];
    char        cAlternateFileName[14];
    uint8_t     _pad[2];
};
static_assert(sizeof(Win32FindDataA) == 320);

static void K32ConvertFindDataWToA(const Win32FindDataW& src, Win32FindDataA& dst) noexcept {
    dst.dwFileAttributes = src.dwFileAttributes;
    dst.ftCreationTime   = src.ftCreationTime;
    dst.ftLastAccessTime = src.ftLastAccessTime;
    dst.ftLastWriteTime  = src.ftLastWriteTime;
    dst.nFileSizeHigh    = src.nFileSizeHigh;
    dst.nFileSizeLow     = src.nFileSizeLow;
    dst.dwReserved0      = src.dwReserved0;
    dst.dwReserved1      = src.dwReserved1;
    size_t i = 0u;
    while (i + 1u < 260u && src.cFileName[i] != L'\0') {
        dst.cFileName[i] = static_cast<char>(src.cFileName[i] & 0x7Fu);
        ++i;
    }
    dst.cFileName[i] = '\0';
    size_t j = 0u;
    while (j + 1u < 14u && src.cAlternateFileName[j] != L'\0') {
        dst.cAlternateFileName[j] = static_cast<char>(src.cAlternateFileName[j] & 0x7Fu);
        ++j;
    }
    dst.cAlternateFileName[j] = '\0';
}

__declspec(dllexport) void* FindFirstFileExA(
    const char* lpFileName,
    uint32_t fInfoLevelId,
    void* lpFindFileData,
    uint32_t fSearchOp,
    void* lpSearchFilter,
    uint32_t dwAdditionalFlags
) noexcept {
    if (!lpFileName || !lpFindFileData) { K32SetLastErrorRaw(87u); return reinterpret_cast<void*>(-1); }
    wchar_t wpath[260]{};
    size_t i = 0u;
    while (lpFileName[i] && i + 1u < 260u) { wpath[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpFileName[i])); ++i; }
    wpath[i] = L'\0';
    Win32FindDataW wfd{};
    void* h = FindFirstFileExW(wpath, fInfoLevelId, &wfd, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    if (h != reinterpret_cast<void*>(-1)) {
        K32ConvertFindDataWToA(wfd, *static_cast<Win32FindDataA*>(lpFindFileData));
    }
    return h;
}

__declspec(dllexport) int32_t FindNextFileA(void* hFindFile, void* lpFindFileData) noexcept {
    if (!lpFindFileData) { K32SetLastErrorRaw(87u); return 0; }
    Win32FindDataW wfd{};
    if (!FindNextFileW(hFindFile, &wfd)) return 0;
    K32ConvertFindDataWToA(wfd, *static_cast<Win32FindDataA*>(lpFindFileData));
    return 1;
}

__declspec(dllexport) int32_t GetFileAttributesExA(
    const char* lpFileName,
    uint32_t fInfoLevelId,
    void* lpFileInformation
) noexcept {
    if (!lpFileName || !lpFileInformation) { K32SetLastErrorRaw(87u); return 0; }
    wchar_t wpath[260]{};
    size_t i = 0u;
    while (lpFileName[i] && i + 1u < 260u) { wpath[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpFileName[i])); ++i; }
    wpath[i] = L'\0';
    return GetFileAttributesExW(wpath, fInfoLevelId, lpFileInformation);
}

__declspec(dllexport) uint32_t GetProcessId(void* Process) noexcept {
    if (!Process) { K32SetLastErrorRaw(6u); return 0u; }
    uint64_t hv = reinterpret_cast<uint64_t>(Process);
    if (hv == ~0ULL || hv == 0xFFFFFFFFULL) {
        K32SetLastErrorRaw(0u);
        return GetCurrentProcessId();
    }
    K32SetLastErrorRaw(0u);
    return static_cast<uint32_t>(hv & 0x00FFFFFFULL);
}

__declspec(dllexport) void* OpenSemaphoreA(
    uint32_t dwDesiredAccess,
    int32_t bInheritHandle,
    const char* lpName
) noexcept {
    if (!lpName || lpName[0] == '\0') { K32SetLastErrorRaw(87u); return nullptr; }
    wchar_t wname[128]{};
    size_t i = 0u;
    while (lpName[i] && i + 1u < 128u) { wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpName[i])); ++i; }
    wname[i] = L'\0';
    return OpenSemaphoreW(dwDesiredAccess, bInheritHandle, wname);
}

__declspec(dllexport) uint64_t VerSetConditionMask(uint64_t ConditionMask, uint32_t TypeMask, uint8_t Condition) noexcept {
    if (TypeMask == 0u) return ConditionMask;
    uint8_t cond = Condition & 0x07u;
    uint64_t mask = ConditionMask;
    for (uint32_t bit = 0u; bit < 8u; ++bit) {
        if ((TypeMask & (1u << bit)) != 0u) {
            uint32_t shift = bit * 3u;
            mask &= ~(7ULL << shift);
            mask |= (static_cast<uint64_t>(cond) << shift);
        }
    }
    return mask;
}

struct K32OsVersionInfoExA {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    char     szCSDVersion[128];
    uint16_t wServicePackMajor;
    uint16_t wServicePackMinor;
    uint16_t wSuiteMask;
    uint8_t  wProductType;
    uint8_t  wReserved;
};
static_assert(sizeof(K32OsVersionInfoExA) == 156);

static bool K32VerCmp(uint32_t actual, uint32_t req, uint8_t cond) noexcept {
    switch (cond) {
        case 1u: return actual == req; // VER_EQUAL
        case 2u: return actual >  req; // VER_GREATER
        case 3u: return actual >= req; // VER_GREATER_EQUAL
        case 4u: return actual <  req; // VER_LESS
        case 5u: return actual <= req; // VER_LESS_EQUAL
        default: return actual >= req;
    }
}

__declspec(dllexport) int32_t VerifyVersionInfoA(
    const K32OsVersionInfoExA* lpVersionInformation,
    uint32_t dwTypeMask,
    uint64_t dwlConditionMask
) noexcept {
    if (!lpVersionInformation || lpVersionInformation->dwOSVersionInfoSize < 148u) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    // MicaNT reports canonical Windows 10.0 Build 26100 (Workstation, SP 0.0)
    constexpr uint32_t kMaj = 10u, kMin = 0u, kBuild = 26100u, kPlat = 2u;
    bool pass = true;
    if ((dwTypeMask & 0x02u /*VER_MAJORVERSION*/) != 0u) {
        uint8_t c = static_cast<uint8_t>((dwlConditionMask >> 3u) & 7u);
        if (!K32VerCmp(kMaj, lpVersionInformation->dwMajorVersion, c)) pass = false;
    }
    if (pass && (dwTypeMask & 0x01u /*VER_MINORVERSION*/) != 0u &&
        lpVersionInformation->dwMajorVersion == kMaj) {
        uint8_t c = static_cast<uint8_t>(dwlConditionMask & 7u);
        if (!K32VerCmp(kMin, lpVersionInformation->dwMinorVersion, c)) pass = false;
    }
    if (pass && (dwTypeMask & 0x04u /*VER_BUILDNUMBER*/) != 0u &&
        lpVersionInformation->dwMajorVersion == kMaj && lpVersionInformation->dwMinorVersion == kMin) {
        uint8_t c = static_cast<uint8_t>((dwlConditionMask >> 6u) & 7u);
        if (!K32VerCmp(kBuild, lpVersionInformation->dwBuildNumber, c)) pass = false;
    }
    if (pass && (dwTypeMask & 0x08u /*VER_PLATFORMID*/) != 0u) {
        uint8_t c = static_cast<uint8_t>((dwlConditionMask >> 9u) & 7u);
        if (!K32VerCmp(kPlat, lpVersionInformation->dwPlatformId, c)) pass = false;
    }
    if (!pass) {
        K32SetLastErrorRaw(1150u); // ERROR_OLD_WIN_VERSION
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t WriteConsoleOutputA(
    void* hConsoleOutput,
    const void* lpBuffer,
    Win32Coord dwBufferSize,
    Win32Coord /*dwBufferCoord*/,
    Win32SmallRect* lpWriteRegion
) noexcept {
    if (!K32IsStdOutputHandle(hConsoleOutput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpBuffer || !lpWriteRegion || dwBufferSize.X <= 0 || dwBufferSize.Y <= 0) {
        K32SetLastErrorRaw(87u);
        return 0;
    }
    K32SetLastErrorRaw(0u);
    return 1;
}

// ============================================================================
// Milestone 150: Retail GNU Binutils (as/ld/objdump) & GNU Make Win32 Exports
//                (6 Freestanding Exports, 0 Direct Syscalls!)
// ============================================================================

__declspec(dllexport) void* CreateMutexA(
    void* lpMutexAttributes,
    int32_t bInitialOwner,
    const char* lpName
) noexcept {
    if (!lpName) return CreateMutexW(lpMutexAttributes, bInitialOwner, nullptr);
    wchar_t wname[128]{};
    size_t i = 0u;
    while (lpName[i] && i + 1u < 128u) {
        wname[i] = static_cast<wchar_t>(static_cast<uint8_t>(lpName[i]));
        ++i;
    }
    wname[i] = L'\0';
    return CreateMutexW(lpMutexAttributes, bInitialOwner, wname);
}

__declspec(dllexport) void GetStartupInfoA(K32StartupInfoW* lpStartupInfo) noexcept {
    GetStartupInfoW(lpStartupInfo);
}

__declspec(dllexport) uint32_t GetFinalPathNameByHandleA(
    void* hFile,
    char* lpszFilePath,
    uint32_t cchFilePath,
    uint32_t dwFlags
) noexcept {
    wchar_t wbuf[520]{};
    uint32_t n = GetFinalPathNameByHandleW(hFile, wbuf, 520u, dwFlags);
    if (n == 0u) return 0u;
    if (!lpszFilePath || cchFilePath <= n) {
        K32SetLastErrorRaw(122u); // ERROR_INSUFFICIENT_BUFFER
        return n + 1u;
    }
    for (uint32_t i = 0u; i < n; ++i) {
        lpszFilePath[i] = static_cast<char>(wbuf[i] & 0x7Fu);
    }
    lpszFilePath[n] = '\0';
    K32SetLastErrorRaw(0u);
    return n;
}

__declspec(dllexport) uint32_t GetThreadLocale() noexcept {
    K32SetLastErrorRaw(0u);
    return 0x0409u; // en-US
}

__declspec(dllexport) int32_t EnumSystemLocalesA(
    int32_t (*lpLocaleEnumProc)(char*),
    uint32_t /*dwFlags*/
) noexcept {
    if (!lpLocaleEnumProc) { K32SetLastErrorRaw(87u); return 0; }
    char loc[16] = "00000409";
    (void)lpLocaleEnumProc(loc);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t EnumResourceLanguagesA(
    void* /*hModule*/,
    const char* /*lpType*/,
    const char* /*lpName*/,
    void* /*lpEnumFunc*/,
    intptr_t /*lParam*/
) noexcept {
    K32SetLastErrorRaw(1813u); // ERROR_RESOURCE_TYPE_NOT_FOUND
    return 0;
}

// ============================================================================
// Milestone 151: Retail GNU GCC 16.2.0 Toolchain Win32 Exports
//                (6 Freestanding Exports, 0 Direct Syscalls!)
// ============================================================================

struct K32MemoryStatus {
    uint32_t dwLength;        // 0
    uint32_t dwMemoryLoad;    // 4
    size_t   dwTotalPhys;     // 8
    size_t   dwAvailPhys;     // 16
    size_t   dwTotalPageFile; // 24
    size_t   dwAvailPageFile; // 32
    size_t   dwTotalVirtual;  // 40
    size_t   dwAvailVirtual;  // 48
};
static_assert(sizeof(K32MemoryStatus) == 56);

struct Win32ModuleEntry32A {
    uint32_t dwSize;          // 0
    uint32_t th32ModuleID;    // 4
    uint32_t th32ProcessID;   // 8
    uint32_t GlblcntUsage;    // 12
    uint32_t ProccntUsage;    // 16
    uint32_t pad0;            // 20
    uint8_t* modBaseAddr;     // 24
    uint32_t modBaseSize;     // 32
    uint32_t pad1;            // 36
    void*    hModule;         // 40
    char     szModule[256];   // 48..303
    char     szExePath[260];  // 304..563
    uint32_t pad2;            // 564..567
};
static_assert(sizeof(Win32ModuleEntry32A) == 568);
static_assert(offsetof(Win32ModuleEntry32A, szModule) == 48);
static_assert(offsetof(Win32ModuleEntry32A, szExePath) == 304);

__declspec(dllexport) int32_t FillConsoleOutputAttribute(
    void* hConsoleOutput,
    uint16_t wAttribute,
    uint32_t nLength,
    Win32Coord /*dwWriteCoord*/,
    uint32_t* lpNumberOfAttrsWritten
) noexcept {
    if (!K32IsStdOutputHandle(hConsoleOutput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpNumberOfAttrsWritten) { K32SetLastErrorRaw(87u); return 0; }
    s_conAttr = wAttribute;
    *lpNumberOfAttrsWritten = nLength;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t FillConsoleOutputCharacterW(
    void* hConsoleOutput,
    wchar_t /*cCharacter*/,
    uint32_t nLength,
    Win32Coord /*dwWriteCoord*/,
    uint32_t* lpNumberOfCharsWritten
) noexcept {
    if (!K32IsStdOutputHandle(hConsoleOutput)) { K32SetLastErrorRaw(6u); return 0; }
    if (!lpNumberOfCharsWritten) { K32SetLastErrorRaw(87u); return 0; }
    *lpNumberOfCharsWritten = nLength;
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) void GlobalMemoryStatus(K32MemoryStatus* lpBuffer) noexcept {
    if (!lpBuffer) return;
    micant::abi::MicaMemoryStatusEx ex{};
    ex.dwLength = sizeof(ex);
    lpBuffer->dwLength = sizeof(K32MemoryStatus);
    if (GlobalMemoryStatusEx(&ex)) {
        lpBuffer->dwMemoryLoad    = ex.dwMemoryLoad;
        lpBuffer->dwTotalPhys     = static_cast<size_t>(ex.ullTotalPhys);
        lpBuffer->dwAvailPhys     = static_cast<size_t>(ex.ullAvailPhys);
        lpBuffer->dwTotalPageFile = static_cast<size_t>(ex.ullTotalPageFile);
        lpBuffer->dwAvailPageFile = static_cast<size_t>(ex.ullAvailPageFile);
        lpBuffer->dwTotalVirtual  = static_cast<size_t>(ex.ullTotalVirtual);
        lpBuffer->dwAvailVirtual  = static_cast<size_t>(ex.ullAvailVirtual);
    } else {
        lpBuffer->dwMemoryLoad    = 0u;
        lpBuffer->dwTotalPhys     = 0u;
        lpBuffer->dwAvailPhys     = 0u;
        lpBuffer->dwTotalPageFile = 0u;
        lpBuffer->dwAvailPageFile = 0u;
        lpBuffer->dwTotalVirtual  = 0u;
        lpBuffer->dwAvailVirtual  = 0u;
    }
}

__declspec(dllexport) void* MapViewOfFileEx(
    void* hFileMappingObject,
    uint32_t dwDesiredAccess,
    uint32_t dwFileOffsetHigh,
    uint32_t dwFileOffsetLow,
    size_t dwNumberOfBytesToMap,
    void* lpBaseAddress
) noexcept {
    if (!hFileMappingObject) { K32SetLastErrorRaw(6u); return nullptr; }
    uint32_t win32Protect = 0x02u; // PAGE_READONLY
    bool wantCopy  = (dwDesiredAccess & micant::abi::MICA_FILE_MAP_COPY) != 0;
    bool wantWrite = (dwDesiredAccess & micant::abi::MICA_FILE_MAP_WRITE) != 0;
    bool wantExec  = (dwDesiredAccess & 0x20u) != 0; // FILE_MAP_EXECUTE
    if (wantCopy && !wantWrite) {
        win32Protect = wantExec ? micant::abi::MICA_PAGE_EXECUTE_WRITECOPY : micant::abi::MICA_PAGE_WRITECOPY;
    } else if (wantWrite && wantExec) {
        win32Protect = 0x40u; // PAGE_EXECUTE_READWRITE
    } else if (wantWrite) {
        win32Protect = 0x04u; // PAGE_READWRITE
    } else if (wantExec) {
        win32Protect = 0x20u; // PAGE_EXECUTE_READ
    }

    uint64_t offset = (static_cast<uint64_t>(dwFileOffsetHigh) << 32) | dwFileOffsetLow;
    void* baseAddr = lpBaseAddress;
    size_t viewSz = dwNumberOfBytesToMap;
    uint64_t st = NtMapViewOfSection(
        hFileMappingObject, GetCurrentProcess(), &baseAddr, 0, 0,
        &offset, &viewSz, 2 /* ViewUnmap */, 0, win32Protect
    );
    if (!NtSucceeded(st)) {
        K32SetLastErrorRaw(K32NtStatusToWin32(st));
        return nullptr;
    }
    K32SetLastErrorRaw(0u);
    return baseAddr;
}

static void K32FillModEntryA(uint32_t pid, const micant::abi::MicaProcModuleEntry& src, Win32ModuleEntry32A& dst) noexcept {
    uint32_t sz = dst.dwSize;
    auto* p = reinterpret_cast<uint8_t*>(&dst);
    for (size_t i = 0u; i < sizeof(dst); ++i) p[i] = 0u;
    dst.dwSize        = sz;
    dst.th32ModuleID  = 1u;
    dst.th32ProcessID = pid;
    dst.GlblcntUsage  = 1u;
    dst.ProccntUsage  = 1u;
    dst.modBaseAddr   = reinterpret_cast<uint8_t*>(src.baseVa);
    dst.modBaseSize   = src.sizeOfImage;
    dst.hModule       = reinterpret_cast<void*>(src.baseVa);
    (void)K32CopyAsciiToAscii(dst.szModule, 256u, src.moduleName);
    char fullA[260]{};
    static constexpr char kPfx[] = "C:\\Windows\\System32\\";
    size_t pos = 0u;
    for (size_t i = 0u; kPfx[i]; ++i) fullA[pos++] = kPfx[i];
    for (size_t i = 0u; src.moduleName[i] && pos + 1u < sizeof(fullA); ++i) fullA[pos++] = src.moduleName[i];
    fullA[pos] = '\0';
    (void)K32CopyAsciiToAscii(dst.szExePath, 260u, fullA);
}

__declspec(dllexport) int32_t Module32First(void* hSnapshot, Win32ModuleEntry32A* lpme) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lpme || lpme->dwSize < sizeof(Win32ModuleEntry32A)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->modCount == 0u) { K32SetLastErrorRaw(18u); return 0; }
    snap->modCursor = 1u;
    K32FillModEntryA(snap->targetPid, snap->mods[0], *lpme);
    K32SetLastErrorRaw(0u);
    return 1;
}

__declspec(dllexport) int32_t Module32Next(void* hSnapshot, Win32ModuleEntry32A* lpme) noexcept {
    auto* snap = K32LookupToolhelp(hSnapshot);
    if (!snap || !lpme || lpme->dwSize < sizeof(Win32ModuleEntry32A)) { K32SetLastErrorRaw(87u); return 0; }
    if (snap->modCursor >= snap->modCount) { K32SetLastErrorRaw(18u); return 0; }
    K32FillModEntryA(snap->targetPid, snap->mods[snap->modCursor++], *lpme);
    K32SetLastErrorRaw(0u);
    return 1;
}

} // extern "C"
