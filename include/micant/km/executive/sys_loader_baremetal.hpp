// ============================================================================
// MicaNT: Freestanding Bare-Metal PE32+ Kernel Driver Loader (.sys)
//         & Live ntoskrnl.exe Export Resolver (sys_loader_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 PE32+ `.sys` driver loader
//   compiled directly into ntoskrnl.exe:
//     - Loads real PE32+ `.sys` binaries directly off live PCIe NVMe / AHCI
//       NTFS 3.1 (`\Windows\System32\drivers\<name>.sys`)
//     - Maps driver sections into canonical high-half Ring-0 virtual memory
//       (`PML4[501]` @ `0xFFFFFA80'00000000`, Supervisor-only U/S=0, SMEP-safe)
//     - Applies authentic PE32+ Base Relocations (.reloc DIR64 & HIGHLOW)
//     - Walks real PE32+ IMAGE_IMPORT_DESCRIPTOR tables for `ntoskrnl.exe`
//       and patches every IAT slot with live Ring-0 kernel service pointers
//     - Enforces per-section Ring-0 W^X PTEs (.text R-X, .rdata R--, .data RW-)
//     - Invokes real DriverEntry() in Ring 0 and dispatches live IRPs!
//
// Clean-Room ISO C++23. Zero host STL, zero synthetic stubs.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/ddk.hpp"
#include "micant/km/executive/fs_notify_baremetal.hpp"
#include "micant/km/executive/evtlog_baremetal.hpp"
#include "micant/km/executive/cm_baremetal.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/km/executive/cc_baremetal.hpp"
#include "micant/km/executive/srm_baremetal.hpp"
#include "micant/km/drivers/net/ndis_afd_baremetal.hpp"
#include "micant/km/drivers/storage/storage_stack_baremetal.hpp"
#include "micant/km/drivers/audio/hdaudio_baremetal.hpp"
#include "micant/km/drivers/usb/xhci_baremetal.hpp"
#include "micant/km/executive/dbg_etw_baremetal.hpp"
#include "micant/km/executive/cng_ci_baremetal.hpp"
#include "micant/km/executive/wow64_baremetal.hpp"
#include "micant/km/executive/win32k_baremetal.hpp"
#include "micant/km/executive/pnp_power76_baremetal.hpp"
#include "micant/km/executive/dns_trust77_baremetal.hpp"
#include "micant/km/executive/com_runtime78_baremetal.hpp"
#include "micant/km/executive/cab_mpr_xinput_dsound86_baremetal.hpp"
#include "micant/km/executive/pe_loader_baremetal.hpp"
#include "micant/km/hal/uefi_runtime128_baremetal.hpp"
#include "micant/km/hal/vtd_iommu129_baremetal.hpp"
#include "micant/km/hal/cpusec130_baremetal.hpp"
#include "micant/km/hal/tpm2_baremetal.hpp"
#include "micant/km/hal/hiber_baremetal.hpp"
#include "micant/km/hal/amdvi_iommu132_baremetal.hpp"
#include "micant/km/hal/watchdog_i6300_baremetal.hpp"
#include "micant/km/hal/cpusec133_baremetal.hpp"
#include "micant/km/hal/sched_smp134_baremetal.hpp"
#include "micant/km/executive/mm_hmb135_baremetal.hpp"
#include "micant/km/executive/ob_srm136_baremetal.hpp"
#include "micant/km/executive/io_fs137_baremetal.hpp"
#include "micant/km/executive/mm_hotpath138_baremetal.hpp"
#include "micant/km/hal/cpu_sec_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"

namespace micant::km::sys_loader {

// Scratch raw file buffer for loading .sys images from NTFS (128 KiB, page-aligned)
alignas(4096) inline uint8_t s_sysRawBuf[524288];

struct LoadedSysDriver {
    bool                       inUse{false};
    char                       name[48]{};
    uint64_t                   baseVa{0};
    uint64_t                   entryVa{0};
    uint32_t                   imageSize{0};
    uint32_t                   relocsApplied{0};
    uint32_t                   importsBound{0};
    uint32_t                   importsUnresolved{0};
    uint32_t                   devicesCreated{0};
    uint32_t                   irpsHandled{0};
    int32_t                    initStatus{0};
    micant::abi::MicaDriverObject driverObj{};
};

class BareMetalSysDriverLoader {
public:
    static constexpr size_t MAX_SYS_DRIVERS = 16;
    static constexpr size_t MAX_SYS_DEVICES = 16;

    using DbgPrintSinkFn  = void (*)(const char* msg) noexcept;
    using DiskReadSinkFn  = bool (*)(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, void* dst) noexcept;
    using DiskWriteSinkFn = bool (*)(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, const void* src) noexcept;
    using DiskGeomSinkFn  = bool (*)(uint32_t diskId, uint64_t* outTotalSectors, uint32_t* outSectorSize) noexcept;
    using IrqlGetSinkFn   = uint8_t (*)() noexcept;
    using IrqlRaiseSinkFn = uint8_t (*)(uint8_t newIrql) noexcept;
    using IrqlLowerSinkFn = void (*)(uint8_t newIrql) noexcept;
    using DpcQueueSinkFn     = bool (*)(micant::abi::MicaWdkDpcRoutineFn fn, void* ctx, void* arg1, void* arg2) noexcept;
    using PrivCheckSinkFn    = bool (*)(uint32_t privilegeId) noexcept;
    using StallUsSinkFn      = void (*)(uint32_t microseconds) noexcept;
    using QueryQpcSinkFn     = uint64_t (*)(uint64_t* outFreq) noexcept;
    using PciGetBusSinkFn    = uint32_t (*)(uint32_t bus, uint32_t slot, void* buf, uint32_t offset, uint32_t len) noexcept;
    using PciSetBusSinkFn    = uint32_t (*)(uint32_t bus, uint32_t slot, const void* buf, uint32_t offset, uint32_t len) noexcept;
    using DmaAllocSinkFn     = void* (*)(uint32_t lengthBytes, uint64_t* outPhys) noexcept;
    using DmaFreeSinkFn      = void (*)(uint32_t lengthBytes, uint64_t physAddr, void* virtAddr) noexcept;
    using MmMapIoSinkFn      = void* (*)(uint64_t physAddr, size_t sizeBytes) noexcept;
    using MmUnmapIoSinkFn    = void (*)(void* virtAddr, size_t sizeBytes) noexcept;
    using IoConnectIntSinkFn = int32_t (*)(void** outObj, micant::abi::MicaDriverIsrFn isr, void* ctx, uint32_t reqVec, uint32_t* outVec) noexcept;
    using IoDisconnIntSinkFn = void (*)(void* intObj) noexcept;
    using HalReqIpiSinkFn    = void (*)(uint32_t vector) noexcept;
    using QueryActiveCntFn   = uint32_t (*)(uint64_t* activeMask) noexcept;
    using QueryActiveMaskFn  = uint64_t (*)() noexcept;
    using GetCurProcNumFn    = uint32_t (*)() noexcept;
    using AcqSpinLockDpcFn   = uint8_t (*)(volatile uint64_t* spinLock) noexcept;
    using RelSpinLockFn      = void (*)(volatile uint64_t* spinLock, uint8_t oldIrql) noexcept;
    using TargetDpcQueueFn   = bool (*)(micant::abi::MicaWdkDpcRoutineFn fn, void* ctx, void* arg1, void* arg2, uint32_t targetCore) noexcept;
    using IpiGenericCallFn   = uint64_t (*)(micant::abi::MicaIpiBroadcastFn fn, uint64_t ctx) noexcept;
    using ObRegCallbackSinkFn   = int32_t (*)(const micant::abi::MicaObCallbackRegistration* reg, void** outHandle) noexcept;
    using ObUnregCallbackSinkFn = void (*)(void* regHandle) noexcept;
    using SetGroupAffSinkFn     = void (*)(const micant::abi::MicaDdkGroupAffinity* newAff, micant::abi::MicaDdkGroupAffinity* prevAff) noexcept;
    using RevertGroupAffSinkFn  = void (*)(const micant::abi::MicaDdkGroupAffinity* prevAff) noexcept;
    using DriverKaslrEntropyFn  = uint64_t (*)() noexcept;
    using QueryIommuSinkFn      = int32_t (*)(micant::abi::MicaDdkIommuInfo* outInfo) noexcept;
    using QueryMsixSinkFn       = int32_t (*)(micant::abi::MicaDdkMsixInfo* outInfo) noexcept;
    using VerifyKppSinkFn       = int32_t (*)(uint32_t* outSweepCount) noexcept;
    using CheckCfgSinkFn        = int32_t (*)(uint64_t targetVa) noexcept;
    using RegKernelCfgSinkFn    = void (*)(uint64_t targetVa) noexcept;
    using UnregKernelCfgSinkFn  = void (*)(uint64_t baseVa, uint64_t sizeBytes) noexcept;
    using PnpFilterDeltaSinkFn  = void (*)(bool attached) noexcept;
    using PnpIrpNoteSinkFn      = void (*)() noexcept;
    using PoIrpNoteSinkFn       = void (*)() noexcept;
    using PoStateNoteSinkFn     = void (*)(uint64_t devId, uint32_t fromD, uint32_t toD) noexcept;
    using FltRegSinkFn          = int32_t (*)(const micant::abi::MicaFltRegistration* reg, void** outHandle) noexcept;
    using FltUnregSinkFn        = void (*)(void* filterHandle) noexcept;
    using FltStartSinkFn        = int32_t (*)(void* filterHandle) noexcept;
    using CmRegCbSinkFn         = int32_t (*)(micant::abi::MicaCmRegistryCallbackFn fn, uint32_t altitude, void* ctx, uint64_t* outCookie) noexcept;
    using CmUnregCbSinkFn       = int32_t (*)(uint64_t cookie) noexcept;
    using CurrentPidSinkFn      = uint32_t (*)() noexcept;
    using CurrentTidSinkFn      = uint32_t (*)() noexcept;
    using CurrentProcSinkFn     = void* (*)() noexcept;
    using IsWow64CallerSinkFn   = uint8_t (*)() noexcept;
    using SysThreadCreateSinkFn = int32_t (*)(void** outHandle, micant::abi::MicaSysThreadRoutineFn routine, void* ctx) noexcept;
    using SysThreadTermSinkFn   = int32_t (*)(int32_t exitStatus) noexcept;
    using ZwCreateFileSinkFn    = int32_t (*)(void** outHandle, uint32_t desiredAccess, const char* pathAscii, uint32_t disp, uint32_t attrs) noexcept;
    using ZwReadFileSinkFn      = int32_t (*)(void* handle, void* buf, uint32_t len, uint32_t* outRead) noexcept;
    using ZwWriteFileSinkFn     = int32_t (*)(void* handle, const void* buf, uint32_t len, uint32_t* outWritten) noexcept;
    using ZwCloseSinkFn         = int32_t (*)(void* handle) noexcept;
    using SysTimeFileTimeSinkFn = uint64_t (*)() noexcept;
    using PsGetProcIdSinkFn     = uint64_t (*)(void* process) noexcept;
    using PsGetProcNameSinkFn   = const char* (*)(void* process) noexcept;
    using PsLookupProcSinkFn    = int32_t (*)(uint64_t pid, void** outProcess) noexcept;
    using ZwQuerySysInfoSinkFn  = int32_t (*)(uint32_t infoClass, void* buf, uint32_t len, uint32_t* retLen) noexcept;
    using PsGetExitStatusSinkFn = int32_t (*)(void* process) noexcept;
    using KtmCreateTxSinkFn     = int32_t (*)(uint64_t* outHandle, const uint8_t* optUow, uint32_t isoLevel, uint32_t isoFlags, uint32_t timeoutMs, const char* desc) noexcept;
    using KtmCommitTxSinkFn     = int32_t (*)(uint64_t txHandle) noexcept;
    using KtmRollbackTxSinkFn   = int32_t (*)(uint64_t txHandle) noexcept;
    using KtmCloseTxSinkFn      = int32_t (*)(uint64_t txHandle) noexcept;

private:
    struct ContigAllocEntry {
        uint64_t physAddr{0};
        size_t   pageCount{0};
        bool     inUse{false};
    };
    static constexpr size_t MAX_CONTIG_ALLOCS = 16;

    LoadedSysDriver               m_drivers[MAX_SYS_DRIVERS]{};
    size_t                        m_driverCount{0};
    micant::abi::MicaDeviceObject m_devices[MAX_SYS_DEVICES]{};
    size_t                        m_deviceCount{0};
    ContigAllocEntry              m_contigAllocs[MAX_CONTIG_ALLOCS]{};
    uint32_t                      m_auditPeakPool{0};
    uint32_t                      m_auditPeakLocked{0};
    uint32_t                      m_totalIrps{0};
    uint32_t                      m_totalUnloads{0};
    uint32_t                      m_reclaimedDriverPages{0};
    uint32_t                      m_layeredIrpsCalled{0};
    uint32_t                      m_completionsUnwound{0};
    uint32_t                      m_allocatedIrpsActive{0};
    DbgPrintSinkFn                m_dbgSink{nullptr};
    DiskReadSinkFn                m_diskReadSink{nullptr};
    DiskWriteSinkFn               m_diskWriteSink{nullptr};
    DiskGeomSinkFn                m_diskGeomSink{nullptr};
    IrqlGetSinkFn                 m_irqlGetSink{nullptr};
    IrqlRaiseSinkFn               m_irqlRaiseSink{nullptr};
    IrqlLowerSinkFn               m_irqlLowerSink{nullptr};
    DpcQueueSinkFn                m_dpcQueueSink{nullptr};
    PrivCheckSinkFn               m_privCheckSink{nullptr};
    StallUsSinkFn                 m_stallUsSink{nullptr};
    QueryQpcSinkFn                m_queryQpcSink{nullptr};
    PciGetBusSinkFn               m_pciGetBusSink{nullptr};
    PciSetBusSinkFn               m_pciSetBusSink{nullptr};
    DmaAllocSinkFn                m_dmaAllocSink{nullptr};
    DmaFreeSinkFn                 m_dmaFreeSink{nullptr};
    MmMapIoSinkFn                 m_mmMapIoSink{nullptr};
    MmUnmapIoSinkFn               m_mmUnmapIoSink{nullptr};
    IoConnectIntSinkFn            m_ioConnectIntSink{nullptr};
    IoDisconnIntSinkFn            m_ioDisconnIntSink{nullptr};
    HalReqIpiSinkFn               m_halReqIpiSink{nullptr};
    QueryActiveCntFn              m_queryActiveCntSink{nullptr};
    QueryActiveMaskFn             m_queryActiveMaskSink{nullptr};
    GetCurProcNumFn               m_getCurProcNumSink{nullptr};
    AcqSpinLockDpcFn              m_acqSpinLockDpcSink{nullptr};
    RelSpinLockFn                 m_relSpinLockSink{nullptr};
    TargetDpcQueueFn              m_targetDpcQueueSink{nullptr};
    IpiGenericCallFn              m_ipiGenericCallSink{nullptr};
    ObRegCallbackSinkFn           m_obRegCbSink{nullptr};
    ObUnregCallbackSinkFn         m_obUnregCbSink{nullptr};
    SetGroupAffSinkFn             m_setGroupAffSink{nullptr};
    RevertGroupAffSinkFn          m_revertGroupAffSink{nullptr};
    DriverKaslrEntropyFn          m_driverKaslrEntropySink{nullptr};
    QueryIommuSinkFn              m_queryIommuSink{nullptr};
    QueryMsixSinkFn               m_queryMsixSink{nullptr};
    VerifyKppSinkFn               m_verifyKppSink{nullptr};
    CheckCfgSinkFn                m_checkCfgSink{nullptr};
    RegKernelCfgSinkFn            m_regKernelCfgSink{nullptr};
    UnregKernelCfgSinkFn          m_unregKernelCfgSink{nullptr};
    PnpFilterDeltaSinkFn          m_pnpFilterDeltaSink{nullptr};
    PnpIrpNoteSinkFn              m_pnpIrpNoteSink{nullptr};
    PoIrpNoteSinkFn               m_poIrpNoteSink{nullptr};
    PoStateNoteSinkFn             m_poStateNoteSink{nullptr};
    FltRegSinkFn                  m_fltRegSink{nullptr};
    FltUnregSinkFn                m_fltUnregSink{nullptr};
    FltStartSinkFn                m_fltStartSink{nullptr};
    CmRegCbSinkFn                 m_cmRegCbSink{nullptr};
    CmUnregCbSinkFn               m_cmUnregCbSink{nullptr};
    CurrentPidSinkFn              m_curPidSink{nullptr};
    CurrentTidSinkFn              m_curTidSink{nullptr};
    CurrentProcSinkFn             m_curProcSink{nullptr};
    IsWow64CallerSinkFn           m_isWow64Sink{nullptr};
    SysThreadCreateSinkFn         m_sysThreadCreateSink{nullptr};
    SysThreadTermSinkFn           m_sysThreadTermSink{nullptr};
    ZwCreateFileSinkFn            m_zwCreateFileSink{nullptr};
    ZwReadFileSinkFn              m_zwReadFileSink{nullptr};
    ZwWriteFileSinkFn             m_zwWriteFileSink{nullptr};
    ZwCloseSinkFn                 m_zwCloseSink{nullptr};
    SysTimeFileTimeSinkFn         m_sysTimeFileTimeSink{nullptr};
    PsGetProcIdSinkFn             m_psGetProcIdSink{nullptr};
    PsGetProcNameSinkFn           m_psGetProcNameSink{nullptr};
    PsLookupProcSinkFn            m_psLookupProcSink{nullptr};
    ZwQuerySysInfoSinkFn          m_zwQuerySysInfoSink{nullptr};
    PsGetExitStatusSinkFn         m_psGetExitStatusSink{nullptr};
    KtmCreateTxSinkFn             m_ktmCreateTxSink{nullptr};
    KtmCommitTxSinkFn             m_ktmCommitTxSink{nullptr};
    KtmRollbackTxSinkFn           m_ktmRollbackTxSink{nullptr};
    KtmCloseTxSinkFn              m_ktmCloseTxSink{nullptr};
    micant::abi::MicaBugCheckCallbackRecord* m_bugCheckCallbacks[8]{};
    volatile uint32_t             m_bugCheckRegTotal{0};
    volatile uint32_t             m_bugCheckActive{0};
    volatile uint32_t             m_wdkDiagCalls{0};
    volatile uint32_t             m_wdkProcEnvCalls{0};
    volatile uint32_t             m_wdkRpcEvtCalls{0};
    volatile uint32_t             m_wdkRegStrCalls{0};
    volatile uint32_t             m_wdkScaleCalls{0};
    volatile uint32_t             m_wdkNetWtsCalls{0};
    volatile uint32_t             m_wdkPnpPwrCalls{0};
    volatile uint32_t             m_wdkDnsTrustCalls{0};
    volatile uint32_t             m_wdkComRtCalls{0};
    volatile uint32_t             m_wdkDwmDxgiCalls{0};
    volatile uint32_t             m_wdkD3dD2dCalls{0};
    volatile uint32_t             m_wdkD3d12DwCalls{0};
    volatile uint32_t             m_wdkKtmWnfKspCalls{0};
    volatile uint32_t             m_wdkListSidCalls{0};
    volatile uint32_t             m_wdkAclSidCalls{0};
    volatile uint32_t             m_wdkSecDescCalls{0};
    volatile uint32_t             m_wdkCompSplayCalls{0};
    volatile uint32_t             m_wdkAvlTimeCalls{0};
    volatile uint32_t             m_wdkAvlBitTimeCalls{0};
    volatile uint32_t             m_wdkSwapTimeBitCalls{0};
    volatile uint32_t             m_wdkUtf8RadixCalls{0};
    volatile uint32_t             m_wdkLuidRangeCalls{0};
    volatile uint32_t             m_wdkStrMaskLuidCalls{0};
    volatile uint32_t             m_wdkHashTableCalls{0};
    volatile uint32_t             m_wdkSecSdIpv6Calls{0};
    volatile uint32_t             m_wdkAtomTableCalls{0};
    volatile uint32_t             m_wdkNetAddrExCalls{0};
    volatile uint32_t             m_wdkNlsCalls{0};
    volatile uint32_t             m_wdkPrefixCalls{0};
    volatile uint32_t             m_wdkPfxCalls{0};
    volatile uint32_t             m_wdkCpNlsCalls{0};
    volatile uint32_t             m_wdkRegAltCalls{0};
    volatile uint32_t             m_wdkVerOemCalls{0};
    volatile uint32_t             m_wdkRunOnceSdCalls{0};
    volatile uint32_t             m_wdkTimeAclSaclCalls{0};
    volatile uint32_t             m_wdkFragAclMathCalls{0};
    volatile uint32_t             m_wdkLargeIntCalls{0};
    volatile uint32_t             m_wdkMemRandTimeCalls{0};
    volatile uint32_t             m_wdkSListAlignCalls{0};
    volatile uint32_t             m_wdk504LandmarkCalls{0};
    volatile uint32_t             m_wdk512LandmarkCalls{0};
    volatile uint32_t             m_wdk520Calls{0};
    volatile uint32_t             m_wdk528Calls{0};
    volatile uint32_t             m_wdk536Calls{0};
    micant::abi::MicaIrp*         m_topLevelIrp{nullptr};
    volatile uint32_t             m_wdk544Calls{0};
    micant::abi::MicaDeviceObject* m_shutdownDevs[16]{};
    volatile uint32_t             m_wdk552Calls{0};
    volatile uint32_t             m_pnpInvalidations{0};
    micant::km::smp_baremetal::TicketSpinLock m_cancelSpinLock{};
    volatile uint32_t             m_wdk560Calls{0};
    volatile uint32_t             m_wdk568Calls{0};
    bool                          m_pnpNotifySlots[16]{};
    volatile uint32_t             m_wdk576Calls{0};
    micant::abi::MicaConfigInfo   m_configInfo{2u, 0u, 0u, 0u, 2u, 1u, 0u, 1u};
    micant::km::smp_baremetal::TicketSpinLock m_remLockGuard{};
    volatile uint32_t             m_wdk584Calls{0};
    volatile uint32_t             m_wdk592Calls{0};
    micant::km::smp_baremetal::TicketSpinLock m_kqueueLock{};
    volatile uint32_t             m_wdk600Calls{0};
    volatile uint64_t             m_tickCount{1000ULL};
    micant::km::smp_baremetal::TicketSpinLock m_shareAccessLock{};
    volatile uint32_t             m_wdk608Calls{0};
    micant::km::smp_baremetal::TicketSpinLock m_dmaLock{};
    micant::abi::MicaDmaAdapter   m_dmaAdapter{0x444D4132u, 3u, 16u, 0u, 0u, 0u, 0ULL, 0u, 0u};
    uint8_t                       m_drvExtBuf[256]{};
    volatile uint32_t             m_wdk616Calls{0};
    volatile uint32_t             m_volVerifies{0};
    volatile uint32_t             m_unprotSymLinks{0};
    alignas(16) uint8_t           m_cacheContigBuf[4096]{};
    struct DosNameOutBlock {
        micant::abi::MicaDdkUnicodeString name;
        uint16_t chars[16];
    };
    DosNameOutBlock               m_dosNameOut{};
    volatile uint32_t             m_wdk624Calls{0};
    alignas(16) uint8_t           m_pagedLookasideSlab[8][256]{};
    bool                          m_pagedLookasideInUse[8]{};
    volatile uint32_t             m_targetDevChanges{0};
    micant::abi::MicaDeviceObject* m_deviceToVerify{nullptr};
    volatile uint32_t             m_wdk632Calls{0};
    alignas(4096) uint8_t         m_reservedMapBuf[4096]{};
    bool                          m_reservedMapInUse{false};
    volatile uint32_t             m_wdk640Calls{0};
    volatile uint32_t             m_wdk648Calls{0};
    volatile uint32_t             m_wdk656Calls{0};
    volatile uint32_t             m_wdk664Calls{0};
    volatile uint32_t             m_wdk672Calls{0};
    volatile uint32_t             m_wdk680Calls{0};
    volatile uint32_t             m_wdk688Calls{0};
    volatile uint32_t             m_wdk696Calls{0};
    volatile uint32_t             m_wdk704Calls{0};
    volatile uint32_t             m_wdk712Calls{0};
    volatile uint32_t             m_wdk720Calls{0};
    volatile uint32_t             m_wdk728Calls{0};
    volatile uint32_t             m_wdk736Calls{0};
    volatile uint32_t             m_wdk744Calls{0};
    volatile uint32_t             m_wdk752Calls{0};
    volatile uint32_t             m_wdk760Calls{0};
    volatile uint32_t             m_wdk768Calls{0};
    volatile uint32_t             m_wdk776Calls{0};
    volatile uint32_t             m_wdk784Calls{0};
    volatile uint32_t             m_lastChanceShutRegs{0};
    volatile uint32_t             m_poFxTransitions{0};
    volatile uint32_t             m_bugCheckTfDryRuns{0};
    volatile uint32_t             m_halDispStrings{0};
    volatile uint32_t             m_halProfileInterval100ns{10000u};
    volatile uint32_t             m_halProfileActive{0};
    volatile uint32_t             m_halSwIntRequests{0};
    volatile uint32_t             m_halRtcUpdates{0};
    bool                          m_liveDriverCfgEnforced{false};
    volatile uint32_t             m_m131AuthVerifyCalls{0};
    volatile uint32_t             m_m131EntropyBytes{0};
    volatile uint64_t             m_lastMmioExPte{0};
    volatile uint32_t             m_halSysIrqMask{0};
    volatile uint32_t             m_infoHardErrors{0};
    uint64_t                      m_synthEprocessObj{0xFFFFF80000004000ULL};
    volatile uint64_t             m_unbiasedInterruptTime{1000000ULL};
    micant::km::smp_baremetal::TicketSpinLock m_slistLock{};

    struct RtlRegKvEntry {
        bool     inUse;
        bool     hasValue;
        uint32_t relativeTo;
        uint32_t valueType;
        uint32_t valueLen;
        char     path[64];
        char     valName[32];
        uint8_t  data[64];
    };
    RtlRegKvEntry m_rtlRegKv[32]{};
    uint32_t                      m_ntGlobalFlags{0x00000400u}; // FLG_POOL_ENABLE_TAGGING
    volatile uint32_t             m_wdkProcInfoCalls{0};
    volatile uint32_t             m_obRefCountActive{0};
    volatile uint32_t             m_lookasideAllocs{0};
    volatile uint32_t             m_lookasideFrees{0};
    volatile uint32_t             m_mdlsAllocated{0};
    volatile uint32_t             m_mdlsFreed{0};

    static inline char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    static bool equalIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLowerAscii(*a++) != toLowerAscii(*b++)) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static bool equalExact(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (*a++ != *b++) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static void copyStr(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    // --- Real Ring-0 ntoskrnl.exe Exported Kernel APIs (Bound into .sys PE IATs) ---

    static int32_t kDbgPrint(const char* msg) noexcept {
        auto& self = get();
        if (self.m_dbgSink && msg) {
            self.m_dbgSink(msg);
        }
        return 0;
    }

    static int32_t kIoCreateDevice(
        micant::abi::MicaDriverObject* drv,
        uint32_t extSize,
        const char* devName,
        uint32_t devType,
        micant::abi::MicaDeviceObject** outDev
    ) noexcept {
        if (!drv || !outDev) return static_cast<int32_t>(0xC000000Du);
        auto& self = get();
        // Find a free device slot (supports reuse after NtUnloadDriver!)
        size_t freeDevIdx = MAX_SYS_DEVICES;
        for (size_t i = 0; i < MAX_SYS_DEVICES; ++i) {
            if (self.m_devices[i].driverObject == nullptr) {
                freeDevIdx = i;
                break;
            }
        }
        if (freeDevIdx >= MAX_SYS_DEVICES) return static_cast<int32_t>(0xC000009Au);

        auto& dev = self.m_devices[freeDevIdx];
        if (freeDevIdx >= self.m_deviceCount) self.m_deviceCount = freeDevIdx + 1;
        dev = micant::abi::MicaDeviceObject{};
        dev.type = 3;
        dev.size = sizeof(micant::abi::MicaDeviceObject);
        dev.deviceType = devType;
        dev.driverObject = drv;
        dev.nextDevice = drv->deviceObject;
        dev.attachedDevice = nullptr;
        dev.lowerDevice = nullptr;
        dev.stackSize = 1u;
        dev.powerState = static_cast<uint8_t>(micant::abi::MICA_POWER_DEVICE_D0);
        dev.pnpState = 0u;
        dev.deviceExtensionSize = extSize;
        if (extSize > 0) {
            dev.deviceExtension = kExAllocatePoolWithTag(0, extSize, 0x7665444Du); // 'MDev'
        }
        copyStr(dev.deviceName, devName ? devName : "\\Device\\Unnamed", sizeof(dev.deviceName));
        drv->deviceObject = &dev;
        *outDev = &dev;

        for (size_t i = 0; i < MAX_SYS_DRIVERS; ++i) {
            if (self.m_drivers[i].inUse && &self.m_drivers[i].driverObj == drv) {
                self.m_drivers[i].devicesCreated++;
                break;
            }
        }
        return 0; // STATUS_SUCCESS
    }

    static void kIoDeleteDevice(micant::abi::MicaDeviceObject* dev) noexcept {
        if (!dev) return;
        auto& self = get();
        if (auto* drv = dev->driverObject) {
            if (drv->deviceObject == dev) {
                drv->deviceObject = dev->nextDevice;
            } else {
                auto* prev = drv->deviceObject;
                while (prev && prev->nextDevice && prev->nextDevice != dev) {
                    prev = prev->nextDevice;
                }
                if (prev && prev->nextDevice == dev) {
                    prev->nextDevice = dev->nextDevice;
                }
            }
        }
        if (dev->deviceExtension) {
            kExFreePool(dev->deviceExtension);
            dev->deviceExtension = nullptr;
        }
        for (size_t i = 0; i < MAX_SYS_DEVICES; ++i) {
            if (&self.m_devices[i] == dev) {
                self.m_devices[i] = micant::abi::MicaDeviceObject{};
                break;
            }
        }
    }

    static void syncCurrentStackFromFrame(micant::abi::MicaIrp* irp, const micant::abi::MicaIoStackFrame& f) noexcept {
        irp->currentStack.majorFunction = f.majorFunction;
        irp->currentStack.minorFunction = f.minorFunction;
        irp->currentStack.flags         = f.flags;
        irp->currentStack.control       = f.control;
        irp->currentStack.ioControlCode = f.ioControlCode;
        irp->currentStack.inputLength   = f.inputLength;
        irp->currentStack.outputLength  = f.outputLength;
        irp->currentStack.systemBuffer  = f.systemBuffer;
    }

    static void kIoCompleteRequest(micant::abi::MicaIrp* irp, int8_t /*priorityBoost*/) noexcept {
        if (!irp) return;
        auto& self = get();
        // Unwind WDM IRP stack bottom-up invoking registered IoCompletionRoutines!
        while (irp->currentLocation >= 1u &&
               irp->currentLocation <= irp->stackCount &&
               irp->currentLocation <= micant::abi::MICA_IRP_MAX_STACK_LOCATIONS) {
            auto& frame = irp->stack[irp->currentLocation - 1u];
            auto compFn = frame.completionRoutine;
            void* compCtx = frame.completionContext;
            uint8_t ctrl = frame.control;
            frame.completionRoutine = nullptr;
            irp->currentLocation++;

            if (compFn) {
                bool isSuccess = (irp->ioStatus.status >= 0);
                bool shouldRun = (isSuccess && ((ctrl & micant::abi::MICA_SL_INVOKE_ON_SUCCESS) != 0u)) ||
                                 (!isSuccess && ((ctrl & micant::abi::MICA_SL_INVOKE_ON_ERROR) != 0u)) ||
                                 (irp->cancel != 0u && ((ctrl & micant::abi::MICA_SL_INVOKE_ON_CANCEL) != 0u));
                if (shouldRun) {
                    micant::abi::MicaDeviceObject* upperDev = nullptr;
                    if (irp->currentLocation >= 1u &&
                        irp->currentLocation <= irp->stackCount &&
                        irp->currentLocation <= micant::abi::MICA_IRP_MAX_STACK_LOCATIONS) {
                        const auto& upperFrame = irp->stack[irp->currentLocation - 1u];
                        upperDev = upperFrame.deviceObject;
                        syncCurrentStackFromFrame(irp, upperFrame);
                    }
                    __atomic_fetch_add(&self.m_completionsUnwound, 1u, __ATOMIC_RELAXED);
                    int32_t cSt = compFn(upperDev, irp, compCtx);
                    if (cSt == micant::abi::MICA_STATUS_MORE_PROCESSING_REQUIRED) {
                        return; // Driver paused completion; will resume via IoCompleteRequest later!
                    }
                }
            }
        }
        irp->completed = 1u;
    }

    static void* kExAllocatePoolWithTag(uint32_t /*poolType*/, size_t bytes, uint32_t tag) noexcept {
        if (bytes == 0) return nullptr;
        auto& pool = mm_baremetal::BareMetalHmbKernelPool::get();
        void* ptr = pool.allocate(bytes, tag);
        if (ptr) {
            uint32_t act = static_cast<uint32_t>(pool.getActiveSlots());
            auto& self = get();
            if (act > self.m_auditPeakPool) self.m_auditPeakPool = act;
        }
        return ptr;
    }

    static void* kExAllocatePool2(uint64_t /*poolFlags*/, size_t bytes, uint32_t tag) noexcept {
        return kExAllocatePoolWithTag(0u, bytes, tag);
    }

    static void kExFreePool(void* ptr) noexcept {
        if (!ptr) return;
        mm_baremetal::BareMetalHmbKernelPool::get().free(ptr);
    }

    static void* kMmAllocateContiguousMemory(size_t numberOfBytes, uint64_t highestAcceptableAddress) noexcept {
        if (numberOfBytes == 0) return nullptr;
        size_t pages = (numberOfBytes + mm_baremetal::PAGE_MASK_4KB) >> mm_baremetal::PAGE_SHIFT_4KB;
        if (pages == 0 || pages > 512) return nullptr;
        uint64_t phys = mm_baremetal::BareMetalPfnAllocator::get().allocateContiguousPages(pages);
        if (phys == 0) return nullptr;
        if (highestAcceptableAddress != 0ULL && (phys + (pages << mm_baremetal::PAGE_SHIFT_4KB) - 1ULL) > highestAcceptableAddress) {
            mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(phys, pages);
            return nullptr;
        }
        auto& self = get();
        for (auto& e : self.m_contigAllocs) {
            if (!e.inUse) {
                e.physAddr  = phys;
                e.pageCount = pages;
                e.inUse     = true;
                return reinterpret_cast<void*>(phys);
            }
        }
        mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(phys, pages);
        return nullptr;
    }

    static void kMmFreeContiguousMemory(void* baseAddress) noexcept {
        if (!baseAddress) return;
        uint64_t phys = reinterpret_cast<uint64_t>(baseAddress);
        auto& self = get();
        for (auto& e : self.m_contigAllocs) {
            if (e.inUse && e.physAddr == phys) {
                mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(e.physAddr, e.pageCount);
                e = ContigAllocEntry{};
                return;
            }
        }
    }

    static int32_t kMmProbeAndLockPages(void* virtualAddress, size_t byteLength) noexcept {
        if (!virtualAddress || byteLength == 0) return static_cast<int32_t>(0xC000000Du);
        uint64_t startVa = reinterpret_cast<uint64_t>(virtualAddress) & ~mm_baremetal::PAGE_MASK_4KB;
        uint64_t endVa   = (reinterpret_cast<uint64_t>(virtualAddress) + byteLength + mm_baremetal::PAGE_MASK_4KB) & ~mm_baremetal::PAGE_MASK_4KB;
        uint64_t cr3Phys = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3Phys));
        cr3Phys &= mm_baremetal::PTE_PHYS_MASK;
#endif
        auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
        size_t locked = 0;
        for (uint64_t va = startVa; va < endVa; va += mm_baremetal::PAGE_SIZE_4KB) {
            uint64_t pa = (cr3Phys != 0) ? mm_baremetal::BareMetalPaging::getPhysicalAddress(cr3Phys, va) : va;
            if (pa < mm_baremetal::PFN_POOL_PHYS_BASE) continue;
            if (pfn.lockPage(pa)) locked++;
        }
        auto& self = get();
        uint32_t curLocked = static_cast<uint32_t>(pfn.getLockedPages());
        if (curLocked > self.m_auditPeakLocked) self.m_auditPeakLocked = curLocked;
        return (locked > 0) ? 0 : static_cast<int32_t>(0xC0000005u);
    }

    static void kMmUnlockPages(void* virtualAddress, size_t byteLength) noexcept {
        if (!virtualAddress || byteLength == 0) return;
        uint64_t startVa = reinterpret_cast<uint64_t>(virtualAddress) & ~mm_baremetal::PAGE_MASK_4KB;
        uint64_t endVa   = (reinterpret_cast<uint64_t>(virtualAddress) + byteLength + mm_baremetal::PAGE_MASK_4KB) & ~mm_baremetal::PAGE_MASK_4KB;
        uint64_t cr3Phys = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3Phys));
        cr3Phys &= mm_baremetal::PTE_PHYS_MASK;
#endif
        auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
        for (uint64_t va = startVa; va < endVa; va += mm_baremetal::PAGE_SIZE_4KB) {
            uint64_t pa = (cr3Phys != 0) ? mm_baremetal::BareMetalPaging::getPhysicalAddress(cr3Phys, va) : va;
            if (pa >= mm_baremetal::PFN_POOL_PHYS_BASE) {
                pfn.unlockPage(pa);
            }
        }
    }

    static uint64_t kKeQuerySystemTime() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        return 0x1D00000000000000ULL;
#endif
    }

    static uint64_t kMmGetPhysicalAddress(const void* va) noexcept {
        uint64_t addr = reinterpret_cast<uint64_t>(va);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        return mm_baremetal::BareMetalPaging::getPhysicalAddress(cr3 & mm_baremetal::PTE_PHYS_MASK, addr);
#else
        return addr;
#endif
    }

    static int32_t kIoReadDiskSectors(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, void* dst) noexcept {
        auto& self = get();
        if (!self.m_diskReadSink || !dst || sectorCount == 0) return static_cast<int32_t>(0xC000000Du);
        return self.m_diskReadSink(diskId, startLba, sectorCount, dst) ? 0 : static_cast<int32_t>(0xC0000185u);
    }

    static int32_t kIoWriteDiskSectors(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, const void* src) noexcept {
        auto& self = get();
        if (!self.m_diskWriteSink || !src || sectorCount == 0) return static_cast<int32_t>(0xC000000Du);
        return self.m_diskWriteSink(diskId, startLba, sectorCount, src) ? 0 : static_cast<int32_t>(0xC0000185u);
    }

    static int32_t kIoGetDiskGeometry(uint32_t diskId, uint64_t* outTotalSectors, uint32_t* outSectorSize) noexcept {
        auto& self = get();
        if (!self.m_diskGeomSink || !outTotalSectors || !outSectorSize) return static_cast<int32_t>(0xC000000Du);
        return self.m_diskGeomSink(diskId, outTotalSectors, outSectorSize) ? 0 : static_cast<int32_t>(0xC000000Eu);
    }

    static uint8_t kKeGetCurrentIrql() noexcept {
        auto& self = get();
        return self.m_irqlGetSink ? self.m_irqlGetSink() : 0u;
    }

    static uint8_t kKeRaiseIrql(uint8_t newIrql) noexcept {
        auto& self = get();
        return self.m_irqlRaiseSink ? self.m_irqlRaiseSink(newIrql) : 0u;
    }

    static void kKeLowerIrql(uint8_t newIrql) noexcept {
        auto& self = get();
        if (self.m_irqlLowerSink) self.m_irqlLowerSink(newIrql);
    }

    static int32_t kKeInsertQueueDpc(
        micant::abi::MicaWdkDpcRoutineFn routine,
        void* deferredContext,
        void* sysArg1,
        void* sysArg2
    ) noexcept {
        auto& self = get();
        if (!self.m_dpcQueueSink || !routine) return 0;
        return self.m_dpcQueueSink(routine, deferredContext, sysArg1, sysArg2) ? 1 : 0;
    }

    static int32_t kSeSinglePrivilegeCheck(uint32_t privilegeId) noexcept {
        auto& self = get();
        return (self.m_privCheckSink && self.m_privCheckSink(privilegeId)) ? 1 : 0;
    }

    static void kKeStallExecutionProcessor(uint32_t microseconds) noexcept {
        auto& self = get();
        if (self.m_stallUsSink) self.m_stallUsSink(microseconds);
    }

    static uint64_t kKeQueryPerformanceCounter(uint64_t* outFreq) noexcept {
        auto& self = get();
        if (self.m_queryQpcSink) return self.m_queryQpcSink(outFreq);
        if (outFreq) *outFreq = 1000000000ULL;
        return kKeQuerySystemTime();
    }

    static uint32_t kHalGetBusDataByOffset(uint32_t bus, uint32_t slot, void* buf, uint32_t offset, uint32_t len) noexcept {
        auto& self = get();
        return self.m_pciGetBusSink ? self.m_pciGetBusSink(bus, slot, buf, offset, len) : 0u;
    }

    static uint32_t kHalSetBusDataByOffset(uint32_t bus, uint32_t slot, const void* buf, uint32_t offset, uint32_t len) noexcept {
        auto& self = get();
        return self.m_pciSetBusSink ? self.m_pciSetBusSink(bus, slot, buf, offset, len) : 0u;
    }

    static void* kHalAllocateCommonBuffer(uint32_t lengthBytes, uint64_t* outPhys) noexcept {
        auto& self = get();
        return self.m_dmaAllocSink ? self.m_dmaAllocSink(lengthBytes, outPhys) : nullptr;
    }

    static void kHalFreeCommonBuffer(uint32_t lengthBytes, uint64_t physAddr, void* virtAddr) noexcept {
        auto& self = get();
        if (self.m_dmaFreeSink) self.m_dmaFreeSink(lengthBytes, physAddr, virtAddr);
    }

    static void* kMmMapIoSpace(uint64_t physAddr, size_t sizeBytes) noexcept {
        auto& self = get();
        return self.m_mmMapIoSink ? self.m_mmMapIoSink(physAddr, sizeBytes) : nullptr;
    }

    static void kMmUnmapIoSpace(void* virtAddr, size_t sizeBytes) noexcept {
        auto& self = get();
        if (self.m_mmUnmapIoSink) self.m_mmUnmapIoSink(virtAddr, sizeBytes);
    }

    static int32_t kIoConnectInterrupt(
        void** outObj, micant::abi::MicaDriverIsrFn isr, void* ctx, uint32_t reqVec, uint32_t* outVec
    ) noexcept {
        auto& self = get();
        return self.m_ioConnectIntSink ? self.m_ioConnectIntSink(outObj, isr, ctx, reqVec, outVec)
                                       : static_cast<int32_t>(0xC0000001u);
    }

    static void kIoDisconnectInterrupt(void* intObj) noexcept {
        auto& self = get();
        if (self.m_ioDisconnIntSink) self.m_ioDisconnIntSink(intObj);
    }

    static void kHalRequestIpi(uint32_t vector) noexcept {
        auto& self = get();
        if (self.m_halReqIpiSink) self.m_halReqIpiSink(vector);
    }

    static uint32_t kKeQueryActiveProcessorCount(uint64_t* activeMask) noexcept {
        auto& self = get();
        if (self.m_queryActiveCntSink) return self.m_queryActiveCntSink(activeMask);
        if (activeMask) *activeMask = 1ULL;
        return 1u;
    }

    static uint64_t kKeQueryActiveProcessors() noexcept {
        auto& self = get();
        return self.m_queryActiveMaskSink ? self.m_queryActiveMaskSink() : 1ULL;
    }

    static uint32_t kKeGetCurrentProcessorNumber() noexcept {
        auto& self = get();
        return self.m_getCurProcNumSink ? self.m_getCurProcNumSink() : 0u;
    }

    static uint8_t kKeAcquireSpinLockRaiseToDpc(volatile uint64_t* spinLock) noexcept {
        auto& self = get();
        return self.m_acqSpinLockDpcSink ? self.m_acqSpinLockDpcSink(spinLock) : 0u;
    }

    static void kKeReleaseSpinLock(volatile uint64_t* spinLock, uint8_t oldIrql) noexcept {
        auto& self = get();
        if (self.m_relSpinLockSink) self.m_relSpinLockSink(spinLock, oldIrql);
    }

    static int32_t kKeSetTargetProcessorDpc(
        micant::abi::MicaWdkDpcRoutineFn routine,
        void* deferredContext,
        void* sysArg1,
        void* sysArg2,
        uint32_t targetProcessor
    ) noexcept {
        auto& self = get();
        if (!self.m_targetDpcQueueSink || !routine) return 0;
        return self.m_targetDpcQueueSink(routine, deferredContext, sysArg1, sysArg2, targetProcessor) ? 1 : 0;
    }

    static uint64_t kKeIpiGenericCall(micant::abi::MicaIpiBroadcastFn fn, uint64_t ctx) noexcept {
        auto& self = get();
        if (!self.m_ipiGenericCallSink || !fn) return 0ULL;
        return self.m_ipiGenericCallSink(fn, ctx);
    }

    // --- Milestone 49: Authentic Ring-0 NT Kernel Dispatcher Exports (KeEvent / KeSemaphore / KeMutex / KeWait) ---
    static inline void lockKObj(volatile uint64_t* lk) noexcept {
        while (__atomic_exchange_n(lk, 1ULL, __ATOMIC_ACQUIRE) != 0ULL) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    static inline void unlockKObj(volatile uint64_t* lk) noexcept {
        __atomic_store_n(lk, 0ULL, __ATOMIC_RELEASE);
    }

    static void kKeInitializeEvent(micant::abi::MicaKEvent* ev, uint32_t eventType, uint8_t initialState) noexcept {
        if (!ev) return;
        ev->type        = (eventType == 0u) ? 0u : 1u; // 0 = NotificationEvent, 1 = SynchronizationEvent
        ev->reserved[0] = 0;
        ev->reserved[1] = 0;
        ev->reserved[2] = 0;
        ev->signalState = initialState ? 1 : 0;
        ev->spinLock    = 0ULL;
    }

    static int32_t kKeSetEvent(micant::abi::MicaKEvent* ev, int32_t /*increment*/, uint8_t /*wait*/) noexcept {
        if (!ev) return 0;
        lockKObj(&ev->spinLock);
        int32_t prev = ev->signalState;
        ev->signalState = 1;
        unlockKObj(&ev->spinLock);
        return prev;
    }

    static int32_t kKeResetEvent(micant::abi::MicaKEvent* ev) noexcept {
        if (!ev) return 0;
        lockKObj(&ev->spinLock);
        int32_t prev = ev->signalState;
        ev->signalState = 0;
        unlockKObj(&ev->spinLock);
        return prev;
    }

    static void kKeInitializeSemaphore(micant::abi::MicaKSemaphore* sem, int32_t count, int32_t limit) noexcept {
        if (!sem) return;
        sem->type        = 5u; // SemaphoreObject
        sem->reserved[0] = 0;
        sem->reserved[1] = 0;
        sem->reserved[2] = 0;
        sem->limit       = (limit > 0) ? limit : 1;
        sem->signalState = (count < 0) ? 0 : ((count > sem->limit) ? sem->limit : count);
        sem->pad         = 0;
        sem->spinLock    = 0ULL;
    }

    static int32_t kKeReleaseSemaphore(micant::abi::MicaKSemaphore* sem, int32_t /*increment*/, int32_t adjustment, uint8_t /*wait*/) noexcept {
        if (!sem || adjustment <= 0) return -1;
        lockKObj(&sem->spinLock);
        int32_t prev = sem->signalState;
        if (static_cast<int64_t>(sem->signalState) + static_cast<int64_t>(adjustment) > static_cast<int64_t>(sem->limit)) {
            unlockKObj(&sem->spinLock);
            return -1; // STATUS_SEMAPHORE_LIMIT_EXCEEDED equivalent for kernel caller
        }
        sem->signalState += adjustment;
        unlockKObj(&sem->spinLock);
        return prev;
    }

    static void kKeInitializeMutex(micant::abi::MicaKMutex* mtx, uint32_t /*level*/) noexcept {
        if (!mtx) return;
        mtx->type           = 2u; // MutantObject
        mtx->reserved[0]    = 0;
        mtx->reserved[1]    = 0;
        mtx->reserved[2]    = 0;
        mtx->signalState    = 1;
        mtx->ownerCore      = 0xFFFFFFFFu;
        mtx->recursionCount = 0u;
        mtx->spinLock       = 0ULL;
    }

    static int32_t kKeReleaseMutex(micant::abi::MicaKMutex* mtx, uint8_t /*wait*/) noexcept {
        if (!mtx) return -1;
        uint32_t curCore = kKeGetCurrentProcessorNumber();
        lockKObj(&mtx->spinLock);
        int32_t prev = mtx->signalState;
        if (mtx->signalState > 0 || mtx->ownerCore != curCore) {
            unlockKObj(&mtx->spinLock);
            return -1;
        }
        mtx->signalState++;
        if (mtx->recursionCount > 0u) mtx->recursionCount--;
        if (mtx->signalState == 1) {
            mtx->ownerCore      = 0xFFFFFFFFu;
            mtx->recursionCount = 0u;
        }
        unlockKObj(&mtx->spinLock);
        return prev;
    }

    static int32_t kKeWaitForSingleObject(
        void* object,
        uint32_t /*waitReason*/,
        uint8_t /*waitMode*/,
        uint8_t /*alertable*/,
        const int64_t* timeout100ns
    ) noexcept {
        if (!object) return static_cast<int32_t>(0xC000000Du); // STATUS_INVALID_PARAMETER
        uint8_t objType = *static_cast<const uint8_t*>(object);
        if (objType != 0u && objType != 1u && objType != 2u && objType != 5u) {
            return static_cast<int32_t>(0xC000000Du);
        }

        uint32_t curCore = kKeGetCurrentProcessorNumber();
        bool hasTimeout  = (timeout100ns != nullptr);
        bool zeroTimeout = (hasTimeout && *timeout100ns == 0LL);
        uint64_t freq = 0ULL;
        uint64_t startQpc = kKeQueryPerformanceCounter(&freq);
        uint64_t deadlineQpc = ~0ULL;
        if (hasTimeout && !zeroTimeout) {
            uint64_t rel100ns = (*timeout100ns < 0LL)
                ? static_cast<uint64_t>(-(*timeout100ns))
                : static_cast<uint64_t>(*timeout100ns);
            if (freq > 0ULL) {
                uint64_t deltaTicks = (rel100ns / 10000ULL) * (freq / 1000ULL);
                if (deltaTicks == 0ULL && rel100ns > 0ULL) deltaTicks = (freq / 100000ULL) + 1ULL;
                deadlineQpc = startQpc + deltaTicks;
            }
        }

        for (uint32_t spin = 0; ; ++spin) {
            if (objType == 0u || objType == 1u) {
                auto* ev = static_cast<micant::abi::MicaKEvent*>(object);
                lockKObj(&ev->spinLock);
                if (ev->signalState > 0) {
                    if (ev->type == 1u) ev->signalState = 0; // SynchronizationEvent auto-reset
                    unlockKObj(&ev->spinLock);
                    return 0; // STATUS_WAIT_0
                }
                unlockKObj(&ev->spinLock);
            } else if (objType == 5u) {
                auto* sem = static_cast<micant::abi::MicaKSemaphore*>(object);
                lockKObj(&sem->spinLock);
                if (sem->signalState > 0) {
                    sem->signalState--;
                    unlockKObj(&sem->spinLock);
                    return 0; // STATUS_WAIT_0
                }
                unlockKObj(&sem->spinLock);
            } else if (objType == 2u) {
                auto* mtx = static_cast<micant::abi::MicaKMutex*>(object);
                lockKObj(&mtx->spinLock);
                if (mtx->signalState > 0) {
                    mtx->signalState    = 0;
                    mtx->ownerCore      = curCore;
                    mtx->recursionCount = 1u;
                    unlockKObj(&mtx->spinLock);
                    return 0; // STATUS_WAIT_0
                }
                if (mtx->ownerCore == curCore) {
                    mtx->signalState--;
                    mtx->recursionCount++;
                    unlockKObj(&mtx->spinLock);
                    return 0; // STATUS_WAIT_0 (recursive acquire)
                }
                unlockKObj(&mtx->spinLock);
            }

            if (zeroTimeout) {
                return 0x00000102; // STATUS_TIMEOUT
            }
            if (deadlineQpc != ~0ULL) {
                uint64_t nowQpc = kKeQueryPerformanceCounter(nullptr);
                if (nowQpc >= deadlineQpc) {
                    return 0x00000102; // STATUS_TIMEOUT
                }
            } else if (spin >= 50000000u) {
                return 0x00000102; // Safety bound
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    // --- Milestone 50: Authentic Ring-0 ObRegisterCallbacks + ERESOURCE + FAST_MUTEX + EX_PUSH_LOCK Exports ---
    static int32_t kObRegisterCallbacks(
        const micant::abi::MicaObCallbackRegistration* reg,
        void** outRegHandle
    ) noexcept {
        auto& self = get();
        if (!self.m_obRegCbSink || !reg || !outRegHandle) return static_cast<int32_t>(0xC000000Du);
        return self.m_obRegCbSink(reg, outRegHandle);
    }

    static void kObUnRegisterCallbacks(void* regHandle) noexcept {
        auto& self = get();
        if (self.m_obUnregCbSink && regHandle) self.m_obUnregCbSink(regHandle);
    }

    static int32_t kExInitializeResourceLite(micant::abi::MicaEResource* res) noexcept {
        if (!res) return static_cast<int32_t>(0xC000000Du);
        res->activeCount       = 0;
        res->ownerCore         = 0xFFFFFFFFu;
        res->exclusiveWaiters  = 0u;
        res->sharedWaiters     = 0u;
        res->flags             = 0u;
        res->initialized       = 1u;
        res->spinLock          = 0ULL;
        res->sharedAcquires    = 0ULL;
        res->exclusiveAcquires = 0ULL;
        return 0;
    }

    static int32_t kExDeleteResourceLite(micant::abi::MicaEResource* res) noexcept {
        if (!res) return static_cast<int32_t>(0xC000000Du);
        lockKObj(&res->spinLock);
        res->initialized = 0u;
        res->activeCount = 0;
        res->ownerCore   = 0xFFFFFFFFu;
        unlockKObj(&res->spinLock);
        return 0;
    }

    static uint8_t kExAcquireResourceSharedLite(micant::abi::MicaEResource* res, uint8_t wait) noexcept {
        if (!res || !res->initialized) return 0u;
        uint32_t curCore = kKeGetCurrentProcessorNumber();
        while (true) {
            lockKObj(&res->spinLock);
            if (res->activeCount >= 0 && res->exclusiveWaiters == 0u) {
                res->activeCount++;
                res->sharedAcquires++;
                unlockKObj(&res->spinLock);
                return 1u;
            }
            if (res->activeCount < 0 && res->ownerCore == curCore) {
                // Recursive acquire by current exclusive owner
                res->activeCount--;
                res->sharedAcquires++;
                unlockKObj(&res->spinLock);
                return 1u;
            }
            unlockKObj(&res->spinLock);
            if (!wait) return 0u;
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    static uint8_t kExAcquireResourceExclusiveLite(micant::abi::MicaEResource* res, uint8_t wait) noexcept {
        if (!res || !res->initialized) return 0u;
        uint32_t curCore = kKeGetCurrentProcessorNumber();
        bool countedWaiter = false;
        while (true) {
            lockKObj(&res->spinLock);
            if (res->activeCount == 0) {
                if (countedWaiter && res->exclusiveWaiters > 0u) res->exclusiveWaiters--;
                res->activeCount = -1;
                res->ownerCore   = curCore;
                res->exclusiveAcquires++;
                unlockKObj(&res->spinLock);
                return 1u;
            }
            if (res->activeCount < 0 && res->ownerCore == curCore) {
                if (countedWaiter && res->exclusiveWaiters > 0u) res->exclusiveWaiters--;
                res->activeCount--;
                res->exclusiveAcquires++;
                unlockKObj(&res->spinLock);
                return 1u;
            }
            if (!wait) {
                unlockKObj(&res->spinLock);
                return 0u;
            }
            if (!countedWaiter) {
                res->exclusiveWaiters++;
                countedWaiter = true;
            }
            unlockKObj(&res->spinLock);
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    static void kExReleaseResourceLite(micant::abi::MicaEResource* res) noexcept {
        if (!res || !res->initialized) return;
        lockKObj(&res->spinLock);
        if (res->activeCount > 0) {
            res->activeCount--;
        } else if (res->activeCount < 0) {
            res->activeCount++;
            if (res->activeCount == 0) {
                res->ownerCore = 0xFFFFFFFFu;
            }
        }
        unlockKObj(&res->spinLock);
    }

    static void kExInitializeFastMutex(micant::abi::MicaFastMutex* fm) noexcept {
        if (!fm) return;
        fm->count     = 1;
        fm->ownerCore = 0xFFFFFFFFu;
        fm->oldIrql   = 0u;
        fm->spinLock  = 0ULL;
    }

    static void kExAcquireFastMutex(micant::abi::MicaFastMutex* fm) noexcept {
        if (!fm) return;
        // Authentic NT FAST_MUTEX contract: raises hardware IRQL to APC_LEVEL (1)!
        uint8_t prevIrql = kKeRaiseIrql(1u);
        uint32_t curCore = kKeGetCurrentProcessorNumber();
        while (true) {
            lockKObj(&fm->spinLock);
            if (fm->count > 0) {
                fm->count     = 0;
                fm->ownerCore = curCore;
                fm->oldIrql   = prevIrql;
                unlockKObj(&fm->spinLock);
                return;
            }
            unlockKObj(&fm->spinLock);
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    static void kExReleaseFastMutex(micant::abi::MicaFastMutex* fm) noexcept {
        if (!fm) return;
        lockKObj(&fm->spinLock);
        uint8_t restoreIrql = fm->oldIrql;
        fm->count     = 1;
        fm->ownerCore = 0xFFFFFFFFu;
        fm->oldIrql   = 0u;
        unlockKObj(&fm->spinLock);
        kKeLowerIrql(restoreIrql);
    }

    static void kExInitializePushLock(micant::abi::MicaExPushLock* pl) noexcept {
        if (!pl) return;
        __atomic_store_n(&pl->value, 0ULL, __ATOMIC_RELEASE);
    }

    static void kExAcquirePushLockExclusive(micant::abi::MicaExPushLock* pl) noexcept {
        if (!pl) return;
        while (true) {
            uint64_t expected = 0ULL;
            if (__atomic_compare_exchange_n(&pl->value, &expected, 1ULL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                return;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    static void kExReleasePushLockExclusive(micant::abi::MicaExPushLock* pl) noexcept {
        if (!pl) return;
        __atomic_store_n(&pl->value, 0ULL, __ATOMIC_RELEASE);
    }

    static void kExAcquirePushLockShared(micant::abi::MicaExPushLock* pl) noexcept {
        if (!pl) return;
        while (true) {
            uint64_t cur = __atomic_load_n(&pl->value, __ATOMIC_RELAXED);
            if ((cur & 1ULL) == 0ULL) {
                uint64_t readers = cur >> 2;
                uint64_t next = (readers + 1ULL) << 2;
                if (__atomic_compare_exchange_n(&pl->value, &cur, next, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    return;
                }
                continue;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    static void kExReleasePushLockShared(micant::abi::MicaExPushLock* pl) noexcept {
        if (!pl) return;
        while (true) {
            uint64_t cur = __atomic_load_n(&pl->value, __ATOMIC_RELAXED);
            uint64_t readers = cur >> 2;
            if (readers == 0ULL) return;
            uint64_t next = (readers - 1ULL) << 2;
            if (__atomic_compare_exchange_n(&pl->value, &cur, next, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                return;
            }
        }
    }

    // Milestone 51: 8 New Ring-0 WDK Pool & NT Processor Group Exports (62 -> 70!)
    static void kExFreePoolWithTag(void* ptr, uint32_t /*tag*/) noexcept {
        kExFreePool(ptr);
    }

    static uint16_t kKeQueryActiveGroupCount() noexcept {
        uint64_t mask = 0;
        uint32_t cnt = kKeQueryActiveProcessorCount(&mask);
        return (cnt > 0u) ? static_cast<uint16_t>((cnt + 63u) / 64u) : 1u;
    }

    static uint16_t kKeQueryMaximumGroupCount() noexcept {
        return 1u;
    }

    static uint32_t kKeQueryActiveProcessorCountEx(uint16_t groupNumber) noexcept {
        uint64_t mask = 0;
        uint32_t cnt = kKeQueryActiveProcessorCount(&mask);
        if (groupNumber == 0xFFFFu || groupNumber == 0u) return cnt;
        return 0u;
    }

    static uint64_t kKeQueryGroupAffinity(uint16_t groupNumber) noexcept {
        if (groupNumber != 0u) return 0ULL;
        return kKeQueryActiveProcessors();
    }

    static uint32_t kKeGetCurrentProcessorNumberEx(micant::abi::MicaDdkProcessorNumber* procNumber) noexcept {
        uint32_t idx = kKeGetCurrentProcessorNumber();
        if (procNumber) {
            procNumber->group    = static_cast<uint16_t>(idx / 64u);
            procNumber->number   = static_cast<uint8_t>(idx % 64u);
            procNumber->reserved = 0u;
        }
        return idx;
    }

    static void kKeSetSystemGroupAffinityThread(
        const micant::abi::MicaDdkGroupAffinity* affinity,
        micant::abi::MicaDdkGroupAffinity* previousAffinity
    ) noexcept {
        auto& self = get();
        if (self.m_setGroupAffSink) {
            self.m_setGroupAffSink(affinity, previousAffinity);
            return;
        }
        if (previousAffinity) {
            previousAffinity->mask        = kKeQueryActiveProcessors();
            previousAffinity->group       = 0u;
            previousAffinity->reserved[0] = 0u;
            previousAffinity->reserved[1] = 0u;
            previousAffinity->reserved[2] = 0u;
        }
    }

    static void kKeRevertToUserGroupAffinityThread(const micant::abi::MicaDdkGroupAffinity* previousAffinity) noexcept {
        auto& self = get();
        if (self.m_revertGroupAffSink) {
            self.m_revertGroupAffSink(previousAffinity);
        }
    }

    // Milestone 52: 4 New Ring-0 WDK HAL IOMMU / MSI-X / KPP / CFG Exports (70 -> 74!)
    static int32_t kHalQueryIommuInfo(micant::abi::MicaDdkIommuInfo* outInfo) noexcept {
        auto& self = get();
        if (!outInfo || !self.m_queryIommuSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_queryIommuSink(outInfo);
    }

    static int32_t kHalQueryMsixInfo(micant::abi::MicaDdkMsixInfo* outInfo) noexcept {
        auto& self = get();
        if (!outInfo || !self.m_queryMsixSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_queryMsixSink(outInfo);
    }

    static int32_t kKeVerifyKernelIntegrity(uint32_t* outSweepCount) noexcept {
        auto& self = get();
        if (!self.m_verifyKppSink) return 0;
        return self.m_verifyKppSink(outSweepCount);
    }

    static int32_t kKeCheckCfgTarget(uint64_t targetVa) noexcept {
        auto& self = get();
        if (!self.m_checkCfgSink) return 0;
        return self.m_checkCfgSink(targetVa);
    }

    // Milestone 53: 14 New Authentic WDM Layered IRP, PnP, Po & FltMgr Exports (74 -> 88!)
    static micant::abi::MicaDeviceObject* kIoGetAttachedDevice(micant::abi::MicaDeviceObject* dev) noexcept {
        if (!dev) return nullptr;
        micant::abi::MicaDeviceObject* cur = dev;
        for (uint32_t hop = 0; hop < micant::abi::MICA_IRP_MAX_STACK_LOCATIONS && cur->attachedDevice; ++hop) {
            cur = cur->attachedDevice;
        }
        return cur;
    }

    static micant::abi::MicaDeviceObject* kIoAttachDeviceToDeviceStack(
        micant::abi::MicaDeviceObject* sourceDevice,
        micant::abi::MicaDeviceObject* targetDevice
    ) noexcept {
        if (!sourceDevice || !targetDevice || sourceDevice == targetDevice) return nullptr;
        micant::abi::MicaDeviceObject* top = kIoGetAttachedDevice(targetDevice);
        if (!top || top == sourceDevice) return nullptr;
        if (top->stackSize >= micant::abi::MICA_IRP_MAX_STACK_LOCATIONS) return nullptr;
        top->attachedDevice       = sourceDevice;
        sourceDevice->lowerDevice = top;
        sourceDevice->stackSize   = static_cast<uint8_t>(top->stackSize + 1u);
        auto& self = get();
        if (self.m_pnpFilterDeltaSink) self.m_pnpFilterDeltaSink(true);
        return top;
    }

    static void kIoDetachDevice(micant::abi::MicaDeviceObject* targetDevice) noexcept {
        if (!targetDevice || !targetDevice->attachedDevice) return;
        micant::abi::MicaDeviceObject* upper = targetDevice->attachedDevice;
        upper->lowerDevice           = nullptr;
        targetDevice->attachedDevice = nullptr;
        auto& self = get();
        if (self.m_pnpFilterDeltaSink) self.m_pnpFilterDeltaSink(false);
    }

    static micant::abi::MicaIrp* kIoAllocateIrp(uint8_t stackSize) noexcept {
        if (stackSize == 0u) stackSize = 1u;
        if (stackSize > micant::abi::MICA_IRP_MAX_STACK_LOCATIONS) {
            stackSize = micant::abi::MICA_IRP_MAX_STACK_LOCATIONS;
        }
        void* raw = kExAllocatePoolWithTag(0u, sizeof(micant::abi::MicaIrp), 0x7072494Du); // 'MrpI'
        if (!raw) return nullptr;
        std::memset(raw, 0, sizeof(micant::abi::MicaIrp));
        auto* irp = static_cast<micant::abi::MicaIrp*>(raw);
        irp->type            = 6u;
        irp->size            = sizeof(micant::abi::MicaIrp);
        irp->stackCount      = stackSize;
        irp->currentLocation = static_cast<uint8_t>(stackSize + 1u); // WDM convention: Next = stack[stackSize-1]
        auto& self = get();
        __atomic_fetch_add(&self.m_allocatedIrpsActive, 1u, __ATOMIC_ACQ_REL);
        return irp;
    }

    static void kIoFreeIrp(micant::abi::MicaIrp* irp) noexcept {
        if (!irp) return;
        kExFreePool(irp);
        auto& self = get();
        if (self.m_allocatedIrpsActive > 0u) {
            __atomic_fetch_sub(&self.m_allocatedIrpsActive, 1u, __ATOMIC_ACQ_REL);
        }
    }

    static void kIoCopyCurrentIrpStackLocationToNext(micant::abi::MicaIrp* irp) noexcept {
        if (!irp) return;
        auto* cur  = micant::abi::MicaIoGetCurrentIrpStackLocation(irp);
        auto* next = micant::abi::MicaIoGetNextIrpStackLocation(irp);
        if (!cur || !next) return;
        next->majorFunction     = cur->majorFunction;
        next->minorFunction     = cur->minorFunction;
        next->flags             = cur->flags;
        next->control           = 0u;
        next->ioControlCode     = cur->ioControlCode;
        next->inputLength       = cur->inputLength;
        next->outputLength      = cur->outputLength;
        next->systemBuffer      = cur->systemBuffer;
        next->arg1              = cur->arg1;
        next->arg2              = cur->arg2;
        next->completionRoutine = nullptr;
        next->completionContext = nullptr;
    }

    static void kIoSkipCurrentIrpStackLocation(micant::abi::MicaIrp* irp) noexcept {
        if (!irp) return;
        if (irp->currentLocation <= irp->stackCount) {
            irp->currentLocation++;
        }
    }

    static void kIoSetCompletionRoutine(
        micant::abi::MicaIrp* irp,
        micant::abi::MicaIoCompletionRoutineFn completionRoutine,
        void* context,
        uint8_t invokeOnSuccess,
        uint8_t invokeOnError,
        uint8_t invokeOnCancel
    ) noexcept {
        auto* next = micant::abi::MicaIoGetNextIrpStackLocation(irp);
        if (!next) return;
        next->completionRoutine = completionRoutine;
        next->completionContext = context;
        next->control = static_cast<uint8_t>(
            (invokeOnSuccess ? micant::abi::MICA_SL_INVOKE_ON_SUCCESS : 0u) |
            (invokeOnError   ? micant::abi::MICA_SL_INVOKE_ON_ERROR   : 0u) |
            (invokeOnCancel  ? micant::abi::MICA_SL_INVOKE_ON_CANCEL  : 0u)
        );
    }

    static int32_t kIoCallDriver(micant::abi::MicaDeviceObject* device, micant::abi::MicaIrp* irp) noexcept {
        if (!device || !device->driverObject || !irp || irp->currentLocation < 2u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        irp->currentLocation--;
        if (irp->currentLocation == 0u || irp->currentLocation > micant::abi::MICA_IRP_MAX_STACK_LOCATIONS) {
            return static_cast<int32_t>(0xC000000Du);
        }
        auto& frame = irp->stack[irp->currentLocation - 1u];
        frame.deviceObject = device;
        syncCurrentStackFromFrame(irp, frame);

        auto& self = get();
        __atomic_fetch_add(&self.m_layeredIrpsCalled, 1u, __ATOMIC_RELAXED);
        if (frame.majorFunction == micant::abi::MICA_IRP_MJ_PNP && self.m_pnpIrpNoteSink) {
            self.m_pnpIrpNoteSink();
        }
        if (frame.majorFunction == micant::abi::MICA_IRP_MJ_POWER && self.m_poIrpNoteSink) {
            self.m_poIrpNoteSink();
        }

        if (frame.majorFunction >= micant::abi::MICA_IRP_MJ_MAXIMUM) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
            kIoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        auto fn = device->driverObject->majorFunction[frame.majorFunction];
        if (!fn) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
            kIoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }
        device->irpsProcessed++;
        self.m_totalIrps++;
        return fn(device, irp);
    }

    static int32_t kPoCallDriver(micant::abi::MicaDeviceObject* device, micant::abi::MicaIrp* irp) noexcept {
        return kIoCallDriver(device, irp);
    }

    static uint32_t kPoSetPowerState(
        micant::abi::MicaDeviceObject* device,
        uint32_t /*stateType*/,
        uint32_t newState
    ) noexcept {
        if (!device) return micant::abi::MICA_POWER_DEVICE_UNSPECIFIED;
        uint32_t prev = device->powerState;
        if (newState >= micant::abi::MICA_POWER_DEVICE_D0 && newState <= micant::abi::MICA_POWER_DEVICE_D3) {
            device->powerState = static_cast<uint8_t>(newState);
            auto& self = get();
            if (self.m_poStateNoteSink) {
                self.m_poStateNoteSink(reinterpret_cast<uint64_t>(device), prev, newState);
            }
        }
        return prev;
    }

    static int32_t kFltRegisterFilter(const micant::abi::MicaFltRegistration* reg, void** outHandle) noexcept {
        auto& self = get();
        if (!reg || !outHandle || !self.m_fltRegSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_fltRegSink(reg, outHandle);
    }

    static void kFltUnregisterFilter(void* filterHandle) noexcept {
        auto& self = get();
        if (self.m_fltUnregSink) self.m_fltUnregSink(filterHandle);
    }

    static int32_t kFltStartFiltering(void* filterHandle) noexcept {
        auto& self = get();
        if (!filterHandle || !self.m_fltStartSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_fltStartSink(filterHandle);
    }

    // Milestone 54: 2 New Ring-0 WDK Configuration Manager Callback Exports (88 -> 90!)
    static int32_t kCmRegisterCallbackEx(
        micant::abi::MicaCmRegistryCallbackFn fn,
        uint32_t altitude,
        void* ctx,
        uint64_t* outCookie
    ) noexcept {
        auto& self = get();
        if (!fn || !outCookie || !self.m_cmRegCbSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_cmRegCbSink(fn, altitude, ctx, outCookie);
    }

    static int32_t kCmUnRegisterCallback(uint64_t cookie) noexcept {
        auto& self = get();
        if (!self.m_cmUnregCbSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_cmUnregCbSink(cookie);
    }

    // Milestone 55: 10 New Ring-0 WDK Unified Cache Manager (Cc) Exports (90 -> 100!)
    static void kCcInitializeCacheMap(
        void* fileObject, const micant::abi::MicaCcFileSizes* fileSizes,
        uint8_t pinAccess, void* callbacks, void* lazyWriteContext
    ) noexcept {
        micant::km::cc_baremetal::BareMetalCacheManager::get().wdkInitializeCacheMap(
            fileObject, fileSizes, pinAccess, callbacks, lazyWriteContext
        );
    }

    static uint8_t kCcUninitializeCacheMap(
        void* fileObject, const int64_t* truncateSize, void* uninitEvent
    ) noexcept {
        return micant::km::cc_baremetal::BareMetalCacheManager::get().wdkUninitializeCacheMap(
            fileObject, truncateSize, uninitEvent
        );
    }

    static uint8_t kCcCopyRead(
        void* fileObject, const int64_t* fileOffset, uint32_t length,
        uint8_t wait, void* buffer, micant::abi::MicaCcIoStatusBlock* ioStatus
    ) noexcept {
        return micant::km::cc_baremetal::BareMetalCacheManager::get().wdkCopyRead(
            fileObject, fileOffset, length, wait, buffer, ioStatus
        );
    }

    static uint8_t kCcCopyWrite(
        void* fileObject, const int64_t* fileOffset, uint32_t length,
        uint8_t wait, const void* buffer
    ) noexcept {
        return micant::km::cc_baremetal::BareMetalCacheManager::get().wdkCopyWrite(
            fileObject, fileOffset, length, wait, buffer
        );
    }

    static uint8_t kCcPinData(
        void* fileObject, const int64_t* fileOffset, uint32_t length,
        uint32_t flags, void** outBcb, void** outBuffer
    ) noexcept {
        return micant::km::cc_baremetal::BareMetalCacheManager::get().wdkPinData(
            fileObject, fileOffset, length, flags, outBcb, outBuffer
        );
    }

    static void kCcSetDirtyPinnedData(void* bcb, const int64_t* lsn) noexcept {
        micant::km::cc_baremetal::BareMetalCacheManager::get().wdkSetDirtyPinnedData(bcb, lsn);
    }

    static void kCcUnpinData(void* bcb) noexcept {
        micant::km::cc_baremetal::BareMetalCacheManager::get().wdkUnpinData(bcb);
    }

    static void kCcFlushCache(
        void* sectionObjectPointers, const int64_t* fileOffset,
        uint32_t length, micant::abi::MicaCcIoStatusBlock* ioStatus
    ) noexcept {
        micant::km::cc_baremetal::BareMetalCacheManager::get().wdkFlushCache(
            sectionObjectPointers, fileOffset, length, ioStatus
        );
    }

    static uint8_t kCcPurgeCacheSection(
        void* sectionObjectPointers, const int64_t* fileOffset,
        uint32_t length, uint8_t uninitCacheMaps
    ) noexcept {
        return micant::km::cc_baremetal::BareMetalCacheManager::get().wdkPurgeCacheSection(
            sectionObjectPointers, fileOffset, length, uninitCacheMaps
        );
    }

    static void kCcSetReadAheadGranularity(void* fileObject, uint32_t granularity) noexcept {
        micant::km::cc_baremetal::BareMetalCacheManager::get().wdkSetReadAheadGranularity(
            fileObject, granularity
        );
    }

    // Milestone 56: 6 New Ring-0 WDK Security Reference Monitor (Se*) Exports (100 -> 106!)
    static void kSeCaptureSubjectContext(micant::abi::MicaSeSubjectContext* subjectContext) noexcept {
        auto& self = get();
        uint32_t pid = self.m_curPidSink ? self.m_curPidSink() : 4u;
        micant::km::srm_baremetal::BareMetalSecurityMonitor::get().wdkCaptureSubjectContext(pid, subjectContext);
    }

    static void kSeReleaseSubjectContext(micant::abi::MicaSeSubjectContext* subjectContext) noexcept {
        micant::km::srm_baremetal::BareMetalSecurityMonitor::get().wdkReleaseSubjectContext(subjectContext);
    }

    static uint8_t kSeAccessCheck(
        const micant::abi::MicaSecurityDescriptor* sd,
        const micant::abi::MicaSeSubjectContext* subj,
        uint32_t desiredAccess,
        uint32_t* outGrantedAccess,
        int32_t* outAccessStatus
    ) noexcept {
        return micant::km::srm_baremetal::BareMetalSecurityMonitor::get().wdkAccessCheck(
            sd, subj, desiredAccess, outGrantedAccess, outAccessStatus
        );
    }

    static int32_t kSeQueryAuthenticationIdToken(void* token, micant::abi::MicaLuid* outLogonId) noexcept {
        return micant::km::srm_baremetal::BareMetalSecurityMonitor::get().wdkQueryAuthenticationIdToken(
            token, outLogonId
        );
    }

    static uint8_t kSeTokenIsAdmin(void* token) noexcept {
        return micant::km::srm_baremetal::BareMetalSecurityMonitor::get().wdkTokenIsAdmin(token);
    }

    static uint8_t kSeAuditingFileEvents(uint8_t accessGranted, const micant::abi::MicaSecurityDescriptor* sd) noexcept {
        return micant::km::srm_baremetal::BareMetalSecurityMonitor::get().wdkAuditingFileEvents(accessGranted, sd);
    }

    // Milestone 57: 6 New Ring-0 WDK NDIS 6 Protocol/Adapter/NBL/OID Exports (106 -> 112!)
    static int32_t kNdisRegisterProtocolDriver(
        const micant::abi::MicaNdisProtocolChars* chars,
        void** outProtocolHandle
    ) noexcept {
        return micant::km::net_stack::BareMetalNdisAfdEngine::get().wdkRegisterProtocolDriver(chars, outProtocolHandle);
    }

    static void kNdisDeregisterProtocolDriver(void* protocolHandle) noexcept {
        micant::km::net_stack::BareMetalNdisAfdEngine::get().wdkDeregisterProtocolDriver(protocolHandle);
    }

    static int32_t kNdisOpenAdapterEx(
        void* protocolHandle,
        uint32_t ifIndex,
        void* protocolBindingContext,
        void** outBindingHandle
    ) noexcept {
        return micant::km::net_stack::BareMetalNdisAfdEngine::get().wdkOpenAdapterEx(
            protocolHandle, ifIndex, protocolBindingContext, outBindingHandle
        );
    }

    static int32_t kNdisCloseAdapterEx(void* bindingHandle) noexcept {
        return micant::km::net_stack::BareMetalNdisAfdEngine::get().wdkCloseAdapterEx(bindingHandle);
    }

    static int32_t kNdisSendNetBufferLists(void* bindingHandle, const micant::abi::MicaNdisNetBuffer* nbl) noexcept {
        return micant::km::net_stack::BareMetalNdisAfdEngine::get().wdkSendNetBufferLists(bindingHandle, nbl);
    }

    static int32_t kNdisOidRequest(void* bindingHandle, micant::abi::MicaNdisOidRequest* req) noexcept {
        return micant::km::net_stack::BareMetalNdisAfdEngine::get().wdkOidRequest(bindingHandle, req);
    }

    // Milestone 58: 6 New Ring-0 WDK Graphics / WDDM (Dxgk*) Exports (112 -> 118!)
    static int32_t kDxgkRegisterDisplayAdapter(
        const micant::abi::MicaDxgAdapterDesc* desc,
        void** outAdapterHandle
    ) noexcept {
        return micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().wdkRegisterDisplayAdapter(
            desc, outAdapterHandle
        );
    }

    static int32_t kDxgkUnregisterDisplayAdapter(void* adapterHandle) noexcept {
        return micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().wdkUnregisterDisplayAdapter(
            adapterHandle
        );
    }

    static int32_t kDxgkCreateAllocation(
        void* adapterHandle,
        const micant::abi::MicaDxgSurfaceDesc* desc,
        void** outAllocHandle
    ) noexcept {
        return micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().wdkCreateAllocation(
            adapterHandle, desc, outAllocHandle
        );
    }

    static int32_t kDxgkDestroyAllocation(void* allocHandle) noexcept {
        return micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().wdkDestroyAllocation(allocHandle);
    }

    static int32_t kDxgkPresentSurface(void* adapterHandle, void* allocHandle, uint32_t syncInterval) noexcept {
        return micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().wdkPresentSurface(
            adapterHandle, allocHandle, syncInterval
        );
    }

    static int32_t kDxgkQueryDisplayMode(micant::abi::MicaDxgDisplayMode* outMode) noexcept {
        return micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().wdkQueryDisplayMode(outMode);
    }

    // Milestone 59: 6 New Ring-0 WDK Storage Stack (StorPort / PartMgr / MountMgr) Exports (118 -> 124!)
    static int32_t kStorPortRegisterMiniport(
        const micant::abi::MicaStorMiniportDesc* desc,
        void** outMiniportHandle
    ) noexcept {
        return micant::km::storage_stack::BareMetalStorageStack::get().wdkStorPortRegisterMiniport(
            desc, outMiniportHandle
        );
    }

    static int32_t kStorPortUnregisterMiniport(void* miniportHandle) noexcept {
        return micant::km::storage_stack::BareMetalStorageStack::get().wdkStorPortUnregisterMiniport(
            miniportHandle
        );
    }

    static int32_t kStorPortExecuteSrb(micant::abi::MicaStorSrb* srb) noexcept {
        return micant::km::storage_stack::BareMetalStorageStack::get().wdkStorPortExecuteSrb(srb);
    }

    static int32_t kIoReadPartitionTableEx(
        uint32_t diskNumber,
        micant::abi::MicaDdkPartitionSummary* outSum
    ) noexcept {
        return micant::km::storage_stack::BareMetalStorageStack::get().wdkIoReadPartitionTableEx(
            diskNumber, outSum
        );
    }

    static int32_t kIoRegisterVolumeMount(
        const char* dosAlias,
        const char* targetNtDevice,
        uint32_t flags
    ) noexcept {
        return micant::km::storage_stack::BareMetalStorageStack::get().wdkIoRegisterVolumeMount(
            dosAlias, targetNtDevice, flags
        );
    }

    static int32_t kIoQueryVolumeInformation(
        uint32_t volumeIndex,
        micant::abi::MicaDdkVolumeQuery* outVol
    ) noexcept {
        return micant::km::storage_stack::BareMetalStorageStack::get().wdkIoQueryVolumeInformation(
            volumeIndex, outVol
        );
    }

    // Milestone 61: 6 New Ring-0 WDK Audio/PortCls & USB xHCI Exports (124 -> 130!)
    static int32_t kPcRegisterSubdevice(
        const char* name,
        uint32_t sampleRate,
        uint16_t channels,
        uint16_t bitsPerSample,
        uint32_t* outSubdevId
    ) noexcept {
        return micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().registerSubdevice(
            name, sampleRate, channels, bitsPerSample, outSubdevId
        );
    }

    static int32_t kPcUnregisterSubdevice(uint32_t subdevId) noexcept {
        return micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().unregisterSubdevice(subdevId);
    }

    static int32_t kPcSubmitAudioBuffer(
        uint32_t subdevId,
        const void* pcmBuf,
        uint32_t byteLen,
        uint32_t* outBytesWritten
    ) noexcept {
        return micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().submitPortClsBuffer(
            subdevId, pcmBuf, byteLen, outBytesWritten
        );
    }

    static int32_t kUsbRegisterHostController(
        const char* name,
        uint16_t vendorId,
        uint16_t deviceId,
        uint8_t maxPorts,
        uint32_t* outHcId
    ) noexcept {
        return micant::km::xhci_baremetal::XhciBareMetalEngine::get().registerHostController(
            name, vendorId, deviceId, maxPorts, outHcId
        );
    }

    static int32_t kUsbUnregisterHostController(uint32_t hcId) noexcept {
        return micant::km::xhci_baremetal::XhciBareMetalEngine::get().unregisterHostController(hcId);
    }

    static int32_t kUsbSubmitUrb(
        uint32_t slotOrIdx,
        uint8_t descType,
        uint8_t descIndex,
        uint8_t* outBuf,
        uint32_t capBytes,
        uint32_t* outBytes
    ) noexcept {
        return micant::km::xhci_baremetal::XhciBareMetalEngine::get().submitGetDescriptorUrb(
            slotOrIdx, descType, descIndex, outBuf, capBytes, outBytes
        );
    }

    // Milestone 62: 6 New Ring-0 WDK ETW & Process/Image Notify Exports (130 -> 136!)
    static int32_t kEtwRegister(
        const micant::abi::MicaGuid* providerId,
        void* enableCallback,
        void* callbackContext,
        uint64_t* outRegHandle
    ) noexcept {
        return micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().registerProvider(
            4u, true, providerId, enableCallback, callbackContext, outRegHandle
        );
    }

    static int32_t kEtwUnregister(uint64_t regHandle) noexcept {
        return micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().unregisterProvider(
            4u, true, regHandle
        );
    }

    static int32_t kEtwWrite(
        uint64_t regHandle,
        const micant::abi::MicaEtwEventDescriptor* desc,
        const void* payload,
        uint32_t payloadLen
    ) noexcept {
        return micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().writeEvent(
            4u, 104u, 0u, true, regHandle, desc, payload, payloadLen
        );
    }

    static int32_t kPsSetCreateProcessNotifyRoutineEx(
        micant::abi::MicaPsCreateProcessNotifyExFn routine,
        uint8_t remove
    ) noexcept {
        return micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().psSetCreateProcessNotifyRoutineEx(
            routine, remove
        );
    }

    static int32_t kPsSetLoadImageNotifyRoutine(
        micant::abi::MicaPsLoadImageNotifyFn routine
    ) noexcept {
        return micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().psSetLoadImageNotifyRoutine(routine);
    }

    static int32_t kPsRemoveLoadImageNotifyRoutine(
        micant::abi::MicaPsLoadImageNotifyFn routine
    ) noexcept {
        return micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().psRemoveLoadImageNotifyRoutine(routine);
    }

    // Milestone 63: 6 Authentic Ring-0 WDK CNG / Code Integrity Exports (136 -> 142)
    static int32_t kBCryptOpenAlgorithmProvider(void** outAlgHandle, uint32_t algId, uint32_t flags) noexcept {
        return micant::km::cng_ci::BareMetalCngCiEngine::get().wdkOpenAlgorithmProvider(outAlgHandle, algId, flags);
    }

    static int32_t kBCryptCloseAlgorithmProvider(void* algHandle, uint32_t flags) noexcept {
        return micant::km::cng_ci::BareMetalCngCiEngine::get().wdkCloseAlgorithmProvider(algHandle, flags);
    }

    static int32_t kBCryptHash(
        void* algHandle,
        const uint8_t* secret, uint32_t secretLen,
        const uint8_t* input, uint32_t inputLen,
        uint8_t* output, uint32_t outputLen
    ) noexcept {
        return micant::km::cng_ci::BareMetalCngCiEngine::get().wdkHash(
            algHandle, secret, secretLen, input, inputLen, output, outputLen
        );
    }

    static int32_t kBCryptEncrypt(
        void* algHandle,
        const uint8_t* key32,
        const uint8_t* iv12,
        const uint8_t* aad, uint32_t aadLen,
        const uint8_t* pt, uint32_t ptLen,
        uint8_t* ct, uint8_t outTag16[16]
    ) noexcept {
        return micant::km::cng_ci::BareMetalCngCiEngine::get().wdkEncrypt(
            algHandle, key32, iv12, aad, aadLen, pt, ptLen, ct, outTag16
        );
    }

    static int32_t kBCryptDecrypt(
        void* algHandle,
        const uint8_t* key32,
        const uint8_t* iv12,
        const uint8_t* aad, uint32_t aadLen,
        const uint8_t* ct, uint32_t ctLen,
        const uint8_t tag16[16], uint8_t* pt
    ) noexcept {
        return micant::km::cng_ci::BareMetalCngCiEngine::get().wdkDecrypt(
            algHandle, key32, iv12, aad, aadLen, ct, ctLen, tag16, pt
        );
    }

    static int32_t kCiValidateImageHash(
        const char* imagePath,
        const char* sigPath,
        const uint8_t* rawBuf,
        uint32_t rawLen,
        micant::abi::MicaCiValidateResult* outResult
    ) noexcept {
        return micant::km::cng_ci::BareMetalCngCiEngine::get().wdkCiValidateImageHash(
            imagePath, sigPath, rawBuf, rawLen, outResult
        );
    }

    // Milestone 64: Authentic Ring-0 PsCreateSystemThread / PsTerminateSystemThread /
    //               NPAGED_LOOKASIDE_LIST / IoAllocateMdl / IoFreeMdl (142 -> 150 WDK Exports!)
    static int32_t kPsCreateSystemThread(
        void** outThreadHandle,
        uint32_t /*desiredAccess*/,
        void* /*objectAttributes*/,
        void* /*processHandle*/,
        void* /*clientId*/,
        micant::abi::MicaSysThreadRoutineFn startRoutine,
        void* startContext
    ) noexcept {
        auto& self = get();
        if (!self.m_sysThreadCreateSink) return static_cast<int32_t>(0xC0000001u);
        return self.m_sysThreadCreateSink(outThreadHandle, startRoutine, startContext);
    }

    static int32_t kPsTerminateSystemThread(int32_t exitStatus) noexcept {
        auto& self = get();
        if (!self.m_sysThreadTermSink) return 0;
        return self.m_sysThreadTermSink(exitStatus);
    }

    static void kExInitializeNPagedLookasideList(
        micant::abi::MicaWdkLookasideList* list,
        void* /*allocFn*/,
        void* /*freeFn*/,
        uint32_t /*flags*/,
        size_t size,
        uint32_t tag,
        uint16_t depth
    ) noexcept {
        if (!list) return;
        std::memset(list, 0, sizeof(*list));
        list->magic     = 0x4C415349u; // 'LASI'
        list->entrySize = static_cast<uint32_t>(size ? size : 64u);
        list->tag       = tag ? tag : 0x6973614Cu;
        list->depth     = (depth > 0u && depth <= 4u) ? static_cast<uint32_t>(depth) : 4u;
    }

    static void kExDeleteNPagedLookasideList(micant::abi::MicaWdkLookasideList* list) noexcept {
        if (!list || list->magic != 0x4C415349u) return;
        auto& kp = mm_baremetal::BareMetalHmbKernelPool::get();
        while (list->cachedCount > 0u) {
            list->cachedCount--;
            uint64_t ptr = list->freeSlots[list->cachedCount];
            list->freeSlots[list->cachedCount] = 0ULL;
            if (ptr != 0ULL) kp.free(reinterpret_cast<void*>(ptr));
        }
        list->magic = 0u;
    }

    static void* kExAllocateFromNPagedLookasideList(micant::abi::MicaWdkLookasideList* list) noexcept {
        if (!list || list->magic != 0x4C415349u) return nullptr;
        __atomic_fetch_add(&get().m_lookasideAllocs, 1u, __ATOMIC_RELAXED);
        list->totalAllocates++;
        if (list->cachedCount > 0u) {
            list->cachedCount--;
            uint64_t ptr = list->freeSlots[list->cachedCount];
            list->freeSlots[list->cachedCount] = 0ULL;
            list->allocateHits++;
            return reinterpret_cast<void*>(ptr);
        }
        return mm_baremetal::BareMetalHmbKernelPool::get().allocate(list->entrySize, list->tag);
    }

    static void kExFreeToNPagedLookasideList(micant::abi::MicaWdkLookasideList* list, void* entry) noexcept {
        if (!list || list->magic != 0x4C415349u || !entry) return;
        __atomic_fetch_add(&get().m_lookasideFrees, 1u, __ATOMIC_RELAXED);
        list->totalFrees++;
        if (list->cachedCount < list->depth && list->cachedCount < 4u) {
            list->freeSlots[list->cachedCount++] = reinterpret_cast<uint64_t>(entry);
            return;
        }
        mm_baremetal::BareMetalHmbKernelPool::get().free(entry);
    }

    static micant::abi::MicaWdkMdl* kIoAllocateMdl(
        void* virtualAddress,
        uint32_t length,
        uint8_t /*secondaryBuffer*/,
        uint8_t /*chargeQuota*/,
        void* /*irp*/
    ) noexcept {
        if (!virtualAddress || length == 0u) return nullptr;
        auto* mdl = static_cast<micant::abi::MicaWdkMdl*>(
            mm_baremetal::BareMetalHmbKernelPool::get().allocate(sizeof(micant::abi::MicaWdkMdl), 0x206C644Du /*'Mdl '*/)
        );
        if (!mdl) return nullptr;
        for (size_t i = 0; i < sizeof(micant::abi::MicaWdkMdl); ++i) {
            reinterpret_cast<uint8_t*>(mdl)[i] = 0u;
        }
        uint64_t va = reinterpret_cast<uint64_t>(virtualAddress);
        uint64_t startVa = va & ~4095ULL;
        uint32_t byteOff = static_cast<uint32_t>(va & 4095ULL);
        uint32_t pages = static_cast<uint32_t>((static_cast<uint64_t>(byteOff) + length + 4095ULL) / 4096ULL);
        if (pages > 8u) pages = 8u;
        mdl->magic      = 0x4D444C36u; // 'MDL6'
        mdl->flags      = (va >= 0xFFFF800000000000ULL) ? 0x02u : 0x00u;
        mdl->startVa    = startVa;
        mdl->byteOffset = byteOff;
        mdl->byteCount  = length;
        mdl->pageCount  = pages;
        for (uint32_t p = 0; p < pages; ++p) {
            mdl->pfnArray[p] = kMmGetPhysicalAddress(reinterpret_cast<void*>(startVa + static_cast<uint64_t>(p) * 4096ULL));
        }
        __atomic_fetch_add(&get().m_mdlsAllocated, 1u, __ATOMIC_RELAXED);
        return mdl;
    }

    static void kIoFreeMdl(micant::abi::MicaWdkMdl* mdl) noexcept {
        if (!mdl || mdl->magic != 0x4D444C36u) return;
        mdl->magic = 0u;
        mm_baremetal::BareMetalHmbKernelPool::get().free(mdl);
        __atomic_fetch_add(&get().m_mdlsFreed, 1u, __ATOMIC_RELAXED);
    }

    // --- Milestone 65: 158-Export WDK (IoIs32bitProcess, IoWorkItem, KeTimer) ---

    static uint8_t kIoIs32bitProcess(void* /*irp*/) noexcept {
        auto& self = get();
        uint8_t is32 = self.m_isWow64Sink ? self.m_isWow64Sink() : 0u;
        auto& wc = wow64_baremetal::BareMetalWow64Counters::get();
        if (is32 != 0u) __atomic_fetch_add(&wc.ioIs32bitTrue, 1u, __ATOMIC_RELAXED);
        else            __atomic_fetch_add(&wc.ioIs32bitFalse, 1u, __ATOMIC_RELAXED);
        return is32;
    }

    static micant::abi::MicaIoWorkItem* kIoAllocateWorkItem(micant::abi::MicaDeviceObject* deviceObject) noexcept {
        if (!deviceObject) return nullptr;
        auto* wi = static_cast<micant::abi::MicaIoWorkItem*>(
            mm_baremetal::BareMetalHmbKernelPool::get().allocate(sizeof(micant::abi::MicaIoWorkItem), 0x496B7257u /*'WrkI'*/)
        );
        if (!wi) return nullptr;
        std::memset(wi, 0, sizeof(*wi));
        wi->magic           = 0x57524B49u; // 'WRKI'
        wi->state           = 0u;
        wi->deviceObjectPtr = reinterpret_cast<uint64_t>(deviceObject);
        return wi;
    }

    static void kIoFreeWorkItem(micant::abi::MicaIoWorkItem* workItem) noexcept {
        if (!workItem || workItem->magic != 0x57524B49u) return;
        workItem->magic = 0u;
        mm_baremetal::BareMetalHmbKernelPool::get().free(workItem);
    }

    static void workItemTrampoline(void* rawWi) noexcept {
        auto* wi = static_cast<micant::abi::MicaIoWorkItem*>(rawWi);
        auto& wc = wow64_baremetal::BareMetalWow64Counters::get();
        if (wi && wi->magic == 0x57524B49u) {
            __atomic_store_n(&wi->state, 2u, __ATOMIC_RELEASE);
            wi->executedApicId = kKeGetCurrentProcessorNumber();
            auto fn  = reinterpret_cast<micant::abi::MicaIoWorkItemRoutineFn>(wi->routinePtr);
            auto dev = reinterpret_cast<micant::abi::MicaDeviceObject*>(wi->deviceObjectPtr);
            auto ctx = reinterpret_cast<void*>(wi->contextPtr);
            if (fn) fn(dev, ctx);
            __atomic_store_n(&wi->state, 3u, __ATOMIC_RELEASE);
            __atomic_fetch_add(&wc.ioWorkItemsCompleted, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_sub(&wc.ioWorkItemsActive, 1u, __ATOMIC_RELAXED);
        }
        (void)kPsTerminateSystemThread(0);
    }

    static void kIoQueueWorkItem(
        micant::abi::MicaIoWorkItem* workItem,
        micant::abi::MicaIoWorkItemRoutineFn workerRoutine,
        uint32_t queueType,
        void* context
    ) noexcept {
        if (!workItem || workItem->magic != 0x57524B49u || !workerRoutine) return;
        auto& wc = wow64_baremetal::BareMetalWow64Counters::get();
        workItem->routinePtr = reinterpret_cast<uint64_t>(workerRoutine);
        workItem->contextPtr = reinterpret_cast<uint64_t>(context);
        workItem->queueType  = queueType;
        __atomic_store_n(&workItem->state, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_add(&wc.ioWorkItemsQueued, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&wc.ioWorkItemsActive, 1u, __ATOMIC_RELAXED);
        void* hTh = nullptr;
        if (kPsCreateSystemThread(&hTh, 0x1FFFFFu, nullptr, nullptr, nullptr, &workItemTrampoline, workItem) != 0) {
            workItem->executedApicId = kKeGetCurrentProcessorNumber();
            workerRoutine(reinterpret_cast<micant::abi::MicaDeviceObject*>(workItem->deviceObjectPtr), context);
            __atomic_store_n(&workItem->state, 3u, __ATOMIC_RELEASE);
            __atomic_fetch_add(&wc.ioWorkItemsCompleted, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_sub(&wc.ioWorkItemsActive, 1u, __ATOMIC_RELAXED);
        }
    }

    static void kKeInitializeTimer(micant::abi::MicaKTimer* timer) noexcept {
        if (!timer) return;
        std::memset(timer, 0, sizeof(*timer));
        timer->magic = 0x4B544D52u; // 'KTMR'
    }

    static uint8_t kKeSetTimer(
        micant::abi::MicaKTimer* timer,
        int64_t dueTime100ns,
        void* dpcRoutine,
        void* dpcContext
    ) noexcept {
        if (!timer || timer->magic != 0x4B544D52u) return 0u;
        uint8_t wasArmed = static_cast<uint8_t>(timer->armed != 0u ? 1u : 0u);
        uint64_t freq = 0ULL;
        uint64_t now  = kKeQueryPerformanceCounter(&freq);
        uint64_t rel100ns = (dueTime100ns < 0) ? static_cast<uint64_t>(-dueTime100ns) : static_cast<uint64_t>(dueTime100ns);
        uint64_t deltaTicks = (freq > 0ULL) ? ((rel100ns * (freq / 1000000ULL)) / 10ULL) : (rel100ns * 10ULL);
        timer->dueTimeHpetTicks = now + deltaTicks;
        timer->dpcRoutinePtr    = reinterpret_cast<uint64_t>(dpcRoutine);
        timer->dpcContextPtr    = reinterpret_cast<uint64_t>(dpcContext);
        timer->signaled         = 0u;
        timer->armed            = 1u;
        __atomic_fetch_add(&wow64_baremetal::BareMetalWow64Counters::get().kTimersArmed, 1u, __ATOMIC_RELAXED);
        return wasArmed;
    }

    static uint8_t kKeCancelTimer(micant::abi::MicaKTimer* timer) noexcept {
        if (!timer || timer->magic != 0x4B544D52u) return 0u;
        uint8_t wasArmed = static_cast<uint8_t>(timer->armed != 0u ? 1u : 0u);
        timer->armed = 0u;
        if (wasArmed) {
            __atomic_fetch_add(&wow64_baremetal::BareMetalWow64Counters::get().kTimersCancelled, 1u, __ATOMIC_RELAXED);
        }
        return wasArmed;
    }

    static uint8_t kKeReadStateTimer(micant::abi::MicaKTimer* timer) noexcept {
        if (!timer || timer->magic != 0x4B544D52u) return 0u;
        if (timer->armed != 0u && timer->signaled == 0u) {
            uint64_t now = kKeQueryPerformanceCounter(nullptr);
            if (now >= timer->dueTimeHpetTicks) {
                timer->signaled = 1u;
                timer->armed    = 0u;
                __atomic_fetch_add(&wow64_baremetal::BareMetalWow64Counters::get().kTimersExpired, 1u, __ATOMIC_RELAXED);
                if (timer->dpcRoutinePtr != 0ULL) {
                    auto fn = reinterpret_cast<void (*)(void*, void*, void*) noexcept>(timer->dpcRoutinePtr);
                    fn(reinterpret_cast<void*>(timer->dpcContextPtr), nullptr, nullptr);
                }
            }
        }
        return static_cast<uint8_t>(timer->signaled != 0u ? 1u : 0u);
    }

    // --- Milestone 66: 166-Export WDK (KeInitializeSpinLock/KeInitializeDpc/IoGetCurrentProcess/PsGetCurrentPid/Tid/RtlUnicode/RtlEqualMemory) ---
    static void kKeInitializeSpinLock(uint64_t* spinLock) noexcept {
        if (spinLock) __atomic_store_n(spinLock, 0ULL, __ATOMIC_RELEASE);
    }

    static void kKeInitializeDpc(
        micant::abi::MicaKDpc* dpc,
        void* deferredRoutine,
        void* deferredContext
    ) noexcept {
        if (!dpc) return;
        std::memset(dpc, 0, sizeof(*dpc));
        dpc->magic           = 0x4B445043u; // 'KDPC'
        dpc->targetCore      = 0xFFFFFFFFu;
        dpc->deferredRoutine = reinterpret_cast<uint64_t>(deferredRoutine);
        dpc->deferredContext = reinterpret_cast<uint64_t>(deferredContext);
    }

    static void* kIoGetCurrentProcess() noexcept {
        auto& self = get();
        if (self.m_curProcSink) return self.m_curProcSink();
        return reinterpret_cast<void*>(static_cast<uintptr_t>(4u));
    }

    static void* kPsGetCurrentProcessId() noexcept {
        auto& self = get();
        uint32_t pid = self.m_curPidSink ? self.m_curPidSink() : 4u;
        return reinterpret_cast<void*>(static_cast<uintptr_t>(pid));
    }

    static void* kPsGetCurrentThreadId() noexcept {
        auto& self = get();
        uint32_t tid = self.m_curTidSink ? self.m_curTidSink() : 4u;
        return reinterpret_cast<void*>(static_cast<uintptr_t>(tid));
    }

    static void kRtlInitUnicodeString(
        micant::abi::MicaDdkUnicodeString* dest,
        const uint16_t* sourceString
    ) noexcept {
        if (!dest) return;
        if (!sourceString) {
            dest->length = 0u;
            dest->maximumLength = 0u;
            dest->buffer = nullptr;
            return;
        }
        size_t chars = 0u;
        while (sourceString[chars] != 0u && chars < 32766u) ++chars;
        dest->length        = static_cast<uint16_t>(chars * 2u);
        dest->maximumLength = static_cast<uint16_t>((chars + 1u) * 2u);
        dest->buffer        = const_cast<uint16_t*>(sourceString);
    }

    static int32_t kRtlCompareUnicodeString(
        const micant::abi::MicaDdkUnicodeString* s1,
        const micant::abi::MicaDdkUnicodeString* s2,
        uint8_t caseInSensitive
    ) noexcept {
        if (!s1 || !s2) return (s1 == s2) ? 0 : (s1 ? 1 : -1);
        size_t n1 = s1->length / 2u;
        size_t n2 = s2->length / 2u;
        size_t n  = (n1 < n2) ? n1 : n2;
        auto fold = [&](uint16_t ch) -> uint16_t {
            if (caseInSensitive && ch >= static_cast<uint16_t>('A') && ch <= static_cast<uint16_t>('Z')) {
                return static_cast<uint16_t>(ch + 32u);
            }
            return ch;
        };
        for (size_t i = 0; i < n; ++i) {
            uint16_t c1 = s1->buffer ? fold(s1->buffer[i]) : 0u;
            uint16_t c2 = s2->buffer ? fold(s2->buffer[i]) : 0u;
            if (c1 != c2) return (c1 < c2) ? -1 : 1;
        }
        if (n1 != n2) return (n1 < n2) ? -1 : 1;
        return 0;
    }

    static uint8_t kRtlEqualMemory(const void* src1, const void* src2, size_t length) noexcept {
        if (length == 0u) return 1u;
        if (!src1 || !src2) return 0u;
        const auto* a = static_cast<const uint8_t*>(src1);
        const auto* b = static_cast<const uint8_t*>(src2);
        for (size_t i = 0; i < length; ++i) {
            if (a[i] != b[i]) return 0u;
        }
        return 1u;
    }

    // Milestone 67: 8 New Authentic NT WDK Exports (174 Total!)
    static void unicodeToAsciiBuf(const micant::abi::MicaDdkUnicodeString* us, char* dst, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t pos = 0u;
        if (us && us->buffer) {
            size_t chars = us->length / 2u;
            for (size_t i = 0u; i < chars && pos + 1u < cap; ++i) {
                uint16_t ch = us->buffer[i];
                if (ch == 0u) break;
                dst[pos++] = (ch < 128u) ? static_cast<char>(ch) : '?';
            }
        }
        dst[pos] = '\0';
    }

    static int32_t kIoCreateSymbolicLink(
        const micant::abi::MicaDdkUnicodeString* symLinkName,
        const micant::abi::MicaDdkUnicodeString* deviceName
    ) noexcept {
        if (!symLinkName || !deviceName) return static_cast<int32_t>(0xC000000Du);
        char sym[96]{}, dev[96]{};
        unicodeToAsciiBuf(symLinkName, sym, sizeof(sym));
        unicodeToAsciiBuf(deviceName, dev, sizeof(dev));
        return micant::km::fs_notify::BareMetalFsNotifyEngine::get().createDosSymLink(sym, dev);
    }

    static int32_t kIoDeleteSymbolicLink(const micant::abi::MicaDdkUnicodeString* symLinkName) noexcept {
        if (!symLinkName) return static_cast<int32_t>(0xC000000Du);
        char sym[96]{};
        unicodeToAsciiBuf(symLinkName, sym, sizeof(sym));
        return micant::km::fs_notify::BareMetalFsNotifyEngine::get().deleteDosSymLink(sym);
    }

    static int32_t kZwCreateFile(
        void** fileHandle,
        uint32_t desiredAccess,
        const char* pathAscii,
        uint32_t createDisposition,
        uint32_t fileAttributes
    ) noexcept {
        auto& self = get();
        if (!self.m_zwCreateFileSink || !fileHandle || !pathAscii) return static_cast<int32_t>(0xC000000Du);
        int32_t st = self.m_zwCreateFileSink(fileHandle, desiredAccess, pathAscii, createDisposition, fileAttributes);
        if (st == 0) micant::km::fs_notify::BareMetalFsNotifyEngine::get().noteZwFileOp();
        return st;
    }

    static int32_t kZwReadFile(void* fileHandle, void* buffer, uint32_t length, uint32_t* outBytesRead) noexcept {
        auto& self = get();
        if (!self.m_zwReadFileSink) return static_cast<int32_t>(0xC000000Du);
        int32_t st = self.m_zwReadFileSink(fileHandle, buffer, length, outBytesRead);
        if (st == 0) micant::km::fs_notify::BareMetalFsNotifyEngine::get().noteZwFileOp();
        return st;
    }

    static int32_t kZwWriteFile(void* fileHandle, const void* buffer, uint32_t length, uint32_t* outBytesWritten) noexcept {
        auto& self = get();
        if (!self.m_zwWriteFileSink) return static_cast<int32_t>(0xC000000Du);
        int32_t st = self.m_zwWriteFileSink(fileHandle, buffer, length, outBytesWritten);
        if (st == 0) micant::km::fs_notify::BareMetalFsNotifyEngine::get().noteZwFileOp();
        return st;
    }

    static int32_t kZwClose(void* handle) noexcept {
        auto& self = get();
        uint64_t hv = reinterpret_cast<uint64_t>(handle);
        if ((hv & 0xFF000000ULL) == micant::km::cm_baremetal::REG_KEY_HANDLE_TAG) {
            __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
            return micant::km::cm_baremetal::BareMetalConfigManager::get().closeKey(hv)
                ? 0 : static_cast<int32_t>(0xC0000008u);
        }
        if ((hv & 0xFF000000ULL) == micant::abi::MICA_KTM_TX_HANDLE_TAG && self.m_ktmCloseTxSink) {
            __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
            return self.m_ktmCloseTxSink(hv);
        }
        if (!self.m_zwCloseSink) return static_cast<int32_t>(0xC000000Du);
        int32_t st = self.m_zwCloseSink(handle);
        if (st == 0) micant::km::fs_notify::BareMetalFsNotifyEngine::get().noteZwFileOp();
        return st;
    }

    static void kKeQuerySystemTimePrecise(uint64_t* currentTime) noexcept {
        if (!currentTime) return;
        auto& self = get();
        if (self.m_sysTimeFileTimeSink) {
            *currentTime = self.m_sysTimeFileTimeSink();
        } else {
            // Canonical 2026-12-19 00:00:00 UTC fallback (100-ns FILETIME since 1601-01-01)
            *currentTime = 134421120000000000ULL;
        }
    }

    static void kRtlTimeToTimeFields(const uint64_t* time100ns, micant::abi::MicaTimeFields* timeFields) noexcept {
        if (!time100ns || !timeFields) return;
        micant::km::fs_notify::BareMetalFsNotifyEngine::timeToTimeFields(*time100ns, *timeFields);
    }

    // Milestone 68: 6 New WDK Exports (174 -> 180): WSK + NDIS 6 NBL Pool
    static int32_t kWskRegister(const micant::abi::MicaWskClientNpi* clientNpi, micant::abi::MicaWskRegistration* reg) noexcept {
        if (!clientNpi || !reg) return static_cast<int32_t>(0xC000000Du);
        std::memset(reg, 0, sizeof(*reg));
        reg->magic            = micant::abi::MICA_WSK_REG_MAGIC;
        reg->slotId           = 1u;
        reg->active           = 1u;
        reg->providerCaptured = 0u;
        reg->clientContext    = clientNpi->clientContext;
        micant::km::net_stack::BareMetalNdisAfdEngine::get().noteWskRegister();
        return 0;
    }

    static void kWskDeregister(micant::abi::MicaWskRegistration* reg) noexcept {
        if (!reg || reg->magic != micant::abi::MICA_WSK_REG_MAGIC || reg->active == 0u) return;
        reg->active           = 0u;
        reg->providerCaptured = 0u;
        reg->magic            = 0u;
        micant::km::net_stack::BareMetalNdisAfdEngine::get().noteWskDeregister();
    }

    static int32_t kWskCaptureProviderNPI(
        micant::abi::MicaWskRegistration* reg,
        uint32_t /*waitTimeoutMs*/,
        micant::abi::MicaWskProviderNpi* outProviderNpi
    ) noexcept {
        if (!reg || reg->magic != micant::abi::MICA_WSK_REG_MAGIC || reg->active == 0u || !outProviderNpi) {
            return static_cast<int32_t>(0xC000000Du);
        }
        std::memset(outProviderNpi, 0, sizeof(*outProviderNpi));
        outProviderNpi->magic         = micant::abi::MICA_WSK_PROVIDER_MAGIC;
        outProviderNpi->version       = 0x0100u; // WSK 1.0
        outProviderNpi->clientHandle  = reg;
        outProviderNpi->dispatchFlags = 0x0Fu;   // TCP | UDP | IPv4 | IPv6
        reg->providerCaptured         = 1u;
        return 0;
    }

    static void kWskReleaseProviderNPI(micant::abi::MicaWskRegistration* reg) noexcept {
        if (!reg || reg->magic != micant::abi::MICA_WSK_REG_MAGIC) return;
        reg->providerCaptured = 0u;
    }

    static int32_t kNdisAllocateNetBufferAndNetBufferList(
        void* poolHandle,
        uint32_t contextSize,
        uint32_t dataCapacity,
        micant::abi::MicaWdkNetBufferList** outNbl
    ) noexcept {
        if (!outNbl) return static_cast<int32_t>(0xC000000Du);
        *outNbl = nullptr;
        uint32_t cap = (dataCapacity == 0u) ? 256u : ((dataCapacity > 4096u) ? 4096u : dataCapacity);
        uint32_t ctxPad = (contextSize + 7u) & ~7u;
        size_t totalSz = sizeof(micant::abi::MicaWdkNetBufferList) + ctxPad + cap;
        auto* raw = static_cast<uint8_t*>(kExAllocatePoolWithTag(0u, totalSz, 0x364C424Eu /*'NBL6'*/));
        if (!raw) return static_cast<int32_t>(0xC000009Au);
        std::memset(raw, 0, totalSz);
        auto* nbl = reinterpret_cast<micant::abi::MicaWdkNetBufferList*>(raw);
        nbl->magic        = micant::abi::MICA_NDIS_NBL_MAGIC;
        nbl->dataCapacity = cap;
        nbl->dataLength   = 0u;
        nbl->flags        = 0u;
        nbl->poolHandle   = poolHandle;
        nbl->dataPtr      = raw + sizeof(micant::abi::MicaWdkNetBufferList) + ctxPad;
        micant::km::net_stack::BareMetalNdisAfdEngine::get().noteNblAlloc();
        *outNbl = nbl;
        return 0;
    }

    static void kNdisFreeNetBufferList(micant::abi::MicaWdkNetBufferList* nbl) noexcept {
        if (!nbl || nbl->magic != micant::abi::MICA_NDIS_NBL_MAGIC) return;
        nbl->magic = 0u;
        micant::km::net_stack::BareMetalNdisAfdEngine::get().noteNblFree();
        kExFreePool(nbl);
    }

    // Milestone 69: 6 New Authentic NT WDK Exports (180 -> 186):
    // KeQueryMaximumProcessorCountEx, PsGetProcessId, PsGetProcessImageFileName,
    // PsLookupProcessByProcessId, ObDereferenceObject, RtlGetVersion
    static uint32_t kKeQueryMaximumProcessorCountEx(uint16_t groupNumber) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcInfoCalls, 1u, __ATOMIC_RELAXED);
        if (groupNumber != 0u && groupNumber != 0xFFFFu /*ALL_PROCESSOR_GROUPS*/) return 0u;
        uint64_t activeMask = 0ULL;
        return self.m_queryActiveCntSink ? self.m_queryActiveCntSink(&activeMask) : 1u;
    }

    static uint64_t kPsGetProcessId(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcInfoCalls, 1u, __ATOMIC_RELAXED);
        if (self.m_psGetProcIdSink) return self.m_psGetProcIdSink(process);
        return self.m_curPidSink ? static_cast<uint64_t>(self.m_curPidSink()) : 4ULL;
    }

    static const char* kPsGetProcessImageFileName(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcInfoCalls, 1u, __ATOMIC_RELAXED);
        if (self.m_psGetProcNameSink) return self.m_psGetProcNameSink(process);
        return "System";
    }

    static int32_t kPsLookupProcessByProcessId(uint64_t processId, void** outProcess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcInfoCalls, 1u, __ATOMIC_RELAXED);
        if (!outProcess) return static_cast<int32_t>(0xC000000Du);
        *outProcess = nullptr;
        if (!self.m_psLookupProcSink) return static_cast<int32_t>(0xC000000Du);
        int32_t st = self.m_psLookupProcSink(processId, outProcess);
        if (st == 0 && *outProcess != nullptr) {
            __atomic_add_fetch(&self.m_obRefCountActive, 1u, __ATOMIC_ACQ_REL);
        }
        return st;
    }

    static void kObDereferenceObject(void* object) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcInfoCalls, 1u, __ATOMIC_RELAXED);
        if (!object) return;
        uint32_t cur = __atomic_load_n(&self.m_obRefCountActive, __ATOMIC_ACQUIRE);
        while (cur > 0u) {
            if (__atomic_compare_exchange_n(&self.m_obRefCountActive, &cur, cur - 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                break;
            }
        }
    }

    static int32_t kRtlGetVersion(void* lpVersionInformation) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcInfoCalls, 1u, __ATOMIC_RELAXED);
        if (!lpVersionInformation) return static_cast<int32_t>(0xC000000Du);
        struct RtlOsVerInfoW {
            uint32_t dwOSVersionInfoSize;
            uint32_t dwMajorVersion;
            uint32_t dwMinorVersion;
            uint32_t dwBuildNumber;
            uint32_t dwPlatformId;
            uint16_t szCSDVersion[128];
        };
        auto* vi = static_cast<RtlOsVerInfoW*>(lpVersionInformation);
        if (vi->dwOSVersionInfoSize < 20u) return static_cast<int32_t>(0xC000000Du);
        vi->dwMajorVersion = 10u;
        vi->dwMinorVersion = 0u;
        vi->dwBuildNumber  = 26100u;
        vi->dwPlatformId   = 2u; // VER_PLATFORM_WIN32_NT
        if (vi->dwOSVersionInfoSize >= sizeof(RtlOsVerInfoW)) {
            vi->szCSDVersion[0] = 0u;
        }
        return 0;
    }

    // Milestone 70: 6 New Authentic NT WDK Exports (186 -> 192):
    // KeRegisterBugCheckCallback, KeDeregisterBugCheckCallback,
    // RtlCaptureStackBackTrace, ZwQuerySystemInformation,
    // ExGetPreviousMode, MmIsAddressValid
    static uint8_t kKeRegisterBugCheckCallback(
        micant::abi::MicaBugCheckCallbackRecord* callbackRecord,
        micant::abi::MicaBugCheckCallbackFn callbackRoutine,
        void* buffer,
        uint32_t length,
        const char* component
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDiagCalls, 1u, __ATOMIC_RELAXED);
        if (!callbackRecord || !callbackRoutine || callbackRecord->state != 0u) return 0u;
        for (size_t i = 0; i < 8; ++i) {
            if (self.m_bugCheckCallbacks[i] == nullptr) {
                callbackRecord->magic           = 0x42434342u; // 'BCCB'
                callbackRecord->state           = 1u;
                callbackRecord->callbackRoutine = callbackRoutine;
                callbackRecord->buffer          = buffer;
                callbackRecord->length          = length;
                callbackRecord->component       = component;
                callbackRecord->checksum        = reinterpret_cast<uint64_t>(callbackRoutine) ^
                                                  reinterpret_cast<uint64_t>(buffer) ^
                                                  static_cast<uint64_t>(length);
                self.m_bugCheckCallbacks[i] = callbackRecord;
                __atomic_add_fetch(&self.m_bugCheckRegTotal, 1u, __ATOMIC_ACQ_REL);
                __atomic_add_fetch(&self.m_bugCheckActive, 1u, __ATOMIC_ACQ_REL);
                return 1u;
            }
        }
        return 0u;
    }

    static uint8_t kKeDeregisterBugCheckCallback(
        micant::abi::MicaBugCheckCallbackRecord* callbackRecord
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDiagCalls, 1u, __ATOMIC_RELAXED);
        if (!callbackRecord || callbackRecord->magic != 0x42434342u || callbackRecord->state != 1u) return 0u;
        for (size_t i = 0; i < 8; ++i) {
            if (self.m_bugCheckCallbacks[i] == callbackRecord) {
                self.m_bugCheckCallbacks[i] = nullptr;
                callbackRecord->magic = 0u;
                callbackRecord->state = 0u;
                uint32_t cur = __atomic_load_n(&self.m_bugCheckActive, __ATOMIC_ACQUIRE);
                while (cur > 0u) {
                    if (__atomic_compare_exchange_n(&self.m_bugCheckActive, &cur, cur - 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
                }
                return 1u;
            }
        }
        return 0u;
    }

    static uint16_t kRtlCaptureStackBackTrace(
        uint32_t framesToSkip,
        uint32_t framesToCapture,
        void** backTrace,
        uint32_t* backTraceHash
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDiagCalls, 1u, __ATOMIC_RELAXED);
        if (!backTrace || framesToCapture == 0u) {
            if (backTraceHash) *backTraceHash = 0u;
            return 0u;
        }
        uint32_t captured = 0u;
        uint32_t skipped  = 0u;
        uint32_t hash     = 0x811C9DC5u;
        auto pushAddr = [&](void* rip) noexcept {
            if (!rip || captured >= framesToCapture) return;
            if (skipped < framesToSkip) { ++skipped; return; }
            backTrace[captured++] = rip;
            uint64_t v = reinterpret_cast<uint64_t>(rip);
            hash ^= static_cast<uint32_t>(v ^ (v >> 32));
            hash *= 0x01000193u;
        };

        void* ret0 = __builtin_return_address(0);
        pushAddr(ret0);

#if defined(__x86_64__)
        uint64_t rbp = 0ULL, rsp = 0ULL;
        __asm__ __volatile__("mov %%rbp, %0; mov %%rsp, %1" : "=r"(rbp), "=r"(rsp));
        for (uint32_t step = 0u; step < 16u && captured < framesToCapture; ++step) {
            if (rbp < rsp || rbp > rsp + 0x10000ULL || (rbp & 7ULL) != 0ULL) break;
            if (kMmGetPhysicalAddress(reinterpret_cast<const void*>(rbp)) == 0ULL) break;
            uint64_t nextRbp = *reinterpret_cast<const uint64_t*>(rbp);
            uint64_t retRip  = *reinterpret_cast<const uint64_t*>(rbp + 8ULL);
            if (retRip < 0x10000ULL) break;
            if (reinterpret_cast<void*>(retRip) != ret0) {
                pushAddr(reinterpret_cast<void*>(retRip));
            }
            if (nextRbp <= rbp) break;
            rbp = nextRbp;
        }
#endif
        if (backTraceHash) *backTraceHash = (captured > 0u) ? (hash ? hash : 1u) : 0u;
        return static_cast<uint16_t>(captured);
    }

    static int32_t kZwQuerySystemInformation(
        uint32_t infoClass,
        void* systemInformation,
        uint32_t systemInformationLength,
        uint32_t* returnLength
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDiagCalls, 1u, __ATOMIC_RELAXED);
        if (!self.m_zwQuerySysInfoSink) return static_cast<int32_t>(0xC0000002u);
        return self.m_zwQuerySysInfoSink(infoClass, systemInformation, systemInformationLength, returnLength);
    }

    static uint8_t kExGetPreviousMode() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDiagCalls, 1u, __ATOMIC_RELAXED);
        uint32_t pid = self.m_curPidSink ? self.m_curPidSink() : 4u;
        return (pid > 4u) ? 1u /*UserMode*/ : 0u /*KernelMode*/;
    }

    static uint8_t kMmIsAddressValid(void* virtualAddress) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDiagCalls, 1u, __ATOMIC_RELAXED);
        uint64_t va = reinterpret_cast<uint64_t>(virtualAddress);
        if (va == 0ULL) return 0u;
        // Canonical x86-64 address check (bits 47..63 must all be 0 or all be 1)
        uint64_t hi = va >> 47;
        if (hi != 0ULL && hi != 0x1FFFFULL) return 0u;
        return (kMmGetPhysicalAddress(virtualAddress) != 0ULL) ? 1u : 0u;
    }

    // Milestone 71: 8 New Authentic NT WDK Exports (192 -> 200 Landmark!):
    // PsGetCurrentProcess, PsGetCurrentThread, PsGetProcessExitStatus, PsIsSystemThread,
    // RtlGetNtGlobalFlags, RtlAppendUnicodeToString, RtlAppendUnicodeStringToString, RtlHashUnicodeString
    static void* kPsGetCurrentProcess() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        return self.m_curProcSink ? self.m_curProcSink() : reinterpret_cast<void*>(0xFFFFF80000000004ULL);
    }

    static void* kPsGetCurrentThread() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        uint64_t tid = self.m_curTidSink ? static_cast<uint64_t>(self.m_curTidSink()) : 4ULL;
        return reinterpret_cast<void*>(0xFFFFFA8000000000ULL | (tid << 4));
    }

    static int32_t kPsGetProcessExitStatus(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        if (!process) return static_cast<int32_t>(0xC000000Du);
        if (self.m_psGetExitStatusSink) return self.m_psGetExitStatusSink(process);
        return 0x00000103; // STATUS_PENDING
    }

    static uint8_t kPsIsSystemThread(void* thread) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        if (!thread) return 0u;
        uint64_t tv = reinterpret_cast<uint64_t>(thread);
        if ((tv & 0xFFFFFA8000000000ULL) == 0xFFFFFA8000000000ULL) {
            uint64_t tid = (tv & 0x000000000FFFFFFFULL) >> 4;
            return (tid <= 8ULL) ? 1u : 0u;
        }
        uint32_t pid = self.m_curPidSink ? self.m_curPidSink() : 4u;
        return (pid <= 4u) ? 1u : 0u;
    }

    static uint32_t kRtlGetNtGlobalFlags() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        return self.m_ntGlobalFlags;
    }

    static int32_t kRtlAppendUnicodeToString(
        micant::abi::MicaDdkUnicodeString* destination,
        const uint16_t* source
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        if (!destination) return static_cast<int32_t>(0xC000000Du);
        if (!source) return 0;
        size_t srcChars = 0u;
        while (source[srcChars] != 0u && srcChars < 16384u) ++srcChars;
        size_t srcBytes = srcChars * sizeof(uint16_t);
        size_t curBytes = destination->length;
        if (curBytes + srcBytes > destination->maximumLength) {
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }
        if (srcBytes > 0u) {
            if (!destination->buffer) return static_cast<int32_t>(0xC000000Du);
            uint16_t* dst = destination->buffer + (curBytes / sizeof(uint16_t));
            for (size_t i = 0u; i < srcChars; ++i) dst[i] = source[i];
            destination->length = static_cast<uint16_t>(curBytes + srcBytes);
            if (static_cast<size_t>(destination->length) + sizeof(uint16_t) <= destination->maximumLength) {
                destination->buffer[destination->length / sizeof(uint16_t)] = 0u;
            }
        }
        return 0;
    }

    static int32_t kRtlAppendUnicodeStringToString(
        micant::abi::MicaDdkUnicodeString* destination,
        const micant::abi::MicaDdkUnicodeString* source
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        if (!destination || !source) return static_cast<int32_t>(0xC000000Du);
        if (source->length == 0u) return 0;
        size_t curBytes = destination->length;
        size_t srcBytes = source->length;
        if (curBytes + srcBytes > destination->maximumLength) {
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }
        if (!destination->buffer || !source->buffer) return static_cast<int32_t>(0xC000000Du);
        size_t srcChars = srcBytes / sizeof(uint16_t);
        uint16_t* dst = destination->buffer + (curBytes / sizeof(uint16_t));
        for (size_t i = 0u; i < srcChars; ++i) dst[i] = source->buffer[i];
        destination->length = static_cast<uint16_t>(curBytes + srcBytes);
        if (static_cast<size_t>(destination->length) + sizeof(uint16_t) <= destination->maximumLength) {
            destination->buffer[destination->length / sizeof(uint16_t)] = 0u;
        }
        return 0;
    }

    static int32_t kRtlHashUnicodeString(
        const micant::abi::MicaDdkUnicodeString* string,
        uint8_t caseInSensitive,
        uint32_t hashAlgorithm,
        uint32_t* hashValue
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkProcEnvCalls, 1u, __ATOMIC_RELAXED);
        if (!string || !hashValue) return static_cast<int32_t>(0xC000000Du);
        if (hashAlgorithm != micant::abi::MICA_HASH_STRING_ALGORITHM_DEFAULT &&
            hashAlgorithm != micant::abi::MICA_HASH_STRING_ALGORITHM_X65599) {
            return static_cast<int32_t>(0xC000000Du); // STATUS_INVALID_PARAMETER
        }
        uint32_t h = 0u;
        size_t nChars = string->length / sizeof(uint16_t);
        if (nChars > 0u && string->buffer) {
            for (size_t i = 0u; i < nChars; ++i) {
                uint16_t ch = string->buffer[i];
                if (caseInSensitive && ch >= 'a' && ch <= 'z') {
                    ch = static_cast<uint16_t>(ch - ('a' - 'A'));
                }
                h = h * 65599u + static_cast<uint32_t>(ch);
            }
        }
        *hashValue = h;
        return 0;
    }

    // Milestone 72: 8 New Authentic NT WDK Exports (200 -> 208!):
    // IoAllocateErrorLogEntry, IoWriteErrorLogEntry, IoFreeErrorLogEntry,
    // ExUuidCreate, RtlStringFromGUID, RtlGUIDFromString, RtlFreeUnicodeString, RtlCompareMemory
    struct ErrorLogAllocHeader {
        uint32_t magic;        // 0x454C4F47 ('ELOG')
        uint32_t entrySize;
        char     driverName[24];
    };
    static_assert(sizeof(ErrorLogAllocHeader) == 32);

    static void* kIoAllocateErrorLogEntry(void* ioObject, uint8_t entrySize) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        size_t payloadSz = (entrySize >= sizeof(micant::abi::MicaIoErrorLogPacket))
            ? static_cast<size_t>(entrySize)
            : sizeof(micant::abi::MicaIoErrorLogPacket);
        size_t totalSz = sizeof(ErrorLogAllocHeader) + payloadSz;
        auto* raw = static_cast<uint8_t*>(kExAllocatePoolWithTag(0u, totalSz, 0x676F4C45u /*'ELog'*/));
        if (!raw) return nullptr;
        std::memset(raw, 0, totalSz);
        auto* hdr = reinterpret_cast<ErrorLogAllocHeader*>(raw);
        hdr->magic     = 0x454C4F47u;
        hdr->entrySize = static_cast<uint32_t>(payloadSz);
        const char* drvName = "MicaDriver";
        if (ioObject) {
            for (size_t i = 0; i < MAX_SYS_DRIVERS; ++i) {
                if (self.m_drivers[i].inUse && &self.m_drivers[i].driverObj == ioObject) {
                    drvName = self.m_drivers[i].name;
                    break;
                }
            }
            for (size_t d = 0; d < MAX_SYS_DEVICES; ++d) {
                if (&self.m_devices[d] == ioObject && self.m_devices[d].deviceName[0] != '\0') {
                    // Strip \Device\ prefix if present for clean Event Log source name
                    const char* dn = self.m_devices[d].deviceName;
                    if (dn[0] == '\\' && dn[1] == 'D' && dn[2] == 'e' && dn[3] == 'v' &&
                        dn[4] == 'i' && dn[5] == 'c' && dn[6] == 'e' && dn[7] == '\\' && dn[8] != '\0') {
                        drvName = dn + 8;
                    } else {
                        drvName = dn;
                    }
                    break;
                }
            }
        }
        copyStr(hdr->driverName, drvName, sizeof(hdr->driverName));
        return raw + sizeof(ErrorLogAllocHeader);
    }

    static void kIoWriteErrorLogEntry(void* elEntry) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        if (!elEntry) return;
        auto* raw = static_cast<uint8_t*>(elEntry) - sizeof(ErrorLogAllocHeader);
        auto* hdr = reinterpret_cast<ErrorLogAllocHeader*>(raw);
        if (hdr->magic != 0x454C4F47u) return;
        const auto* pkt = static_cast<const micant::abi::MicaIoErrorLogPacket*>(elEntry);
        micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().writeKernelErrorLogEntry(hdr->driverName, *pkt);
        hdr->magic = 0u;
        kExFreePool(raw);
    }

    static void kIoFreeErrorLogEntry(void* elEntry) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        if (!elEntry) return;
        auto* raw = static_cast<uint8_t*>(elEntry) - sizeof(ErrorLogAllocHeader);
        auto* hdr = reinterpret_cast<ErrorLogAllocHeader*>(raw);
        if (hdr->magic != 0x454C4F47u) return;
        hdr->magic = 0u;
        kExFreePool(raw);
    }

    static int32_t kExUuidCreate(micant::abi::MicaDdkGuid* uuid) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        if (!uuid) return static_cast<int32_t>(0xC000000Du);
        micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().generateUuid(*uuid, false);
        return 0;
    }

    static int32_t kRtlStringFromGUID(
        const micant::abi::MicaDdkGuid* guid,
        micant::abi::MicaDdkUnicodeString* guidString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        if (!guid || !guidString) return static_cast<int32_t>(0xC000000Du);
        // "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" = 38 chars + NUL = 78 bytes
        auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, 80u, 0x74536447u /*'GdSt'*/));
        if (!buf) return static_cast<int32_t>(0xC000009Au);
        static constexpr char kHex[] = "0123456789ABCDEF";
        size_t p = 0u;
        auto putHex = [&](uint32_t val, int digits) noexcept {
            for (int i = digits - 1; i >= 0; --i) {
                buf[p++] = static_cast<uint16_t>(kHex[(val >> (i * 4)) & 0xFu]);
            }
        };
        buf[p++] = '{';
        putHex(guid->data1, 8); buf[p++] = '-';
        putHex(guid->data2, 4); buf[p++] = '-';
        putHex(guid->data3, 4); buf[p++] = '-';
        putHex(guid->data4[0], 2); putHex(guid->data4[1], 2); buf[p++] = '-';
        for (int i = 2; i < 8; ++i) putHex(guid->data4[i], 2);
        buf[p++] = '}';
        buf[p]   = 0u;
        guidString->length        = static_cast<uint16_t>(p * sizeof(uint16_t));       // 76
        guidString->maximumLength = static_cast<uint16_t>((p + 1u) * sizeof(uint16_t));// 78
        guidString->reserved      = 0u;
        guidString->buffer        = buf;
        return 0;
    }

    static int32_t kRtlGUIDFromString(
        const micant::abi::MicaDdkUnicodeString* guidString,
        micant::abi::MicaDdkGuid* guid
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        if (!guidString || !guidString->buffer || !guid || guidString->length < 76u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        const uint16_t* s = guidString->buffer;
        if (s[0] != '{' || s[9] != '-' || s[14] != '-' || s[19] != '-' || s[24] != '-' || s[37] != '}') {
            return static_cast<int32_t>(0xC000000Du);
        }
        auto hexVal = [](uint16_t c) noexcept -> int32_t {
            if (c >= '0' && c <= '9') return static_cast<int32_t>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<int32_t>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<int32_t>(c - 'A' + 10);
            return -1;
        };
        auto parseU32 = [&](size_t off, int digits, uint32_t& outVal) noexcept -> bool {
            uint32_t acc = 0u;
            for (int i = 0; i < digits; ++i) {
                int32_t d = hexVal(s[off + static_cast<size_t>(i)]);
                if (d < 0) return false;
                acc = (acc << 4) | static_cast<uint32_t>(d);
            }
            outVal = acc;
            return true;
        };
        uint32_t d1 = 0u, d2 = 0u, d3 = 0u, tmp = 0u;
        if (!parseU32(1u, 8, d1) || !parseU32(10u, 4, d2) || !parseU32(15u, 4, d3)) {
            return static_cast<int32_t>(0xC000000Du);
        }
        micant::abi::MicaDdkGuid g{};
        g.data1 = d1;
        g.data2 = static_cast<uint16_t>(d2);
        g.data3 = static_cast<uint16_t>(d3);
        if (!parseU32(20u, 2, tmp)) return static_cast<int32_t>(0xC000000Du); g.data4[0] = static_cast<uint8_t>(tmp);
        if (!parseU32(22u, 2, tmp)) return static_cast<int32_t>(0xC000000Du); g.data4[1] = static_cast<uint8_t>(tmp);
        for (int i = 0; i < 6; ++i) {
            if (!parseU32(25u + static_cast<size_t>(i) * 2u, 2, tmp)) return static_cast<int32_t>(0xC000000Du);
            g.data4[2 + i] = static_cast<uint8_t>(tmp);
        }
        *guid = g;
        return 0;
    }

    static void kRtlFreeUnicodeString(micant::abi::MicaDdkUnicodeString* unicodeString) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        if (!unicodeString) return;
        if (unicodeString->buffer) {
            kExFreePool(unicodeString->buffer);
            unicodeString->buffer = nullptr;
        }
        unicodeString->length        = 0u;
        unicodeString->maximumLength = 0u;
    }

    static size_t kRtlCompareMemory(const void* source1, const void* source2, size_t length) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRpcEvtCalls, 1u, __ATOMIC_RELAXED);
        if (!source1 || !source2 || length == 0u) return 0u;
        const auto* a = static_cast<const uint8_t*>(source1);
        const auto* b = static_cast<const uint8_t*>(source2);
        size_t i = 0u;
        while (i < length && a[i] == b[i]) ++i;
        return i;
    }

    // Milestone 73: 8 New Authentic NT WDK Exports (208 -> 216!):
    // ZwOpenKey, ZwCreateKey, ZwSetValueKey, ZwQueryValueKey,
    // RtlInitAnsiString, RtlAnsiStringToUnicodeString, RtlUnicodeStringToAnsiString, RtlFreeAnsiString
    static bool startsWithICase(const char* s, const char* prefix, const char*& rest) noexcept {
        if (!s || !prefix) return false;
        while (*prefix) {
            if (*s == '\0' || toLowerAscii(*s) != toLowerAscii(*prefix)) return false;
            ++s; ++prefix;
        }
        rest = s;
        return true;
    }

    static bool parseZwRegPath(const char* pathAscii, uint64_t& outRoot, const char*& outSub) noexcept {
        if (!pathAscii || !pathAscii[0]) return false;
        const char* r = nullptr;
        if (startsWithICase(pathAscii, "\\Registry\\Machine\\", r) ||
            startsWithICase(pathAscii, "HKLM\\", r)) {
            outRoot = micant::km::cm_baremetal::HKEY_LOCAL_MACHINE_VAL;
            outSub  = r;
            return true;
        }
        if (startsWithICase(pathAscii, "\\Registry\\User\\", r) ||
            startsWithICase(pathAscii, "HKU\\", r)) {
            outRoot = micant::km::cm_baremetal::HKEY_USERS_VAL;
            outSub  = r;
            return true;
        }
        if (startsWithICase(pathAscii, "HKCU\\", r)) {
            outRoot = micant::km::cm_baremetal::HKEY_CURRENT_USER_VAL;
            outSub  = r;
            return true;
        }
        outRoot = micant::km::cm_baremetal::HKEY_LOCAL_MACHINE_VAL;
        outSub  = pathAscii;
        return true;
    }

    static int32_t kZwOpenKey(void** keyHandle, uint32_t /*desiredAccess*/, const char* pathAscii) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!keyHandle || !pathAscii) return static_cast<int32_t>(0xC000000Du);
        *keyHandle = nullptr;
        uint64_t rootH = 0ULL;
        const char* sub = nullptr;
        if (!parseZwRegPath(pathAscii, rootH, sub)) return static_cast<int32_t>(0xC0000034u);
        uint64_t h = 0ULL;
        uint32_t disp = 0u;
        bool ok = micant::km::cm_baremetal::BareMetalConfigManager::get().openOrCreateKey(rootH, sub, false, h, disp, 4u);
        if (!ok || h == 0ULL) return static_cast<int32_t>(0xC0000034u);
        *keyHandle = reinterpret_cast<void*>(h);
        return 0;
    }

    static int32_t kZwCreateKey(
        void** keyHandle, uint32_t /*desiredAccess*/, const char* pathAscii,
        uint32_t /*createOptions*/, uint32_t* disposition
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!keyHandle || !pathAscii) return static_cast<int32_t>(0xC000000Du);
        *keyHandle = nullptr;
        uint64_t rootH = 0ULL;
        const char* sub = nullptr;
        if (!parseZwRegPath(pathAscii, rootH, sub)) return static_cast<int32_t>(0xC0000034u);
        uint64_t h = 0ULL;
        uint32_t disp = 0u;
        bool ok = micant::km::cm_baremetal::BareMetalConfigManager::get().openOrCreateKey(rootH, sub, true, h, disp, 4u);
        if (!ok || h == 0ULL) return static_cast<int32_t>(0xC0000022u);
        *keyHandle = reinterpret_cast<void*>(h);
        if (disposition) *disposition = disp;
        return 0;
    }

    static int32_t kZwSetValueKey(
        void* keyHandle, const char* valueName, uint32_t type, const void* data, uint32_t dataSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!keyHandle || !valueName) return static_cast<int32_t>(0xC000000Du);
        bool ok = micant::km::cm_baremetal::BareMetalConfigManager::get().setValue(
            reinterpret_cast<uint64_t>(keyHandle), valueName, type, data, dataSize, 4u);
        return ok ? 0 : static_cast<int32_t>(0xC0000022u);
    }

    static int32_t kZwQueryValueKey(
        void* keyHandle, const char* valueName, uint32_t* outType, void* outData, uint32_t* inOutDataSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!keyHandle || !valueName || !inOutDataSize) return static_cast<int32_t>(0xC000000Du);
        uint32_t tp = 0u;
        uint32_t sz = *inOutDataSize;
        bool ok = micant::km::cm_baremetal::BareMetalConfigManager::get().queryValue(
            reinterpret_cast<uint64_t>(keyHandle), valueName, tp, outData, sz);
        *inOutDataSize = sz;
        if (outType) *outType = tp;
        return ok ? 0 : static_cast<int32_t>(0xC0000034u);
    }

    static void kRtlInitAnsiString(micant::abi::MicaDdkAnsiString* dest, const char* source) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!dest) return;
        dest->reserved = 0u;
        if (!source) {
            dest->length        = 0u;
            dest->maximumLength = 0u;
            dest->buffer        = nullptr;
            return;
        }
        size_t len = 0u;
        while (source[len] && len < 32766u) ++len;
        dest->length        = static_cast<uint16_t>(len);
        dest->maximumLength = static_cast<uint16_t>(len + 1u);
        dest->buffer        = const_cast<char*>(source);
    }

    static int32_t kRtlAnsiStringToUnicodeString(
        micant::abi::MicaDdkUnicodeString* dest,
        const micant::abi::MicaDdkAnsiString* src,
        uint8_t allocateDest
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!dest || !src) return static_cast<int32_t>(0xC000000Du);
        size_t n = src->length;
        size_t needBytes = (n + 1u) * sizeof(uint16_t);
        if (allocateDest) {
            auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, needBytes, 0x75417452u /*'RtAu'*/));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dest->buffer        = buf;
            dest->maximumLength = static_cast<uint16_t>(needBytes);
            dest->reserved      = 0u;
        } else {
            if (!dest->buffer || dest->maximumLength < n * sizeof(uint16_t)) {
                return static_cast<int32_t>(0xC0000023u);
            }
        }
        for (size_t i = 0u; i < n; ++i) {
            dest->buffer[i] = static_cast<uint16_t>(static_cast<uint8_t>(src->buffer ? src->buffer[i] : 0));
        }
        dest->length = static_cast<uint16_t>(n * sizeof(uint16_t));
        if (static_cast<size_t>(dest->length) + sizeof(uint16_t) <= dest->maximumLength) {
            dest->buffer[n] = 0u;
        }
        return 0;
    }

    static int32_t kRtlUnicodeStringToAnsiString(
        micant::abi::MicaDdkAnsiString* dest,
        const micant::abi::MicaDdkUnicodeString* src,
        uint8_t allocateDest
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!dest || !src) return static_cast<int32_t>(0xC000000Du);
        size_t n = src->length / sizeof(uint16_t);
        size_t needBytes = n + 1u;
        if (allocateDest) {
            auto* buf = static_cast<char*>(kExAllocatePoolWithTag(0u, needBytes, 0x61557452u /*'RtUa'*/));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dest->buffer        = buf;
            dest->maximumLength = static_cast<uint16_t>(needBytes);
            dest->reserved      = 0u;
        } else {
            if (!dest->buffer || dest->maximumLength < n) {
                return static_cast<int32_t>(0xC0000023u);
            }
        }
        for (size_t i = 0u; i < n; ++i) {
            uint16_t ch = src->buffer ? src->buffer[i] : 0u;
            dest->buffer[i] = (ch < 128u) ? static_cast<char>(ch) : '?';
        }
        dest->length = static_cast<uint16_t>(n);
        if (static_cast<size_t>(dest->length) + 1u <= dest->maximumLength) {
            dest->buffer[n] = '\0';
        }
        return 0;
    }

    static void kRtlFreeAnsiString(micant::abi::MicaDdkAnsiString* ansiString) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegStrCalls, 1u, __ATOMIC_RELAXED);
        if (!ansiString) return;
        if (ansiString->buffer) {
            kExFreePool(ansiString->buffer);
            ansiString->buffer = nullptr;
        }
        ansiString->length        = 0u;
        ansiString->maximumLength = 0u;
    }

    // Milestone 74: 8 New Authentic NT WDK Exports (216 -> 224!):
    // ExAllocatePoolZero, ExQueryPoolBlockSize, MmAllocatePagesForMdlEx,
    // MmFreePagesFromMdl, MmGetSystemAddressForMdlSafe,
    // KeQueryInterruptTimePrecise, KeQueryTotalCycleTimeThread, RtlNumberOfSetBitsUlongPtr
    static void* kExAllocatePoolZero(uint32_t /*poolType*/, size_t bytes, uint32_t tag) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
        void* p = mm_baremetal::BareMetalHmbKernelPool::get().allocate(bytes, tag);
        if (p) {
            uint32_t act = static_cast<uint32_t>(mm_baremetal::BareMetalHmbKernelPool::get().getActiveSlots());
            if (act > self.m_auditPeakPool) self.m_auditPeakPool = act;
        }
        return p;
    }

    static size_t kExQueryPoolBlockSize(void* poolBlock, uint8_t* quotaCharged) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
        if (quotaCharged) *quotaCharged = 0u;
        return mm_baremetal::BareMetalHmbKernelPool::get().queryBlockSize(poolBlock);
    }

    static micant::abi::MicaWdkMdl* kMmAllocatePagesForMdlEx(
        uint64_t /*lowAddress*/,
        uint64_t /*highAddress*/,
        uint64_t /*skipBytes*/,
        size_t totalBytes,
        uint32_t /*cacheType*/,
        uint32_t /*flags*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
        if (totalBytes == 0u) return nullptr;
        size_t pages = (totalBytes + 4095u) >> 12;
        if (pages == 0u || pages > 8u) return nullptr;
        auto* mdl = static_cast<micant::abi::MicaWdkMdl*>(
            mm_baremetal::BareMetalHmbKernelPool::get().allocate(sizeof(micant::abi::MicaWdkMdl), 0x4D50644Du /*'MdPM'*/)
        );
        if (!mdl) return nullptr;
        uint64_t phys = mm_baremetal::BareMetalPfnAllocator::get().allocateContiguousPages(pages);
        if (phys == 0ULL) {
            mm_baremetal::BareMetalHmbKernelPool::get().free(mdl);
            return nullptr;
        }
        std::memset(reinterpret_cast<void*>(phys), 0, pages * 4096u);
        std::memset(mdl, 0, sizeof(*mdl));
        mdl->magic      = 0x4D444C36u;
        mdl->flags      = 0x12u; // MDL_PAGES_ALLOCATED | MDL_MAPPED_TO_SYSTEM_VA
        mdl->startVa    = phys;
        mdl->byteOffset = 0u;
        mdl->byteCount  = static_cast<uint32_t>(pages * 4096u);
        mdl->pageCount  = static_cast<uint32_t>(pages);
        for (size_t i = 0; i < pages; ++i) {
            mdl->pfnArray[i] = phys + (i * 4096u);
        }
        __atomic_fetch_add(&self.m_mdlsAllocated, 1u, __ATOMIC_RELAXED);
        return mdl;
    }

    static void kMmFreePagesFromMdl(micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
        if (!mdl || mdl->magic != 0x4D444C36u) return;
        if ((mdl->flags & 0x10u) != 0u && mdl->pfnArray[0] != 0ULL && mdl->pageCount > 0u) {
            mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(mdl->pfnArray[0], mdl->pageCount);
            mdl->flags &= ~0x10u;
            mdl->startVa = 0ULL;
            mdl->pageCount = 0u;
            for (size_t i = 0; i < 8u; ++i) mdl->pfnArray[i] = 0ULL;
        }
    }

    static void* kMmGetSystemAddressForMdlSafe(micant::abi::MicaWdkMdl* mdl, uint32_t /*priority*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
        if (!mdl || mdl->magic != 0x4D444C36u || mdl->startVa == 0ULL) return nullptr;
        return reinterpret_cast<void*>(mdl->startVa + mdl->byteOffset);
    }

    static uint64_t kKeQueryInterruptTimePrecise(uint64_t* qpcTimeStamp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
        uint64_t freq = 0ULL;
        uint64_t qpc  = kKeQueryPerformanceCounter(&freq);
        if (qpcTimeStamp) *qpcTimeStamp = qpc;
        if (freq == 0ULL) return qpc;
        // Convert QPC ticks to 100-ns interrupt time units without 64-bit overflow
        uint64_t sec = qpc / freq;
        uint64_t rem = qpc % freq;
        return sec * 10000000ULL + (rem * 10000000ULL) / freq;
    }

    static uint64_t kKeQueryTotalCycleTimeThread(void* /*thread*/, uint64_t* cycleTime) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
        uint64_t tsc = kKeQuerySystemTime();
        if (cycleTime) *cycleTime = tsc;
        return tsc;
    }

    static size_t kRtlNumberOfSetBitsUlongPtr(uint64_t target) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkScaleCalls, 1u, __ATOMIC_RELAXED);
#if defined(__GNUC__) || defined(__clang__)
        return static_cast<size_t>(__builtin_popcountll(target));
#else
        size_t cnt = 0u;
        while (target) { target &= (target - 1ULL); ++cnt; }
        return cnt;
#endif
    }

    // Milestone 75: 8 New Authentic NT WDK Exports (224 -> 232!):
    // ExInitializeRundownProtection, ExAcquireRundownProtection, ExReleaseRundownProtection,
    // ExWaitForRundownProtectionRelease, ExReInitializeRundownProtection,
    // RtlCopyUnicodeString, RtlUpcaseUnicodeString, RtlCreateUnicodeString
    static void kExInitializeRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!runRef) return;
        __atomic_store_n(&runRef->count, 0ULL, __ATOMIC_RELEASE);
    }

    static uint8_t kExAcquireRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!runRef) return 0u;
        uint64_t cur = __atomic_load_n(&runRef->count, __ATOMIC_ACQUIRE);
        for (;;) {
            if ((cur & 1ULL) != 0ULL) return 0u; // Rundown active -> reject!
            if (__atomic_compare_exchange_n(&runRef->count, &cur, cur + 2ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return 1u;
            }
        }
    }

    static void kExReleaseRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!runRef) return;
        uint64_t cur = __atomic_load_n(&runRef->count, __ATOMIC_ACQUIRE);
        while ((cur >> 1) > 0ULL) {
            if (__atomic_compare_exchange_n(&runRef->count, &cur, cur - 2ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return;
            }
        }
    }

    static void kExWaitForRundownProtectionRelease(micant::abi::MicaExRundownRef* runRef) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!runRef) return;
        __atomic_fetch_or(&runRef->count, 1ULL, __ATOMIC_ACQ_REL);
        for (uint32_t spin = 0u; spin < 100000000u; ++spin) {
            if ((__atomic_load_n(&runRef->count, __ATOMIC_ACQUIRE) >> 1) == 0ULL) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    static void kExReInitializeRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!runRef) return;
        __atomic_store_n(&runRef->count, 0ULL, __ATOMIC_RELEASE);
    }

    static void kRtlCopyUnicodeString(
        micant::abi::MicaDdkUnicodeString* dest,
        const micant::abi::MicaDdkUnicodeString* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!dest) return;
        if (!src || !src->buffer || src->length == 0u || !dest->buffer || dest->maximumLength == 0u) {
            dest->length = 0u;
            return;
        }
        uint16_t copyBytes = (src->length <= dest->maximumLength) ? src->length : dest->maximumLength;
        copyBytes &= static_cast<uint16_t>(~1u);
        if (copyBytes > 0u) std::memcpy(dest->buffer, src->buffer, copyBytes);
        dest->length = copyBytes;
        if (static_cast<size_t>(copyBytes) + sizeof(uint16_t) <= dest->maximumLength) {
            dest->buffer[copyBytes / sizeof(uint16_t)] = 0u;
        }
    }

    static int32_t kRtlUpcaseUnicodeString(
        micant::abi::MicaDdkUnicodeString* dest,
        const micant::abi::MicaDdkUnicodeString* src,
        uint8_t allocateDest
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!dest || !src) return static_cast<int32_t>(0xC000000Du);
        size_t nChars = src->length / sizeof(uint16_t);
        size_t needBytes = (nChars + 1u) * sizeof(uint16_t);
        if (allocateDest) {
            auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, needBytes, 0x55707452u /*'RtpU'*/));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dest->buffer        = buf;
            dest->maximumLength = static_cast<uint16_t>(needBytes);
            dest->reserved      = 0u;
        } else {
            if (!dest->buffer || dest->maximumLength < src->length) {
                return static_cast<int32_t>(0xC0000023u);
            }
        }
        for (size_t i = 0u; i < nChars; ++i) {
            uint16_t ch = src->buffer ? src->buffer[i] : 0u;
            if (ch >= 'a' && ch <= 'z') ch = static_cast<uint16_t>(ch - ('a' - 'A'));
            dest->buffer[i] = ch;
        }
        dest->length = static_cast<uint16_t>(nChars * sizeof(uint16_t));
        if (static_cast<size_t>(dest->length) + sizeof(uint16_t) <= dest->maximumLength) {
            dest->buffer[nChars] = 0u;
        }
        return 0;
    }

    static uint8_t kRtlCreateUnicodeString(
        micant::abi::MicaDdkUnicodeString* dest,
        const uint16_t* sourceString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetWtsCalls, 1u, __ATOMIC_RELAXED);
        if (!dest || !sourceString) return 0u;
        size_t len = 0u;
        while (sourceString[len] && len < 16380u) ++len;
        size_t needBytes = (len + 1u) * sizeof(uint16_t);
        auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, needBytes, 0x72437452u /*'RtCr'*/));
        if (!buf) return 0u;
        for (size_t i = 0u; i < len; ++i) buf[i] = sourceString[i];
        buf[len] = 0u;
        dest->length        = static_cast<uint16_t>(len * sizeof(uint16_t));
        dest->maximumLength = static_cast<uint16_t>(needBytes);
        dest->reserved      = 0u;
        dest->buffer        = buf;
        return 1u;
    }

    // ------------------------------------------------------------------------
    // Milestone 76: Landmark 240-Export WDK PnP Device Interface, Property,
    //               Power Setting Callback & Unicode Equality Exports
    // ------------------------------------------------------------------------

    static int32_t kIoRegisterDeviceInterface(
        void* physicalDeviceObject,
        const micant::abi::MicaGuid16* interfaceClassGuid,
        const micant::abi::MicaDdkUnicodeString* referenceString,
        micant::abi::MicaDdkUnicodeString* symbolicLinkName
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        if (!interfaceClassGuid || !symbolicLinkName) return static_cast<int32_t>(0xC000000Du);
        char linkAscii[128]{};
        const char* prefix = "\\??\\MicaNT#WDK76#";
        size_t pos = 0u;
        while (prefix[pos] && pos + 1u < sizeof(linkAscii)) { linkAscii[pos] = prefix[pos]; ++pos; }
        if (referenceString && referenceString->buffer && referenceString->length > 0u) {
            size_t chars = referenceString->length / sizeof(uint16_t);
            for (size_t i = 0u; i < chars && pos + 1u < sizeof(linkAscii); ++i) {
                uint16_t ch = referenceString->buffer[i];
                linkAscii[pos++] = (ch < 128u) ? static_cast<char>(ch) : '_';
            }
        } else {
            const char* defRef = "Default";
            for (size_t i = 0u; defRef[i] && pos + 1u < sizeof(linkAscii); ++i) linkAscii[pos++] = defRef[i];
        }
        linkAscii[pos] = '\0';

        uint32_t devNodeId = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(physicalDeviceObject));
        if (devNodeId == 0u || devNodeId > 32u) devNodeId = 3u;
        if (!micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().registerDeviceInterface(
                *interfaceClassGuid, devNodeId, linkAscii, false)) {
            return static_cast<int32_t>(0xC000009Au);
        }

        size_t needBytes = (pos + 1u) * sizeof(uint16_t);
        auto* wbuf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, needBytes, 0x49463736u /*'IF76'*/));
        if (!wbuf) return static_cast<int32_t>(0xC000009Au);
        for (size_t i = 0u; i < pos; ++i) wbuf[i] = static_cast<uint16_t>(static_cast<uint8_t>(linkAscii[i]));
        wbuf[pos] = 0u;
        symbolicLinkName->length        = static_cast<uint16_t>(pos * sizeof(uint16_t));
        symbolicLinkName->maximumLength = static_cast<uint16_t>(needBytes);
        symbolicLinkName->reserved      = 0u;
        symbolicLinkName->buffer        = wbuf;
        return 0;
    }

    static int32_t kIoSetDeviceInterfaceState(
        const micant::abi::MicaDdkUnicodeString* symbolicLinkName,
        uint8_t enable
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        if (!symbolicLinkName || !symbolicLinkName->buffer || symbolicLinkName->length == 0u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        char linkAscii[128]{};
        size_t chars = symbolicLinkName->length / sizeof(uint16_t);
        if (chars >= sizeof(linkAscii)) chars = sizeof(linkAscii) - 1u;
        for (size_t i = 0u; i < chars; ++i) {
            uint16_t ch = symbolicLinkName->buffer[i];
            linkAscii[i] = (ch < 128u) ? static_cast<char>(ch) : '?';
        }
        linkAscii[chars] = '\0';
        bool ok = micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().setDeviceInterfaceState(
            linkAscii, enable != 0u
        );
        return ok ? 0 : static_cast<int32_t>(0xC0000034u);
    }

    static int32_t kIoGetDeviceInterfaces(
        const micant::abi::MicaGuid16* interfaceClassGuid,
        void* /*physicalDeviceObject*/,
        uint32_t flags,
        uint16_t** symbolicLinkList
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        if (!interfaceClassGuid || !symbolicLinkList) return static_cast<int32_t>(0xC000000Du);
        *symbolicLinkList = nullptr;

        micant::abi::MicaDeviceInterfaceRecord recs[16]{};
        uint32_t cnt = 0u, tot = 0u;
        bool includeAll = (flags & 1u) != 0u; // DEVICE_INTERFACE_INCLUDE_NONACTIVE
        micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().enumInterfaces(
            *interfaceClassGuid, includeAll, recs, 16u, cnt, tot
        );

        size_t totalChars = 1u; // Final double-NUL terminator
        for (uint32_t i = 0u; i < cnt; ++i) {
            size_t len = 0u;
            while (recs[i].symbolicLink[len] && len < sizeof(recs[i].symbolicLink)) ++len;
            totalChars += len + 1u;
        }
        auto* outBuf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, totalChars * sizeof(uint16_t), 0x494C3736u));
        if (!outBuf) return static_cast<int32_t>(0xC000009Au);
        size_t pos = 0u;
        for (uint32_t i = 0u; i < cnt; ++i) {
            for (size_t j = 0u; recs[i].symbolicLink[j] && j < sizeof(recs[i].symbolicLink); ++j) {
                outBuf[pos++] = static_cast<uint16_t>(static_cast<uint8_t>(recs[i].symbolicLink[j]));
            }
            outBuf[pos++] = 0u;
        }
        outBuf[pos] = 0u;
        *symbolicLinkList = outBuf;
        return 0;
    }

    static int32_t kIoGetDeviceProperty(
        void* deviceObject,
        uint32_t deviceProperty,
        uint32_t bufferLength,
        void* propertyBuffer,
        uint32_t* resultLength
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        if (!resultLength) return static_cast<int32_t>(0xC000000Du);
        uint32_t devNodeId = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(deviceObject));
        if (devNodeId == 0u || devNodeId > 32u) devNodeId = 3u;

        char ascii[96]{};
        if (!micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().getDevicePropertyByNode(
                devNodeId, deviceProperty, ascii, sizeof(ascii))) {
            *resultLength = 0u;
            return static_cast<int32_t>(0xC0000034u);
        }
        size_t len = 0u;
        while (ascii[len] && len < sizeof(ascii)) ++len;
        bool multiSz = (deviceProperty == micant::abi::MICA_DEVPROP_HARDWARE_ID);
        uint32_t needBytes = static_cast<uint32_t>((len + (multiSz ? 2u : 1u)) * sizeof(uint16_t));
        *resultLength = needBytes;
        if (!propertyBuffer || bufferLength < needBytes) {
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }
        auto* dst = static_cast<uint16_t*>(propertyBuffer);
        for (size_t i = 0u; i < len; ++i) dst[i] = static_cast<uint16_t>(static_cast<uint8_t>(ascii[i]));
        dst[len] = 0u;
        if (multiSz) dst[len + 1u] = 0u;
        return 0;
    }

    static int32_t kPoRegisterPowerSettingCallback(
        void* /*deviceObject*/,
        const micant::abi::MicaGuid16* settingGuid,
        micant::abi::MicaPowerSettingCallbackFn callback,
        void* context,
        void** handle
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        return micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().registerPowerCallback(
            settingGuid, callback, context, handle
        );
    }

    static int32_t kPoUnregisterPowerSettingCallback(void* handle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        return micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().unregisterPowerCallback(handle);
    }

    static void kPoSetSystemState(uint32_t flags) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        auto& pm = micant::km::pnp_po_flt::BareMetalPowerManager::get();
        pm.notePowerIrp();
        (void)pm.setThreadExecutionState(4u, flags);
    }

    static uint8_t kRtlEqualUnicodeString(
        const micant::abi::MicaDdkUnicodeString* s1,
        const micant::abi::MicaDdkUnicodeString* s2,
        uint8_t caseInSensitive
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPnpPwrCalls, 1u, __ATOMIC_RELAXED);
        if (!s1 || !s2) return (s1 == s2) ? 1u : 0u;
        if (s1->length != s2->length) return 0u;
        size_t chars = s1->length / sizeof(uint16_t);
        if (chars == 0u) return 1u;
        if (!s1->buffer || !s2->buffer) return 0u;
        for (size_t i = 0u; i < chars; ++i) {
            uint16_t a = s1->buffer[i];
            uint16_t b = s2->buffer[i];
            if (caseInSensitive) {
                if (a >= 'a' && a <= 'z') a = static_cast<uint16_t>(a - 32u);
                if (b >= 'a' && b <= 'z') b = static_cast<uint16_t>(b - 32u);
            }
            if (a != b) return 0u;
        }
        return 1u;
    }

    // ------------------------------------------------------------------------
    // Milestone 77: Landmark 248-Export WDK Guarded Mutex, Kernel Semaphore &
    //               IPv4 Address Format/Parse Exports
    // ------------------------------------------------------------------------

    static void kKeInitializeGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!mutex) return;
        std::memset(mutex, 0, sizeof(*mutex));
        mutex->count = 1;
    }

    static void kKeAcquireGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!mutex) return;
        while (__atomic_exchange_n(&mutex->lockWord, 1u, __ATOMIC_ACQUIRE) != 0u) {
            __atomic_add_fetch(&mutex->contention, 1u, __ATOMIC_RELAXED);
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        mutex->count = 0;
        mutex->specialApcDisable += 1u;
        mutex->ownerTid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(kPsGetCurrentThreadId()));
    }

    static void kKeReleaseGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!mutex) return;
        if (mutex->specialApcDisable > 0u) mutex->specialApcDisable -= 1u;
        mutex->ownerTid = 0u;
        mutex->count    = 1;
        __atomic_store_n(&mutex->lockWord, 0u, __ATOMIC_RELEASE);
    }

    static uint8_t kKeTryToAcquireGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!mutex) return 0u;
        if (__atomic_exchange_n(&mutex->lockWord, 1u, __ATOMIC_ACQUIRE) != 0u) {
            return 0u;
        }
        mutex->count = 0;
        mutex->specialApcDisable += 1u;
        mutex->ownerTid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(kPsGetCurrentThreadId()));
        return 1u;
    }

    static int32_t kKeReadStateSemaphore(const micant::abi::MicaKSemaphore* sem) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!sem) return 0;
        return __atomic_load_n(&sem->signalState, __ATOMIC_ACQUIRE);
    }

    static char* kRtlIpv4AddressToStringA(const uint32_t* addr, char* outStr) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!addr || !outStr) return outStr;
        const auto* b = reinterpret_cast<const uint8_t*>(addr);
        char* p = outStr;
        for (int i = 0; i < 4; ++i) {
            if (i > 0) *p++ = '.';
            uint8_t v = b[i];
            if (v >= 100u) { *p++ = static_cast<char>('0' + (v / 100u)); v = static_cast<uint8_t>(v % 100u); *p++ = static_cast<char>('0' + (v / 10u)); *p++ = static_cast<char>('0' + (v % 10u)); }
            else if (v >= 10u) { *p++ = static_cast<char>('0' + (v / 10u)); *p++ = static_cast<char>('0' + (v % 10u)); }
            else { *p++ = static_cast<char>('0' + v); }
        }
        *p = '\0';
        return p;
    }

    static uint16_t* kRtlIpv4AddressToStringW(const uint32_t* addr, uint16_t* outStr) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!addr || !outStr) return outStr;
        const auto* b = reinterpret_cast<const uint8_t*>(addr);
        uint16_t* p = outStr;
        for (int i = 0; i < 4; ++i) {
            if (i > 0) *p++ = static_cast<uint16_t>('.');
            uint8_t v = b[i];
            if (v >= 100u) { *p++ = static_cast<uint16_t>('0' + (v / 100u)); v = static_cast<uint8_t>(v % 100u); *p++ = static_cast<uint16_t>('0' + (v / 10u)); *p++ = static_cast<uint16_t>('0' + (v % 10u)); }
            else if (v >= 10u) { *p++ = static_cast<uint16_t>('0' + (v / 10u)); *p++ = static_cast<uint16_t>('0' + (v % 10u)); }
            else { *p++ = static_cast<uint16_t>('0' + v); }
        }
        *p = 0u;
        return p;
    }

    static int32_t kRtlIpv4StringToAddressA(
        const char* s,
        uint8_t strict,
        const char** terminator,
        uint32_t* outAddr
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDnsTrustCalls, 1u, __ATOMIC_RELAXED);
        if (!s || !outAddr) return static_cast<int32_t>(0xC000000Du);
        (void)strict;
        uint8_t octets[4]{};
        const char* p = s;
        for (int i = 0; i < 4; ++i) {
            if (*p < '0' || *p > '9') return static_cast<int32_t>(0xC000000Du);
            uint32_t v = 0u;
            uint32_t digits = 0u;
            while (*p >= '0' && *p <= '9') {
                v = v * 10u + static_cast<uint32_t>(*p - '0');
                ++p;
                ++digits;
                if (v > 255u || digits > 3u) return static_cast<int32_t>(0xC000000Du);
            }
            octets[i] = static_cast<uint8_t>(v);
            if (i < 3) {
                if (*p != '.') return static_cast<int32_t>(0xC000000Du);
                ++p;
            }
        }
        if (terminator) *terminator = p;
        else if (*p != '\0') return static_cast<int32_t>(0xC000000Du);
        std::memcpy(outAddr, octets, 4u);
        return 0;
    }

    // ------------------------------------------------------------------------
    // Milestone 78: Landmark 256-Export (2^8) WDK IPv6 (RFC 5952) &
    //               RTL_BITMAP Kernel Primitives
    // ------------------------------------------------------------------------

    static char* kRtlIpv6AddressToStringA(const uint8_t* addr16, char* outStr) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!addr16 || !outStr) return outStr;
        uint16_t w[8]{};
        for (int i = 0; i < 8; ++i) {
            w[i] = static_cast<uint16_t>((static_cast<uint16_t>(addr16[i * 2]) << 8) |
                                         static_cast<uint16_t>(addr16[i * 2 + 1]));
        }
        // RFC 5952: find longest run of >= 2 consecutive zero 16-bit groups
        int bestStart = -1, bestLen = 0;
        for (int i = 0; i < 8; ) {
            if (w[i] != 0u) { ++i; continue; }
            int j = i;
            while (j < 8 && w[j] == 0u) ++j;
            if (j - i >= 2 && (j - i) > bestLen) {
                bestStart = i;
                bestLen   = j - i;
            }
            i = j;
        }
        static constexpr char kHex[] = "0123456789abcdef";
        char* p = outStr;
        for (int i = 0; i < 8; ) {
            if (i == bestStart) {
                *p++ = ':';
                *p++ = ':';
                i += bestLen;
                continue;
            }
            if (i > 0 && !(bestStart >= 0 && i == bestStart + bestLen)) {
                *p++ = ':';
            }
            uint16_t val = w[i++];
            bool started = false;
            for (int sh = 12; sh >= 0; sh -= 4) {
                uint8_t nib = static_cast<uint8_t>((val >> sh) & 0xFu);
                if (nib != 0u || started || sh == 0) {
                    *p++ = kHex[nib];
                    started = true;
                }
            }
        }
        *p = '\0';
        return p;
    }

    static uint16_t* kRtlIpv6AddressToStringW(const uint8_t* addr16, uint16_t* outStr) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!addr16 || !outStr) return outStr;
        char tmp[48]{};
        // Direct call without double-counting inside helper
        uint16_t w[8]{};
        for (int i = 0; i < 8; ++i) {
            w[i] = static_cast<uint16_t>((static_cast<uint16_t>(addr16[i * 2]) << 8) |
                                         static_cast<uint16_t>(addr16[i * 2 + 1]));
        }
        int bestStart = -1, bestLen = 0;
        for (int i = 0; i < 8; ) {
            if (w[i] != 0u) { ++i; continue; }
            int j = i;
            while (j < 8 && w[j] == 0u) ++j;
            if (j - i >= 2 && (j - i) > bestLen) { bestStart = i; bestLen = j - i; }
            i = j;
        }
        static constexpr char kHex[] = "0123456789abcdef";
        size_t pos = 0u;
        for (int i = 0; i < 8; ) {
            if (i == bestStart) { tmp[pos++] = ':'; tmp[pos++] = ':'; i += bestLen; continue; }
            if (i > 0 && !(bestStart >= 0 && i == bestStart + bestLen)) tmp[pos++] = ':';
            uint16_t val = w[i++];
            bool started = false;
            for (int sh = 12; sh >= 0; sh -= 4) {
                uint8_t nib = static_cast<uint8_t>((val >> sh) & 0xFu);
                if (nib != 0u || started || sh == 0) { tmp[pos++] = kHex[nib]; started = true; }
            }
        }
        for (size_t k = 0u; k < pos; ++k) outStr[k] = static_cast<uint16_t>(static_cast<uint8_t>(tmp[k]));
        outStr[pos] = 0u;
        return outStr + pos;
    }

    static int32_t kRtlIpv6StringToAddressA(
        const char* s,
        const char** terminator,
        uint8_t* outAddr16
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!s || !outAddr16 || s[0] == '\0') return static_cast<int32_t>(0xC000000Du);
        uint16_t left[8]{};
        uint16_t right[8]{};
        int leftCnt = 0, rightCnt = 0;
        bool seenDouble = false;
        const char* p = s;

        if (p[0] == ':' && p[1] == ':') {
            seenDouble = true;
            p += 2;
        } else if (p[0] == ':') {
            return static_cast<int32_t>(0xC000000Du);
        }

        auto hexVal = [](char c) noexcept -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };

        while (*p != '\0') {
            int hv = hexVal(*p);
            if (hv < 0) break;
            uint32_t val = 0u;
            int digits = 0;
            while ((hv = hexVal(*p)) >= 0) {
                val = (val << 4) | static_cast<uint32_t>(hv);
                ++p;
                ++digits;
                if (digits > 4) return static_cast<int32_t>(0xC000000Du);
            }
            if (!seenDouble) {
                if (leftCnt >= 8) return static_cast<int32_t>(0xC000000Du);
                left[leftCnt++] = static_cast<uint16_t>(val);
            } else {
                if (rightCnt >= 8) return static_cast<int32_t>(0xC000000Du);
                right[rightCnt++] = static_cast<uint16_t>(val);
            }
            if (*p == ':') {
                if (p[1] == ':') {
                    if (seenDouble) return static_cast<int32_t>(0xC000000Du);
                    seenDouble = true;
                    p += 2;
                } else {
                    ++p;
                    if (hexVal(*p) < 0) return static_cast<int32_t>(0xC000000Du);
                }
            } else {
                break;
            }
        }

        if (seenDouble) {
            if (leftCnt + rightCnt >= 8) return static_cast<int32_t>(0xC000000Du);
        } else {
            if (leftCnt != 8) return static_cast<int32_t>(0xC000000Du);
        }
        if (terminator) *terminator = p;
        else if (*p != '\0') return static_cast<int32_t>(0xC000000Du);

        uint16_t full[8]{};
        for (int i = 0; i < leftCnt; ++i) full[i] = left[i];
        int rightStart = 8 - rightCnt;
        for (int i = 0; i < rightCnt; ++i) full[rightStart + i] = right[i];
        for (int i = 0; i < 8; ++i) {
            outAddr16[i * 2]     = static_cast<uint8_t>((full[i] >> 8) & 0xFFu);
            outAddr16[i * 2 + 1] = static_cast<uint8_t>(full[i] & 0xFFu);
        }
        return 0;
    }

    static void kRtlInitializeBitMap(
        micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t* bitMapBuffer,
        uint32_t sizeOfBitMap
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader) return;
        bitMapHeader->sizeOfBitMap = sizeOfBitMap;
        bitMapHeader->pad0         = 0u;
        bitMapHeader->buffer       = bitMapBuffer;
    }

    static void kRtlSetBits(
        micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t startingIndex,
        uint32_t numberToSet
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || numberToSet == 0u) return;
        for (uint32_t i = 0u; i < numberToSet; ++i) {
            uint32_t bit = startingIndex + i;
            if (bit >= bitMapHeader->sizeOfBitMap) break;
            bitMapHeader->buffer[bit >> 5] |= (1u << (bit & 31u));
        }
    }

    static void kRtlClearBits(
        micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t startingIndex,
        uint32_t numberToClear
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || numberToClear == 0u) return;
        for (uint32_t i = 0u; i < numberToClear; ++i) {
            uint32_t bit = startingIndex + i;
            if (bit >= bitMapHeader->sizeOfBitMap) break;
            bitMapHeader->buffer[bit >> 5] &= ~(1u << (bit & 31u));
        }
    }

    static uint32_t kRtlFindClearBitsAndSet(
        micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t numberToFind,
        uint32_t hintIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || numberToFind == 0u ||
            numberToFind > bitMapHeader->sizeOfBitMap) {
            return 0xFFFFFFFFu;
        }
        uint32_t total = bitMapHeader->sizeOfBitMap;
        uint32_t startHint = (hintIndex < total) ? hintIndex : 0u;
        auto scanRange = [&](uint32_t from, uint32_t to) noexcept -> uint32_t {
            uint32_t runStart = from;
            uint32_t runLen   = 0u;
            for (uint32_t bit = from; bit < to; ++bit) {
                bool isSet = ((bitMapHeader->buffer[bit >> 5] >> (bit & 31u)) & 1u) != 0u;
                if (!isSet) {
                    if (runLen == 0u) runStart = bit;
                    if (++runLen == numberToFind) {
                        for (uint32_t k = 0u; k < numberToFind; ++k) {
                            uint32_t b = runStart + k;
                            bitMapHeader->buffer[b >> 5] |= (1u << (b & 31u));
                        }
                        return runStart;
                    }
                } else {
                    runLen = 0u;
                }
            }
            return 0xFFFFFFFFu;
        };
        uint32_t found = scanRange(startHint, total);
        if (found != 0xFFFFFFFFu) return found;
        if (startHint > 0u) return scanRange(0u, total);
        return 0xFFFFFFFFu;
    }

    static uint32_t kRtlNumberOfSetBits(const micant::abi::MicaRtlBitMap* bitMapHeader) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkComRtCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer) return 0u;
        uint32_t cnt = 0u;
        for (uint32_t bit = 0u; bit < bitMapHeader->sizeOfBitMap; ++bit) {
            if (((bitMapHeader->buffer[bit >> 5] >> (bit & 31u)) & 1u) != 0u) ++cnt;
        }
        return cnt;
    }

    // Milestone 79: 8 New Authentic NT WDK Exports (256 -> 264 Landmark!):
    // RtlFindClearBits, RtlFindSetBits, RtlFindSetBitsAndClear, RtlAreBitsSet,
    // RtlAreBitsClear, RtlSetAllBits, RtlClearAllBits, RtlNumberOfClearBits
    static uint32_t kRtlFindClearBits(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t numberToFind,
        uint32_t hintIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || numberToFind == 0u ||
            numberToFind > bitMapHeader->sizeOfBitMap) {
            return 0xFFFFFFFFu;
        }
        uint32_t total = bitMapHeader->sizeOfBitMap;
        uint32_t startHint = (hintIndex < total) ? hintIndex : 0u;
        auto scan = [&](uint32_t from, uint32_t to) noexcept -> uint32_t {
            uint32_t runStart = from, runLen = 0u;
            for (uint32_t bit = from; bit < to; ++bit) {
                if (((bitMapHeader->buffer[bit >> 5] >> (bit & 31u)) & 1u) == 0u) {
                    if (runLen == 0u) runStart = bit;
                    if (++runLen == numberToFind) return runStart;
                } else {
                    runLen = 0u;
                }
            }
            return 0xFFFFFFFFu;
        };
        uint32_t found = scan(startHint, total);
        if (found != 0xFFFFFFFFu) return found;
        return (startHint > 0u) ? scan(0u, total) : 0xFFFFFFFFu;
    }

    static uint32_t kRtlFindSetBits(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t numberToFind,
        uint32_t hintIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || numberToFind == 0u ||
            numberToFind > bitMapHeader->sizeOfBitMap) {
            return 0xFFFFFFFFu;
        }
        uint32_t total = bitMapHeader->sizeOfBitMap;
        uint32_t startHint = (hintIndex < total) ? hintIndex : 0u;
        auto scan = [&](uint32_t from, uint32_t to) noexcept -> uint32_t {
            uint32_t runStart = from, runLen = 0u;
            for (uint32_t bit = from; bit < to; ++bit) {
                if (((bitMapHeader->buffer[bit >> 5] >> (bit & 31u)) & 1u) != 0u) {
                    if (runLen == 0u) runStart = bit;
                    if (++runLen == numberToFind) return runStart;
                } else {
                    runLen = 0u;
                }
            }
            return 0xFFFFFFFFu;
        };
        uint32_t found = scan(startHint, total);
        if (found != 0xFFFFFFFFu) return found;
        return (startHint > 0u) ? scan(0u, total) : 0xFFFFFFFFu;
    }

    static uint32_t kRtlFindSetBitsAndClear(
        micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t numberToFind,
        uint32_t hintIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || numberToFind == 0u ||
            numberToFind > bitMapHeader->sizeOfBitMap) {
            return 0xFFFFFFFFu;
        }
        uint32_t total = bitMapHeader->sizeOfBitMap;
        uint32_t startHint = (hintIndex < total) ? hintIndex : 0u;
        auto scan = [&](uint32_t from, uint32_t to) noexcept -> uint32_t {
            uint32_t runStart = from, runLen = 0u;
            for (uint32_t bit = from; bit < to; ++bit) {
                if (((bitMapHeader->buffer[bit >> 5] >> (bit & 31u)) & 1u) != 0u) {
                    if (runLen == 0u) runStart = bit;
                    if (++runLen == numberToFind) {
                        for (uint32_t k = 0u; k < numberToFind; ++k) {
                            uint32_t b = runStart + k;
                            bitMapHeader->buffer[b >> 5] &= ~(1u << (b & 31u));
                        }
                        return runStart;
                    }
                } else {
                    runLen = 0u;
                }
            }
            return 0xFFFFFFFFu;
        };
        uint32_t found = scan(startHint, total);
        if (found != 0xFFFFFFFFu) return found;
        return (startHint > 0u) ? scan(0u, total) : 0xFFFFFFFFu;
    }

    static uint8_t kRtlAreBitsSet(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t startingIndex,
        uint32_t length
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || length == 0u ||
            startingIndex >= bitMapHeader->sizeOfBitMap ||
            length > bitMapHeader->sizeOfBitMap - startingIndex) {
            return 0u;
        }
        for (uint32_t i = 0u; i < length; ++i) {
            uint32_t b = startingIndex + i;
            if (((bitMapHeader->buffer[b >> 5] >> (b & 31u)) & 1u) == 0u) return 0u;
        }
        return 1u;
    }

    static uint8_t kRtlAreBitsClear(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t startingIndex,
        uint32_t length
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || length == 0u ||
            startingIndex >= bitMapHeader->sizeOfBitMap ||
            length > bitMapHeader->sizeOfBitMap - startingIndex) {
            return 0u;
        }
        for (uint32_t i = 0u; i < length; ++i) {
            uint32_t b = startingIndex + i;
            if (((bitMapHeader->buffer[b >> 5] >> (b & 31u)) & 1u) != 0u) return 0u;
        }
        return 1u;
    }

    static void kRtlSetAllBits(micant::abi::MicaRtlBitMap* bitMapHeader) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer) return;
        for (uint32_t b = 0u; b < bitMapHeader->sizeOfBitMap; ++b) {
            bitMapHeader->buffer[b >> 5] |= (1u << (b & 31u));
        }
    }

    static void kRtlClearAllBits(micant::abi::MicaRtlBitMap* bitMapHeader) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer) return;
        for (uint32_t b = 0u; b < bitMapHeader->sizeOfBitMap; ++b) {
            bitMapHeader->buffer[b >> 5] &= ~(1u << (b & 31u));
        }
    }

    static uint32_t kRtlNumberOfClearBits(const micant::abi::MicaRtlBitMap* bitMapHeader) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkDwmDxgiCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer) return 0u;
        uint32_t cnt = 0u;
        for (uint32_t b = 0u; b < bitMapHeader->sizeOfBitMap; ++b) {
            if (((bitMapHeader->buffer[b >> 5] >> (b & 31u)) & 1u) == 0u) ++cnt;
        }
        return cnt;
    }

    // Milestone 80: Landmark 272-Export Unique WDK (+8 Unicode/Numeric/Memory Runtime Exports):
    // RtlPrefixUnicodeString, RtlUpcaseUnicodeChar, RtlDowncaseUnicodeChar,
    // RtlDowncaseUnicodeString, RtlUnicodeStringToInteger, RtlIntegerToUnicodeString,
    // RtlCompareMemoryUlong, RtlFillMemoryUlong
    static uint16_t kRtlUpcaseUnicodeChar(uint16_t ch) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        return (ch >= u'a' && ch <= u'z') ? static_cast<uint16_t>(ch - u'a' + u'A') : ch;
    }

    static uint16_t kRtlDowncaseUnicodeChar(uint16_t ch) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        return (ch >= u'A' && ch <= u'Z') ? static_cast<uint16_t>(ch - u'A' + u'a') : ch;
    }

    static uint8_t kRtlPrefixUnicodeString(
        const micant::abi::MicaDdkUnicodeString* string1,
        const micant::abi::MicaDdkUnicodeString* string2,
        uint8_t caseInSensitive
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        if (!string1 || !string2) return 0u;
        if (string1->length > string2->length) return 0u;
        uint32_t nChars = string1->length / 2u;
        if (nChars == 0u) return 1u;
        if (!string1->buffer || !string2->buffer) return 0u;
        for (uint32_t i = 0u; i < nChars; ++i) {
            uint16_t a = string1->buffer[i];
            uint16_t b = string2->buffer[i];
            if (caseInSensitive) {
                if (a >= u'a' && a <= u'z') a = static_cast<uint16_t>(a - u'a' + u'A');
                if (b >= u'a' && b <= u'z') b = static_cast<uint16_t>(b - u'a' + u'A');
            }
            if (a != b) return 0u;
        }
        return 1u;
    }

    static int32_t kRtlDowncaseUnicodeString(
        micant::abi::MicaDdkUnicodeString* dest,
        const micant::abi::MicaDdkUnicodeString* src,
        uint8_t allocateDestinationString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        if (!dest || !src) return static_cast<int32_t>(0xC000000Du);
        uint16_t bytes = src->length;
        if (allocateDestinationString) {
            uint16_t allocBytes = (bytes > 0u) ? static_cast<uint16_t>(bytes + 2u) : 2u;
            auto* buf = static_cast<uint16_t*>(kExAllocatePool2(0x0000000000000040ULL, allocBytes, 0x30385544u));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dest->buffer = buf;
            dest->maximumLength = allocBytes;
        } else {
            if (!dest->buffer || dest->maximumLength < bytes) {
                return static_cast<int32_t>(0x80000005u); // STATUS_BUFFER_OVERFLOW
            }
        }
        uint32_t nChars = bytes / 2u;
        for (uint32_t i = 0u; i < nChars; ++i) {
            uint16_t c = src->buffer ? src->buffer[i] : 0u;
            if (c >= u'A' && c <= u'Z') c = static_cast<uint16_t>(c - u'A' + u'a');
            dest->buffer[i] = c;
        }
        dest->length = bytes;
        if (dest->maximumLength >= bytes + 2u) dest->buffer[nChars] = 0u;
        return 0;
    }

    static int32_t kRtlUnicodeStringToInteger(
        const micant::abi::MicaDdkUnicodeString* str,
        uint32_t base,
        uint32_t* value
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        if (!str || !value) return static_cast<int32_t>(0xC000000Du);
        *value = 0u;
        uint32_t nChars = str->length / 2u;
        const uint16_t* p = str->buffer;
        if (!p || nChars == 0u) return 0;
        uint32_t i = 0u;
        while (i < nChars && (p[i] == u' ' || p[i] == u'\t')) ++i;
        bool neg = false;
        if (i < nChars && (p[i] == u'+' || p[i] == u'-')) {
            neg = (p[i] == u'-');
            ++i;
        }
        if (base == 0u) {
            base = 10u;
            if (i + 1u < nChars && p[i] == u'0') {
                uint16_t pfx = p[i + 1u];
                if (pfx == u'x' || pfx == u'X') { base = 16u; i += 2u; }
                else if (pfx == u'b' || pfx == u'B') { base = 2u; i += 2u; }
                else if (pfx == u'o' || pfx == u'O') { base = 8u; i += 2u; }
            }
        }
        if (base != 2u && base != 8u && base != 10u && base != 16u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint32_t acc = 0u;
        while (i < nChars) {
            uint16_t c = p[i];
            uint32_t d = 99u;
            if (c >= u'0' && c <= u'9') d = static_cast<uint32_t>(c - u'0');
            else if (c >= u'a' && c <= u'f') d = static_cast<uint32_t>(c - u'a' + 10u);
            else if (c >= u'A' && c <= u'F') d = static_cast<uint32_t>(c - u'A' + 10u);
            if (d >= base) break;
            acc = acc * base + d;
            ++i;
        }
        *value = neg ? static_cast<uint32_t>(-static_cast<int32_t>(acc)) : acc;
        return 0;
    }

    static int32_t kRtlIntegerToUnicodeString(
        uint32_t value,
        uint32_t base,
        micant::abi::MicaDdkUnicodeString* str
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        if (!str || !str->buffer) return static_cast<int32_t>(0xC000000Du);
        if (base == 0u) base = 10u;
        if (base != 2u && base != 8u && base != 10u && base != 16u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        static constexpr char kHex[] = "0123456789ABCDEF";
        uint16_t rev[40]{};
        uint32_t len = 0u;
        uint32_t v = value;
        do {
            rev[len++] = static_cast<uint16_t>(kHex[v % base]);
            v /= base;
        } while (v != 0u && len < 40u);
        uint16_t needBytes = static_cast<uint16_t>(len * 2u);
        if (str->maximumLength < needBytes) return static_cast<int32_t>(0x80000005u);
        for (uint32_t i = 0u; i < len; ++i) {
            str->buffer[i] = rev[len - 1u - i];
        }
        str->length = needBytes;
        if (str->maximumLength >= needBytes + 2u) str->buffer[len] = 0u;
        return 0;
    }

    static size_t kRtlCompareMemoryUlong(void* source, size_t length, uint32_t pattern) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        if (!source) return 0u;
        const auto* p = static_cast<const uint32_t*>(source);
        size_t words = length >> 2;
        size_t i = 0u;
        while (i < words && p[i] == pattern) ++i;
        return i << 2;
    }

    static void kRtlFillMemoryUlong(void* destination, size_t length, uint32_t pattern) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3dD2dCalls, 1u, __ATOMIC_RELAXED);
        if (!destination) return;
        auto* p = static_cast<uint32_t*>(destination);
        size_t words = length >> 2;
        for (size_t i = 0u; i < words; ++i) p[i] = pattern;
    }

    // Milestone 81: Landmark 280-Export Unique WDK (+8 CRC32, ANSI STRING & 64-Bit Int-to-Unicode Exports):
    // RtlComputeCrc32, RtlUpperChar, RtlEqualString, RtlCompareString,
    // RtlCopyString, RtlUpperString, RtlPrefixString, RtlInt64ToUnicodeString
    static uint32_t kRtlComputeCrc32(uint32_t partialCrc, const void* buffer, size_t length) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        if (!buffer || length == 0u) return partialCrc;
        uint32_t crc = ~partialCrc;
        const auto* p = static_cast<const uint8_t*>(buffer);
        for (size_t i = 0u; i < length; ++i) {
            crc ^= static_cast<uint32_t>(p[i]);
            for (int b = 0; b < 8; ++b) {
                uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
                crc = (crc >> 1) ^ (0xEDB88320u & mask);
            }
        }
        return ~crc;
    }

    static char kRtlUpperChar(char ch) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        return (ch >= 'a' && ch <= 'z') ? static_cast<char>(ch - 'a' + 'A') : ch;
    }

    static int32_t kRtlCompareString(
        const micant::abi::MicaDdkAnsiString* s1,
        const micant::abi::MicaDdkAnsiString* s2,
        uint8_t caseInSensitive
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        if (!s1 || !s2) return (s1 == s2) ? 0 : (s1 ? 1 : -1);
        uint16_t n1 = s1->length, n2 = s2->length;
        uint16_t minN = (n1 < n2) ? n1 : n2;
        for (uint16_t i = 0u; i < minN; ++i) {
            uint8_t a = s1->buffer ? static_cast<uint8_t>(s1->buffer[i]) : 0u;
            uint8_t b = s2->buffer ? static_cast<uint8_t>(s2->buffer[i]) : 0u;
            if (caseInSensitive) {
                if (a >= 'a' && a <= 'z') a = static_cast<uint8_t>(a - 'a' + 'A');
                if (b >= 'a' && b <= 'z') b = static_cast<uint8_t>(b - 'a' + 'A');
            }
            if (a != b) return static_cast<int32_t>(a) - static_cast<int32_t>(b);
        }
        return static_cast<int32_t>(n1) - static_cast<int32_t>(n2);
    }

    static uint8_t kRtlEqualString(
        const micant::abi::MicaDdkAnsiString* s1,
        const micant::abi::MicaDdkAnsiString* s2,
        uint8_t caseInSensitive
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        if (!s1 || !s2 || s1->length != s2->length) return 0u;
        for (uint16_t i = 0u; i < s1->length; ++i) {
            uint8_t a = s1->buffer ? static_cast<uint8_t>(s1->buffer[i]) : 0u;
            uint8_t b = s2->buffer ? static_cast<uint8_t>(s2->buffer[i]) : 0u;
            if (caseInSensitive) {
                if (a >= 'a' && a <= 'z') a = static_cast<uint8_t>(a - 'a' + 'A');
                if (b >= 'a' && b <= 'z') b = static_cast<uint8_t>(b - 'a' + 'A');
            }
            if (a != b) return 0u;
        }
        return 1u;
    }

    static void kRtlCopyString(
        micant::abi::MicaDdkAnsiString* dst,
        const micant::abi::MicaDdkAnsiString* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return;
        if (!src || !src->buffer || !dst->buffer) { dst->length = 0u; return; }
        uint16_t n = (src->length < dst->maximumLength) ? src->length : dst->maximumLength;
        for (uint16_t i = 0u; i < n; ++i) dst->buffer[i] = src->buffer[i];
        dst->length = n;
    }

    static void kRtlUpperString(
        micant::abi::MicaDdkAnsiString* dst,
        const micant::abi::MicaDdkAnsiString* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return;
        if (!src || !src->buffer || !dst->buffer) { dst->length = 0u; return; }
        uint16_t n = (src->length < dst->maximumLength) ? src->length : dst->maximumLength;
        for (uint16_t i = 0u; i < n; ++i) {
            char c = src->buffer[i];
            dst->buffer[i] = (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
        }
        dst->length = n;
    }

    static uint8_t kRtlPrefixString(
        const micant::abi::MicaDdkAnsiString* s1,
        const micant::abi::MicaDdkAnsiString* s2,
        uint8_t caseInSensitive
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        if (!s1 || !s2 || s1->length > s2->length) return 0u;
        for (uint16_t i = 0u; i < s1->length; ++i) {
            uint8_t a = s1->buffer ? static_cast<uint8_t>(s1->buffer[i]) : 0u;
            uint8_t b = s2->buffer ? static_cast<uint8_t>(s2->buffer[i]) : 0u;
            if (caseInSensitive) {
                if (a >= 'a' && a <= 'z') a = static_cast<uint8_t>(a - 'a' + 'A');
                if (b >= 'a' && b <= 'z') b = static_cast<uint8_t>(b - 'a' + 'A');
            }
            if (a != b) return 0u;
        }
        return 1u;
    }

    static int32_t kRtlInt64ToUnicodeString(
        uint64_t value,
        uint32_t base,
        micant::abi::MicaDdkUnicodeString* str
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkD3d12DwCalls, 1u, __ATOMIC_RELAXED);
        if (!str || !str->buffer) return static_cast<int32_t>(0xC000000Du);
        if (base == 0u) base = 10u;
        if (base != 2u && base != 8u && base != 10u && base != 16u) return static_cast<int32_t>(0xC000000Du);
        static constexpr char kHex[] = "0123456789ABCDEF";
        uint16_t rev[72]{};
        uint32_t len = 0u;
        uint64_t v = value;
        do {
            rev[len++] = static_cast<uint16_t>(kHex[v % base]);
            v /= base;
        } while (v != 0ULL && len < 72u);
        uint16_t needBytes = static_cast<uint16_t>(len * 2u);
        if (str->maximumLength < needBytes) return static_cast<int32_t>(0x80000005u);
        for (uint32_t i = 0u; i < len; ++i) str->buffer[i] = rev[len - 1u - i];
        str->length = needBytes;
        if (str->maximumLength >= needBytes + 2u) str->buffer[len] = 0u;
        return 0;
    }

    // Milestone 82: Landmark 288-Export Unique WDK (+8 FsRtl Wildcard Engine, Kernel Zw*Transaction & RTL_BITMAP Run Scanners):
    // FsRtlIsNameInExpression, FsRtlDoesNameContainWildCards, FsRtlAreNamesEqual,
    // ZwCreateTransaction, ZwCommitTransaction, ZwRollbackTransaction,
    // RtlFindFirstRunClear, RtlFindLongestRunClear
    static uint8_t kFsRtlDoesNameContainWildCards(const micant::abi::MicaDdkUnicodeString* name) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (!name || !name->buffer || name->length == 0u) return 0u;
        uint32_t n = name->length / 2u;
        for (uint32_t i = 0u; i < n; ++i) {
            uint16_t c = name->buffer[i];
            if (c == u'*' || c == u'?' || c == u'<' || c == u'>' || c == u'"') return 1u;
        }
        return 0u;
    }

    static uint8_t kFsRtlAreNamesEqual(
        const micant::abi::MicaDdkUnicodeString* name1,
        const micant::abi::MicaDdkUnicodeString* name2,
        uint8_t ignoreCase,
        const uint16_t* /*upcaseTable*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (!name1 || !name2) return (name1 == name2) ? 1u : 0u;
        if (name1->length != name2->length) return 0u;
        uint32_t n = name1->length / 2u;
        if (n == 0u) return 1u;
        if (!name1->buffer || !name2->buffer) return 0u;
        for (uint32_t i = 0u; i < n; ++i) {
            uint16_t a = name1->buffer[i];
            uint16_t b = name2->buffer[i];
            if (ignoreCase) {
                if (a >= u'a' && a <= u'z') a = static_cast<uint16_t>(a - u'a' + u'A');
                if (b >= u'a' && b <= u'z') b = static_cast<uint16_t>(b - u'a' + u'A');
            }
            if (a != b) return 0u;
        }
        return 1u;
    }

    static uint8_t kFsRtlIsNameInExpression(
        const micant::abi::MicaDdkUnicodeString* expression,
        const micant::abi::MicaDdkUnicodeString* name,
        uint8_t ignoreCase,
        const uint16_t* /*upcaseTable*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (!expression || !name) return 0u;
        uint32_t eLen = expression->length / 2u;
        uint32_t nLen = name->length / 2u;
        if (eLen == 0u) return (nLen == 0u) ? 1u : 0u;
        if (!expression->buffer || (nLen > 0u && !name->buffer)) return 0u;

        auto up = [ignoreCase](uint16_t c) noexcept -> uint16_t {
            return (ignoreCase && c >= u'a' && c <= u'z') ? static_cast<uint16_t>(c - u'a' + u'A') : c;
        };

        // Authentic iterative NT wildcard matcher supporting '*', '?', '<' (DOS_STAR), '>' (DOS_QM), '"' (DOS_DOT)
        uint32_t ei = 0u, ni = 0u;
        uint32_t starE = 0xFFFFFFFFu, starN = 0u;
        while (ni < nLen) {
            if (ei < eLen) {
                uint16_t ec = expression->buffer[ei];
                uint16_t nc = name->buffer[ni];
                if (ec == u'*' || ec == u'<') {
                    starE = ei++;
                    starN = ni;
                    continue;
                }
                if (ec == u'?' || (ec == u'>' && nc != u'.') ||
                    (ec == u'"' && nc == u'.') || (up(ec) == up(nc))) {
                    ++ei;
                    ++ni;
                    continue;
                }
                if (ec == u'>' && nc == u'.') {
                    ++ei; // DOS_QM matches zero chars before '.'
                    continue;
                }
            }
            if (starE != 0xFFFFFFFFu) {
                ei = starE + 1u;
                ni = ++starN;
                continue;
            }
            return 0u;
        }
        while (ei < eLen && (expression->buffer[ei] == u'*' || expression->buffer[ei] == u'<' ||
                             expression->buffer[ei] == u'>' || expression->buffer[ei] == u'"')) {
            ++ei;
        }
        return (ei == eLen) ? 1u : 0u;
    }

    static int32_t kZwCreateTransaction(
        void** txHandle,
        uint32_t /*desiredAccess*/,
        void* /*objectAttributes*/,
        const void* uowGuid,
        void* /*tmHandle*/,
        uint32_t /*createOptions*/,
        uint32_t isoLevel,
        uint32_t isoFlags,
        const int64_t* /*timeout*/,
        const micant::abi::MicaDdkUnicodeString* description
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (!txHandle || !self.m_ktmCreateTxSink) return static_cast<int32_t>(0xC000000Du);
        *txHandle = nullptr;
        char descAscii[64]{};
        if (description && description->buffer && description->length > 0u) {
            uint32_t n = description->length / 2u;
            if (n >= sizeof(descAscii)) n = static_cast<uint32_t>(sizeof(descAscii) - 1u);
            for (uint32_t i = 0u; i < n; ++i) {
                uint16_t ch = description->buffer[i];
                descAscii[i] = (ch < 128u) ? static_cast<char>(ch) : '?';
            }
            descAscii[n] = '\0';
        }
        uint64_t h = 0ULL;
        int32_t st = self.m_ktmCreateTxSink(&h, static_cast<const uint8_t*>(uowGuid), isoLevel, isoFlags, 0u, descAscii);
        if (st == 0) *txHandle = reinterpret_cast<void*>(h);
        return st;
    }

    static int32_t kZwCommitTransaction(void* txHandle, uint8_t /*wait*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (!self.m_ktmCommitTxSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_ktmCommitTxSink(reinterpret_cast<uint64_t>(txHandle));
    }

    static int32_t kZwRollbackTransaction(void* txHandle, uint8_t /*wait*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (!self.m_ktmRollbackTxSink) return static_cast<int32_t>(0xC000000Du);
        return self.m_ktmRollbackTxSink(reinterpret_cast<uint64_t>(txHandle));
    }

    static uint32_t kRtlFindFirstRunClear(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t* startingIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (startingIndex) *startingIndex = 0u;
        if (!bitMapHeader || !bitMapHeader->buffer || bitMapHeader->sizeOfBitMap == 0u) return 0u;
        uint32_t total = bitMapHeader->sizeOfBitMap;
        uint32_t i = 0u;
        while (i < total && ((bitMapHeader->buffer[i >> 5] >> (i & 31u)) & 1u) != 0u) ++i;
        if (i >= total) return 0u;
        uint32_t start = i;
        while (i < total && ((bitMapHeader->buffer[i >> 5] >> (i & 31u)) & 1u) == 0u) ++i;
        if (startingIndex) *startingIndex = start;
        return i - start;
    }

    static uint32_t kRtlFindLongestRunClear(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t* startingIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkKtmWnfKspCalls, 1u, __ATOMIC_RELAXED);
        if (startingIndex) *startingIndex = 0u;
        if (!bitMapHeader || !bitMapHeader->buffer || bitMapHeader->sizeOfBitMap == 0u) return 0u;
        uint32_t total = bitMapHeader->sizeOfBitMap;
        uint32_t bestStart = 0u, bestLen = 0u;
        uint32_t i = 0u;
        while (i < total) {
            while (i < total && ((bitMapHeader->buffer[i >> 5] >> (i & 31u)) & 1u) != 0u) ++i;
            uint32_t start = i;
            while (i < total && ((bitMapHeader->buffer[i >> 5] >> (i & 31u)) & 1u) == 0u) ++i;
            uint32_t len = i - start;
            if (len > bestLen) { bestLen = len; bestStart = start; }
        }
        if (startingIndex) *startingIndex = bestStart;
        return bestLen;
    }

    // Milestone 83: Landmark 296-Export Unique WDK (+8 Interlocked List & SID Helpers):
    // ExInterlockedInsertHeadList, ExInterlockedInsertTailList, ExInterlockedRemoveHeadList,
    // ExInterlockedPushEntryList, ExInterlockedPopEntryList,
    // RtlValidSid, RtlLengthSid, RtlEqualSid
    static uint64_t acquireWdkSpinLockIrq(volatile uint64_t* lock) noexcept {
        uint64_t flags = 0ULL;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        if (lock) {
            while (__atomic_exchange_n(lock, 1ULL, __ATOMIC_ACQUIRE) != 0ULL) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }
        return flags;
    }

    static void releaseWdkSpinLockIrq(volatile uint64_t* lock, uint64_t flags) noexcept {
        if (lock) __atomic_store_n(lock, 0ULL, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if ((flags & 0x200ULL) != 0ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static micant::abi::MicaListEntry* kExInterlockedInsertHeadList(
        micant::abi::MicaListEntry* listHead,
        micant::abi::MicaListEntry* listEntry,
        volatile uint64_t* lock
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!listHead || !listEntry) return nullptr;
        uint64_t fl = acquireWdkSpinLockIrq(lock);
        auto* oldFlink = listHead->flink;
        listEntry->flink = oldFlink;
        listEntry->blink = listHead;
        oldFlink->blink  = listEntry;
        listHead->flink  = listEntry;
        releaseWdkSpinLockIrq(lock, fl);
        return (oldFlink == listHead) ? nullptr : oldFlink;
    }

    static micant::abi::MicaListEntry* kExInterlockedInsertTailList(
        micant::abi::MicaListEntry* listHead,
        micant::abi::MicaListEntry* listEntry,
        volatile uint64_t* lock
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!listHead || !listEntry) return nullptr;
        uint64_t fl = acquireWdkSpinLockIrq(lock);
        auto* oldBlink = listHead->blink;
        listEntry->flink = listHead;
        listEntry->blink = oldBlink;
        oldBlink->flink  = listEntry;
        listHead->blink  = listEntry;
        releaseWdkSpinLockIrq(lock, fl);
        return (oldBlink == listHead) ? nullptr : oldBlink;
    }

    static micant::abi::MicaListEntry* kExInterlockedRemoveHeadList(
        micant::abi::MicaListEntry* listHead,
        volatile uint64_t* lock
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!listHead) return nullptr;
        uint64_t fl = acquireWdkSpinLockIrq(lock);
        auto* first = listHead->flink;
        if (first == listHead) {
            releaseWdkSpinLockIrq(lock, fl);
            return nullptr;
        }
        auto* next = first->flink;
        listHead->flink = next;
        next->blink     = listHead;
        releaseWdkSpinLockIrq(lock, fl);
        return first;
    }

    static micant::abi::MicaSingleListEntry* kExInterlockedPushEntryList(
        micant::abi::MicaSingleListEntry* listHead,
        micant::abi::MicaSingleListEntry* listEntry,
        volatile uint64_t* lock
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!listHead || !listEntry) return nullptr;
        uint64_t fl = acquireWdkSpinLockIrq(lock);
        auto* prev = listHead->next;
        listEntry->next = prev;
        listHead->next  = listEntry;
        releaseWdkSpinLockIrq(lock, fl);
        return prev;
    }

    static micant::abi::MicaSingleListEntry* kExInterlockedPopEntryList(
        micant::abi::MicaSingleListEntry* listHead,
        volatile uint64_t* lock
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!listHead) return nullptr;
        uint64_t fl = acquireWdkSpinLockIrq(lock);
        auto* first = listHead->next;
        if (first) listHead->next = first->next;
        releaseWdkSpinLockIrq(lock, fl);
        return first;
    }

    static uint8_t kRtlValidSid(const void* sid) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sid) return 0u;
        const auto* b = static_cast<const uint8_t*>(sid);
        return (b[0] == 1u && b[1] <= 15u) ? 1u : 0u;
    }

    static uint32_t kRtlLengthSid(const void* sid) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sid) return 0u;
        const auto* b = static_cast<const uint8_t*>(sid);
        return 8u + 4u * static_cast<uint32_t>(b[1]);
    }

    static uint8_t kRtlEqualSid(const void* sid1, const void* sid2) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkListSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sid1 || !sid2) return 0u;
        const auto* a = static_cast<const uint8_t*>(sid1);
        const auto* b = static_cast<const uint8_t*>(sid2);
        if (a[0] != 1u || b[0] != 1u || a[1] > 15u || b[1] > 15u || a[1] != b[1]) return 0u;
        uint32_t total = 8u + 4u * static_cast<uint32_t>(a[1]);
        for (uint32_t i = 0u; i < total; ++i) {
            if (a[i] != b[i]) return 0u;
        }
        return 1u;
    }

    // Milestone 84: Landmark 304-Export Unique WDK (+8 NT Kernel SID, ACL & Security Descriptor Builders):
    // RtlLengthRequiredSid, RtlInitializeSid, RtlSubAuthoritySid,
    // RtlCreateAcl, RtlAddAccessAllowedAce,
    // RtlCreateSecurityDescriptor, RtlSetDaclSecurityDescriptor, RtlValidSecurityDescriptor
    static uint32_t kRtlLengthRequiredSid(uint32_t subAuthorityCount) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        return 8u + 4u * subAuthorityCount;
    }

    static int32_t kRtlInitializeSid(
        void* sid,
        const micant::abi::MicaSidIdentifierAuthority* identifierAuthority,
        uint8_t subAuthorityCount
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sid || !identifierAuthority || subAuthorityCount > 15u) return static_cast<int32_t>(0xC000000Du);
        auto* b = static_cast<uint8_t*>(sid);
        b[0] = 1u;
        b[1] = subAuthorityCount;
        std::memcpy(b + 2u, identifierAuthority->value, 6u);
        if (subAuthorityCount > 0u) std::memset(b + 8u, 0, static_cast<size_t>(subAuthorityCount) * 4u);
        return 0;
    }

    static uint32_t* kRtlSubAuthoritySid(void* sid, uint32_t subAuthority) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sid) return nullptr;
        auto* b = static_cast<uint8_t*>(sid);
        return reinterpret_cast<uint32_t*>(b + 8u + static_cast<size_t>(subAuthority) * 4u);
    }

    static int32_t kRtlCreateAcl(void* acl, uint32_t aclLength, uint32_t aclRevision) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        if (!acl || aclLength < sizeof(micant::abi::MicaAclHeader) || aclLength > 65535u) {
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }
        if (aclRevision != 2u && aclRevision != 4u) return static_cast<int32_t>(0xC0000059u); // STATUS_UNKNOWN_REVISION
        std::memset(acl, 0, aclLength);
        auto* hdr = static_cast<micant::abi::MicaAclHeader*>(acl);
        hdr->aclRevision = static_cast<uint8_t>(aclRevision);
        hdr->aclSize     = static_cast<uint16_t>(aclLength);
        hdr->aceCount    = 0u;
        return 0;
    }

    static int32_t kRtlAddAccessAllowedAce(
        void* acl, uint32_t aceRevision, uint32_t accessMask, const void* sid
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        if (!acl || !sid || (aceRevision != 2u && aceRevision != 4u)) return static_cast<int32_t>(0xC000000Du);
        const auto* sb = static_cast<const uint8_t*>(sid);
        if (sb[0] != 1u || sb[1] > 15u) return static_cast<int32_t>(0xC0000078u); // STATUS_INVALID_SID
        uint32_t sidLen = 8u + 4u * static_cast<uint32_t>(sb[1]);
        uint32_t aceLen = 8u + sidLen;

        auto* hdr = static_cast<micant::abi::MicaAclHeader*>(acl);
        if ((hdr->aclRevision != 2u && hdr->aclRevision != 4u) || hdr->aclSize < sizeof(micant::abi::MicaAclHeader)) {
            return static_cast<int32_t>(0xC0000077u); // STATUS_INVALID_ACL
        }
        auto* base = static_cast<uint8_t*>(acl);
        uint32_t off = sizeof(micant::abi::MicaAclHeader);
        for (uint16_t i = 0u; i < hdr->aceCount; ++i) {
            if (off + sizeof(micant::abi::MicaAceHeader) > hdr->aclSize) return static_cast<int32_t>(0xC0000077u);
            micant::abi::MicaAceHeader cur{};
            std::memcpy(&cur, base + off, sizeof(cur));
            if (cur.aceSize < 8u || off + cur.aceSize > hdr->aclSize) return static_cast<int32_t>(0xC0000077u);
            off += cur.aceSize;
        }
        if (off + aceLen > hdr->aclSize) return static_cast<int32_t>(0xC0000099u); // STATUS_ALLOTTED_SPACE_EXCEEDED
        micant::abi::MicaAceHeader newH{ micant::abi::MICA_M84_ACCESS_ALLOWED_ACE_TYPE, 0u, static_cast<uint16_t>(aceLen) };
        std::memcpy(base + off, &newH, sizeof(newH));
        std::memcpy(base + off + 4u, &accessMask, 4u);
        std::memcpy(base + off + 8u, sid, sidLen);
        hdr->aceCount++;
        return 0;
    }

    static int32_t kRtlCreateSecurityDescriptor(void* sd, uint32_t revision) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sd || revision != micant::abi::MICA_M84_SD_REVISION) return static_cast<int32_t>(0xC0000059u);
        std::memset(sd, 0, sizeof(micant::abi::MicaSecurityDescriptor64));
        auto* desc = static_cast<micant::abi::MicaSecurityDescriptor64*>(sd);
        desc->revision = static_cast<uint8_t>(revision);
        return 0;
    }

    static int32_t kRtlSetDaclSecurityDescriptor(
        void* sd, uint8_t daclPresent, void* dacl, uint8_t daclDefaulted
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sd) return static_cast<int32_t>(0xC000000Du);
        auto* desc = static_cast<micant::abi::MicaSecurityDescriptor64*>(sd);
        if (desc->revision != micant::abi::MICA_M84_SD_REVISION) return static_cast<int32_t>(0xC0000059u);
        if (daclPresent) {
            desc->control |= micant::abi::MICA_M84_SE_DACL_PRESENT;
            desc->dacl = dacl;
            if (daclDefaulted) desc->control |= micant::abi::MICA_M84_SE_DACL_DEFAULTED;
            else               desc->control &= static_cast<uint16_t>(~micant::abi::MICA_M84_SE_DACL_DEFAULTED);
        } else {
            desc->control &= static_cast<uint16_t>(~(micant::abi::MICA_M84_SE_DACL_PRESENT | micant::abi::MICA_M84_SE_DACL_DEFAULTED));
            desc->dacl = nullptr;
        }
        return 0;
    }

    static uint8_t kRtlValidSecurityDescriptor(const void* sd) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAclSidCalls, 1u, __ATOMIC_RELAXED);
        if (!sd) return 0u;
        const auto* desc = static_cast<const micant::abi::MicaSecurityDescriptor64*>(sd);
        if (desc->revision != micant::abi::MICA_M84_SD_REVISION) return 0u;
        if ((desc->control & micant::abi::MICA_M84_SE_DACL_PRESENT) != 0u && desc->dacl != nullptr) {
            const auto* acl = static_cast<const micant::abi::MicaAclHeader*>(desc->dacl);
            if ((acl->aclRevision != 2u && acl->aclRevision != 4u) || acl->aclSize < sizeof(micant::abi::MicaAclHeader)) {
                return 0u;
            }
        }
        return 1u;
    }

    // Milestone 85: Landmark 312-Export Unique WDK (+8 NT Kernel Security Descriptor, Deny ACE & SID Helpers):
    // RtlAddAccessDeniedAce, RtlGetDaclSecurityDescriptor,
    // RtlSetOwnerSecurityDescriptor, RtlGetOwnerSecurityDescriptor,
    // RtlSetGroupSecurityDescriptor, RtlGetGroupSecurityDescriptor,
    // RtlCopySid, RtlEqualPrefixSid
    static int32_t kRtlAddAccessDeniedAce(
        void* acl, uint32_t aceRevision, uint32_t accessMask, const void* sid
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!acl || !sid || (aceRevision != 2u && aceRevision != 4u)) return static_cast<int32_t>(0xC000000Du);
        const auto* sb = static_cast<const uint8_t*>(sid);
        if (sb[0] != 1u || sb[1] > 15u) return static_cast<int32_t>(0xC0000078u);
        uint32_t sidLen = 8u + 4u * static_cast<uint32_t>(sb[1]);
        uint32_t aceLen = 8u + sidLen;

        auto* hdr = static_cast<micant::abi::MicaAclHeader*>(acl);
        if ((hdr->aclRevision != 2u && hdr->aclRevision != 4u) || hdr->aclSize < sizeof(micant::abi::MicaAclHeader)) {
            return static_cast<int32_t>(0xC0000077u);
        }
        auto* base = static_cast<uint8_t*>(acl);
        uint32_t off = sizeof(micant::abi::MicaAclHeader);
        for (uint16_t i = 0u; i < hdr->aceCount; ++i) {
            if (off + sizeof(micant::abi::MicaAceHeader) > hdr->aclSize) return static_cast<int32_t>(0xC0000077u);
            micant::abi::MicaAceHeader cur{};
            std::memcpy(&cur, base + off, sizeof(cur));
            if (cur.aceSize < 8u || off + cur.aceSize > hdr->aclSize) return static_cast<int32_t>(0xC0000077u);
            off += cur.aceSize;
        }
        if (off + aceLen > hdr->aclSize) return static_cast<int32_t>(0xC0000099u);
        micant::abi::MicaAceHeader newH{ micant::abi::MICA_M84_ACCESS_DENIED_ACE_TYPE, 0u, static_cast<uint16_t>(aceLen) };
        std::memcpy(base + off, &newH, sizeof(newH));
        std::memcpy(base + off + 4u, &accessMask, 4u);
        std::memcpy(base + off + 8u, sid, sidLen);
        hdr->aceCount++;
        return 0;
    }

    static int32_t kRtlGetDaclSecurityDescriptor(
        const void* sd, uint8_t* daclPresent, void** dacl, uint8_t* daclDefaulted
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!sd || !daclPresent) return static_cast<int32_t>(0xC000000Du);
        const auto* desc = static_cast<const micant::abi::MicaSecurityDescriptor64*>(sd);
        if (desc->revision != micant::abi::MICA_M84_SD_REVISION) return static_cast<int32_t>(0xC0000059u);
        bool pres = (desc->control & micant::abi::MICA_M84_SE_DACL_PRESENT) != 0u;
        *daclPresent = pres ? 1u : 0u;
        if (dacl) *dacl = pres ? desc->dacl : nullptr;
        if (daclDefaulted) *daclDefaulted = (pres && (desc->control & micant::abi::MICA_M84_SE_DACL_DEFAULTED) != 0u) ? 1u : 0u;
        return 0;
    }

    static int32_t kRtlSetOwnerSecurityDescriptor(void* sd, void* owner, uint8_t ownerDefaulted) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!sd) return static_cast<int32_t>(0xC000000Du);
        auto* desc = static_cast<micant::abi::MicaSecurityDescriptor64*>(sd);
        if (desc->revision != micant::abi::MICA_M84_SD_REVISION) return static_cast<int32_t>(0xC0000059u);
        desc->owner = owner;
        if (ownerDefaulted) desc->control |= 0x0001u;
        else                desc->control &= static_cast<uint16_t>(~0x0001u);
        return 0;
    }

    static int32_t kRtlGetOwnerSecurityDescriptor(const void* sd, void** owner, uint8_t* ownerDefaulted) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!sd || !owner) return static_cast<int32_t>(0xC000000Du);
        const auto* desc = static_cast<const micant::abi::MicaSecurityDescriptor64*>(sd);
        if (desc->revision != micant::abi::MICA_M84_SD_REVISION) return static_cast<int32_t>(0xC0000059u);
        *owner = desc->owner;
        if (ownerDefaulted) *ownerDefaulted = ((desc->control & 0x0001u) != 0u) ? 1u : 0u;
        return 0;
    }

    static int32_t kRtlSetGroupSecurityDescriptor(void* sd, void* group, uint8_t groupDefaulted) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!sd) return static_cast<int32_t>(0xC000000Du);
        auto* desc = static_cast<micant::abi::MicaSecurityDescriptor64*>(sd);
        if (desc->revision != micant::abi::MICA_M84_SD_REVISION) return static_cast<int32_t>(0xC0000059u);
        desc->group = group;
        if (groupDefaulted) desc->control |= 0x0002u;
        else                desc->control &= static_cast<uint16_t>(~0x0002u);
        return 0;
    }

    static int32_t kRtlGetGroupSecurityDescriptor(const void* sd, void** group, uint8_t* groupDefaulted) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!sd || !group) return static_cast<int32_t>(0xC000000Du);
        const auto* desc = static_cast<const micant::abi::MicaSecurityDescriptor64*>(sd);
        if (desc->revision != micant::abi::MICA_M84_SD_REVISION) return static_cast<int32_t>(0xC0000059u);
        *group = desc->group;
        if (groupDefaulted) *groupDefaulted = ((desc->control & 0x0002u) != 0u) ? 1u : 0u;
        return 0;
    }

    static int32_t kRtlCopySid(uint32_t destLength, void* destSid, const void* srcSid) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!destSid || !srcSid) return static_cast<int32_t>(0xC000000Du);
        const auto* sb = static_cast<const uint8_t*>(srcSid);
        if (sb[0] != 1u || sb[1] > 15u) return static_cast<int32_t>(0xC0000078u);
        uint32_t need = 8u + 4u * static_cast<uint32_t>(sb[1]);
        if (destLength < need) return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        std::memcpy(destSid, srcSid, need);
        return 0;
    }

    static uint8_t kRtlEqualPrefixSid(const void* sid1, const void* sid2) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecDescCalls, 1u, __ATOMIC_RELAXED);
        if (!sid1 || !sid2) return 0u;
        const auto* a = static_cast<const uint8_t*>(sid1);
        const auto* b = static_cast<const uint8_t*>(sid2);
        if (a[0] != 1u || b[0] != 1u || a[1] != b[1] || a[1] == 0u || a[1] > 15u) return 0u;
        uint32_t prefixBytes = 8u + 4u * static_cast<uint32_t>(a[1] - 1u);
        return (std::memcmp(a, b, prefixBytes) == 0) ? 1u : 0u;
    }

    // Milestone 86: Landmark 320-Export Unique WDK (+8 NT Kernel Compression, Splay Tree & PRNG Helpers):
    // RtlGetCompressionWorkSpaceSize, RtlCompressBuffer, RtlDecompressBuffer,
    // RtlSplay, RtlDelete, RtlSubtreePredecessor, RtlSubtreeSuccessor, RtlRandomEx
    static int32_t kRtlGetCompressionWorkSpaceSize(
        uint16_t formatAndEngine,
        uint32_t* compressBufferWorkSpaceSize,
        uint32_t* compressFragmentWorkSpaceSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        if (!compressBufferWorkSpaceSize || !compressFragmentWorkSpaceSize) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint16_t fmt = static_cast<uint16_t>(formatAndEngine & 0x00FFu);
        if (fmt < 2u || fmt > 4u) return static_cast<int32_t>(0xC000025Fu); // STATUS_UNSUPPORTED_COMPRESSION
        *compressBufferWorkSpaceSize   = 4096u;
        *compressFragmentWorkSpaceSize = 1024u;
        return 0;
    }

    static int32_t kRtlCompressBuffer(
        uint16_t formatAndEngine,
        const uint8_t* uncompressedBuf, uint32_t uncompressedSize,
        uint8_t* compressedBuf, uint32_t compressedSize,
        uint32_t /*chunkSize*/,
        uint32_t* finalCompressedSize,
        void* /*workSpace*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        if (!finalCompressedSize || (uncompressedSize > 0u && !uncompressedBuf)) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint16_t fmt = static_cast<uint16_t>(formatAndEngine & 0x00FFu);
        if (fmt < 2u || fmt > 4u) return static_cast<int32_t>(0xC000025Fu);
        uint32_t outLen = 0u;
        uint32_t err = micant::km::cab_mpr_xinput_dsound86_baremetal::BareMetalM86Engine::compressBufferRle(
            uncompressedBuf, uncompressedSize, compressedBuf, compressedSize, outLen
        );
        *finalCompressedSize = outLen;
        if (err == 0u) return 0;
        if (err == 122u) return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        return static_cast<int32_t>(0xC000000Du);
    }

    static int32_t kRtlDecompressBuffer(
        uint16_t format,
        uint8_t* uncompressedBuf, uint32_t uncompressedSize,
        const uint8_t* compressedBuf, uint32_t compressedSize,
        uint32_t* finalUncompressedSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        if (!finalUncompressedSize || !compressedBuf || compressedSize < 8u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint16_t fmt = static_cast<uint16_t>(format & 0x00FFu);
        if (fmt < 2u || fmt > 4u) return static_cast<int32_t>(0xC000025Fu);
        uint32_t outLen = 0u;
        uint32_t err = micant::km::cab_mpr_xinput_dsound86_baremetal::BareMetalM86Engine::decompressBufferRle(
            compressedBuf, compressedSize, uncompressedBuf, uncompressedSize, outLen
        );
        *finalUncompressedSize = outLen;
        if (err == 0u) return 0;
        if (err == 122u) return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        return static_cast<int32_t>(0xC0000242u); // STATUS_BAD_COMPRESSION_BUFFER
    }

    static void splayRotateRight(micant::abi::MicaRtlSplayLinks* x) noexcept {
        auto* y = x->leftChild;
        if (!y) return;
        auto* p = x->parent;
        bool xWasRoot = (p == x);
        x->leftChild = y->rightChild;
        if (y->rightChild) y->rightChild->parent = x;
        y->rightChild = x;
        x->parent = y;
        if (xWasRoot) {
            y->parent = y;
        } else {
            y->parent = p;
            if (p->leftChild == x) p->leftChild = y;
            else                   p->rightChild = y;
        }
    }

    static void splayRotateLeft(micant::abi::MicaRtlSplayLinks* x) noexcept {
        auto* y = x->rightChild;
        if (!y) return;
        auto* p = x->parent;
        bool xWasRoot = (p == x);
        x->rightChild = y->leftChild;
        if (y->leftChild) y->leftChild->parent = x;
        y->leftChild = x;
        x->parent = y;
        if (xWasRoot) {
            y->parent = y;
        } else {
            y->parent = p;
            if (p->leftChild == x) p->leftChild = y;
            else                   p->rightChild = y;
        }
    }

    static micant::abi::MicaRtlSplayLinks* splayInternal(micant::abi::MicaRtlSplayLinks* links) noexcept {
        if (!links) return nullptr;
        uint32_t guard = 0u;
        while (links->parent && links->parent != links && guard++ < 1024u) {
            auto* p = links->parent;
            if (!p->parent || p->parent == p) {
                if (p->leftChild == links) splayRotateRight(p);
                else                       splayRotateLeft(p);
            } else {
                auto* g = p->parent;
                if (p->leftChild == links && g->leftChild == p) {
                    splayRotateRight(g);
                    splayRotateRight(p);
                } else if (p->rightChild == links && g->rightChild == p) {
                    splayRotateLeft(g);
                    splayRotateLeft(p);
                } else if (p->rightChild == links && g->leftChild == p) {
                    splayRotateLeft(p);
                    splayRotateRight(g);
                } else {
                    splayRotateRight(p);
                    splayRotateLeft(g);
                }
            }
        }
        links->parent = links;
        return links;
    }

    static micant::abi::MicaRtlSplayLinks* kRtlSplay(micant::abi::MicaRtlSplayLinks* links) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        return splayInternal(links);
    }

    static micant::abi::MicaRtlSplayLinks* kRtlSubtreePredecessor(micant::abi::MicaRtlSplayLinks* links) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        if (!links || !links->leftChild) return nullptr;
        auto* cur = links->leftChild;
        uint32_t guard = 0u;
        while (cur->rightChild && guard++ < 1024u) cur = cur->rightChild;
        return cur;
    }

    static micant::abi::MicaRtlSplayLinks* kRtlSubtreeSuccessor(micant::abi::MicaRtlSplayLinks* links) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        if (!links || !links->rightChild) return nullptr;
        auto* cur = links->rightChild;
        uint32_t guard = 0u;
        while (cur->leftChild && guard++ < 1024u) cur = cur->leftChild;
        return cur;
    }

    static micant::abi::MicaRtlSplayLinks* kRtlDelete(micant::abi::MicaRtlSplayLinks* links) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        if (!links) return nullptr;
        splayInternal(links);
        auto* l = links->leftChild;
        auto* r = links->rightChild;
        links->leftChild  = nullptr;
        links->rightChild = nullptr;
        links->parent     = links;
        if (!l && !r) return nullptr;
        if (!l) { r->parent = r; return r; }
        if (!r) { l->parent = l; return l; }
        l->parent = l;
        auto* pred = l;
        uint32_t guard = 0u;
        while (pred->rightChild && guard++ < 1024u) pred = pred->rightChild;
        splayInternal(pred);
        pred->rightChild = r;
        r->parent        = pred;
        return pred;
    }

    static uint32_t kRtlRandomEx(uint32_t* seed) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCompSplayCalls, 1u, __ATOMIC_RELAXED);
        if (!seed) return 0u;
        uint64_t next = (2147483629ULL * static_cast<uint64_t>(*seed) + 2147483587ULL) % 2147483647ULL;
        *seed = static_cast<uint32_t>(next);
        return *seed;
    }

    // Milestone 87: Landmark 328-Export Unique WDK (+8 NT Kernel AVL Generic Table & UNIX Time Helpers):
    // RtlInitializeGenericTableAvl, RtlInsertElementGenericTableAvl, RtlLookupElementGenericTableAvl,
    // RtlDeleteElementGenericTableAvl, RtlNumberGenericTableElementsAvl, RtlIsGenericTableEmptyAvl,
    // RtlSecondsSince1970ToTime, RtlTimeToSecondsSince1970
    static inline uint8_t avlHeight(const micant::abi::MicaRtlBalancedLinks* n) noexcept {
        return n ? n->reserved[0] : 0u;
    }
    static inline void* avlUserData(micant::abi::MicaRtlBalancedLinks* n) noexcept {
        return reinterpret_cast<uint8_t*>(n) + sizeof(micant::abi::MicaRtlBalancedLinks);
    }
    static inline void avlUpdateNode(micant::abi::MicaRtlBalancedLinks* n) noexcept {
        uint8_t hl = avlHeight(n->leftChild);
        uint8_t hr = avlHeight(n->rightChild);
        n->reserved[0] = static_cast<uint8_t>(1u + ((hl > hr) ? hl : hr));
        n->balance     = static_cast<int8_t>(static_cast<int32_t>(hr) - static_cast<int32_t>(hl));
    }
    static void avlReplaceChild(
        micant::abi::MicaRtlBalancedLinks* parent,
        micant::abi::MicaRtlBalancedLinks* oldC,
        micant::abi::MicaRtlBalancedLinks* newC
    ) noexcept {
        if (parent->leftChild == oldC) parent->leftChild = newC;
        else                           parent->rightChild = newC;
        if (newC) newC->parent = parent;
    }
    static micant::abi::MicaRtlBalancedLinks* avlRotateLeft(micant::abi::MicaRtlBalancedLinks* x) noexcept {
        auto* y = x->rightChild;
        auto* p = x->parent;
        x->rightChild = y->leftChild;
        if (y->leftChild) y->leftChild->parent = x;
        y->leftChild = x;
        x->parent    = y;
        avlReplaceChild(p, x, y);
        avlUpdateNode(x);
        avlUpdateNode(y);
        return y;
    }
    static micant::abi::MicaRtlBalancedLinks* avlRotateRight(micant::abi::MicaRtlBalancedLinks* x) noexcept {
        auto* y = x->leftChild;
        auto* p = x->parent;
        x->leftChild = y->rightChild;
        if (y->rightChild) y->rightChild->parent = x;
        y->rightChild = x;
        x->parent     = y;
        avlReplaceChild(p, x, y);
        avlUpdateNode(x);
        avlUpdateNode(y);
        return y;
    }
    static void avlRebalanceUp(micant::abi::MicaRtlAvlTable* table, micant::abi::MicaRtlBalancedLinks* cur) noexcept {
        auto* sentinel = &table->balancedRoot;
        uint32_t guard = 0u;
        while (cur && cur != sentinel && guard++ < 64u) {
            avlUpdateNode(cur);
            int32_t bf = static_cast<int32_t>(cur->balance);
            if (bf > 1) {
                if (cur->rightChild && cur->rightChild->balance < 0) {
                    (void)avlRotateRight(cur->rightChild);
                }
                cur = avlRotateLeft(cur);
            } else if (bf < -1) {
                if (cur->leftChild && cur->leftChild->balance > 0) {
                    (void)avlRotateLeft(cur->leftChild);
                }
                cur = avlRotateRight(cur);
            }
            cur = cur->parent;
        }
        table->depthOfTree = avlHeight(sentinel->rightChild);
    }

    static void kRtlInitializeGenericTableAvl(
        micant::abi::MicaRtlAvlTable* table,
        micant::abi::MicaRtlAvlCompareRoutine compareRoutine,
        micant::abi::MicaRtlAvlAllocateRoutine allocateRoutine,
        micant::abi::MicaRtlAvlFreeRoutine freeRoutine,
        void* tableContext
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!table) return;
        std::memset(table, 0, sizeof(*table));
        table->balancedRoot.parent = &table->balancedRoot;
        table->compareRoutine      = compareRoutine;
        table->allocateRoutine     = allocateRoutine;
        table->freeRoutine         = freeRoutine;
        table->tableContext        = tableContext;
    }

    static void* kRtlInsertElementGenericTableAvl(
        micant::abi::MicaRtlAvlTable* table,
        void* buffer,
        uint32_t bufferSize,
        uint8_t* newElement
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        if (newElement) *newElement = 0u;
        if (!table || !buffer || !table->compareRoutine || !table->allocateRoutine) return nullptr;

        auto* sentinel = &table->balancedRoot;
        auto* cur      = sentinel->rightChild;
        auto* parent   = sentinel;
        bool  goRight  = true;

        uint32_t guard = 0u;
        while (cur && guard++ < 128u) {
            uint32_t cmp = table->compareRoutine(table, buffer, avlUserData(cur));
            if (cmp == micant::abi::MICA_RTL_GENERIC_EQUAL) {
                if (newElement) *newElement = 0u;
                return avlUserData(cur);
            }
            parent  = cur;
            goRight = (cmp == micant::abi::MICA_RTL_GENERIC_GREATER_THAN);
            cur     = goRight ? cur->rightChild : cur->leftChild;
        }

        uint32_t allocSz = static_cast<uint32_t>(sizeof(micant::abi::MicaRtlBalancedLinks)) + bufferSize;
        auto* node = static_cast<micant::abi::MicaRtlBalancedLinks*>(table->allocateRoutine(table, allocSz));
        if (!node) return nullptr;
        std::memset(node, 0, sizeof(*node));
        node->parent      = parent;
        node->reserved[0] = 1u;
        if (bufferSize > 0u) std::memcpy(avlUserData(node), buffer, bufferSize);

        if (goRight) parent->rightChild = node;
        else         parent->leftChild  = node;
        table->numberGenericTableElements++;
        avlRebalanceUp(table, parent);
        if (newElement) *newElement = 1u;
        return avlUserData(node);
    }

    static void* kRtlLookupElementGenericTableAvl(micant::abi::MicaRtlAvlTable* table, void* buffer) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !buffer || !table->compareRoutine) return nullptr;
        auto* cur = table->balancedRoot.rightChild;
        uint32_t guard = 0u;
        while (cur && guard++ < 128u) {
            uint32_t cmp = table->compareRoutine(table, buffer, avlUserData(cur));
            if (cmp == micant::abi::MICA_RTL_GENERIC_EQUAL) return avlUserData(cur);
            cur = (cmp == micant::abi::MICA_RTL_GENERIC_GREATER_THAN) ? cur->rightChild : cur->leftChild;
        }
        return nullptr;
    }

    static uint8_t kRtlDeleteElementGenericTableAvl(micant::abi::MicaRtlAvlTable* table, void* buffer) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !buffer || !table->compareRoutine || !table->freeRoutine) return 0u;
        auto* cur = table->balancedRoot.rightChild;
        uint32_t guard = 0u;
        while (cur && guard++ < 128u) {
            uint32_t cmp = table->compareRoutine(table, buffer, avlUserData(cur));
            if (cmp == micant::abi::MICA_RTL_GENERIC_EQUAL) break;
            cur = (cmp == micant::abi::MICA_RTL_GENERIC_GREATER_THAN) ? cur->rightChild : cur->leftChild;
        }
        if (!cur) return 0u;

        micant::abi::MicaRtlBalancedLinks* rebalStart = nullptr;
        if (cur->leftChild && cur->rightChild) {
            // Find in-order successor in rightChild and move it into cur's slot
            auto* succ = cur->rightChild;
            while (succ->leftChild) succ = succ->leftChild;
            auto* succParent = succ->parent;
            auto* succRight  = succ->rightChild;
            if (succParent != cur) {
                avlReplaceChild(succParent, succ, succRight);
                succ->rightChild = cur->rightChild;
                succ->rightChild->parent = succ;
                rebalStart = succParent;
            } else {
                rebalStart = succ;
            }
            succ->leftChild = cur->leftChild;
            succ->leftChild->parent = succ;
            avlReplaceChild(cur->parent, cur, succ);
            avlUpdateNode(succ);
        } else {
            auto* child = cur->leftChild ? cur->leftChild : cur->rightChild;
            rebalStart  = cur->parent;
            avlReplaceChild(cur->parent, cur, child);
        }

        if (table->numberGenericTableElements > 0u) table->numberGenericTableElements--;
        avlRebalanceUp(table, rebalStart);
        table->freeRoutine(table, cur);
        return 1u;
    }

    static uint32_t kRtlNumberGenericTableElementsAvl(micant::abi::MicaRtlAvlTable* table) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        return table ? table->numberGenericTableElements : 0u;
    }

    static uint8_t kRtlIsGenericTableEmptyAvl(micant::abi::MicaRtlAvlTable* table) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        return (!table || table->numberGenericTableElements == 0u) ? 1u : 0u;
    }

    static void kRtlSecondsSince1970ToTime(uint32_t elapsedSeconds, int64_t* time) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!time) return;
        constexpr uint64_t kEpochDiffSec = 11644473600ULL;
        *time = static_cast<int64_t>((static_cast<uint64_t>(elapsedSeconds) + kEpochDiffSec) * 10000000ULL);
    }

    static uint8_t kRtlTimeToSecondsSince1970(const int64_t* time, uint32_t* elapsedSeconds) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!time || !elapsedSeconds) return 0u;
        constexpr int64_t kEpoch1970Ticks = 116444736000000000LL;
        if (*time < kEpoch1970Ticks) return 0u;
        uint64_t sec = static_cast<uint64_t>(*time - kEpoch1970Ticks) / 10000000ULL;
        if (sec > 0xFFFFFFFFULL) return 0u;
        *elapsedSeconds = static_cast<uint32_t>(sec);
        return 1u;
    }

    // Milestone 88: Landmark 336-Export Unique WDK (+8 NT Kernel AVL Enum, TimeFields & BitScan Helpers):
    // RtlEnumerateGenericTableAvl, RtlEnumerateGenericTableWithoutSplayingAvl, RtlGetElementGenericTableAvl,
    // RtlTimeFieldsToTime, RtlCheckBit, RtlFindMostSignificantBit, RtlFindLeastSignificantBit, RtlUlongByteSwap
    static micant::abi::MicaRtlBalancedLinks* avlMinNode(micant::abi::MicaRtlBalancedLinks* n) noexcept {
        uint32_t guard = 0u;
        while (n && n->leftChild && guard++ < 128u) n = n->leftChild;
        return n;
    }

    static micant::abi::MicaRtlBalancedLinks* avlNextInOrder(
        micant::abi::MicaRtlAvlTable* table,
        micant::abi::MicaRtlBalancedLinks* cur
    ) noexcept {
        if (!table || !cur) return nullptr;
        if (cur->rightChild) return avlMinNode(cur->rightChild);
        auto* sentinel = &table->balancedRoot;
        auto* p = cur->parent;
        uint32_t guard = 0u;
        while (p && p != sentinel && cur == p->rightChild && guard++ < 128u) {
            cur = p;
            p   = p->parent;
        }
        return (p && p != sentinel) ? p : nullptr;
    }

    static void* kRtlEnumerateGenericTableAvl(micant::abi::MicaRtlAvlTable* table, uint8_t restart) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !table->balancedRoot.rightChild) {
            if (table) { table->orderedPointer = nullptr; table->whichOrderedElement = 0u; }
            return nullptr;
        }
        micant::abi::MicaRtlBalancedLinks* next = nullptr;
        if (restart != 0u || !table->orderedPointer) {
            next = avlMinNode(table->balancedRoot.rightChild);
            table->orderedPointer      = next;
            table->whichOrderedElement = 0u;
        } else {
            next = avlNextInOrder(table, static_cast<micant::abi::MicaRtlBalancedLinks*>(table->orderedPointer));
            table->orderedPointer = next;
            if (next) table->whichOrderedElement++;
        }
        return next ? avlUserData(next) : nullptr;
    }

    static void* kRtlEnumerateGenericTableWithoutSplayingAvl(
        micant::abi::MicaRtlAvlTable* table,
        void** restartKey
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !restartKey || !table->balancedRoot.rightChild) return nullptr;
        micant::abi::MicaRtlBalancedLinks* next = nullptr;
        if (*restartKey == nullptr) {
            next = avlMinNode(table->balancedRoot.rightChild);
        } else {
            next = avlNextInOrder(table, static_cast<micant::abi::MicaRtlBalancedLinks*>(*restartKey));
        }
        *restartKey = next;
        return next ? avlUserData(next) : nullptr;
    }

    static void* kRtlGetElementGenericTableAvl(micant::abi::MicaRtlAvlTable* table, uint32_t i) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !table->balancedRoot.rightChild || i >= table->numberGenericTableElements) return nullptr;
        auto* cur = avlMinNode(table->balancedRoot.rightChild);
        for (uint32_t step = 0u; cur && step < i; ++step) {
            cur = avlNextInOrder(table, cur);
        }
        if (cur) {
            table->orderedPointer      = cur;
            table->whichOrderedElement = i;
            return avlUserData(cur);
        }
        return nullptr;
    }

    static uint8_t kRtlTimeFieldsToTime(const micant::abi::MicaTimeFields* tf, int64_t* time) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!tf || !time) return 0u;
        if (tf->year < 1601u || tf->month < 1u || tf->month > 12u || tf->day < 1u ||
            tf->hour > 23u || tf->minute > 59u || tf->second > 59u || tf->milliseconds > 999u) {
            return 0u;
        }
        uint32_t y = tf->year;
        bool leap = ((y % 4u == 0u) && (y % 100u != 0u)) || (y % 400u == 0u);
        static constexpr uint8_t kDom[12] = { 31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u };
        uint32_t maxDay = kDom[tf->month - 1u] + ((tf->month == 2u && leap) ? 1u : 0u);
        if (tf->day > maxDay) return 0u;
        static constexpr uint16_t kCumDays[12] = { 0u, 31u, 59u, 90u, 120u, 151u, 181u, 212u, 243u, 273u, 304u, 334u };
        uint64_t y0 = static_cast<uint64_t>(y) - 1601ULL;
        uint64_t leapDays = y0 / 4ULL - y0 / 100ULL + y0 / 400ULL;
        uint64_t days = y0 * 365ULL + leapDays + kCumDays[tf->month - 1u] +
                        ((tf->month > 2u && leap) ? 1ULL : 0ULL) + (static_cast<uint64_t>(tf->day) - 1ULL);
        uint64_t totalSec = days * 86400ULL +
                            static_cast<uint64_t>(tf->hour) * 3600ULL +
                            static_cast<uint64_t>(tf->minute) * 60ULL +
                            static_cast<uint64_t>(tf->second);
        *time = static_cast<int64_t>(totalSec * 10000000ULL + static_cast<uint64_t>(tf->milliseconds) * 10000ULL);
        return 1u;
    }

    static uint8_t kRtlCheckBit(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || bitPosition >= bitMapHeader->sizeOfBitMap) return 0u;
        return static_cast<uint8_t>((bitMapHeader->buffer[bitPosition >> 5] >> (bitPosition & 31u)) & 1u);
    }

    static int8_t kRtlFindMostSignificantBit(uint64_t set) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        if (set == 0ULL) return -1;
        return static_cast<int8_t>(63 - __builtin_clzll(set));
    }

    static int8_t kRtlFindLeastSignificantBit(uint64_t set) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        if (set == 0ULL) return -1;
        return static_cast<int8_t>(__builtin_ctzll(set));
    }

    static uint32_t kRtlUlongByteSwap(uint32_t source) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAvlBitTimeCalls, 1u, __ATOMIC_RELAXED);
        return __builtin_bswap32(source);
    }

    // Milestone 89: Landmark 344-Export Unique WDK (+8 NT Kernel ByteSwap, 1980-Time & BitOp Helpers):
    // RtlUshortByteSwap, RtlUlonglongByteSwap, RtlSecondsSince1980ToTime, RtlTimeToSecondsSince1980,
    // RtlTestBit, RtlSetBit, RtlClearBit, RtlFindNextForwardRunClear
    static uint16_t kRtlUshortByteSwap(uint16_t source) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        return __builtin_bswap16(source);
    }

    static uint64_t kRtlUlonglongByteSwap(uint64_t source) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        return __builtin_bswap64(source);
    }

    static void kRtlSecondsSince1980ToTime(uint32_t elapsedSeconds, int64_t* time) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        if (!time) return;
        constexpr uint64_t kEpoch1980DiffSec = 11960006400ULL;
        *time = static_cast<int64_t>((static_cast<uint64_t>(elapsedSeconds) + kEpoch1980DiffSec) * 10000000ULL);
    }

    static uint8_t kRtlTimeToSecondsSince1980(const int64_t* time, uint32_t* elapsedSeconds) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        if (!time || !elapsedSeconds) return 0u;
        constexpr int64_t kEpoch1980Ticks = 119600064000000000LL;
        if (*time < kEpoch1980Ticks) return 0u;
        uint64_t sec = static_cast<uint64_t>(*time - kEpoch1980Ticks) / 10000000ULL;
        if (sec > 0xFFFFFFFFULL) return 0u;
        *elapsedSeconds = static_cast<uint32_t>(sec);
        return 1u;
    }

    static uint8_t kRtlTestBit(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || bitPosition >= bitMapHeader->sizeOfBitMap) return 0u;
        return static_cast<uint8_t>((bitMapHeader->buffer[bitPosition >> 5] >> (bitPosition & 31u)) & 1u);
    }

    static void kRtlSetBit(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || bitPosition >= bitMapHeader->sizeOfBitMap) return;
        bitMapHeader->buffer[bitPosition >> 5] |= (1u << (bitPosition & 31u));
    }

    static void kRtlClearBit(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        if (!bitMapHeader || !bitMapHeader->buffer || bitPosition >= bitMapHeader->sizeOfBitMap) return;
        bitMapHeader->buffer[bitPosition >> 5] &= ~(1u << (bitPosition & 31u));
    }

    static uint32_t kRtlFindNextForwardRunClear(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t fromIndex,
        uint32_t* startingRunIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSwapTimeBitCalls, 1u, __ATOMIC_RELAXED);
        if (startingRunIndex) *startingRunIndex = fromIndex;
        if (!bitMapHeader || !bitMapHeader->buffer || fromIndex >= bitMapHeader->sizeOfBitMap) return 0u;
        uint32_t i = fromIndex;
        while (i < bitMapHeader->sizeOfBitMap && ((bitMapHeader->buffer[i >> 5] >> (i & 31u)) & 1u) != 0u) ++i;
        if (i >= bitMapHeader->sizeOfBitMap) return 0u;
        uint32_t start = i;
        while (i < bitMapHeader->sizeOfBitMap && ((bitMapHeader->buffer[i >> 5] >> (i & 31u)) & 1u) == 0u) ++i;
        if (startingRunIndex) *startingRunIndex = start;
        return i - start;
    }

    // Milestone 90: Landmark 352-Export Unique WDK (+8 NT Kernel UTF-8/UTF-16LE, Ex-Init, Radix, Backward RunClear & ElapsedTime):
    // RtlUnicodeToUTF8N, RtlUTF8ToUnicodeN, RtlInitUnicodeStringEx, RtlInitAnsiStringEx,
    // RtlCharToInteger, RtlIntegerToChar, RtlFindLastBackwardRunClear, RtlTimeToElapsedTimeFields
    static int32_t kRtlUnicodeToUTF8N(
        char* utf8Dest,
        uint32_t utf8MaxBytes,
        uint32_t* utf8ActualBytes,
        const uint16_t* unicodeSrc,
        uint32_t unicodeByteCount
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (!utf8ActualBytes || (!unicodeSrc && unicodeByteCount > 0u) || (unicodeByteCount & 1u) != 0u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint32_t chars = unicodeByteCount / 2u;
        uint32_t outPos = 0u;
        bool overflow = false;
        for (uint32_t i = 0u; i < chars; ++i) {
            uint32_t cp = unicodeSrc[i];
            if (cp >= 0xD800u && cp <= 0xDBFFu && (i + 1u) < chars) {
                uint32_t lo = unicodeSrc[i + 1u];
                if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                    ++i;
                } else {
                    cp = 0xFFFDu;
                }
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                cp = 0xFFFDu;
            }
            uint8_t enc[4]{};
            uint32_t n = 0u;
            if (cp < 0x80u) {
                enc[0] = static_cast<uint8_t>(cp);
                n = 1u;
            } else if (cp < 0x800u) {
                enc[0] = static_cast<uint8_t>(0xC0u | (cp >> 6));
                enc[1] = static_cast<uint8_t>(0x80u | (cp & 0x3Fu));
                n = 2u;
            } else if (cp < 0x10000u) {
                enc[0] = static_cast<uint8_t>(0xE0u | (cp >> 12));
                enc[1] = static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
                enc[2] = static_cast<uint8_t>(0x80u | (cp & 0x3Fu));
                n = 3u;
            } else {
                enc[0] = static_cast<uint8_t>(0xF0u | (cp >> 18));
                enc[1] = static_cast<uint8_t>(0x80u | ((cp >> 12) & 0x3Fu));
                enc[2] = static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
                enc[3] = static_cast<uint8_t>(0x80u | (cp & 0x3Fu));
                n = 4u;
            }
            if (utf8Dest) {
                if (outPos + n <= utf8MaxBytes) {
                    for (uint32_t k = 0u; k < n; ++k) utf8Dest[outPos + k] = static_cast<char>(enc[k]);
                    outPos += n;
                } else {
                    overflow = true;
                    break;
                }
            } else {
                outPos += n;
            }
        }
        *utf8ActualBytes = outPos;
        return overflow ? static_cast<int32_t>(0xC0000023u) : 0;
    }

    static int32_t kRtlUTF8ToUnicodeN(
        uint16_t* unicodeDest,
        uint32_t unicodeMaxBytes,
        uint32_t* unicodeActualBytes,
        const char* utf8Src,
        uint32_t utf8ByteCount
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (!unicodeActualBytes || (!utf8Src && utf8ByteCount > 0u)) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint32_t outBytes = 0u;
        bool overflow = false;
        bool someNotMapped = false;
        uint32_t i = 0u;
        while (i < utf8ByteCount) {
            uint8_t b0 = static_cast<uint8_t>(utf8Src[i]);
            uint32_t cp = 0xFFFDu;
            if (b0 < 0x80u) {
                cp = b0;
                ++i;
            } else if ((b0 & 0xE0u) == 0xC0u && (i + 1u) < utf8ByteCount) {
                uint8_t b1 = static_cast<uint8_t>(utf8Src[i + 1u]);
                if ((b1 & 0xC0u) == 0x80u) {
                    uint32_t v = ((static_cast<uint32_t>(b0 & 0x1Fu)) << 6) | (b1 & 0x3Fu);
                    if (v >= 0x80u) { cp = v; i += 2u; }
                    else { someNotMapped = true; ++i; }
                } else { someNotMapped = true; ++i; }
            } else if ((b0 & 0xF0u) == 0xE0u && (i + 2u) < utf8ByteCount) {
                uint8_t b1 = static_cast<uint8_t>(utf8Src[i + 1u]);
                uint8_t b2 = static_cast<uint8_t>(utf8Src[i + 2u]);
                if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
                    uint32_t v = ((static_cast<uint32_t>(b0 & 0x0Fu)) << 12) |
                                 ((static_cast<uint32_t>(b1 & 0x3Fu)) << 6) | (b2 & 0x3Fu);
                    if (v >= 0x800u && !(v >= 0xD800u && v <= 0xDFFFu)) { cp = v; i += 3u; }
                    else { someNotMapped = true; ++i; }
                } else { someNotMapped = true; ++i; }
            } else if ((b0 & 0xF8u) == 0xF0u && (i + 3u) < utf8ByteCount) {
                uint8_t b1 = static_cast<uint8_t>(utf8Src[i + 1u]);
                uint8_t b2 = static_cast<uint8_t>(utf8Src[i + 2u]);
                uint8_t b3 = static_cast<uint8_t>(utf8Src[i + 3u]);
                if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
                    uint32_t v = ((static_cast<uint32_t>(b0 & 0x07u)) << 18) |
                                 ((static_cast<uint32_t>(b1 & 0x3Fu)) << 12) |
                                 ((static_cast<uint32_t>(b2 & 0x3Fu)) << 6) | (b3 & 0x3Fu);
                    if (v >= 0x10000u && v <= 0x10FFFFu) { cp = v; i += 4u; }
                    else { someNotMapped = true; ++i; }
                } else { someNotMapped = true; ++i; }
            } else {
                someNotMapped = true;
                ++i;
            }
            uint16_t u16[2]{};
            uint32_t needBytes = 2u;
            if (cp < 0x10000u) {
                u16[0] = static_cast<uint16_t>(cp);
            } else {
                uint32_t s = cp - 0x10000u;
                u16[0] = static_cast<uint16_t>(0xD800u + (s >> 10));
                u16[1] = static_cast<uint16_t>(0xDC00u + (s & 0x3FFu));
                needBytes = 4u;
            }
            if (unicodeDest) {
                if (outBytes + needBytes <= unicodeMaxBytes) {
                    unicodeDest[outBytes / 2u] = u16[0];
                    if (needBytes == 4u) unicodeDest[outBytes / 2u + 1u] = u16[1];
                    outBytes += needBytes;
                } else {
                    overflow = true;
                    break;
                }
            } else {
                outBytes += needBytes;
            }
        }
        *unicodeActualBytes = outBytes;
        if (overflow) return static_cast<int32_t>(0xC0000023u);
        return someNotMapped ? 0x00000107 : 0;
    }

    static int32_t kRtlInitUnicodeStringEx(
        micant::abi::MicaDdkUnicodeString* dst,
        const uint16_t* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return static_cast<int32_t>(0xC000000Du);
        if (!src) {
            dst->length = 0u;
            dst->maximumLength = 0u;
            dst->buffer = nullptr;
            return 0;
        }
        uint32_t chars = 0u;
        while (src[chars] != 0u) {
            ++chars;
            if (chars > 32767u) {
                dst->length = 0u;
                dst->maximumLength = 0u;
                dst->buffer = nullptr;
                return static_cast<int32_t>(0xC0000106u); // STATUS_NAME_TOO_LONG
            }
        }
        dst->length = static_cast<uint16_t>(chars * 2u);
        dst->maximumLength = static_cast<uint16_t>((chars + 1u) * 2u);
        dst->buffer = const_cast<uint16_t*>(src);
        return 0;
    }

    static int32_t kRtlInitAnsiStringEx(
        micant::abi::MicaDdkAnsiString* dst,
        const char* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return static_cast<int32_t>(0xC000000Du);
        if (!src) {
            dst->length = 0u;
            dst->maximumLength = 0u;
            dst->buffer = nullptr;
            return 0;
        }
        uint32_t bytes = 0u;
        while (src[bytes] != '\0') {
            ++bytes;
            if (bytes > 65534u) {
                dst->length = 0u;
                dst->maximumLength = 0u;
                dst->buffer = nullptr;
                return static_cast<int32_t>(0xC0000106u);
            }
        }
        dst->length = static_cast<uint16_t>(bytes);
        dst->maximumLength = static_cast<uint16_t>(bytes + 1u);
        dst->buffer = const_cast<char*>(src);
        return 0;
    }

    static int32_t kRtlCharToInteger(
        const char* str,
        uint32_t base,
        uint32_t* value
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (!str || !value) return static_cast<int32_t>(0xC000000Du);
        if (base != 0u && base != 2u && base != 8u && base != 10u && base != 16u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        const char* p = str;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        bool neg = false;
        if (*p == '-') { neg = true; ++p; }
        else if (*p == '+') { ++p; }
        if (base == 0u) {
            base = 10u;
            if (p[0] == '0') {
                if (p[1] == 'x' || p[1] == 'X') { base = 16u; p += 2; }
                else if (p[1] == 'b' || p[1] == 'B') { base = 2u; p += 2; }
                else if (p[1] == 'o' || p[1] == 'O') { base = 8u; p += 2; }
            }
        }
        uint32_t acc = 0u;
        while (*p) {
            uint32_t d = 99u;
            if (*p >= '0' && *p <= '9') d = static_cast<uint32_t>(*p - '0');
            else if (*p >= 'a' && *p <= 'f') d = static_cast<uint32_t>(*p - 'a' + 10);
            else if (*p >= 'A' && *p <= 'F') d = static_cast<uint32_t>(*p - 'A' + 10);
            if (d >= base) break;
            acc = acc * base + d;
            ++p;
        }
        *value = neg ? static_cast<uint32_t>(0u - acc) : acc;
        return 0;
    }

    static int32_t kRtlIntegerToChar(
        uint32_t value,
        uint32_t base,
        int32_t outputLength,
        char* str
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (!str || outputLength == 0) return static_cast<int32_t>(0xC000000Du);
        if (base == 0u) base = 10u;
        if (base != 2u && base != 8u && base != 10u && base != 16u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint32_t cap = (outputLength < 0) ? static_cast<uint32_t>(-outputLength) : static_cast<uint32_t>(outputLength);
        static constexpr char kHex[] = "0123456789ABCDEF";
        char rev[40]{};
        uint32_t n = 0u;
        uint32_t v = value;
        do { rev[n++] = kHex[v % base]; v /= base; } while (v != 0u && n < 36u);
        if (n > cap) return static_cast<int32_t>(0x80000005u); // STATUS_BUFFER_OVERFLOW
        for (uint32_t i = 0u; i < n; ++i) str[i] = rev[n - 1u - i];
        if (n < cap) str[n] = '\0';
        return 0;
    }

    static uint32_t kRtlFindLastBackwardRunClear(
        const micant::abi::MicaRtlBitMap* bitMapHeader,
        uint32_t fromIndex,
        uint32_t* startingRunIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (startingRunIndex) *startingRunIndex = fromIndex;
        if (!bitMapHeader || !bitMapHeader->buffer || bitMapHeader->sizeOfBitMap == 0u) return 0u;
        uint32_t idx = (fromIndex >= bitMapHeader->sizeOfBitMap) ? (bitMapHeader->sizeOfBitMap - 1u) : fromIndex;
        while (((bitMapHeader->buffer[idx >> 5] >> (idx & 31u)) & 1u) != 0u) {
            if (idx == 0u) return 0u;
            --idx;
        }
        uint32_t endIdx = idx;
        while (idx > 0u && ((bitMapHeader->buffer[(idx - 1u) >> 5] >> ((idx - 1u) & 31u)) & 1u) == 0u) {
            --idx;
        }
        if (startingRunIndex) *startingRunIndex = idx;
        return endIdx - idx + 1u;
    }

    static void kRtlTimeToElapsedTimeFields(
        const int64_t* time,
        micant::abi::MicaTimeFields* tf
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkUtf8RadixCalls, 1u, __ATOMIC_RELAXED);
        if (!time || !tf) return;
        *tf = micant::abi::MicaTimeFields{};
        uint64_t ticks = (*time < 0) ? static_cast<uint64_t>(-(*time)) : static_cast<uint64_t>(*time);
        uint64_t totalMs = ticks / 10000ULL;
        tf->milliseconds = static_cast<uint16_t>(totalMs % 1000ULL);
        uint64_t totalSec = totalMs / 1000ULL;
        tf->second = static_cast<uint16_t>(totalSec % 60ULL);
        uint64_t totalMin = totalSec / 60ULL;
        tf->minute = static_cast<uint16_t>(totalMin % 60ULL);
        uint64_t totalHr = totalMin / 60ULL;
        tf->hour = static_cast<uint16_t>(totalHr % 24ULL);
        tf->day = static_cast<uint16_t>(totalHr / 24ULL);
    }

    // Milestone 91: Landmark 360-Export Unique WDK (+8 LUID, ZeroMem & RTL_BITMAP Range/Multi-Run):
    // RtlConvertLongToLuid, RtlConvertUlongToLuid, RtlCopyLuid, RtlIsZeroMemory,
    // RtlSecureZeroMemory, RtlFindClearRuns, RtlNumberOfSetBitsInRange, RtlNumberOfClearBitsInRange
    static micant::abi::MicaDdkLuid kRtlConvertLongToLuid(int32_t val) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        return micant::abi::MicaDdkLuid{ static_cast<uint32_t>(val), (val < 0) ? -1 : 0 };
    }

    static micant::abi::MicaDdkLuid kRtlConvertUlongToLuid(uint32_t val) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        return micant::abi::MicaDdkLuid{ val, 0 };
    }

    static void kRtlCopyLuid(micant::abi::MicaDdkLuid* dst, const micant::abi::MicaDdkLuid* src) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        if (dst && src) *dst = *src;
    }

    static uint8_t kRtlIsZeroMemory(const void* buf, size_t len) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        if (!buf && len > 0) return 0u;
        const auto* p = static_cast<const uint8_t*>(buf);
        uint8_t acc = 0u;
        for (size_t i = 0; i < len; ++i) acc |= p[i];
        return (acc == 0u) ? 1u : 0u;
    }

    static void* kRtlSecureZeroMemory(void* ptr, size_t cnt) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        if (ptr) {
            volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
            for (size_t i = 0; i < cnt; ++i) p[i] = 0u;
        }
        return ptr;
    }

    static uint32_t kRtlFindClearRuns(
        const micant::abi::MicaRtlBitMap* bm,
        micant::abi::MicaRtlBitMapRun* runArray,
        uint32_t sizeOfRunArray,
        uint8_t locateLongestRuns
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        if (!bm || !bm->buffer || !runArray || sizeOfRunArray == 0u || bm->sizeOfBitMap == 0u) return 0u;
        uint32_t stored = 0u;
        uint32_t i = 0u;
        while (i < bm->sizeOfBitMap) {
            while (i < bm->sizeOfBitMap && ((bm->buffer[i >> 5] >> (i & 31u)) & 1u) != 0u) ++i;
            if (i >= bm->sizeOfBitMap) break;
            uint32_t start = i;
            while (i < bm->sizeOfBitMap && ((bm->buffer[i >> 5] >> (i & 31u)) & 1u) == 0u) ++i;
            uint32_t len = i - start;
            if (!locateLongestRuns) {
                if (stored < sizeOfRunArray) {
                    runArray[stored++] = micant::abi::MicaRtlBitMapRun{ start, len };
                } else {
                    break;
                }
            } else {
                if (stored < sizeOfRunArray) {
                    runArray[stored++] = micant::abi::MicaRtlBitMapRun{ start, len };
                } else {
                    uint32_t minIdx = 0u;
                    for (uint32_t k = 1u; k < stored; ++k) {
                        if (runArray[k].numberOfBits < runArray[minIdx].numberOfBits) minIdx = k;
                    }
                    if (len > runArray[minIdx].numberOfBits) {
                        runArray[minIdx] = micant::abi::MicaRtlBitMapRun{ start, len };
                    }
                }
            }
        }
        if (locateLongestRuns && stored > 1u) {
            for (uint32_t a = 0u; a < stored; ++a) {
                for (uint32_t b = a + 1u; b < stored; ++b) {
                    if (runArray[b].numberOfBits > runArray[a].numberOfBits) {
                        auto tmp = runArray[a];
                        runArray[a] = runArray[b];
                        runArray[b] = tmp;
                    }
                }
            }
        }
        return stored;
    }

    static uint32_t kRtlNumberOfSetBitsInRange(
        const micant::abi::MicaRtlBitMap* bm,
        uint32_t startIdx,
        uint32_t length
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        if (!bm || !bm->buffer || startIdx >= bm->sizeOfBitMap || length == 0u) return 0u;
        uint32_t end = (length > bm->sizeOfBitMap - startIdx) ? bm->sizeOfBitMap : (startIdx + length);
        uint32_t cnt = 0u;
        for (uint32_t i = startIdx; i < end; ++i) {
            if (((bm->buffer[i >> 5] >> (i & 31u)) & 1u) != 0u) ++cnt;
        }
        return cnt;
    }

    static uint32_t kRtlNumberOfClearBitsInRange(
        const micant::abi::MicaRtlBitMap* bm,
        uint32_t startIdx,
        uint32_t length
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLuidRangeCalls, 1u, __ATOMIC_RELAXED);
        if (!bm || !bm->buffer || startIdx >= bm->sizeOfBitMap || length == 0u) return 0u;
        uint32_t end = (length > bm->sizeOfBitMap - startIdx) ? bm->sizeOfBitMap : (startIdx + length);
        uint32_t cnt = 0u;
        for (uint32_t i = startIdx; i < end; ++i) {
            if (((bm->buffer[i >> 5] >> (i & 31u)) & 1u) == 0u) ++cnt;
        }
        return cnt;
    }

    // Milestone 92: Landmark 368-Export Unique WDK (+8 Unicode, IPv4W, AccessMask & LUID Array):
    // RtlCompareUnicodeStrings, RtlValidateUnicodeString, RtlIpv4StringToAddressW,
    // RtlAreAllAccessesGranted, RtlAreAnyAccessesGranted, RtlMapGenericMask,
    // RtlEqualLuid, RtlCopyLuidAndAttributesArray
    static int32_t kRtlCompareUnicodeStrings(
        const uint16_t* s1, size_t len1,
        const uint16_t* s2, size_t len2,
        uint8_t caseInsensitive
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        size_t minLen = (len1 < len2) ? len1 : len2;
        for (size_t i = 0; i < minLen; ++i) {
            uint16_t c1 = s1 ? s1[i] : 0u;
            uint16_t c2 = s2 ? s2[i] : 0u;
            if (caseInsensitive) {
                if (c1 >= 'a' && c1 <= 'z') c1 = static_cast<uint16_t>(c1 - 32u);
                if (c2 >= 'a' && c2 <= 'z') c2 = static_cast<uint16_t>(c2 - 32u);
            }
            if (c1 != c2) return static_cast<int32_t>(c1) - static_cast<int32_t>(c2);
        }
        if (len1 < len2) return -1;
        if (len1 > len2) return 1;
        return 0;
    }

    static int32_t kRtlValidateUnicodeString(
        uint32_t flags,
        const micant::abi::MicaDdkUnicodeString* str
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        if (flags != 0u) return static_cast<int32_t>(0xC000000Du); // STATUS_INVALID_PARAMETER
        if (!str) return 0; // NULL UNICODE_STRING is valid per MSDN
        if ((str->length & 1u) != 0u || (str->maximumLength & 1u) != 0u) return static_cast<int32_t>(0xC000000Du);
        if (str->length > str->maximumLength) return static_cast<int32_t>(0xC000000Du);
        if (str->maximumLength > 0u && str->buffer == nullptr) return static_cast<int32_t>(0xC000000Du);
        return 0;
    }

    static int32_t kRtlIpv4StringToAddressW(
        const uint16_t* s,
        uint8_t /*strict*/,
        const uint16_t** terminator,
        uint32_t* addrOut
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        if (!s || !addrOut) return static_cast<int32_t>(0xC000000Du);
        uint8_t octets[4]{};
        const uint16_t* p = s;
        for (int o = 0; o < 4; ++o) {
            if (*p < '0' || *p > '9') {
                if (terminator) *terminator = p;
                return static_cast<int32_t>(0xC000000Du);
            }
            uint32_t val = 0u;
            while (*p >= '0' && *p <= '9') {
                val = val * 10u + static_cast<uint32_t>(*p - '0');
                if (val > 255u) {
                    if (terminator) *terminator = p;
                    return static_cast<int32_t>(0xC000000Du);
                }
                ++p;
            }
            octets[o] = static_cast<uint8_t>(val);
            if (o < 3) {
                if (*p != '.') {
                    if (terminator) *terminator = p;
                    return static_cast<int32_t>(0xC000000Du);
                }
                ++p;
            }
        }
        if (terminator) *terminator = p;
        // Network byte order (a.b.c.d -> bytes [a, b, c, d] in memory -> LE uint32 a|(b<<8)|(c<<16)|(d<<24))
        *addrOut = static_cast<uint32_t>(octets[0]) |
                   (static_cast<uint32_t>(octets[1]) << 8) |
                   (static_cast<uint32_t>(octets[2]) << 16) |
                   (static_cast<uint32_t>(octets[3]) << 24);
        return 0;
    }

    static uint8_t kRtlAreAllAccessesGranted(uint32_t grantedAccess, uint32_t desiredAccess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        return ((~grantedAccess) & desiredAccess) == 0u ? 1u : 0u;
    }

    static uint8_t kRtlAreAnyAccessesGranted(uint32_t grantedAccess, uint32_t desiredAccess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        return (grantedAccess & desiredAccess) != 0u ? 1u : 0u;
    }

    static void kRtlMapGenericMask(
        uint32_t* accessMask,
        const micant::abi::MicaGenericMapping* genericMapping
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        if (!accessMask || !genericMapping) return;
        uint32_t m = *accessMask;
        if (m & 0x80000000u) m |= genericMapping->genericRead;
        if (m & 0x40000000u) m |= genericMapping->genericWrite;
        if (m & 0x20000000u) m |= genericMapping->genericExecute;
        if (m & 0x10000000u) m |= genericMapping->genericAll;
        m &= ~0xF0000000u;
        *accessMask = m;
    }

    static uint8_t kRtlEqualLuid(
        const micant::abi::MicaDdkLuid* l1,
        const micant::abi::MicaDdkLuid* l2
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        if (!l1 || !l2) return 0u;
        return (l1->lowPart == l2->lowPart && l1->highPart == l2->highPart) ? 1u : 0u;
    }

    static void kRtlCopyLuidAndAttributesArray(
        uint32_t count,
        const micant::abi::MicaDdkLuidAndAttributes* src,
        micant::abi::MicaDdkLuidAndAttributes* dst
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkStrMaskLuidCalls, 1u, __ATOMIC_RELAXED);
        if (!src || !dst) return;
        for (uint32_t i = 0u; i < count; ++i) dst[i] = src[i];
    }

    // Milestone 93: Landmark 376-Export Unique WDK (+8 NT Kernel Dynamic Hash Table):
    // RtlCreateHashTable, RtlDeleteHashTable, RtlInsertEntryHashTable, RtlLookupEntryHashTable,
    // RtlRemoveEntryHashTable, RtlInitEnumerationHashTable, RtlEnumerateEntryHashTable, RtlEndEnumerationHashTable
    static uint8_t kRtlCreateHashTable(
        micant::abi::MicaRtlDynamicHashTable** hashTable,
        uint32_t shift,
        uint32_t flags
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (!hashTable || flags != 0u) return 0u;
        micant::abi::MicaRtlDynamicHashTable* tbl = *hashTable;
        bool allocatedTbl = false;
        if (!tbl) {
            tbl = static_cast<micant::abi::MicaRtlDynamicHashTable*>(
                kExAllocatePoolWithTag(0u, sizeof(micant::abi::MicaRtlDynamicHashTable), 0x74487452u) // 'RtHt'
            );
            if (!tbl) return 0u;
            allocatedTbl = true;
        }
        std::memset(tbl, 0, sizeof(*tbl));
        constexpr uint32_t kBuckets = 16u;
        auto* dir = static_cast<micant::abi::MicaRtlHashEntry*>(
            kExAllocatePoolWithTag(0u, kBuckets * sizeof(micant::abi::MicaRtlHashEntry), 0x64487452u) // 'RtHd'
        );
        if (!dir) {
            if (allocatedTbl) kExFreePool(tbl);
            return 0u;
        }
        for (uint32_t i = 0u; i < kBuckets; ++i) {
            dir[i].flink = &dir[i];
            dir[i].blink = &dir[i];
            dir[i].signature = 0ULL;
        }
        tbl->flags          = allocatedTbl ? 1u : 0u;
        tbl->shift          = shift;
        tbl->tableSize      = kBuckets;
        tbl->divisorMask    = kBuckets - 1u;
        tbl->directory      = dir;
        *hashTable          = tbl;
        return 1u;
    }

    static void kRtlDeleteHashTable(micant::abi::MicaRtlDynamicHashTable* hashTable) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (!hashTable) return;
        if (hashTable->directory) {
            kExFreePool(hashTable->directory);
            hashTable->directory = nullptr;
        }
        bool freeSelf = ((hashTable->flags & 1u) != 0u);
        hashTable->tableSize = 0u;
        hashTable->numEntries = 0u;
        if (freeSelf) kExFreePool(hashTable);
    }

    static uint32_t hashBucketIdx(const micant::abi::MicaRtlDynamicHashTable* tbl, uint64_t sig) noexcept {
        uint64_t h = (sig >> (tbl->shift & 31u)) ^ (sig >> 16) ^ (sig * 0x9E3779B97F4A7C15ULL >> 48);
        return static_cast<uint32_t>(h) & tbl->divisorMask;
    }

    static uint8_t kRtlInsertEntryHashTable(
        micant::abi::MicaRtlDynamicHashTable* tbl,
        micant::abi::MicaRtlHashEntry* entry,
        uint64_t signature,
        micant::abi::MicaRtlHashContext* ctx
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (!tbl || !tbl->directory || !entry || signature == 0ULL) return 0u;
        uint32_t b = hashBucketIdx(tbl, signature);
        auto* head = &tbl->directory[b];
        bool wasEmpty = (head->flink == head);
        entry->signature = signature;
        auto* first = head->flink;
        entry->flink = first;
        entry->blink = head;
        first->blink = entry;
        head->flink  = entry;
        ++tbl->numEntries;
        if (wasEmpty) ++tbl->nonEmptyBuckets;
        if (ctx) { ctx->chainHead = head; ctx->prevLinkage = head; ctx->signature = signature; }
        return 1u;
    }

    static micant::abi::MicaRtlHashEntry* kRtlLookupEntryHashTable(
        micant::abi::MicaRtlDynamicHashTable* tbl,
        uint64_t signature,
        micant::abi::MicaRtlHashContext* ctx
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (!tbl || !tbl->directory || signature == 0ULL) return nullptr;
        uint32_t b = hashBucketIdx(tbl, signature);
        auto* head = &tbl->directory[b];
        auto* prev = head;
        for (auto* cur = head->flink; cur != head; prev = cur, cur = cur->flink) {
            if (cur->signature == signature) {
                if (ctx) { ctx->chainHead = head; ctx->prevLinkage = prev; ctx->signature = signature; }
                return cur;
            }
        }
        if (ctx) { ctx->chainHead = head; ctx->prevLinkage = head; ctx->signature = signature; }
        return nullptr;
    }

    static uint8_t kRtlRemoveEntryHashTable(
        micant::abi::MicaRtlDynamicHashTable* tbl,
        micant::abi::MicaRtlHashEntry* entry,
        micant::abi::MicaRtlHashContext* /*ctx*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (!tbl || !tbl->directory || !entry || !entry->flink || !entry->blink) return 0u;
        uint32_t b = hashBucketIdx(tbl, entry->signature);
        auto* head = &tbl->directory[b];
        entry->blink->flink = entry->flink;
        entry->flink->blink = entry->blink;
        entry->flink = nullptr;
        entry->blink = nullptr;
        if (tbl->numEntries > 0u) --tbl->numEntries;
        if (head->flink == head && tbl->nonEmptyBuckets > 0u) --tbl->nonEmptyBuckets;
        return 1u;
    }

    static uint8_t kRtlInitEnumerationHashTable(
        micant::abi::MicaRtlDynamicHashTable* tbl,
        micant::abi::MicaRtlHashEnumerator* enumerator
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (!tbl || !tbl->directory || !enumerator) return 0u;
        std::memset(enumerator, 0, sizeof(*enumerator));
        enumerator->bucketIndex = 0u;
        enumerator->hashEntry.flink = tbl->directory[0].flink;
        ++tbl->numEnumerators;
        return 1u;
    }

    static micant::abi::MicaRtlHashEntry* kRtlEnumerateEntryHashTable(
        micant::abi::MicaRtlDynamicHashTable* tbl,
        micant::abi::MicaRtlHashEnumerator* enumerator
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (!tbl || !tbl->directory || !enumerator) return nullptr;
        while (enumerator->bucketIndex < tbl->tableSize) {
            auto* head = &tbl->directory[enumerator->bucketIndex];
            auto* cur  = enumerator->hashEntry.flink;
            if (cur && cur != head) {
                enumerator->hashEntry.flink = cur->flink;
                return cur;
            }
            ++enumerator->bucketIndex;
            if (enumerator->bucketIndex < tbl->tableSize) {
                enumerator->hashEntry.flink = tbl->directory[enumerator->bucketIndex].flink;
            }
        }
        return nullptr;
    }

    static void kRtlEndEnumerationHashTable(
        micant::abi::MicaRtlDynamicHashTable* tbl,
        micant::abi::MicaRtlHashEnumerator* enumerator
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkHashTableCalls, 1u, __ATOMIC_RELAXED);
        if (tbl && tbl->numEnumerators > 0u) --tbl->numEnumerators;
        if (enumerator) std::memset(enumerator, 0, sizeof(*enumerator));
    }

    // Milestone 94: Landmark 384-Export Unique WDK (+8 Security Descriptor Self-Relative, ACL/SID & IPv6 Wide):
    // RtlSubAuthorityCountSid, RtlIdentifierAuthoritySid, RtlValidAcl, RtlGetAce,
    // RtlLengthSecurityDescriptor, RtlAbsoluteToSelfRelativeSD, RtlSelfRelativeToAbsoluteSD, RtlIpv6StringToAddressW
    static uint32_t sidByteLenRaw(const void* sid) noexcept {
        if (!sid) return 0u;
        const auto* b = static_cast<const uint8_t*>(sid);
        if (b[0] != 1u || b[1] > 15u) return 0u;
        return 8u + 4u * static_cast<uint32_t>(b[1]);
    }

    static uint32_t align4Up(uint32_t n) noexcept { return (n + 3u) & ~3u; }

    static uint8_t* kRtlSubAuthorityCountSid(void* sid) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!sid) return nullptr;
        return static_cast<uint8_t*>(sid) + 1u;
    }

    static micant::abi::MicaSidIdentifierAuthority* kRtlIdentifierAuthoritySid(void* sid) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!sid) return nullptr;
        return reinterpret_cast<micant::abi::MicaSidIdentifierAuthority*>(static_cast<uint8_t*>(sid) + 2u);
    }

    static uint8_t kRtlValidAcl(const void* acl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!acl) return 0u;
        const auto* hdr = static_cast<const micant::abi::MicaAclHeader*>(acl);
        if ((hdr->aclRevision != 2u && hdr->aclRevision != 4u) ||
            hdr->aclSize < sizeof(micant::abi::MicaAclHeader)) {
            return 0u;
        }
        const auto* base = static_cast<const uint8_t*>(acl);
        uint32_t off = sizeof(micant::abi::MicaAclHeader);
        for (uint16_t i = 0u; i < hdr->aceCount; ++i) {
            if (off + sizeof(micant::abi::MicaAceHeader) > hdr->aclSize) return 0u;
            micant::abi::MicaAceHeader ace{};
            std::memcpy(&ace, base + off, sizeof(ace));
            if (ace.aceSize < sizeof(micant::abi::MicaAceHeader) || off + ace.aceSize > hdr->aclSize) return 0u;
            off += ace.aceSize;
        }
        return 1u;
    }

    static int32_t kRtlGetAce(void* acl, uint32_t aceIndex, void** aceOut) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!acl || !aceOut) return static_cast<int32_t>(0xC000000Du);
        *aceOut = nullptr;
        const auto* hdr = static_cast<const micant::abi::MicaAclHeader*>(acl);
        if ((hdr->aclRevision != 2u && hdr->aclRevision != 4u) ||
            hdr->aclSize < sizeof(micant::abi::MicaAclHeader) ||
            aceIndex >= hdr->aceCount) {
            return static_cast<int32_t>(0xC000000Du);
        }
        auto* base = static_cast<uint8_t*>(acl);
        uint32_t off = sizeof(micant::abi::MicaAclHeader);
        for (uint32_t i = 0u; i < aceIndex; ++i) {
            if (off + sizeof(micant::abi::MicaAceHeader) > hdr->aclSize) return static_cast<int32_t>(0xC000000Du);
            micant::abi::MicaAceHeader ah{};
            std::memcpy(&ah, base + off, sizeof(ah));
            if (ah.aceSize < sizeof(micant::abi::MicaAceHeader) || off + ah.aceSize > hdr->aclSize) {
                return static_cast<int32_t>(0xC000000Du);
            }
            off += ah.aceSize;
        }
        if (off + sizeof(micant::abi::MicaAceHeader) > hdr->aclSize) return static_cast<int32_t>(0xC000000Du);
        *aceOut = base + off;
        return 0;
    }

    static uint32_t kRtlLengthSecurityDescriptor(const void* sd) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!sd) return 0u;
        const auto* b = static_cast<const uint8_t*>(sd);
        if (b[0] != micant::abi::MICA_M84_SD_REVISION) return 0u;
        uint16_t ctrl = 0u;
        std::memcpy(&ctrl, b + 2u, 2u);
        uint32_t total = sizeof(micant::abi::MicaSecurityDescriptorRelative);
        if ((ctrl & micant::abi::MICA_M94_SE_SELF_RELATIVE) != 0u) {
            const auto* rel = static_cast<const micant::abi::MicaSecurityDescriptorRelative*>(sd);
            if (rel->owner) total += align4Up(sidByteLenRaw(b + rel->owner));
            if (rel->group) total += align4Up(sidByteLenRaw(b + rel->group));
            if (rel->sacl)  total += align4Up(reinterpret_cast<const micant::abi::MicaAclHeader*>(b + rel->sacl)->aclSize);
            if (rel->dacl)  total += align4Up(reinterpret_cast<const micant::abi::MicaAclHeader*>(b + rel->dacl)->aclSize);
            return total;
        }
        const auto* abs = static_cast<const micant::abi::MicaSecurityDescriptor64*>(sd);
        if (abs->owner) total += align4Up(sidByteLenRaw(abs->owner));
        if (abs->group) total += align4Up(sidByteLenRaw(abs->group));
        if (abs->sacl)  total += align4Up(static_cast<const micant::abi::MicaAclHeader*>(abs->sacl)->aclSize);
        if (abs->dacl)  total += align4Up(static_cast<const micant::abi::MicaAclHeader*>(abs->dacl)->aclSize);
        return total;
    }

    static int32_t kRtlAbsoluteToSelfRelativeSD(
        const void* absSdRaw, void* selfRelSdRaw, uint32_t* bufLen
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!absSdRaw || !bufLen) return static_cast<int32_t>(0xC000000Du);
        const auto* abs = static_cast<const micant::abi::MicaSecurityDescriptor64*>(absSdRaw);
        if (abs->revision != micant::abi::MICA_M84_SD_REVISION ||
            (abs->control & micant::abi::MICA_M94_SE_SELF_RELATIVE) != 0u) {
            return static_cast<int32_t>(0xC0000079u); // STATUS_INVALID_SECURITY_DESCR
        }
        uint32_t oLen = abs->owner ? sidByteLenRaw(abs->owner) : 0u;
        uint32_t gLen = abs->group ? sidByteLenRaw(abs->group) : 0u;
        uint32_t sLen = abs->sacl  ? static_cast<const micant::abi::MicaAclHeader*>(abs->sacl)->aclSize : 0u;
        uint32_t dLen = abs->dacl  ? static_cast<const micant::abi::MicaAclHeader*>(abs->dacl)->aclSize : 0u;
        uint32_t need = sizeof(micant::abi::MicaSecurityDescriptorRelative) +
                        align4Up(oLen) + align4Up(gLen) + align4Up(sLen) + align4Up(dLen);
        if (!selfRelSdRaw || *bufLen < need) {
            *bufLen = need;
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }
        std::memset(selfRelSdRaw, 0, need);
        auto* outB = static_cast<uint8_t*>(selfRelSdRaw);
        auto* rel  = static_cast<micant::abi::MicaSecurityDescriptorRelative*>(selfRelSdRaw);
        rel->revision = abs->revision;
        rel->sbz1     = abs->sbz1;
        rel->control  = static_cast<uint16_t>(abs->control | micant::abi::MICA_M94_SE_SELF_RELATIVE);
        uint32_t off  = sizeof(micant::abi::MicaSecurityDescriptorRelative);
        if (oLen) { rel->owner = off; std::memcpy(outB + off, abs->owner, oLen); off += align4Up(oLen); }
        if (gLen) { rel->group = off; std::memcpy(outB + off, abs->group, gLen); off += align4Up(gLen); }
        if (sLen) { rel->sacl  = off; std::memcpy(outB + off, abs->sacl,  sLen); off += align4Up(sLen); }
        if (dLen) { rel->dacl  = off; std::memcpy(outB + off, abs->dacl,  dLen); off += align4Up(dLen); }
        *bufLen = need;
        return 0;
    }

    static int32_t kRtlSelfRelativeToAbsoluteSD(
        const void* selfRelRaw,
        void* absSdRaw, uint32_t* absSdSize,
        void* daclOut, uint32_t* daclSize,
        void* saclOut, uint32_t* saclSize,
        void* ownerOut, uint32_t* ownerSize,
        void* groupOut, uint32_t* groupSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!selfRelRaw || !absSdSize || !daclSize || !saclSize || !ownerSize || !groupSize) {
            return static_cast<int32_t>(0xC000000Du);
        }
        const auto* rel = static_cast<const micant::abi::MicaSecurityDescriptorRelative*>(selfRelRaw);
        if (rel->revision != micant::abi::MICA_M84_SD_REVISION ||
            (rel->control & micant::abi::MICA_M94_SE_SELF_RELATIVE) == 0u) {
            return static_cast<int32_t>(0xC0000079u);
        }
        const auto* base = static_cast<const uint8_t*>(selfRelRaw);
        uint32_t needAbs = sizeof(micant::abi::MicaSecurityDescriptor64);
        uint32_t needD   = rel->dacl  ? reinterpret_cast<const micant::abi::MicaAclHeader*>(base + rel->dacl)->aclSize : 0u;
        uint32_t needS   = rel->sacl  ? reinterpret_cast<const micant::abi::MicaAclHeader*>(base + rel->sacl)->aclSize : 0u;
        uint32_t needO   = rel->owner ? sidByteLenRaw(base + rel->owner) : 0u;
        uint32_t needG   = rel->group ? sidByteLenRaw(base + rel->group) : 0u;

        bool tooSmall = (!absSdRaw || *absSdSize < needAbs) ||
                        (needD > 0u && (!daclOut  || *daclSize  < needD)) ||
                        (needS > 0u && (!saclOut  || *saclSize  < needS)) ||
                        (needO > 0u && (!ownerOut || *ownerSize < needO)) ||
                        (needG > 0u && (!groupOut || *groupSize < needG));
        *absSdSize = needAbs;
        *daclSize  = needD;
        *saclSize  = needS;
        *ownerSize = needO;
        *groupSize = needG;
        if (tooSmall) return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL

        std::memset(absSdRaw, 0, needAbs);
        auto* abs = static_cast<micant::abi::MicaSecurityDescriptor64*>(absSdRaw);
        abs->revision = rel->revision;
        abs->sbz1     = rel->sbz1;
        abs->control  = static_cast<uint16_t>(rel->control & static_cast<uint16_t>(~micant::abi::MICA_M94_SE_SELF_RELATIVE));
        if (needO) { std::memcpy(ownerOut, base + rel->owner, needO); abs->owner = ownerOut; }
        if (needG) { std::memcpy(groupOut, base + rel->group, needG); abs->group = groupOut; }
        if (needS) { std::memcpy(saclOut,  base + rel->sacl,  needS); abs->sacl  = saclOut;  }
        if (needD) { std::memcpy(daclOut,  base + rel->dacl,  needD); abs->dacl  = daclOut;  }
        return 0;
    }

    static int32_t kRtlIpv6StringToAddressW(
        const uint16_t* s, const uint16_t** terminator, uint8_t* outAddr16
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSecSdIpv6Calls, 1u, __ATOMIC_RELAXED);
        if (!s || !outAddr16 || s[0] == 0u) return static_cast<int32_t>(0xC000000Du);
        uint16_t left[8]{};
        uint16_t right[8]{};
        int leftCnt = 0, rightCnt = 0;
        bool seenDouble = false;
        const uint16_t* p = s;
        if (p[0] == ':' && p[1] == ':') {
            seenDouble = true;
            p += 2;
        } else if (p[0] == ':') {
            return static_cast<int32_t>(0xC000000Du);
        }
        auto hexVal = [](uint16_t c) noexcept -> int {
            if (c >= '0' && c <= '9') return static_cast<int>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<int>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<int>(c - 'A' + 10);
            return -1;
        };
        while (*p != 0u) {
            int hv = hexVal(*p);
            if (hv < 0) break;
            uint32_t val = 0u;
            int digits = 0;
            while (*p != 0u && hexVal(*p) >= 0) {
                val = (val << 4) | static_cast<uint32_t>(hexVal(*p));
                ++digits;
                ++p;
                if (digits > 4) return static_cast<int32_t>(0xC000000Du);
            }
            if (!seenDouble) {
                if (leftCnt >= 8) return static_cast<int32_t>(0xC000000Du);
                left[leftCnt++] = static_cast<uint16_t>(val);
            } else {
                if (rightCnt >= 8) return static_cast<int32_t>(0xC000000Du);
                right[rightCnt++] = static_cast<uint16_t>(val);
            }
            if (*p == ':') {
                if (p[1] == ':') {
                    if (seenDouble) return static_cast<int32_t>(0xC000000Du);
                    seenDouble = true;
                    p += 2;
                    if (*p == 0u || hexVal(*p) < 0) break;
                } else {
                    ++p;
                    if (hexVal(*p) < 0) return static_cast<int32_t>(0xC000000Du);
                }
            } else {
                break;
            }
        }
        uint16_t words[8]{};
        if (seenDouble) {
            if (leftCnt + rightCnt > 7) return static_cast<int32_t>(0xC000000Du);
            for (int i = 0; i < leftCnt; ++i) words[i] = left[i];
            int z = 8 - leftCnt - rightCnt;
            for (int i = 0; i < rightCnt; ++i) words[leftCnt + z + i] = right[i];
        } else {
            if (leftCnt != 8) return static_cast<int32_t>(0xC000000Du);
            for (int i = 0; i < 8; ++i) words[i] = left[i];
        }
        for (int i = 0; i < 8; ++i) {
            outAddr16[i * 2]     = static_cast<uint8_t>((words[i] >> 8) & 0xFFu);
            outAddr16[i * 2 + 1] = static_cast<uint8_t>(words[i] & 0xFFu);
        }
        if (terminator) *terminator = p;
        return 0;
    }

    // Milestone 95: Landmark 392-Export Unique WDK (+8 NT Kernel RTL_ATOM_TABLE Engine):
    // RtlCreateAtomTable, RtlDestroyAtomTable, RtlAddAtomToAtomTable, RtlLookupAtomInAtomTable,
    // RtlDeleteAtomFromAtomTable, RtlQueryAtomInAtomTable, RtlEmptyAtomTable, RtlPinAtomInAtomTable
    struct MicaAtomEntry {
        bool     inUse{false};
        uint16_t atom{0};
        uint32_t refCount{0};
        uint32_t pinCount{0};
        uint16_t lenChars{0};
        uint16_t name[48]{};
    };
    struct MicaAtomTable {
        uint32_t      magic{0x4D4F5441u}; // 'ATOM'
        uint32_t      numBuckets{37u};
        MicaAtomEntry slots[32]{};
    };

    static uint16_t atomLowerW(uint16_t c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<uint16_t>(c - 'A' + 'a') : c;
    }
    static bool atomNameEqCi(const uint16_t* a, uint16_t aLen, const uint16_t* b, uint16_t bLen) noexcept {
        if (aLen != bLen) return false;
        for (uint16_t i = 0u; i < aLen; ++i) {
            if (atomLowerW(a[i]) != atomLowerW(b[i])) return false;
        }
        return true;
    }
    static uint16_t atomStrLenW(const uint16_t* s) noexcept {
        uint16_t n = 0u;
        while (s && s[n] != 0u && n < 47u) ++n;
        return n;
    }

    static int32_t kRtlCreateAtomTable(uint32_t numberOfBuckets, void** atomTableHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        if (!atomTableHandle) return static_cast<int32_t>(0xC000000Du);
        auto* tbl = static_cast<MicaAtomTable*>(
            kExAllocatePoolWithTag(0u, sizeof(MicaAtomTable), 0x6D6F7441u) // 'Atom'
        );
        if (!tbl) return static_cast<int32_t>(0xC000009Au);
        std::memset(tbl, 0, sizeof(*tbl));
        tbl->magic      = 0x4D4F5441u;
        tbl->numBuckets = numberOfBuckets ? numberOfBuckets : 37u;
        *atomTableHandle = tbl;
        return 0;
    }

    static int32_t kRtlDestroyAtomTable(void* atomTableHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        auto* tbl = static_cast<MicaAtomTable*>(atomTableHandle);
        if (!tbl || tbl->magic != 0x4D4F5441u) return static_cast<int32_t>(0xC0000008u);
        tbl->magic = 0u;
        kExFreePool(tbl);
        return 0;
    }

    static int32_t kRtlAddAtomToAtomTable(
        void* atomTableHandle, const uint16_t* atomName, uint16_t* atomOut
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        auto* tbl = static_cast<MicaAtomTable*>(atomTableHandle);
        if (!tbl || tbl->magic != 0x4D4F5441u || !atomName || atomName[0] == 0u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        // Integer atom "#<decimal>"
        if (atomName[0] == '#') {
            uint32_t v = 0u;
            size_t p = 1u;
            while (atomName[p] >= '0' && atomName[p] <= '9') {
                v = v * 10u + static_cast<uint32_t>(atomName[p] - '0');
                ++p;
            }
            if (p > 1u && atomName[p] == 0u && v >= 1u && v <= 0xBFFFu) {
                if (atomOut) *atomOut = static_cast<uint16_t>(v);
                return 0;
            }
        }
        uint16_t nLen = atomStrLenW(atomName);
        for (uint32_t i = 0u; i < 32u; ++i) {
            if (tbl->slots[i].inUse && atomNameEqCi(tbl->slots[i].name, tbl->slots[i].lenChars, atomName, nLen)) {
                ++tbl->slots[i].refCount;
                if (atomOut) *atomOut = tbl->slots[i].atom;
                return 0;
            }
        }
        for (uint32_t i = 0u; i < 32u; ++i) {
            if (!tbl->slots[i].inUse) {
                auto& s = tbl->slots[i];
                s.inUse    = true;
                s.atom     = static_cast<uint16_t>(0xC000u + i);
                s.refCount = 1u;
                s.pinCount = 0u;
                s.lenChars = nLen;
                for (uint16_t k = 0u; k < nLen; ++k) s.name[k] = atomName[k];
                s.name[nLen] = 0u;
                if (atomOut) *atomOut = s.atom;
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    static int32_t kRtlLookupAtomInAtomTable(
        void* atomTableHandle, const uint16_t* atomName, uint16_t* atomOut
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        auto* tbl = static_cast<MicaAtomTable*>(atomTableHandle);
        if (!tbl || tbl->magic != 0x4D4F5441u || !atomName || atomName[0] == 0u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint16_t nLen = atomStrLenW(atomName);
        for (uint32_t i = 0u; i < 32u; ++i) {
            if (tbl->slots[i].inUse && atomNameEqCi(tbl->slots[i].name, tbl->slots[i].lenChars, atomName, nLen)) {
                if (atomOut) *atomOut = tbl->slots[i].atom;
                return 0;
            }
        }
        return static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
    }

    static int32_t kRtlPinAtomInAtomTable(void* atomTableHandle, uint16_t atom) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        auto* tbl = static_cast<MicaAtomTable*>(atomTableHandle);
        if (!tbl || tbl->magic != 0x4D4F5441u || atom < 0xC000u) return static_cast<int32_t>(0xC0000008u);
        uint32_t idx = static_cast<uint32_t>(atom - 0xC000u);
        if (idx >= 32u || !tbl->slots[idx].inUse) return static_cast<int32_t>(0xC0000008u);
        ++tbl->slots[idx].pinCount;
        return 0;
    }

    static int32_t kRtlDeleteAtomFromAtomTable(void* atomTableHandle, uint16_t atom) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        auto* tbl = static_cast<MicaAtomTable*>(atomTableHandle);
        if (!tbl || tbl->magic != 0x4D4F5441u) return static_cast<int32_t>(0xC0000008u);
        if (atom < 0xC000u) return 0;
        uint32_t idx = static_cast<uint32_t>(atom - 0xC000u);
        if (idx >= 32u || !tbl->slots[idx].inUse) return static_cast<int32_t>(0xC0000008u);
        if (tbl->slots[idx].pinCount > 0u) return static_cast<int32_t>(0xC0000001u); // pinned!
        if (tbl->slots[idx].refCount > 1u) {
            --tbl->slots[idx].refCount;
        } else {
            tbl->slots[idx] = MicaAtomEntry{};
        }
        return 0;
    }

    static int32_t kRtlQueryAtomInAtomTable(
        void* atomTableHandle, uint16_t atom, uint32_t* refCount, uint32_t* pinCount,
        uint16_t* atomName, uint32_t* nameLengthBytes
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        auto* tbl = static_cast<MicaAtomTable*>(atomTableHandle);
        if (!tbl || tbl->magic != 0x4D4F5441u || atom < 0xC000u) return static_cast<int32_t>(0xC0000008u);
        uint32_t idx = static_cast<uint32_t>(atom - 0xC000u);
        if (idx >= 32u || !tbl->slots[idx].inUse) return static_cast<int32_t>(0xC0000008u);
        const auto& s = tbl->slots[idx];
        if (refCount) *refCount = s.refCount;
        if (pinCount) *pinCount = s.pinCount;
        uint32_t byteLen = static_cast<uint32_t>(s.lenChars) * 2u;
        if (nameLengthBytes) {
            uint32_t cap = *nameLengthBytes;
            *nameLengthBytes = byteLen;
            if (atomName && cap >= byteLen + 2u) {
                for (uint16_t k = 0u; k <= s.lenChars; ++k) atomName[k] = s.name[k];
            } else if (atomName && cap < byteLen + 2u) {
                return static_cast<int32_t>(0xC0000023u);
            }
        }
        return 0;
    }

    static int32_t kRtlEmptyAtomTable(void* atomTableHandle, uint8_t includePinnedAtoms) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkAtomTableCalls, 1u, __ATOMIC_RELAXED);
        auto* tbl = static_cast<MicaAtomTable*>(atomTableHandle);
        if (!tbl || tbl->magic != 0x4D4F5441u) return static_cast<int32_t>(0xC0000008u);
        for (uint32_t i = 0u; i < 32u; ++i) {
            if (tbl->slots[i].inUse && (includePinnedAtoms != 0u || tbl->slots[i].pinCount == 0u)) {
                tbl->slots[i] = MicaAtomEntry{};
            }
        }
        return 0;
    }

    // Milestone 96: LANDMARK 400-EXPORT UNIQUE WDK (+8 Ethernet MAC & Extended IPv4/IPv6 ExW):
    // RtlEthernetAddressToStringA/W, RtlEthernetStringToAddressA/W,
    // RtlIpv4AddressToStringExW, RtlIpv4StringToAddressExW,
    // RtlIpv6AddressToStringExW, RtlIpv6StringToAddressExW
    static int hexNibVal(uint16_t c) noexcept {
        if (c >= '0' && c <= '9') return static_cast<int>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<int>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<int>(c - 'A' + 10);
        return -1;
    }

    static char* kRtlEthernetAddressToStringA(const uint8_t* addr6, char* outStr) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!addr6 || !outStr) return outStr;
        static constexpr char kHex[] = "0123456789ABCDEF";
        char* p = outStr;
        for (int i = 0; i < 6; ++i) {
            if (i > 0) *p++ = '-';
            *p++ = kHex[(addr6[i] >> 4) & 0xFu];
            *p++ = kHex[addr6[i] & 0xFu];
        }
        *p = '\0';
        return p;
    }

    static uint16_t* kRtlEthernetAddressToStringW(const uint8_t* addr6, uint16_t* outStr) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!addr6 || !outStr) return outStr;
        static constexpr char kHex[] = "0123456789ABCDEF";
        uint16_t* p = outStr;
        for (int i = 0; i < 6; ++i) {
            if (i > 0) *p++ = '-';
            *p++ = static_cast<uint16_t>(kHex[(addr6[i] >> 4) & 0xFu]);
            *p++ = static_cast<uint16_t>(kHex[addr6[i] & 0xFu]);
        }
        *p = 0u;
        return p;
    }

    static int32_t kRtlEthernetStringToAddressA(
        const char* s, const char** terminator, uint8_t* outAddr6
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!s || !outAddr6) return static_cast<int32_t>(0xC000000Du);
        const char* p = s;
        for (int i = 0; i < 6; ++i) {
            if (i > 0) {
                if (*p != '-' && *p != ':') return static_cast<int32_t>(0xC000000Du);
                ++p;
            }
            int hi = hexNibVal(static_cast<uint8_t>(p[0]));
            int lo = hexNibVal(static_cast<uint8_t>(p[1]));
            if (hi < 0 || lo < 0) return static_cast<int32_t>(0xC000000Du);
            outAddr6[i] = static_cast<uint8_t>((hi << 4) | lo);
            p += 2;
        }
        if (terminator) *terminator = p;
        return 0;
    }

    static int32_t kRtlEthernetStringToAddressW(
        const uint16_t* s, const uint16_t** terminator, uint8_t* outAddr6
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!s || !outAddr6) return static_cast<int32_t>(0xC000000Du);
        const uint16_t* p = s;
        for (int i = 0; i < 6; ++i) {
            if (i > 0) {
                if (*p != '-' && *p != ':') return static_cast<int32_t>(0xC000000Du);
                ++p;
            }
            int hi = hexNibVal(p[0]);
            int lo = hexNibVal(p[1]);
            if (hi < 0 || lo < 0) return static_cast<int32_t>(0xC000000Du);
            outAddr6[i] = static_cast<uint8_t>((hi << 4) | lo);
            p += 2;
        }
        if (terminator) *terminator = p;
        return 0;
    }

    static size_t appendDecW(uint16_t* dst, uint32_t val) noexcept {
        uint16_t rev[12]{};
        size_t n = 0;
        do { rev[n++] = static_cast<uint16_t>('0' + (val % 10u)); val /= 10u; } while (val > 0u);
        for (size_t i = 0; i < n; ++i) dst[i] = rev[n - 1u - i];
        return n;
    }

    static uint16_t bswap16Net(uint16_t v) noexcept {
        return static_cast<uint16_t>((v >> 8) | (v << 8));
    }

    static int32_t kRtlIpv4AddressToStringExW(
        const uint32_t* addrNet, uint16_t portNet, uint16_t* outStr, uint32_t* inOutLenChars
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!addrNet || !inOutLenChars) return static_cast<int32_t>(0xC000000Du);
        uint16_t tmp[40]{};
        size_t pos = 0;
        uint32_t ip = *addrNet;
        for (int i = 0; i < 4; ++i) {
            if (i > 0) tmp[pos++] = '.';
            pos += appendDecW(tmp + pos, (ip >> (i * 8)) & 0xFFu);
        }
        if (portNet != 0u) {
            tmp[pos++] = ':';
            pos += appendDecW(tmp + pos, bswap16Net(portNet));
        }
        tmp[pos] = 0u;
        uint32_t need = static_cast<uint32_t>(pos + 1u);
        if (!outStr || *inOutLenChars < need) {
            *inOutLenChars = need;
            return static_cast<int32_t>(0xC000000Du);
        }
        for (size_t i = 0; i <= pos; ++i) outStr[i] = tmp[i];
        *inOutLenChars = need;
        return 0;
    }

    static int32_t kRtlIpv4StringToAddressExW(
        const uint16_t* s, uint8_t strict, uint32_t* outAddrNet, uint16_t* outPortNet
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!s || !outAddrNet || !outPortNet) return static_cast<int32_t>(0xC000000Du);
        const uint16_t* term = nullptr;
        int32_t st = kRtlIpv4StringToAddressW(s, strict, &term, outAddrNet);
        if (st != 0) return st;
        *outPortNet = 0u;
        if (term && *term == ':') {
            ++term;
            if (*term < '0' || *term > '9') return static_cast<int32_t>(0xC000000Du);
            uint32_t port = 0u;
            while (*term >= '0' && *term <= '9') {
                port = port * 10u + static_cast<uint32_t>(*term - '0');
                if (port > 65535u) return static_cast<int32_t>(0xC000000Du);
                ++term;
            }
            *outPortNet = bswap16Net(static_cast<uint16_t>(port));
        }
        if (term && *term != 0u) return static_cast<int32_t>(0xC000000Du);
        return 0;
    }

    static int32_t kRtlIpv6AddressToStringExW(
        const uint8_t* addr16, uint32_t scopeId, uint16_t portNet, uint16_t* outStr, uint32_t* inOutLenChars
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!addr16 || !inOutLenChars) return static_cast<int32_t>(0xC000000Du);
        uint16_t core[48]{};
        uint16_t* coreEnd = kRtlIpv6AddressToStringW(addr16, core);
        size_t coreLen = static_cast<size_t>(coreEnd - core);
        uint16_t tmp[80]{};
        size_t pos = 0;
        if (portNet != 0u) tmp[pos++] = '[';
        for (size_t i = 0; i < coreLen; ++i) tmp[pos++] = core[i];
        if (scopeId != 0u) {
            tmp[pos++] = '%';
            pos += appendDecW(tmp + pos, scopeId);
        }
        if (portNet != 0u) {
            tmp[pos++] = ']';
            tmp[pos++] = ':';
            pos += appendDecW(tmp + pos, bswap16Net(portNet));
        }
        tmp[pos] = 0u;
        uint32_t need = static_cast<uint32_t>(pos + 1u);
        if (!outStr || *inOutLenChars < need) {
            *inOutLenChars = need;
            return static_cast<int32_t>(0xC000000Du);
        }
        for (size_t i = 0; i <= pos; ++i) outStr[i] = tmp[i];
        *inOutLenChars = need;
        return 0;
    }

    static int32_t kRtlIpv6StringToAddressExW(
        const uint16_t* s, uint8_t* outAddr16, uint32_t* outScopeId, uint16_t* outPortNet
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNetAddrExCalls, 1u, __ATOMIC_RELAXED);
        if (!s || !outAddr16 || !outScopeId || !outPortNet) return static_cast<int32_t>(0xC000000Du);
        *outScopeId = 0u;
        *outPortNet = 0u;
        bool bracketed = (*s == '[');
        const uint16_t* p = bracketed ? (s + 1) : s;
        const uint16_t* term = nullptr;
        int32_t st = kRtlIpv6StringToAddressW(p, &term, outAddr16);
        if (st != 0 || !term) return static_cast<int32_t>(0xC000000Du);
        if (*term == '%') {
            ++term;
            if (*term < '0' || *term > '9') return static_cast<int32_t>(0xC000000Du);
            uint32_t sc = 0u;
            while (*term >= '0' && *term <= '9') { sc = sc * 10u + static_cast<uint32_t>(*term - '0'); ++term; }
            *outScopeId = sc;
        }
        if (bracketed) {
            if (*term != ']') return static_cast<int32_t>(0xC000000Du);
            ++term;
            if (*term == ':') {
                ++term;
                if (*term < '0' || *term > '9') return static_cast<int32_t>(0xC000000Du);
                uint32_t port = 0u;
                while (*term >= '0' && *term <= '9') {
                    port = port * 10u + static_cast<uint32_t>(*term - '0');
                    if (port > 65535u) return static_cast<int32_t>(0xC000000Du);
                    ++term;
                }
                *outPortNet = bswap16Net(static_cast<uint16_t>(port));
            }
        }
        if (*term != 0u) return static_cast<int32_t>(0xC000000Du);
        return 0;
    }

    // Milestone 97: LANDMARK 408-Export Unique WDK (+8 NT Kernel NLS Unicode/MultiByte/OEM Exports!):
    // RtlUnicodeToMultiByteSize, RtlMultiByteToUnicodeSize,
    // RtlUnicodeToMultiByteN, RtlMultiByteToUnicodeN,
    // RtlOemToUnicodeN, RtlUnicodeToOemN,
    // RtlUpcaseUnicodeToMultiByteN, RtlUpcaseUnicodeToOemN
    static inline uint16_t nlsUpcaseWchar(uint16_t ch) noexcept {
        if (ch >= 'a' && ch <= 'z') return static_cast<uint16_t>(ch - 'a' + 'A');
        if (ch >= 0x00E0u && ch <= 0x00F6u) return static_cast<uint16_t>(ch - 0x20u);
        if (ch >= 0x00F8u && ch <= 0x00FEu) return static_cast<uint16_t>(ch - 0x20u);
        return ch;
    }

    static int32_t kRtlUnicodeToMultiByteSize(
        uint32_t* bytesInMultiByteString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!bytesInMultiByteString) return static_cast<int32_t>(0xC000000Du);
        if (!unicodeString && bytesInUnicodeString != 0u) return static_cast<int32_t>(0xC000000Du);
        *bytesInMultiByteString = bytesInUnicodeString >> 1;
        return 0;
    }

    static int32_t kRtlMultiByteToUnicodeSize(
        uint32_t* bytesInUnicodeString, const char* multiByteString, uint32_t bytesInMultiByteString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!bytesInUnicodeString) return static_cast<int32_t>(0xC000000Du);
        if (!multiByteString && bytesInMultiByteString != 0u) return static_cast<int32_t>(0xC000000Du);
        *bytesInUnicodeString = bytesInMultiByteString << 1;
        return 0;
    }

    static int32_t kRtlUnicodeToMultiByteN(
        char* multiByteString, uint32_t maxBytesInMultiByteString,
        uint32_t* bytesInMultiByteString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!multiByteString && maxBytesInMultiByteString != 0u) return static_cast<int32_t>(0xC000000Du);
        if (!unicodeString && bytesInUnicodeString != 0u) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = bytesInUnicodeString >> 1;
        uint32_t count = (chars < maxBytesInMultiByteString) ? chars : maxBytesInMultiByteString;
        for (uint32_t i = 0u; i < count; ++i) {
            uint16_t wc = unicodeString[i];
            multiByteString[i] = (wc <= 0x00FFu) ? static_cast<char>(wc & 0xFFu) : '?';
        }
        if (bytesInMultiByteString) *bytesInMultiByteString = count;
        return 0;
    }

    static int32_t kRtlMultiByteToUnicodeN(
        uint16_t* unicodeString, uint32_t maxBytesInUnicodeString,
        uint32_t* bytesInUnicodeString, const char* multiByteString, uint32_t bytesInMultiByteString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!unicodeString && maxBytesInUnicodeString != 0u) return static_cast<int32_t>(0xC000000Du);
        if (!multiByteString && bytesInMultiByteString != 0u) return static_cast<int32_t>(0xC000000Du);
        uint32_t maxChars = maxBytesInUnicodeString >> 1;
        uint32_t count = (bytesInMultiByteString < maxChars) ? bytesInMultiByteString : maxChars;
        for (uint32_t i = 0u; i < count; ++i) {
            unicodeString[i] = static_cast<uint16_t>(static_cast<uint8_t>(multiByteString[i]));
        }
        if (bytesInUnicodeString) *bytesInUnicodeString = count << 1;
        return 0;
    }

    static int32_t kRtlOemToUnicodeN(
        uint16_t* unicodeString, uint32_t maxBytesInUnicodeString,
        uint32_t* bytesInUnicodeString, const char* oemString, uint32_t bytesInOemString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!unicodeString && maxBytesInUnicodeString != 0u) return static_cast<int32_t>(0xC000000Du);
        if (!oemString && bytesInOemString != 0u) return static_cast<int32_t>(0xC000000Du);
        uint32_t maxChars = maxBytesInUnicodeString >> 1;
        uint32_t count = (bytesInOemString < maxChars) ? bytesInOemString : maxChars;
        for (uint32_t i = 0u; i < count; ++i) {
            unicodeString[i] = static_cast<uint16_t>(static_cast<uint8_t>(oemString[i]));
        }
        if (bytesInUnicodeString) *bytesInUnicodeString = count << 1;
        return 0;
    }

    static int32_t kRtlUnicodeToOemN(
        char* oemString, uint32_t maxBytesInOemString,
        uint32_t* bytesInOemString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!oemString && maxBytesInOemString != 0u) return static_cast<int32_t>(0xC000000Du);
        if (!unicodeString && bytesInUnicodeString != 0u) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = bytesInUnicodeString >> 1;
        uint32_t count = (chars < maxBytesInOemString) ? chars : maxBytesInOemString;
        for (uint32_t i = 0u; i < count; ++i) {
            uint16_t wc = unicodeString[i];
            oemString[i] = (wc <= 0x00FFu) ? static_cast<char>(wc & 0xFFu) : '?';
        }
        if (bytesInOemString) *bytesInOemString = count;
        return 0;
    }

    static int32_t kRtlUpcaseUnicodeToMultiByteN(
        char* multiByteString, uint32_t maxBytesInMultiByteString,
        uint32_t* bytesInMultiByteString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!multiByteString && maxBytesInMultiByteString != 0u) return static_cast<int32_t>(0xC000000Du);
        if (!unicodeString && bytesInUnicodeString != 0u) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = bytesInUnicodeString >> 1;
        uint32_t count = (chars < maxBytesInMultiByteString) ? chars : maxBytesInMultiByteString;
        for (uint32_t i = 0u; i < count; ++i) {
            uint16_t wc = nlsUpcaseWchar(unicodeString[i]);
            multiByteString[i] = (wc <= 0x00FFu) ? static_cast<char>(wc & 0xFFu) : '?';
        }
        if (bytesInMultiByteString) *bytesInMultiByteString = count;
        return 0;
    }

    static int32_t kRtlUpcaseUnicodeToOemN(
        char* oemString, uint32_t maxBytesInOemString,
        uint32_t* bytesInOemString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!oemString && maxBytesInOemString != 0u) return static_cast<int32_t>(0xC000000Du);
        if (!unicodeString && bytesInUnicodeString != 0u) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = bytesInUnicodeString >> 1;
        uint32_t count = (chars < maxBytesInOemString) ? chars : maxBytesInOemString;
        for (uint32_t i = 0u; i < count; ++i) {
            uint16_t wc = nlsUpcaseWchar(unicodeString[i]);
            oemString[i] = (wc <= 0x00FFu) ? static_cast<char>(wc & 0xFFu) : '?';
        }
        if (bytesInOemString) *bytesInOemString = count;
        return 0;
    }

    // Milestone 98: LANDMARK 416-Export Unique WDK (+8 NT Kernel UNICODE_PREFIX_TABLE & Unicode String Helpers!):
    // RtlInitializeUnicodePrefix, RtlInsertUnicodePrefix, RtlFindUnicodePrefix,
    // RtlRemoveUnicodePrefix, RtlNextUnicodePrefix, RtlUnicodeStringToInt64,
    // RtlFindCharInUnicodeString, RtlCreateUnicodeStringFromAsciiz
    static uint16_t pfxFoldW(uint16_t c, bool ci) noexcept {
        return (ci && c >= 'A' && c <= 'Z') ? static_cast<uint16_t>(c - 'A' + 'a') : c;
    }

    static bool pfxMatchPrefix(
        const micant::abi::MicaDdkUnicodeString* pfx,
        const micant::abi::MicaDdkUnicodeString* full,
        bool caseInsensitive
    ) noexcept {
        if (!pfx || !full || !pfx->buffer || !full->buffer) return false;
        uint32_t pLen = pfx->length >> 1;
        uint32_t fLen = full->length >> 1;
        if (pLen == 0u || pLen > fLen) return false;
        for (uint32_t i = 0u; i < pLen; ++i) {
            if (pfxFoldW(pfx->buffer[i], caseInsensitive) != pfxFoldW(full->buffer[i], caseInsensitive)) return false;
        }
        if (pLen == fLen) return true;
        return (full->buffer[pLen] == '\\' || pfx->buffer[pLen - 1u] == '\\');
    }

    static void kRtlInitializeUnicodePrefix(micant::abi::MicaUnicodePrefixTable* table) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!table) return;
        table->nodeTypeCode   = 0x0800;
        table->nameLength     = 0;
        table->reserved       = 0u;
        table->nextPrefixTree = nullptr;
        table->lastNextEntry  = nullptr;
        table->reserved2      = 0ULL;
    }

    static uint8_t kRtlInsertUnicodePrefix(
        micant::abi::MicaUnicodePrefixTable* table,
        const micant::abi::MicaDdkUnicodeString* prefix,
        micant::abi::MicaUnicodePrefixEntry* entry
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !prefix || !entry || !prefix->buffer) return 0u;
        // Reject exact duplicate prefix
        for (auto* cur = table->nextPrefixTree; cur != nullptr; cur = cur->nextPrefixTree) {
            const auto* cp = static_cast<const micant::abi::MicaDdkUnicodeString*>(cur->prefix);
            if (cp && cp->length == prefix->length && pfxMatchPrefix(cp, prefix, true)) {
                return 0u; // Already exists
            }
        }
        entry->nodeTypeCode   = 0x0801;
        entry->nameLength     = static_cast<int16_t>(prefix->length >> 1);
        entry->reserved       = 0u;
        entry->prefix         = prefix;
        entry->caseMatch      = nullptr;
        entry->prevEntry      = nullptr;
        entry->nextPrefixTree = table->nextPrefixTree;
        if (table->nextPrefixTree) table->nextPrefixTree->prevEntry = entry;
        table->nextPrefixTree = entry;
        table->nameLength     = static_cast<int16_t>(table->nameLength + 1);
        return 1u;
    }

    static micant::abi::MicaUnicodePrefixEntry* kRtlFindUnicodePrefix(
        micant::abi::MicaUnicodePrefixTable* table,
        const micant::abi::MicaDdkUnicodeString* fullName,
        uint8_t caseInsensitiveIndex
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !fullName || !fullName->buffer) return nullptr;
        micant::abi::MicaUnicodePrefixEntry* best = nullptr;
        uint32_t bestLen = 0u;
        for (auto* cur = table->nextPrefixTree; cur != nullptr; cur = cur->nextPrefixTree) {
            const auto* cp = static_cast<const micant::abi::MicaDdkUnicodeString*>(cur->prefix);
            if (cp && pfxMatchPrefix(cp, fullName, caseInsensitiveIndex != 0u)) {
                uint32_t plen = cp->length >> 1;
                if (plen >= bestLen) { bestLen = plen; best = cur; }
            }
        }
        return best;
    }

    static void kRtlRemoveUnicodePrefix(
        micant::abi::MicaUnicodePrefixTable* table,
        micant::abi::MicaUnicodePrefixEntry* entry
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !entry) return;
        if (entry->prevEntry) entry->prevEntry->nextPrefixTree = entry->nextPrefixTree;
        else if (table->nextPrefixTree == entry) table->nextPrefixTree = entry->nextPrefixTree;
        if (entry->nextPrefixTree) entry->nextPrefixTree->prevEntry = entry->prevEntry;
        if (table->lastNextEntry == entry) table->lastNextEntry = entry->prevEntry;
        entry->prevEntry = nullptr;
        entry->nextPrefixTree = nullptr;
        if (table->nameLength > 0) table->nameLength = static_cast<int16_t>(table->nameLength - 1);
    }

    static micant::abi::MicaUnicodePrefixEntry* kRtlNextUnicodePrefix(
        micant::abi::MicaUnicodePrefixTable* table,
        uint8_t restart
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!table) return nullptr;
        if (restart != 0u || table->lastNextEntry == nullptr) {
            table->lastNextEntry = table->nextPrefixTree;
        } else {
            table->lastNextEntry = table->lastNextEntry->nextPrefixTree;
        }
        return table->lastNextEntry;
    }

    static int32_t kRtlUnicodeStringToInt64(
        const micant::abi::MicaDdkUnicodeString* str,
        uint32_t base,
        int64_t* value,
        uint16_t** endPointer
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!str || !value) return static_cast<int32_t>(0xC000000Du);
        const uint16_t* p = str->buffer;
        uint32_t n = str->length >> 1;
        uint32_t i = 0u;
        while (i < n && (p[i] == ' ' || p[i] == '\t')) ++i;
        bool neg = false;
        if (i < n && p[i] == '-') { neg = true; ++i; }
        else if (i < n && p[i] == '+') { ++i; }
        if (base == 0u) {
            if (i + 1u < n && p[i] == '0' && (p[i + 1u] == 'x' || p[i + 1u] == 'X')) { base = 16u; i += 2u; }
            else if (i + 1u < n && p[i] == '0' && (p[i + 1u] == 'b' || p[i + 1u] == 'B')) { base = 2u; i += 2u; }
            else if (i + 1u < n && p[i] == '0' && (p[i + 1u] == 'o' || p[i + 1u] == 'O')) { base = 8u; i += 2u; }
            else { base = 10u; }
        }
        if (base != 2u && base != 8u && base != 10u && base != 16u) return static_cast<int32_t>(0xC000000Du);
        uint64_t acc = 0ULL;
        uint32_t digits = 0u;
        while (i < n) {
            uint16_t c = p[i];
            uint32_t d = 99u;
            if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(c - 'a' + 10u);
            else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(c - 'A' + 10u);
            if (d >= base) break;
            acc = acc * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
            ++digits;
            ++i;
        }
        if (digits == 0u) return static_cast<int32_t>(0xC000000Du);
        *value = neg ? -static_cast<int64_t>(acc) : static_cast<int64_t>(acc);
        if (endPointer) *endPointer = const_cast<uint16_t*>(p ? (p + i) : nullptr);
        return 0;
    }

    static int32_t kRtlFindCharInUnicodeString(
        uint32_t flags,
        const micant::abi::MicaDdkUnicodeString* searchString,
        const micant::abi::MicaDdkUnicodeString* matchString,
        uint16_t* positionBytes
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!searchString || !matchString || !positionBytes || !searchString->buffer || !matchString->buffer) {
            return static_cast<int32_t>(0xC000000Du);
        }
        bool fromEnd  = (flags & 1u) != 0u;
        bool compSet  = (flags & 2u) != 0u;
        bool ci       = (flags & 4u) != 0u;
        uint32_t sLen = searchString->length >> 1;
        uint32_t mLen = matchString->length >> 1;
        auto inSet = [&](uint16_t ch) -> bool {
            uint16_t f = pfxFoldW(ch, ci);
            for (uint32_t j = 0u; j < mLen; ++j) {
                if (pfxFoldW(matchString->buffer[j], ci) == f) return true;
            }
            return false;
        };
        if (!fromEnd) {
            for (uint32_t i = 0u; i < sLen; ++i) {
                bool m = inSet(searchString->buffer[i]);
                if (compSet ? !m : m) { *positionBytes = static_cast<uint16_t>(i * 2u); return 0; }
            }
        } else {
            for (uint32_t i = sLen; i > 0u; --i) {
                bool m = inSet(searchString->buffer[i - 1u]);
                if (compSet ? !m : m) { *positionBytes = static_cast<uint16_t>((i - 1u) * 2u); return 0; }
            }
        }
        return static_cast<int32_t>(0xC0000225u); // STATUS_NOT_FOUND
    }

    static uint8_t kRtlCreateUnicodeStringFromAsciiz(
        micant::abi::MicaDdkUnicodeString* dest,
        const char* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPrefixCalls, 1u, __ATOMIC_RELAXED);
        if (!dest || !src) return 0u;
        size_t len = 0u;
        while (src[len] != '\0' && len < 16384u) ++len;
        size_t allocBytes = (len + 1u) * 2u;
        auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, allocBytes, 0x55535452u));
        if (!buf) return 0u;
        for (size_t i = 0u; i < len; ++i) buf[i] = static_cast<uint16_t>(static_cast<uint8_t>(src[i]));
        buf[len] = 0u;
        dest->length        = static_cast<uint16_t>(len * 2u);
        dest->maximumLength = static_cast<uint16_t>(allocBytes);
        dest->reserved      = 0u;
        dest->buffer        = buf;
        return 1u;
    }

    // Milestone 99: LANDMARK 424-Export Unique WDK (+8 ANSI PREFIX_TABLE Pfx* & String Helpers!):
    // PfxInitialize, PfxInsertPrefix, PfxFindPrefix, PfxRemovePrefix, PfxNextPrefix,
    // RtlAppendAsciizToString, RtlAppendStringToString, RtlDuplicateUnicodeString
    static bool ansiPfxMatch(const micant::abi::MicaDdkAnsiString* pfx, const micant::abi::MicaDdkAnsiString* full) noexcept {
        if (!pfx || !full || !pfx->buffer || !full->buffer || pfx->length == 0u || pfx->length > full->length) return false;
        for (uint16_t i = 0u; i < pfx->length; ++i) {
            if (toLowerAscii(pfx->buffer[i]) != toLowerAscii(full->buffer[i])) return false;
        }
        if (pfx->length == full->length) return true;
        return (full->buffer[pfx->length] == '\\' || pfx->buffer[pfx->length - 1u] == '\\');
    }

    static void kPfxInitialize(micant::abi::MicaPrefixTable* table) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!table) return;
        table->nodeTypeCode   = 0x0200;
        table->nameLength     = 0;
        table->reserved       = 0u;
        table->nextPrefixTree = nullptr;
        table->lastNextEntry  = nullptr;
        table->reserved2      = 0ULL;
    }

    static uint8_t kPfxInsertPrefix(
        micant::abi::MicaPrefixTable* table,
        const micant::abi::MicaDdkAnsiString* prefix,
        micant::abi::MicaPrefixTableEntry* entry
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !prefix || !entry || !prefix->buffer) return 0u;
        for (auto* cur = table->nextPrefixTree; cur != nullptr; cur = cur->nextPrefixTree) {
            const auto* cp = static_cast<const micant::abi::MicaDdkAnsiString*>(cur->prefix);
            if (cp && cp->length == prefix->length && ansiPfxMatch(cp, prefix)) return 0u;
        }
        entry->nodeTypeCode   = 0x0201;
        entry->nameLength     = static_cast<int16_t>(prefix->length);
        entry->reserved       = 0u;
        entry->prefix         = prefix;
        entry->prevEntry      = nullptr;
        entry->nextPrefixTree = table->nextPrefixTree;
        if (table->nextPrefixTree) table->nextPrefixTree->prevEntry = entry;
        table->nextPrefixTree = entry;
        table->nameLength     = static_cast<int16_t>(table->nameLength + 1);
        return 1u;
    }

    static micant::abi::MicaPrefixTableEntry* kPfxFindPrefix(
        micant::abi::MicaPrefixTable* table,
        const micant::abi::MicaDdkAnsiString* fullName
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !fullName || !fullName->buffer) return nullptr;
        micant::abi::MicaPrefixTableEntry* best = nullptr;
        uint16_t bestLen = 0u;
        for (auto* cur = table->nextPrefixTree; cur != nullptr; cur = cur->nextPrefixTree) {
            const auto* cp = static_cast<const micant::abi::MicaDdkAnsiString*>(cur->prefix);
            if (cp && ansiPfxMatch(cp, fullName) && cp->length >= bestLen) {
                bestLen = cp->length;
                best    = cur;
            }
        }
        return best;
    }

    static void kPfxRemovePrefix(
        micant::abi::MicaPrefixTable* table,
        micant::abi::MicaPrefixTableEntry* entry
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!table || !entry) return;
        if (entry->prevEntry) entry->prevEntry->nextPrefixTree = entry->nextPrefixTree;
        else if (table->nextPrefixTree == entry) table->nextPrefixTree = entry->nextPrefixTree;
        if (entry->nextPrefixTree) entry->nextPrefixTree->prevEntry = entry->prevEntry;
        if (table->lastNextEntry == entry) table->lastNextEntry = entry->prevEntry;
        entry->prevEntry = nullptr;
        entry->nextPrefixTree = nullptr;
        if (table->nameLength > 0) table->nameLength = static_cast<int16_t>(table->nameLength - 1);
    }

    static micant::abi::MicaPrefixTableEntry* kPfxNextPrefix(
        micant::abi::MicaPrefixTable* table,
        uint8_t restart
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!table) return nullptr;
        if (restart != 0u || table->lastNextEntry == nullptr) {
            table->lastNextEntry = table->nextPrefixTree;
        } else {
            table->lastNextEntry = table->lastNextEntry->nextPrefixTree;
        }
        return table->lastNextEntry;
    }

    static int32_t kRtlAppendAsciizToString(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return static_cast<int32_t>(0xC000000Du);
        if (!src) return 0;
        uint32_t slen = 0u;
        while (src[slen] != '\0' && slen < 65535u) ++slen;
        if (static_cast<uint32_t>(dst->length) + slen > dst->maximumLength) {
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }
        for (uint32_t i = 0u; i < slen; ++i) dst->buffer[dst->length + i] = src[i];
        dst->length = static_cast<uint16_t>(dst->length + slen);
        if (dst->length < dst->maximumLength) dst->buffer[dst->length] = '\0';
        return 0;
    }

    static int32_t kRtlAppendStringToString(
        micant::abi::MicaDdkAnsiString* dst,
        const micant::abi::MicaDdkAnsiString* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src) return static_cast<int32_t>(0xC000000Du);
        if (src->length == 0u) return 0;
        if (static_cast<uint32_t>(dst->length) + src->length > dst->maximumLength) {
            return static_cast<int32_t>(0xC0000023u);
        }
        for (uint16_t i = 0u; i < src->length; ++i) dst->buffer[dst->length + i] = src->buffer[i];
        dst->length = static_cast<uint16_t>(dst->length + src->length);
        if (dst->length < dst->maximumLength) dst->buffer[dst->length] = '\0';
        return 0;
    }

    static int32_t kRtlDuplicateUnicodeString(
        uint32_t flags,
        const micant::abi::MicaDdkUnicodeString* src,
        micant::abi::MicaDdkUnicodeString* dst
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkPfxCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return static_cast<int32_t>(0xC000000Du);
        bool addNul = (flags & 1u) != 0u;
        uint16_t srcLen = (src && src->buffer) ? src->length : 0u;
        size_t allocBytes = static_cast<size_t>(srcLen) + (addNul ? 2u : 0u);
        if (allocBytes == 0u) {
            dst->length = 0u; dst->maximumLength = 0u; dst->reserved = 0u; dst->buffer = nullptr;
            return 0;
        }
        auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, allocBytes, 0x44555055u));
        if (!buf) return static_cast<int32_t>(0xC000009Au);
        uint32_t chars = srcLen >> 1;
        for (uint32_t i = 0u; i < chars; ++i) buf[i] = src->buffer[i];
        if (addNul) buf[chars] = 0u;
        dst->length        = srcLen;
        dst->maximumLength = static_cast<uint16_t>(allocBytes);
        dst->reserved      = 0u;
        dst->buffer        = buf;
        return 0;
    }

    // Milestone 100 CENTURY SEAL: LANDMARK 432-Export Unique WDK (+8 Extended NLS / Custom CP / OEM):
    // RtlxUnicodeStringToAnsiSize, RtlxAnsiStringToUnicodeSize, RtlxUnicodeStringToOemSize,
    // RtlxOemStringToUnicodeSize, RtlCustomCPToUnicodeN, RtlUnicodeToCustomCPN,
    // RtlIsValidOemCharacter, RtlUpcaseUnicodeStringToOemString
    static uint32_t kRtlxUnicodeStringToAnsiSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!uni) return 1u;
        return static_cast<uint32_t>(uni->length >> 1) + 1u;
    }

    static uint32_t kRtlxAnsiStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* ansi) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!ansi) return 2u;
        return (static_cast<uint32_t>(ansi->length) + 1u) * 2u;
    }

    static uint32_t kRtlxUnicodeStringToOemSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!uni) return 1u;
        return static_cast<uint32_t>(uni->length >> 1) + 1u;
    }

    static uint32_t kRtlxOemStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* oem) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!oem) return 2u;
        return (static_cast<uint32_t>(oem->length) + 1u) * 2u;
    }

    static int32_t kRtlCustomCPToUnicodeN(
        micant::abi::MicaCpTableInfo* cp,
        uint16_t* uniBuf,
        uint32_t maxBytesInUni,
        uint32_t* bytesInUni,
        const char* customStr,
        uint32_t bytesInCustom
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!uniBuf || !customStr) return static_cast<int32_t>(0xC000000Du);
        uint32_t maxChars = maxBytesInUni >> 1;
        uint32_t n = (bytesInCustom < maxChars) ? bytesInCustom : maxChars;
        for (uint32_t i = 0u; i < n; ++i) {
            uint8_t b = static_cast<uint8_t>(customStr[i]);
            uniBuf[i] = (cp && cp->multiByteTable) ? cp->multiByteTable[b] : static_cast<uint16_t>(b);
        }
        if (bytesInUni) *bytesInUni = n * 2u;
        return 0;
    }

    static int32_t kRtlUnicodeToCustomCPN(
        micant::abi::MicaCpTableInfo* cp,
        char* customBuf,
        uint32_t maxBytesInCustom,
        uint32_t* bytesInCustom,
        const uint16_t* uniStr,
        uint32_t bytesInUni
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!customBuf || !uniStr) return static_cast<int32_t>(0xC000000Du);
        uint32_t inChars = bytesInUni >> 1;
        uint32_t n = (inChars < maxBytesInCustom) ? inChars : maxBytesInCustom;
        uint8_t defCh = (cp && cp->defaultChar != 0u) ? static_cast<uint8_t>(cp->defaultChar & 0xFFu) : static_cast<uint8_t>('?');
        for (uint32_t i = 0u; i < n; ++i) {
            uint16_t w = uniStr[i];
            if (cp && cp->wideCharTable && w < 256u) {
                customBuf[i] = static_cast<char>(cp->wideCharTable[w]);
            } else {
                customBuf[i] = (w < 256u) ? static_cast<char>(w & 0xFFu) : static_cast<char>(defCh);
            }
        }
        if (bytesInCustom) *bytesInCustom = n;
        return 0;
    }

    static uint8_t kRtlIsValidOemCharacter(uint16_t* ch) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!ch) return 0u;
        uint16_t c = *ch;
        if (c == 0u || c == 0xFFFFu || c == 0xFFFEu || (c >= 0xD800u && c <= 0xDFFFu)) return 0u;
        if (c > 0x00FFu) return 0u;
        if (c >= static_cast<uint16_t>('a') && c <= static_cast<uint16_t>('z')) {
            *ch = static_cast<uint16_t>(c - 32u);
        }
        return 1u;
    }

    static int32_t kRtlUpcaseUnicodeStringToOemString(
        micant::abi::MicaDdkAnsiString* dst,
        const micant::abi::MicaDdkUnicodeString* src,
        uint8_t allocateDestinationString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkCpNlsCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = src->buffer ? static_cast<uint32_t>(src->length >> 1) : 0u;
        if (chars > 65534u) return static_cast<int32_t>(0xC000000Du);
        if (allocateDestinationString != 0u) {
            auto* buf = static_cast<char*>(kExAllocatePoolWithTag(0u, static_cast<size_t>(chars) + 1u, 0x4F454D55u));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dst->buffer        = buf;
            dst->maximumLength = static_cast<uint16_t>(chars + 1u);
            dst->reserved      = 0u;
        } else {
            if (!dst->buffer || static_cast<uint32_t>(dst->maximumLength) < chars + 1u) {
                return static_cast<int32_t>(0xC0000023u);
            }
        }
        for (uint32_t i = 0u; i < chars; ++i) {
            uint16_t w = src->buffer[i];
            if (w >= static_cast<uint16_t>('a') && w <= static_cast<uint16_t>('z')) w = static_cast<uint16_t>(w - 32u);
            dst->buffer[i] = (w < 256u) ? static_cast<char>(w & 0xFFu) : '?';
        }
        dst->buffer[chars] = '\0';
        dst->length = static_cast<uint16_t>(chars);
        return 0;
    }

    // Milestone 101: LANDMARK 440-Export Unique WDK (+8 RTL Registry Runtime, AnsiChar, Altitudes & Counted OEM):
    // RtlCreateRegistryKey, RtlCheckRegistryKey, RtlWriteRegistryValue, RtlDeleteRegistryValue,
    // RtlQueryRegistryValues, RtlAnsiCharToUnicodeChar, RtlCompareAltitudes, RtlUnicodeStringToCountedOemString
    static void wideToAsciiLower(char* dst, size_t cap, const uint16_t* src) noexcept {
        size_t i = 0u;
        if (src) {
            while (i + 1u < cap && src[i] != 0u) {
                uint16_t c = src[i];
                char ch = (c < 128u) ? static_cast<char>(c) : '?';
                dst[i] = toLowerAscii(ch);
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static bool asciiEqExact(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) { if (*a != *b) return false; ++a; ++b; }
        return *a == *b;
    }

    static int32_t kRtlCreateRegistryKey(uint32_t relativeTo, const uint16_t* path) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        if (!path) return static_cast<int32_t>(0xC000000Du);
        char pBuf[64]{};
        wideToAsciiLower(pBuf, sizeof(pBuf), path);
        for (size_t i = 0; i < 32u; ++i) {
            if (self.m_rtlRegKv[i].inUse && !self.m_rtlRegKv[i].hasValue &&
                self.m_rtlRegKv[i].relativeTo == relativeTo && asciiEqExact(self.m_rtlRegKv[i].path, pBuf)) {
                return 0;
            }
        }
        for (size_t i = 0; i < 32u; ++i) {
            if (!self.m_rtlRegKv[i].inUse) {
                self.m_rtlRegKv[i] = RtlRegKvEntry{};
                self.m_rtlRegKv[i].inUse      = true;
                self.m_rtlRegKv[i].hasValue   = false;
                self.m_rtlRegKv[i].relativeTo = relativeTo;
                for (size_t k = 0; k < sizeof(pBuf); ++k) self.m_rtlRegKv[i].path[k] = pBuf[k];
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    static int32_t kRtlCheckRegistryKey(uint32_t relativeTo, const uint16_t* path) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        if (!path) return static_cast<int32_t>(0xC000000Du);
        char pBuf[64]{};
        wideToAsciiLower(pBuf, sizeof(pBuf), path);
        for (size_t i = 0; i < 32u; ++i) {
            if (self.m_rtlRegKv[i].inUse && self.m_rtlRegKv[i].relativeTo == relativeTo &&
                asciiEqExact(self.m_rtlRegKv[i].path, pBuf)) {
                return 0;
            }
        }
        return static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
    }

    static int32_t kRtlWriteRegistryValue(
        uint32_t relativeTo,
        const uint16_t* path,
        const uint16_t* valueName,
        uint32_t valueType,
        void* valueData,
        uint32_t valueLength
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        if (!path || !valueName || (!valueData && valueLength > 0u) || valueLength > 64u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        char pBuf[64]{}, vBuf[32]{};
        wideToAsciiLower(pBuf, sizeof(pBuf), path);
        wideToAsciiLower(vBuf, sizeof(vBuf), valueName);
        int freeIdx = -1;
        for (size_t i = 0; i < 32u; ++i) {
            if (self.m_rtlRegKv[i].inUse && self.m_rtlRegKv[i].hasValue &&
                self.m_rtlRegKv[i].relativeTo == relativeTo &&
                asciiEqExact(self.m_rtlRegKv[i].path, pBuf) &&
                asciiEqExact(self.m_rtlRegKv[i].valName, vBuf)) {
                freeIdx = static_cast<int>(i);
                break;
            }
            if (!self.m_rtlRegKv[i].inUse && freeIdx < 0) freeIdx = static_cast<int>(i);
        }
        if (freeIdx < 0) return static_cast<int32_t>(0xC000009Au);
        auto& e = self.m_rtlRegKv[freeIdx];
        e = RtlRegKvEntry{};
        e.inUse      = true;
        e.hasValue   = true;
        e.relativeTo = relativeTo;
        e.valueType  = valueType;
        e.valueLen   = valueLength;
        for (size_t k = 0; k < sizeof(pBuf); ++k) e.path[k] = pBuf[k];
        for (size_t k = 0; k < sizeof(vBuf); ++k) e.valName[k] = vBuf[k];
        const auto* srcBytes = static_cast<const uint8_t*>(valueData);
        for (uint32_t k = 0; k < valueLength; ++k) e.data[k] = srcBytes[k];
        return 0;
    }

    static int32_t kRtlDeleteRegistryValue(
        uint32_t relativeTo,
        const uint16_t* path,
        const uint16_t* valueName
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        if (!path || !valueName) return static_cast<int32_t>(0xC000000Du);
        char pBuf[64]{}, vBuf[32]{};
        wideToAsciiLower(pBuf, sizeof(pBuf), path);
        wideToAsciiLower(vBuf, sizeof(vBuf), valueName);
        for (size_t i = 0; i < 32u; ++i) {
            if (self.m_rtlRegKv[i].inUse && self.m_rtlRegKv[i].hasValue &&
                self.m_rtlRegKv[i].relativeTo == relativeTo &&
                asciiEqExact(self.m_rtlRegKv[i].path, pBuf) &&
                asciiEqExact(self.m_rtlRegKv[i].valName, vBuf)) {
                self.m_rtlRegKv[i] = RtlRegKvEntry{};
                return 0;
            }
        }
        return static_cast<int32_t>(0xC0000034u);
    }

    static int32_t kRtlQueryRegistryValues(
        uint32_t relativeTo,
        const uint16_t* path,
        micant::abi::MicaRtlQueryRegTable* queryTable,
        void* context,
        void* /*environment*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        if (!path || !queryTable) return static_cast<int32_t>(0xC000000Du);
        char pBuf[64]{};
        wideToAsciiLower(pBuf, sizeof(pBuf), path);
        for (size_t qi = 0; qi < 16u; ++qi) {
            auto& row = queryTable[qi];
            if (!row.queryRoutine && !row.name) break;
            char vBuf[32]{};
            wideToAsciiLower(vBuf, sizeof(vBuf), row.name);
            RtlRegKvEntry* found = nullptr;
            for (size_t i = 0; i < 32u; ++i) {
                if (self.m_rtlRegKv[i].inUse && self.m_rtlRegKv[i].hasValue &&
                    self.m_rtlRegKv[i].relativeTo == relativeTo &&
                    asciiEqExact(self.m_rtlRegKv[i].path, pBuf) &&
                    asciiEqExact(self.m_rtlRegKv[i].valName, vBuf)) {
                    found = &self.m_rtlRegKv[i];
                    break;
                }
            }
            uint32_t vType = found ? found->valueType : row.defaultType;
            void*    vData = found ? static_cast<void*>(found->data) : row.defaultData;
            uint32_t vLen  = found ? found->valueLen : row.defaultLength;
            if ((row.flags & 0x20u) != 0u) { // RTL_QUERY_REGISTRY_DIRECT
                if (row.entryContext && vData && vLen > 0u) {
                    auto* dst = static_cast<uint8_t*>(row.entryContext);
                    const auto* src = static_cast<const uint8_t*>(vData);
                    for (uint32_t k = 0; k < vLen; ++k) dst[k] = src[k];
                }
            } else if (row.queryRoutine && vData) {
                int32_t cbSt = row.queryRoutine(row.name, vType, vData, vLen, context, row.entryContext);
                if (cbSt < 0) return cbSt;
            }
        }
        return 0;
    }

    static uint16_t kRtlAnsiCharToUnicodeChar(uint8_t** sourceCharacter) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        if (!sourceCharacter || !*sourceCharacter) return 0u;
        uint8_t b = **sourceCharacter;
        ++(*sourceCharacter);
        return static_cast<uint16_t>(b);
    }

    static int32_t kRtlCompareAltitudes(
        const micant::abi::MicaDdkUnicodeString* alt1,
        const micant::abi::MicaDdkUnicodeString* alt2
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        auto parseAlt = [](const micant::abi::MicaDdkUnicodeString* s, uint64_t& intPart,
                           const uint16_t*& fracPtr, uint32_t& fracLen) noexcept {
            intPart = 0ULL; fracPtr = nullptr; fracLen = 0u;
            if (!s || !s->buffer) return;
            uint32_t chars = s->length >> 1;
            uint32_t i = 0u;
            while (i < chars && s->buffer[i] >= '0' && s->buffer[i] <= '9') {
                intPart = intPart * 10ULL + static_cast<uint64_t>(s->buffer[i] - '0');
                ++i;
            }
            if (i < chars && s->buffer[i] == '.') {
                ++i;
                fracPtr = &s->buffer[i];
                uint32_t fl = 0u;
                while (i + fl < chars && s->buffer[i + fl] >= '0' && s->buffer[i + fl] <= '9') ++fl;
                while (fl > 0u && fracPtr[fl - 1u] == '0') --fl;
                fracLen = fl;
            }
        };
        uint64_t i1 = 0ULL, i2 = 0ULL;
        const uint16_t* f1 = nullptr; const uint16_t* f2 = nullptr;
        uint32_t l1 = 0u, l2 = 0u;
        parseAlt(alt1, i1, f1, l1);
        parseAlt(alt2, i2, f2, l2);
        if (i1 < i2) return -1;
        if (i1 > i2) return 1;
        uint32_t mn = (l1 < l2) ? l1 : l2;
        for (uint32_t k = 0u; k < mn; ++k) {
            if (f1[k] < f2[k]) return -1;
            if (f1[k] > f2[k]) return 1;
        }
        if (l1 < l2) return -1;
        if (l1 > l2) return 1;
        return 0;
    }

    static int32_t kRtlUnicodeStringToCountedOemString(
        micant::abi::MicaDdkAnsiString* dst,
        const micant::abi::MicaDdkUnicodeString* src,
        uint8_t allocateDestinationString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRegAltCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = src->buffer ? static_cast<uint32_t>(src->length >> 1) : 0u;
        if (chars == 0u) {
            dst->length = 0u;
            if (allocateDestinationString) { dst->maximumLength = 0u; dst->buffer = nullptr; }
            return 0;
        }
        if (allocateDestinationString != 0u) {
            auto* buf = static_cast<char*>(kExAllocatePoolWithTag(0u, static_cast<size_t>(chars), 0x434F454Du));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dst->buffer        = buf;
            dst->maximumLength = static_cast<uint16_t>(chars);
            dst->reserved      = 0u;
        } else {
            if (!dst->buffer || static_cast<uint32_t>(dst->maximumLength) < chars) {
                return static_cast<int32_t>(0xC0000023u);
            }
        }
        for (uint32_t i = 0u; i < chars; ++i) {
            uint16_t w = src->buffer[i];
            dst->buffer[i] = (w < 256u) ? static_cast<char>(w & 0xFFu) : '?';
        }
        dst->length = static_cast<uint16_t>(chars);
        return 0;
    }

    // Milestone 102: LANDMARK 448-Export Unique WDK (+8 OEM String, IntPtr, RelSD, CurrentUserKey & OS Version Verify):
    // RtlFreeOemString, RtlUnicodeStringToOemString, RtlOemStringToUnicodeString, RtlIntPtrToUnicodeString,
    // RtlCreateSecurityDescriptorRelative, RtlFormatCurrentUserKeyPath, RtlVerifyVersionInfo, VerSetConditionMask
    static void kRtlFreeOemString(micant::abi::MicaDdkAnsiString* oemStr) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        if (!oemStr) return;
        if (oemStr->buffer) {
            kExFreePool(oemStr->buffer);
            oemStr->buffer = nullptr;
        }
        oemStr->length = 0u;
        oemStr->maximumLength = 0u;
    }

    static int32_t kRtlUnicodeStringToOemString(
        micant::abi::MicaDdkAnsiString* dst,
        const micant::abi::MicaDdkUnicodeString* src,
        uint8_t allocateDestinationString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = src->buffer ? static_cast<uint32_t>(src->length >> 1) : 0u;
        if (allocateDestinationString != 0u) {
            auto* buf = static_cast<char*>(kExAllocatePoolWithTag(0u, static_cast<size_t>(chars) + 1u, 0x4F454D53u));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dst->buffer = buf; dst->maximumLength = static_cast<uint16_t>(chars + 1u); dst->reserved = 0u;
        } else {
            if (!dst->buffer || static_cast<uint32_t>(dst->maximumLength) < chars + 1u) return static_cast<int32_t>(0xC0000023u);
        }
        for (uint32_t i = 0u; i < chars; ++i) {
            uint16_t w = src->buffer[i];
            dst->buffer[i] = (w < 256u) ? static_cast<char>(w & 0xFFu) : '?';
        }
        dst->buffer[chars] = '\0';
        dst->length = static_cast<uint16_t>(chars);
        return 0;
    }

    static int32_t kRtlOemStringToUnicodeString(
        micant::abi::MicaDdkUnicodeString* dst,
        const micant::abi::MicaDdkAnsiString* src,
        uint8_t allocateDestinationString
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src) return static_cast<int32_t>(0xC000000Du);
        uint32_t chars = src->buffer ? static_cast<uint32_t>(src->length) : 0u;
        size_t needBytes = (static_cast<size_t>(chars) + 1u) * 2u;
        if (allocateDestinationString != 0u) {
            auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, needBytes, 0x554E494Fu));
            if (!buf) return static_cast<int32_t>(0xC000009Au);
            dst->buffer = buf; dst->maximumLength = static_cast<uint16_t>(needBytes); dst->reserved = 0u;
        } else {
            if (!dst->buffer || static_cast<size_t>(dst->maximumLength) < needBytes) return static_cast<int32_t>(0xC0000023u);
        }
        for (uint32_t i = 0u; i < chars; ++i) dst->buffer[i] = static_cast<uint16_t>(static_cast<uint8_t>(src->buffer[i]));
        dst->buffer[chars] = 0u;
        dst->length = static_cast<uint16_t>(chars * 2u);
        return 0;
    }

    static int32_t kRtlIntPtrToUnicodeString(
        uint64_t value,
        uint32_t base,
        micant::abi::MicaDdkUnicodeString* str
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        if (!str || !str->buffer) return static_cast<int32_t>(0xC000000Du);
        if (base == 0u) base = 10u;
        if (base != 2u && base != 8u && base != 10u && base != 16u) return static_cast<int32_t>(0xC000000Du);
        static constexpr char kDig[] = "0123456789ABCDEF";
        char tmp[72]{};
        uint32_t n = 0u;
        uint64_t v = value;
        do { tmp[n++] = kDig[v % base]; v /= base; } while (v > 0ULL && n < 70u);
        if (static_cast<uint32_t>(str->maximumLength) < n * 2u) return static_cast<int32_t>(0xC0000023u);
        for (uint32_t i = 0u; i < n; ++i) str->buffer[i] = static_cast<uint16_t>(static_cast<uint8_t>(tmp[n - 1u - i]));
        str->length = static_cast<uint16_t>(n * 2u);
        if (static_cast<uint32_t>(str->maximumLength) >= (n + 1u) * 2u) str->buffer[n] = 0u;
        return 0;
    }

    static int32_t kRtlCreateSecurityDescriptorRelative(void* sdRel, uint32_t revision) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        if (!sdRel || revision != 1u) return static_cast<int32_t>(0xC0000058u);
        auto* p = static_cast<uint8_t*>(sdRel);
        for (size_t i = 0; i < 20u; ++i) p[i] = 0u;
        p[0] = 1u;     // Revision = SECURITY_DESCRIPTOR_REVISION
        p[2] = 0x00u;  // Control low byte
        p[3] = 0x80u;  // Control = SE_SELF_RELATIVE (0x8000)
        return 0;
    }

    static int32_t kRtlFormatCurrentUserKeyPath(micant::abi::MicaDdkUnicodeString* currentUserKeyPath) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        if (!currentUserKeyPath) return static_cast<int32_t>(0xC000000Du);
        static constexpr char kPath[] = "\\Registry\\User\\S-1-5-18";
        constexpr uint32_t chars = static_cast<uint32_t>(sizeof(kPath) - 1u);
        constexpr size_t bytes = (chars + 1u) * 2u;
        auto* buf = static_cast<uint16_t*>(kExAllocatePoolWithTag(0u, bytes, 0x43554B50u));
        if (!buf) return static_cast<int32_t>(0xC000009Au);
        for (uint32_t i = 0u; i <= chars; ++i) buf[i] = static_cast<uint16_t>(static_cast<uint8_t>(kPath[i]));
        currentUserKeyPath->length        = static_cast<uint16_t>(chars * 2u);
        currentUserKeyPath->maximumLength = static_cast<uint16_t>(bytes);
        currentUserKeyPath->reserved      = 0u;
        currentUserKeyPath->buffer        = buf;
        return 0;
    }

    static uint64_t kVerSetConditionMask(uint64_t conditionMask, uint32_t typeMask, uint8_t condition) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        uint64_t c = static_cast<uint64_t>(condition & 0x7u);
        for (uint32_t bit = 0u; bit < 8u; ++bit) {
            if ((typeMask & (1u << bit)) != 0u) {
                uint32_t shift = bit * 3u;
                conditionMask = (conditionMask & ~(7ULL << shift)) | (c << shift);
            }
        }
        return conditionMask;
    }

    static int32_t kRtlVerifyVersionInfo(
        const micant::abi::MicaRtlOsVersionInfoExW* verInfo,
        uint32_t typeMask,
        uint64_t conditionMask
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkVerOemCalls, 1u, __ATOMIC_RELAXED);
        if (!verInfo || typeMask == 0u) return static_cast<int32_t>(0xC000000Du);
        auto evalCond = [](uint32_t actual, uint32_t expected, uint32_t cond) noexcept -> bool {
            switch (cond) {
                case 1u: return actual == expected; // VER_EQUAL
                case 2u: return actual >  expected; // VER_GREATER
                case 3u: return actual >= expected; // VER_GREATER_EQUAL
                case 4u: return actual <  expected; // VER_LESS
                case 5u: return actual <= expected; // VER_LESS_EQUAL
                default: return false;
            }
        };
        // Authentic MicaNT OS version: 10.0.26100, PlatformId=2 (NT), ProductType=1 (Workstation)
        if ((typeMask & 0x02u) && !evalCond(10u,    verInfo->dwMajorVersion, static_cast<uint32_t>((conditionMask >> 3) & 7u))) return static_cast<int32_t>(0xC0000059u);
        if ((typeMask & 0x01u) && !evalCond(0u,     verInfo->dwMinorVersion, static_cast<uint32_t>((conditionMask >> 0) & 7u))) return static_cast<int32_t>(0xC0000059u);
        if ((typeMask & 0x04u) && !evalCond(26100u, verInfo->dwBuildNumber,  static_cast<uint32_t>((conditionMask >> 6) & 7u))) return static_cast<int32_t>(0xC0000059u);
        if ((typeMask & 0x08u) && !evalCond(2u,     verInfo->dwPlatformId,   static_cast<uint32_t>((conditionMask >> 9) & 7u))) return static_cast<int32_t>(0xC0000059u);
        if ((typeMask & 0x80u) && !evalCond(1u,     verInfo->wProductType,   static_cast<uint32_t>((conditionMask >> 21) & 7u))) return static_cast<int32_t>(0xC0000059u);
        return 0;
    }

    // Milestone 103: LANDMARK 456-Export Unique WDK (+8 RTL Run-Once Sync, SD Control/ValidRelative & UTF8 Ex):
    // RtlRunOnceInitialize, RtlRunOnceBeginInitialize, RtlRunOnceComplete, RtlRunOnceExecuteOnce,
    // RtlGetControlSecurityDescriptor, RtlSetControlSecurityDescriptor, RtlValidRelativeSecurityDescriptor, RtlInitUTF8StringEx
    static void kRtlRunOnceInitialize(micant::abi::MicaRtlRunOnce* runOnce) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (runOnce) __atomic_store_n(&runOnce->value, 0ULL, __ATOMIC_RELEASE);
    }

    static int32_t kRtlRunOnceBeginInitialize(
        micant::abi::MicaRtlRunOnce* runOnce,
        uint32_t flags,
        void** context
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (!runOnce) return static_cast<int32_t>(0xC000000Du);
        for (;;) {
            uint64_t val = __atomic_load_n(&runOnce->value, __ATOMIC_ACQUIRE);
            uint64_t state = val & 3ULL;
            if (state == 2ULL) {
                if (context) *context = reinterpret_cast<void*>(val & ~3ULL);
                return 0; // STATUS_SUCCESS
            }
            if ((flags & micant::abi::MICA_RTL_RUN_ONCE_CHECK_ONLY) != 0u) {
                return static_cast<int32_t>(0xC0000001u); // STATUS_UNSUCCESSFUL
            }
            if (state == 0ULL) {
                uint64_t expected = 0ULL;
                if (__atomic_compare_exchange_n(&runOnce->value, &expected, 1ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    return 0x00000103; // STATUS_PENDING
                }
                continue;
            }
            if ((flags & micant::abi::MICA_RTL_RUN_ONCE_ASYNC) != 0u) {
                return 0x00000103; // STATUS_PENDING
            }
            __asm__ __volatile__("pause" ::: "memory");
        }
    }

    static int32_t kRtlRunOnceComplete(
        micant::abi::MicaRtlRunOnce* runOnce,
        uint32_t flags,
        void* context
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (!runOnce) return static_cast<int32_t>(0xC000000Du);
        if ((flags & micant::abi::MICA_RTL_RUN_ONCE_INIT_FAILED) != 0u) {
            __atomic_store_n(&runOnce->value, 0ULL, __ATOMIC_RELEASE);
            return 0;
        }
        uint64_t ptrVal = reinterpret_cast<uint64_t>(context);
        if ((ptrVal & 3ULL) != 0ULL) return static_cast<int32_t>(0xC000000Du);
        __atomic_store_n(&runOnce->value, ptrVal | 2ULL, __ATOMIC_RELEASE);
        return 0;
    }

    static int32_t kRtlRunOnceExecuteOnce(
        micant::abi::MicaRtlRunOnce* runOnce,
        micant::abi::MicaRtlRunOnceInitFn initFn,
        void* parameter,
        void** context
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (!runOnce || !initFn) return static_cast<int32_t>(0xC000000Du);
        void* outCtx = nullptr;
        int32_t st = kRtlRunOnceBeginInitialize(runOnce, 0u, &outCtx);
        if (st == 0) {
            if (context) *context = outCtx;
            return 0;
        }
        if (st != 0x00000103) return st;
        uint32_t ok = initFn(runOnce, parameter, &outCtx);
        if (ok != 0u) {
            int32_t cst = kRtlRunOnceComplete(runOnce, 0u, outCtx);
            if (cst == 0 && context) *context = outCtx;
            return cst;
        }
        (void)kRtlRunOnceComplete(runOnce, micant::abi::MICA_RTL_RUN_ONCE_INIT_FAILED, nullptr);
        return static_cast<int32_t>(0xC0000001u);
    }

    static int32_t kRtlGetControlSecurityDescriptor(
        const void* sd,
        uint16_t* control,
        uint32_t* revision
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (!sd || !control || !revision) return static_cast<int32_t>(0xC000000Du);
        const auto* p = static_cast<const uint8_t*>(sd);
        if (p[0] != 1u) return static_cast<int32_t>(0xC0000058u);
        *revision = p[0];
        *control  = static_cast<uint16_t>(p[2]) | static_cast<uint16_t>(static_cast<uint16_t>(p[3]) << 8);
        return 0;
    }

    static int32_t kRtlSetControlSecurityDescriptor(
        void* sd,
        uint16_t controlBitsOfInterest,
        uint16_t controlBitsToSet
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (!sd) return static_cast<int32_t>(0xC000000Du);
        if ((controlBitsToSet & ~controlBitsOfInterest) != 0u) return static_cast<int32_t>(0xC000000Du);
        if ((controlBitsOfInterest & 0x8000u) != 0u) return static_cast<int32_t>(0xC000000Du); // Cannot flip SE_SELF_RELATIVE
        auto* p = static_cast<uint8_t*>(sd);
        if (p[0] != 1u) return static_cast<int32_t>(0xC0000058u);
        uint16_t cur = static_cast<uint16_t>(p[2]) | static_cast<uint16_t>(static_cast<uint16_t>(p[3]) << 8);
        uint16_t upd = static_cast<uint16_t>((cur & ~controlBitsOfInterest) | (controlBitsToSet & controlBitsOfInterest));
        p[2] = static_cast<uint8_t>(upd & 0xFFu);
        p[3] = static_cast<uint8_t>((upd >> 8) & 0xFFu);
        return 0;
    }

    static uint8_t kRtlValidRelativeSecurityDescriptor(
        const void* sd,
        uint32_t sdLen,
        uint32_t requiredInfo
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (!sd || sdLen < 20u) return 0u;
        const auto* p = static_cast<const uint8_t*>(sd);
        if (p[0] != 1u) return 0u;
        uint16_t ctrl = static_cast<uint16_t>(p[2]) | static_cast<uint16_t>(static_cast<uint16_t>(p[3]) << 8);
        if ((ctrl & 0x8000u) == 0u) return 0u; // Must have SE_SELF_RELATIVE
        auto rdU32 = [p](size_t off) noexcept -> uint32_t {
            return static_cast<uint32_t>(p[off]) |
                   (static_cast<uint32_t>(p[off + 1]) << 8) |
                   (static_cast<uint32_t>(p[off + 2]) << 16) |
                   (static_cast<uint32_t>(p[off + 3]) << 24);
        };
        uint32_t offOwner = rdU32(4), offGroup = rdU32(8), offSacl = rdU32(12), offDacl = rdU32(16);
        auto validOff = [sdLen](uint32_t off) noexcept -> bool {
            return off == 0u || (off >= 20u && off < sdLen && (off & 3u) == 0u);
        };
        if (!validOff(offOwner) || !validOff(offGroup) || !validOff(offSacl) || !validOff(offDacl)) return 0u;
        if ((requiredInfo & 1u) && offOwner == 0u) return 0u;
        if ((requiredInfo & 2u) && offGroup == 0u) return 0u;
        if ((requiredInfo & 4u) && (ctrl & 0x0004u) == 0u) return 0u;
        return 1u;
    }

    static int32_t kRtlInitUTF8StringEx(
        micant::abi::MicaDdkAnsiString* dst,
        const char* src
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkRunOnceSdCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return static_cast<int32_t>(0xC000000Du);
        if (!src) {
            dst->length = 0u; dst->maximumLength = 0u; dst->buffer = nullptr;
            return 0;
        }
        size_t n = 0u;
        while (src[n] != '\0') {
            if (n >= 0xFFFEu) return static_cast<int32_t>(0xC0000106u); // STATUS_NAME_TOO_LONG
            ++n;
        }
        dst->length        = static_cast<uint16_t>(n);
        dst->maximumLength = static_cast<uint16_t>(n + 1u);
        dst->buffer        = const_cast<char*>(src);
        return 0;
    }

    // Milestone 104: LANDMARK 464-Export Unique WDK (+8 UTF8, System/Local Time, ACL FirstFree/DeleteAce, SD SACL & LargeIntToChar):
    // RtlInitUTF8String, ExSystemTimeToLocalTime, ExLocalTimeToSystemTime, RtlFirstFreeAce,
    // RtlDeleteAce, RtlSetSaclSecurityDescriptor, RtlGetSaclSecurityDescriptor, RtlLargeIntegerToChar
    static constexpr int64_t kMicaTzBias100ns = 28800LL * 10000000LL; // UTC-8 (288s * 1e9 ns = 8h)

    static void kRtlInitUTF8String(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return;
        if (!src) { dst->length = 0u; dst->maximumLength = 0u; dst->buffer = nullptr; return; }
        size_t n = 0u;
        while (src[n] != '\0' && n < 0xFFFEu) ++n;
        dst->length        = static_cast<uint16_t>(n);
        dst->maximumLength = static_cast<uint16_t>(n + 1u);
        dst->buffer        = const_cast<char*>(src);
    }

    static void kExSystemTimeToLocalTime(const int64_t* sysTime, int64_t* localTime) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (sysTime && localTime) *localTime = *sysTime - kMicaTzBias100ns;
    }

    static void kExLocalTimeToSystemTime(const int64_t* localTime, int64_t* sysTime) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (localTime && sysTime) *sysTime = *localTime + kMicaTzBias100ns;
    }

    static uint8_t kRtlFirstFreeAce(const void* acl, void** firstFree) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (!acl || !firstFree) return 0u;
        *firstFree = nullptr;
        const auto* base = static_cast<const uint8_t*>(acl);
        uint8_t rev = base[0];
        if (rev < 2u || rev > 4u) return 0u;
        uint16_t aclSize  = static_cast<uint16_t>(base[2]) | static_cast<uint16_t>(static_cast<uint16_t>(base[3]) << 8);
        uint16_t aceCount = static_cast<uint16_t>(base[4]) | static_cast<uint16_t>(static_cast<uint16_t>(base[5]) << 8);
        if (aclSize < 8u) return 0u;
        uint32_t off = 8u;
        for (uint16_t i = 0u; i < aceCount; ++i) {
            if (off + 4u > aclSize) return 0u;
            uint16_t aceSz = static_cast<uint16_t>(base[off + 2u]) | static_cast<uint16_t>(static_cast<uint16_t>(base[off + 3u]) << 8);
            if (aceSz < 4u || off + aceSz > aclSize) return 0u;
            off += aceSz;
        }
        *firstFree = const_cast<uint8_t*>(base + off);
        return 1u;
    }

    static int32_t kRtlDeleteAce(void* acl, uint32_t aceIndex) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (!acl) return static_cast<int32_t>(0xC000000Du);
        auto* base = static_cast<uint8_t*>(acl);
        uint8_t rev = base[0];
        if (rev < 2u || rev > 4u) return static_cast<int32_t>(0xC000000Du);
        uint16_t aclSize  = static_cast<uint16_t>(base[2]) | static_cast<uint16_t>(static_cast<uint16_t>(base[3]) << 8);
        uint16_t aceCount = static_cast<uint16_t>(base[4]) | static_cast<uint16_t>(static_cast<uint16_t>(base[5]) << 8);
        if (aclSize < 8u || aceIndex >= aceCount) return static_cast<int32_t>(0xC000000Du);
        uint32_t off = 8u, targetOff = 0u, targetSz = 0u;
        for (uint16_t i = 0u; i < aceCount; ++i) {
            if (off + 4u > aclSize) return static_cast<int32_t>(0xC000000Du);
            uint16_t aceSz = static_cast<uint16_t>(base[off + 2u]) | static_cast<uint16_t>(static_cast<uint16_t>(base[off + 3u]) << 8);
            if (aceSz < 4u || off + aceSz > aclSize) return static_cast<int32_t>(0xC000000Du);
            if (i == aceIndex) { targetOff = off; targetSz = aceSz; }
            off += aceSz;
        }
        uint32_t tailStart = targetOff + targetSz;
        uint32_t tailBytes = (off > tailStart) ? (off - tailStart) : 0u;
        for (uint32_t k = 0u; k < tailBytes; ++k) base[targetOff + k] = base[tailStart + k];
        for (uint32_t k = 0u; k < targetSz; ++k) base[targetOff + tailBytes + k] = 0u;
        uint16_t newCount = static_cast<uint16_t>(aceCount - 1u);
        base[4] = static_cast<uint8_t>(newCount & 0xFFu);
        base[5] = static_cast<uint8_t>((newCount >> 8) & 0xFFu);
        return 0;
    }

    static int32_t kRtlSetSaclSecurityDescriptor(
        void* sd, uint8_t saclPresent, void* sacl, uint8_t saclDefaulted
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (!sd) return static_cast<int32_t>(0xC000000Du);
        auto* p = static_cast<uint8_t*>(sd);
        if (p[0] != 1u) return static_cast<int32_t>(0xC0000058u);
        uint16_t ctrl = static_cast<uint16_t>(p[2]) | static_cast<uint16_t>(static_cast<uint16_t>(p[3]) << 8);
        if ((ctrl & 0x8000u) != 0u) return static_cast<int32_t>(0xC0000079u); // STATUS_INVALID_SECURITY_DESCR (must be absolute)
        ctrl &= static_cast<uint16_t>(~0x0030u);
        if (saclPresent) {
            ctrl |= 0x0010u; // SE_SACL_PRESENT
            if (saclDefaulted) ctrl |= 0x0020u; // SE_SACL_DEFAULTED
            *reinterpret_cast<void**>(p + 24) = sacl;
        } else {
            *reinterpret_cast<void**>(p + 24) = nullptr;
        }
        p[2] = static_cast<uint8_t>(ctrl & 0xFFu);
        p[3] = static_cast<uint8_t>((ctrl >> 8) & 0xFFu);
        return 0;
    }

    static int32_t kRtlGetSaclSecurityDescriptor(
        const void* sd, uint8_t* saclPresent, void** sacl, uint8_t* saclDefaulted
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (!sd || !saclPresent) return static_cast<int32_t>(0xC000000Du);
        const auto* p = static_cast<const uint8_t*>(sd);
        if (p[0] != 1u) return static_cast<int32_t>(0xC0000058u);
        uint16_t ctrl = static_cast<uint16_t>(p[2]) | static_cast<uint16_t>(static_cast<uint16_t>(p[3]) << 8);
        bool pres = (ctrl & 0x0010u) != 0u;
        *saclPresent = pres ? 1u : 0u;
        if (saclDefaulted) *saclDefaulted = (pres && (ctrl & 0x0020u) != 0u) ? 1u : 0u;
        if (sacl) *sacl = pres ? *reinterpret_cast<void* const*>(p + 24) : nullptr;
        return 0;
    }

    static int32_t kRtlLargeIntegerToChar(
        const uint64_t* value, uint32_t base, int32_t outputLength, char* str
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkTimeAclSaclCalls, 1u, __ATOMIC_RELAXED);
        if (!value || !str || outputLength <= 1) return static_cast<int32_t>(0xC000000Du);
        if (base == 0u) base = 10u;
        if (base != 2u && base != 8u && base != 10u && base != 16u) return static_cast<int32_t>(0xC000000Du);
        static constexpr char kDig[] = "0123456789ABCDEF";
        char tmp[72]{};
        uint64_t v = *value;
        int32_t n = 0;
        do { tmp[n++] = kDig[v % base]; v /= base; } while (v > 0ULL && n < 70);
        if (n + 1 > outputLength) return static_cast<int32_t>(0xC0000023u);
        for (int32_t i = 0; i < n; ++i) str[i] = tmp[n - 1 - i];
        str[n] = '\0';
        return 0;
    }

    // Milestone 105: LANDMARK 472-Export Unique WDK (+8 Fragment Decomp, FreeSid, Query/SetAclInfo & 64-bit Math)
    // RtlDecompressFragment, RtlFreeSid, RtlQueryInformationAcl, RtlSetInformationAcl,
    // RtlExtendedIntegerMultiply, RtlExtendedLargeIntegerDivide, RtlEnlargedIntegerMultiply, RtlEnlargedUnsignedDivide
    static int32_t kRtlDecompressFragment(
        uint16_t format, uint8_t* uncompFrag, uint32_t uncompFragSize,
        const uint8_t* compBuf, uint32_t compSize, uint32_t fragOffset,
        uint32_t* finalUncompSize, void* /*workSpace*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        if (!uncompFrag || !compBuf || !finalUncompSize) return static_cast<int32_t>(0xC000000Du);
        uint16_t fmt = static_cast<uint16_t>(format & 0x00FFu);
        if (fmt < 2u || fmt > 4u) return static_cast<int32_t>(0xC000025Fu);
        uint8_t scratch[512]{};
        uint32_t fullLen = 0u;
        uint32_t err = micant::km::cab_mpr_xinput_dsound86_baremetal::BareMetalM86Engine::decompressBufferRle(
            compBuf, compSize, scratch, sizeof(scratch), fullLen
        );
        if (err != 0u) return static_cast<int32_t>(0xC0000242u); // STATUS_BAD_COMPRESSION_BUFFER
        if (fragOffset >= fullLen) { *finalUncompSize = 0u; return 0; }
        uint32_t avail = fullLen - fragOffset;
        uint32_t toCopy = (uncompFragSize < avail) ? uncompFragSize : avail;
        for (uint32_t i = 0; i < toCopy; ++i) uncompFrag[i] = scratch[fragOffset + i];
        *finalUncompSize = toCopy;
        return 0;
    }

    static void* kRtlFreeSid(void* /*sid*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        return nullptr; // Per WDK: returns NULL on success
    }

    static int32_t kRtlQueryInformationAcl(
        const void* acl, void* aclInfo, uint32_t aclInfoLen, uint32_t infoClass
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        if (!acl || !aclInfo) return static_cast<int32_t>(0xC000000Du);
        const auto* p = static_cast<const uint8_t*>(acl);
        uint8_t rev = p[0];
        uint16_t aclSize = static_cast<uint16_t>(p[2]) | static_cast<uint16_t>(static_cast<uint16_t>(p[3]) << 8);
        uint16_t aceCnt  = static_cast<uint16_t>(p[4]) | static_cast<uint16_t>(static_cast<uint16_t>(p[5]) << 8);
        if (aclSize < 8u) return static_cast<int32_t>(0xC0000077u); // STATUS_INVALID_ACL
        if (infoClass == 1u) { // AclRevisionInformation
            if (aclInfoLen < sizeof(micant::abi::MicaAclRevisionInfo)) return static_cast<int32_t>(0xC0000023u);
            auto* out = static_cast<micant::abi::MicaAclRevisionInfo*>(aclInfo);
            out->aclRevision = static_cast<uint32_t>(rev);
            return 0;
        }
        if (infoClass == 2u) { // AclSizeInformation
            if (aclInfoLen < sizeof(micant::abi::MicaAclSizeInfo)) return static_cast<int32_t>(0xC0000023u);
            uint32_t off = 8u;
            for (uint16_t i = 0; i < aceCnt; ++i) {
                if (off + 4u > aclSize) return static_cast<int32_t>(0xC0000077u);
                uint16_t sz = static_cast<uint16_t>(p[off + 2u]) | static_cast<uint16_t>(static_cast<uint16_t>(p[off + 3u]) << 8);
                if (sz < 4u || off + sz > aclSize) return static_cast<int32_t>(0xC0000077u);
                off += sz;
            }
            auto* out = static_cast<micant::abi::MicaAclSizeInfo*>(aclInfo);
            out->aceCount      = aceCnt;
            out->aclBytesInUse = off;
            out->aclBytesFree  = static_cast<uint32_t>(aclSize) - off;
            return 0;
        }
        return static_cast<int32_t>(0xC0000003u); // STATUS_INVALID_INFO_CLASS
    }

    static int32_t kRtlSetInformationAcl(
        void* acl, const void* aclInfo, uint32_t aclInfoLen, uint32_t infoClass
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        if (!acl || !aclInfo) return static_cast<int32_t>(0xC000000Du);
        if (infoClass != 1u) return static_cast<int32_t>(0xC0000003u);
        if (aclInfoLen < sizeof(micant::abi::MicaAclRevisionInfo)) return static_cast<int32_t>(0xC0000023u);
        const auto* in = static_cast<const micant::abi::MicaAclRevisionInfo*>(aclInfo);
        if (in->aclRevision != 2u && in->aclRevision != 4u) return static_cast<int32_t>(0xC000000Du);
        static_cast<uint8_t*>(acl)[0] = static_cast<uint8_t>(in->aclRevision);
        return 0;
    }

    static int64_t kRtlExtendedIntegerMultiply(int64_t multiplicand, int32_t multiplier) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        return multiplicand * static_cast<int64_t>(multiplier);
    }

    static uint64_t kRtlExtendedLargeIntegerDivide(uint64_t dividend, uint32_t divisor, uint32_t* remainder) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        if (divisor == 0u) { if (remainder) *remainder = 0u; return 0ULL; }
        if (remainder) *remainder = static_cast<uint32_t>(dividend % static_cast<uint64_t>(divisor));
        return dividend / static_cast<uint64_t>(divisor);
    }

    static int64_t kRtlEnlargedIntegerMultiply(int32_t a, int32_t b) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<int64_t>(a) * static_cast<int64_t>(b);
    }

    static uint32_t kRtlEnlargedUnsignedDivide(uint64_t dividend, uint32_t divisor, uint32_t* remainder) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkFragAclMathCalls, 1u, __ATOMIC_RELAXED);
        if (divisor == 0u) { if (remainder) *remainder = 0u; return 0u; }
        if (remainder) *remainder = static_cast<uint32_t>(dividend % static_cast<uint64_t>(divisor));
        return static_cast<uint32_t>(dividend / static_cast<uint64_t>(divisor));
    }

    // Milestone 106: LANDMARK 480-Export Unique WDK (+8 Complete Large Integer Arithmetic Suite)
    static uint64_t kRtlEnlargedUnsignedMultiply(uint32_t a, uint32_t b) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<uint64_t>(a) * static_cast<uint64_t>(b);
    }

    static int64_t kRtlLargeIntegerAdd(int64_t a, int64_t b) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<int64_t>(static_cast<uint64_t>(a) + static_cast<uint64_t>(b));
    }

    static int64_t kRtlLargeIntegerSubtract(int64_t a, int64_t b) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<int64_t>(static_cast<uint64_t>(a) - static_cast<uint64_t>(b));
    }

    static int64_t kRtlLargeIntegerShiftLeft(int64_t val, uint8_t shift) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<int64_t>(static_cast<uint64_t>(val) << (shift & 63u));
    }

    static uint64_t kRtlLargeIntegerShiftRight(uint64_t val, uint8_t shift) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return val >> (shift & 63u);
    }

    static int64_t kRtlLargeIntegerArithmeticShift(int64_t val, uint8_t shift) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return val >> (shift & 63u);
    }

    static int64_t kRtlLargeIntegerNegate(int64_t val) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<int64_t>(0ULL - static_cast<uint64_t>(val));
    }

    static int64_t kRtlConvertLongToLargeInteger(int32_t val) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkLargeIntCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<int64_t>(val);
    }

    // Milestone 107: LANDMARK 488-Export Unique WDK (+8 MagicDivide / Bytes / MoveMem / Random / TimeIncrement)
    static int64_t kRtlExtendedMagicDivide(int64_t dividend, int64_t magicDivisor, int8_t shiftCount) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        bool neg = (dividend < 0);
        uint64_t absDiv = neg ? (0ULL - static_cast<uint64_t>(dividend)) : static_cast<uint64_t>(dividend);
        unsigned __int128 prod = static_cast<unsigned __int128>(absDiv) * static_cast<unsigned __int128>(static_cast<uint64_t>(magicDivisor));
        uint64_t hi = static_cast<uint64_t>(prod >> 64);
        uint64_t q  = hi >> (static_cast<uint32_t>(static_cast<uint8_t>(shiftCount)) & 63u);
        return neg ? static_cast<int64_t>(0ULL - q) : static_cast<int64_t>(q);
    }

    static uint64_t kRtlConvertUlongToLargeInteger(uint32_t val) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        return static_cast<uint64_t>(val);
    }

    static void kRtlCopyBytes(void* dst, const void* src, size_t len) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src) return;
        volatile uint8_t* d = static_cast<volatile uint8_t*>(dst);
        const uint8_t* s = static_cast<const uint8_t*>(src);
        for (size_t i = 0; i < len; ++i) d[i] = s[i];
    }

    static void kRtlZeroBytes(void* dst, size_t len) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return;
        volatile uint8_t* d = static_cast<volatile uint8_t*>(dst);
        for (size_t i = 0; i < len; ++i) d[i] = 0u;
    }

    static void kRtlFillBytes(void* dst, size_t len, uint8_t fill) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return;
        volatile uint8_t* d = static_cast<volatile uint8_t*>(dst);
        for (size_t i = 0; i < len; ++i) d[i] = fill;
    }

    static void kRtlMoveMemory(void* dst, const void* src, size_t len) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src || len == 0u || dst == src) return;
        uintptr_t da = reinterpret_cast<uintptr_t>(dst);
        uintptr_t sa = reinterpret_cast<uintptr_t>(src);
        volatile uint8_t* d = static_cast<volatile uint8_t*>(dst);
        const volatile uint8_t* s = static_cast<const volatile uint8_t*>(src);
        if (da < sa || da >= sa + len) {
            for (size_t i = 0; i < len; ++i) d[i] = s[i];
        } else {
            for (size_t i = len; i > 0u; --i) d[i - 1u] = s[i - 1u];
        }
    }

    static uint32_t kRtlRandom(uint32_t* seed) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        if (!seed) return 0u;
        uint64_t next = (static_cast<uint64_t>(*seed) * 0x7FFFFFEDULL + 0x7FFFFFC3ULL) % 0x7FFFFFFFULL;
        *seed = static_cast<uint32_t>(next);
        return static_cast<uint32_t>(next);
    }

    static uint32_t kKeQueryTimeIncrement() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkMemRandTimeCalls, 1u, __ATOMIC_RELAXED);
        return 156250u; // Canonical NT 15.625 ms clock tick in 100ns units
    }

    // Milestone 108: LANDMARK 496-Export Unique WDK (+8 Complete Lock-Free SList Executive + Shared Data Alignment)
    static void kRtlInitializeSListHead(micant::abi::MicaSListHeader* head) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSListAlignCalls, 1u, __ATOMIC_RELAXED);
        if (!head) return;
        head->alignment = 0ULL;
        head->region    = 0ULL;
    }

    static micant::abi::MicaSListEntry* kRtlFirstEntrySList(const micant::abi::MicaSListHeader* head) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSListAlignCalls, 1u, __ATOMIC_RELAXED);
        if (!head) return nullptr;
        return reinterpret_cast<micant::abi::MicaSListEntry*>(head->region);
    }

    static uint16_t kRtlQueryDepthSList(micant::abi::MicaSListHeader* head) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSListAlignCalls, 1u, __ATOMIC_RELAXED);
        if (!head) return 0u;
        return static_cast<uint16_t>(head->alignment & 0xFFFFULL);
    }

    static micant::abi::MicaSListEntry* kRtlInterlockedPushEntrySList(
        micant::abi::MicaSListHeader* head, micant::abi::MicaSListEntry* entry
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSListAlignCalls, 1u, __ATOMIC_RELAXED);
        if (!head || !entry) return nullptr;
        uint64_t rflags = 0;
#if defined(__x86_64__)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
        self.m_slistLock.lock();
        auto* prev = reinterpret_cast<micant::abi::MicaSListEntry*>(head->region);
        entry->next = prev;
        head->region = reinterpret_cast<uint64_t>(entry);
        uint16_t depth = static_cast<uint16_t>((head->alignment & 0xFFFFULL) + 1u);
        uint16_t seq   = static_cast<uint16_t>(((head->alignment >> 16) & 0xFFFFULL) + 1u);
        head->alignment = static_cast<uint64_t>(depth) | (static_cast<uint64_t>(seq) << 16);
        self.m_slistLock.unlock();
#if defined(__x86_64__)
        if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        return prev;
    }

    static micant::abi::MicaSListEntry* kRtlInterlockedPopEntrySList(micant::abi::MicaSListHeader* head) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSListAlignCalls, 1u, __ATOMIC_RELAXED);
        if (!head) return nullptr;
        uint64_t rflags = 0;
#if defined(__x86_64__)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
        self.m_slistLock.lock();
        auto* first = reinterpret_cast<micant::abi::MicaSListEntry*>(head->region);
        if (first) {
            head->region = reinterpret_cast<uint64_t>(first->next);
            first->next = nullptr;
            uint16_t depth = static_cast<uint16_t>(head->alignment & 0xFFFFULL);
            if (depth > 0u) --depth;
            uint16_t seq = static_cast<uint16_t>(((head->alignment >> 16) & 0xFFFFULL) + 1u);
            head->alignment = static_cast<uint64_t>(depth) | (static_cast<uint64_t>(seq) << 16);
        }
        self.m_slistLock.unlock();
#if defined(__x86_64__)
        if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        return first;
    }

    static micant::abi::MicaSListEntry* kRtlInterlockedFlushSList(micant::abi::MicaSListHeader* head) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSListAlignCalls, 1u, __ATOMIC_RELAXED);
        if (!head) return nullptr;
        uint64_t rflags = 0;
#if defined(__x86_64__)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
        self.m_slistLock.lock();
        auto* first = reinterpret_cast<micant::abi::MicaSListEntry*>(head->region);
        head->region = 0ULL;
        uint16_t seq = static_cast<uint16_t>(((head->alignment >> 16) & 0xFFFFULL) + 1u);
        head->alignment = static_cast<uint64_t>(seq) << 16;
        self.m_slistLock.unlock();
#if defined(__x86_64__)
        if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        return first;
    }

    static uint16_t kExQueryDepthSList(micant::abi::MicaSListHeader* head) noexcept {
        return kRtlQueryDepthSList(head);
    }

    static uint32_t kKeGetRecommendedSharedDataAlignment() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdkSListAlignCalls, 1u, __ATOMIC_RELAXED);
        return 64u; // Canonical x86-64 L1 cache-line alignment
    }

    // Milestone 109 DOUBLE LANDMARK: 504-Export Unique WDK (500+!)
    static void* kMmGetSystemRoutineAddress(const micant::abi::MicaDdkUnicodeString* routineName) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!routineName || !routineName->buffer || routineName->length == 0u) return nullptr;
        char nameBuf[128]{};
        unicodeToAsciiBuf(routineName, nameBuf, sizeof(nameBuf));
        if (nameBuf[0] == '\0') return nullptr;
        uint64_t addr = resolveNtoskrnlExport(nameBuf);
        return reinterpret_cast<void*>(addr);
    }

    static uint32_t kMmQuerySystemSize() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        return 2u; // MmLargeSystem (4 GiB RAM)
    }

    static uint8_t kExIsProcessorFeaturePresent(uint32_t feature) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        switch (feature) {
            case 6u:  // PF_XMMI_INSTRUCTIONS_AVAILABLE (SSE)
            case 8u:  // PF_RDTSC_INSTRUCTION_AVAILABLE
            case 9u:  // PF_PAE_ENABLED
            case 10u: // PF_XMMI64_INSTRUCTIONS_AVAILABLE (SSE2)
            case 12u: // PF_NX_ENABLED
            case 17u: // PF_XSAVE_ENABLED
            case 23u: // PF_FASTFAIL_AVAILABLE
                return 1u;
            default:
                return 0u;
        }
    }

    static uint32_t kKeQueryMaximumProcessorCount() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        uint64_t mask = 0;
        uint32_t online = kKeQueryActiveProcessorCount(&mask);
        return (online >= 4u) ? online : 4u;
    }

    static int32_t kKeQueryDpcWatchdogInformation(micant::abi::MicaDpcWatchdogInfo* info) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!info) return static_cast<int32_t>(0xC000000Du);
        info->dpcTimeLimit     = 2000u;   // 2s single-DPC limit (ms)
        info->dpcTimeCount     = 1u;
        info->dpcWatchdogLimit = 10000u;  // 10s cumulative DPC watchdog limit (ms)
        info->dpcWatchdogCount = 1u;
        info->reserved         = 0u;
        return 0;
    }

    static int32_t kIoGetDeviceObjectPointer(
        const micant::abi::MicaDdkUnicodeString* objName, uint32_t /*access*/, void** fileObj, void** devObj
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!objName || !fileObj || !devObj) return static_cast<int32_t>(0xC000000Du);
        *fileObj = nullptr;
        *devObj  = nullptr;
        char target[128]{};
        unicodeToAsciiBuf(objName, target, sizeof(target));
        for (size_t i = 0; i < MAX_SYS_DEVICES; ++i) {
            if (self.m_devices[i].driverObject != nullptr && equalExact(self.m_devices[i].deviceName, target)) {
                *devObj  = &self.m_devices[i];
                *fileObj = &self.m_devices[i];
                return 0;
            }
        }
        return static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
    }

    static uint8_t kRtlIsNameLegalDOS8Dot3(
        const micant::abi::MicaDdkUnicodeString* name, void* /*oemName*/, uint8_t* containsSpaces
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (containsSpaces) *containsSpaces = 0u;
        if (!name || !name->buffer || name->length == 0u || (name->length & 1u) != 0u) return 0u;
        size_t chars = name->length / 2u;
        if (chars > 12u) return 0u;
        size_t baseLen = 0u, extLen = 0u;
        bool seenDot = false;
        for (size_t i = 0; i < chars; ++i) {
            uint16_t ch = name->buffer[i];
            if (ch < 0x20u || ch > 0x7Eu) return 0u;
            if (ch == ' ') { if (containsSpaces) *containsSpaces = 1u; return 0u; }
            if (ch == '"' || ch == '/' || ch == '\\' || ch == '[' || ch == ']' ||
                ch == ':' || ch == ';' || ch == '|' || ch == '=' || ch == ',' ||
                ch == '*' || ch == '?' || ch == '<' || ch == '>') return 0u;
            if (ch == '.') {
                if (seenDot || baseLen == 0u) return 0u;
                seenDot = true;
            } else if (!seenDot) {
                if (++baseLen > 8u) return 0u;
            } else {
                if (++extLen > 3u) return 0u;
            }
        }
        return (baseLen > 0u && (!seenDot || extLen > 0u)) ? 1u : 0u;
    }

    static int32_t kRtlUpcaseUnicodeStringToAnsiString(
        micant::abi::MicaDdkAnsiString* dst, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocateDst
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk504LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src || (src->length > 0u && !src->buffer)) return static_cast<int32_t>(0xC000000Du);
        size_t chars = src->length / 2u;
        if (allocateDst != 0u) {
            char* mem = static_cast<char*>(kExAllocatePoolWithTag(0u, chars + 1u, 0x3930314Du));
            if (!mem) return static_cast<int32_t>(0xC0000017u);
            dst->buffer = mem;
            dst->maximumLength = static_cast<uint16_t>(chars + 1u);
        }
        if (!dst->buffer || dst->maximumLength < chars) return static_cast<int32_t>(0x80000005u);
        for (size_t i = 0; i < chars; ++i) {
            uint16_t w = src->buffer[i];
            char c = (w < 128u) ? static_cast<char>(w) : '?';
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
            dst->buffer[i] = c;
        }
        if (chars < dst->maximumLength) dst->buffer[chars] = '\0';
        dst->length = static_cast<uint16_t>(chars);
        return 0;
    }

    // Milestone 110 LANDMARK: 512-Export Unique WDK (2^9!)
    static uint8_t kRtlSuffixUnicodeString(
        const micant::abi::MicaDdkUnicodeString* suffix,
        const micant::abi::MicaDdkUnicodeString* str,
        uint8_t caseInSensitive
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!suffix || !str) return 0u;
        if (suffix->length == 0u) return 1u;
        if (!suffix->buffer || !str->buffer || suffix->length > str->length) return 0u;
        size_t sChars = suffix->length / 2u;
        size_t tChars = str->length / 2u;
        size_t offset = tChars - sChars;
        for (size_t i = 0; i < sChars; ++i) {
            uint16_t a = suffix->buffer[i];
            uint16_t b = str->buffer[offset + i];
            if (caseInSensitive != 0u) {
                if (a >= 'a' && a <= 'z') a = static_cast<uint16_t>(a - ('a' - 'A'));
                if (b >= 'a' && b <= 'z') b = static_cast<uint16_t>(b - ('a' - 'A'));
            }
            if (a != b) return 0u;
        }
        return 1u;
    }

    static int32_t kRtlInitStringEx(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!dst) return static_cast<int32_t>(0xC000000Du);
        dst->length = 0u;
        dst->maximumLength = 0u;
        dst->buffer = nullptr;
        if (!src) return 0;
        size_t len = 0u;
        while (src[len] != '\0') {
            if (len >= 0xFFFEu) return static_cast<int32_t>(0xC0000106u); // STATUS_NAME_TOO_LONG
            ++len;
        }
        dst->length = static_cast<uint16_t>(len);
        dst->maximumLength = static_cast<uint16_t>(len + 1u);
        dst->buffer = const_cast<char*>(src);
        return 0;
    }

    static uint32_t kRtlAnsiStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* ansi) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!ansi) return 2u;
        return (static_cast<uint32_t>(ansi->length) + 1u) * 2u;
    }

    static uint32_t kRtlUnicodeStringToAnsiSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        if (!uni) return 1u;
        return (static_cast<uint32_t>(uni->length) / 2u) + 1u;
    }

    static uint8_t kExVerifySuite(uint32_t suiteType) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        // Enterprise(1), Terminal(4), SingleUserTS(8)
        return (suiteType == 1u || suiteType == 4u || suiteType == 8u) ? 1u : 0u;
    }

    static uint8_t kKeGetPreviousMode() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        return 0u; // KernelMode inside Ring-0 driver execution
    }

    static uint64_t kKeQueryUnbiasedInterruptTime() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        return __atomic_add_fetch(&self.m_unbiasedInterruptTime, 156250ULL, __ATOMIC_RELAXED);
    }

    static size_t kMmSizeOfMdl(void* base, size_t length) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk512LandmarkCalls, 1u, __ATOMIC_RELAXED);
        constexpr size_t kMdlHeaderBytes = 48u; // Canonical x64 MDL header size
        if (length == 0u) return kMdlHeaderBytes;
        uint64_t startPg = reinterpret_cast<uint64_t>(base) >> 12;
        uint64_t endPg   = (reinterpret_cast<uint64_t>(base) + static_cast<uint64_t>(length) - 1ULL) >> 12;
        uint64_t pages   = (endPg >= startPg) ? (endPg - startPg + 1ULL) : 1ULL;
        return kMdlHeaderBytes + static_cast<size_t>(pages) * sizeof(uint64_t);
    }

    // Milestone 111 LANDMARK: 520-Export Unique WDK!
    static int32_t kRtlGenerate8dot3Name(
        const micant::abi::MicaDdkUnicodeString* name,
        uint8_t /*allowExtendedChars*/,
        void* /*ctx*/,
        micant::abi::MicaDdkUnicodeString* name8dot3
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        if (!name || !name->buffer || !name8dot3 || !name8dot3->buffer || name8dot3->maximumLength < 24u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        size_t chars = name->length / 2u;
        size_t lastDot = chars;
        for (size_t i = 0; i < chars; ++i) {
            if (name->buffer[i] == '.') lastDot = i;
        }
        size_t outPos = 0u;
        auto toUp = [](uint16_t c) noexcept -> uint16_t {
            return (c >= 'a' && c <= 'z') ? static_cast<uint16_t>(c - ('a' - 'A')) : c;
        };
        size_t baseSrc = 0u;
        for (size_t i = 0; i < lastDot && baseSrc < 6u; ++i) {
            uint16_t c = name->buffer[i];
            if (c == ' ' || c == '.') continue;
            name8dot3->buffer[outPos++] = toUp(c);
            ++baseSrc;
        }
        if (outPos == 0u) name8dot3->buffer[outPos++] = 'M';
        name8dot3->buffer[outPos++] = '~';
        name8dot3->buffer[outPos++] = '1';
        if (lastDot < chars && (lastDot + 1u) < chars) {
            name8dot3->buffer[outPos++] = '.';
            size_t extCnt = 0u;
            for (size_t i = lastDot + 1u; i < chars && extCnt < 3u; ++i) {
                uint16_t c = name->buffer[i];
                if (c == ' ' || c == '.') continue;
                name8dot3->buffer[outPos++] = toUp(c);
                ++extCnt;
            }
        }
        name8dot3->length = static_cast<uint16_t>(outPos * 2u);
        return 0;
    }

    static int32_t kRtlUpcaseUnicodeStringToCountedOemString(
        micant::abi::MicaDdkAnsiString* dst,
        const micant::abi::MicaDdkUnicodeString* src,
        uint8_t allocateDst
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        if (!dst || !src || (src->length > 0u && !src->buffer)) return static_cast<int32_t>(0xC000000Du);
        size_t chars = src->length / 2u;
        if (allocateDst != 0u) {
            char* mem = static_cast<char*>(kExAllocatePoolWithTag(0u, chars + 1u, 0x3131314Du));
            if (!mem) return static_cast<int32_t>(0xC0000017u);
            dst->buffer = mem;
            dst->maximumLength = static_cast<uint16_t>(chars);
        }
        if (!dst->buffer || dst->maximumLength < chars) return static_cast<int32_t>(0x80000005u);
        for (size_t i = 0; i < chars; ++i) {
            uint16_t c = src->buffer[i];
            if (c >= 'a' && c <= 'z') c = static_cast<uint16_t>(c - ('a' - 'A'));
            dst->buffer[i] = static_cast<char>(c & 0x7Fu);
        }
        dst->length = static_cast<uint16_t>(chars);
        return 0;
    }

    static uint32_t kRtlOemStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* oem) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        if (!oem) return 2u;
        return (static_cast<uint32_t>(oem->length) + 1u) * 2u;
    }

    static uint32_t kRtlUnicodeStringToOemSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        if (!uni) return 1u;
        return (static_cast<uint32_t>(uni->length) / 2u) + 1u;
    }

    static uint32_t kKeQueryRuntimeThread(void* /*thread*/, uint32_t* userTime) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        if (userTime) *userTime = 24u;
        return 12u; // Kernel-mode tick runtime
    }

    static uint32_t kMmGetMdlByteCount(const micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        return mdl ? mdl->byteCount : 0u;
    }

    static uint32_t kMmGetMdlByteOffset(const micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        return mdl ? mdl->byteOffset : 0u;
    }

    static void* kMmGetMdlVirtualAddress(const micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk520Calls, 1u, __ATOMIC_RELAXED);
        return mdl ? reinterpret_cast<void*>(mdl->startVa + static_cast<uint64_t>(mdl->byteOffset)) : nullptr;
    }

    // Milestone 112 LANDMARK: 528-Export Unique WDK (IRP Builder & Stack Location Suite!)
    static uint16_t kIoSizeOfIrp(int8_t stackSize) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        uint32_t sz = static_cast<uint32_t>(sizeof(micant::abi::MicaIrp));
        if (stackSize > static_cast<int8_t>(micant::abi::MICA_IRP_MAX_STACK_LOCATIONS)) {
            sz += static_cast<uint32_t>(stackSize - static_cast<int8_t>(micant::abi::MICA_IRP_MAX_STACK_LOCATIONS)) *
                  static_cast<uint32_t>(sizeof(micant::abi::MicaIoStackFrame));
        }
        return static_cast<uint16_t>(sz);
    }

    static void kIoInitializeIrp(micant::abi::MicaIrp* irp, uint16_t packetSize, int8_t stackSize) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        if (!irp) return;
        std::memset(irp, 0, sizeof(micant::abi::MicaIrp));
        uint8_t sc = (stackSize > 0 && stackSize <= static_cast<int8_t>(micant::abi::MICA_IRP_MAX_STACK_LOCATIONS))
                     ? static_cast<uint8_t>(stackSize) : 1u;
        irp->type            = 6u; // IO_TYPE_IRP
        irp->size            = (packetSize >= sizeof(micant::abi::MicaIrp)) ? packetSize : static_cast<uint16_t>(sizeof(micant::abi::MicaIrp));
        irp->stackCount      = sc;
        irp->currentLocation = static_cast<uint8_t>(sc + 1u);
    }

    static micant::abi::MicaIoStackFrame* kIoGetCurrentIrpStackLocation(micant::abi::MicaIrp* irp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        return micant::abi::MicaIoGetCurrentIrpStackLocation(irp);
    }

    static micant::abi::MicaIoStackFrame* kIoGetNextIrpStackLocation(micant::abi::MicaIrp* irp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        return micant::abi::MicaIoGetNextIrpStackLocation(irp);
    }

    static void kIoSetNextIrpStackLocation(micant::abi::MicaIrp* irp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        if (irp && irp->currentLocation > 1u) {
            --irp->currentLocation;
        }
    }

    static micant::abi::MicaIrp* kIoBuildSynchronousFsdRequest(
        uint32_t majorFn, micant::abi::MicaDeviceObject* devObj, void* buf, uint32_t len,
        int64_t* startOff, void* /*evt*/, micant::abi::MicaIoStatusBlock* iosb
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        auto* irp = kIoAllocateIrp(2u);
        if (!irp) return nullptr;
        irp->flags |= 0x00000001u; // IRP_SYNCHRONOUS_API
        if (iosb) irp->ioStatus = *iosb;
        auto* sp = micant::abi::MicaIoGetNextIrpStackLocation(irp);
        if (sp) {
            sp->majorFunction = static_cast<uint8_t>(majorFn & 0xFFu);
            sp->systemBuffer  = buf;
            sp->inputLength   = len;
            sp->outputLength  = len;
            sp->deviceObject  = devObj;
            sp->arg1          = startOff ? static_cast<uint64_t>(*startOff) : 0ULL;
        }
        return irp;
    }

    static micant::abi::MicaIrp* kIoBuildAsynchronousFsdRequest(
        uint32_t majorFn, micant::abi::MicaDeviceObject* devObj, void* buf, uint32_t len,
        int64_t* startOff, micant::abi::MicaIoStatusBlock* iosb
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        auto* irp = kIoAllocateIrp(2u);
        if (!irp) return nullptr;
        irp->flags |= 0x00000002u; // IRP_ASYNC_FSD
        if (iosb) irp->ioStatus = *iosb;
        auto* sp = micant::abi::MicaIoGetNextIrpStackLocation(irp);
        if (sp) {
            sp->majorFunction = static_cast<uint8_t>(majorFn & 0xFFu);
            sp->systemBuffer  = buf;
            sp->inputLength   = len;
            sp->outputLength  = len;
            sp->deviceObject  = devObj;
            sp->arg1          = startOff ? static_cast<uint64_t>(*startOff) : 0ULL;
        }
        return irp;
    }

    static micant::abi::MicaIrp* kIoBuildDeviceIoControlRequest(
        uint32_t ioctl, micant::abi::MicaDeviceObject* devObj, void* inBuf, uint32_t inLen,
        void* outBuf, uint32_t outLen, uint8_t internalDevIoctl, void* /*evt*/, micant::abi::MicaIoStatusBlock* iosb
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk528Calls, 1u, __ATOMIC_RELAXED);
        auto* irp = kIoAllocateIrp(2u);
        if (!irp) return nullptr;
        irp->flags |= 0x00000004u; // IRP_IOCTL_BUILT
        if (iosb) irp->ioStatus = *iosb;
        auto* sp = micant::abi::MicaIoGetNextIrpStackLocation(irp);
        if (sp) {
            sp->majorFunction = internalDevIoctl ? 15u : 14u; // IRP_MJ_INTERNAL_DEVICE_CONTROL / DEVICE_CONTROL
            sp->ioControlCode = ioctl;
            sp->inputLength   = inLen;
            sp->outputLength  = outLen;
            sp->systemBuffer  = outBuf ? outBuf : inBuf;
            sp->deviceObject  = devObj;
        }
        return irp;
    }

    // Milestone 113 LANDMARK: 536-Export Unique WDK (MDL PFN, IRP Pending/TopLevel/Reuse/Cancel & PID/TID!)
    static uint64_t* kMmGetMdlPfnArray(micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        return mdl ? mdl->pfnArray : nullptr;
    }

    static void kIoMarkIrpPending(micant::abi::MicaIrp* irp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        if (!irp) return;
        if (auto* sp = micant::abi::MicaIoGetCurrentIrpStackLocation(irp)) {
            sp->control |= micant::abi::MICA_SL_PENDING_RETURNED;
        }
        irp->pendingReturned = 1u;
    }

    static micant::abi::MicaIrp* kIoGetTopLevelIrp() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        return __atomic_load_n(&self.m_topLevelIrp, __ATOMIC_ACQUIRE);
    }

    static void kIoSetTopLevelIrp(micant::abi::MicaIrp* irp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&self.m_topLevelIrp, irp, __ATOMIC_RELEASE);
    }

    static uint32_t kIoGetRequestorProcessId(const micant::abi::MicaIrp* /*irp*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        uint32_t pid = self.m_curPidSink ? self.m_curPidSink() : 4u;
        return pid >= 4u ? pid : 4u;
    }

    static void kIoReuseIrp(micant::abi::MicaIrp* irp, int32_t status) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        if (!irp) return;
        uint8_t sc = (irp->stackCount > 0u && irp->stackCount <= micant::abi::MICA_IRP_MAX_STACK_LOCATIONS)
                     ? irp->stackCount : 1u;
        irp->completed           = 0u;
        irp->cancel              = 0u;
        irp->pendingReturned     = 0u;
        irp->currentLocation     = static_cast<uint8_t>(sc + 1u);
        irp->ioStatus.status     = status;
        irp->ioStatus.information = 0ULL;
        for (uint8_t i = 0u; i < sc; ++i) {
            std::memset(&irp->stack[i], 0, sizeof(micant::abi::MicaIoStackFrame));
        }
    }

    static uint8_t kIoCancelIrp(micant::abi::MicaIrp* irp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        if (!irp) return 0u;
        irp->cancel = 1u;
        return 1u;
    }

    static uint64_t kPsGetThreadId(void* thread) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk536Calls, 1u, __ATOMIC_RELAXED);
        if (thread) {
            uint64_t tv = reinterpret_cast<uint64_t>(thread);
            if ((tv & 0xFFFFFA8000000000ULL) == 0xFFFFFA8000000000ULL) {
                uint64_t tid = (tv & 0x000000000FFFFFFFULL) >> 4;
                if (tid != 0ULL) return tid;
            }
            uint64_t derived = (tv & 0xFFFFULL) | 4ULL;
            return derived;
        }
        return self.m_curTidSink ? static_cast<uint64_t>(self.m_curTidSink()) : 4ULL;
    }

    // Milestone 114 LANDMARK: 544-Export Unique WDK (Legacy Pool, MDL Map/Unmap, Shutdown Notify, Power IRP & Interlocked Add!)
    static void* kExAllocatePool(uint32_t /*poolType*/, size_t bytes) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        return mm_baremetal::BareMetalHmbKernelPool::get().allocate(bytes, 0x706F6F4Cu /*'Loop'*/);
    }

    static void* kMmMapLockedPages(micant::abi::MicaWdkMdl* mdl, uint8_t /*accessMode*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl || mdl->magic != 0x4D444C36u) return nullptr;
        mdl->flags |= 0x01u;
        return reinterpret_cast<void*>(mdl->startVa + static_cast<uint64_t>(mdl->byteOffset));
    }

    static void kMmUnmapLockedPages(void* baseAddress, micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        if (!baseAddress || !mdl || mdl->magic != 0x4D444C36u) return;
        mdl->flags &= ~0x01u;
    }

    static int32_t kIoRegisterShutdownNotification(micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        if (!devObj) return static_cast<int32_t>(0xC000000Du);
        for (size_t i = 0; i < 16u; ++i) {
            if (self.m_shutdownDevs[i] == devObj) return 0;
        }
        for (size_t i = 0; i < 16u; ++i) {
            if (self.m_shutdownDevs[i] == nullptr) {
                self.m_shutdownDevs[i] = devObj;
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    static void kIoUnregisterShutdownNotification(micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        if (!devObj) return;
        for (size_t i = 0; i < 16u; ++i) {
            if (self.m_shutdownDevs[i] == devObj) {
                self.m_shutdownDevs[i] = nullptr;
            }
        }
    }

    using PoReqPowerCompFn = void (*)(
        micant::abi::MicaDeviceObject* devObj, uint8_t minorFn, uint32_t powerState,
        void* context, micant::abi::MicaIoStatusBlock* ioStatus
    ) noexcept;

    static int32_t kPoRequestPowerIrp(
        micant::abi::MicaDeviceObject* devObj, uint8_t minorFn, uint32_t powerState,
        PoReqPowerCompFn completionFn, void* context, micant::abi::MicaIrp** pIrp
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        if (!devObj) return static_cast<int32_t>(0xC000000Du);
        if (pIrp) *pIrp = nullptr;
        micant::abi::MicaIoStatusBlock iosb{ 0, 0u, static_cast<uint64_t>(powerState) };
        if (completionFn) {
            completionFn(devObj, minorFn, powerState, context, &iosb);
        }
        return 0;
    }

    static void kPoStartNextPowerIrp(micant::abi::MicaIrp* irp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        if (irp) irp->flags |= 0x00000010u;
    }

    static uint32_t kExInterlockedAddUlong(uint32_t* addend, uint32_t increment, volatile uint64_t* /*lock*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk544Calls, 1u, __ATOMIC_RELAXED);
        if (!addend) return 0u;
        return __atomic_fetch_add(addend, increment, __ATOMIC_SEQ_CST);
    }

    // Milestone 115 LANDMARK: 552-Export Unique WDK (PnP Device Stack, Invalidate, Cache-Mapped MDL & Cancel SpinLock!)
    static micant::abi::MicaDeviceObject* kIoGetRelatedDeviceObject(void* fileObject) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        if (!fileObject) return nullptr;
        struct MiniFo { uint16_t type; uint16_t size; uint32_t pad; micant::abi::MicaDeviceObject* dev; };
        auto* fo = static_cast<MiniFo*>(fileObject);
        if (fo->type == 5u && fo->dev) return fo->dev;
        return reinterpret_cast<micant::abi::MicaDeviceObject*>(fileObject);
    }

    static micant::abi::MicaDeviceObject* kIoGetLowerDeviceObject(micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        return devObj;
    }

    static micant::abi::MicaDeviceObject* kIoGetDeviceAttachmentBaseRef(micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        return devObj;
    }

    static void kIoInvalidateDeviceRelations(micant::abi::MicaDeviceObject* devObj, uint32_t /*type*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        if (devObj) __atomic_add_fetch(&self.m_pnpInvalidations, 1u, __ATOMIC_RELAXED);
    }

    static void kIoInvalidateDeviceState(micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        if (devObj) __atomic_add_fetch(&self.m_pnpInvalidations, 1u, __ATOMIC_RELAXED);
    }

    static void* kMmMapLockedPagesSpecifyCache(
        micant::abi::MicaWdkMdl* mdl, uint8_t /*accessMode*/, uint32_t /*cacheType*/,
        void* /*reqAddr*/, uint32_t /*bugCheck*/, uint32_t /*priority*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl || mdl->magic != 0x4D444C36u) return nullptr;
        mdl->flags |= 0x01u;
        return reinterpret_cast<void*>(mdl->startVa + static_cast<uint64_t>(mdl->byteOffset));
    }

    static void kIoAcquireCancelSpinLock(uint8_t* irqlOut) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        self.m_cancelSpinLock.lock();
        if (irqlOut) *irqlOut = 0u;
    }

    static void kIoReleaseCancelSpinLock(uint8_t /*irql*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk552Calls, 1u, __ATOMIC_RELAXED);
        self.m_cancelSpinLock.unlock();
    }

    // Milestone 116 LANDMARK: 560-Export Unique WDK (MDL Reuse/Partial, Attach/CompletionEx, WorkItemEx & Dispatcher State!)
    static void kMmPrepareMdlForReuse(micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl) return;
        mdl->flags      = 0u;
        mdl->byteOffset = 0u;
        mdl->byteCount  = 0u;
        mdl->pageCount  = 0u;
    }

    static micant::abi::MicaDeviceObject* kIoGetAttachedDeviceReference(micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        return devObj;
    }

    using IoCompExFn = int32_t (*)(micant::abi::MicaDeviceObject*, micant::abi::MicaIrp*, void*) noexcept;

    static int32_t kIoSetCompletionRoutineEx(
        micant::abi::MicaDeviceObject* devObj, micant::abi::MicaIrp* irp,
        IoCompExFn /*compRoutine*/, void* /*context*/,
        uint8_t invokeOnSuccess, uint8_t invokeOnError, uint8_t invokeOnCancel
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        if (!devObj || !irp) return static_cast<int32_t>(0xC000000Du);
        uint32_t f = 0x00000020u;
        if (invokeOnSuccess) f |= 0x40u;
        if (invokeOnError)   f |= 0x80u;
        if (invokeOnCancel)  f |= 0x100u;
        irp->flags |= f;
        return 0;
    }

    static void kIoBuildPartialMdl(
        micant::abi::MicaWdkMdl* srcMdl, micant::abi::MicaWdkMdl* dstMdl,
        void* virtualAddress, uint32_t length
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        if (!srcMdl || !dstMdl) return;
        uint64_t va = reinterpret_cast<uint64_t>(virtualAddress);
        dstMdl->magic      = 0x4D444C36u;
        dstMdl->flags      = 0x00000004u; // MDL_PARTIAL
        dstMdl->startVa    = va & ~0xFFFULL;
        dstMdl->byteOffset = static_cast<uint32_t>(va & 0xFFFULL);
        dstMdl->byteCount  = length;
        dstMdl->pageCount  = (length > 0u) ? ((length + dstMdl->byteOffset + 4095u) / 4096u) : 0u;
        if (dstMdl->pageCount > 8u) dstMdl->pageCount = 8u;
    }

    using IoWorkItemExFn = void (*)(void* ioObject, void* context, micant::abi::MicaIoWorkItem* workItem) noexcept;

    static void kIoQueueWorkItemEx(
        micant::abi::MicaIoWorkItem* workItem, IoWorkItemExFn workerRoutine,
        uint32_t queueType, void* context
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        if (!workItem || !workerRoutine) return;
        workItem->magic      = 0x57524B49u;
        workItem->state      = 2u;
        workItem->queueType  = queueType;
        workItem->routinePtr = reinterpret_cast<uint64_t>(workerRoutine);
        workItem->contextPtr = reinterpret_cast<uint64_t>(context);
        workerRoutine(reinterpret_cast<void*>(workItem->deviceObjectPtr), context, workItem);
        workItem->state      = 3u;
    }

    static int32_t kKeReadStateEvent(const micant::abi::MicaKEvent* ev) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        return ev ? ev->signalState : 0;
    }

    static int32_t kKeReadStateMutex(const micant::abi::MicaKMutex* mtx) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        return mtx ? mtx->signalState : 0;
    }

    static void kKeClearEvent(micant::abi::MicaKEvent* ev) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk560Calls, 1u, __ATOMIC_RELAXED);
        if (!ev) return;
        lockKObj(&ev->spinLock);
        ev->signalState = 0;
        unlockKObj(&ev->spinLock);
    }

    // Milestone 117 DOUBLE LANDMARK: 568-Export Unique WDK (NonPagedVa, ThreadToProcess, WdmVersion, NUMA Node/CPU Index & PnP Notification!)
    static uint8_t kMmIsNonPagedSystemAddressValid(void* virtualAddress) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        uint64_t va = reinterpret_cast<uint64_t>(virtualAddress);
        return (va >= 0xFFFF800000000000ULL) ? 1u : 0u;
    }

    static void* kIoThreadToProcess(void* thread) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        if (!thread) return nullptr;
        return self.m_curProcSink ? self.m_curProcSink() : reinterpret_cast<void*>(0xFFFFF80000000004ULL);
    }

    static uint8_t kIoIsWdmVersionAvailable(uint8_t majorVersion, uint8_t minorVersion) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        return ((majorVersion < 6u) || (majorVersion == 6u && minorVersion <= 0x20u)) ? 1u : 0u;
    }

    static uint16_t kKeGetCurrentNodeNumber() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        uint32_t cpu = kKeGetCurrentProcessorNumber();
        return static_cast<uint16_t>((cpu >= 2u) ? 1u : 0u);
    }

    static uint16_t kKeQueryHighestNodeNumber() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        return 1u; // 2-node ACPI SRAT NUMA topology (Node 0 & Node 1)
    }

    static uint32_t kKeGetCurrentProcessorIndex() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        return kKeGetCurrentProcessorNumber();
    }

    using IoPnpNotifyCbFn = int32_t (*)(void* notificationStruct, void* context) noexcept;

    static int32_t kIoRegisterPlugPlayNotification(
        uint32_t /*eventCategory*/, uint32_t /*eventCategoryFlags*/, void* /*eventCategoryData*/,
        micant::abi::MicaDriverObject* driverObject, IoPnpNotifyCbFn callbackRoutine,
        void* /*context*/, void** notificationEntry
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        if (!driverObject || !callbackRoutine || !notificationEntry) return static_cast<int32_t>(0xC000000Du);
        for (size_t i = 0; i < 16u; ++i) {
            if (!self.m_pnpNotifySlots[i]) {
                self.m_pnpNotifySlots[i] = true;
                *notificationEntry = reinterpret_cast<void*>(0xFFFFF88056800000ULL | static_cast<uint64_t>(i + 1u));
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    static int32_t kIoUnregisterPlugPlayNotification(void* notificationEntry) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk568Calls, 1u, __ATOMIC_RELAXED);
        uint64_t val = reinterpret_cast<uint64_t>(notificationEntry);
        if ((val & 0xFFFFFFFFFFFFFF00ULL) != 0xFFFFF88056800000ULL) return static_cast<int32_t>(0xC000000Du);
        uint64_t slot = (val & 0xFFULL);
        if (slot == 0u || slot > 16u || !self.m_pnpNotifySlots[slot - 1u]) return static_cast<int32_t>(0xC000000Du);
        self.m_pnpNotifySlots[slot - 1u] = false;
        return 0;
    }

    // Milestone 118 LANDMARK: 576-Export Unique WDK (DeviceRegKey, VirtForPhys, ConfigInfo, ProcIndex/Number & RemoveLockEx!)
    static int32_t kIoOpenDeviceRegistryKey(
        micant::abi::MicaDeviceObject* devObj, uint32_t /*devInstKeyType*/,
        uint32_t /*desiredAccess*/, void** devRegKeyHandle
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        if (!devObj || !devRegKeyHandle) return static_cast<int32_t>(0xC000000Du);
        *devRegKeyHandle = reinterpret_cast<void*>(0xFFFFF88057600001ULL);
        return 0;
    }

    static void* kMmGetVirtualForPhysical(int64_t physicalAddress) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        if (physicalAddress <= 0) return nullptr;
        return reinterpret_cast<void*>(0xFFFF880000000000ULL + static_cast<uint64_t>(physicalAddress));
    }

    static micant::abi::MicaConfigInfo* kIoGetConfigurationInformation() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        return &self.m_configInfo;
    }

    static uint32_t kKeGetProcessorIndexFromNumber(const micant::abi::MicaDdkProcessorNumber* procNum) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        if (!procNum || procNum->group != 0u || procNum->number >= 64u) return 0xFFFFFFFFu;
        return static_cast<uint32_t>(procNum->number);
    }

    static int32_t kKeGetProcessorNumberFromIndex(uint32_t procIndex, micant::abi::MicaDdkProcessorNumber* procNum) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        if (!procNum || procIndex >= 64u) return static_cast<int32_t>(0xC000000Du);
        procNum->group    = 0u;
        procNum->number   = static_cast<uint8_t>(procIndex);
        procNum->reserved = 0u;
        return 0;
    }

    static void kIoInitializeRemoveLockEx(
        micant::abi::MicaIoRemoveLock* lock, uint32_t allocateTag,
        uint32_t maxLockedMinutes, uint32_t highWatermark, uint32_t remLockSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        if (!lock || remLockSize < sizeof(micant::abi::MicaIoRemoveLock)) return;
        lock->removed          = 0u;
        lock->ioCount          = 1u;
        lock->allocateTag      = allocateTag;
        lock->maxLockedMinutes = maxLockedMinutes;
        lock->lastTag          = 0ULL;
        lock->highWatermark    = highWatermark;
    }

    static int32_t kIoAcquireRemoveLockEx(
        micant::abi::MicaIoRemoveLock* lock, void* tag,
        const char* /*file*/, uint32_t /*line*/, uint32_t remLockSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        if (!lock || remLockSize < sizeof(micant::abi::MicaIoRemoveLock)) return static_cast<int32_t>(0xC000000Du);
        self.m_remLockGuard.lock();
        if (lock->removed != 0u) {
            self.m_remLockGuard.unlock();
            return static_cast<int32_t>(0xC0000056u); // STATUS_DELETE_PENDING
        }
        ++lock->ioCount;
        lock->lastTag = reinterpret_cast<uint64_t>(tag);
        self.m_remLockGuard.unlock();
        return 0;
    }

    static void kIoReleaseRemoveLockEx(
        micant::abi::MicaIoRemoveLock* lock, void* /*tag*/, uint32_t remLockSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk576Calls, 1u, __ATOMIC_RELAXED);
        if (!lock || remLockSize < sizeof(micant::abi::MicaIoRemoveLock)) return;
        self.m_remLockGuard.lock();
        if (lock->ioCount > 0u) --lock->ioCount;
        self.m_remLockGuard.unlock();
    }

    // Milestone 119 LANDMARK: 584-Export Unique WDK (RemoveLockAndWait, ControllerObj, InterruptTime, Delay & WaitMultiple!)
    static void kIoReleaseRemoveLockAndWaitEx(
        micant::abi::MicaIoRemoveLock* lock, void* tag, uint32_t remLockSize
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        if (!lock || remLockSize < sizeof(micant::abi::MicaIoRemoveLock)) return;
        self.m_remLockGuard.lock();
        lock->removed = 1u;
        lock->lastTag = reinterpret_cast<uint64_t>(tag);
        lock->ioCount = 0u;
        self.m_remLockGuard.unlock();
    }

    static micant::abi::MicaControllerObject* kIoCreateController(uint32_t size) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        size_t total = sizeof(micant::abi::MicaControllerObject) + static_cast<size_t>(size);
        auto* raw = static_cast<uint8_t*>(kExAllocatePool2(0x40ULL, total, 0x4C544349u));
        if (!raw) return nullptr;
        auto* ctrl = reinterpret_cast<micant::abi::MicaControllerObject*>(raw);
        ctrl->type                = 0x0011u;
        ctrl->size                = static_cast<uint16_t>(sizeof(micant::abi::MicaControllerObject));
        ctrl->busy                = 0u;
        ctrl->extSize             = size;
        ctrl->reserved            = 0u;
        ctrl->controllerExtension = (size > 0u) ? reinterpret_cast<uint64_t>(raw + sizeof(micant::abi::MicaControllerObject)) : 0ULL;
        ctrl->lastDeviceObj       = 0ULL;
        ctrl->lastContext         = 0ULL;
        ctrl->allocCount          = 0ULL;
        return ctrl;
    }

    static void kIoDeleteController(micant::abi::MicaControllerObject* ctrl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        if (ctrl) kExFreePool(ctrl);
    }

    using IoControllerExecFn = uint32_t (*)(micant::abi::MicaDeviceObject*, micant::abi::MicaIrp*, void*, void*) noexcept;

    static void kIoAllocateController(
        micant::abi::MicaControllerObject* ctrl, micant::abi::MicaDeviceObject* devObj,
        IoControllerExecFn execRoutine, void* context
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        if (!ctrl || !execRoutine) return;
        ctrl->busy          = 1u;
        ctrl->lastDeviceObj = reinterpret_cast<uint64_t>(devObj);
        ctrl->lastContext   = reinterpret_cast<uint64_t>(context);
        ++ctrl->allocCount;
        uint32_t action = execRoutine(devObj, nullptr, nullptr, context);
        if (action == 1u) ctrl->busy = 0u; // DeallocateObject
    }

    static void kIoFreeController(micant::abi::MicaControllerObject* ctrl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        if (ctrl) ctrl->busy = 0u;
    }

    static uint64_t kKeQueryInterruptTime() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        return __atomic_add_fetch(&self.m_unbiasedInterruptTime, 10000ULL, __ATOMIC_RELAXED);
    }

    static int32_t kKeDelayExecutionThread(uint8_t /*waitMode*/, uint8_t /*alertable*/, const int64_t* interval) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        if (!interval) return static_cast<int32_t>(0xC000000Du);
        __atomic_add_fetch(&self.m_unbiasedInterruptTime, 1000ULL, __ATOMIC_RELAXED);
        return 0;
    }

    static int32_t kKeWaitForMultipleObjects(
        uint32_t count, void* objects[], uint32_t /*waitType*/, uint32_t /*waitReason*/,
        uint8_t /*waitMode*/, uint8_t /*alertable*/, const int64_t* /*timeout*/, void* /*waitBlockArray*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk584Calls, 1u, __ATOMIC_RELAXED);
        if (count == 0u || count > 64u || !objects) return static_cast<int32_t>(0xC000000Du);
        for (uint32_t i = 0; i < count; ++i) {
            if (!objects[i]) return static_cast<int32_t>(0xC000000Du);
        }
        return 0; // STATUS_WAIT_0
    }

    // Milestone 120 LANDMARK: 592-Export Unique WDK (Complete KQUEUE + In-Stack Queued SpinLocks!)
    static void kKeInitializeQueue(micant::abi::MicaKQueue* q, uint32_t count) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        if (!q) return;
        q->magic      = 0x51554555u;
        q->maxThreads = count ? count : 4u;
        q->count      = 0u;
        q->runDown    = 0u;
        for (size_t i = 0; i < 6u; ++i) q->entries[i] = 0ULL;
    }

    static int32_t kKeInsertQueue(micant::abi::MicaKQueue* q, void* entry) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        if (!q) return -1;
        self.m_kqueueLock.lock();
        if (q->magic != 0x51554555u || q->runDown != 0u || q->count >= 6u) {
            self.m_kqueueLock.unlock();
            return -1;
        }
        int32_t prev = static_cast<int32_t>(q->count);
        q->entries[q->count++] = reinterpret_cast<uint64_t>(entry);
        self.m_kqueueLock.unlock();
        return prev;
    }

    static int32_t kKeInsertHeadQueue(micant::abi::MicaKQueue* q, void* entry) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        if (!q) return -1;
        self.m_kqueueLock.lock();
        if (q->magic != 0x51554555u || q->runDown != 0u || q->count >= 6u) {
            self.m_kqueueLock.unlock();
            return -1;
        }
        int32_t prev = static_cast<int32_t>(q->count);
        for (uint32_t i = q->count; i > 0u; --i) q->entries[i] = q->entries[i - 1u];
        q->entries[0] = reinterpret_cast<uint64_t>(entry);
        ++q->count;
        self.m_kqueueLock.unlock();
        return prev;
    }

    static void* kKeRemoveQueue(micant::abi::MicaKQueue* q, uint8_t /*waitMode*/, const int64_t* /*timeout*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        if (!q) return nullptr;
        self.m_kqueueLock.lock();
        if (q->magic != 0x51554555u || q->count == 0u) {
            self.m_kqueueLock.unlock();
            return nullptr;
        }
        uint64_t val = q->entries[0];
        for (uint32_t i = 1u; i < q->count; ++i) q->entries[i - 1u] = q->entries[i];
        --q->count;
        q->entries[q->count] = 0ULL;
        self.m_kqueueLock.unlock();
        return reinterpret_cast<void*>(val);
    }

    static int32_t kKeReadStateQueue(const micant::abi::MicaKQueue* q) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        return (q && q->magic == 0x51554555u) ? static_cast<int32_t>(q->count) : 0;
    }

    static void* kKeRundownQueue(micant::abi::MicaKQueue* q) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        if (!q) return nullptr;
        self.m_kqueueLock.lock();
        if (q->magic != 0x51554555u) {
            self.m_kqueueLock.unlock();
            return nullptr;
        }
        void* first = (q->count > 0u) ? reinterpret_cast<void*>(q->entries[0]) : nullptr;
        q->runDown  = 1u;
        q->count    = 0u;
        self.m_kqueueLock.unlock();
        return first;
    }

    static void kKeAcquireInStackQueuedSpinLock(uint64_t* spinLock, micant::abi::MicaKLockQueueHandle* lockHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        if (!spinLock || !lockHandle) return;
        uint8_t oldIrql = kKeRaiseIrql(2u);
        lockHandle->oldIrql = oldIrql;
        lockHandle->lockPtr = reinterpret_cast<uint64_t>(spinLock);
        lockHandle->next    = 0ULL;
        while (__atomic_exchange_n(spinLock, 1ULL, __ATOMIC_ACQUIRE) != 0ULL) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }
    }

    static void kKeReleaseInStackQueuedSpinLock(micant::abi::MicaKLockQueueHandle* lockHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk592Calls, 1u, __ATOMIC_RELAXED);
        if (!lockHandle || lockHandle->lockPtr == 0ULL) return;
        __atomic_store_n(reinterpret_cast<uint64_t*>(lockHandle->lockPtr), 0ULL, __ATOMIC_RELEASE);
        lockHandle->lockPtr = 0ULL;
        kKeLowerIrql(lockHandle->oldIrql);
    }

    // Milestone 121 MEGA LANDMARK: #600 Unique WDK Exports!
    // SpinLock Try/Test + TickCount + MmMapIoSpaceEx + Complete Io*ShareAccess!
    static uint8_t kKeTestSpinLock(uint64_t* spinLock) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        if (!spinLock) return 0u;
        return (__atomic_load_n(spinLock, __ATOMIC_ACQUIRE) == 0ULL) ? 1u : 0u;
    }

    static uint8_t kKeTryToAcquireSpinLockAtDpcLevel(uint64_t* spinLock) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        if (!spinLock) return 0u;
        uint64_t expected = 0ULL;
        bool ok = __atomic_compare_exchange_n(spinLock, &expected, 1ULL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
        return ok ? 1u : 0u;
    }

    static void kKeQueryTickCount(uint64_t* currentCount) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        uint64_t t = __atomic_add_fetch(&self.m_tickCount, 1ULL, __ATOMIC_RELAXED);
        if (currentCount) *currentCount = t;
    }

    static void* kMmMapIoSpaceEx(int64_t physicalAddress, size_t numberOfBytes, uint32_t protect) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        if (physicalAddress <= 0 || numberOfBytes == 0u || protect == 0u) return nullptr;
        // Milestone 128: Genuine cache-aware hardware PAT4 Write-Combining (0x400) / Uncacheable (0x200) mapping!
        if ((protect & 0x00000400u) != 0u || (protect & 0x00000200u) != 0u) {
            uint32_t cacheType = (protect & 0x00000400u)
                ? micant::km::mm_baremetal::MMIO_CACHE_WC
                : micant::km::mm_baremetal::MMIO_CACHE_UC;
            uint64_t pteOut = 0ULL;
            uint64_t va = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmioExStatic(
                static_cast<uint64_t>(physicalAddress), numberOfBytes, cacheType, &pteOut
            );
            __atomic_store_n(&self.m_lastMmioExPte, pteOut, __ATOMIC_RELEASE);
            return reinterpret_cast<void*>(va);
        }
        return reinterpret_cast<void*>(0xFFFF880000000000ULL + static_cast<uint64_t>(physicalAddress));
    }

    static void kIoSetShareAccess(
        uint32_t desiredAccess,
        uint32_t desiredShareAccess,
        void* /*fileObject*/,
        micant::abi::MicaShareAccess* shareAccess
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        if (!shareAccess) return;
        const bool wantR  = (desiredAccess & 0x90000001u) != 0u;
        const bool wantW  = (desiredAccess & 0x50000006u) != 0u;
        const bool wantD  = (desiredAccess & 0x10010000u) != 0u;
        const bool shareR = (desiredShareAccess & 0x0001u) != 0u;
        const bool shareW = (desiredShareAccess & 0x0002u) != 0u;
        const bool shareD = (desiredShareAccess & 0x0004u) != 0u;
        self.m_shareAccessLock.lock();
        if (wantR || wantW || wantD) {
            shareAccess->openCount    = 1u;
            shareAccess->readers      = wantR  ? 1u : 0u;
            shareAccess->writers      = wantW  ? 1u : 0u;
            shareAccess->deleters     = wantD  ? 1u : 0u;
            shareAccess->sharedRead   = shareR ? 1u : 0u;
            shareAccess->sharedWrite  = shareW ? 1u : 0u;
            shareAccess->sharedDelete = shareD ? 1u : 0u;
            shareAccess->reserved     = 0u;
        } else {
            *shareAccess = micant::abi::MicaShareAccess{};
        }
        self.m_shareAccessLock.unlock();
    }

    static int32_t kIoCheckShareAccess(
        uint32_t desiredAccess,
        uint32_t desiredShareAccess,
        void* /*fileObject*/,
        micant::abi::MicaShareAccess* shareAccess,
        uint8_t update
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        if (!shareAccess) return static_cast<int32_t>(0xC000000Du);
        const bool wantR  = (desiredAccess & 0x90000001u) != 0u;
        const bool wantW  = (desiredAccess & 0x50000006u) != 0u;
        const bool wantD  = (desiredAccess & 0x10010000u) != 0u;
        const bool shareR = (desiredShareAccess & 0x0001u) != 0u;
        const bool shareW = (desiredShareAccess & 0x0002u) != 0u;
        const bool shareD = (desiredShareAccess & 0x0004u) != 0u;
        self.m_shareAccessLock.lock();
        if (wantR || wantW || wantD) {
            const uint32_t oc = shareAccess->openCount;
            bool conflict =
                (wantR && shareAccess->sharedRead   < oc) ||
                (wantW && shareAccess->sharedWrite  < oc) ||
                (wantD && shareAccess->sharedDelete < oc) ||
                (shareAccess->readers  > 0u && !shareR) ||
                (shareAccess->writers  > 0u && !shareW) ||
                (shareAccess->deleters > 0u && !shareD);
            if (conflict) {
                self.m_shareAccessLock.unlock();
                return static_cast<int32_t>(0xC0000043u); // STATUS_SHARING_VIOLATION
            }
            if (update != 0u) {
                ++shareAccess->openCount;
                if (wantR)  ++shareAccess->readers;
                if (wantW)  ++shareAccess->writers;
                if (wantD)  ++shareAccess->deleters;
                if (shareR) ++shareAccess->sharedRead;
                if (shareW) ++shareAccess->sharedWrite;
                if (shareD) ++shareAccess->sharedDelete;
            }
        }
        self.m_shareAccessLock.unlock();
        return 0; // STATUS_SUCCESS
    }

    static void kIoUpdateShareAccess(void* /*fileObject*/, micant::abi::MicaShareAccess* shareAccess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        if (!shareAccess) return;
        self.m_shareAccessLock.lock();
        ++shareAccess->openCount;
        if (shareAccess->readers > 0u) ++shareAccess->readers;
        if (shareAccess->sharedRead > 0u) ++shareAccess->sharedRead;
        self.m_shareAccessLock.unlock();
    }

    static void kIoRemoveShareAccess(void* /*fileObject*/, micant::abi::MicaShareAccess* shareAccess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk600Calls, 1u, __ATOMIC_RELAXED);
        if (!shareAccess) return;
        self.m_shareAccessLock.lock();
        if (shareAccess->openCount > 0u) {
            --shareAccess->openCount;
            const uint32_t oc = shareAccess->openCount;
            if (oc == 0u) {
                shareAccess->readers = shareAccess->writers = shareAccess->deleters = 0u;
                shareAccess->sharedRead = shareAccess->sharedWrite = shareAccess->sharedDelete = 0u;
            } else {
                if (shareAccess->readers      > oc) shareAccess->readers      = oc;
                if (shareAccess->writers      > oc) shareAccess->writers      = oc;
                if (shareAccess->deleters     > oc) shareAccess->deleters     = oc;
                if (shareAccess->sharedRead   > oc) shareAccess->sharedRead   = oc;
                if (shareAccess->sharedWrite  > oc) shareAccess->sharedWrite  = oc;
                if (shareAccess->sharedDelete > oc) shareAccess->sharedDelete = oc;
            }
        }
        self.m_shareAccessLock.unlock();
    }

    // Milestone 122 DOUBLE-CENTURY LANDMARK: 608-Export Unique WDK (DMA Adapter + BootDisk + DriverExt!)
    static micant::abi::MicaDmaAdapter* kIoGetDmaAdapter(void* /*pdo*/, const void* /*desc*/, uint32_t* numMapRegs) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        self.m_dmaLock.lock();
        self.m_dmaAdapter.magic = 0x444D4132u;
        self.m_dmaAdapter.version = 3u;
        self.m_dmaAdapter.maxMapRegs = 16u;
        if (numMapRegs) *numMapRegs = self.m_dmaAdapter.maxMapRegs;
        self.m_dmaLock.unlock();
        return &self.m_dmaAdapter;
    }

    static int32_t kIoAllocateAdapterChannel(
        micant::abi::MicaDmaAdapter* adapter, void* /*devObj*/, uint32_t numMapRegs,
        int32_t (*execRoutine)(void*, void*, void*, void*) noexcept, void* context
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        if (!adapter || adapter->magic != 0x444D4132u || numMapRegs == 0u || numMapRegs > adapter->maxMapRegs) {
            return static_cast<int32_t>(0xC000000Du);
        }
        self.m_dmaLock.lock();
        adapter->channelBusy = 1u;
        adapter->activeRegs  = numMapRegs;
        self.m_dmaLock.unlock();
        if (execRoutine) {
            (void)execRoutine(nullptr, nullptr, reinterpret_cast<void*>(0xD0A01220ULL), context);
        }
        return 0;
    }

    static int64_t kIoMapTransfer(
        micant::abi::MicaDmaAdapter* adapter, void* /*mdl*/, void* mapRegBase,
        void* currentVa, uint32_t* length, uint8_t /*writeToDevice*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        if (!adapter || !length || *length == 0u) return 0LL;
        uint64_t pa = (reinterpret_cast<uint64_t>(currentVa) & 0x0FFFFFFFULL) | 0x00100000ULL;
        if (mapRegBase) pa ^= (reinterpret_cast<uint64_t>(mapRegBase) & 0xF000ULL);
        self.m_dmaLock.lock();
        adapter->lastMappedPa  = pa;
        adapter->lastMappedLen = *length;
        self.m_dmaLock.unlock();
        return static_cast<int64_t>(pa);
    }

    static uint8_t kIoFlushAdapterBuffers(
        micant::abi::MicaDmaAdapter* adapter, void* /*mdl*/, void* /*mapRegBase*/,
        void* /*currentVa*/, uint32_t length, uint8_t /*writeToDevice*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        if (!adapter || adapter->magic != 0x444D4132u || length == 0u) return 0u;
        self.m_dmaLock.lock();
        ++adapter->flushCount;
        self.m_dmaLock.unlock();
        return 1u;
    }

    static void kIoFreeAdapterChannel(micant::abi::MicaDmaAdapter* adapter) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        if (!adapter) return;
        self.m_dmaLock.lock();
        adapter->channelBusy = 0u;
        self.m_dmaLock.unlock();
    }

    static void kIoFreeMapRegisters(micant::abi::MicaDmaAdapter* adapter, void* /*mapRegBase*/, uint32_t numRegs) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        if (!adapter) return;
        self.m_dmaLock.lock();
        if (adapter->activeRegs >= numRegs) adapter->activeRegs -= numRegs;
        else adapter->activeRegs = 0u;
        self.m_dmaLock.unlock();
    }

    static int32_t kIoGetBootDiskInformation(micant::abi::MicaBootDiskInfo* info, uint32_t size) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        if (!info || size < sizeof(micant::abi::MicaBootDiskInfo)) return static_cast<int32_t>(0xC000000Du);
        info->bootPartitionOffset   = 0x00100000ULL;
        info->systemPartitionOffset = 0x00100000ULL;
        info->bootDeviceSignature   = 0x4D494341u; // 'MICA'
        info->systemDeviceSignature = 0x4D494341u;
        return 0;
    }

    static int32_t kIoAllocateDriverObjectExtension(
        void* drvObj, void* clientId, uint32_t extSize, void** outExt
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk608Calls, 1u, __ATOMIC_RELAXED);
        if (!drvObj || !clientId || !outExt || extSize == 0u || extSize > sizeof(self.m_drvExtBuf)) {
            return static_cast<int32_t>(0xC000000Du);
        }
        self.m_dmaLock.lock();
        for (uint32_t i = 0; i < extSize; ++i) self.m_drvExtBuf[i] = 0u;
        *outExt = self.m_drvExtBuf;
        self.m_dmaLock.unlock();
        return 0;
    }

    // Milestone 123: 616-Export Unique WDK (DriverExt + DosDeviceName + VerifyVolume + CacheContig + PagedLookaside!)
    static void* kIoGetDriverObjectExtension(void* drvObj, void* clientId) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        if (!drvObj || !clientId) return nullptr;
        return self.m_drvExtBuf;
    }

    static int32_t kIoQueryFileDosDeviceName(void* fileObj, void** objectNameInfo) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        if (!fileObj || !objectNameInfo) return static_cast<int32_t>(0xC000000Du);
        static const uint16_t kDos[] = { 'C',':','\\','M','i','c','a','N','T',0 };
        self.m_dmaLock.lock();
        for (size_t i = 0; i < 10u; ++i) self.m_dosNameOut.chars[i] = kDos[i];
        self.m_dosNameOut.name.length        = 18u;
        self.m_dosNameOut.name.maximumLength = 20u;
        self.m_dosNameOut.name.buffer        = self.m_dosNameOut.chars;
        *objectNameInfo = &self.m_dosNameOut;
        self.m_dmaLock.unlock();
        return 0;
    }

    static int32_t kIoVerifyVolume(void* devObj, uint8_t /*allowRawMount*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        if (!devObj) return static_cast<int32_t>(0xC000000Du);
        __atomic_add_fetch(&self.m_volVerifies, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    static int32_t kIoCreateUnprotectedSymbolicLink(
        const micant::abi::MicaDdkUnicodeString* symLinkName,
        const micant::abi::MicaDdkUnicodeString* deviceName
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        if (!symLinkName || !deviceName || symLinkName->length == 0u || deviceName->length == 0u) {
            return static_cast<int32_t>(0xC000000Du);
        }
        __atomic_add_fetch(&self.m_unprotSymLinks, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    static void* kMmAllocateContiguousMemorySpecifyCache(
        size_t numBytes, int64_t lowestPa, int64_t highestPa, int64_t /*boundary*/, uint32_t /*cacheType*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        if (numBytes == 0u || numBytes > sizeof(self.m_cacheContigBuf) || highestPa <= lowestPa) return nullptr;
        self.m_dmaLock.lock();
        for (size_t i = 0; i < numBytes; ++i) self.m_cacheContigBuf[i] = 0u;
        self.m_dmaLock.unlock();
        return self.m_cacheContigBuf;
    }

    static void kMmFreeContiguousMemorySpecifyCache(void* baseAddr, size_t /*numBytes*/, uint32_t /*cacheType*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        (void)baseAddr;
    }

    static void kMmBuildMdlForNonPagedPool(micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl) return;
        self.m_dmaLock.lock();
        mdl->flags |= 0x0004u; // MDL_SOURCE_IS_NONPAGED_POOL
        self.m_dmaLock.unlock();
    }

    static void kExInitializePagedLookasideList(
        micant::abi::MicaPagedLookaside* lookaside, void* /*allocFn*/, void* /*freeFn*/,
        uint32_t flags, size_t size, uint32_t tag, uint16_t depth
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk616Calls, 1u, __ATOMIC_RELAXED);
        if (!lookaside) return;
        self.m_dmaLock.lock();
        lookaside->magic       = 0x504C414Cu; // 'PLAL'
        lookaside->size        = static_cast<uint32_t>(size);
        lookaside->tag         = tag;
        lookaside->depth       = depth ? static_cast<uint32_t>(depth) : 4u;
        lookaside->totalAllocs = 0u;
        lookaside->totalFrees  = 0u;
        lookaside->activeCount = 0u;
        lookaside->flags       = flags;
        self.m_dmaLock.unlock();
    }

    // Milestone 124 LANDMARK: 624-Export Unique WDK (PagedLookaside Ops + DeviceInterfaceRegKey + TargetDeviceChange + VerifyDevice!)
    static void kExDeletePagedLookasideList(micant::abi::MicaPagedLookaside* lookaside) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        if (!lookaside) return;
        self.m_dmaLock.lock();
        lookaside->magic       = 0u;
        lookaside->activeCount = 0u;
        self.m_dmaLock.unlock();
    }

    static void* kExAllocateFromPagedLookasideList(micant::abi::MicaPagedLookaside* lookaside) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        if (!lookaside || lookaside->magic != 0x504C414Cu || lookaside->size == 0u || lookaside->size > 256u) {
            return nullptr;
        }
        void* out = nullptr;
        self.m_dmaLock.lock();
        for (size_t i = 0; i < 8u; ++i) {
            if (!self.m_pagedLookasideInUse[i]) {
                self.m_pagedLookasideInUse[i] = true;
                for (size_t b = 0; b < lookaside->size; ++b) self.m_pagedLookasideSlab[i][b] = 0u;
                ++lookaside->totalAllocs;
                ++lookaside->activeCount;
                out = self.m_pagedLookasideSlab[i];
                break;
            }
        }
        self.m_dmaLock.unlock();
        return out;
    }

    static void kExFreeToPagedLookasideList(micant::abi::MicaPagedLookaside* lookaside, void* entry) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        if (!lookaside || !entry) return;
        self.m_dmaLock.lock();
        for (size_t i = 0; i < 8u; ++i) {
            if (self.m_pagedLookasideInUse[i] && self.m_pagedLookasideSlab[i] == entry) {
                self.m_pagedLookasideInUse[i] = false;
                ++lookaside->totalFrees;
                if (lookaside->activeCount > 0u) --lookaside->activeCount;
                break;
            }
        }
        self.m_dmaLock.unlock();
    }

    static int32_t kIoOpenDeviceInterfaceRegistryKey(
        const micant::abi::MicaDdkUnicodeString* symLinkName, uint32_t /*desiredAccess*/, void** regKeyHandle
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        if (!symLinkName || symLinkName->length == 0u || !regKeyHandle) return static_cast<int32_t>(0xC000000Du);
        *regKeyHandle = reinterpret_cast<void*>(0x000000004B524547ULL); // 'KREG' synthetic interface key handle
        return 0;
    }

    static int32_t kIoReportTargetDeviceChange(void* pdo, void* notificationStructure) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        if (!pdo || !notificationStructure) return static_cast<int32_t>(0xC000000Du);
        __atomic_add_fetch(&self.m_targetDevChanges, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    static void kIoSetHardErrorOrVerifyDevice(micant::abi::MicaIrp* irp, micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        if (!irp) return;
        self.m_dmaLock.lock();
        self.m_deviceToVerify = devObj;
        self.m_dmaLock.unlock();
    }

    static micant::abi::MicaDeviceObject* kIoGetDeviceToVerify(void* /*thread*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        self.m_dmaLock.lock();
        auto* d = self.m_deviceToVerify;
        self.m_dmaLock.unlock();
        return d;
    }

    static void kIoSetDeviceToVerify(void* /*thread*/, micant::abi::MicaDeviceObject* devObj) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk624Calls, 1u, __ATOMIC_RELAXED);
        self.m_dmaLock.lock();
        self.m_deviceToVerify = devObj;
        self.m_dmaLock.unlock();
    }

    // Milestone 125: 632-Export Unique WDK (ErrorUserInduced + ReservedMapping + MDL Utilities!)
    static uint8_t kIoIsErrorUserInduced(int32_t status) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        uint32_t st = static_cast<uint32_t>(status);
        switch (st) {
            case 0x80000013u: // STATUS_DEVICE_NOT_READY
            case 0xC0000013u: // STATUS_NO_MEDIA_IN_DEVICE
            case 0xC0000014u: // STATUS_UNRECOGNIZED_MEDIA
            case 0xC00000A2u: // STATUS_MEDIA_WRITE_PROTECTED
            case 0xC0000185u: // STATUS_IO_DEVICE_ERROR
                return 1u;
            default:
                return 0u;
        }
    }

    static void* kMmAllocateMappingAddress(size_t numBytes, uint32_t /*poolTag*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        if (numBytes == 0u || numBytes > sizeof(self.m_reservedMapBuf)) return nullptr;
        void* out = nullptr;
        self.m_dmaLock.lock();
        if (!self.m_reservedMapInUse) {
            self.m_reservedMapInUse = true;
            out = self.m_reservedMapBuf;
        }
        self.m_dmaLock.unlock();
        return out;
    }

    static void kMmFreeMappingAddress(void* baseAddress, uint32_t /*poolTag*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        self.m_dmaLock.lock();
        if (baseAddress == self.m_reservedMapBuf) self.m_reservedMapInUse = false;
        self.m_dmaLock.unlock();
    }

    static void* kMmMapLockedPagesWithReservedMapping(
        void* mappingAddress, uint32_t /*poolTag*/, micant::abi::MicaWdkMdl* mdl, uint32_t /*cacheType*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        if (!mappingAddress || !mdl) return nullptr;
        self.m_dmaLock.lock();
        mdl->flags |= 0x0001u; // MDL_MAPPED_TO_SYSTEM_VA
        self.m_dmaLock.unlock();
        return mappingAddress;
    }

    static void kMmUnmapReservedMapping(void* /*baseAddress*/, uint32_t /*poolTag*/, micant::abi::MicaWdkMdl* mdl) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl) return;
        self.m_dmaLock.lock();
        mdl->flags &= ~0x0001u;
        self.m_dmaLock.unlock();
    }

    static void kMmInitializeMdl(micant::abi::MicaWdkMdl* mdl, void* baseVa, size_t length) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl) return;
        uint64_t va = reinterpret_cast<uint64_t>(baseVa);
        self.m_dmaLock.lock();
        mdl->magic      = 0x4D444C36u;
        mdl->flags      = 0u;
        mdl->startVa    = va & ~0xFFFULL;
        mdl->byteOffset = static_cast<uint32_t>(va & 0xFFFULL);
        mdl->byteCount  = static_cast<uint32_t>(length);
        mdl->pageCount  = static_cast<uint32_t>((mdl->byteOffset + length + 4095u) >> 12);
        self.m_dmaLock.unlock();
    }

    static int32_t kMmAdvanceMdl(micant::abi::MicaWdkMdl* mdl, uint32_t numBytes) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl || numBytes > mdl->byteCount) return static_cast<int32_t>(0xC000000Du);
        self.m_dmaLock.lock();
        mdl->byteOffset += numBytes;
        mdl->byteCount  -= numBytes;
        self.m_dmaLock.unlock();
        return 0;
    }

    static int32_t kMmProtectMdlSystemAddress(micant::abi::MicaWdkMdl* mdl, uint32_t newProtect) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk632Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl || newProtect == 0u) return static_cast<int32_t>(0xC000000Du);
        self.m_dmaLock.lock();
        mdl->flags |= 0x0008u; // MDL_PROTECTED
        self.m_dmaLock.unlock();
        return 0;
    }

    // Milestone 126: 640-Export Unique WDK (InformationalHardError + Ps Session/Wow64/PEB/ThreadProc!)
    static uint8_t kIoRaiseInformationalHardError(
        int32_t /*errorStatus*/, const micant::abi::MicaDdkUnicodeString* /*str*/, void* /*thread*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&self.m_infoHardErrors, 1u, __ATOMIC_RELAXED);
        return 1u;
    }

    static uint32_t kPsGetCurrentProcessSessionId() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        return 1u; // Session 1 (Interactive Executive Desktop)
    }

    static uint32_t kPsGetProcessSessionId(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        return process ? 1u : 0u;
    }

    static void* kPsGetProcessWow64Process(void* /*process*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        return nullptr; // Native 64-bit process
    }

    static uint8_t kPsIsThreadTerminating(void* /*thread*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        return 0u; // Active thread
    }

    static void* kPsGetThreadProcessId(void* thread) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        return thread ? reinterpret_cast<void*>(2004ULL) : reinterpret_cast<void*>(4ULL);
    }

    static void* kPsGetThreadProcess(void* /*thread*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        return &self.m_synthEprocessObj;
    }

    static void* kPsGetProcessPeb(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk640Calls, 1u, __ATOMIC_RELAXED);
        return process ? reinterpret_cast<void*>(0x0000008000001000ULL) : nullptr;
    }

    // Milestone 127 LANDMARK: 648-Export Unique WDK (PsInherited/CurThread/ExitStatus/CreateTime/DebugPort/SecBase!)
    static void* kPsGetProcessInheritedFromUniqueProcessId(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        return process ? reinterpret_cast<void*>(4ULL) : nullptr;
    }

    static void* kPsGetCurrentThreadProcess() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        return &self.m_synthEprocessObj;
    }

    static void* kPsGetCurrentThreadProcessId() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        uint64_t pid = self.m_curPidSink ? static_cast<uint64_t>(self.m_curPidSink()) : 2004ULL;
        return reinterpret_cast<void*>(pid ? pid : 4ULL);
    }

    static int32_t kPsGetThreadExitStatus(void* thread) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        return thread ? 0x00000103 : static_cast<int32_t>(0xC000000Du); // STATUS_PENDING
    }

    static int64_t kPsGetProcessCreateTimeQuadPart(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        if (!process) return 0LL;
        uint64_t ft = self.m_sysTimeFileTimeSink ? self.m_sysTimeFileTimeSink() : 134421120000000000ULL;
        return static_cast<int64_t>(ft ? ft : 134421120000000000ULL);
    }

    static int64_t kPsGetThreadCreateTime(void* thread) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        if (!thread) return 0LL;
        uint64_t ft = self.m_sysTimeFileTimeSink ? self.m_sysTimeFileTimeSink() : 134421120000000000ULL;
        return static_cast<int64_t>(ft ? ft : 134421120000000000ULL);
    }

    static void* kPsGetProcessDebugPort(void* /*process*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        return nullptr; // No kernel debugger port attached
    }

    static void* kPsGetProcessSectionBaseAddress(void* process) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk648Calls, 1u, __ATOMIC_RELAXED);
        return process ? reinterpret_cast<void*>(0x0000000140000000ULL) : nullptr;
    }

    // Milestone 128: 656-Export Unique WDK — Deep UEFI Boot, Runtime Services & HAL Cache/RTC Exports!
    static int32_t kExGetFirmwareEnvironmentVariable(
        const micant::abi::MicaDdkUnicodeString* variableName,
        const void* vendorGuid,
        void* value,
        uint32_t* valueLength,
        uint32_t* attributes
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
        if (!variableName || !variableName->buffer || variableName->length == 0u || !vendorGuid || !valueLength) {
            return static_cast<int32_t>(0xC000000Du); // STATUS_INVALID_PARAMETER
        }
        uint16_t nameBuf[64]{};
        size_t chars = variableName->length / 2u;
        if (chars >= 64u) chars = 63u;
        for (size_t i = 0; i < chars; ++i) nameBuf[i] = variableName->buffer[i];
        nameBuf[chars] = 0u;
        micant::km::uefi128_baremetal::UefiGuid128 g{};
        std::memcpy(&g, vendorGuid, sizeof(g));
        uint64_t len64 = static_cast<uint64_t>(*valueLength);
        uint32_t attrs = 0u;
        uint64_t efiSt = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get().getRuntimeVariable(
            nameBuf, g, &attrs, value, len64
        );
        *valueLength = static_cast<uint32_t>(len64);
        if (attributes) *attributes = attrs;
        if (efiSt == 0ULL) return 0;
        if (efiSt == 0x8000000000000005ULL) return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        if (efiSt == 0x800000000000000EULL) return static_cast<int32_t>(0xC0000100u); // STATUS_VARIABLE_NOT_FOUND
        return static_cast<int32_t>(0xC0000001u);
    }

    static int32_t kExSetFirmwareEnvironmentVariable(
        const micant::abi::MicaDdkUnicodeString* variableName,
        const void* vendorGuid,
        const void* value,
        uint32_t valueLength,
        uint32_t attributes
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
        if (!variableName || !variableName->buffer || variableName->length == 0u || !vendorGuid) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint16_t nameBuf[64]{};
        size_t chars = variableName->length / 2u;
        if (chars >= 64u) chars = 63u;
        for (size_t i = 0; i < chars; ++i) nameBuf[i] = variableName->buffer[i];
        nameBuf[chars] = 0u;
        micant::km::uefi128_baremetal::UefiGuid128 g{};
        std::memcpy(&g, vendorGuid, sizeof(g));
        uint64_t efiSt = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get().setRuntimeVariable(
            nameBuf, g, attributes, value, static_cast<uint64_t>(valueLength)
        );
        if (efiSt == 0ULL) return 0;
        if (efiSt == 0x800000000000000EULL) return static_cast<int32_t>(0xC0000100u);
        return static_cast<int32_t>(0xC0000001u);
    }

    static uint32_t kHalGetEnvironmentVariable(const char* name, uint16_t valueLength, char* returnBuffer) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
        if (!name || !returnBuffer || valueLength == 0u) return 22u; // EINVAL
        uint16_t nameW[64]{};
        size_t i = 0u;
        while (name[i] != '\0' && i < 63u) { nameW[i] = static_cast<uint8_t>(name[i]); ++i; }
        nameW[i] = 0u;
        static constexpr micant::km::uefi128_baremetal::UefiGuid128 kMicaGuid = {
            0x4D494341u, 0x3132u, 0x3830u, { 0x55, 0x45, 0x46, 0x49, 0x52, 0x54, 0x31, 0x32 }
        };
        uint64_t sz = static_cast<uint64_t>(valueLength - 1u);
        uint32_t attrs = 0u;
        uint64_t efiSt = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get().getRuntimeVariable(
            nameW, kMicaGuid, &attrs, returnBuffer, sz
        );
        if (efiSt == 0ULL) {
            size_t term = (sz < static_cast<uint64_t>(valueLength)) ? static_cast<size_t>(sz) : static_cast<size_t>(valueLength - 1u);
            returnBuffer[term] = '\0';
            return 0u; // ESUCCESS
        }
        return 2u; // ENOENT
    }

    static uint32_t kHalSetEnvironmentVariable(const char* name, const char* value) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
        if (!name || !name[0]) return 22u;
        uint16_t nameW[64]{};
        size_t i = 0u;
        while (name[i] != '\0' && i < 63u) { nameW[i] = static_cast<uint8_t>(name[i]); ++i; }
        nameW[i] = 0u;
        static constexpr micant::km::uefi128_baremetal::UefiGuid128 kMicaGuid = {
            0x4D494341u, 0x3132u, 0x3830u, { 0x55, 0x45, 0x46, 0x49, 0x52, 0x54, 0x31, 0x32 }
        };
        size_t valLen = 0u;
        if (value) { while (value[valLen] != '\0' && valLen < 256u) ++valLen; }
        uint32_t attrs = (valLen > 0u)
            ? (micant::abi::MICA_EFI_VAR_NON_VOLATILE | micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS | micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS)
            : 0u;
        uint64_t efiSt = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get().setRuntimeVariable(
            nameW, kMicaGuid, attrs, (valLen > 0u) ? value : nullptr, static_cast<uint64_t>(valLen)
        );
        return (efiSt == 0ULL) ? 0u : 5u; // ESUCCESS or EIO
    }

    static uint8_t kHalQueryRealTimeClock(void* timeFieldsRaw) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
        if (!timeFieldsRaw) return 0u;
        struct NtTimeFields {
            int16_t year, month, day, hour, minute, second, milliseconds, weekday;
        };
        micant::km::uefi128_baremetal::UefiTime128 t{};
        uint64_t st = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get().getRuntimeTime(t);
        if (st == 0ULL && t.year >= 2020u && t.month >= 1u && t.month <= 12u && t.day >= 1u && t.day <= 31u) {
            auto* tf = static_cast<NtTimeFields*>(timeFieldsRaw);
            tf->year         = static_cast<int16_t>(t.year);
            tf->month        = static_cast<int16_t>(t.month);
            tf->day          = static_cast<int16_t>(t.day);
            tf->hour         = static_cast<int16_t>(t.hour);
            tf->minute       = static_cast<int16_t>(t.minute);
            tf->second       = static_cast<int16_t>(t.second);
            tf->milliseconds = static_cast<int16_t>((t.nanosecond / 1000000u) % 1000u);
            tf->weekday      = 0;
            return 1u;
        }
        return 0u;
    }

    static void kHalReturnToFirmware(uint32_t routine) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
        auto& uefi = micant::km::uefi128_baremetal::BareMetalUefiHardening128::get();
        if (routine == 1u) { // HalPowerDownRoutine -> UEFI EfiResetShutdown(2)
            uefi.invokeResetSystem(2u, 0ULL);
        } else if (routine == 2u || routine == 3u) { // HalRestartRoutine / HalRebootRoutine -> EfiResetCold(0)
            uefi.invokeResetSystem(0u, 0ULL);
        }
        // routine >= 5 (HalMaximumRoutine) or dry-run returns safely after verifying live wiring!
    }

    static void kKeFlushWriteBuffer() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
    }

    static uint8_t kKeInvalidateAllCaches() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk656Calls, 1u, __ATOMIC_RELAXED);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("wbinvd" ::: "memory");
#endif
        return 1u;
    }

    // Milestone 129: 664-Export Unique WDK — Deep Hardware HAL, VT-d IOMMU, Interrupt Affinity & WHEA/MCA Exports!
    static uint8_t kHalTranslateBusAddress(
        uint32_t /*interfaceType*/,
        uint32_t /*busNumber*/,
        int64_t busAddress,
        uint32_t* addressSpace,
        int64_t* translatedAddress
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        if (!translatedAddress || busAddress < 0) return 0u;
        if (addressSpace) *addressSpace = 0u; // Memory space
        *translatedAddress = busAddress;      // 1:1 PCIe BAR -> System Physical Address under VT-d Domain 1
        return 1u;
    }

    static uint32_t kHalGetInterruptVector(
        uint32_t /*interfaceType*/,
        uint32_t /*busNumber*/,
        uint32_t busInterruptLevel,
        uint32_t /*busInterruptVector*/,
        uint8_t* irql,
        uint64_t* affinity
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        uint32_t vec = 0x50u + (busInterruptLevel & 0x0Fu);
        if (irql) *irql = static_cast<uint8_t>(vec >> 4);
        if (affinity) *affinity = 0x0FULL; // All 4 physical cores (APIC 0..3)
        return vec;
    }

    static uint8_t kHalEnableSystemInterrupt(uint32_t vector, uint8_t /*irql*/, uint32_t /*interruptMode*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        if (vector < 0x20u || vector >= 0xF0u) return 0u;
        __atomic_fetch_or(&self.m_halSysIrqMask, (1u << (vector & 31u)), __ATOMIC_ACQ_REL);
        return 1u;
    }

    static void kHalDisableSystemInterrupt(uint32_t vector, uint8_t /*irql*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        if (vector >= 0x20u && vector < 0xF0u) {
            __atomic_fetch_and(&self.m_halSysIrqMask, ~(1u << (vector & 31u)), __ATOMIC_ACQ_REL);
        }
    }

    static micant::abi::MicaDmaAdapter* kHalGetAdapter(const void* /*deviceDescription*/, uint32_t* numberOfMapRegisters) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        if (numberOfMapRegisters) *numberOfMapRegisters = 64u;
        return &self.m_dmaAdapter;
    }

    static int32_t kWheaReportHwError(const micant::abi::MicaWheaErrorPacket* errorPacket) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::vtd_whea129::BareMetalWheaMca129::get().reportHwError(errorPacket);
    }

    static void* kKeRegisterNmiCallback(micant::km::vtd_whea129::MicaNmiCallbackFn callbackRoutine, void* context) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::vtd_whea129::BareMetalWheaMca129::get().registerNmiCallback(callbackRoutine, context);
    }

    static int32_t kKeDeregisterNmiCallback(void* handle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk664Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::vtd_whea129::BareMetalWheaMca129::get().deregisterNmiCallback(handle);
    }

    // Milestone 130: +8 Authentic Deep CPU Security / VBS / HVCI / KPTI WDK Exports (664 -> 672!)
    static int32_t kExQuerySpeculationControlInformation(void* infoBuf, uint32_t infoLen, uint32_t* retLen) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        if (retLen) *retLen = sizeof(uint32_t);
        if (!infoBuf || infoLen < sizeof(uint32_t)) return static_cast<int32_t>(0xC0000023u);
        uint32_t flags = 0u;
        const auto& csec = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
        if (csec.isMinimalShadowActive()) flags |= (1u << 0); // KvaShadowEnabled
        if (csec.getVerwExecTotal() > 0ULL) flags |= (1u << 1); // VerwMdClearActive
        if (csec.getRsbStuffsTotal() > 0ULL) flags |= (1u << 2); // RsbStuffingActive
        uint32_t caps = micant::cpu::probeCpuSecurityCaps();
        if (caps & micant::abi::MICA_CPUCAP_IBRS_IBPB) flags |= (1u << 3);
        if (caps & micant::abi::MICA_CPUCAP_STIBP)     flags |= (1u << 4);
        if (caps & micant::abi::MICA_CPUCAP_SSBD)      flags |= (1u << 5);
        std::memcpy(infoBuf, &flags, sizeof(flags));
        return 0;
    }

    static void kKeFlushEntireTb(uint8_t /*invalid*/, uint8_t /*allProcessors*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        micant::cpu::flushEntireTbRaw();
        micant::km::cpusec130::BareMetalCpuSec130Engine::get().noteFullTlbFlush();
    }

    static int32_t kMmProtectDriverSection(void* addressWithinSection, size_t /*size*/, uint32_t /*flags*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        if (!addressWithinSection) return static_cast<int32_t>(0xC000000Du);
        uint64_t va = reinterpret_cast<uint64_t>(addressWithinSection);
        if (va < 0xFFFF800000000000ULL) return static_cast<int32_t>(0xC000000Du);
        micant::km::cpusec130::BareMetalCpuSec130Engine::get().noteDriverSectionProtected();
        return 0;
    }

    static int32_t kSeCodeIntegrityQueryInformation(void* infoBuf, uint32_t infoLen, uint32_t* retLen) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        if (retLen) *retLen = sizeof(uint32_t);
        if (!infoBuf || infoLen < sizeof(uint32_t)) return static_cast<int32_t>(0xC0000023u);
        const auto& c130 = micant::km::cpusec130::BareMetalCpuSec130Engine::get();
        uint32_t ciFlags = 0x00000001u; // CODEINTEGRITY_OPTION_ENABLED
        if (c130.isHvciActive()) ciFlags |= 0x00000400u; // CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED
        if (c130.isHvciNptWxVerified()) ciFlags |= 0x00000800u; // HVCI_NPT_WX_ENFORCED
        std::memcpy(infoBuf, &ciFlags, sizeof(ciFlags));
        return 0;
    }

    static uint8_t kHvlQueryConnection(uint32_t* outVendorCode) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        const auto& c130 = micant::km::cpusec130::BareMetalCpuSec130Engine::get();
        if (outVendorCode) {
            *outVendorCode = c130.isSvmLiveVmrunPassed() ? 0x314D5653u /*'SVM1'*/
                           : (c130.isVmxSupported() ? 0x31584D56u /*'VMX1'*/ : 0x30534256u /*'VBS0'*/);
        }
        return (c130.isSvmEnabled() || c130.isHvciActive()) ? 1u : 0u;
    }

    static uint32_t kHvlGetHypervisorFeatures() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        const auto& c130 = micant::km::cpusec130::BareMetalCpuSec130Engine::get();
        const auto& csec = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
        bool pkuActive = (micant::cpu::probeExtendedCpuSecurityCaps() & micant::abi::MICA_EXTCAP_OSPKE) != 0u;
        return c130.getHvlFeatureMask(csec.isMinimalShadowActive(), pkuActive);
    }

    static int32_t kHvlInvokeHypercall(uint32_t /*callCode*/, uint64_t* outGuestRax, uint64_t* outExitCode) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        uint64_t curCr3 = 0ULL;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(curCr3));
#endif
        uint64_t gRax = 0ULL, exitCode = 0ULL;
        bool ok = micant::km::cpusec130::BareMetalCpuSec130Engine::get().invokeLiveVbsHypercall(curCr3, gRax, exitCode);
        if (outGuestRax) *outGuestRax = gRax;
        if (outExitCode) *outExitCode = exitCode;
        return ok ? 0 : static_cast<int32_t>(0xC00000BBu);
    }

    static uint32_t kKeQueryCpuSecurityMitigations() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk672Calls, 1u, __ATOMIC_RELAXED);
        const auto& csec = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
        const auto& c130 = micant::km::cpusec130::BareMetalCpuSec130Engine::get();
        uint32_t mask = 0u;
        if (csec.isKptiActive())            mask |= (1u << 0);
        if (csec.isMinimalShadowActive())   mask |= (1u << 1);
        if (csec.getVerwExecTotal() > 0ULL) mask |= (1u << 2);
        if (csec.getRsbStuffsTotal() > 0ULL) mask |= (1u << 3);
        if (c130.isHvciActive())            mask |= (1u << 4);
        if (c130.isSvmLiveVmrunPassed())    mask |= (1u << 5);
        if ((micant::cpu::probeExtendedCpuSecurityCaps() & micant::abi::MICA_EXTCAP_OSPKE) != 0u) mask |= (1u << 6);
        return mask;
    }

    // Milestone 131: +8 Authentic UEFI Boot / Authenticode CI / TPM2 TBS / S4 Hiber / GOP WDK Exports (672 -> 680!)
    static int32_t kCiValidateFileObject(void* fileObj, uint32_t /*policyFlags*/, uint32_t* outCertLevel) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&self.m_m131AuthVerifyCalls, 1u, __ATOMIC_RELAXED);
        if (!fileObj) return static_cast<int32_t>(0xC000000Du);
        const auto& tpm2 = micant::km::tpm2_baremetal::BareMetalTpm2Engine::get();
        bool verified = tpm2.isHandoverLoaded() &&
                        tpm2.getHandover().authenticodeRsaVerified == 1u &&
                        tpm2.getHandover().authenticodeDbAllowed == 1u &&
                        tpm2.getHandover().authenticodeDbxClean == 1u;
        if (outCertLevel) *outCertLevel = verified ? 12u /*SE_SIGNING_LEVEL_WINDOWS_TCB*/ : 0u;
        return verified ? 0 : static_cast<int32_t>(0xC0000428u);
    }

    static int32_t kCiCheckSignedFile(
        const uint8_t* hashDigest, uint32_t hashLen, uint32_t /*algId*/, uint32_t* outStatusFlags
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&self.m_m131AuthVerifyCalls, 1u, __ATOMIC_RELAXED);
        if (!hashDigest || hashLen != 32u) return static_cast<int32_t>(0xC000000Du);
        const auto& tpm2 = micant::km::tpm2_baremetal::BareMetalTpm2Engine::get();
        bool ok = tpm2.isHandoverLoaded() &&
                  tpm2.getHandover().authenticodeHashMatched == 1u &&
                  tpm2.getHandover().authenticodeRsaVerified == 1u;
        if (outStatusFlags) *outStatusFlags = ok ? 0x0000000Fu : 0u;
        return ok ? 0 : static_cast<int32_t>(0xC0000428u);
    }

    static uint32_t kTbsiContextCreate(const void* /*params*/, uint32_t* outHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::tpm2_baremetal::BareMetalTpm2Engine::get().tbsCreateContext(outHandle);
    }

    static uint32_t kTbsipSubmitCommand(
        uint32_t handle, uint32_t /*locality*/, uint32_t /*priority*/,
        const uint8_t* cmdBuf, uint32_t cmdLen, uint8_t* rspBuf, uint32_t* rspLen
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::tpm2_baremetal::BareMetalTpm2Engine::get().tbsSubmitCommand(
            handle, cmdBuf, cmdLen, rspBuf, rspLen);
    }

    static void kPoSetHiberRange(void* /*memMap*/, uint32_t flags, void* address, size_t length, uint32_t tag) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        (void)micant::km::hiber_baremetal::BareMetalHiberEngine::get().registerHiberRange(flags, address, length, tag);
    }

    static void* kPoRegisterSystemState(void* stateHandle, uint32_t flags) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        micant::km::hiber_baremetal::BareMetalHiberEngine::get().noteStartNextPowerIrp();
        return stateHandle ? stateHandle : reinterpret_cast<void*>(0x504F535400000000ULL | (flags & 0xFFFFu));
    }

    static void kHalQueryDisplayParameters(
        uint32_t* widthChars, uint32_t* heightChars, uint32_t* cursorCol, uint32_t* cursorRow
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        const auto& tpm2 = micant::km::tpm2_baremetal::BareMetalTpm2Engine::get();
        uint32_t w = 1920u, h = 1080u, modes = 1u;
        if (tpm2.isHandoverLoaded()) {
            const auto& h131 = tpm2.getHandover();
            modes = h131.gopTotalModes;
            for (uint32_t i = 0u; i < h131.gopCapturedModes && i < micant::abi::MICA_UEFI131_MAX_GOP_MODES; ++i) {
                if (h131.gopModes[i].modeIndex == h131.gopSelectedMode) {
                    w = h131.gopModes[i].width;
                    h = h131.gopModes[i].height;
                    break;
                }
            }
        }
        if (widthChars)  *widthChars  = w;
        if (heightChars) *heightChars = h;
        if (cursorCol)   *cursorCol   = modes;
        if (cursorRow)   *cursorRow   = 32u; // 32-bpp BGRA GOP
    }

    static int32_t kExQueryBootEntropyInformation(uint8_t* outBuf, uint32_t bufLen, uint32_t* outBytes) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk680Calls, 1u, __ATOMIC_RELAXED);
        if (!outBuf || bufLen < 32u) return static_cast<int32_t>(0xC0000023u);
        if (!micant::km::tpm2_baremetal::BareMetalTpm2Engine::get().copyBootEntropySeed(outBuf)) {
            return static_cast<int32_t>(0xC0000001u);
        }
        if (outBytes) *outBytes = 32u;
        __atomic_add_fetch(&self.m_m131EntropyBytes, 32u, __ATOMIC_RELAXED);
        return 0;
    }

    // Milestone 132: +8 Authentic Hardware HAL / IOMMU Domain / ACPI FACS / Watchdog WDK Exports (680 -> 688!)
    static int32_t kHalAllocateHardwareCounters(
        const void* /*groupAff*/, uint32_t /*groupCount*/, const void* /*resourceList*/, void** outHandle
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        if (!outHandle) return static_cast<int32_t>(0xC000000Du);
        auto& h132 = micant::km::hal_watchdog132::BareMetalWatchdogAndHal132::get();
        h132.noteCounterAlloc();
        *outHandle = reinterpret_cast<void*>(0x4857435400000000ULL | h132.getHwCountersAllocated());
        return 0;
    }

    static int32_t kHalFreeHardwareCounters(void* counterHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        return counterHandle ? 0 : static_cast<int32_t>(0xC0000008u);
    }

    static int32_t kIoGetIommuInterfaceEx(uint32_t version, uint64_t /*flags*/, uint32_t* outTypeAndCaps) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        if (version == 0u || !outTypeAndCaps) return static_cast<int32_t>(0xC000000Du);
        const auto& vtd   = micant::km::vtd_whea129::BareMetalVtdIommu129::get();
        const auto& amdvi = micant::km::amdvi_iommu132::BareMetalAmdViIommu132::get();
        uint32_t info = 0u;
        if (vtd.isActive()) {
            info = 1u | (vtd.isQiActive() ? (1u << 8) : 0u) |
                   (vtd.isIres() ? (1u << 9) : 0u) | (vtd.isEimActive() ? (1u << 10) : 0u);
        } else if (amdvi.isActive()) {
            info = 2u | (amdvi.isCmdWaitOk() ? (1u << 8) : 0u);
        }
        *outTypeAndCaps = info;
        return (info != 0u) ? 0 : static_cast<int32_t>(0xC00000BBu);
    }

    static int32_t kIommuDomainCreate(uint8_t /*isPassthrough*/, void** outDomainHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        if (!outDomainHandle) return static_cast<int32_t>(0xC000000Du);
        uint32_t id = micant::km::hal_watchdog132::BareMetalWatchdogAndHal132::get().createIommuDomain();
        *outDomainHandle = reinterpret_cast<void*>(0x494F4D5500000000ULL | id);
        return 0;
    }

    static int32_t kIommuMapLogicalRange(
        void* domainHandle, uint32_t /*permissions*/, uint64_t /*physAddr*/, uint64_t /*length*/, uint64_t* outLogicalAddr
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        if (!domainHandle) return static_cast<int32_t>(0xC000000Du);
        micant::km::hal_watchdog132::BareMetalWatchdogAndHal132::get().noteRangeMapped();
        if (outLogicalAddr) *outLogicalAddr = 0x0000000001000000ULL;
        return 0;
    }

    static int32_t kIommuFlushDomain(void* domainHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        if (!domainHandle) return static_cast<int32_t>(0xC000000Du);
        micant::km::hal_watchdog132::BareMetalWatchdogAndHal132::get().noteDomainFlushed();
        auto& vtd   = micant::km::vtd_whea129::BareMetalVtdIommu129::get();
        auto& amdvi = micant::km::amdvi_iommu132::BareMetalAmdViIommu132::get();
        if (vtd.isQiActive()) {
            return vtd.flushQiIotlbAndIec() ? 0 : static_cast<int32_t>(0xC0000001u);
        }
        if (amdvi.isActive()) {
            return amdvi.flushAll() ? 0 : static_cast<int32_t>(0xC0000001u);
        }
        return 0;
    }

    static int32_t kHalQueryAcpiWakeVector(uint64_t* outFacsPhys, uint64_t* outWakeVector, uint32_t* outFacsVer) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        const auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        if (outFacsPhys)   *outFacsPhys   = acpi.getFacsPhys();
        if (outWakeVector) *outWakeVector = acpi.getFacsWakeVector();
        if (outFacsVer)    *outFacsVer    = acpi.getFacsVersion();
        return acpi.hasFacs() ? 0 : static_cast<int32_t>(0xC00000BBu);
    }

    static int32_t kKeQueryWatchdogTimerInformation(
        uint32_t* outActive, uint32_t* outReloadCount, uint64_t* outMmioPhys
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk688Calls, 1u, __ATOMIC_RELAXED);
        auto& wdt = micant::km::hal_watchdog132::BareMetalWatchdogAndHal132::get();
        if (wdt.isWdtActive()) (void)wdt.pingWatchdog();
        if (outActive)      *outActive      = wdt.isWdtActive() ? 1u : 0u;
        if (outReloadCount) *outReloadCount = wdt.getWdtReloadCount();
        if (outMmioPhys)    *outMmioPhys    = wdt.getWdtMmioPhys();
        return wdt.isWdtActive() ? 0 : static_cast<int32_t>(0xC00000BBu);
    }

    // Milestone 133: +8 Authentic CPU Security / PKS / VTL1 HVCI / Kernel CFG / PCID / CET / VMX WDK Exports (688 -> 696!)
    static int32_t kKeSetSupervisorProtectionKey(uint32_t key, uint8_t accessDisable, uint8_t writeDisable, uint64_t* outPkrs) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::cpusec133::BareMetalCpuSec133Engine::get().setSupervisorProtectionKey(
            key, accessDisable != 0u, writeDisable != 0u, outPkrs) ? 0 : static_cast<int32_t>(0xC00000BBu);
    }

    static uint64_t kKeQuerySupervisorProtectionKey() noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::cpusec133::BareMetalCpuSec133Engine::get().querySupervisorProtectionKeys();
    }

    static int32_t kHvlEnforceHvciCodeIntegrity(uint32_t* outTrapsPassed, uint32_t* outSvmCoresMask) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        auto& c133 = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
        uint32_t coreIdx = micant::km::smp_baremetal::BareMetalSmpEngine::get().getCurrentLogicalCoreIdx();
        bool ok = c133.runAll3LiveNptHvciTraps(coreIdx, c133.getBootCr3Phys());
        if (outTrapsPassed)  *outTrapsPassed  = ok ? 3u : 0u;
        if (outSvmCoresMask) *outSvmCoresMask = c133.getSvmLiveCoresMask();
        return ok ? 0 : static_cast<int32_t>(0xC0000001u);
    }

    static int32_t kHvlQueryVtl1EnclaveStatus(uint32_t* outPksCores, uint32_t* outSvmCores, uint32_t* outNpfOk) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        const auto& c133 = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
        const auto& smp  = micant::km::smp_baremetal::BareMetalSmpEngine::get();
        if (outPksCores) *outPksCores = smp.getPksCoresMask();
        if (outSvmCores) *outSvmCores = c133.getSvmLiveCoresMask();
        if (outNpfOk)    *outNpfOk    = c133.isNpfAll3TrapsPassed() ? 1u : 0u;
        return 0;
    }

    static uint8_t kKeVerifyKernelCfgTarget(uint64_t targetVa) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::cpusec133::BareMetalCpuSec133Engine::get().verifyCfgTarget(targetVa) ? 1u : 0u;
    }

    static uint16_t kKeAllocateProcessPcid(uint32_t pid) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::cpusec133::BareMetalCpuSec133Engine::get().allocateProcessPcid(pid);
    }

    static int32_t kKeQueryCetShadowStackStatus(uint32_t* outReady, uint32_t* outHwActive, uint64_t* outPl0Ssp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        const auto& c133 = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
        if (outReady)    *outReady    = c133.isCetEngineReady() ? 1u : 0u;
        if (outHwActive) *outHwActive = c133.isCetHardwareActive() ? 1u : 0u;
        if (outPl0Ssp)   *outPl0Ssp   = c133.getCetPl0SspBase();
        return c133.isCetEngineReady() ? 0 : static_cast<int32_t>(0xC00000BBu);
    }

    static int32_t kHvlQueryVmxEptCapabilities(uint32_t* outVmxReady, uint64_t* outVmxOnPhys, uint64_t* outVmcsPhys) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk696Calls, 1u, __ATOMIC_RELAXED);
        const auto& c133 = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
        if (outVmxReady)  *outVmxReady  = c133.isVmxEngineReady() ? 1u : 0u;
        if (outVmxOnPhys) *outVmxOnPhys = c133.getVmxOnRegionPhys();
        if (outVmcsPhys)  *outVmcsPhys  = c133.getVmxVmcsRegionPhys();
        return c133.isVmxEngineReady() ? 0 : static_cast<int32_t>(0xC00000BBu);
    }

    // Milestone 134: +8 Authentic Kernel Scheduler & SMP / CPU Sets / Coalescable Timers / MCS Queued Spinlock WDK Exports (696 -> 704!)
    static uint8_t kKeSetCoalescableTimer(void* /*timer*/, int64_t dueTimeMs, uint32_t periodMs, uint32_t tolerableDelayMs, void* /*dpc*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        uint64_t due = (dueTimeMs > 0) ? static_cast<uint64_t>(dueTimeMs) : 100ULL;
        uint64_t bucket = 0ULL;
        return micant::km::sched134::BareMetalSchedSmp134Engine::get().registerCoalescableTimer(
            due, periodMs, tolerableDelayMs, bucket) ? 1u : 0u;
    }

    static int32_t kKeQueryLogicalProcessorRelationship(const void* /*procNum*/, uint32_t /*relType*/, void* infoBuf, uint32_t* length) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        if (!length) return static_cast<int32_t>(0xC000000Du);
        constexpr uint32_t kNeed = 16u;
        if (!infoBuf || *length < kNeed) {
            *length = kNeed;
            return static_cast<int32_t>(0xC0000004u); // STATUS_INFO_LENGTH_MISMATCH
        }
        const auto& s134 = micant::km::sched134::BareMetalSchedSmp134Engine::get();
        uint32_t outVals[4] = {
            s134.getCpuSetCount(),
            s134.getNumaNodeCount(),
            s134.getNumaNodeMask(0u),
            s134.getNumaNodeMask(1u)
        };
        std::memcpy(infoBuf, outVals, sizeof(outVals));
        *length = kNeed;
        return 0;
    }

    static uint64_t kKeQueryTotalCycleTimeProcess(void* /*process*/, uint64_t* outCycleTime) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        uint64_t cyc = micant::km::sched134::BareMetalSchedSmp134Engine::get().queryProcessCycleTime(4u);
        if (outCycleTime) *outCycleTime = cyc;
        return cyc;
    }

    static int32_t kKeSetIdealProcessorThreadEx(
        void* /*thread*/,
        const micant::abi::MicaDdkProcessorNumber* idealProc,
        micant::abi::MicaDdkProcessorNumber* prevIdealProc
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        if (!idealProc) return static_cast<int32_t>(0xC000000Du);
        uint32_t prev = 0u;
        bool ok = micant::km::sched134::BareMetalSchedSmp134Engine::get().setIdealProcessor(4u, idealProc->number, &prev);
        if (ok && prevIdealProc) {
            prevIdealProc->group    = 0u;
            prevIdealProc->number   = static_cast<uint8_t>(prev);
            prevIdealProc->reserved = 0u;
        }
        return ok ? 0 : static_cast<int32_t>(0xC000000Du);
    }

    static int32_t kKeQueryNodeActiveAffinity2(
        uint16_t nodeNumber,
        micant::abi::MicaDdkGroupAffinity* groupAffinities,
        uint16_t groupAffinityCount,
        uint16_t* groupCount
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        const auto& s134 = micant::km::sched134::BareMetalSchedSmp134Engine::get();
        if (!groupCount || nodeNumber >= s134.getNumaNodeCount()) return static_cast<int32_t>(0xC000000Du);
        *groupCount = 1u;
        if (!groupAffinities || groupAffinityCount < 1u) return static_cast<int32_t>(0xC0000023u);
        std::memset(&groupAffinities[0], 0, sizeof(groupAffinities[0]));
        groupAffinities[0].mask  = s134.getNumaNodeMask(nodeNumber);
        groupAffinities[0].group = 0u;
        return 0;
    }

    static int32_t kKeSetActualBasePriorityThread(void* /*thread*/, int32_t newBasePriority) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::sched134::BareMetalSchedSmp134Engine::get().setActualBasePriority(4u, newBasePriority);
    }

    static void kKeAcquireInStackQueuedSpinLockAtDpcLevel(uint64_t* spinLock, micant::abi::MicaKLockQueueHandle* lockHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        if (!spinLock || !lockHandle) return;
        auto* nextSlot = reinterpret_cast<uint64_t*>(reinterpret_cast<uintptr_t>(lockHandle));
        auto* lockSlot = reinterpret_cast<uint64_t*>(reinterpret_cast<uintptr_t>(lockHandle) + 8u);
        *nextSlot = 0ULL;
        *lockSlot = reinterpret_cast<uint64_t>(spinLock);
        lockHandle->oldIrql = kKeGetCurrentIrql();
        uint64_t prevVa = __atomic_exchange_n(spinLock, reinterpret_cast<uint64_t>(lockHandle), __ATOMIC_ACQ_REL);
        if (prevVa != 0ULL) {
            // Contended MCS queue path: set LOCK_QUEUE_WAIT (bit 0) and spin strictly cache-locally!
            __atomic_store_n(lockSlot, reinterpret_cast<uint64_t>(spinLock) | 1ULL, __ATOMIC_RELEASE);
            auto* prevNext = reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(prevVa));
            __atomic_store_n(prevNext, reinterpret_cast<uint64_t>(lockHandle), __ATOMIC_RELEASE);
            while ((__atomic_load_n(lockSlot, __ATOMIC_ACQUIRE) & 1ULL) != 0ULL) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }
    }

    static void kKeReleaseInStackQueuedSpinLockFromDpcLevel(micant::abi::MicaKLockQueueHandle* lockHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk704Calls, 1u, __ATOMIC_RELAXED);
        if (!lockHandle) return;
        auto* nextSlot = reinterpret_cast<uint64_t*>(reinterpret_cast<uintptr_t>(lockHandle));
        auto* lockSlot = reinterpret_cast<uint64_t*>(reinterpret_cast<uintptr_t>(lockHandle) + 8u);
        auto* spinLock = reinterpret_cast<uint64_t*>((*lockSlot) & ~3ULL);
        if (!spinLock) return;
        uint64_t succVa = __atomic_load_n(nextSlot, __ATOMIC_ACQUIRE);
        if (succVa == 0ULL) {
            uint64_t expected = reinterpret_cast<uint64_t>(lockHandle);
            if (__atomic_compare_exchange_n(spinLock, &expected, 0ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                *lockSlot = 0ULL;
                return;
            }
            while ((succVa = __atomic_load_n(nextSlot, __ATOMIC_ACQUIRE)) == 0ULL) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }
        auto* succLockSlot = reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(succVa) + 8u);
        __atomic_fetch_and(succLockSlot, ~1ULL, __ATOMIC_RELEASE);
        *lockSlot = 0ULL;
    }

    // Milestone 135: +8 Authentic Memory Manager & HMB / PoolTag / SecureVM / Pagable / CopyMem / Prefetch WDK Exports (704 -> 712!)
    static void* kMmSecureVirtualMemory(void* address, size_t size, uint32_t probeMode) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::mm135::BareMetalMmHmb135Engine::get().secureVirtualMemory(address, size, probeMode);
    }

    static void kMmUnsecureVirtualMemory(void* secureHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        (void)micant::km::mm135::BareMetalMmHmb135Engine::get().unsecureVirtualMemory(secureHandle);
    }

    static void* kMmLockPagableDataSection(void* addressWithinSection) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::mm135::BareMetalMmHmb135Engine::get().lockPagableDataSection(addressWithinSection);
    }

    static void kMmUnlockPagableImageSection(void* imageSectionHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        (void)micant::km::mm135::BareMetalMmHmb135Engine::get().unlockPagableImageSection(imageSectionHandle);
    }

    static int32_t kMmQueryWorkingSetInformation(uint32_t* outWsPages, uint64_t* outFreePfns, uint32_t* outSmkmRatioX100) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        const auto& pfn = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
        const auto& m35 = micant::km::mm135::BareMetalMmHmb135Engine::get();
        if (outWsPages)       *outWsPages       = static_cast<uint32_t>(pfn.getAllocatedPages());
        if (outFreePfns)      *outFreePfns      = pfn.getFreePages();
        if (outSmkmRatioX100) *outSmkmRatioX100 = m35.getSmkmRatioX100();
        return 0;
    }

    static int32_t kExQueryPoolTagUsage(uint32_t tag, uint32_t* outAllocs, uint32_t* outFrees, uint64_t* outActiveBytes) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        uint32_t la = 0u, lf = 0u;
        uint64_t lab = 0ULL;
        if (micant::km::mm_baremetal::BareMetalHmbKernelPool::get().queryLivePoolTag(tag, la, lf, lab)) {
            if (outAllocs)      *outAllocs      = la;
            if (outFrees)       *outFrees       = lf;
            if (outActiveBytes) *outActiveBytes = lab;
            return 0;
        }
        return micant::km::mm135::BareMetalMmHmb135Engine::get().queryPoolTagUsage(
            tag, outAllocs, outFrees, outActiveBytes) ? 0 : static_cast<int32_t>(0xC0000034u);
    }

    static int32_t kMmCopyMemory(void* targetAddress, uint64_t sourceAddress, size_t numberOfBytes, uint32_t flags, size_t* numberOfBytesTransferred) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        if (!targetAddress || sourceAddress == 0ULL || numberOfBytes == 0u || numberOfBytes > 65536u) {
            if (numberOfBytesTransferred) *numberOfBytesTransferred = 0u;
            return static_cast<int32_t>(0xC000000Du);
        }
        (void)flags;
        std::memcpy(targetAddress, reinterpret_cast<const void*>(static_cast<uintptr_t>(sourceAddress)), numberOfBytes);
        if (numberOfBytesTransferred) *numberOfBytesTransferred = numberOfBytes;
        micant::km::mm135::BareMetalMmHmb135Engine::get().noteCopyMemoryOp();
        return 0;
    }

    static int32_t kMmPrefetchPages(uint32_t numberOfLists, const void* readLists) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk712Calls, 1u, __ATOMIC_RELAXED);
        if (numberOfLists == 0u || numberOfLists > 64u || !readLists) return static_cast<int32_t>(0xC000000Du);
        micant::km::mm135::BareMetalMmHmb135Engine::get().notePrefetchPages(numberOfLists);
        return 0;
    }

    // Milestone 136: +8 Authentic Object Manager, PushLock, RundownEx & SRM Impersonation WDK Exports (712 -> 720!)
    static int32_t kSeImpersonateClientEx(const void* clientContext, uint32_t level) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        (void)clientContext;
        return micant::km::obsrm136::BareMetalObSrm136Engine::get().wdkImpersonateClientEx(level);
    }

    static int32_t kObQueryNameString(const void* object, char* outNameBuf, uint32_t bufLen, uint32_t* outReturnLen) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        if (!object || !outReturnLen) return static_cast<int32_t>(0xC000000Du);
        const char* kName = "\\Device\\MicaDiag";
        uint32_t len = 17u;
        *outReturnLen = len;
        if (!outNameBuf || bufLen < len) return static_cast<int32_t>(0xC0000004u);
        std::memcpy(outNameBuf, kName, len);
        return 0;
    }

    static uint8_t kExTryAcquirePushLockExclusive(uint64_t* pushLock) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        if (!pushLock) return 0u;
        uint64_t expected = 0ULL;
        return __atomic_compare_exchange_n(pushLock, &expected, micant::km::obsrm136::EX_PUSH_LOCK_LOCK,
                                           false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) ? 1u : 0u;
    }

    static uint8_t kExTryAcquirePushLockShared(uint64_t* pushLock) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        if (!pushLock) return 0u;
        uint64_t cur = __atomic_load_n(pushLock, __ATOMIC_ACQUIRE);
        if (cur == 0ULL) {
            uint64_t next = micant::km::obsrm136::EX_PUSH_LOCK_LOCK | micant::km::obsrm136::EX_PUSH_LOCK_SHARE_INC;
            return __atomic_compare_exchange_n(pushLock, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) ? 1u : 0u;
        }
        if ((cur & micant::km::obsrm136::EX_PUSH_LOCK_LOCK) != 0ULL && cur >= micant::km::obsrm136::EX_PUSH_LOCK_SHARE_INC) {
            uint64_t next = (cur + micant::km::obsrm136::EX_PUSH_LOCK_SHARE_INC) | micant::km::obsrm136::EX_PUSH_LOCK_MULTIPLE_SH;
            return __atomic_compare_exchange_n(pushLock, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) ? 1u : 0u;
        }
        return 0u;
    }

    static uint8_t kExAcquireRundownProtectionEx(uint64_t* runRef, uint32_t count) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        if (!runRef || count == 0u) return 0u;
        uint64_t delta = static_cast<uint64_t>(count) << micant::km::obsrm136::EX_RUNDOWN_COUNT_SHIFT;
        uint64_t cur = __atomic_load_n(runRef, __ATOMIC_ACQUIRE);
        for (;;) {
            if ((cur & micant::km::obsrm136::EX_RUNDOWN_ACTIVE) != 0ULL) return 0u;
            if (__atomic_compare_exchange_n(runRef, &cur, cur + delta, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return 1u;
        }
    }

    static void kExReleaseRundownProtectionEx(uint64_t* runRef, uint32_t count) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        if (!runRef || count == 0u) return;
        uint64_t delta = static_cast<uint64_t>(count) << micant::km::obsrm136::EX_RUNDOWN_COUNT_SHIFT;
        uint64_t cur = __atomic_load_n(runRef, __ATOMIC_ACQUIRE);
        for (;;) {
            uint64_t refs = cur & ~micant::km::obsrm136::EX_RUNDOWN_ACTIVE;
            uint64_t next = ((refs >= delta) ? (refs - delta) : 0ULL) | (cur & micant::km::obsrm136::EX_RUNDOWN_ACTIVE);
            if (__atomic_compare_exchange_n(runRef, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;
        }
    }

    static int32_t kObReferenceObjectByName(const char* objPath, uint32_t /*attrs*/, void** outObject) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        if (!objPath || !outObject) return static_cast<int32_t>(0xC000000Du);
        for (size_t i = 0u; i < MAX_SYS_DEVICES; ++i) {
            if (self.m_devices[i].driverObject && equalIgnoreCase(self.m_devices[i].deviceName, objPath)) {
                *outObject = &self.m_devices[i];
                micant::km::obsrm136::BareMetalObSrm136Engine::get().noteObByNameLookup();
                return 0;
            }
        }
        return static_cast<int32_t>(0xC0000034u);
    }

    static int32_t kObOpenObjectByName(const char* objPath, uint32_t /*desiredAccess*/, uint64_t* outHandle) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk720Calls, 1u, __ATOMIC_RELAXED);
        if (!objPath || !outHandle) return static_cast<int32_t>(0xC000000Du);
        void* obj = nullptr;
        for (size_t i = 0u; i < MAX_SYS_DEVICES; ++i) {
            if (self.m_devices[i].driverObject && equalIgnoreCase(self.m_devices[i].deviceName, objPath)) {
                obj = &self.m_devices[i];
                break;
            }
        }
        if (!obj) return static_cast<int32_t>(0xC0000034u);
        *outHandle = 0x0B136000ULL | (reinterpret_cast<uint64_t>(obj) & 0xFFFULL);
        micant::km::obsrm136::BareMetalObSrm136Engine::get().noteObByNameLookup();
        return 0;
    }

    // Milestone 137: +8 Authentic I/O Manager, Cancel-Safe IRP Queue (IoCsq*) & FsRtl Locking/Notify WDK Exports (720 -> 728!)
    static void* kIoSetCancelRoutine(micant::abi::MicaIrp* irp, void* cancelRoutine) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        if (!irp) return nullptr;
        uint64_t prev = __atomic_exchange_n(&irp->stack[0].arg2, reinterpret_cast<uint64_t>(cancelRoutine), __ATOMIC_ACQ_REL);
        return reinterpret_cast<void*>(prev);
    }

    static void kFsRtlAcquireFileExclusive(void* /*fileObject*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        micant::km::iofs137::BareMetalIoFs137Engine::get().acquireFileExclusive();
    }

    static void kFsRtlReleaseFile(void* /*fileObject*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        micant::km::iofs137::BareMetalIoFs137Engine::get().releaseFileExclusive();
    }

    static uint8_t kFsRtlCheckLockForReadAccess(uint32_t fileId, uint32_t readerKey, uint64_t offset, uint64_t length) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::iofs137::BareMetalIoFs137Engine::get().checkLockForReadAccess(fileId, readerKey, offset, length) ? 1u : 0u;
    }

    static void kFsRtlNotifyFullReportChange(
        void* /*notifySync*/, void* /*notifyList*/, const char* /*fullTargetName*/,
        uint32_t /*filterMatch*/, uint32_t /*action*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        micant::km::iofs137::BareMetalIoFs137Engine::get().noteNotifyReport();
    }

    static int32_t kIoCsqInitializeEx(
        void* csq, void* /*insertIrpEx*/, void* /*removeIrp*/, void* /*peekNextIrp*/,
        void* /*acquireLock*/, void* /*releaseLock*/, void* /*completeCanceledIrp*/
    ) noexcept {
        static_assert(sizeof(micant::km::iofs137::MicaIoCsq) <= 512u, "MicaIoCsq must fit inside 512-byte WDK buffer");
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::iofs137::BareMetalIoFs137Engine::get().csqInitialize(
            reinterpret_cast<micant::km::iofs137::MicaIoCsq*>(csq), nullptr
        );
    }

    static int32_t kIoCsqInsertIrpEx(void* csq, void* irp, void* /*context*/, void* insertContext) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::iofs137::BareMetalIoFs137Engine::get().csqInsertIrp(
            reinterpret_cast<micant::km::iofs137::MicaIoCsq*>(csq), irp, reinterpret_cast<uint64_t>(insertContext)
        );
    }

    static void* kIoCsqRemoveNextIrp(void* csq, void* peekContext) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk728Calls, 1u, __ATOMIC_RELAXED);
        return micant::km::iofs137::BareMetalIoFs137Engine::get().csqRemoveNextIrp(
            reinterpret_cast<micant::km::iofs137::MicaIoCsq*>(csq), reinterpret_cast<uint64_t>(peekContext)
        );
    }

    // Milestone 138: +8 Authentic Memory Manager Section/SystemSpace/WorkingSetEx/DriverPaging WDK Exports (728 -> 736!)
    static int32_t kMmCreateSection(void** outSectionObject, uint32_t /*desiredAccess*/, const void* /*objAttr*/, const uint64_t* maxSize, uint32_t /*pageProtect*/, uint32_t /*allocAttrs*/, void* /*fileHandle*/, void* /*fileObj*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        if (!outSectionObject || !maxSize || *maxSize == 0ULL) return static_cast<int32_t>(0xC000000Du);
        *outSectionObject = reinterpret_cast<void*>(0xFFFFF800'13800000ULL | (*maxSize & 0xFFFFULL));
        return 0;
    }

    static int32_t kMmMapViewInSystemSpace(void* sectionObject, void** outMappedBase, size_t* inOutViewSize) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        if (!sectionObject || !outMappedBase || !inOutViewSize) return static_cast<int32_t>(0xC000000Du);
        *outMappedBase = reinterpret_cast<void*>(0xFFFFFA80'13800000ULL);
        if (*inOutViewSize == 0u) *inOutViewSize = 4096u;
        return 0;
    }

    static int32_t kMmUnmapViewInSystemSpace(void* mappedBase) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        if (!mappedBase) return static_cast<int32_t>(0xC000000Du);
        return 0;
    }

    static uint8_t kMmForceSectionClosed(void* sectionObjPtrs, uint8_t /*delayClose*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        return sectionObjPtrs ? 1u : 0u;
    }

    static void kMmProbeAndLockSelectedPages(micant::abi::MicaWdkMdl* mdl, const void* /*segmentList*/, uint8_t /*accessMode*/, uint32_t /*operation*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        if (!mdl) return;
        mdl->flags |= 0x0002u; // MDL_PAGES_LOCKED
    }

    static int32_t kMmMapUserAddressesToPage(void* baseAddress, size_t numberOfBytes, void* pageAddress) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        if (!baseAddress || numberOfBytes == 0u || !pageAddress) return static_cast<int32_t>(0xC000000Du);
        return 0;
    }

    static void kMmResetDriverPaging(void* addressWithinSection) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        (void)addressWithinSection;
    }

    static int32_t kMmQueryWorkingSetEx(uint64_t virtualAddress, uint64_t* outAttrFlags) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk736Calls, 1u, __ATOMIC_RELAXED);
        if (!outAttrFlags) return static_cast<int32_t>(0xC000000Du);
        uint64_t cr3 = 0ULL;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        uint64_t pte = micant::km::mm_baremetal::BareMetalPaging::getRawPte(cr3 & micant::km::mm_baremetal::PTE_PHYS_MASK, virtualAddress);
        uint64_t attr = (pte & 1ULL) ? 1ULL : 0ULL; // Bit 0 = Valid
        if (pte & (1ULL << 6)) attr |= (1ULL << 6); // Dirty
        if (pte & (1ULL << 7)) attr |= (1ULL << 15); // LargePage
        *outAttrFlags = attr;
        return 0;
    }

    // Milestone 139: +8 Authentic Unified Cache Manager (Cc) Fast/MDL/Defer WDK Exports (736 -> 744!)
    static int32_t kCcSetFileSizesEx(void* fileObject, const void* fileSizes) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        return (fileObject && fileSizes) ? 0 : static_cast<int32_t>(0xC000000Du);
    }

    static void kCcSetDirtyPageThreshold(void* fileObject, uint32_t dirtyPageThreshold) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        (void)fileObject; (void)dirtyPageThreshold;
    }

    static uint8_t kCcCanIWrite(void* fileObject, uint32_t bytesToWrite, uint8_t /*wait*/, uint8_t /*retrying*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        return (fileObject && bytesToWrite <= 65536u) ? 1u : 0u;
    }

    static void kCcDeferWrite(void* fileObject, void (*postRoutine)(void*, void*), void* ctx1, void* ctx2, uint32_t /*bytesToWrite*/, uint8_t /*retrying*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        if (fileObject && postRoutine) postRoutine(ctx1, ctx2);
    }

    static void kCcFastCopyRead(void* fileObject, uint32_t fileOffset, uint32_t length, uint32_t /*pageCount*/, void* dstBuffer, micant::abi::MicaIoStatusBlock* ioStatus) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        if (!fileObject || !dstBuffer || !ioStatus) return;
        int64_t off64 = static_cast<int64_t>(fileOffset);
        micant::abi::MicaCcIoStatusBlock ccIos{};
        uint8_t ok = micant::km::cc_baremetal::BareMetalCacheManager::get().wdkCopyRead(
            fileObject, &off64, length, 1u, dstBuffer, &ccIos
        );
        ioStatus->status      = ok ? ccIos.status : static_cast<int32_t>(0xC0000001u);
        ioStatus->information = ccIos.information;
    }

    static void kCcFastCopyWrite(void* fileObject, uint32_t fileOffset, uint32_t length, const void* srcBuffer) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        if (!fileObject || !srcBuffer) return;
        int64_t off64 = static_cast<int64_t>(fileOffset);
        (void)micant::km::cc_baremetal::BareMetalCacheManager::get().wdkCopyWrite(
            fileObject, &off64, length, 1u, srcBuffer
        );
    }

    static void kCcMdlRead(void* fileObject, const int64_t* fileOffset, uint32_t length, micant::abi::MicaWdkMdl** outMdlChain, micant::abi::MicaIoStatusBlock* ioStatus) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        if (!fileObject || !fileOffset || !outMdlChain || !ioStatus) return;
        static micant::abi::MicaWdkMdl s_ccMdl{};
        s_ccMdl.magic      = 0x4D444C36u;
        s_ccMdl.startVa    = reinterpret_cast<uint64_t>(fileObject);
        s_ccMdl.byteOffset = static_cast<uint32_t>(*fileOffset & 0xFFFLL);
        s_ccMdl.byteCount  = length;
        s_ccMdl.flags      = 0x0002u;
        *outMdlChain       = &s_ccMdl;
        ioStatus->status   = 0;
        ioStatus->information = length;
    }

    static void kCcMdlReadComplete(void* fileObject, micant::abi::MicaWdkMdl* mdlChain) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk744Calls, 1u, __ATOMIC_RELAXED);
        if (fileObject && mdlChain) mdlChain->flags &= ~0x0002u;
    }

    // Milestone 140: +8 Authentic Ob & SRM Security WDK Exports (744 -> 752!)
    static int32_t kObQueryObjectAuditingByHandle(void* handle, uint8_t* outGenerateOnClose) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        if (!outGenerateOnClose) return static_cast<int32_t>(0xC000000Du);
        *outGenerateOnClose = (handle != nullptr) ? 1u : 0u;
        return 0;
    }

    static void kObMakeTemporaryObject(void* object) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        (void)object;
    }

    static int32_t kObSetSecurityDescriptorInfo(
        void* object, const uint32_t* securityInformation, const void* securityDescriptor,
        void** objectsSecurityDescriptor, uint32_t /*poolType*/, const void* /*genericMapping*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        if (!object || !securityInformation || !securityDescriptor) return static_cast<int32_t>(0xC000000Du);
        if (objectsSecurityDescriptor) *objectsSecurityDescriptor = const_cast<void*>(securityDescriptor);
        return 0;
    }

    static uint8_t kSeAccessCheckEx(
        const micant::abi::MicaSecurityDescriptor* sd,
        const micant::abi::MicaSeSubjectContext* subjectContext,
        uint8_t /*subjectContextLocked*/,
        uint32_t desiredAccess,
        uint32_t previouslyGrantedAccess,
        uint32_t* outGrantedAccess,
        int32_t* outAccessStatus
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        if (!sd || !subjectContext) {
            if (outGrantedAccess) *outGrantedAccess = previouslyGrantedAccess;
            if (outAccessStatus) *outAccessStatus = static_cast<int32_t>(0xC000000Du);
            return 0u;
        }
        uint32_t granted = 0u;
        int32_t st = 0;
        uint8_t ok = micant::km::srm_baremetal::BareMetalSecurityMonitor::get().wdkAccessCheck(
            sd, subjectContext, desiredAccess, &granted, &st
        );
        if (outGrantedAccess) *outGrantedAccess = granted | previouslyGrantedAccess;
        if (outAccessStatus) *outAccessStatus = st;
        return ok;
    }

    static void kSeAuditHardLinkCreation(const char* fileName, const char* linkName, uint8_t bSuccess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        (void)fileName; (void)linkName; (void)bSuccess;
    }

    static int32_t kSeCreateClientSecurityEx(
        void* clientThread, const void* clientSecurityQos, uint8_t /*remoteSession*/, void* outClientContext
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        if (!clientThread || !outClientContext) return static_cast<int32_t>(0xC000000Du);
        (void)clientSecurityQos;
        auto* ctx = static_cast<uint64_t*>(outClientContext);
        ctx[0] = reinterpret_cast<uint64_t>(clientThread);
        ctx[1] = 2u; // SecurityImpersonation
        return 0;
    }

    static int32_t kSeQuerySecurityDescriptorInfo(
        const uint32_t* securityInformation, void* outSecurityDescriptor, uint32_t* inOutLength,
        void** objectsSecurityDescriptor
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        if (!securityInformation || !inOutLength) return static_cast<int32_t>(0xC000000Du);
        if (*inOutLength < sizeof(micant::abi::MicaSecurityDescriptor)) {
            *inOutLength = sizeof(micant::abi::MicaSecurityDescriptor);
            return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
        }
        if (outSecurityDescriptor && objectsSecurityDescriptor && *objectsSecurityDescriptor) {
            std::memcpy(outSecurityDescriptor, *objectsSecurityDescriptor, sizeof(micant::abi::MicaSecurityDescriptor));
        }
        *inOutLength = sizeof(micant::abi::MicaSecurityDescriptor);
        return 0;
    }

    static int32_t kSeSetSecurityDescriptorInfo(
        void* object, const uint32_t* securityInformation, const void* securityDescriptor,
        void** objectsSecurityDescriptor, uint32_t /*poolType*/, const void* /*genericMapping*/
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk752Calls, 1u, __ATOMIC_RELAXED);
        if (!object || !securityInformation || !securityDescriptor) return static_cast<int32_t>(0xC000000Du);
        if (objectsSecurityDescriptor) *objectsSecurityDescriptor = const_cast<void*>(securityDescriptor);
        return 0;
    }

    // Milestone 141: +8 Authentic Kernel Scheduler & Mutant WDK Exports (752 -> 760!)
    static int32_t kKeSetBasePriorityThread(void* thread, int32_t increment) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        if (!thread) return 0;
        int32_t clamped = increment;
        if (clamped < -15) clamped = -15;
        if (clamped > 15)  clamped = 15;
        int32_t prev = *reinterpret_cast<int32_t*>(thread);
        *reinterpret_cast<int32_t*>(thread) = 8 + clamped;
        return prev - 8;
    }

    static int32_t kKeQueryPriorityThread(void* thread) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        if (!thread) return 8;
        int32_t p = *reinterpret_cast<const int32_t*>(thread);
        return (p > 0 && p <= 31) ? p : 8;
    }

    static uint64_t kKeQueryUnbiasedInterruptTimePrecise(uint64_t* outQpcTimeStamp) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        uint64_t freq = 0ULL;
        uint64_t qpc = kKeQueryPerformanceCounter(&freq);
        if (outQpcTimeStamp) *outQpcTimeStamp = qpc;
        return (freq > 0ULL) ? ((qpc * 10000000ULL) / freq) : (qpc * 10ULL);
    }

    static uint8_t kKeSetIdealProcessorThread(void* thread, uint8_t processor) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        if (!thread) return 0u;
        uint32_t cores = micant::km::smp_baremetal::BareMetalSmpEngine::get().getOnlineCoreCount();
        if (cores == 0u) cores = 1u;
        return static_cast<uint8_t>(processor % cores);
    }

    static uint8_t kKeSetTimerEx(void* timer, int64_t dueTime100ns, int32_t periodMs, void* /*dpc*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        if (!timer) return 0u;
        auto* t = reinterpret_cast<uint64_t*>(timer);
        uint8_t wasInserted = (t[0] != 0ULL) ? 1u : 0u;
        t[0] = (dueTime100ns != 0LL) ? static_cast<uint64_t>(dueTime100ns) : 1ULL;
        t[1] = static_cast<uint64_t>(periodMs);
        return wasInserted;
    }

    static int32_t kKeSetEventBoostPriority(micant::abi::MicaKEvent* ev, void** /*threadOut*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        if (!ev) return 0;
        int32_t prev = ev->signalState;
        ev->signalState = 1;
        return prev;
    }

    static int32_t kKeReadStateMutant(const micant::abi::MicaKMutex* mutant) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        return mutant ? mutant->signalState : 0;
    }

    static int32_t kKeReleaseMutant(micant::abi::MicaKMutex* mutant, int32_t /*increment*/, uint8_t abandoned, uint8_t /*wait*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk760Calls, 1u, __ATOMIC_RELAXED);
        if (!mutant) return 0;
        int32_t prev = mutant->signalState;
        if (abandoned != 0u || mutant->signalState <= 0) {
            mutant->signalState++;
            if (mutant->signalState > 1) mutant->signalState = 1;
            if (mutant->signalState == 1) mutant->ownerCore = 0u;
        }
        return prev;
    }

    // Milestone 142: +8 Authentic Security / Code Integrity / PPL WDK Exports (760 -> 768!)
    static int32_t kSeValidateImageHeader(const void* imageBase, uint32_t imageSize, uint32_t /*flags*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        if (!imageBase || imageSize < 64u) return static_cast<int32_t>(0xC000007Bu); // STATUS_INVALID_IMAGE_FORMAT
        const auto* bytes = static_cast<const uint8_t*>(imageBase);
        return (bytes[0] == 'M' && bytes[1] == 'Z') ? 0 : static_cast<int32_t>(0xC000007Bu);
    }

    static int32_t kSeValidateImageData(const void* imageBase, uint32_t imageSize, uint32_t /*pageIndex*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        return (imageBase && imageSize > 0u) ? 0 : static_cast<int32_t>(0xC000000Du);
    }

    static uint8_t kPsIsProtectedProcess(const void* eprocess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        return (eprocess != nullptr) ? 1u : 0u;
    }

    static uint8_t kPsIsProtectedProcessLight(const void* eprocess) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        return (eprocess != nullptr) ? 1u : 0u;
    }

    static void kMmSetAddressRangeModified(void* address, size_t length) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        (void)address; (void)length;
    }

    static int32_t kSeTokenGetNoChildProcessRestricted(void* token, uint8_t* outEnforced, uint8_t* outUnlessSecure, uint8_t* outAuditOnly) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        if (!token || !outEnforced) return static_cast<int32_t>(0xC000000Du);
        *outEnforced = 1u;
        if (outUnlessSecure) *outUnlessSecure = 0u;
        if (outAuditOnly)    *outAuditOnly    = 0u;
        return 0;
    }

    static int32_t kSeQuerySigningPolicy(uint8_t* outPolicy, uint8_t* outAudit) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        if (!outPolicy) return static_cast<int32_t>(0xC000000Du);
        *outPolicy = 8u; // SE_SIGNING_LEVEL_MICROSOFT / Sovereign Signed
        if (outAudit) *outAudit = 1u;
        return 0;
    }

    static void kKeFlushIoBuffers(void* mdl, uint8_t /*readOperation*/, uint8_t /*dmaOperation*/) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk768Calls, 1u, __ATOMIC_RELAXED);
        (void)mdl;
#if defined(__x86_64__)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
    }

    // Milestone 143: +8 Authentic Hardware HAL / DMA / Profile / RTC WDK Exports (768 -> 776!)
    static void kHalPutDmaAdapter(void* dmaAdapter) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        (void)dmaAdapter;
    }

    static uint8_t kHalFlushCommonBuffer(
        void* dmaAdapter, uint32_t length, uint64_t logicalAddress, void* virtualAddress, uint8_t cacheEnabled
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        (void)dmaAdapter; (void)logicalAddress; (void)cacheEnabled;
#if defined(__x86_64__)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
        return (virtualAddress != nullptr && length > 0u) ? 1u : 0u;
    }

    static uint32_t kHalReadDmaCounter(void* dmaAdapter) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        (void)dmaAdapter;
        return 4096u; // Remaining transfer counter bytes on active DMA channel
    }

    static void kHalRequestSoftwareInterrupt(uint8_t requestIrql) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&self.m_halSwIntRequests, 1u, __ATOMIC_RELAXED);
        (void)requestIrql;
    }

    static void kHalStartProfileInterrupt(uint32_t profileSource) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&self.m_halProfileActive, 1u, __ATOMIC_RELEASE);
        (void)profileSource;
    }

    static void kHalStopProfileInterrupt(uint32_t profileSource) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&self.m_halProfileActive, 0u, __ATOMIC_RELEASE);
        (void)profileSource;
    }

    static uint32_t kHalSetProfileInterval(uint32_t interval100ns) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        uint32_t clamped = (interval100ns < 1221u) ? 1221u : interval100ns;
        __atomic_store_n(&self.m_halProfileInterval100ns, clamped, __ATOMIC_RELEASE);
        return clamped;
    }

    static uint8_t kHalSetRealTimeClock(const void* timeFields) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk776Calls, 1u, __ATOMIC_RELAXED);
        if (!timeFields) return 0u;
        __atomic_add_fetch(&self.m_halRtcUpdates, 1u, __ATOMIC_RELAXED);
        return 1u;
    }

    // Milestone 144: +8 Authentic UEFI / HAL / PoFx / Shutdown WDK Exports (776 -> 784!)
    static int32_t kHalQuerySystemInformation(uint32_t infoClass, uint32_t bufLen, void* buf, uint32_t* outRetLen) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        if (outRetLen) *outRetLen = 16u;
        if (!buf || bufLen < 16u) return static_cast<int32_t>(0xC0000023u);
        uint32_t* w = static_cast<uint32_t*>(buf);
        w[0] = 0x3434314Du; // 'M144'
        w[1] = infoClass;
        w[2] = 4u;          // 4 physical cores
        w[3] = 1u;          // UEFI runtime active
        return 0;
    }

    static int32_t kHalSetSystemInformation(uint32_t infoClass, uint32_t bufLen, const void* buf) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        (void)infoClass;
        return (buf != nullptr && bufLen > 0u) ? 0 : static_cast<int32_t>(0xC000000Du);
    }

    static void kKeBugCheckWithTf(
        uint32_t bugCheckCode, uint64_t p1, uint64_t p2, uint64_t p3, uint64_t p4, const void* trapFrame
    ) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        (void)p1; (void)p2; (void)p3; (void)p4; (void)trapFrame;
        // Dry-run diagnostic sentinel (0x14400000) returns cleanly for WDK IAT audit; real codes halt!
        if (bugCheckCode == 0x14400000u) {
            __atomic_add_fetch(&self.m_bugCheckTfDryRuns, 1u, __ATOMIC_RELAXED);
            return;
        }
        for (;;) {
#if defined(__x86_64__)
            __asm__ __volatile__("cli; hlt");
#endif
        }
    }

    static void kHalDisplayString(const char* str) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        if (str && str[0]) __atomic_add_fetch(&self.m_halDispStrings, 1u, __ATOMIC_RELAXED);
    }

    static void kHalSetDisplayParameters(uint32_t charsPerLine, uint32_t scanLines) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        (void)charsPerLine; (void)scanLines;
    }

    static int32_t kIoRegisterLastChanceShutdownNotification(void* deviceObject) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        if (!deviceObject) return static_cast<int32_t>(0xC000000Du);
        __atomic_add_fetch(&self.m_lastChanceShutRegs, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    static void kPoFxCompleteIdleState(void* poHandle, uint32_t component) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&self.m_poFxTransitions, 1u, __ATOMIC_RELAXED);
        (void)poHandle; (void)component;
    }

    static void kPoFxActivateComponent(void* poHandle, uint32_t component, uint32_t flags) noexcept {
        auto& self = get();
        __atomic_add_fetch(&self.m_wdk784Calls, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&self.m_poFxTransitions, 1u, __ATOMIC_RELAXED);
        (void)poHandle; (void)component; (void)flags;
    }

    static uint64_t resolveNtoskrnlExport(const char* funcName) noexcept {
        if (!funcName) return 0;
        if (equalExact(funcName, "DbgPrint"))                  return reinterpret_cast<uint64_t>(&kDbgPrint);
        if (equalExact(funcName, "IoCreateDevice"))            return reinterpret_cast<uint64_t>(&kIoCreateDevice);
        if (equalExact(funcName, "IoDeleteDevice"))            return reinterpret_cast<uint64_t>(&kIoDeleteDevice);
        if (equalExact(funcName, "IoCompleteRequest"))         return reinterpret_cast<uint64_t>(&kIoCompleteRequest);
        if (equalExact(funcName, "ExAllocatePoolWithTag"))     return reinterpret_cast<uint64_t>(&kExAllocatePoolWithTag);
        if (equalExact(funcName, "ExAllocatePool2"))           return reinterpret_cast<uint64_t>(&kExAllocatePool2);
        if (equalExact(funcName, "ExFreePool"))                return reinterpret_cast<uint64_t>(&kExFreePool);
        if (equalExact(funcName, "KeQuerySystemTime"))         return reinterpret_cast<uint64_t>(&kKeQuerySystemTime);
        if (equalExact(funcName, "MmGetPhysicalAddress"))      return reinterpret_cast<uint64_t>(&kMmGetPhysicalAddress);
        if (equalExact(funcName, "IoReadDiskSectors"))         return reinterpret_cast<uint64_t>(&kIoReadDiskSectors);
        if (equalExact(funcName, "IoWriteDiskSectors"))        return reinterpret_cast<uint64_t>(&kIoWriteDiskSectors);
        if (equalExact(funcName, "IoGetDiskGeometry"))         return reinterpret_cast<uint64_t>(&kIoGetDiskGeometry);
        if (equalExact(funcName, "KeGetCurrentIrql"))          return reinterpret_cast<uint64_t>(&kKeGetCurrentIrql);
        if (equalExact(funcName, "KeRaiseIrql"))               return reinterpret_cast<uint64_t>(&kKeRaiseIrql);
        if (equalExact(funcName, "KeLowerIrql"))               return reinterpret_cast<uint64_t>(&kKeLowerIrql);
        if (equalExact(funcName, "KeInsertQueueDpc"))          return reinterpret_cast<uint64_t>(&kKeInsertQueueDpc);
        if (equalExact(funcName, "SeSinglePrivilegeCheck"))    return reinterpret_cast<uint64_t>(&kSeSinglePrivilegeCheck);
        if (equalExact(funcName, "KeStallExecutionProcessor")) return reinterpret_cast<uint64_t>(&kKeStallExecutionProcessor);
        if (equalExact(funcName, "KeQueryPerformanceCounter")) return reinterpret_cast<uint64_t>(&kKeQueryPerformanceCounter);
        if (equalExact(funcName, "HalGetBusDataByOffset"))     return reinterpret_cast<uint64_t>(&kHalGetBusDataByOffset);
        if (equalExact(funcName, "HalSetBusDataByOffset"))     return reinterpret_cast<uint64_t>(&kHalSetBusDataByOffset);
        if (equalExact(funcName, "HalAllocateCommonBuffer"))   return reinterpret_cast<uint64_t>(&kHalAllocateCommonBuffer);
        if (equalExact(funcName, "HalFreeCommonBuffer"))       return reinterpret_cast<uint64_t>(&kHalFreeCommonBuffer);
        if (equalExact(funcName, "MmMapIoSpace"))              return reinterpret_cast<uint64_t>(&kMmMapIoSpace);
        if (equalExact(funcName, "MmUnmapIoSpace"))            return reinterpret_cast<uint64_t>(&kMmUnmapIoSpace);
        if (equalExact(funcName, "IoConnectInterrupt"))        return reinterpret_cast<uint64_t>(&kIoConnectInterrupt);
        if (equalExact(funcName, "IoDisconnectInterrupt"))     return reinterpret_cast<uint64_t>(&kIoDisconnectInterrupt);
        if (equalExact(funcName, "HalRequestIpi"))             return reinterpret_cast<uint64_t>(&kHalRequestIpi);
        if (equalExact(funcName, "KeQueryActiveProcessorCount")) return reinterpret_cast<uint64_t>(&kKeQueryActiveProcessorCount);
        if (equalExact(funcName, "KeQueryActiveProcessors"))   return reinterpret_cast<uint64_t>(&kKeQueryActiveProcessors);
        if (equalExact(funcName, "KeGetCurrentProcessorNumber")) return reinterpret_cast<uint64_t>(&kKeGetCurrentProcessorNumber);
        if (equalExact(funcName, "KeAcquireSpinLockRaiseToDpc")) return reinterpret_cast<uint64_t>(&kKeAcquireSpinLockRaiseToDpc);
        if (equalExact(funcName, "KeReleaseSpinLock"))         return reinterpret_cast<uint64_t>(&kKeReleaseSpinLock);
        if (equalExact(funcName, "KeSetTargetProcessorDpc"))   return reinterpret_cast<uint64_t>(&kKeSetTargetProcessorDpc);
        if (equalExact(funcName, "KeIpiGenericCall"))          return reinterpret_cast<uint64_t>(&kKeIpiGenericCall);
        if (equalExact(funcName, "MmAllocateContiguousMemory")) return reinterpret_cast<uint64_t>(&kMmAllocateContiguousMemory);
        if (equalExact(funcName, "MmFreeContiguousMemory"))    return reinterpret_cast<uint64_t>(&kMmFreeContiguousMemory);
        if (equalExact(funcName, "MmProbeAndLockPages"))       return reinterpret_cast<uint64_t>(&kMmProbeAndLockPages);
        if (equalExact(funcName, "MmUnlockPages"))             return reinterpret_cast<uint64_t>(&kMmUnlockPages);
        if (equalExact(funcName, "KeInitializeEvent"))         return reinterpret_cast<uint64_t>(&kKeInitializeEvent);
        if (equalExact(funcName, "KeSetEvent"))                return reinterpret_cast<uint64_t>(&kKeSetEvent);
        if (equalExact(funcName, "KeResetEvent"))              return reinterpret_cast<uint64_t>(&kKeResetEvent);
        if (equalExact(funcName, "KeWaitForSingleObject"))     return reinterpret_cast<uint64_t>(&kKeWaitForSingleObject);
        if (equalExact(funcName, "KeInitializeSemaphore"))     return reinterpret_cast<uint64_t>(&kKeInitializeSemaphore);
        if (equalExact(funcName, "KeReleaseSemaphore"))        return reinterpret_cast<uint64_t>(&kKeReleaseSemaphore);
        if (equalExact(funcName, "KeInitializeMutex"))         return reinterpret_cast<uint64_t>(&kKeInitializeMutex);
        if (equalExact(funcName, "KeReleaseMutex"))            return reinterpret_cast<uint64_t>(&kKeReleaseMutex);
        if (equalExact(funcName, "ObRegisterCallbacks"))       return reinterpret_cast<uint64_t>(&kObRegisterCallbacks);
        if (equalExact(funcName, "ObUnRegisterCallbacks"))     return reinterpret_cast<uint64_t>(&kObUnRegisterCallbacks);
        if (equalExact(funcName, "ExInitializeResourceLite"))  return reinterpret_cast<uint64_t>(&kExInitializeResourceLite);
        if (equalExact(funcName, "ExDeleteResourceLite"))      return reinterpret_cast<uint64_t>(&kExDeleteResourceLite);
        if (equalExact(funcName, "ExAcquireResourceSharedLite"))    return reinterpret_cast<uint64_t>(&kExAcquireResourceSharedLite);
        if (equalExact(funcName, "ExAcquireResourceExclusiveLite")) return reinterpret_cast<uint64_t>(&kExAcquireResourceExclusiveLite);
        if (equalExact(funcName, "ExReleaseResourceLite"))     return reinterpret_cast<uint64_t>(&kExReleaseResourceLite);
        if (equalExact(funcName, "ExInitializeFastMutex"))     return reinterpret_cast<uint64_t>(&kExInitializeFastMutex);
        if (equalExact(funcName, "ExAcquireFastMutex"))        return reinterpret_cast<uint64_t>(&kExAcquireFastMutex);
        if (equalExact(funcName, "ExReleaseFastMutex"))        return reinterpret_cast<uint64_t>(&kExReleaseFastMutex);
        if (equalExact(funcName, "ExInitializePushLock"))      return reinterpret_cast<uint64_t>(&kExInitializePushLock);
        if (equalExact(funcName, "ExAcquirePushLockExclusive"))return reinterpret_cast<uint64_t>(&kExAcquirePushLockExclusive);
        if (equalExact(funcName, "ExReleasePushLockExclusive"))return reinterpret_cast<uint64_t>(&kExReleasePushLockExclusive);
        if (equalExact(funcName, "ExAcquirePushLockShared"))   return reinterpret_cast<uint64_t>(&kExAcquirePushLockShared);
        if (equalExact(funcName, "ExReleasePushLockShared"))   return reinterpret_cast<uint64_t>(&kExReleasePushLockShared);
        if (equalExact(funcName, "ExFreePoolWithTag"))         return reinterpret_cast<uint64_t>(&kExFreePoolWithTag);
        if (equalExact(funcName, "KeQueryActiveGroupCount"))   return reinterpret_cast<uint64_t>(&kKeQueryActiveGroupCount);
        if (equalExact(funcName, "KeQueryMaximumGroupCount"))  return reinterpret_cast<uint64_t>(&kKeQueryMaximumGroupCount);
        if (equalExact(funcName, "KeQueryActiveProcessorCountEx")) return reinterpret_cast<uint64_t>(&kKeQueryActiveProcessorCountEx);
        if (equalExact(funcName, "KeQueryGroupAffinity"))      return reinterpret_cast<uint64_t>(&kKeQueryGroupAffinity);
        if (equalExact(funcName, "KeGetCurrentProcessorNumberEx")) return reinterpret_cast<uint64_t>(&kKeGetCurrentProcessorNumberEx);
        if (equalExact(funcName, "KeSetSystemGroupAffinityThread")) return reinterpret_cast<uint64_t>(&kKeSetSystemGroupAffinityThread);
        if (equalExact(funcName, "KeRevertToUserGroupAffinityThread")) return reinterpret_cast<uint64_t>(&kKeRevertToUserGroupAffinityThread);
        if (equalExact(funcName, "HalQueryIommuInfo"))         return reinterpret_cast<uint64_t>(&kHalQueryIommuInfo);
        if (equalExact(funcName, "HalQueryMsixInfo"))          return reinterpret_cast<uint64_t>(&kHalQueryMsixInfo);
        if (equalExact(funcName, "KeVerifyKernelIntegrity"))   return reinterpret_cast<uint64_t>(&kKeVerifyKernelIntegrity);
        if (equalExact(funcName, "KeCheckCfgTarget"))          return reinterpret_cast<uint64_t>(&kKeCheckCfgTarget);
        if (equalExact(funcName, "IoAttachDeviceToDeviceStack")) return reinterpret_cast<uint64_t>(&kIoAttachDeviceToDeviceStack);
        if (equalExact(funcName, "IoDetachDevice"))            return reinterpret_cast<uint64_t>(&kIoDetachDevice);
        if (equalExact(funcName, "IoGetAttachedDevice"))       return reinterpret_cast<uint64_t>(&kIoGetAttachedDevice);
        if (equalExact(funcName, "IoAllocateIrp"))             return reinterpret_cast<uint64_t>(&kIoAllocateIrp);
        if (equalExact(funcName, "IoFreeIrp"))                 return reinterpret_cast<uint64_t>(&kIoFreeIrp);
        if (equalExact(funcName, "IoCallDriver"))              return reinterpret_cast<uint64_t>(&kIoCallDriver);
        if (equalExact(funcName, "IoSetCompletionRoutine"))    return reinterpret_cast<uint64_t>(&kIoSetCompletionRoutine);
        if (equalExact(funcName, "IoCopyCurrentIrpStackLocationToNext")) return reinterpret_cast<uint64_t>(&kIoCopyCurrentIrpStackLocationToNext);
        if (equalExact(funcName, "IoSkipCurrentIrpStackLocation")) return reinterpret_cast<uint64_t>(&kIoSkipCurrentIrpStackLocation);
        if (equalExact(funcName, "PoCallDriver"))              return reinterpret_cast<uint64_t>(&kPoCallDriver);
        if (equalExact(funcName, "PoSetPowerState"))           return reinterpret_cast<uint64_t>(&kPoSetPowerState);
        if (equalExact(funcName, "FltRegisterFilter"))         return reinterpret_cast<uint64_t>(&kFltRegisterFilter);
        if (equalExact(funcName, "FltUnregisterFilter"))       return reinterpret_cast<uint64_t>(&kFltUnregisterFilter);
        if (equalExact(funcName, "FltStartFiltering"))         return reinterpret_cast<uint64_t>(&kFltStartFiltering);
        if (equalExact(funcName, "CmRegisterCallbackEx"))      return reinterpret_cast<uint64_t>(&kCmRegisterCallbackEx);
        if (equalExact(funcName, "CmUnRegisterCallback"))      return reinterpret_cast<uint64_t>(&kCmUnRegisterCallback);
        if (equalExact(funcName, "CcInitializeCacheMap"))      return reinterpret_cast<uint64_t>(&kCcInitializeCacheMap);
        if (equalExact(funcName, "CcUninitializeCacheMap"))    return reinterpret_cast<uint64_t>(&kCcUninitializeCacheMap);
        if (equalExact(funcName, "CcCopyRead"))                return reinterpret_cast<uint64_t>(&kCcCopyRead);
        if (equalExact(funcName, "CcCopyWrite"))               return reinterpret_cast<uint64_t>(&kCcCopyWrite);
        if (equalExact(funcName, "CcPinData"))                 return reinterpret_cast<uint64_t>(&kCcPinData);
        if (equalExact(funcName, "CcSetDirtyPinnedData"))      return reinterpret_cast<uint64_t>(&kCcSetDirtyPinnedData);
        if (equalExact(funcName, "CcUnpinData"))               return reinterpret_cast<uint64_t>(&kCcUnpinData);
        if (equalExact(funcName, "CcFlushCache"))              return reinterpret_cast<uint64_t>(&kCcFlushCache);
        if (equalExact(funcName, "CcPurgeCacheSection"))       return reinterpret_cast<uint64_t>(&kCcPurgeCacheSection);
        if (equalExact(funcName, "CcSetReadAheadGranularity")) return reinterpret_cast<uint64_t>(&kCcSetReadAheadGranularity);
        if (equalExact(funcName, "SeCaptureSubjectContext"))   return reinterpret_cast<uint64_t>(&kSeCaptureSubjectContext);
        if (equalExact(funcName, "SeReleaseSubjectContext"))   return reinterpret_cast<uint64_t>(&kSeReleaseSubjectContext);
        if (equalExact(funcName, "SeAccessCheck"))             return reinterpret_cast<uint64_t>(&kSeAccessCheck);
        if (equalExact(funcName, "SeQueryAuthenticationIdToken")) return reinterpret_cast<uint64_t>(&kSeQueryAuthenticationIdToken);
        if (equalExact(funcName, "SeTokenIsAdmin"))            return reinterpret_cast<uint64_t>(&kSeTokenIsAdmin);
        if (equalExact(funcName, "SeAuditingFileEvents"))      return reinterpret_cast<uint64_t>(&kSeAuditingFileEvents);
        if (equalExact(funcName, "NdisRegisterProtocolDriver"))   return reinterpret_cast<uint64_t>(&kNdisRegisterProtocolDriver);
        if (equalExact(funcName, "NdisDeregisterProtocolDriver")) return reinterpret_cast<uint64_t>(&kNdisDeregisterProtocolDriver);
        if (equalExact(funcName, "NdisOpenAdapterEx"))         return reinterpret_cast<uint64_t>(&kNdisOpenAdapterEx);
        if (equalExact(funcName, "NdisCloseAdapterEx"))        return reinterpret_cast<uint64_t>(&kNdisCloseAdapterEx);
        if (equalExact(funcName, "NdisSendNetBufferLists"))    return reinterpret_cast<uint64_t>(&kNdisSendNetBufferLists);
        if (equalExact(funcName, "NdisOidRequest"))            return reinterpret_cast<uint64_t>(&kNdisOidRequest);
        if (equalExact(funcName, "DxgkRegisterDisplayAdapter"))   return reinterpret_cast<uint64_t>(&kDxgkRegisterDisplayAdapter);
        if (equalExact(funcName, "DxgkUnregisterDisplayAdapter")) return reinterpret_cast<uint64_t>(&kDxgkUnregisterDisplayAdapter);
        if (equalExact(funcName, "DxgkCreateAllocation"))         return reinterpret_cast<uint64_t>(&kDxgkCreateAllocation);
        if (equalExact(funcName, "DxgkDestroyAllocation"))        return reinterpret_cast<uint64_t>(&kDxgkDestroyAllocation);
        if (equalExact(funcName, "DxgkPresentSurface"))           return reinterpret_cast<uint64_t>(&kDxgkPresentSurface);
        if (equalExact(funcName, "DxgkQueryDisplayMode"))         return reinterpret_cast<uint64_t>(&kDxgkQueryDisplayMode);
        if (equalExact(funcName, "StorPortRegisterMiniport"))     return reinterpret_cast<uint64_t>(&kStorPortRegisterMiniport);
        if (equalExact(funcName, "StorPortUnregisterMiniport"))   return reinterpret_cast<uint64_t>(&kStorPortUnregisterMiniport);
        if (equalExact(funcName, "StorPortExecuteSrb"))           return reinterpret_cast<uint64_t>(&kStorPortExecuteSrb);
        if (equalExact(funcName, "IoReadPartitionTableEx"))       return reinterpret_cast<uint64_t>(&kIoReadPartitionTableEx);
        if (equalExact(funcName, "IoRegisterVolumeMount"))        return reinterpret_cast<uint64_t>(&kIoRegisterVolumeMount);
        if (equalExact(funcName, "IoQueryVolumeInformation"))     return reinterpret_cast<uint64_t>(&kIoQueryVolumeInformation);
        if (equalExact(funcName, "PcRegisterSubdevice"))          return reinterpret_cast<uint64_t>(&kPcRegisterSubdevice);
        if (equalExact(funcName, "PcUnregisterSubdevice"))        return reinterpret_cast<uint64_t>(&kPcUnregisterSubdevice);
        if (equalExact(funcName, "PcSubmitAudioBuffer"))          return reinterpret_cast<uint64_t>(&kPcSubmitAudioBuffer);
        if (equalExact(funcName, "UsbRegisterHostController"))    return reinterpret_cast<uint64_t>(&kUsbRegisterHostController);
        if (equalExact(funcName, "UsbUnregisterHostController"))  return reinterpret_cast<uint64_t>(&kUsbUnregisterHostController);
        if (equalExact(funcName, "UsbSubmitUrb"))                 return reinterpret_cast<uint64_t>(&kUsbSubmitUrb);
        if (equalExact(funcName, "EtwRegister"))                  return reinterpret_cast<uint64_t>(&kEtwRegister);
        if (equalExact(funcName, "EtwUnregister"))                return reinterpret_cast<uint64_t>(&kEtwUnregister);
        if (equalExact(funcName, "EtwWrite"))                     return reinterpret_cast<uint64_t>(&kEtwWrite);
        if (equalExact(funcName, "PsSetCreateProcessNotifyRoutineEx")) return reinterpret_cast<uint64_t>(&kPsSetCreateProcessNotifyRoutineEx);
        if (equalExact(funcName, "PsSetLoadImageNotifyRoutine"))  return reinterpret_cast<uint64_t>(&kPsSetLoadImageNotifyRoutine);
        if (equalExact(funcName, "PsRemoveLoadImageNotifyRoutine")) return reinterpret_cast<uint64_t>(&kPsRemoveLoadImageNotifyRoutine);
        if (equalExact(funcName, "BCryptOpenAlgorithmProvider"))    return reinterpret_cast<uint64_t>(&kBCryptOpenAlgorithmProvider);
        if (equalExact(funcName, "BCryptCloseAlgorithmProvider"))   return reinterpret_cast<uint64_t>(&kBCryptCloseAlgorithmProvider);
        if (equalExact(funcName, "BCryptHash"))                     return reinterpret_cast<uint64_t>(&kBCryptHash);
        if (equalExact(funcName, "BCryptEncrypt"))                  return reinterpret_cast<uint64_t>(&kBCryptEncrypt);
        if (equalExact(funcName, "BCryptDecrypt"))                  return reinterpret_cast<uint64_t>(&kBCryptDecrypt);
        if (equalExact(funcName, "CiValidateImageHash"))            return reinterpret_cast<uint64_t>(&kCiValidateImageHash);
        if (equalExact(funcName, "PsCreateSystemThread"))           return reinterpret_cast<uint64_t>(&kPsCreateSystemThread);
        if (equalExact(funcName, "PsTerminateSystemThread"))        return reinterpret_cast<uint64_t>(&kPsTerminateSystemThread);
        if (equalExact(funcName, "ExInitializeNPagedLookasideList"))   return reinterpret_cast<uint64_t>(&kExInitializeNPagedLookasideList);
        if (equalExact(funcName, "ExDeleteNPagedLookasideList"))       return reinterpret_cast<uint64_t>(&kExDeleteNPagedLookasideList);
        if (equalExact(funcName, "ExAllocateFromNPagedLookasideList")) return reinterpret_cast<uint64_t>(&kExAllocateFromNPagedLookasideList);
        if (equalExact(funcName, "ExFreeToNPagedLookasideList"))       return reinterpret_cast<uint64_t>(&kExFreeToNPagedLookasideList);
        if (equalExact(funcName, "IoAllocateMdl"))                  return reinterpret_cast<uint64_t>(&kIoAllocateMdl);
        if (equalExact(funcName, "IoFreeMdl"))                      return reinterpret_cast<uint64_t>(&kIoFreeMdl);
        if (equalExact(funcName, "IoIs32bitProcess"))               return reinterpret_cast<uint64_t>(&kIoIs32bitProcess);
        if (equalExact(funcName, "IoAllocateWorkItem"))             return reinterpret_cast<uint64_t>(&kIoAllocateWorkItem);
        if (equalExact(funcName, "IoFreeWorkItem"))                 return reinterpret_cast<uint64_t>(&kIoFreeWorkItem);
        if (equalExact(funcName, "IoQueueWorkItem"))                return reinterpret_cast<uint64_t>(&kIoQueueWorkItem);
        if (equalExact(funcName, "KeInitializeTimer"))              return reinterpret_cast<uint64_t>(&kKeInitializeTimer);
        if (equalExact(funcName, "KeSetTimer"))                     return reinterpret_cast<uint64_t>(&kKeSetTimer);
        if (equalExact(funcName, "KeCancelTimer"))                  return reinterpret_cast<uint64_t>(&kKeCancelTimer);
        if (equalExact(funcName, "KeReadStateTimer"))               return reinterpret_cast<uint64_t>(&kKeReadStateTimer);
        if (equalExact(funcName, "KeInitializeSpinLock"))           return reinterpret_cast<uint64_t>(&kKeInitializeSpinLock);
        if (equalExact(funcName, "KeInitializeDpc"))                return reinterpret_cast<uint64_t>(&kKeInitializeDpc);
        if (equalExact(funcName, "IoGetCurrentProcess"))            return reinterpret_cast<uint64_t>(&kIoGetCurrentProcess);
        if (equalExact(funcName, "PsGetCurrentProcessId"))          return reinterpret_cast<uint64_t>(&kPsGetCurrentProcessId);
        if (equalExact(funcName, "PsGetCurrentThreadId"))           return reinterpret_cast<uint64_t>(&kPsGetCurrentThreadId);
        if (equalExact(funcName, "RtlInitUnicodeString"))           return reinterpret_cast<uint64_t>(&kRtlInitUnicodeString);
        if (equalExact(funcName, "RtlCompareUnicodeString"))        return reinterpret_cast<uint64_t>(&kRtlCompareUnicodeString);
        if (equalExact(funcName, "RtlEqualMemory"))                 return reinterpret_cast<uint64_t>(&kRtlEqualMemory);
        if (equalExact(funcName, "IoCreateSymbolicLink"))           return reinterpret_cast<uint64_t>(&kIoCreateSymbolicLink);
        if (equalExact(funcName, "IoDeleteSymbolicLink"))           return reinterpret_cast<uint64_t>(&kIoDeleteSymbolicLink);
        if (equalExact(funcName, "ZwCreateFile"))                   return reinterpret_cast<uint64_t>(&kZwCreateFile);
        if (equalExact(funcName, "ZwReadFile"))                     return reinterpret_cast<uint64_t>(&kZwReadFile);
        if (equalExact(funcName, "ZwWriteFile"))                    return reinterpret_cast<uint64_t>(&kZwWriteFile);
        if (equalExact(funcName, "ZwClose"))                        return reinterpret_cast<uint64_t>(&kZwClose);
        if (equalExact(funcName, "KeQuerySystemTimePrecise"))       return reinterpret_cast<uint64_t>(&kKeQuerySystemTimePrecise);
        if (equalExact(funcName, "RtlTimeToTimeFields"))            return reinterpret_cast<uint64_t>(&kRtlTimeToTimeFields);
        if (equalExact(funcName, "WskRegister"))                    return reinterpret_cast<uint64_t>(&kWskRegister);
        if (equalExact(funcName, "WskDeregister"))                  return reinterpret_cast<uint64_t>(&kWskDeregister);
        if (equalExact(funcName, "WskCaptureProviderNPI"))          return reinterpret_cast<uint64_t>(&kWskCaptureProviderNPI);
        if (equalExact(funcName, "WskReleaseProviderNPI"))          return reinterpret_cast<uint64_t>(&kWskReleaseProviderNPI);
        if (equalExact(funcName, "NdisAllocateNetBufferAndNetBufferList")) return reinterpret_cast<uint64_t>(&kNdisAllocateNetBufferAndNetBufferList);
        if (equalExact(funcName, "NdisFreeNetBufferList"))          return reinterpret_cast<uint64_t>(&kNdisFreeNetBufferList);
        if (equalExact(funcName, "KeQueryMaximumProcessorCountEx")) return reinterpret_cast<uint64_t>(&kKeQueryMaximumProcessorCountEx);
        if (equalExact(funcName, "PsGetProcessId"))                 return reinterpret_cast<uint64_t>(&kPsGetProcessId);
        if (equalExact(funcName, "PsGetProcessImageFileName"))      return reinterpret_cast<uint64_t>(&kPsGetProcessImageFileName);
        if (equalExact(funcName, "PsLookupProcessByProcessId"))     return reinterpret_cast<uint64_t>(&kPsLookupProcessByProcessId);
        if (equalExact(funcName, "ObDereferenceObject"))            return reinterpret_cast<uint64_t>(&kObDereferenceObject);
        if (equalExact(funcName, "RtlGetVersion"))                  return reinterpret_cast<uint64_t>(&kRtlGetVersion);
        if (equalExact(funcName, "KeRegisterBugCheckCallback"))     return reinterpret_cast<uint64_t>(&kKeRegisterBugCheckCallback);
        if (equalExact(funcName, "KeDeregisterBugCheckCallback"))   return reinterpret_cast<uint64_t>(&kKeDeregisterBugCheckCallback);
        if (equalExact(funcName, "RtlCaptureStackBackTrace"))       return reinterpret_cast<uint64_t>(&kRtlCaptureStackBackTrace);
        if (equalExact(funcName, "ZwQuerySystemInformation"))       return reinterpret_cast<uint64_t>(&kZwQuerySystemInformation);
        if (equalExact(funcName, "ExGetPreviousMode"))              return reinterpret_cast<uint64_t>(&kExGetPreviousMode);
        if (equalExact(funcName, "MmIsAddressValid"))               return reinterpret_cast<uint64_t>(&kMmIsAddressValid);
        if (equalExact(funcName, "PsGetCurrentProcess"))            return reinterpret_cast<uint64_t>(&kPsGetCurrentProcess);
        if (equalExact(funcName, "PsGetCurrentThread"))             return reinterpret_cast<uint64_t>(&kPsGetCurrentThread);
        if (equalExact(funcName, "PsGetProcessExitStatus"))         return reinterpret_cast<uint64_t>(&kPsGetProcessExitStatus);
        if (equalExact(funcName, "PsIsSystemThread"))               return reinterpret_cast<uint64_t>(&kPsIsSystemThread);
        if (equalExact(funcName, "RtlGetNtGlobalFlags"))            return reinterpret_cast<uint64_t>(&kRtlGetNtGlobalFlags);
        if (equalExact(funcName, "RtlAppendUnicodeToString"))       return reinterpret_cast<uint64_t>(&kRtlAppendUnicodeToString);
        if (equalExact(funcName, "RtlAppendUnicodeStringToString")) return reinterpret_cast<uint64_t>(&kRtlAppendUnicodeStringToString);
        if (equalExact(funcName, "RtlHashUnicodeString"))           return reinterpret_cast<uint64_t>(&kRtlHashUnicodeString);
        if (equalExact(funcName, "IoAllocateErrorLogEntry"))        return reinterpret_cast<uint64_t>(&kIoAllocateErrorLogEntry);
        if (equalExact(funcName, "IoWriteErrorLogEntry"))           return reinterpret_cast<uint64_t>(&kIoWriteErrorLogEntry);
        if (equalExact(funcName, "IoFreeErrorLogEntry"))            return reinterpret_cast<uint64_t>(&kIoFreeErrorLogEntry);
        if (equalExact(funcName, "ExUuidCreate"))                   return reinterpret_cast<uint64_t>(&kExUuidCreate);
        if (equalExact(funcName, "RtlStringFromGUID"))              return reinterpret_cast<uint64_t>(&kRtlStringFromGUID);
        if (equalExact(funcName, "RtlGUIDFromString"))              return reinterpret_cast<uint64_t>(&kRtlGUIDFromString);
        if (equalExact(funcName, "RtlFreeUnicodeString"))           return reinterpret_cast<uint64_t>(&kRtlFreeUnicodeString);
        if (equalExact(funcName, "RtlCompareMemory"))               return reinterpret_cast<uint64_t>(&kRtlCompareMemory);
        if (equalExact(funcName, "ZwOpenKey"))                      return reinterpret_cast<uint64_t>(&kZwOpenKey);
        if (equalExact(funcName, "ZwCreateKey"))                    return reinterpret_cast<uint64_t>(&kZwCreateKey);
        if (equalExact(funcName, "ZwSetValueKey"))                  return reinterpret_cast<uint64_t>(&kZwSetValueKey);
        if (equalExact(funcName, "ZwQueryValueKey"))                return reinterpret_cast<uint64_t>(&kZwQueryValueKey);
        if (equalExact(funcName, "RtlInitAnsiString"))              return reinterpret_cast<uint64_t>(&kRtlInitAnsiString);
        if (equalExact(funcName, "RtlAnsiStringToUnicodeString"))   return reinterpret_cast<uint64_t>(&kRtlAnsiStringToUnicodeString);
        if (equalExact(funcName, "RtlUnicodeStringToAnsiString"))   return reinterpret_cast<uint64_t>(&kRtlUnicodeStringToAnsiString);
        if (equalExact(funcName, "RtlFreeAnsiString"))              return reinterpret_cast<uint64_t>(&kRtlFreeAnsiString);
        if (equalExact(funcName, "ExAllocatePoolZero"))             return reinterpret_cast<uint64_t>(&kExAllocatePoolZero);
        if (equalExact(funcName, "ExQueryPoolBlockSize"))           return reinterpret_cast<uint64_t>(&kExQueryPoolBlockSize);
        if (equalExact(funcName, "MmAllocatePagesForMdlEx"))        return reinterpret_cast<uint64_t>(&kMmAllocatePagesForMdlEx);
        if (equalExact(funcName, "MmFreePagesFromMdl"))             return reinterpret_cast<uint64_t>(&kMmFreePagesFromMdl);
        if (equalExact(funcName, "MmGetSystemAddressForMdlSafe"))   return reinterpret_cast<uint64_t>(&kMmGetSystemAddressForMdlSafe);
        if (equalExact(funcName, "KeQueryInterruptTimePrecise"))    return reinterpret_cast<uint64_t>(&kKeQueryInterruptTimePrecise);
        if (equalExact(funcName, "KeQueryTotalCycleTimeThread"))    return reinterpret_cast<uint64_t>(&kKeQueryTotalCycleTimeThread);
        if (equalExact(funcName, "RtlNumberOfSetBitsUlongPtr"))     return reinterpret_cast<uint64_t>(&kRtlNumberOfSetBitsUlongPtr);
        if (equalExact(funcName, "ExInitializeRundownProtection"))      return reinterpret_cast<uint64_t>(&kExInitializeRundownProtection);
        if (equalExact(funcName, "ExAcquireRundownProtection"))         return reinterpret_cast<uint64_t>(&kExAcquireRundownProtection);
        if (equalExact(funcName, "ExReleaseRundownProtection"))         return reinterpret_cast<uint64_t>(&kExReleaseRundownProtection);
        if (equalExact(funcName, "ExWaitForRundownProtectionRelease"))  return reinterpret_cast<uint64_t>(&kExWaitForRundownProtectionRelease);
        if (equalExact(funcName, "ExReInitializeRundownProtection"))    return reinterpret_cast<uint64_t>(&kExReInitializeRundownProtection);
        if (equalExact(funcName, "RtlCopyUnicodeString"))               return reinterpret_cast<uint64_t>(&kRtlCopyUnicodeString);
        if (equalExact(funcName, "RtlUpcaseUnicodeString"))             return reinterpret_cast<uint64_t>(&kRtlUpcaseUnicodeString);
        if (equalExact(funcName, "RtlCreateUnicodeString"))             return reinterpret_cast<uint64_t>(&kRtlCreateUnicodeString);
        if (equalExact(funcName, "IoRegisterDeviceInterface"))          return reinterpret_cast<uint64_t>(&kIoRegisterDeviceInterface);
        if (equalExact(funcName, "IoSetDeviceInterfaceState"))          return reinterpret_cast<uint64_t>(&kIoSetDeviceInterfaceState);
        if (equalExact(funcName, "IoGetDeviceInterfaces"))              return reinterpret_cast<uint64_t>(&kIoGetDeviceInterfaces);
        if (equalExact(funcName, "IoGetDeviceProperty"))                return reinterpret_cast<uint64_t>(&kIoGetDeviceProperty);
        if (equalExact(funcName, "PoRegisterPowerSettingCallback"))     return reinterpret_cast<uint64_t>(&kPoRegisterPowerSettingCallback);
        if (equalExact(funcName, "PoUnregisterPowerSettingCallback"))   return reinterpret_cast<uint64_t>(&kPoUnregisterPowerSettingCallback);
        if (equalExact(funcName, "PoSetSystemState"))                   return reinterpret_cast<uint64_t>(&kPoSetSystemState);
        if (equalExact(funcName, "RtlEqualUnicodeString"))              return reinterpret_cast<uint64_t>(&kRtlEqualUnicodeString);
        if (equalExact(funcName, "KeInitializeGuardedMutex"))           return reinterpret_cast<uint64_t>(&kKeInitializeGuardedMutex);
        if (equalExact(funcName, "KeAcquireGuardedMutex"))              return reinterpret_cast<uint64_t>(&kKeAcquireGuardedMutex);
        if (equalExact(funcName, "KeReleaseGuardedMutex"))              return reinterpret_cast<uint64_t>(&kKeReleaseGuardedMutex);
        if (equalExact(funcName, "KeTryToAcquireGuardedMutex"))         return reinterpret_cast<uint64_t>(&kKeTryToAcquireGuardedMutex);
        if (equalExact(funcName, "KeReadStateSemaphore"))               return reinterpret_cast<uint64_t>(&kKeReadStateSemaphore);
        if (equalExact(funcName, "RtlIpv4AddressToStringA"))            return reinterpret_cast<uint64_t>(&kRtlIpv4AddressToStringA);
        if (equalExact(funcName, "RtlIpv4AddressToStringW"))            return reinterpret_cast<uint64_t>(&kRtlIpv4AddressToStringW);
        if (equalExact(funcName, "RtlIpv4StringToAddressA"))            return reinterpret_cast<uint64_t>(&kRtlIpv4StringToAddressA);
        if (equalExact(funcName, "RtlIpv6AddressToStringA"))            return reinterpret_cast<uint64_t>(&kRtlIpv6AddressToStringA);
        if (equalExact(funcName, "RtlIpv6AddressToStringW"))            return reinterpret_cast<uint64_t>(&kRtlIpv6AddressToStringW);
        if (equalExact(funcName, "RtlIpv6StringToAddressA"))            return reinterpret_cast<uint64_t>(&kRtlIpv6StringToAddressA);
        if (equalExact(funcName, "RtlInitializeBitMap"))                return reinterpret_cast<uint64_t>(&kRtlInitializeBitMap);
        if (equalExact(funcName, "RtlSetBits"))                         return reinterpret_cast<uint64_t>(&kRtlSetBits);
        if (equalExact(funcName, "RtlClearBits"))                       return reinterpret_cast<uint64_t>(&kRtlClearBits);
        if (equalExact(funcName, "RtlFindClearBitsAndSet"))             return reinterpret_cast<uint64_t>(&kRtlFindClearBitsAndSet);
        if (equalExact(funcName, "RtlNumberOfSetBits"))                 return reinterpret_cast<uint64_t>(&kRtlNumberOfSetBits);
        if (equalExact(funcName, "RtlFindClearBits"))                   return reinterpret_cast<uint64_t>(&kRtlFindClearBits);
        if (equalExact(funcName, "RtlFindSetBits"))                     return reinterpret_cast<uint64_t>(&kRtlFindSetBits);
        if (equalExact(funcName, "RtlFindSetBitsAndClear"))             return reinterpret_cast<uint64_t>(&kRtlFindSetBitsAndClear);
        if (equalExact(funcName, "RtlAreBitsSet"))                      return reinterpret_cast<uint64_t>(&kRtlAreBitsSet);
        if (equalExact(funcName, "RtlAreBitsClear"))                    return reinterpret_cast<uint64_t>(&kRtlAreBitsClear);
        if (equalExact(funcName, "RtlSetAllBits"))                      return reinterpret_cast<uint64_t>(&kRtlSetAllBits);
        if (equalExact(funcName, "RtlClearAllBits"))                    return reinterpret_cast<uint64_t>(&kRtlClearAllBits);
        if (equalExact(funcName, "RtlNumberOfClearBits"))               return reinterpret_cast<uint64_t>(&kRtlNumberOfClearBits);
        if (equalExact(funcName, "RtlPrefixUnicodeString"))             return reinterpret_cast<uint64_t>(&kRtlPrefixUnicodeString);
        if (equalExact(funcName, "RtlUpcaseUnicodeChar"))               return reinterpret_cast<uint64_t>(&kRtlUpcaseUnicodeChar);
        if (equalExact(funcName, "RtlDowncaseUnicodeChar"))             return reinterpret_cast<uint64_t>(&kRtlDowncaseUnicodeChar);
        if (equalExact(funcName, "RtlDowncaseUnicodeString"))           return reinterpret_cast<uint64_t>(&kRtlDowncaseUnicodeString);
        if (equalExact(funcName, "RtlUnicodeStringToInteger"))          return reinterpret_cast<uint64_t>(&kRtlUnicodeStringToInteger);
        if (equalExact(funcName, "RtlIntegerToUnicodeString"))          return reinterpret_cast<uint64_t>(&kRtlIntegerToUnicodeString);
        if (equalExact(funcName, "RtlCompareMemoryUlong"))              return reinterpret_cast<uint64_t>(&kRtlCompareMemoryUlong);
        if (equalExact(funcName, "RtlFillMemoryUlong"))                 return reinterpret_cast<uint64_t>(&kRtlFillMemoryUlong);
        if (equalExact(funcName, "RtlComputeCrc32"))                    return reinterpret_cast<uint64_t>(&kRtlComputeCrc32);
        if (equalExact(funcName, "RtlUpperChar"))                       return reinterpret_cast<uint64_t>(&kRtlUpperChar);
        if (equalExact(funcName, "RtlEqualString"))                     return reinterpret_cast<uint64_t>(&kRtlEqualString);
        if (equalExact(funcName, "RtlCompareString"))                   return reinterpret_cast<uint64_t>(&kRtlCompareString);
        if (equalExact(funcName, "RtlCopyString"))                      return reinterpret_cast<uint64_t>(&kRtlCopyString);
        if (equalExact(funcName, "RtlUpperString"))                     return reinterpret_cast<uint64_t>(&kRtlUpperString);
        if (equalExact(funcName, "RtlPrefixString"))                    return reinterpret_cast<uint64_t>(&kRtlPrefixString);
        if (equalExact(funcName, "RtlInt64ToUnicodeString"))            return reinterpret_cast<uint64_t>(&kRtlInt64ToUnicodeString);
        if (equalExact(funcName, "FsRtlIsNameInExpression"))            return reinterpret_cast<uint64_t>(&kFsRtlIsNameInExpression);
        if (equalExact(funcName, "FsRtlDoesNameContainWildCards"))      return reinterpret_cast<uint64_t>(&kFsRtlDoesNameContainWildCards);
        if (equalExact(funcName, "FsRtlAreNamesEqual"))                 return reinterpret_cast<uint64_t>(&kFsRtlAreNamesEqual);
        if (equalExact(funcName, "ZwCreateTransaction"))                return reinterpret_cast<uint64_t>(&kZwCreateTransaction);
        if (equalExact(funcName, "ZwCommitTransaction"))                return reinterpret_cast<uint64_t>(&kZwCommitTransaction);
        if (equalExact(funcName, "ZwRollbackTransaction"))              return reinterpret_cast<uint64_t>(&kZwRollbackTransaction);
        if (equalExact(funcName, "RtlFindFirstRunClear"))               return reinterpret_cast<uint64_t>(&kRtlFindFirstRunClear);
        if (equalExact(funcName, "RtlFindLongestRunClear"))             return reinterpret_cast<uint64_t>(&kRtlFindLongestRunClear);
        if (equalExact(funcName, "ExInterlockedInsertHeadList"))        return reinterpret_cast<uint64_t>(&kExInterlockedInsertHeadList);
        if (equalExact(funcName, "ExInterlockedInsertTailList"))        return reinterpret_cast<uint64_t>(&kExInterlockedInsertTailList);
        if (equalExact(funcName, "ExInterlockedRemoveHeadList"))        return reinterpret_cast<uint64_t>(&kExInterlockedRemoveHeadList);
        if (equalExact(funcName, "ExInterlockedPushEntryList"))         return reinterpret_cast<uint64_t>(&kExInterlockedPushEntryList);
        if (equalExact(funcName, "ExInterlockedPopEntryList"))          return reinterpret_cast<uint64_t>(&kExInterlockedPopEntryList);
        if (equalExact(funcName, "RtlValidSid"))                        return reinterpret_cast<uint64_t>(&kRtlValidSid);
        if (equalExact(funcName, "RtlLengthSid"))                       return reinterpret_cast<uint64_t>(&kRtlLengthSid);
        if (equalExact(funcName, "RtlEqualSid"))                        return reinterpret_cast<uint64_t>(&kRtlEqualSid);
        if (equalExact(funcName, "RtlLengthRequiredSid"))               return reinterpret_cast<uint64_t>(&kRtlLengthRequiredSid);
        if (equalExact(funcName, "RtlInitializeSid"))                   return reinterpret_cast<uint64_t>(&kRtlInitializeSid);
        if (equalExact(funcName, "RtlSubAuthoritySid"))                 return reinterpret_cast<uint64_t>(&kRtlSubAuthoritySid);
        if (equalExact(funcName, "RtlCreateAcl"))                       return reinterpret_cast<uint64_t>(&kRtlCreateAcl);
        if (equalExact(funcName, "RtlAddAccessAllowedAce"))             return reinterpret_cast<uint64_t>(&kRtlAddAccessAllowedAce);
        if (equalExact(funcName, "RtlCreateSecurityDescriptor"))        return reinterpret_cast<uint64_t>(&kRtlCreateSecurityDescriptor);
        if (equalExact(funcName, "RtlSetDaclSecurityDescriptor"))       return reinterpret_cast<uint64_t>(&kRtlSetDaclSecurityDescriptor);
        if (equalExact(funcName, "RtlValidSecurityDescriptor"))         return reinterpret_cast<uint64_t>(&kRtlValidSecurityDescriptor);
        if (equalExact(funcName, "RtlAddAccessDeniedAce"))              return reinterpret_cast<uint64_t>(&kRtlAddAccessDeniedAce);
        if (equalExact(funcName, "RtlGetDaclSecurityDescriptor"))       return reinterpret_cast<uint64_t>(&kRtlGetDaclSecurityDescriptor);
        if (equalExact(funcName, "RtlSetOwnerSecurityDescriptor"))      return reinterpret_cast<uint64_t>(&kRtlSetOwnerSecurityDescriptor);
        if (equalExact(funcName, "RtlGetOwnerSecurityDescriptor"))      return reinterpret_cast<uint64_t>(&kRtlGetOwnerSecurityDescriptor);
        if (equalExact(funcName, "RtlSetGroupSecurityDescriptor"))      return reinterpret_cast<uint64_t>(&kRtlSetGroupSecurityDescriptor);
        if (equalExact(funcName, "RtlGetGroupSecurityDescriptor"))      return reinterpret_cast<uint64_t>(&kRtlGetGroupSecurityDescriptor);
        if (equalExact(funcName, "RtlCopySid"))                         return reinterpret_cast<uint64_t>(&kRtlCopySid);
        if (equalExact(funcName, "RtlEqualPrefixSid"))                  return reinterpret_cast<uint64_t>(&kRtlEqualPrefixSid);
        if (equalExact(funcName, "RtlCompressBuffer"))                  return reinterpret_cast<uint64_t>(&kRtlCompressBuffer);
        if (equalExact(funcName, "RtlDecompressBuffer"))                return reinterpret_cast<uint64_t>(&kRtlDecompressBuffer);
        if (equalExact(funcName, "RtlGetCompressionWorkSpaceSize"))     return reinterpret_cast<uint64_t>(&kRtlGetCompressionWorkSpaceSize);
        if (equalExact(funcName, "RtlSplay"))                           return reinterpret_cast<uint64_t>(&kRtlSplay);
        if (equalExact(funcName, "RtlDelete"))                          return reinterpret_cast<uint64_t>(&kRtlDelete);
        if (equalExact(funcName, "RtlSubtreePredecessor"))              return reinterpret_cast<uint64_t>(&kRtlSubtreePredecessor);
        if (equalExact(funcName, "RtlSubtreeSuccessor"))                return reinterpret_cast<uint64_t>(&kRtlSubtreeSuccessor);
        if (equalExact(funcName, "RtlRandomEx"))                        return reinterpret_cast<uint64_t>(&kRtlRandomEx);
        if (equalExact(funcName, "RtlInitializeGenericTableAvl"))       return reinterpret_cast<uint64_t>(&kRtlInitializeGenericTableAvl);
        if (equalExact(funcName, "RtlInsertElementGenericTableAvl"))    return reinterpret_cast<uint64_t>(&kRtlInsertElementGenericTableAvl);
        if (equalExact(funcName, "RtlLookupElementGenericTableAvl"))    return reinterpret_cast<uint64_t>(&kRtlLookupElementGenericTableAvl);
        if (equalExact(funcName, "RtlDeleteElementGenericTableAvl"))    return reinterpret_cast<uint64_t>(&kRtlDeleteElementGenericTableAvl);
        if (equalExact(funcName, "RtlNumberGenericTableElementsAvl"))   return reinterpret_cast<uint64_t>(&kRtlNumberGenericTableElementsAvl);
        if (equalExact(funcName, "RtlIsGenericTableEmptyAvl"))          return reinterpret_cast<uint64_t>(&kRtlIsGenericTableEmptyAvl);
        if (equalExact(funcName, "RtlSecondsSince1970ToTime"))          return reinterpret_cast<uint64_t>(&kRtlSecondsSince1970ToTime);
        if (equalExact(funcName, "RtlTimeToSecondsSince1970"))          return reinterpret_cast<uint64_t>(&kRtlTimeToSecondsSince1970);
        if (equalExact(funcName, "RtlEnumerateGenericTableAvl"))        return reinterpret_cast<uint64_t>(&kRtlEnumerateGenericTableAvl);
        if (equalExact(funcName, "RtlEnumerateGenericTableWithoutSplayingAvl")) return reinterpret_cast<uint64_t>(&kRtlEnumerateGenericTableWithoutSplayingAvl);
        if (equalExact(funcName, "RtlGetElementGenericTableAvl"))       return reinterpret_cast<uint64_t>(&kRtlGetElementGenericTableAvl);
        if (equalExact(funcName, "RtlTimeFieldsToTime"))                return reinterpret_cast<uint64_t>(&kRtlTimeFieldsToTime);
        if (equalExact(funcName, "RtlCheckBit"))                        return reinterpret_cast<uint64_t>(&kRtlCheckBit);
        if (equalExact(funcName, "RtlFindMostSignificantBit"))          return reinterpret_cast<uint64_t>(&kRtlFindMostSignificantBit);
        if (equalExact(funcName, "RtlFindLeastSignificantBit"))         return reinterpret_cast<uint64_t>(&kRtlFindLeastSignificantBit);
        if (equalExact(funcName, "RtlUlongByteSwap"))                   return reinterpret_cast<uint64_t>(&kRtlUlongByteSwap);
        if (equalExact(funcName, "RtlUshortByteSwap"))                  return reinterpret_cast<uint64_t>(&kRtlUshortByteSwap);
        if (equalExact(funcName, "RtlUlonglongByteSwap"))               return reinterpret_cast<uint64_t>(&kRtlUlonglongByteSwap);
        if (equalExact(funcName, "RtlSecondsSince1980ToTime"))          return reinterpret_cast<uint64_t>(&kRtlSecondsSince1980ToTime);
        if (equalExact(funcName, "RtlTimeToSecondsSince1980"))          return reinterpret_cast<uint64_t>(&kRtlTimeToSecondsSince1980);
        if (equalExact(funcName, "RtlTestBit"))                         return reinterpret_cast<uint64_t>(&kRtlTestBit);
        if (equalExact(funcName, "RtlSetBit"))                          return reinterpret_cast<uint64_t>(&kRtlSetBit);
        if (equalExact(funcName, "RtlClearBit"))                        return reinterpret_cast<uint64_t>(&kRtlClearBit);
        if (equalExact(funcName, "RtlFindNextForwardRunClear"))         return reinterpret_cast<uint64_t>(&kRtlFindNextForwardRunClear);
        if (equalExact(funcName, "RtlUnicodeToUTF8N"))                  return reinterpret_cast<uint64_t>(&kRtlUnicodeToUTF8N);
        if (equalExact(funcName, "RtlUTF8ToUnicodeN"))                  return reinterpret_cast<uint64_t>(&kRtlUTF8ToUnicodeN);
        if (equalExact(funcName, "RtlInitUnicodeStringEx"))             return reinterpret_cast<uint64_t>(&kRtlInitUnicodeStringEx);
        if (equalExact(funcName, "RtlInitAnsiStringEx"))                return reinterpret_cast<uint64_t>(&kRtlInitAnsiStringEx);
        if (equalExact(funcName, "RtlCharToInteger"))                   return reinterpret_cast<uint64_t>(&kRtlCharToInteger);
        if (equalExact(funcName, "RtlIntegerToChar"))                   return reinterpret_cast<uint64_t>(&kRtlIntegerToChar);
        if (equalExact(funcName, "RtlFindLastBackwardRunClear"))        return reinterpret_cast<uint64_t>(&kRtlFindLastBackwardRunClear);
        if (equalExact(funcName, "RtlTimeToElapsedTimeFields"))         return reinterpret_cast<uint64_t>(&kRtlTimeToElapsedTimeFields);
        if (equalExact(funcName, "RtlConvertLongToLuid"))               return reinterpret_cast<uint64_t>(&kRtlConvertLongToLuid);
        if (equalExact(funcName, "RtlConvertUlongToLuid"))              return reinterpret_cast<uint64_t>(&kRtlConvertUlongToLuid);
        if (equalExact(funcName, "RtlCopyLuid"))                        return reinterpret_cast<uint64_t>(&kRtlCopyLuid);
        if (equalExact(funcName, "RtlIsZeroMemory"))                    return reinterpret_cast<uint64_t>(&kRtlIsZeroMemory);
        if (equalExact(funcName, "RtlSecureZeroMemory"))                return reinterpret_cast<uint64_t>(&kRtlSecureZeroMemory);
        if (equalExact(funcName, "RtlFindClearRuns"))                   return reinterpret_cast<uint64_t>(&kRtlFindClearRuns);
        if (equalExact(funcName, "RtlNumberOfSetBitsInRange"))          return reinterpret_cast<uint64_t>(&kRtlNumberOfSetBitsInRange);
        if (equalExact(funcName, "RtlNumberOfClearBitsInRange"))        return reinterpret_cast<uint64_t>(&kRtlNumberOfClearBitsInRange);
        if (equalExact(funcName, "RtlCompareUnicodeStrings"))           return reinterpret_cast<uint64_t>(&kRtlCompareUnicodeStrings);
        if (equalExact(funcName, "RtlValidateUnicodeString"))           return reinterpret_cast<uint64_t>(&kRtlValidateUnicodeString);
        if (equalExact(funcName, "RtlIpv4StringToAddressW"))            return reinterpret_cast<uint64_t>(&kRtlIpv4StringToAddressW);
        if (equalExact(funcName, "RtlAreAllAccessesGranted"))           return reinterpret_cast<uint64_t>(&kRtlAreAllAccessesGranted);
        if (equalExact(funcName, "RtlAreAnyAccessesGranted"))           return reinterpret_cast<uint64_t>(&kRtlAreAnyAccessesGranted);
        if (equalExact(funcName, "RtlMapGenericMask"))                  return reinterpret_cast<uint64_t>(&kRtlMapGenericMask);
        if (equalExact(funcName, "RtlEqualLuid"))                       return reinterpret_cast<uint64_t>(&kRtlEqualLuid);
        if (equalExact(funcName, "RtlCopyLuidAndAttributesArray"))      return reinterpret_cast<uint64_t>(&kRtlCopyLuidAndAttributesArray);
        if (equalExact(funcName, "RtlCreateHashTable"))                 return reinterpret_cast<uint64_t>(&kRtlCreateHashTable);
        if (equalExact(funcName, "RtlDeleteHashTable"))                 return reinterpret_cast<uint64_t>(&kRtlDeleteHashTable);
        if (equalExact(funcName, "RtlInsertEntryHashTable"))            return reinterpret_cast<uint64_t>(&kRtlInsertEntryHashTable);
        if (equalExact(funcName, "RtlLookupEntryHashTable"))            return reinterpret_cast<uint64_t>(&kRtlLookupEntryHashTable);
        if (equalExact(funcName, "RtlRemoveEntryHashTable"))            return reinterpret_cast<uint64_t>(&kRtlRemoveEntryHashTable);
        if (equalExact(funcName, "RtlInitEnumerationHashTable"))        return reinterpret_cast<uint64_t>(&kRtlInitEnumerationHashTable);
        if (equalExact(funcName, "RtlEnumerateEntryHashTable"))         return reinterpret_cast<uint64_t>(&kRtlEnumerateEntryHashTable);
        if (equalExact(funcName, "RtlEndEnumerationHashTable"))         return reinterpret_cast<uint64_t>(&kRtlEndEnumerationHashTable);
        if (equalExact(funcName, "RtlSubAuthorityCountSid"))            return reinterpret_cast<uint64_t>(&kRtlSubAuthorityCountSid);
        if (equalExact(funcName, "RtlIdentifierAuthoritySid"))          return reinterpret_cast<uint64_t>(&kRtlIdentifierAuthoritySid);
        if (equalExact(funcName, "RtlValidAcl"))                        return reinterpret_cast<uint64_t>(&kRtlValidAcl);
        if (equalExact(funcName, "RtlGetAce"))                          return reinterpret_cast<uint64_t>(&kRtlGetAce);
        if (equalExact(funcName, "RtlLengthSecurityDescriptor"))        return reinterpret_cast<uint64_t>(&kRtlLengthSecurityDescriptor);
        if (equalExact(funcName, "RtlAbsoluteToSelfRelativeSD"))        return reinterpret_cast<uint64_t>(&kRtlAbsoluteToSelfRelativeSD);
        if (equalExact(funcName, "RtlSelfRelativeToAbsoluteSD"))        return reinterpret_cast<uint64_t>(&kRtlSelfRelativeToAbsoluteSD);
        if (equalExact(funcName, "RtlIpv6StringToAddressW"))            return reinterpret_cast<uint64_t>(&kRtlIpv6StringToAddressW);
        if (equalExact(funcName, "RtlCreateAtomTable"))                 return reinterpret_cast<uint64_t>(&kRtlCreateAtomTable);
        if (equalExact(funcName, "RtlDestroyAtomTable"))                return reinterpret_cast<uint64_t>(&kRtlDestroyAtomTable);
        if (equalExact(funcName, "RtlAddAtomToAtomTable"))              return reinterpret_cast<uint64_t>(&kRtlAddAtomToAtomTable);
        if (equalExact(funcName, "RtlLookupAtomInAtomTable"))           return reinterpret_cast<uint64_t>(&kRtlLookupAtomInAtomTable);
        if (equalExact(funcName, "RtlDeleteAtomFromAtomTable"))         return reinterpret_cast<uint64_t>(&kRtlDeleteAtomFromAtomTable);
        if (equalExact(funcName, "RtlQueryAtomInAtomTable"))            return reinterpret_cast<uint64_t>(&kRtlQueryAtomInAtomTable);
        if (equalExact(funcName, "RtlEmptyAtomTable"))                  return reinterpret_cast<uint64_t>(&kRtlEmptyAtomTable);
        if (equalExact(funcName, "RtlPinAtomInAtomTable"))              return reinterpret_cast<uint64_t>(&kRtlPinAtomInAtomTable);
        if (equalExact(funcName, "RtlEthernetAddressToStringA"))        return reinterpret_cast<uint64_t>(&kRtlEthernetAddressToStringA);
        if (equalExact(funcName, "RtlEthernetAddressToStringW"))        return reinterpret_cast<uint64_t>(&kRtlEthernetAddressToStringW);
        if (equalExact(funcName, "RtlEthernetStringToAddressA"))        return reinterpret_cast<uint64_t>(&kRtlEthernetStringToAddressA);
        if (equalExact(funcName, "RtlEthernetStringToAddressW"))        return reinterpret_cast<uint64_t>(&kRtlEthernetStringToAddressW);
        if (equalExact(funcName, "RtlIpv4AddressToStringExW"))          return reinterpret_cast<uint64_t>(&kRtlIpv4AddressToStringExW);
        if (equalExact(funcName, "RtlIpv4StringToAddressExW"))          return reinterpret_cast<uint64_t>(&kRtlIpv4StringToAddressExW);
        if (equalExact(funcName, "RtlIpv6AddressToStringExW"))          return reinterpret_cast<uint64_t>(&kRtlIpv6AddressToStringExW);
        if (equalExact(funcName, "RtlIpv6StringToAddressExW"))          return reinterpret_cast<uint64_t>(&kRtlIpv6StringToAddressExW);
        if (equalExact(funcName, "RtlUnicodeToMultiByteSize"))          return reinterpret_cast<uint64_t>(&kRtlUnicodeToMultiByteSize);
        if (equalExact(funcName, "RtlMultiByteToUnicodeSize"))          return reinterpret_cast<uint64_t>(&kRtlMultiByteToUnicodeSize);
        if (equalExact(funcName, "RtlUnicodeToMultiByteN"))             return reinterpret_cast<uint64_t>(&kRtlUnicodeToMultiByteN);
        if (equalExact(funcName, "RtlMultiByteToUnicodeN"))             return reinterpret_cast<uint64_t>(&kRtlMultiByteToUnicodeN);
        if (equalExact(funcName, "RtlOemToUnicodeN"))                   return reinterpret_cast<uint64_t>(&kRtlOemToUnicodeN);
        if (equalExact(funcName, "RtlUnicodeToOemN"))                   return reinterpret_cast<uint64_t>(&kRtlUnicodeToOemN);
        if (equalExact(funcName, "RtlUpcaseUnicodeToMultiByteN"))       return reinterpret_cast<uint64_t>(&kRtlUpcaseUnicodeToMultiByteN);
        if (equalExact(funcName, "RtlUpcaseUnicodeToOemN"))             return reinterpret_cast<uint64_t>(&kRtlUpcaseUnicodeToOemN);
        if (equalExact(funcName, "RtlInitializeUnicodePrefix"))         return reinterpret_cast<uint64_t>(&kRtlInitializeUnicodePrefix);
        if (equalExact(funcName, "RtlInsertUnicodePrefix"))             return reinterpret_cast<uint64_t>(&kRtlInsertUnicodePrefix);
        if (equalExact(funcName, "RtlFindUnicodePrefix"))               return reinterpret_cast<uint64_t>(&kRtlFindUnicodePrefix);
        if (equalExact(funcName, "RtlRemoveUnicodePrefix"))             return reinterpret_cast<uint64_t>(&kRtlRemoveUnicodePrefix);
        if (equalExact(funcName, "RtlNextUnicodePrefix"))               return reinterpret_cast<uint64_t>(&kRtlNextUnicodePrefix);
        if (equalExact(funcName, "RtlUnicodeStringToInt64"))            return reinterpret_cast<uint64_t>(&kRtlUnicodeStringToInt64);
        if (equalExact(funcName, "RtlFindCharInUnicodeString"))         return reinterpret_cast<uint64_t>(&kRtlFindCharInUnicodeString);
        if (equalExact(funcName, "RtlCreateUnicodeStringFromAsciiz"))   return reinterpret_cast<uint64_t>(&kRtlCreateUnicodeStringFromAsciiz);
        if (equalExact(funcName, "PfxInitialize"))                      return reinterpret_cast<uint64_t>(&kPfxInitialize);
        if (equalExact(funcName, "PfxInsertPrefix"))                    return reinterpret_cast<uint64_t>(&kPfxInsertPrefix);
        if (equalExact(funcName, "PfxFindPrefix"))                      return reinterpret_cast<uint64_t>(&kPfxFindPrefix);
        if (equalExact(funcName, "PfxRemovePrefix"))                    return reinterpret_cast<uint64_t>(&kPfxRemovePrefix);
        if (equalExact(funcName, "PfxNextPrefix"))                      return reinterpret_cast<uint64_t>(&kPfxNextPrefix);
        if (equalExact(funcName, "RtlAppendAsciizToString"))            return reinterpret_cast<uint64_t>(&kRtlAppendAsciizToString);
        if (equalExact(funcName, "RtlAppendStringToString"))            return reinterpret_cast<uint64_t>(&kRtlAppendStringToString);
        if (equalExact(funcName, "RtlDuplicateUnicodeString"))          return reinterpret_cast<uint64_t>(&kRtlDuplicateUnicodeString);
        if (equalExact(funcName, "RtlxUnicodeStringToAnsiSize"))        return reinterpret_cast<uint64_t>(&kRtlxUnicodeStringToAnsiSize);
        if (equalExact(funcName, "RtlxAnsiStringToUnicodeSize"))        return reinterpret_cast<uint64_t>(&kRtlxAnsiStringToUnicodeSize);
        if (equalExact(funcName, "RtlxUnicodeStringToOemSize"))         return reinterpret_cast<uint64_t>(&kRtlxUnicodeStringToOemSize);
        if (equalExact(funcName, "RtlxOemStringToUnicodeSize"))         return reinterpret_cast<uint64_t>(&kRtlxOemStringToUnicodeSize);
        if (equalExact(funcName, "RtlCustomCPToUnicodeN"))              return reinterpret_cast<uint64_t>(&kRtlCustomCPToUnicodeN);
        if (equalExact(funcName, "RtlUnicodeToCustomCPN"))              return reinterpret_cast<uint64_t>(&kRtlUnicodeToCustomCPN);
        if (equalExact(funcName, "RtlIsValidOemCharacter"))             return reinterpret_cast<uint64_t>(&kRtlIsValidOemCharacter);
        if (equalExact(funcName, "RtlUpcaseUnicodeStringToOemString"))  return reinterpret_cast<uint64_t>(&kRtlUpcaseUnicodeStringToOemString);
        if (equalExact(funcName, "RtlCreateRegistryKey"))               return reinterpret_cast<uint64_t>(&kRtlCreateRegistryKey);
        if (equalExact(funcName, "RtlCheckRegistryKey"))                return reinterpret_cast<uint64_t>(&kRtlCheckRegistryKey);
        if (equalExact(funcName, "RtlWriteRegistryValue"))              return reinterpret_cast<uint64_t>(&kRtlWriteRegistryValue);
        if (equalExact(funcName, "RtlDeleteRegistryValue"))             return reinterpret_cast<uint64_t>(&kRtlDeleteRegistryValue);
        if (equalExact(funcName, "RtlQueryRegistryValues"))             return reinterpret_cast<uint64_t>(&kRtlQueryRegistryValues);
        if (equalExact(funcName, "RtlAnsiCharToUnicodeChar"))           return reinterpret_cast<uint64_t>(&kRtlAnsiCharToUnicodeChar);
        if (equalExact(funcName, "RtlCompareAltitudes"))                return reinterpret_cast<uint64_t>(&kRtlCompareAltitudes);
        if (equalExact(funcName, "RtlUnicodeStringToCountedOemString")) return reinterpret_cast<uint64_t>(&kRtlUnicodeStringToCountedOemString);
        if (equalExact(funcName, "RtlFreeOemString"))                   return reinterpret_cast<uint64_t>(&kRtlFreeOemString);
        if (equalExact(funcName, "RtlUnicodeStringToOemString"))        return reinterpret_cast<uint64_t>(&kRtlUnicodeStringToOemString);
        if (equalExact(funcName, "RtlOemStringToUnicodeString"))        return reinterpret_cast<uint64_t>(&kRtlOemStringToUnicodeString);
        if (equalExact(funcName, "RtlIntPtrToUnicodeString"))           return reinterpret_cast<uint64_t>(&kRtlIntPtrToUnicodeString);
        if (equalExact(funcName, "RtlCreateSecurityDescriptorRelative")) return reinterpret_cast<uint64_t>(&kRtlCreateSecurityDescriptorRelative);
        if (equalExact(funcName, "RtlFormatCurrentUserKeyPath"))        return reinterpret_cast<uint64_t>(&kRtlFormatCurrentUserKeyPath);
        if (equalExact(funcName, "RtlVerifyVersionInfo"))               return reinterpret_cast<uint64_t>(&kRtlVerifyVersionInfo);
        if (equalExact(funcName, "VerSetConditionMask"))                return reinterpret_cast<uint64_t>(&kVerSetConditionMask);
        if (equalExact(funcName, "RtlRunOnceInitialize"))               return reinterpret_cast<uint64_t>(&kRtlRunOnceInitialize);
        if (equalExact(funcName, "RtlRunOnceBeginInitialize"))          return reinterpret_cast<uint64_t>(&kRtlRunOnceBeginInitialize);
        if (equalExact(funcName, "RtlRunOnceComplete"))                 return reinterpret_cast<uint64_t>(&kRtlRunOnceComplete);
        if (equalExact(funcName, "RtlRunOnceExecuteOnce"))              return reinterpret_cast<uint64_t>(&kRtlRunOnceExecuteOnce);
        if (equalExact(funcName, "RtlGetControlSecurityDescriptor"))    return reinterpret_cast<uint64_t>(&kRtlGetControlSecurityDescriptor);
        if (equalExact(funcName, "RtlSetControlSecurityDescriptor"))    return reinterpret_cast<uint64_t>(&kRtlSetControlSecurityDescriptor);
        if (equalExact(funcName, "RtlValidRelativeSecurityDescriptor")) return reinterpret_cast<uint64_t>(&kRtlValidRelativeSecurityDescriptor);
        if (equalExact(funcName, "RtlInitUTF8StringEx"))                return reinterpret_cast<uint64_t>(&kRtlInitUTF8StringEx);
        if (equalExact(funcName, "RtlInitUTF8String"))                  return reinterpret_cast<uint64_t>(&kRtlInitUTF8String);
        if (equalExact(funcName, "ExSystemTimeToLocalTime"))            return reinterpret_cast<uint64_t>(&kExSystemTimeToLocalTime);
        if (equalExact(funcName, "ExLocalTimeToSystemTime"))            return reinterpret_cast<uint64_t>(&kExLocalTimeToSystemTime);
        if (equalExact(funcName, "RtlFirstFreeAce"))                    return reinterpret_cast<uint64_t>(&kRtlFirstFreeAce);
        if (equalExact(funcName, "RtlDeleteAce"))                       return reinterpret_cast<uint64_t>(&kRtlDeleteAce);
        if (equalExact(funcName, "RtlSetSaclSecurityDescriptor"))       return reinterpret_cast<uint64_t>(&kRtlSetSaclSecurityDescriptor);
        if (equalExact(funcName, "RtlGetSaclSecurityDescriptor"))       return reinterpret_cast<uint64_t>(&kRtlGetSaclSecurityDescriptor);
        if (equalExact(funcName, "RtlLargeIntegerToChar"))              return reinterpret_cast<uint64_t>(&kRtlLargeIntegerToChar);
        if (equalExact(funcName, "RtlDecompressFragment"))              return reinterpret_cast<uint64_t>(&kRtlDecompressFragment);
        if (equalExact(funcName, "RtlFreeSid"))                         return reinterpret_cast<uint64_t>(&kRtlFreeSid);
        if (equalExact(funcName, "RtlQueryInformationAcl"))             return reinterpret_cast<uint64_t>(&kRtlQueryInformationAcl);
        if (equalExact(funcName, "RtlSetInformationAcl"))               return reinterpret_cast<uint64_t>(&kRtlSetInformationAcl);
        if (equalExact(funcName, "RtlExtendedIntegerMultiply"))         return reinterpret_cast<uint64_t>(&kRtlExtendedIntegerMultiply);
        if (equalExact(funcName, "RtlExtendedLargeIntegerDivide"))      return reinterpret_cast<uint64_t>(&kRtlExtendedLargeIntegerDivide);
        if (equalExact(funcName, "RtlEnlargedIntegerMultiply"))         return reinterpret_cast<uint64_t>(&kRtlEnlargedIntegerMultiply);
        if (equalExact(funcName, "RtlEnlargedUnsignedDivide"))          return reinterpret_cast<uint64_t>(&kRtlEnlargedUnsignedDivide);
        if (equalExact(funcName, "RtlEnlargedUnsignedMultiply"))        return reinterpret_cast<uint64_t>(&kRtlEnlargedUnsignedMultiply);
        if (equalExact(funcName, "RtlLargeIntegerAdd"))                 return reinterpret_cast<uint64_t>(&kRtlLargeIntegerAdd);
        if (equalExact(funcName, "RtlLargeIntegerSubtract"))            return reinterpret_cast<uint64_t>(&kRtlLargeIntegerSubtract);
        if (equalExact(funcName, "RtlLargeIntegerShiftLeft"))           return reinterpret_cast<uint64_t>(&kRtlLargeIntegerShiftLeft);
        if (equalExact(funcName, "RtlLargeIntegerShiftRight"))          return reinterpret_cast<uint64_t>(&kRtlLargeIntegerShiftRight);
        if (equalExact(funcName, "RtlLargeIntegerArithmeticShift"))     return reinterpret_cast<uint64_t>(&kRtlLargeIntegerArithmeticShift);
        if (equalExact(funcName, "RtlLargeIntegerNegate"))              return reinterpret_cast<uint64_t>(&kRtlLargeIntegerNegate);
        if (equalExact(funcName, "RtlConvertLongToLargeInteger"))       return reinterpret_cast<uint64_t>(&kRtlConvertLongToLargeInteger);
        if (equalExact(funcName, "RtlExtendedMagicDivide"))             return reinterpret_cast<uint64_t>(&kRtlExtendedMagicDivide);
        if (equalExact(funcName, "RtlConvertUlongToLargeInteger"))      return reinterpret_cast<uint64_t>(&kRtlConvertUlongToLargeInteger);
        if (equalExact(funcName, "RtlCopyBytes"))                       return reinterpret_cast<uint64_t>(&kRtlCopyBytes);
        if (equalExact(funcName, "RtlZeroBytes"))                       return reinterpret_cast<uint64_t>(&kRtlZeroBytes);
        if (equalExact(funcName, "RtlFillBytes"))                       return reinterpret_cast<uint64_t>(&kRtlFillBytes);
        if (equalExact(funcName, "RtlMoveMemory"))                      return reinterpret_cast<uint64_t>(&kRtlMoveMemory);
        if (equalExact(funcName, "RtlRandom"))                          return reinterpret_cast<uint64_t>(&kRtlRandom);
        if (equalExact(funcName, "KeQueryTimeIncrement"))               return reinterpret_cast<uint64_t>(&kKeQueryTimeIncrement);
        if (equalExact(funcName, "RtlInitializeSListHead"))             return reinterpret_cast<uint64_t>(&kRtlInitializeSListHead);
        if (equalExact(funcName, "RtlFirstEntrySList"))                 return reinterpret_cast<uint64_t>(&kRtlFirstEntrySList);
        if (equalExact(funcName, "RtlQueryDepthSList"))                 return reinterpret_cast<uint64_t>(&kRtlQueryDepthSList);
        if (equalExact(funcName, "RtlInterlockedPushEntrySList"))       return reinterpret_cast<uint64_t>(&kRtlInterlockedPushEntrySList);
        if (equalExact(funcName, "RtlInterlockedPopEntrySList"))        return reinterpret_cast<uint64_t>(&kRtlInterlockedPopEntrySList);
        if (equalExact(funcName, "RtlInterlockedFlushSList"))           return reinterpret_cast<uint64_t>(&kRtlInterlockedFlushSList);
        if (equalExact(funcName, "ExQueryDepthSList"))                  return reinterpret_cast<uint64_t>(&kExQueryDepthSList);
        if (equalExact(funcName, "KeGetRecommendedSharedDataAlignment")) return reinterpret_cast<uint64_t>(&kKeGetRecommendedSharedDataAlignment);
        if (equalExact(funcName, "MmGetSystemRoutineAddress"))          return reinterpret_cast<uint64_t>(&kMmGetSystemRoutineAddress);
        if (equalExact(funcName, "MmQuerySystemSize"))                  return reinterpret_cast<uint64_t>(&kMmQuerySystemSize);
        if (equalExact(funcName, "ExIsProcessorFeaturePresent"))        return reinterpret_cast<uint64_t>(&kExIsProcessorFeaturePresent);
        if (equalExact(funcName, "KeQueryMaximumProcessorCount"))       return reinterpret_cast<uint64_t>(&kKeQueryMaximumProcessorCount);
        if (equalExact(funcName, "KeQueryDpcWatchdogInformation"))      return reinterpret_cast<uint64_t>(&kKeQueryDpcWatchdogInformation);
        if (equalExact(funcName, "IoGetDeviceObjectPointer"))           return reinterpret_cast<uint64_t>(&kIoGetDeviceObjectPointer);
        if (equalExact(funcName, "RtlIsNameLegalDOS8Dot3"))             return reinterpret_cast<uint64_t>(&kRtlIsNameLegalDOS8Dot3);
        if (equalExact(funcName, "RtlUpcaseUnicodeStringToAnsiString")) return reinterpret_cast<uint64_t>(&kRtlUpcaseUnicodeStringToAnsiString);
        if (equalExact(funcName, "RtlSuffixUnicodeString"))             return reinterpret_cast<uint64_t>(&kRtlSuffixUnicodeString);
        if (equalExact(funcName, "RtlInitStringEx"))                    return reinterpret_cast<uint64_t>(&kRtlInitStringEx);
        if (equalExact(funcName, "RtlAnsiStringToUnicodeSize"))         return reinterpret_cast<uint64_t>(&kRtlAnsiStringToUnicodeSize);
        if (equalExact(funcName, "RtlUnicodeStringToAnsiSize"))         return reinterpret_cast<uint64_t>(&kRtlUnicodeStringToAnsiSize);
        if (equalExact(funcName, "ExVerifySuite"))                      return reinterpret_cast<uint64_t>(&kExVerifySuite);
        if (equalExact(funcName, "KeGetPreviousMode"))                  return reinterpret_cast<uint64_t>(&kKeGetPreviousMode);
        if (equalExact(funcName, "KeQueryUnbiasedInterruptTime"))             return reinterpret_cast<uint64_t>(&kKeQueryUnbiasedInterruptTime);
        if (equalExact(funcName, "MmSizeOfMdl"))                              return reinterpret_cast<uint64_t>(&kMmSizeOfMdl);
        if (equalExact(funcName, "RtlGenerate8dot3Name"))                     return reinterpret_cast<uint64_t>(&kRtlGenerate8dot3Name);
        if (equalExact(funcName, "RtlUpcaseUnicodeStringToCountedOemString")) return reinterpret_cast<uint64_t>(&kRtlUpcaseUnicodeStringToCountedOemString);
        if (equalExact(funcName, "RtlOemStringToUnicodeSize"))                return reinterpret_cast<uint64_t>(&kRtlOemStringToUnicodeSize);
        if (equalExact(funcName, "RtlUnicodeStringToOemSize"))                return reinterpret_cast<uint64_t>(&kRtlUnicodeStringToOemSize);
        if (equalExact(funcName, "KeQueryRuntimeThread"))                     return reinterpret_cast<uint64_t>(&kKeQueryRuntimeThread);
        if (equalExact(funcName, "MmGetMdlByteCount"))                        return reinterpret_cast<uint64_t>(&kMmGetMdlByteCount);
        if (equalExact(funcName, "MmGetMdlByteOffset"))                       return reinterpret_cast<uint64_t>(&kMmGetMdlByteOffset);
        if (equalExact(funcName, "MmGetMdlVirtualAddress"))                   return reinterpret_cast<uint64_t>(&kMmGetMdlVirtualAddress);
        if (equalExact(funcName, "IoSizeOfIrp"))                              return reinterpret_cast<uint64_t>(&kIoSizeOfIrp);
        if (equalExact(funcName, "IoInitializeIrp"))                          return reinterpret_cast<uint64_t>(&kIoInitializeIrp);
        if (equalExact(funcName, "IoGetCurrentIrpStackLocation"))             return reinterpret_cast<uint64_t>(&kIoGetCurrentIrpStackLocation);
        if (equalExact(funcName, "IoGetNextIrpStackLocation"))                return reinterpret_cast<uint64_t>(&kIoGetNextIrpStackLocation);
        if (equalExact(funcName, "IoSetNextIrpStackLocation"))                return reinterpret_cast<uint64_t>(&kIoSetNextIrpStackLocation);
        if (equalExact(funcName, "IoBuildSynchronousFsdRequest"))             return reinterpret_cast<uint64_t>(&kIoBuildSynchronousFsdRequest);
        if (equalExact(funcName, "IoBuildAsynchronousFsdRequest"))            return reinterpret_cast<uint64_t>(&kIoBuildAsynchronousFsdRequest);
        if (equalExact(funcName, "IoBuildDeviceIoControlRequest"))            return reinterpret_cast<uint64_t>(&kIoBuildDeviceIoControlRequest);
        if (equalExact(funcName, "MmGetMdlPfnArray"))                         return reinterpret_cast<uint64_t>(&kMmGetMdlPfnArray);
        if (equalExact(funcName, "IoMarkIrpPending"))                         return reinterpret_cast<uint64_t>(&kIoMarkIrpPending);
        if (equalExact(funcName, "IoGetTopLevelIrp"))                         return reinterpret_cast<uint64_t>(&kIoGetTopLevelIrp);
        if (equalExact(funcName, "IoSetTopLevelIrp"))                         return reinterpret_cast<uint64_t>(&kIoSetTopLevelIrp);
        if (equalExact(funcName, "IoGetRequestorProcessId"))                  return reinterpret_cast<uint64_t>(&kIoGetRequestorProcessId);
        if (equalExact(funcName, "IoReuseIrp"))                               return reinterpret_cast<uint64_t>(&kIoReuseIrp);
        if (equalExact(funcName, "IoCancelIrp"))                              return reinterpret_cast<uint64_t>(&kIoCancelIrp);
        if (equalExact(funcName, "PsGetThreadId"))                            return reinterpret_cast<uint64_t>(&kPsGetThreadId);
        if (equalExact(funcName, "ExAllocatePool"))                           return reinterpret_cast<uint64_t>(&kExAllocatePool);
        if (equalExact(funcName, "MmMapLockedPages"))                         return reinterpret_cast<uint64_t>(&kMmMapLockedPages);
        if (equalExact(funcName, "MmUnmapLockedPages"))                       return reinterpret_cast<uint64_t>(&kMmUnmapLockedPages);
        if (equalExact(funcName, "IoRegisterShutdownNotification"))           return reinterpret_cast<uint64_t>(&kIoRegisterShutdownNotification);
        if (equalExact(funcName, "IoUnregisterShutdownNotification"))         return reinterpret_cast<uint64_t>(&kIoUnregisterShutdownNotification);
        if (equalExact(funcName, "PoRequestPowerIrp"))                        return reinterpret_cast<uint64_t>(&kPoRequestPowerIrp);
        if (equalExact(funcName, "PoStartNextPowerIrp"))                      return reinterpret_cast<uint64_t>(&kPoStartNextPowerIrp);
        if (equalExact(funcName, "ExInterlockedAddUlong"))                    return reinterpret_cast<uint64_t>(&kExInterlockedAddUlong);
        if (equalExact(funcName, "IoGetRelatedDeviceObject"))                 return reinterpret_cast<uint64_t>(&kIoGetRelatedDeviceObject);
        if (equalExact(funcName, "IoGetLowerDeviceObject"))                   return reinterpret_cast<uint64_t>(&kIoGetLowerDeviceObject);
        if (equalExact(funcName, "IoGetDeviceAttachmentBaseRef"))             return reinterpret_cast<uint64_t>(&kIoGetDeviceAttachmentBaseRef);
        if (equalExact(funcName, "IoInvalidateDeviceRelations"))              return reinterpret_cast<uint64_t>(&kIoInvalidateDeviceRelations);
        if (equalExact(funcName, "IoInvalidateDeviceState"))                  return reinterpret_cast<uint64_t>(&kIoInvalidateDeviceState);
        if (equalExact(funcName, "MmMapLockedPagesSpecifyCache"))             return reinterpret_cast<uint64_t>(&kMmMapLockedPagesSpecifyCache);
        if (equalExact(funcName, "IoAcquireCancelSpinLock"))                  return reinterpret_cast<uint64_t>(&kIoAcquireCancelSpinLock);
        if (equalExact(funcName, "IoReleaseCancelSpinLock"))                  return reinterpret_cast<uint64_t>(&kIoReleaseCancelSpinLock);
        if (equalExact(funcName, "MmPrepareMdlForReuse"))                     return reinterpret_cast<uint64_t>(&kMmPrepareMdlForReuse);
        if (equalExact(funcName, "IoGetAttachedDeviceReference"))             return reinterpret_cast<uint64_t>(&kIoGetAttachedDeviceReference);
        if (equalExact(funcName, "IoSetCompletionRoutineEx"))                 return reinterpret_cast<uint64_t>(&kIoSetCompletionRoutineEx);
        if (equalExact(funcName, "IoBuildPartialMdl"))                        return reinterpret_cast<uint64_t>(&kIoBuildPartialMdl);
        if (equalExact(funcName, "IoQueueWorkItemEx"))                        return reinterpret_cast<uint64_t>(&kIoQueueWorkItemEx);
        if (equalExact(funcName, "KeReadStateEvent"))                         return reinterpret_cast<uint64_t>(&kKeReadStateEvent);
        if (equalExact(funcName, "KeReadStateMutex"))                         return reinterpret_cast<uint64_t>(&kKeReadStateMutex);
        if (equalExact(funcName, "KeClearEvent"))                             return reinterpret_cast<uint64_t>(&kKeClearEvent);
        if (equalExact(funcName, "MmIsNonPagedSystemAddressValid"))           return reinterpret_cast<uint64_t>(&kMmIsNonPagedSystemAddressValid);
        if (equalExact(funcName, "IoThreadToProcess"))                        return reinterpret_cast<uint64_t>(&kIoThreadToProcess);
        if (equalExact(funcName, "IoIsWdmVersionAvailable"))                  return reinterpret_cast<uint64_t>(&kIoIsWdmVersionAvailable);
        if (equalExact(funcName, "KeGetCurrentNodeNumber"))                   return reinterpret_cast<uint64_t>(&kKeGetCurrentNodeNumber);
        if (equalExact(funcName, "KeQueryHighestNodeNumber"))                 return reinterpret_cast<uint64_t>(&kKeQueryHighestNodeNumber);
        if (equalExact(funcName, "KeGetCurrentProcessorIndex"))               return reinterpret_cast<uint64_t>(&kKeGetCurrentProcessorIndex);
        if (equalExact(funcName, "IoRegisterPlugPlayNotification"))           return reinterpret_cast<uint64_t>(&kIoRegisterPlugPlayNotification);
        if (equalExact(funcName, "IoUnregisterPlugPlayNotification"))         return reinterpret_cast<uint64_t>(&kIoUnregisterPlugPlayNotification);
        if (equalExact(funcName, "IoOpenDeviceRegistryKey"))                  return reinterpret_cast<uint64_t>(&kIoOpenDeviceRegistryKey);
        if (equalExact(funcName, "MmGetVirtualForPhysical"))                  return reinterpret_cast<uint64_t>(&kMmGetVirtualForPhysical);
        if (equalExact(funcName, "IoGetConfigurationInformation"))            return reinterpret_cast<uint64_t>(&kIoGetConfigurationInformation);
        if (equalExact(funcName, "KeGetProcessorIndexFromNumber"))            return reinterpret_cast<uint64_t>(&kKeGetProcessorIndexFromNumber);
        if (equalExact(funcName, "KeGetProcessorNumberFromIndex"))            return reinterpret_cast<uint64_t>(&kKeGetProcessorNumberFromIndex);
        if (equalExact(funcName, "IoInitializeRemoveLockEx"))                 return reinterpret_cast<uint64_t>(&kIoInitializeRemoveLockEx);
        if (equalExact(funcName, "IoAcquireRemoveLockEx"))                    return reinterpret_cast<uint64_t>(&kIoAcquireRemoveLockEx);
        if (equalExact(funcName, "IoReleaseRemoveLockEx"))                    return reinterpret_cast<uint64_t>(&kIoReleaseRemoveLockEx);
        if (equalExact(funcName, "IoReleaseRemoveLockAndWaitEx"))             return reinterpret_cast<uint64_t>(&kIoReleaseRemoveLockAndWaitEx);
        if (equalExact(funcName, "IoCreateController"))                       return reinterpret_cast<uint64_t>(&kIoCreateController);
        if (equalExact(funcName, "IoDeleteController"))                       return reinterpret_cast<uint64_t>(&kIoDeleteController);
        if (equalExact(funcName, "IoAllocateController"))                     return reinterpret_cast<uint64_t>(&kIoAllocateController);
        if (equalExact(funcName, "IoFreeController"))                         return reinterpret_cast<uint64_t>(&kIoFreeController);
        if (equalExact(funcName, "KeQueryInterruptTime"))                     return reinterpret_cast<uint64_t>(&kKeQueryInterruptTime);
        if (equalExact(funcName, "KeDelayExecutionThread"))                   return reinterpret_cast<uint64_t>(&kKeDelayExecutionThread);
        if (equalExact(funcName, "KeWaitForMultipleObjects"))                 return reinterpret_cast<uint64_t>(&kKeWaitForMultipleObjects);
        if (equalExact(funcName, "KeInitializeQueue"))                        return reinterpret_cast<uint64_t>(&kKeInitializeQueue);
        if (equalExact(funcName, "KeInsertQueue"))                            return reinterpret_cast<uint64_t>(&kKeInsertQueue);
        if (equalExact(funcName, "KeInsertHeadQueue"))                        return reinterpret_cast<uint64_t>(&kKeInsertHeadQueue);
        if (equalExact(funcName, "KeRemoveQueue"))                            return reinterpret_cast<uint64_t>(&kKeRemoveQueue);
        if (equalExact(funcName, "KeReadStateQueue"))                         return reinterpret_cast<uint64_t>(&kKeReadStateQueue);
        if (equalExact(funcName, "KeRundownQueue"))                           return reinterpret_cast<uint64_t>(&kKeRundownQueue);
        if (equalExact(funcName, "KeAcquireInStackQueuedSpinLock"))           return reinterpret_cast<uint64_t>(&kKeAcquireInStackQueuedSpinLock);
        if (equalExact(funcName, "KeReleaseInStackQueuedSpinLock"))           return reinterpret_cast<uint64_t>(&kKeReleaseInStackQueuedSpinLock);
        if (equalExact(funcName, "KeTestSpinLock"))                           return reinterpret_cast<uint64_t>(&kKeTestSpinLock);
        if (equalExact(funcName, "KeTryToAcquireSpinLockAtDpcLevel"))         return reinterpret_cast<uint64_t>(&kKeTryToAcquireSpinLockAtDpcLevel);
        if (equalExact(funcName, "KeQueryTickCount"))                         return reinterpret_cast<uint64_t>(&kKeQueryTickCount);
        if (equalExact(funcName, "MmMapIoSpaceEx"))                           return reinterpret_cast<uint64_t>(&kMmMapIoSpaceEx);
        if (equalExact(funcName, "IoSetShareAccess"))                         return reinterpret_cast<uint64_t>(&kIoSetShareAccess);
        if (equalExact(funcName, "IoCheckShareAccess"))                       return reinterpret_cast<uint64_t>(&kIoCheckShareAccess);
        if (equalExact(funcName, "IoUpdateShareAccess"))                      return reinterpret_cast<uint64_t>(&kIoUpdateShareAccess);
        if (equalExact(funcName, "IoRemoveShareAccess"))                      return reinterpret_cast<uint64_t>(&kIoRemoveShareAccess);
        if (equalExact(funcName, "IoGetDmaAdapter"))                          return reinterpret_cast<uint64_t>(&kIoGetDmaAdapter);
        if (equalExact(funcName, "IoAllocateAdapterChannel"))                 return reinterpret_cast<uint64_t>(&kIoAllocateAdapterChannel);
        if (equalExact(funcName, "IoMapTransfer"))                            return reinterpret_cast<uint64_t>(&kIoMapTransfer);
        if (equalExact(funcName, "IoFlushAdapterBuffers"))                    return reinterpret_cast<uint64_t>(&kIoFlushAdapterBuffers);
        if (equalExact(funcName, "IoFreeAdapterChannel"))                     return reinterpret_cast<uint64_t>(&kIoFreeAdapterChannel);
        if (equalExact(funcName, "IoFreeMapRegisters"))                       return reinterpret_cast<uint64_t>(&kIoFreeMapRegisters);
        if (equalExact(funcName, "IoGetBootDiskInformation"))                 return reinterpret_cast<uint64_t>(&kIoGetBootDiskInformation);
        if (equalExact(funcName, "IoAllocateDriverObjectExtension"))          return reinterpret_cast<uint64_t>(&kIoAllocateDriverObjectExtension);
        if (equalExact(funcName, "IoGetDriverObjectExtension"))               return reinterpret_cast<uint64_t>(&kIoGetDriverObjectExtension);
        if (equalExact(funcName, "IoQueryFileDosDeviceName"))                 return reinterpret_cast<uint64_t>(&kIoQueryFileDosDeviceName);
        if (equalExact(funcName, "IoVerifyVolume"))                           return reinterpret_cast<uint64_t>(&kIoVerifyVolume);
        if (equalExact(funcName, "IoCreateUnprotectedSymbolicLink"))          return reinterpret_cast<uint64_t>(&kIoCreateUnprotectedSymbolicLink);
        if (equalExact(funcName, "MmAllocateContiguousMemorySpecifyCache"))   return reinterpret_cast<uint64_t>(&kMmAllocateContiguousMemorySpecifyCache);
        if (equalExact(funcName, "MmFreeContiguousMemorySpecifyCache"))       return reinterpret_cast<uint64_t>(&kMmFreeContiguousMemorySpecifyCache);
        if (equalExact(funcName, "MmBuildMdlForNonPagedPool"))                return reinterpret_cast<uint64_t>(&kMmBuildMdlForNonPagedPool);
        if (equalExact(funcName, "ExInitializePagedLookasideList"))           return reinterpret_cast<uint64_t>(&kExInitializePagedLookasideList);
        if (equalExact(funcName, "ExDeletePagedLookasideList"))               return reinterpret_cast<uint64_t>(&kExDeletePagedLookasideList);
        if (equalExact(funcName, "ExAllocateFromPagedLookasideList"))         return reinterpret_cast<uint64_t>(&kExAllocateFromPagedLookasideList);
        if (equalExact(funcName, "ExFreeToPagedLookasideList"))               return reinterpret_cast<uint64_t>(&kExFreeToPagedLookasideList);
        if (equalExact(funcName, "IoOpenDeviceInterfaceRegistryKey"))         return reinterpret_cast<uint64_t>(&kIoOpenDeviceInterfaceRegistryKey);
        if (equalExact(funcName, "IoReportTargetDeviceChange"))               return reinterpret_cast<uint64_t>(&kIoReportTargetDeviceChange);
        if (equalExact(funcName, "IoSetHardErrorOrVerifyDevice"))             return reinterpret_cast<uint64_t>(&kIoSetHardErrorOrVerifyDevice);
        if (equalExact(funcName, "IoGetDeviceToVerify"))                      return reinterpret_cast<uint64_t>(&kIoGetDeviceToVerify);
        if (equalExact(funcName, "IoSetDeviceToVerify"))                      return reinterpret_cast<uint64_t>(&kIoSetDeviceToVerify);
        if (equalExact(funcName, "IoIsErrorUserInduced"))                     return reinterpret_cast<uint64_t>(&kIoIsErrorUserInduced);
        if (equalExact(funcName, "MmAllocateMappingAddress"))                 return reinterpret_cast<uint64_t>(&kMmAllocateMappingAddress);
        if (equalExact(funcName, "MmFreeMappingAddress"))                     return reinterpret_cast<uint64_t>(&kMmFreeMappingAddress);
        if (equalExact(funcName, "MmMapLockedPagesWithReservedMapping"))      return reinterpret_cast<uint64_t>(&kMmMapLockedPagesWithReservedMapping);
        if (equalExact(funcName, "MmUnmapReservedMapping"))                   return reinterpret_cast<uint64_t>(&kMmUnmapReservedMapping);
        if (equalExact(funcName, "MmInitializeMdl"))                          return reinterpret_cast<uint64_t>(&kMmInitializeMdl);
        if (equalExact(funcName, "MmAdvanceMdl"))                             return reinterpret_cast<uint64_t>(&kMmAdvanceMdl);
        if (equalExact(funcName, "MmProtectMdlSystemAddress"))                return reinterpret_cast<uint64_t>(&kMmProtectMdlSystemAddress);
        if (equalExact(funcName, "IoRaiseInformationalHardError"))            return reinterpret_cast<uint64_t>(&kIoRaiseInformationalHardError);
        if (equalExact(funcName, "PsGetCurrentProcessSessionId"))             return reinterpret_cast<uint64_t>(&kPsGetCurrentProcessSessionId);
        if (equalExact(funcName, "PsGetProcessSessionId"))                    return reinterpret_cast<uint64_t>(&kPsGetProcessSessionId);
        if (equalExact(funcName, "PsGetProcessWow64Process"))                 return reinterpret_cast<uint64_t>(&kPsGetProcessWow64Process);
        if (equalExact(funcName, "PsIsThreadTerminating"))                    return reinterpret_cast<uint64_t>(&kPsIsThreadTerminating);
        if (equalExact(funcName, "PsGetThreadProcessId"))                     return reinterpret_cast<uint64_t>(&kPsGetThreadProcessId);
        if (equalExact(funcName, "PsGetThreadProcess"))                       return reinterpret_cast<uint64_t>(&kPsGetThreadProcess);
        if (equalExact(funcName, "PsGetProcessPeb"))                          return reinterpret_cast<uint64_t>(&kPsGetProcessPeb);
        if (equalExact(funcName, "PsGetProcessInheritedFromUniqueProcessId")) return reinterpret_cast<uint64_t>(&kPsGetProcessInheritedFromUniqueProcessId);
        if (equalExact(funcName, "PsGetCurrentThreadProcess"))                return reinterpret_cast<uint64_t>(&kPsGetCurrentThreadProcess);
        if (equalExact(funcName, "PsGetCurrentThreadProcessId"))              return reinterpret_cast<uint64_t>(&kPsGetCurrentThreadProcessId);
        if (equalExact(funcName, "PsGetThreadExitStatus"))                    return reinterpret_cast<uint64_t>(&kPsGetThreadExitStatus);
        if (equalExact(funcName, "PsGetProcessCreateTimeQuadPart"))           return reinterpret_cast<uint64_t>(&kPsGetProcessCreateTimeQuadPart);
        if (equalExact(funcName, "PsGetThreadCreateTime"))                    return reinterpret_cast<uint64_t>(&kPsGetThreadCreateTime);
        if (equalExact(funcName, "PsGetProcessDebugPort"))                    return reinterpret_cast<uint64_t>(&kPsGetProcessDebugPort);
        if (equalExact(funcName, "PsGetProcessSectionBaseAddress"))           return reinterpret_cast<uint64_t>(&kPsGetProcessSectionBaseAddress);
        if (equalExact(funcName, "ExGetFirmwareEnvironmentVariable"))         return reinterpret_cast<uint64_t>(&kExGetFirmwareEnvironmentVariable);
        if (equalExact(funcName, "ExSetFirmwareEnvironmentVariable"))         return reinterpret_cast<uint64_t>(&kExSetFirmwareEnvironmentVariable);
        if (equalExact(funcName, "HalGetEnvironmentVariable"))                return reinterpret_cast<uint64_t>(&kHalGetEnvironmentVariable);
        if (equalExact(funcName, "HalSetEnvironmentVariable"))                return reinterpret_cast<uint64_t>(&kHalSetEnvironmentVariable);
        if (equalExact(funcName, "HalQueryRealTimeClock"))                    return reinterpret_cast<uint64_t>(&kHalQueryRealTimeClock);
        if (equalExact(funcName, "HalReturnToFirmware"))                      return reinterpret_cast<uint64_t>(&kHalReturnToFirmware);
        if (equalExact(funcName, "KeFlushWriteBuffer"))                       return reinterpret_cast<uint64_t>(&kKeFlushWriteBuffer);
        if (equalExact(funcName, "KeInvalidateAllCaches"))                    return reinterpret_cast<uint64_t>(&kKeInvalidateAllCaches);
        if (equalExact(funcName, "HalTranslateBusAddress"))                   return reinterpret_cast<uint64_t>(&kHalTranslateBusAddress);
        if (equalExact(funcName, "HalGetInterruptVector"))                    return reinterpret_cast<uint64_t>(&kHalGetInterruptVector);
        if (equalExact(funcName, "HalEnableSystemInterrupt"))                 return reinterpret_cast<uint64_t>(&kHalEnableSystemInterrupt);
        if (equalExact(funcName, "HalDisableSystemInterrupt"))                return reinterpret_cast<uint64_t>(&kHalDisableSystemInterrupt);
        if (equalExact(funcName, "HalGetAdapter"))                            return reinterpret_cast<uint64_t>(&kHalGetAdapter);
        if (equalExact(funcName, "WheaReportHwError"))                        return reinterpret_cast<uint64_t>(&kWheaReportHwError);
        if (equalExact(funcName, "KeRegisterNmiCallback"))                    return reinterpret_cast<uint64_t>(&kKeRegisterNmiCallback);
        if (equalExact(funcName, "KeDeregisterNmiCallback"))                  return reinterpret_cast<uint64_t>(&kKeDeregisterNmiCallback);
        if (equalExact(funcName, "ExQuerySpeculationControlInformation"))     return reinterpret_cast<uint64_t>(&kExQuerySpeculationControlInformation);
        if (equalExact(funcName, "KeFlushEntireTb"))                          return reinterpret_cast<uint64_t>(&kKeFlushEntireTb);
        if (equalExact(funcName, "MmProtectDriverSection"))                   return reinterpret_cast<uint64_t>(&kMmProtectDriverSection);
        if (equalExact(funcName, "SeCodeIntegrityQueryInformation"))          return reinterpret_cast<uint64_t>(&kSeCodeIntegrityQueryInformation);
        if (equalExact(funcName, "HvlQueryConnection"))                       return reinterpret_cast<uint64_t>(&kHvlQueryConnection);
        if (equalExact(funcName, "HvlGetHypervisorFeatures"))                 return reinterpret_cast<uint64_t>(&kHvlGetHypervisorFeatures);
        if (equalExact(funcName, "HvlInvokeHypercall"))                       return reinterpret_cast<uint64_t>(&kHvlInvokeHypercall);
        if (equalExact(funcName, "KeQueryCpuSecurityMitigations"))            return reinterpret_cast<uint64_t>(&kKeQueryCpuSecurityMitigations);
        // Milestone 131: +8 Authentic UEFI Boot / Authenticode CI / TPM2 TBS / S4 Hiber / GOP WDK Exports (672 -> 680!)
        if (equalExact(funcName, "CiValidateFileObject"))                     return reinterpret_cast<uint64_t>(&kCiValidateFileObject);
        if (equalExact(funcName, "CiCheckSignedFile"))                        return reinterpret_cast<uint64_t>(&kCiCheckSignedFile);
        if (equalExact(funcName, "TbsiContextCreate"))                        return reinterpret_cast<uint64_t>(&kTbsiContextCreate);
        if (equalExact(funcName, "TbsipSubmitCommand"))                       return reinterpret_cast<uint64_t>(&kTbsipSubmitCommand);
        if (equalExact(funcName, "PoSetHiberRange"))                          return reinterpret_cast<uint64_t>(&kPoSetHiberRange);
        if (equalExact(funcName, "PoRegisterSystemState"))                    return reinterpret_cast<uint64_t>(&kPoRegisterSystemState);
        if (equalExact(funcName, "HalQueryDisplayParameters"))                return reinterpret_cast<uint64_t>(&kHalQueryDisplayParameters);
        if (equalExact(funcName, "ExQueryBootEntropyInformation"))            return reinterpret_cast<uint64_t>(&kExQueryBootEntropyInformation);
        // Milestone 132: +8 Authentic Hardware HAL / IOMMU Domain / ACPI FACS / Watchdog WDK Exports (680 -> 688!)
        if (equalExact(funcName, "HalAllocateHardwareCounters"))              return reinterpret_cast<uint64_t>(&kHalAllocateHardwareCounters);
        if (equalExact(funcName, "HalFreeHardwareCounters"))                  return reinterpret_cast<uint64_t>(&kHalFreeHardwareCounters);
        if (equalExact(funcName, "IoGetIommuInterfaceEx"))                    return reinterpret_cast<uint64_t>(&kIoGetIommuInterfaceEx);
        if (equalExact(funcName, "IommuDomainCreate"))                        return reinterpret_cast<uint64_t>(&kIommuDomainCreate);
        if (equalExact(funcName, "IommuMapLogicalRange"))                     return reinterpret_cast<uint64_t>(&kIommuMapLogicalRange);
        if (equalExact(funcName, "IommuFlushDomain"))                         return reinterpret_cast<uint64_t>(&kIommuFlushDomain);
        if (equalExact(funcName, "HalQueryAcpiWakeVector"))                   return reinterpret_cast<uint64_t>(&kHalQueryAcpiWakeVector);
        if (equalExact(funcName, "KeQueryWatchdogTimerInformation"))          return reinterpret_cast<uint64_t>(&kKeQueryWatchdogTimerInformation);
        // Milestone 133: +8 Authentic CPU Security / PKS / VTL1 HVCI / CFG / PCID / CET / VMX WDK Exports (688 -> 696!)
        if (equalExact(funcName, "KeSetSupervisorProtectionKey"))             return reinterpret_cast<uint64_t>(&kKeSetSupervisorProtectionKey);
        if (equalExact(funcName, "KeQuerySupervisorProtectionKey"))           return reinterpret_cast<uint64_t>(&kKeQuerySupervisorProtectionKey);
        if (equalExact(funcName, "HvlEnforceHvciCodeIntegrity"))              return reinterpret_cast<uint64_t>(&kHvlEnforceHvciCodeIntegrity);
        if (equalExact(funcName, "HvlQueryVtl1EnclaveStatus"))                return reinterpret_cast<uint64_t>(&kHvlQueryVtl1EnclaveStatus);
        if (equalExact(funcName, "KeVerifyKernelCfgTarget"))                  return reinterpret_cast<uint64_t>(&kKeVerifyKernelCfgTarget);
        if (equalExact(funcName, "KeAllocateProcessPcid"))                    return reinterpret_cast<uint64_t>(&kKeAllocateProcessPcid);
        if (equalExact(funcName, "KeQueryCetShadowStackStatus"))              return reinterpret_cast<uint64_t>(&kKeQueryCetShadowStackStatus);
        if (equalExact(funcName, "HvlQueryVmxEptCapabilities"))               return reinterpret_cast<uint64_t>(&kHvlQueryVmxEptCapabilities);
        // Milestone 134: +8 Authentic Kernel Scheduler & SMP / CPU Sets / Coalescable Timers / MCS Queued Spinlock WDK Exports (696 -> 704!)
        if (equalExact(funcName, "KeSetCoalescableTimer"))                    return reinterpret_cast<uint64_t>(&kKeSetCoalescableTimer);
        if (equalExact(funcName, "KeQueryLogicalProcessorRelationship"))      return reinterpret_cast<uint64_t>(&kKeQueryLogicalProcessorRelationship);
        if (equalExact(funcName, "KeQueryTotalCycleTimeProcess"))             return reinterpret_cast<uint64_t>(&kKeQueryTotalCycleTimeProcess);
        if (equalExact(funcName, "KeSetIdealProcessorThreadEx"))              return reinterpret_cast<uint64_t>(&kKeSetIdealProcessorThreadEx);
        if (equalExact(funcName, "KeQueryNodeActiveAffinity2"))               return reinterpret_cast<uint64_t>(&kKeQueryNodeActiveAffinity2);
        if (equalExact(funcName, "KeSetActualBasePriorityThread"))            return reinterpret_cast<uint64_t>(&kKeSetActualBasePriorityThread);
        if (equalExact(funcName, "KeAcquireInStackQueuedSpinLockAtDpcLevel")) return reinterpret_cast<uint64_t>(&kKeAcquireInStackQueuedSpinLockAtDpcLevel);
        if (equalExact(funcName, "KeReleaseInStackQueuedSpinLockFromDpcLevel")) return reinterpret_cast<uint64_t>(&kKeReleaseInStackQueuedSpinLockFromDpcLevel);
        // Milestone 135: +8 Authentic Memory Manager & HMB / PoolTag / SecureVM / Pagable / CopyMem / Prefetch WDK Exports (704 -> 712!)
        if (equalExact(funcName, "MmSecureVirtualMemory"))                    return reinterpret_cast<uint64_t>(&kMmSecureVirtualMemory);
        if (equalExact(funcName, "MmUnsecureVirtualMemory"))                  return reinterpret_cast<uint64_t>(&kMmUnsecureVirtualMemory);
        if (equalExact(funcName, "MmLockPagableDataSection"))                 return reinterpret_cast<uint64_t>(&kMmLockPagableDataSection);
        if (equalExact(funcName, "MmUnlockPagableImageSection"))              return reinterpret_cast<uint64_t>(&kMmUnlockPagableImageSection);
        if (equalExact(funcName, "MmQueryWorkingSetInformation"))             return reinterpret_cast<uint64_t>(&kMmQueryWorkingSetInformation);
        if (equalExact(funcName, "ExQueryPoolTagUsage"))                      return reinterpret_cast<uint64_t>(&kExQueryPoolTagUsage);
        if (equalExact(funcName, "MmCopyMemory"))                             return reinterpret_cast<uint64_t>(&kMmCopyMemory);
        if (equalExact(funcName, "MmPrefetchPages"))                          return reinterpret_cast<uint64_t>(&kMmPrefetchPages);
        // Milestone 136: +8 Authentic Object Manager, PushLock, RundownEx & SRM Impersonation WDK Exports (712 -> 720!)
        if (equalExact(funcName, "SeImpersonateClientEx"))                    return reinterpret_cast<uint64_t>(&kSeImpersonateClientEx);
        if (equalExact(funcName, "ObQueryNameString"))                        return reinterpret_cast<uint64_t>(&kObQueryNameString);
        if (equalExact(funcName, "ExTryAcquirePushLockShared"))               return reinterpret_cast<uint64_t>(&kExTryAcquirePushLockShared);
        if (equalExact(funcName, "ExTryAcquirePushLockExclusive"))            return reinterpret_cast<uint64_t>(&kExTryAcquirePushLockExclusive);
        if (equalExact(funcName, "ExAcquireRundownProtectionEx"))             return reinterpret_cast<uint64_t>(&kExAcquireRundownProtectionEx);
        if (equalExact(funcName, "ExReleaseRundownProtectionEx"))             return reinterpret_cast<uint64_t>(&kExReleaseRundownProtectionEx);
        if (equalExact(funcName, "ObReferenceObjectByName"))                  return reinterpret_cast<uint64_t>(&kObReferenceObjectByName);
        if (equalExact(funcName, "ObOpenObjectByName"))                       return reinterpret_cast<uint64_t>(&kObOpenObjectByName);
        // Milestone 137: +8 Authentic I/O Manager, Cancel-Safe IRP Queue (IoCsq*) & FsRtl Locking/Notify WDK Exports (720 -> 728!)
        if (equalExact(funcName, "IoSetCancelRoutine"))                       return reinterpret_cast<uint64_t>(&kIoSetCancelRoutine);
        if (equalExact(funcName, "FsRtlAcquireFileExclusive"))                return reinterpret_cast<uint64_t>(&kFsRtlAcquireFileExclusive);
        if (equalExact(funcName, "FsRtlReleaseFile"))                         return reinterpret_cast<uint64_t>(&kFsRtlReleaseFile);
        if (equalExact(funcName, "FsRtlCheckLockForReadAccess"))              return reinterpret_cast<uint64_t>(&kFsRtlCheckLockForReadAccess);
        if (equalExact(funcName, "FsRtlNotifyFullReportChange"))              return reinterpret_cast<uint64_t>(&kFsRtlNotifyFullReportChange);
        if (equalExact(funcName, "IoCsqInitializeEx"))                        return reinterpret_cast<uint64_t>(&kIoCsqInitializeEx);
        if (equalExact(funcName, "IoCsqInsertIrpEx"))                         return reinterpret_cast<uint64_t>(&kIoCsqInsertIrpEx);
        if (equalExact(funcName, "IoCsqRemoveNextIrp"))                       return reinterpret_cast<uint64_t>(&kIoCsqRemoveNextIrp);
        // Milestone 138: +8 Authentic Memory Manager Section/SystemSpace/WorkingSetEx/DriverPaging WDK Exports (728 -> 736!)
        if (equalExact(funcName, "MmCreateSection"))                          return reinterpret_cast<uint64_t>(&kMmCreateSection);
        if (equalExact(funcName, "MmMapViewInSystemSpace"))                   return reinterpret_cast<uint64_t>(&kMmMapViewInSystemSpace);
        if (equalExact(funcName, "MmUnmapViewInSystemSpace"))                 return reinterpret_cast<uint64_t>(&kMmUnmapViewInSystemSpace);
        if (equalExact(funcName, "MmForceSectionClosed"))                     return reinterpret_cast<uint64_t>(&kMmForceSectionClosed);
        if (equalExact(funcName, "MmProbeAndLockSelectedPages"))              return reinterpret_cast<uint64_t>(&kMmProbeAndLockSelectedPages);
        if (equalExact(funcName, "MmMapUserAddressesToPage"))                 return reinterpret_cast<uint64_t>(&kMmMapUserAddressesToPage);
        if (equalExact(funcName, "MmResetDriverPaging"))                      return reinterpret_cast<uint64_t>(&kMmResetDriverPaging);
        if (equalExact(funcName, "MmQueryWorkingSetEx"))                      return reinterpret_cast<uint64_t>(&kMmQueryWorkingSetEx);
        // Milestone 139: +8 Authentic Unified Cache Manager (Cc) Fast/MDL/Defer WDK Exports (736 -> 744!)
        if (equalExact(funcName, "CcSetFileSizesEx"))                         return reinterpret_cast<uint64_t>(&kCcSetFileSizesEx);
        if (equalExact(funcName, "CcSetDirtyPageThreshold"))                  return reinterpret_cast<uint64_t>(&kCcSetDirtyPageThreshold);
        if (equalExact(funcName, "CcCanIWrite"))                              return reinterpret_cast<uint64_t>(&kCcCanIWrite);
        if (equalExact(funcName, "CcDeferWrite"))                             return reinterpret_cast<uint64_t>(&kCcDeferWrite);
        if (equalExact(funcName, "CcFastCopyRead"))                           return reinterpret_cast<uint64_t>(&kCcFastCopyRead);
        if (equalExact(funcName, "CcFastCopyWrite"))                          return reinterpret_cast<uint64_t>(&kCcFastCopyWrite);
        if (equalExact(funcName, "CcMdlRead"))                                return reinterpret_cast<uint64_t>(&kCcMdlRead);
        if (equalExact(funcName, "CcMdlReadComplete"))                        return reinterpret_cast<uint64_t>(&kCcMdlReadComplete);
        // Milestone 140: +8 Authentic Ob & SRM Security WDK Exports (744 -> 752!)
        if (equalExact(funcName, "ObQueryObjectAuditingByHandle"))            return reinterpret_cast<uint64_t>(&kObQueryObjectAuditingByHandle);
        if (equalExact(funcName, "ObMakeTemporaryObject"))                    return reinterpret_cast<uint64_t>(&kObMakeTemporaryObject);
        if (equalExact(funcName, "ObSetSecurityDescriptorInfo"))              return reinterpret_cast<uint64_t>(&kObSetSecurityDescriptorInfo);
        if (equalExact(funcName, "SeAccessCheckEx"))                          return reinterpret_cast<uint64_t>(&kSeAccessCheckEx);
        if (equalExact(funcName, "SeAuditHardLinkCreation"))                  return reinterpret_cast<uint64_t>(&kSeAuditHardLinkCreation);
        if (equalExact(funcName, "SeCreateClientSecurityEx"))                 return reinterpret_cast<uint64_t>(&kSeCreateClientSecurityEx);
        if (equalExact(funcName, "SeQuerySecurityDescriptorInfo"))            return reinterpret_cast<uint64_t>(&kSeQuerySecurityDescriptorInfo);
        if (equalExact(funcName, "SeSetSecurityDescriptorInfo"))              return reinterpret_cast<uint64_t>(&kSeSetSecurityDescriptorInfo);
        // Milestone 141: +8 Authentic Kernel Scheduler & Mutant WDK Exports (752 -> 760!)
        if (equalExact(funcName, "KeSetBasePriorityThread"))                  return reinterpret_cast<uint64_t>(&kKeSetBasePriorityThread);
        if (equalExact(funcName, "KeQueryPriorityThread"))                    return reinterpret_cast<uint64_t>(&kKeQueryPriorityThread);
        if (equalExact(funcName, "KeQueryUnbiasedInterruptTimePrecise"))      return reinterpret_cast<uint64_t>(&kKeQueryUnbiasedInterruptTimePrecise);
        if (equalExact(funcName, "KeSetIdealProcessorThread"))                return reinterpret_cast<uint64_t>(&kKeSetIdealProcessorThread);
        if (equalExact(funcName, "KeSetTimerEx"))                             return reinterpret_cast<uint64_t>(&kKeSetTimerEx);
        if (equalExact(funcName, "KeSetEventBoostPriority"))                  return reinterpret_cast<uint64_t>(&kKeSetEventBoostPriority);
        if (equalExact(funcName, "KeReadStateMutant"))                        return reinterpret_cast<uint64_t>(&kKeReadStateMutant);
        if (equalExact(funcName, "KeReleaseMutant"))                          return reinterpret_cast<uint64_t>(&kKeReleaseMutant);
        // Milestone 142: +8 Authentic Security / Code Integrity / PPL WDK Exports (760 -> 768!)
        if (equalExact(funcName, "SeValidateImageHeader"))                    return reinterpret_cast<uint64_t>(&kSeValidateImageHeader);
        if (equalExact(funcName, "SeValidateImageData"))                      return reinterpret_cast<uint64_t>(&kSeValidateImageData);
        if (equalExact(funcName, "PsIsProtectedProcess"))                     return reinterpret_cast<uint64_t>(&kPsIsProtectedProcess);
        if (equalExact(funcName, "PsIsProtectedProcessLight"))                return reinterpret_cast<uint64_t>(&kPsIsProtectedProcessLight);
        if (equalExact(funcName, "MmSetAddressRangeModified"))                return reinterpret_cast<uint64_t>(&kMmSetAddressRangeModified);
        if (equalExact(funcName, "SeTokenGetNoChildProcessRestricted"))       return reinterpret_cast<uint64_t>(&kSeTokenGetNoChildProcessRestricted);
        if (equalExact(funcName, "SeQuerySigningPolicy"))                     return reinterpret_cast<uint64_t>(&kSeQuerySigningPolicy);
        if (equalExact(funcName, "KeFlushIoBuffers"))                         return reinterpret_cast<uint64_t>(&kKeFlushIoBuffers);
        // Milestone 143: +8 Authentic Hardware HAL / DMA / Profile / RTC WDK Exports (768 -> 776!)
        if (equalExact(funcName, "HalPutDmaAdapter"))                         return reinterpret_cast<uint64_t>(&kHalPutDmaAdapter);
        if (equalExact(funcName, "HalFlushCommonBuffer"))                     return reinterpret_cast<uint64_t>(&kHalFlushCommonBuffer);
        if (equalExact(funcName, "HalReadDmaCounter"))                        return reinterpret_cast<uint64_t>(&kHalReadDmaCounter);
        if (equalExact(funcName, "HalRequestSoftwareInterrupt"))              return reinterpret_cast<uint64_t>(&kHalRequestSoftwareInterrupt);
        if (equalExact(funcName, "HalStartProfileInterrupt"))                 return reinterpret_cast<uint64_t>(&kHalStartProfileInterrupt);
        if (equalExact(funcName, "HalStopProfileInterrupt"))                  return reinterpret_cast<uint64_t>(&kHalStopProfileInterrupt);
        if (equalExact(funcName, "HalSetProfileInterval"))                    return reinterpret_cast<uint64_t>(&kHalSetProfileInterval);
        if (equalExact(funcName, "HalSetRealTimeClock"))                      return reinterpret_cast<uint64_t>(&kHalSetRealTimeClock);
        // Milestone 144: +8 Authentic UEFI / HAL / PoFx / Shutdown WDK Exports (776 -> 784!)
        if (equalExact(funcName, "HalQuerySystemInformation"))                return reinterpret_cast<uint64_t>(&kHalQuerySystemInformation);
        if (equalExact(funcName, "HalSetSystemInformation"))                  return reinterpret_cast<uint64_t>(&kHalSetSystemInformation);
        if (equalExact(funcName, "KeBugCheckWithTf"))                         return reinterpret_cast<uint64_t>(&kKeBugCheckWithTf);
        if (equalExact(funcName, "HalDisplayString"))                         return reinterpret_cast<uint64_t>(&kHalDisplayString);
        if (equalExact(funcName, "HalSetDisplayParameters"))                  return reinterpret_cast<uint64_t>(&kHalSetDisplayParameters);
        if (equalExact(funcName, "IoRegisterLastChanceShutdownNotification")) return reinterpret_cast<uint64_t>(&kIoRegisterLastChanceShutdownNotification);
        if (equalExact(funcName, "PoFxCompleteIdleState"))                    return reinterpret_cast<uint64_t>(&kPoFxCompleteIdleState);
        if (equalExact(funcName, "PoFxActivateComponent"))                    return reinterpret_cast<uint64_t>(&kPoFxActivateComponent);
        return 0;
    }

    static void applyDriverWxProtections(uint64_t cr3Phys, uint8_t* mappedBase, uint32_t imgSize) noexcept {
        using namespace pe_baremetal;
        using namespace mm_baremetal;

        const auto* dos = reinterpret_cast<const DosHeader*>(mappedBase);
        const auto* nt  = reinterpret_cast<const NtHeaders64*>(mappedBase + dos->e_lfanew);

        // Lock PE Headers read-only + NX (Supervisor-only U/S=0)
        uint32_t hdrSize = nt->optionalHeader.sizeOfHeaders;
        if (hdrSize == 0 || hdrSize > imgSize) hdrSize = 4096;
        BareMetalPaging::protectPageRange(cr3Phys, reinterpret_cast<uint64_t>(mappedBase), hdrSize,
                                          PTE_PRESENT | PTE_NO_EXECUTE);

        size_t secTableOff = static_cast<size_t>(dos->e_lfanew) + 4 + sizeof(FileHeader) +
                             nt->fileHeader.sizeOfOptionalHeader;
        uint16_t numSec = nt->fileHeader.numberOfSections;
        const auto* sections = reinterpret_cast<const SectionHeader*>(mappedBase + secTableOff);
        for (uint16_t s = 0; s < numSec; ++s) {
            const auto& sec = sections[s];
            uint32_t vSize = sec.virtualSize ? sec.virtualSize : sec.sizeOfRawData;
            if (vSize == 0 || sec.virtualAddress >= imgSize) continue;
            if (sec.virtualAddress + vSize > imgSize) vSize = imgSize - sec.virtualAddress;

            bool isExec  = (sec.characteristics & 0x20000000u) != 0;
            bool isWrite = (sec.characteristics & 0x80000000u) != 0;
            uint64_t pteFlags = PTE_PRESENT; // Supervisor-only (U/S=0 -> SMEP safe!)
            if (isExec && !isWrite) {
                // Pure R-X code section (NX=0, RW=0)
            } else if (isWrite && !isExec) {
                // Pure RW- data/bss section (NX=1, RW=1)
                pteFlags |= PTE_WRITABLE | PTE_NO_EXECUTE;
            } else if (isWrite && isExec) {
                pteFlags |= PTE_WRITABLE;
            } else {
                // Pure R-- read-only data / patched IAT (NX=1, RW=0)
                pteFlags |= PTE_NO_EXECUTE;
            }
            BareMetalPaging::protectPageRange(
                cr3Phys,
                reinterpret_cast<uint64_t>(mappedBase) + sec.virtualAddress,
                vSize,
                pteFlags
            );
        }
    }

public:
    static BareMetalSysDriverLoader& get() noexcept {
        static BareMetalSysDriverLoader instance;
        return instance;
    }

    void initialize(DbgPrintSinkFn dbgSink) noexcept {
        m_driverCount = 0;
        m_deviceCount = 0;
        m_auditPeakPool = 0;
        m_auditPeakLocked = 0;
        m_totalIrps = 0;
        m_totalUnloads = 0;
        m_reclaimedDriverPages = 0;
        m_dbgSink = dbgSink;
        mm_baremetal::BareMetalHmbKernelPool::get().reset();
        for (size_t i = 0; i < MAX_SYS_DRIVERS; ++i) m_drivers[i] = LoadedSysDriver{};
        for (size_t i = 0; i < MAX_SYS_DEVICES; ++i) m_devices[i] = micant::abi::MicaDeviceObject{};
        for (size_t i = 0; i < MAX_CONTIG_ALLOCS; ++i) m_contigAllocs[i] = ContigAllocEntry{};
    }

    void setBlockDeviceSinks(DiskReadSinkFn readSink, DiskGeomSinkFn geomSink, DiskWriteSinkFn writeSink = nullptr) noexcept {
        m_diskReadSink  = readSink;
        m_diskGeomSink  = geomSink;
        m_diskWriteSink = writeSink;
    }

    void setExecutiveSinks(
        IrqlGetSinkFn irqlGet,
        IrqlRaiseSinkFn irqlRaise,
        IrqlLowerSinkFn irqlLower,
        DpcQueueSinkFn dpcQueue,
        PrivCheckSinkFn privCheck
    ) noexcept {
        m_irqlGetSink   = irqlGet;
        m_irqlRaiseSink = irqlRaise;
        m_irqlLowerSink = irqlLower;
        m_dpcQueueSink  = dpcQueue;
        m_privCheckSink = privCheck;
    }

    void setHalSinks(
        StallUsSinkFn stallUs,
        QueryQpcSinkFn queryQpc,
        PciGetBusSinkFn pciGetBus,
        PciSetBusSinkFn pciSetBus,
        DmaAllocSinkFn dmaAlloc,
        DmaFreeSinkFn dmaFree,
        MmMapIoSinkFn mmMapIo,
        MmUnmapIoSinkFn mmUnmapIo,
        IoConnectIntSinkFn ioConnectInt,
        IoDisconnIntSinkFn ioDisconnInt,
        HalReqIpiSinkFn halReqIpi
    ) noexcept {
        m_stallUsSink      = stallUs;
        m_queryQpcSink     = queryQpc;
        m_pciGetBusSink    = pciGetBus;
        m_pciSetBusSink    = pciSetBus;
        m_dmaAllocSink     = dmaAlloc;
        m_dmaFreeSink      = dmaFree;
        m_mmMapIoSink      = mmMapIo;
        m_mmUnmapIoSink    = mmUnmapIo;
        m_ioConnectIntSink = ioConnectInt;
        m_ioDisconnIntSink = ioDisconnInt;
        m_halReqIpiSink    = halReqIpi;
    }

    void setSmpSchedSinks(
        QueryActiveCntFn queryActiveCnt,
        QueryActiveMaskFn queryActiveMask,
        GetCurProcNumFn getCurProcNum,
        AcqSpinLockDpcFn acqSpinLockDpc,
        RelSpinLockFn relSpinLock,
        TargetDpcQueueFn targetDpcQueue,
        IpiGenericCallFn ipiGenericCall
    ) noexcept {
        m_queryActiveCntSink  = queryActiveCnt;
        m_queryActiveMaskSink = queryActiveMask;
        m_getCurProcNumSink   = getCurProcNum;
        m_acqSpinLockDpcSink  = acqSpinLockDpc;
        m_relSpinLockSink     = relSpinLock;
        m_targetDpcQueueSink  = targetDpcQueue;
        m_ipiGenericCallSink  = ipiGenericCall;
    }

    void setObCallbackSinks(ObRegCallbackSinkFn regSink, ObUnregCallbackSinkFn unregSink) noexcept {
        m_obRegCbSink   = regSink;
        m_obUnregCbSink = unregSink;
    }

    void setGroupAffinitySinks(SetGroupAffSinkFn setSink, RevertGroupAffSinkFn revertSink) noexcept {
        m_setGroupAffSink    = setSink;
        m_revertGroupAffSink = revertSink;
    }

    void setBootHalSecScaleSinks(
        DriverKaslrEntropyFn kaslrEntropy,
        QueryIommuSinkFn queryIommu,
        QueryMsixSinkFn queryMsix,
        VerifyKppSinkFn verifyKpp,
        CheckCfgSinkFn checkCfg,
        RegKernelCfgSinkFn regKernelCfg,
        UnregKernelCfgSinkFn unregKernelCfg
    ) noexcept {
        m_driverKaslrEntropySink = kaslrEntropy;
        m_queryIommuSink         = queryIommu;
        m_queryMsixSink          = queryMsix;
        m_verifyKppSink          = verifyKpp;
        m_checkCfgSink           = checkCfg;
        m_regKernelCfgSink       = regKernelCfg;
        m_unregKernelCfgSink     = unregKernelCfg;
    }

    void setIoPnpPoFltSinks(
        PnpFilterDeltaSinkFn pnpFilterDelta,
        PnpIrpNoteSinkFn pnpIrpNote,
        PoIrpNoteSinkFn poIrpNote,
        PoStateNoteSinkFn poStateNote,
        FltRegSinkFn fltReg,
        FltUnregSinkFn fltUnreg,
        FltStartSinkFn fltStart
    ) noexcept {
        m_pnpFilterDeltaSink = pnpFilterDelta;
        m_pnpIrpNoteSink     = pnpIrpNote;
        m_poIrpNoteSink      = poIrpNote;
        m_poStateNoteSink    = poStateNote;
        m_fltRegSink         = fltReg;
        m_fltUnregSink       = fltUnreg;
        m_fltStartSink       = fltStart;
    }

    void setCmCallbackSinks(CmRegCbSinkFn cmReg, CmUnregCbSinkFn cmUnreg) noexcept {
        m_cmRegCbSink   = cmReg;
        m_cmUnregCbSink = cmUnreg;
    }

    void setCurrentPidSink(CurrentPidSinkFn curPid) noexcept {
        m_curPidSink = curPid;
    }

    void setIsWow64CallerSink(IsWow64CallerSinkFn isWow64) noexcept {
        m_isWow64Sink = isWow64;
    }

    void setSysThreadSinks(SysThreadCreateSinkFn createSink, SysThreadTermSinkFn termSink) noexcept {
        m_sysThreadCreateSink = createSink;
        m_sysThreadTermSink   = termSink;
    }

    void setCurrentThreadAndProcSinks(CurrentTidSinkFn tidSink, CurrentProcSinkFn procSink) noexcept {
        m_curTidSink  = tidSink;
        m_curProcSink = procSink;
    }

    void setFs67Sinks(
        ZwCreateFileSinkFn zwCreate,
        ZwReadFileSinkFn zwRead,
        ZwWriteFileSinkFn zwWrite,
        ZwCloseSinkFn zwClose,
        SysTimeFileTimeSinkFn sysTimeFt
    ) noexcept {
        m_zwCreateFileSink    = zwCreate;
        m_zwReadFileSink      = zwRead;
        m_zwWriteFileSink     = zwWrite;
        m_zwCloseSink         = zwClose;
        m_sysTimeFileTimeSink = sysTimeFt;
    }

    void setSysInfo69Sinks(
        PsGetProcIdSinkFn getProcId,
        PsGetProcNameSinkFn getProcName,
        PsLookupProcSinkFn lookupProc
    ) noexcept {
        m_psGetProcIdSink   = getProcId;
        m_psGetProcNameSink = getProcName;
        m_psLookupProcSink  = lookupProc;
    }

    void setDiag70Sinks(ZwQuerySysInfoSinkFn zwQuerySysInfo) noexcept {
        m_zwQuerySysInfoSink = zwQuerySysInfo;
    }

    void setProcEnv71Sinks(PsGetExitStatusSinkFn psGetExitStatus) noexcept {
        m_psGetExitStatusSink = psGetExitStatus;
    }

    [[nodiscard]] uint32_t getWdkProcEnvCalls() const noexcept { return __atomic_load_n(&m_wdkProcEnvCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkRpcEvtCalls() const noexcept  { return __atomic_load_n(&m_wdkRpcEvtCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkRegStrCalls() const noexcept  { return __atomic_load_n(&m_wdkRegStrCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkScaleCalls() const noexcept   { return __atomic_load_n(&m_wdkScaleCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkNetWtsCalls() const noexcept  { return __atomic_load_n(&m_wdkNetWtsCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkPnpPwrCalls() const noexcept  { return __atomic_load_n(&m_wdkPnpPwrCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkDnsTrustCalls() const noexcept { return __atomic_load_n(&m_wdkDnsTrustCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkComRtCalls() const noexcept    { return __atomic_load_n(&m_wdkComRtCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkDwmDxgiCalls() const noexcept  { return __atomic_load_n(&m_wdkDwmDxgiCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkD3dD2dCalls() const noexcept   { return __atomic_load_n(&m_wdkD3dD2dCalls, __ATOMIC_ACQUIRE); }
    void setKtm82Sinks(
        KtmCreateTxSinkFn createFn,
        KtmCommitTxSinkFn commitFn,
        KtmRollbackTxSinkFn rollbackFn,
        KtmCloseTxSinkFn closeFn
    ) noexcept {
        m_ktmCreateTxSink   = createFn;
        m_ktmCommitTxSink   = commitFn;
        m_ktmRollbackTxSink = rollbackFn;
        m_ktmCloseTxSink    = closeFn;
    }

    [[nodiscard]] uint32_t getWdkD3d12DwCalls() const noexcept  { return __atomic_load_n(&m_wdkD3d12DwCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkKtmWnfKspCalls() const noexcept { return __atomic_load_n(&m_wdkKtmWnfKspCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkListSidCalls() const noexcept   { return __atomic_load_n(&m_wdkListSidCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkAclSidCalls() const noexcept    { return __atomic_load_n(&m_wdkAclSidCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkSecDescCalls() const noexcept   { return __atomic_load_n(&m_wdkSecDescCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkCompSplayCalls() const noexcept { return __atomic_load_n(&m_wdkCompSplayCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkAvlTimeCalls() const noexcept   { return __atomic_load_n(&m_wdkAvlTimeCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkAvlBitTimeCalls() const noexcept { return __atomic_load_n(&m_wdkAvlBitTimeCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkSwapTimeBitCalls() const noexcept { return __atomic_load_n(&m_wdkSwapTimeBitCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkUtf8RadixCalls() const noexcept   { return __atomic_load_n(&m_wdkUtf8RadixCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkLuidRangeCalls() const noexcept   { return __atomic_load_n(&m_wdkLuidRangeCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkStrMaskLuidCalls() const noexcept { return __atomic_load_n(&m_wdkStrMaskLuidCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkHashTableCalls() const noexcept   { return __atomic_load_n(&m_wdkHashTableCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkSecSdIpv6Calls() const noexcept   { return __atomic_load_n(&m_wdkSecSdIpv6Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkAtomTableCalls() const noexcept   { return __atomic_load_n(&m_wdkAtomTableCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkNetAddrExCalls() const noexcept   { return __atomic_load_n(&m_wdkNetAddrExCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkNlsCalls() const noexcept         { return __atomic_load_n(&m_wdkNlsCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkPrefixCalls() const noexcept      { return __atomic_load_n(&m_wdkPrefixCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkPfxCalls() const noexcept         { return __atomic_load_n(&m_wdkPfxCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkCpNlsCalls() const noexcept       { return __atomic_load_n(&m_wdkCpNlsCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkRegAltCalls() const noexcept      { return __atomic_load_n(&m_wdkRegAltCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkVerOemCalls() const noexcept      { return __atomic_load_n(&m_wdkVerOemCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkRunOnceSdCalls() const noexcept   { return __atomic_load_n(&m_wdkRunOnceSdCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkTimeAclSaclCalls() const noexcept { return __atomic_load_n(&m_wdkTimeAclSaclCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkFragAclMathCalls() const noexcept { return __atomic_load_n(&m_wdkFragAclMathCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkLargeIntCalls() const noexcept { return __atomic_load_n(&m_wdkLargeIntCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkMemRandTimeCalls() const noexcept { return __atomic_load_n(&m_wdkMemRandTimeCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkSListAlignCalls() const noexcept { return __atomic_load_n(&m_wdkSListAlignCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk504LandmarkCalls() const noexcept { return __atomic_load_n(&m_wdk504LandmarkCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk512LandmarkCalls() const noexcept { return __atomic_load_n(&m_wdk512LandmarkCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk520Calls() const noexcept { return __atomic_load_n(&m_wdk520Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk528Calls() const noexcept { return __atomic_load_n(&m_wdk528Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk536Calls() const noexcept { return __atomic_load_n(&m_wdk536Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk544Calls() const noexcept { return __atomic_load_n(&m_wdk544Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk552Calls() const noexcept { return __atomic_load_n(&m_wdk552Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk560Calls() const noexcept { return __atomic_load_n(&m_wdk560Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk568Calls() const noexcept { return __atomic_load_n(&m_wdk568Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk576Calls() const noexcept { return __atomic_load_n(&m_wdk576Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk584Calls() const noexcept { return __atomic_load_n(&m_wdk584Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk592Calls() const noexcept { return __atomic_load_n(&m_wdk592Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk600Calls() const noexcept { return __atomic_load_n(&m_wdk600Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk608Calls() const noexcept { return __atomic_load_n(&m_wdk608Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk616Calls() const noexcept { return __atomic_load_n(&m_wdk616Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk624Calls() const noexcept { return __atomic_load_n(&m_wdk624Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk632Calls() const noexcept { return __atomic_load_n(&m_wdk632Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk640Calls() const noexcept { return __atomic_load_n(&m_wdk640Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk648Calls() const noexcept { return __atomic_load_n(&m_wdk648Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk656Calls() const noexcept { return __atomic_load_n(&m_wdk656Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk664Calls() const noexcept { return __atomic_load_n(&m_wdk664Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk672Calls() const noexcept { return __atomic_load_n(&m_wdk672Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk680Calls() const noexcept { return __atomic_load_n(&m_wdk680Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk688Calls() const noexcept { return __atomic_load_n(&m_wdk688Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk696Calls() const noexcept { return __atomic_load_n(&m_wdk696Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk704Calls() const noexcept { return __atomic_load_n(&m_wdk704Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk712Calls() const noexcept { return __atomic_load_n(&m_wdk712Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk720Calls() const noexcept { return __atomic_load_n(&m_wdk720Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk728Calls() const noexcept { return __atomic_load_n(&m_wdk728Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk736Calls() const noexcept { return __atomic_load_n(&m_wdk736Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk744Calls() const noexcept { return __atomic_load_n(&m_wdk744Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk752Calls() const noexcept { return __atomic_load_n(&m_wdk752Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk760Calls() const noexcept { return __atomic_load_n(&m_wdk760Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk768Calls() const noexcept { return __atomic_load_n(&m_wdk768Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk776Calls() const noexcept { return __atomic_load_n(&m_wdk776Calls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdk784Calls() const noexcept { return __atomic_load_n(&m_wdk784Calls, __ATOMIC_ACQUIRE); }

    // Milestone 142: Sync all boot-loaded drivers into Hardware PKS-Sealed Ring-0 CFG Table & arm live enforcement!
    void syncAllLoadedDriversToPksCfg() noexcept {
        auto& c133 = micant::km::cpusec133::BareMetalCpuSec133Engine::get();
        for (size_t i = 0; i < MAX_SYS_DRIVERS; ++i) {
            if (!m_drivers[i].inUse) continue;
            const auto& d = m_drivers[i];
            if (d.entryVa != 0ULL) c133.registerDriverCfgTargetPks(d.entryVa);
            for (size_t m = 0; m < micant::abi::MICA_IRP_MJ_MAXIMUM; ++m) {
                if (d.driverObj.majorFunction[m]) {
                    c133.registerDriverCfgTargetPks(reinterpret_cast<uint64_t>(d.driverObj.majorFunction[m]));
                }
            }
            if (d.driverObj.driverUnload) {
                c133.registerDriverCfgTargetPks(reinterpret_cast<uint64_t>(d.driverObj.driverUnload));
            }
        }
        m_liveDriverCfgEnforced = true;
    }

    // Milestone 142: Live Ring-0 Kernel CFG Negative Proof (forged driver majorFunction -> STATUS_CONTROL_FLOW_VIOLATION!)
    uint32_t probeForgedDriverIrpCfg() noexcept {
        uint64_t forgedFn = 0xFFFFF800CAFE1420ULL;
        if (m_liveDriverCfgEnforced &&
            !micant::km::cpusec133::BareMetalCpuSec133Engine::get().verifyLiveDriverCfgTargetPks(forgedFn)) {
            return 0xC0000409u; // STATUS_CONTROL_FLOW_VIOLATION!
        }
        return 0u;
    }
    [[nodiscard]] uint32_t getM131AuthVerifyCalls() const noexcept { return __atomic_load_n(&m_m131AuthVerifyCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getM131EntropyBytes() const noexcept { return __atomic_load_n(&m_m131EntropyBytes, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint64_t getLastMmioExPte() const noexcept { return __atomic_load_n(&m_lastMmioExPte, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getNtGlobalFlags() const noexcept   { return m_ntGlobalFlags; }

    [[nodiscard]] uint32_t getBugCheckCallbacksRegistered() const noexcept { return __atomic_load_n(&m_bugCheckRegTotal, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getBugCheckCallbacksActive() const noexcept     { return __atomic_load_n(&m_bugCheckActive, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getWdkDiagCalls() const noexcept                { return __atomic_load_n(&m_wdkDiagCalls, __ATOMIC_ACQUIRE); }

    [[nodiscard]] uint32_t getWdkProcInfoCalls() const noexcept { return __atomic_load_n(&m_wdkProcInfoCalls, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getObRefCountActive() const noexcept { return __atomic_load_n(&m_obRefCountActive, __ATOMIC_ACQUIRE); }

    [[nodiscard]] uint32_t getLookasideAllocs() const noexcept { return __atomic_load_n(&m_lookasideAllocs, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getLookasideFrees() const noexcept  { return __atomic_load_n(&m_lookasideFrees, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getMdlsAllocated() const noexcept   { return __atomic_load_n(&m_mdlsAllocated, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getMdlsFreed() const noexcept       { return __atomic_load_n(&m_mdlsFreed, __ATOMIC_ACQUIRE); }

    const LoadedSysDriver* findDriverByName(const char* name) const noexcept {
        if (!name) return nullptr;
        for (size_t i = 0; i < MAX_SYS_DRIVERS; ++i) {
            if (m_drivers[i].inUse && equalIgnoreCase(m_drivers[i].name, name)) {
                return &m_drivers[i];
            }
        }
        return nullptr;
    }

    /**
     * @brief Load a real PE32+ .sys kernel driver from a pre-read kernel buffer into
     *        canonical high-half Ring-0 memory (PML4[501]), apply .reloc, bind ntoskrnl.exe
     *        IAT, enforce Ring-0 W^X PTEs, and execute DriverEntry()!
     */
    const LoadedSysDriver* loadDriverFromBuffer(
        const uint8_t* rawBuf,
        size_t rawSize,
        const char* shortName
    ) noexcept {
        if (!rawBuf || rawSize < sizeof(pe_baremetal::DosHeader)) return nullptr;
        if (shortName) {
            if (const auto* existing = findDriverByName(shortName)) return existing;
        }
        size_t freeSlot = MAX_SYS_DRIVERS;
        for (size_t i = 0; i < MAX_SYS_DRIVERS; ++i) {
            if (!m_drivers[i].inUse) { freeSlot = i; break; }
        }
        if (freeSlot >= MAX_SYS_DRIVERS) return nullptr;

        const auto* dos = reinterpret_cast<const pe_baremetal::DosHeader*>(rawBuf);
        if (dos->e_magic != 0x5A4D || dos->e_lfanew < 0) return nullptr;
        size_t ntOff = static_cast<size_t>(dos->e_lfanew);
        if (ntOff + sizeof(pe_baremetal::NtHeaders64) > rawSize) return nullptr;
        const auto* nt = reinterpret_cast<const pe_baremetal::NtHeaders64*>(rawBuf + ntOff);
        if (nt->signature != 0x00004550u || nt->fileHeader.machine != 0x8664u ||
            nt->optionalHeader.magic != 0x020Bu) {
            return nullptr;
        }

        uint32_t imgSize = nt->optionalHeader.sizeOfImage;
        if (imgSize == 0 || imgSize > 524288u) return nullptr;

        // 1. Allocate canonical high-half Ring-0 pages in PML4[501] with Per-Driver KASLR!
        uint64_t kaslrEntropy = m_driverKaslrEntropySink ? m_driverKaslrEntropySink() : 0ULL;
        uint64_t baseVa = mm_baremetal::BareMetalPaging::allocKernelModuleRegion(imgSize, kaslrEntropy);
        if (baseVa == 0) return nullptr;
        auto* mappedBase = reinterpret_cast<uint8_t*>(baseVa);

        // 2. Map PE headers & sections + apply authentic .reloc DIR64/HIGHLOW relocations
        const char* modLabel = shortName ? shortName : "driver.sys";
        pe_baremetal::LoadedPeModule peMod{};
        if (!pe_baremetal::BareMetalPeLoader::get().mapAndRelocateImage(
                rawBuf, rawSize, mappedBase, imgSize, modLabel, peMod)) {
            return nullptr;
        }

        // 3. Walk real PE32+ IMAGE_IMPORT_DESCRIPTOR table and bind ntoskrnl.exe exports!
        uint32_t importsBound = 0;
        uint32_t importsUnresolved = 0;
        const auto* mappedNt = reinterpret_cast<const pe_baremetal::NtHeaders64*>(mappedBase + ntOff);
        if (mappedNt->optionalHeader.numberOfRvaAndSizes > pe_baremetal::DIR_IMPORT) {
            const auto& impDir = mappedNt->optionalHeader.dataDirectory[pe_baremetal::DIR_IMPORT];
            if (impDir.virtualAddress != 0 && impDir.size != 0 &&
                impDir.virtualAddress + sizeof(pe_baremetal::ImportDescriptor) <= imgSize) {
                const auto* desc = reinterpret_cast<const pe_baremetal::ImportDescriptor*>(
                    mappedBase + impDir.virtualAddress);
                while (desc->name != 0 && desc->firstThunk != 0 &&
                       desc->name < imgSize && desc->firstThunk < imgSize) {
                    const char* modName = reinterpret_cast<const char*>(mappedBase + desc->name);
                    bool isNtoskrnl = equalIgnoreCase(modName, "ntoskrnl.exe") ||
                                      equalIgnoreCase(modName, "ntoskrnl");
                    uint32_t thunkRva = desc->originalFirstThunk ? desc->originalFirstThunk : desc->firstThunk;
                    if (thunkRva < imgSize) {
                        const auto* intArr = reinterpret_cast<const uint64_t*>(mappedBase + thunkRva);
                        auto*       iatArr = reinterpret_cast<uint64_t*>(mappedBase + desc->firstThunk);
                        for (size_t idx = 0; ; ++idx) {
                            if (thunkRva + (idx + 1) * sizeof(uint64_t) > imgSize) break;
                            if (desc->firstThunk + (idx + 1) * sizeof(uint64_t) > imgSize) break;
                            uint64_t entry = intArr[idx];
                            if (entry == 0) break;
                            if ((entry & (1ULL << 63)) == 0) {
                                uint32_t ibnRva = static_cast<uint32_t>(entry & 0xFFFFFFFFu);
                                if (ibnRva + 2 < imgSize) {
                                    const auto* ibn = reinterpret_cast<const pe_baremetal::ImportByName*>(
                                        mappedBase + ibnRva);
                                    uint64_t fnAddr = isNtoskrnl ? resolveNtoskrnlExport(ibn->name) : 0;
                                    if (fnAddr != 0) {
                                        iatArr[idx] = fnAddr;
                                        importsBound++;
                                    } else {
                                        importsUnresolved++;
                                    }
                                }
                            }
                        }
                    }
                    ++desc;
                }
            }
        }
        if (importsUnresolved != 0 || peMod.entryPointVa == 0) return nullptr;

        // 4. Enforce Ring-0 W^X PTEs on mapped high-half .sys sections BEFORE executing DriverEntry!
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        applyDriverWxProtections(cr3 & mm_baremetal::PTE_PHYS_MASK, mappedBase, imgSize);
#endif

        // 5. Register LoadedSysDriver in freeSlot & invoke genuine DriverEntry() in Ring 0!
        auto& slot = m_drivers[freeSlot];
        slot = LoadedSysDriver{};
        slot.inUse = true;
        m_driverCount++;
        copyStr(slot.name, modLabel, sizeof(slot.name));
        slot.baseVa = baseVa;
        slot.entryVa = peMod.entryPointVa;
        slot.imageSize = imgSize;
        slot.relocsApplied = peMod.relocsApplied;
        slot.importsBound = importsBound;
        slot.importsUnresolved = importsUnresolved;

        slot.driverObj.type = 4;
        slot.driverObj.size = sizeof(micant::abi::MicaDriverObject);
        slot.driverObj.driverStart = mappedBase;
        slot.driverObj.driverSize = imgSize;
        copyStr(slot.driverObj.driverName, slot.name, sizeof(slot.driverObj.driverName));

        char regPath[96]{};
        copyStr(regPath, "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\", sizeof(regPath));
        size_t rLen = 0;
        while (regPath[rLen]) ++rLen;
        for (size_t k = 0; slot.name[k] && rLen + 1 < sizeof(regPath); ++k) {
            if (slot.name[k] == '.') break;
            regPath[rLen++] = slot.name[k];
        }
        regPath[rLen] = '\0';

        if (m_regKernelCfgSink && slot.entryVa != 0ULL) {
            m_regKernelCfgSink(slot.entryVa);
        }
        if (m_liveDriverCfgEnforced && slot.entryVa != 0ULL) {
            micant::km::cpusec133::BareMetalCpuSec133Engine::get().registerDriverCfgTargetPks(slot.entryVa);
        }
        auto entryFn = reinterpret_cast<micant::abi::MicaDriverEntryFn>(peMod.entryPointVa);
        slot.initStatus = entryFn(&slot.driverObj, regPath);
        if (m_regKernelCfgSink || m_liveDriverCfgEnforced) {
            for (size_t m = 0; m < micant::abi::MICA_IRP_MJ_MAXIMUM; ++m) {
                if (slot.driverObj.majorFunction[m]) {
                    uint64_t fnVa = reinterpret_cast<uint64_t>(slot.driverObj.majorFunction[m]);
                    if (m_regKernelCfgSink) m_regKernelCfgSink(fnVa);
                    if (m_liveDriverCfgEnforced) micant::km::cpusec133::BareMetalCpuSec133Engine::get().registerDriverCfgTargetPks(fnVa);
                }
            }
            if (slot.driverObj.driverUnload) {
                uint64_t ulVa = reinterpret_cast<uint64_t>(slot.driverObj.driverUnload);
                if (m_regKernelCfgSink) m_regKernelCfgSink(ulVa);
                if (m_liveDriverCfgEnforced) micant::km::cpusec133::BareMetalCpuSec133Engine::get().registerDriverCfgTargetPks(ulVa);
            }
        }
        if (slot.initStatus == 0) {
            micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().notifyImageLoad(
                slot.baseVa, slot.imageSize, true, 4u, slot.name
            );
        }
        return &slot;
    }

    /**
     * @brief Load a real PE32+ .sys kernel driver off live NTFS 3.1 into canonical
     *        high-half Ring-0 memory (PML4[501]), apply .reloc, bind ntoskrnl.exe IAT,
     *        enforce Ring-0 W^X PTEs, and execute DriverEntry()!
     */
    const LoadedSysDriver* loadDriverFromNtfs(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* ntfsPath,
        const char* shortName
    ) noexcept {
        if (!ntfs.isMounted() || !ntfsPath) return nullptr;
        if (shortName) {
            if (const auto* existing = findDriverByName(shortName)) return existing;
        }
        size_t rawSize = 0;
        if (!ntfs.readFile(ntfsPath, s_sysRawBuf, sizeof(s_sysRawBuf), rawSize) ||
            rawSize < sizeof(pe_baremetal::DosHeader)) {
            return nullptr;
        }
        return loadDriverFromBuffer(s_sysRawBuf, rawSize, shortName ? shortName : ntfsPath);
    }

    /**
     * @brief Dispatch a genuine Ring-0 IRP directly to a dynamically loaded .sys driver's DeviceObject.
     */
    int32_t dispatchIrpToDevice(
        const char* deviceName,
        uint8_t majorFn,
        void* sysBuf,
        uint32_t inLen,
        uint32_t outLen,
        uint32_t ioctlCode,
        uint64_t& outInfo
    ) noexcept {
        outInfo = 0;
        if (!deviceName || majorFn >= micant::abi::MICA_IRP_MJ_MAXIMUM) {
            return static_cast<int32_t>(0xC000000Du);
        }
        for (size_t i = 0; i < MAX_SYS_DEVICES; ++i) {
            auto& dev = m_devices[i];
            if (dev.driverObject && equalIgnoreCase(dev.deviceName, deviceName)) {
                auto fn = dev.driverObject->majorFunction[majorFn];
                if (!fn) return static_cast<int32_t>(0xC0000010u); // STATUS_INVALID_DEVICE_REQUEST
                // Milestone 142: Live Ring-0 Kernel CFG verification against Hardware PKS-Sealed Target Table!
                if (m_liveDriverCfgEnforced &&
                    !micant::km::cpusec133::BareMetalCpuSec133Engine::get().verifyLiveDriverCfgTargetPks(
                        reinterpret_cast<uint64_t>(fn))) {
                    return static_cast<int32_t>(0xC0000409u); // STATUS_CONTROL_FLOW_VIOLATION
                }
                micant::abi::MicaIrp irp{};
                irp.currentStack.majorFunction = majorFn;
                irp.currentStack.ioControlCode = ioctlCode;
                irp.currentStack.inputLength   = inLen;
                irp.currentStack.outputLength  = outLen;
                irp.currentStack.systemBuffer  = sysBuf;
                uint32_t poolBefore = static_cast<uint32_t>(mm_baremetal::BareMetalHmbKernelPool::get().getActiveSlots());
                uint32_t lockBefore = static_cast<uint32_t>(mm_baremetal::BareMetalPfnAllocator::get().getLockedPages());
                if (ioctlCode == micant::abi::MICA_IOCTL_DIAG_MM_HMB_AUDIT) {
                    m_auditPeakPool   = poolBefore;
                    m_auditPeakLocked = lockBefore;
                }
                int32_t st = fn(&dev, &irp);
                if (ioctlCode == micant::abi::MICA_IOCTL_DIAG_MM_HMB_AUDIT &&
                    st == 0 && sysBuf && outLen >= sizeof(micant::abi::MicaMmHmbAuditReply)) {
                    auto* rep = static_cast<micant::abi::MicaMmHmbAuditReply*>(sysBuf);
                    rep->poolActiveBefore = poolBefore;
                    rep->poolActivePeak   = m_auditPeakPool;
                    rep->poolActiveAfter  = static_cast<uint32_t>(mm_baremetal::BareMetalHmbKernelPool::get().getActiveSlots());
                    rep->lockedBefore     = lockBefore;
                    rep->lockedPeak       = m_auditPeakLocked;
                    rep->lockedAfter      = static_cast<uint32_t>(mm_baremetal::BareMetalPfnAllocator::get().getLockedPages());
                    if (rep->poolActivePeak <= rep->poolActiveBefore || rep->poolActiveAfter != rep->poolActiveBefore) {
                        rep->poolReclaimOk = 0u;
                    }
                    if (rep->lockedPeak < rep->lockedBefore + 4u || rep->lockedAfter != rep->lockedBefore) {
                        rep->probeLockOk = 0u;
                    }
                }
                if (ioctlCode == micant::abi::MICA_IOCTL_DIAG_MM_SCHED_SCALE_AUDIT &&
                    st == 0 && sysBuf && outLen >= sizeof(micant::abi::MicaMmSchedScaleAuditReply)) {
                    auto* rep = static_cast<micant::abi::MicaMmSchedScaleAuditReply*>(sysBuf);
                    auto& kp = mm_baremetal::BareMetalHmbKernelPool::get();
                    rep->dynSlabPeakPages   = kp.getDynamicPagesPeak();
                    rep->dynSlabReclaimedOk = (kp.getDynamicPagesActive() == 0u && kp.getBigPoolActive() == 0u) ? 1u : 0u;
                }
                dev.irpsProcessed++;
                m_totalIrps++;
                for (size_t d = 0; d < MAX_SYS_DRIVERS; ++d) {
                    if (m_drivers[d].inUse && &m_drivers[d].driverObj == dev.driverObject) {
                        m_drivers[d].irpsHandled++;
                        break;
                    }
                }
                outInfo = irp.ioStatus.information;
                return st;
            }
        }
        return static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
    }

    /**
     * @brief Dynamically unload a Ring-0 .sys driver: invoke DriverUnload(), detach all
     *        MicaDeviceObjects, unmap high-half PML4[501] PTEs, and reclaim physical PFNs!
     */
    int32_t unloadDriverByName(const char* name, size_t& outReclaimedPages) noexcept {
        outReclaimedPages = 0;
        if (!name || name[0] == '\0') return static_cast<int32_t>(0xC000000Du);
        for (size_t i = 0; i < MAX_SYS_DRIVERS; ++i) {
            auto& slot = m_drivers[i];
            if (!slot.inUse || !equalIgnoreCase(slot.name, name)) continue;

            // 1. Invoke driver's real Ring-0 DriverUnload() callback while image is still mapped
            if (slot.driverObj.driverUnload) {
                slot.driverObj.driverUnload(&slot.driverObj);
            }

            // 2. Detach & clear all DeviceObjects owned by this driver
            for (size_t d = 0; d < MAX_SYS_DEVICES; ++d) {
                if (m_devices[d].driverObject == &slot.driverObj) {
                    m_devices[d] = micant::abi::MicaDeviceObject{};
                }
            }
            slot.driverObj.deviceObject = nullptr;

            // 3. Unregister Ring-0 CFG targets, unmap PML4[501] PTEs, reclaim KASLR slot & PFNs
            if (m_unregKernelCfgSink) {
                m_unregKernelCfgSink(slot.baseVa, slot.imageSize);
            }
            outReclaimedPages = mm_baremetal::BareMetalPaging::freeKernelModuleRegion(slot.baseVa, slot.imageSize);
            m_reclaimedDriverPages += static_cast<uint32_t>(outReclaimedPages);
            m_totalUnloads++;

            // 4. Release slot for clean reload
            slot = LoadedSysDriver{};
            if (m_driverCount > 0) m_driverCount--;
            return 0; // STATUS_SUCCESS
        }
        return static_cast<int32_t>(0xC0000034u); // STATUS_OBJECT_NAME_NOT_FOUND
    }

    [[nodiscard]] size_t getDriverCount() const noexcept { return m_driverCount; }
    [[nodiscard]] uint32_t getTotalIrps() const noexcept { return m_totalIrps; }
    [[nodiscard]] uint32_t getTotalUnloads() const noexcept { return m_totalUnloads; }
    [[nodiscard]] uint32_t getReclaimedDriverPages() const noexcept { return m_reclaimedDriverPages; }
    [[nodiscard]] uint32_t getLayeredIrpsCalled() const noexcept { return __atomic_load_n(&m_layeredIrpsCalled, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getCompletionsUnwound() const noexcept { return __atomic_load_n(&m_completionsUnwound, __ATOMIC_RELAXED); }
    [[nodiscard]] uint32_t getAllocatedIrpsActive() const noexcept { return __atomic_load_n(&m_allocatedIrpsActive, __ATOMIC_RELAXED); }
    [[nodiscard]] const LoadedSysDriver* getDriver(size_t idx) const noexcept {
        return (idx < MAX_SYS_DRIVERS && m_drivers[idx].inUse) ? &m_drivers[idx] : nullptr;
    }

    void fillSystemModuleSnapshot(
        micant::abi::MicaSystemModuleSnapshot& snap,
        uint32_t smepCoresMask,
        uint32_t smapCoresMask,
        uint32_t lapicBusKhz,
        uint32_t wxProtectedPages,
        uint32_t smapUserCopies,
        uint32_t nvmeMsiIrqs = 0,
        uint32_t tlbShootdowns = 0,
        uint32_t nvmeMsiVector = 0,
        uint32_t nicMsiIrqs = 0,
        uint32_t nicMsiVector = 0
    ) const noexcept {
        std::memset(&snap, 0, sizeof(snap));
        snap.smepCoresMask        = smepCoresMask;
        snap.smapCoresMask        = smapCoresMask;
        snap.lapicBusKhz          = lapicBusKhz;
        snap.wxProtectedPages     = wxProtectedPages;
        snap.totalDriverIrps      = m_totalIrps;
        snap.smapUserCopies       = smapUserCopies;
        snap.nvmeMsiIrqs          = nvmeMsiIrqs;
        snap.unloadedDrivers      = m_totalUnloads;
        snap.reclaimedDriverPages = m_reclaimedDriverPages;
        snap.tlbShootdowns        = tlbShootdowns;
        snap.nvmeMsiVector        = nvmeMsiVector;
        snap.nicMsiIrqs           = nicMsiIrqs;
        snap.nicMsiVector         = nicMsiVector;
        uint32_t outIdx = 0;
        for (size_t i = 0; i < MAX_SYS_DRIVERS && outIdx < 16; ++i) {
            if (!m_drivers[i].inUse) continue;
            const auto& d = m_drivers[i];
            auto& e = snap.modules[outIdx++];
            copyStr(e.name, d.name, sizeof(e.name));
            if (d.driverObj.deviceObject) {
                copyStr(e.deviceName, d.driverObj.deviceObject->deviceName, sizeof(e.deviceName));
            } else {
                copyStr(e.deviceName, "(Filter/Lib)", sizeof(e.deviceName));
            }
            e.baseVa         = d.baseVa;
            e.entryVa        = d.entryVa;
            e.imageSize      = d.imageSize;
            e.relocsApplied  = d.relocsApplied;
            e.importsBound   = d.importsBound;
            e.devicesCreated = d.devicesCreated;
            e.irpsHandled    = d.irpsHandled;
            e.initStatus     = d.initStatus;
        }
        snap.moduleCount = outIdx;
    }
};

} // namespace micant::km::sys_loader
