// ============================================================================
// MicaNT: Canonical 100% Clean-Room Windows NT x64 CPU Security ABI
// (include/micant/shared/abi/cpu_sec.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across ntoskrnl.exe, ntdll.dll,
//   kernel32.dll, and Win32 diagnostic tools:
//     - NtQueryCpuSecurityTelemetry (SSN 0xB6) / QueryCpuSecurityMica
//     - True Hardware KVA Shadow / KPTI (Dual-PML4 kernelCr3 <-> userCr3)
//     - Hardware Read-Only GDT + Read-Only IDT + Kernel W^X + Boot Stack Guard
//     - Extended CPUID / Speculative Execution Mitigations (IA32_ARCH_CAPABILITIES,
//       IBRS/eIBRS, STIBP, SSBD, IBPB, MD_CLEAR/VERW, L1D_FLUSH, 32-deep RSB Stuffing)
//     - Hardware PKU (CR4.PKE), OSXSAVE (XCR0), FSGSBASE, PCID/INVPCID, CET Probing
//     - Per-Core Live Hardware Security Register Audit (4/4 Physical Cores)
//     - Authentic Windows NT Process Mitigation Policy (ACG Dynamic Code Guard, DEP)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_CPU_SEC_MAX_CORES = 16u;

// NtSetInformationProcess / NtQueryInformationProcess ProcessMitigationPolicy class (Windows NT 0x34)
inline constexpr uint32_t MICA_PROCESS_INFO_MITIGATION_POLICY = 0x34u;

// Authentic Windows NT STATUS_DYNAMIC_CODE_BLOCKED (ACG) & STATUS_STACK_BUFFER_OVERRUN (CFG fast-fail)
inline constexpr uint32_t MICA_STATUS_DYNAMIC_CODE_BLOCKED   = 0xC0000604u;
inline constexpr uint32_t MICA_ERROR_DYNAMIC_CODE_BLOCKED    = 1655u;
inline constexpr uint32_t MICA_STATUS_CONTROL_FLOW_VIOLATION = 0xC0000409u;
inline constexpr uint32_t MICA_ERROR_CONTROL_FLOW_VIOLATION  = 1282u;

// Process Mitigation Policy IDs (Windows NT PROCESS_MITIGATION_POLICY)
inline constexpr uint32_t MICA_MITIGATION_POLICY_DEP          = 0u;
inline constexpr uint32_t MICA_MITIGATION_POLICY_ASLR         = 1u;
inline constexpr uint32_t MICA_MITIGATION_POLICY_DYNAMIC_CODE = 2u; // Arbitrary Code Guard (ACG)
inline constexpr uint32_t MICA_MITIGATION_POLICY_STRICT_HNDL  = 3u;
inline constexpr uint32_t MICA_MITIGATION_POLICY_CFG          = 7u; // Control Flow Guard (CFG)
inline constexpr uint32_t MICA_MITIGATION_POLICY_IMAGE_LOAD   = 10u;

// Internal Process Mitigation Flag Bits
inline constexpr uint32_t MICA_MITFLAG_DEP_PERMANENT          = (1u << 0);
inline constexpr uint32_t MICA_MITFLAG_DYNAMIC_CODE_PROHIBIT  = (1u << 1); // Blocks RWX VirtualAlloc/VirtualProtect
inline constexpr uint32_t MICA_MITFLAG_STRICT_HANDLE_CHECK    = (1u << 2);
inline constexpr uint32_t MICA_MITFLAG_IMAGE_LOAD_NO_REMOTE   = (1u << 3);
inline constexpr uint32_t MICA_MITFLAG_CFG_ENABLED            = (1u << 4); // Control Flow Guard bitmap active

// Extended CPU Security Feature Bits (CPUID Leaf 1 / Leaf 7.0 / Leaf 7.2)
inline constexpr uint32_t MICA_EXTCAP_XSAVE        = (1u << 0);
inline constexpr uint32_t MICA_EXTCAP_OSXSAVE      = (1u << 1);
inline constexpr uint32_t MICA_EXTCAP_PKU          = (1u << 2);
inline constexpr uint32_t MICA_EXTCAP_OSPKE        = (1u << 3);
inline constexpr uint32_t MICA_EXTCAP_INVPCID      = (1u << 4);
inline constexpr uint32_t MICA_EXTCAP_CET_SS       = (1u << 5);
inline constexpr uint32_t MICA_EXTCAP_CET_IBT      = (1u << 6);
inline constexpr uint32_t MICA_EXTCAP_MD_CLEAR     = (1u << 7);
inline constexpr uint32_t MICA_EXTCAP_L1D_FLUSH    = (1u << 8);
inline constexpr uint32_t MICA_EXTCAP_ARCH_CAP     = (1u << 9);
inline constexpr uint32_t MICA_EXTCAP_SRBDS_CTRL   = (1u << 10);
inline constexpr uint32_t MICA_EXTCAP_PKS          = (1u << 11);
inline constexpr uint32_t MICA_EXTCAP_LA57         = (1u << 12);
inline constexpr uint32_t MICA_EXTCAP_BHI_CTRL     = (1u << 13);

// IA32_ARCH_CAPABILITIES (MSR 0x10A) standard hardware bits
inline constexpr uint64_t MICA_ARCHCAP_RDCL_NO     = (1ULL << 0);
inline constexpr uint64_t MICA_ARCHCAP_IBRS_ALL    = (1ULL << 1);
inline constexpr uint64_t MICA_ARCHCAP_RSBA        = (1ULL << 2);
inline constexpr uint64_t MICA_ARCHCAP_SKIP_L1DFL  = (1ULL << 3);
inline constexpr uint64_t MICA_ARCHCAP_SSB_NO      = (1ULL << 4);
inline constexpr uint64_t MICA_ARCHCAP_MDS_NO      = (1ULL << 5);
inline constexpr uint64_t MICA_ARCHCAP_TAA_NO      = (1ULL << 8);
inline constexpr uint64_t MICA_ARCHCAP_PBRSB_NO    = (1ULL << 24);

struct MicaProcessMitigationPolicyReq {
    uint32_t policyId{0};
    uint32_t flags{0};
};
static_assert(sizeof(MicaProcessMitigationPolicyReq) == 8, "MicaProcessMitigationPolicyReq must be 8 bytes");

// Milestone 52: CFG SetProcessValidCallTargets (SSN 0xCD) & Target Check (SSN 0xCE)
struct MicaCfgCallTargetEntry {
    uint64_t offset{0};    // Byte offset from regionBase (16-byte CFG granule)
    uint64_t flags{0};     // Bit 0: CFG_CALL_TARGET_VALID (0x1)
};
static_assert(sizeof(MicaCfgCallTargetEntry) == 16, "MicaCfgCallTargetEntry must be 16 bytes");

struct MicaCfgSetTargetsReq {
    uint64_t processHandle{0};   // 0 / -1 = current process
    uint64_t regionBase{0};      // Base VA of code region
    uint64_t regionSize{0};      // Size of code region in bytes
    uint32_t entryCount{0};      // 1..8 entries in this batch
    uint32_t outProcessed{0};    // Output count processed
    MicaCfgCallTargetEntry entries[8]{};
};
static_assert(sizeof(MicaCfgSetTargetsReq) == 160, "MicaCfgSetTargetsReq must be 160 bytes");

struct MicaCfgCheckTargetReq {
    uint64_t targetVa{0};        // Candidate indirect call target VA
    uint32_t outAllowed{0};      // 1 if valid CFG call target, 0 if blocked
    uint32_t outStatus{0};       // STATUS_SUCCESS or MICA_STATUS_CONTROL_FLOW_VIOLATION
};
static_assert(sizeof(MicaCfgCheckTargetReq) == 16, "MicaCfgCheckTargetReq must be 16 bytes");

struct MicaCoreSecuritySnapshot {
    uint32_t apicId{0};
    uint32_t online{0};
    uint64_t cr0{0};
    uint64_t cr4{0};
    uint64_t efer{0};
    uint64_t msrStar{0};
    uint64_t msrLstar{0};
    uint64_t msrSfmask{0};
    uint64_t dr7{0};
    uint64_t xcr0{0};
    uint64_t specCtrl{0};
    uint64_t archCaps{0};
};
static_assert(sizeof(MicaCoreSecuritySnapshot) == 88, "MicaCoreSecuritySnapshot must be 88 bytes");

struct MicaCpuSecurityTelemetry {
    // 1. Hardware KVA Shadow / KPTI (Meltdown CVE-2017-5754 Mitigation)
    uint32_t kptiActive{0};
    uint32_t kptiPcideActive{0};
    uint32_t kptiUserPml4LowRamUnmapped{0};   // 1 if PML4[0] low RAM (0x100000) is P=0 in userCr3
    uint32_t kptiUserPml4PfnPoolUnmapped{0};  // 1 if PML4[496] 256 MiB PFN pool is P=0 in userCr3
    uint32_t kptiUserPml4MmioUnmapped{0};     // 1 if PML4[500] Kernel MMIO is P=0 in userCr3
    uint32_t kptiUserPml4SysUnmapped{0};      // 1 if PML4[501] .sys Drivers is P=0 in userCr3
    uint32_t kptiUserPml4UefiRtUnmapped{0};   // 1 if PML4[502] UEFI Runtime is P=0 in userCr3
    uint32_t kptiSecretUnmappedInUser{0};     // 1 if s_kptiSecretPage is P=0 in userCr3 & P=1 in kernelCr3
    uint64_t callerKernelCr3{0};
    uint64_t callerUserCr3{0};
    uint64_t kptiSecretVa{0};                 // High-Half VA of KPTI-protected secret page
    uint64_t kptiSecretCanaryKernel{0};       // Live 64-bit canary read in Ring 0 under kernelCr3
    uint64_t kptiEntriesTotal{0};
    uint64_t kptiExitsTotal{0};

    // 2. Hardware Read-Only GDT + Read-Only IDT + Kernel W^X + Boot Stack Guard
    uint32_t gdtReadOnlyLocked{0};
    uint32_t idtReadOnlyLocked{0};
    uint32_t kernelWxActive{0};
    uint32_t bootStackGuardActive{0};
    uint64_t gdtBaseVa{0};
    uint64_t gdtPteRaw{0};
    uint64_t idtBaseVa{0};
    uint64_t idtPteRaw{0};

    // 3. Per-Core Hardware Protection Masks (Bit N = Logical Core N)
    uint32_t onlineCores{0};
    uint32_t wpCoresMask{0};
    uint32_t nxeCoresMask{0};
    uint32_t smepCoresMask{0};
    uint32_t smapCoresMask{0};
    uint32_t umipCoresMask{0};
    uint32_t pceLockedCoresMask{0};
    uint32_t dr7CleanCoresMask{0};
    uint32_t ist123ArmedCoresMask{0};
    uint32_t fsgsbaseCoresMask{0};
    uint32_t osxsaveCoresMask{0};
    uint32_t pkeCoresMask{0};
    uint32_t pcideCoresMask{0};
    uint32_t specCtrlCoresMask{0};

    // 4. Speculative Execution, Side-Channel & ISA Security Capabilities
    uint32_t baseCpuCaps{0};           // MICA_CPUCAP_*
    uint32_t extCpuCaps{0};            // MICA_EXTCAP_*
    uint64_t archCapabilitiesMsr{0};   // MSR 0x10A
    uint64_t rsbStuffsTotal{0};        // 32-deep RSB stuff invocations on Ring-3 -> Ring-0 entry
    uint64_t verwScrubsTotal{0};       // MDS VERW scrubs on Ring-0 -> Ring-3 return
    uint64_t ibpbBarriersTotal{0};     // IBPB barriers on cross-PID context switch
    uint32_t maliciousContextBlocked{0}; // CVE-2012-0217 / IOPL / CS forgery blocks in NtContinue
    uint32_t acgViolationsBlocked{0};    // Dynamic Code Guard (RWX) blocks
    uint32_t callerMitigationFlags{0};   // MICA_MITFLAG_* active on calling process
    uint32_t reserved0{0};
    char     cpuVendor[16]{};

    // 5. Live Per-Core Hardware Register Audit Snapshots
    MicaCoreSecuritySnapshot cores[MICA_CPU_SEC_MAX_CORES]{};
};

} // namespace micant::abi
