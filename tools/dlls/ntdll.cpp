/**
 * @file ntdll.cpp
 * @brief Sovereign NT Layer DLL (ntdll.dll) for MicaNT System32.
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * Sole Ring 3 -> Ring 0 native syscall gateway for all Win32 subsystem DLLs
 * (kernel32.dll -> ntdll.dll -> KiSystemCall64Entry):
 *   0x01 = NtTerminateProcess
 *   0x08 = NtShutdownSystem
 *   0x0F = NtClose
 *   0x11 = NtQuerySystemInformation
 *   0x18 = NtAllocateVirtualMemory
 *   0x1B = NtFreeVirtualMemory
 *   0x23 = NtQueryVirtualMemory
 *   0x24 = NtReadFile  (live NTFS 3.1 AHCI DMA)
 *   0x25 = NtWriteFile (console / file write)
 *   0x26 = NtIcmpSendEcho
 *   0x46 = NtYieldExecution
 *   0x52 = NtCreateFile (live NTFS 3.1 file open)
 *   0x80 = NtGdiGetVideoInfo
 *   0x81 = NtGdiPresentSurface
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
#include "micant/shared/abi/cc.hpp"
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/shared/abi/hal_full.hpp"
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/shared/abi/sched_smp.hpp"
#include "micant/shared/abi/cm_ldr.hpp"
#include "micant/shared/abi/lsa_audit.hpp"
#include "micant/shared/abi/net_stack.hpp"
#include "micant/shared/abi/win32k_dwm.hpp"
#include "micant/shared/abi/storage_stack.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/shared/abi/wow64.hpp"
#include "micant/shared/abi/cng_ci.hpp"
#include "micant/shared/abi/audio_usb.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/fs_notify.hpp"
#include "micant/shared/abi/net_ext.hpp"
#include "micant/shared/abi/sysinfo_ext.hpp"
#include "micant/shared/abi/scm_diag.hpp"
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
#include "micant/shared/abi/pnp_power76.hpp"
#include "micant/shared/abi/dns_trust77.hpp"
#include "micant/shared/abi/proc_env.hpp"
#include "micant/shared/abi/rpc_evtlog.hpp"
#include "micant/shared/abi/sspi_ole.hpp"
#include "micant/shared/abi/kernel_scale74.hpp"
#include "micant/shared/abi/net_wts.hpp"

extern "C" {

// ============================================================================
// 0. Canonical NT Native Types & Freestanding Memory Primitives
// ============================================================================

struct UnicodeString {
    uint16_t length{0};
    uint16_t maximumLength{0};
    wchar_t* buffer{nullptr};
};

struct ObjectAttributes {
    uint32_t       length{0};
    void*          rootDirectory{nullptr};
    UnicodeString* objectName{nullptr};
    uint32_t       attributes{0};
    void*          securityDescriptor{nullptr};
    void*          securityQualityOfService{nullptr};
};

struct IoStatusBlock {
    uint64_t status{0};
    uint64_t information{0};
};

static constexpr uint64_t NT_STATUS_SUCCESS                 = 0x00000000ULL;
static constexpr uint64_t NT_STATUS_UNSUCCESSFUL            = 0xC0000001ULL;
static constexpr uint64_t NT_STATUS_INVALID_PARAMETER       = 0xC000000DULL;
static constexpr uint64_t NT_STATUS_NO_MEMORY               = 0xC0000017ULL;
static constexpr uint64_t NT_STATUS_OBJECT_NAME_NOT_FOUND   = 0xC0000034ULL;

// Low-level x86_64 fast syscall dispatcher (RAX=SSN, RDX=arg1, R8=arg2, R9=arg3)
static inline uint64_t NtSyscall3(
    uint64_t ssn,
    uint64_t arg1 = 0,
    uint64_t arg2 = 0,
    uint64_t arg3 = 0
) noexcept {
#if defined(__x86_64__)
    register uint64_t r_rax __asm__("rax") = ssn;
    register uint64_t r_rdx __asm__("rdx") = arg1;
    register uint64_t r_r8  __asm__("r8")  = arg2;
    register uint64_t r_r9  __asm__("r9")  = arg3;
    __asm__ __volatile__(
        "syscall"
        : "+r"(r_rax)
        : "r"(r_rdx), "r"(r_r8), "r"(r_r9)
        : "rcx", "r11", "memory"
    );
    return r_rax;
#else
    (void)ssn; (void)arg1; (void)arg2; (void)arg3;
    return 0;
#endif
}

// Freestanding memory primitives exported by ntdll
__declspec(dllexport) void* memset(void* dest, int c, size_t n) noexcept {
    auto d = static_cast<char*>(dest);
    while (n--) *d++ = static_cast<char>(c);
    return dest;
}

__declspec(dllexport) void* memcpy(void* dest, const void* src, size_t n) noexcept {
    auto d = static_cast<char*>(dest);
    auto s = static_cast<const char*>(src);
    while (n--) *d++ = *s++;
    return dest;
}

__declspec(dllexport) void* memmove(void* dest, const void* src, size_t n) noexcept {
    auto d = static_cast<char*>(dest);
    const char* s = static_cast<const char*>(src);
    if (d < s) {
        while (n--) *d++ = *s++;
    } else {
        d += n;
        auto s_end = s + n;
        while (n--) *--d = *--s_end;
    }
    return dest;
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

// ============================================================================
// 1. Native NT Fast Syscall Gateways (Ring 3 -> Ring 0 KiSystemCall64)
// ============================================================================

__declspec(dllexport) uint64_t NtTerminateProcess(
    void* processHandle,
    uint64_t exitStatus
) noexcept {
    return NtSyscall3(0x01, reinterpret_cast<uint64_t>(processHandle), exitStatus, 0);
}

__declspec(dllexport) uint64_t NtShutdownSystem(uint32_t action) noexcept {
    return NtSyscall3(0x08, action, 0, 0);
}

__declspec(dllexport) uint64_t NtClose(void* handle) noexcept {
    return NtSyscall3(0x0F, reinterpret_cast<uint64_t>(handle), 0, 0);
}

__declspec(dllexport) uint64_t NtDeleteFile(ObjectAttributes* objectAttributes) noexcept {
    if (!objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(0x36, reinterpret_cast<uint64_t>(objectAttributes->objectName->buffer), 0, 0);
}

__declspec(dllexport) uint64_t NtRemoveDirectoryFile(ObjectAttributes* objectAttributes) noexcept {
    if (!objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(0x36, reinterpret_cast<uint64_t>(objectAttributes->objectName->buffer), 1, 0);
}

__declspec(dllexport) uint64_t NtRenameFile(ObjectAttributes* srcAttributes, ObjectAttributes* dstAttributes) noexcept {
    if (!srcAttributes || !srcAttributes->objectName || !srcAttributes->objectName->buffer ||
        !dstAttributes || !dstAttributes->objectName || !dstAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(
        0x37,
        reinterpret_cast<uint64_t>(srcAttributes->objectName->buffer),
        reinterpret_cast<uint64_t>(dstAttributes->objectName->buffer),
        0
    );
}

__declspec(dllexport) uint64_t NtQuerySystemInformation(
    uint32_t infoClass,
    void* infoBuffer,
    uint32_t length,
    uint32_t* /*returnLength*/
) noexcept {
    return NtSyscall3(0x11, infoClass, reinterpret_cast<uint64_t>(infoBuffer), length);
}

__declspec(dllexport) uint64_t NtAllocateVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    uint64_t /*zeroBits*/,
    size_t* regionSize,
    uint32_t allocationType,
    uint32_t protect
) noexcept {
    if (!baseAddress || !regionSize) return NT_STATUS_INVALID_PARAMETER;
    uint64_t reqBase = reinterpret_cast<uint64_t>(*baseAddress);
    size_t reqSize = (*regionSize != 0) ? *regionSize : 4096;
    uint64_t packedFlags = (static_cast<uint64_t>(protect) << 32) | static_cast<uint64_t>(allocationType);
    uint64_t allocVa = NtSyscall3(0x18, reqBase, reqSize, packedFlags);
    if (allocVa == static_cast<uint64_t>(micant::abi::MICA_STATUS_DYNAMIC_CODE_BLOCKED)) {
        return micant::abi::MICA_STATUS_DYNAMIC_CODE_BLOCKED;
    }
    if (allocVa == 0) {
        return NT_STATUS_NO_MEMORY;
    }
    *baseAddress = reinterpret_cast<void*>(allocVa);
    *regionSize = (reqSize + 4095ULL) & ~4095ULL;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtFreeVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    size_t* regionSize,
    uint32_t freeType
) noexcept {
    if (!baseAddress) return NT_STATUS_INVALID_PARAMETER;
    uint64_t base = reinterpret_cast<uint64_t>(*baseAddress);
    size_t sz = regionSize ? *regionSize : 0;
    return NtSyscall3(0x1B, base, sz, freeType);
}

__declspec(dllexport) uint64_t NtQueryVirtualMemory(
    void* /*processHandle*/,
    void* baseAddress,
    uint32_t infoClass,
    void* memoryInformation,
    size_t memoryInformationLength,
    size_t* returnLength
) noexcept {
    if (infoClass == 0 && memoryInformation != nullptr) {
        if (memoryInformationLength < sizeof(micant::abi::MicaMemoryBasicInfo)) {
            return NT_STATUS_INVALID_PARAMETER;
        }
        uint64_t st = NtSyscall3(
            0x23,
            reinterpret_cast<uint64_t>(baseAddress),
            0,
            reinterpret_cast<uint64_t>(memoryInformation)
        );
        if (st == NT_STATUS_SUCCESS && returnLength) {
            *returnLength = sizeof(micant::abi::MicaMemoryBasicInfo);
        }
        return st;
    }
    return NtSyscall3(0x23, reinterpret_cast<uint64_t>(baseAddress), infoClass, 0);
}

__declspec(dllexport) uint64_t NtProtectVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    size_t* regionSize,
    uint32_t newProtect,
    uint32_t* oldProtect
) noexcept {
    if (!baseAddress || !regionSize || !oldProtect || *baseAddress == nullptr || *regionSize == 0) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaProtectVmReq req{};
    req.baseAddress = reinterpret_cast<uint64_t>(*baseAddress);
    req.regionSize  = *regionSize;
    req.newProtect  = newProtect;
    uint64_t st = NtSyscall3(0x50, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *oldProtect = req.outOldProtect;
    }
    return st;
}

__declspec(dllexport) uint64_t NtCreateSection(
    void** sectionHandle,
    uint32_t /*desiredAccess*/,
    ObjectAttributes* objectAttributes,
    uint64_t* maximumSize,
    uint32_t sectionPageProtection,
    uint32_t allocationAttributes,
    void* fileHandle
) noexcept {
    if (!sectionHandle) return NT_STATUS_INVALID_PARAMETER;
    *sectionHandle = nullptr;
    micant::abi::MicaCreateSectionReq req{};
    req.fileHandle           = reinterpret_cast<uint64_t>(fileHandle);
    req.maximumSize          = maximumSize ? *maximumSize : 0ULL;
    req.pageProtection       = sectionPageProtection;
    req.allocationAttributes = allocationAttributes ? allocationAttributes : micant::abi::MICA_SEC_COMMIT;
    if (objectAttributes && objectAttributes->objectName && objectAttributes->objectName->buffer) {
        const wchar_t* ws = objectAttributes->objectName->buffer;
        size_t n = 0;
        while (ws[n] != 0 && n + 1 < sizeof(req.name)) {
            req.name[n] = (ws[n] < 128) ? static_cast<char>(ws[n]) : '?';
            ++n;
        }
        req.name[n] = '\0';
    }
    uint64_t st = NtSyscall3(0x4A, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *sectionHandle = reinterpret_cast<void*>(req.outSectionHandle);
    }
    return st;
}

__declspec(dllexport) uint64_t NtOpenSection(
    void** sectionHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!sectionHandle || !objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    *sectionHandle = nullptr;
    char nameBuf[64]{};
    const wchar_t* ws = objectAttributes->objectName->buffer;
    size_t n = 0;
    while (ws[n] != 0 && n + 1 < sizeof(nameBuf)) {
        nameBuf[n] = (ws[n] < 128) ? static_cast<char>(ws[n]) : '?';
        ++n;
    }
    nameBuf[n] = '\0';
    uint64_t outH = 0;
    uint64_t st = NtSyscall3(
        0x3A,
        reinterpret_cast<uint64_t>(nameBuf),
        desiredAccess,
        reinterpret_cast<uint64_t>(&outH)
    );
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *sectionHandle = reinterpret_cast<void*>(outH);
    }
    return st;
}

__declspec(dllexport) uint64_t NtMapViewOfSection(
    void* sectionHandle,
    void* /*processHandle*/,
    void** baseAddress,
    uint64_t /*zeroBits*/,
    size_t /*commitSize*/,
    uint64_t* sectionOffset,
    size_t* viewSize,
    uint32_t /*inheritDisposition*/,
    uint32_t /*allocationType*/,
    uint32_t win32Protect
) noexcept {
    if (!sectionHandle || !baseAddress) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaMapViewReq req{};
    req.sectionHandle = reinterpret_cast<uint64_t>(sectionHandle);
    req.baseAddress   = reinterpret_cast<uint64_t>(*baseAddress);
    req.sectionOffset = sectionOffset ? *sectionOffset : 0ULL;
    req.viewSize      = viewSize ? static_cast<uint64_t>(*viewSize) : 0ULL;
    req.win32Protect  = win32Protect;
    uint64_t st = NtSyscall3(0x28, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *baseAddress = reinterpret_cast<void*>(req.outBaseAddress);
        if (viewSize) *viewSize = static_cast<size_t>(req.outViewSize);
    }
    return st;
}

__declspec(dllexport) uint64_t NtUnmapViewOfSection(
    void* /*processHandle*/,
    void* baseAddress
) noexcept {
    if (!baseAddress) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x2A, reinterpret_cast<uint64_t>(baseAddress), 0, 0);
}

__declspec(dllexport) uint64_t NtCreateFile(
    void** fileHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    IoStatusBlock* ioStatusBlock,
    void* /*allocationSize*/,
    uint32_t fileAttributes,
    uint32_t /*shareAccess*/,
    uint32_t createDisposition,
    uint32_t createOptions,
    void* /*eaBuffer*/,
    uint32_t /*eaLength*/
) noexcept {
    if (!fileHandle || !objectAttributes || !objectAttributes->objectName || !objectAttributes->objectName->buffer) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    const wchar_t* wpath = objectAttributes->objectName->buffer;
    uint32_t dispFlags = createDisposition | ((createOptions & 0x00000001u) ? 0x10000u : 0u);
    uint64_t packedDispAndFlags = static_cast<uint64_t>(dispFlags) | (static_cast<uint64_t>(fileAttributes) << 32);
    uint64_t h = NtSyscall3(
        0x52,
        reinterpret_cast<uint64_t>(wpath),
        desiredAccess,
        packedDispAndFlags
    );
    if ((h >> 32) == 0xFFFFFFFFu && h != ~0ULL) {
        uint32_t ntErr = static_cast<uint32_t>(h);
        *fileHandle = nullptr;
        if (ioStatusBlock) {
            ioStatusBlock->status = ntErr;
            ioStatusBlock->information = 0;
        }
        return ntErr;
    }
    if (h == 0 || h == ~0ULL) {
        *fileHandle = nullptr;
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_OBJECT_NAME_NOT_FOUND;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *fileHandle = reinterpret_cast<void*>(h);
    if (ioStatusBlock) {
        ioStatusBlock->status = NT_STATUS_SUCCESS;
        ioStatusBlock->information = 1; // FILE_OPENED
    }
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtReadFile(
    void* fileHandle,
    void* /*event*/,
    void* /*apcRoutine*/,
    void* /*apcContext*/,
    IoStatusBlock* ioStatusBlock,
    void* buffer,
    uint32_t length,
    void* /*byteOffset*/,
    uint32_t* /*key*/
) noexcept {
    if (!buffer) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t raw = NtSyscall3(
        0x24,
        reinterpret_cast<uint64_t>(fileHandle),
        reinterpret_cast<uint64_t>(buffer),
        length
    );
    if ((raw >> 32) == 0xFFFFFFFEULL) {
        if (ioStatusBlock) {
            ioStatusBlock->status = micant::abi::MICA_STATUS_MORE_DATA;
            ioStatusBlock->information = raw & 0xFFFFFFFFULL;
        }
        return micant::abi::MICA_STATUS_MORE_DATA;
    }
    int64_t res = static_cast<int64_t>(raw);
    if (res < 0) {
        uint64_t errSt = ((raw >> 32) == 0xFFFFFFFFULL && (static_cast<uint32_t>(raw) & 0x80000000u))
            ? static_cast<uint64_t>(static_cast<uint32_t>(raw))
            : NT_STATUS_UNSUCCESSFUL;
        if (ioStatusBlock) {
            ioStatusBlock->status = errSt;
            ioStatusBlock->information = 0;
        }
        return errSt;
    }
    if (ioStatusBlock) {
        ioStatusBlock->status = NT_STATUS_SUCCESS;
        ioStatusBlock->information = static_cast<uint64_t>(res);
    }
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtWriteFile(
    void* fileHandle,
    void* /*event*/,
    void* /*apcRoutine*/,
    void* /*apcContext*/,
    IoStatusBlock* ioStatusBlock,
    const void* buffer,
    uint32_t length,
    void* /*byteOffset*/,
    uint32_t* /*key*/
) noexcept {
    if (!buffer) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t raw = NtSyscall3(
        0x25,
        reinterpret_cast<uint64_t>(buffer),
        length,
        reinterpret_cast<uint64_t>(fileHandle)
    );
    int64_t res = static_cast<int64_t>(raw);
    if (res < 0) {
        uint64_t errSt = ((raw >> 32) == 0xFFFFFFFFULL && (static_cast<uint32_t>(raw) & 0x80000000u))
            ? static_cast<uint64_t>(static_cast<uint32_t>(raw))
            : NT_STATUS_UNSUCCESSFUL;
        if (ioStatusBlock) {
            ioStatusBlock->status = errSt;
            ioStatusBlock->information = 0;
        }
        return errSt;
    }
    if (ioStatusBlock) {
        ioStatusBlock->status = NT_STATUS_SUCCESS;
        ioStatusBlock->information = static_cast<uint64_t>(res);
    }
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtIcmpSendEcho(
    uint32_t destIp,
    const void* buffer,
    uint32_t size,
    uint32_t /*timeoutMs*/
) noexcept {
    return NtSyscall3(0x26, destIp, reinterpret_cast<uint64_t>(buffer), size);
}

__declspec(dllexport) uint64_t NtYieldExecution() noexcept {
    return NtSyscall3(0x46, 0, 0, 0);
}

__declspec(dllexport) uint64_t NtWaitForSingleObject(
    void* handle,
    bool alertable,
    uint64_t* timeoutMs
) noexcept {
    uint64_t t = timeoutMs ? *timeoutMs : 0xFFFFFFFFULL;
    return NtSyscall3(0x04, reinterpret_cast<uint64_t>(handle), t, alertable ? 1ULL : 0ULL);
}

__declspec(dllexport) uint64_t NtQueryInformationProcess(
    void* processHandle,
    uint32_t processInfoClass,
    void* processInfoBuf,
    uint32_t processInfoLen,
    uint32_t* /*returnLength*/
) noexcept {
    if (!processInfoBuf || processInfoLen < sizeof(uint32_t)) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(
        0x19,
        reinterpret_cast<uint64_t>(processHandle),
        processInfoClass,
        reinterpret_cast<uint64_t>(processInfoBuf)
    );
}

__declspec(dllexport) uint64_t NtQueryDirectoryFile(
    void* fileHandle,
    IoStatusBlock* ioStatusBlock,
    void* fileInformation,
    uint32_t length
) noexcept {
    if (!fileInformation || length == 0) {
        if (ioStatusBlock) {
            ioStatusBlock->status = NT_STATUS_INVALID_PARAMETER;
            ioStatusBlock->information = 0;
        }
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t st = NtSyscall3(
        0x35,
        reinterpret_cast<uint64_t>(fileHandle),
        reinterpret_cast<uint64_t>(fileInformation),
        length
    );
    if (ioStatusBlock) {
        ioStatusBlock->status = st;
        ioStatusBlock->information = (st == NT_STATUS_SUCCESS) ? length : 0;
    }
    return st;
}

__declspec(dllexport) uint64_t NtCreateUserProcess(
    void** processHandle,
    void** threadHandle,
    ObjectAttributes* imagePathAttr,
    uint64_t* outPid
) noexcept {
    if (!imagePathAttr || !imagePathAttr->objectName || !imagePathAttr->objectName->buffer) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    const wchar_t* wpath = imagePathAttr->objectName->buffer;
    // Optional command line passed via rootDirectory & optional MicaStartupStdio via securityDescriptor
    uint64_t cmdLineW = reinterpret_cast<uint64_t>(imagePathAttr->rootDirectory);
    uint64_t stdioPtr = reinterpret_cast<uint64_t>(imagePathAttr->securityDescriptor);
    uint64_t childPid = NtSyscall3(0x58, reinterpret_cast<uint64_t>(wpath), cmdLineW, stdioPtr);
    if ((childPid >> 32) == 0xFFFFFFFFu && childPid != ~0ULL) {
        if (processHandle) *processHandle = nullptr;
        if (threadHandle)  *threadHandle  = nullptr;
        if (outPid)        *outPid        = 0;
        return static_cast<uint32_t>(childPid);
    }
    if (childPid == 0 || childPid == ~0ULL) {
        if (processHandle) *processHandle = nullptr;
        if (threadHandle)  *threadHandle  = nullptr;
        if (outPid)        *outPid        = 0;
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (processHandle) *processHandle = reinterpret_cast<void*>(childPid);
    if (threadHandle)  *threadHandle  = reinterpret_cast<void*>(childPid + 100);
    if (outPid)        *outPid        = childPid;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtGdiGetVideoInfo(void* videoInfo) noexcept {
    return NtSyscall3(0x80, reinterpret_cast<uint64_t>(videoInfo), 0, 0);
}

__declspec(dllexport) uint64_t NtGdiPresentSurface(const void* params) noexcept {
    return NtSyscall3(0x81, reinterpret_cast<uint64_t>(params), 0, 0);
}

__declspec(dllexport) uint64_t NtUserGetMessage(
    void* msgOut,
    void* hwnd,
    uint32_t filterMin,
    uint32_t filterMax
) noexcept {
    uint64_t packedFilter = (static_cast<uint64_t>(filterMax) << 32) | filterMin;
    return NtSyscall3(0x82, reinterpret_cast<uint64_t>(msgOut), reinterpret_cast<uint64_t>(hwnd), packedFilter);
}

__declspec(dllexport) uint64_t NtUserCreateWindow(const void* createReq) noexcept {
    return NtSyscall3(0x83, reinterpret_cast<uint64_t>(createReq), 0, 0);
}

__declspec(dllexport) uint64_t NtUserDestroyWindow(void* hwnd) noexcept {
    return NtSyscall3(0x84, reinterpret_cast<uint64_t>(hwnd), 0, 0);
}

__declspec(dllexport) uint64_t NtUserPeekMessage(
    void* msgOut,
    void* hwnd,
    uint32_t removeFlags
) noexcept {
    return NtSyscall3(0x85, reinterpret_cast<uint64_t>(msgOut), reinterpret_cast<uint64_t>(hwnd), removeFlags);
}

struct NtCreateThreadParams {
    uint64_t startAddress;
    uint64_t parameter;
    uint64_t exitThunkAddress;
    uint32_t preferredCore;
    uint32_t outThreadId;
    uint64_t outThreadHandle;
};

__declspec(dllexport) uint64_t NtCreateThreadEx(
    void** threadHandle,
    uint64_t startAddress,
    uint64_t parameter,
    uint64_t exitThunkAddress,
    uint32_t preferredCore,
    uint32_t* outThreadId
) noexcept {
    if (!threadHandle || startAddress == 0) return NT_STATUS_INVALID_PARAMETER;
    NtCreateThreadParams params{};
    params.startAddress = startAddress;
    params.parameter = parameter;
    params.exitThunkAddress = exitThunkAddress;
    params.preferredCore = preferredCore;
    params.outThreadId = 0;
    params.outThreadHandle = 0;
    uint64_t st = NtSyscall3(0x59, reinterpret_cast<uint64_t>(&params), 0, 0);
    if (st != NT_STATUS_SUCCESS || params.outThreadHandle == 0) {
        *threadHandle = nullptr;
        if (outThreadId) *outThreadId = 0;
        return (st != NT_STATUS_SUCCESS) ? st : NT_STATUS_UNSUCCESSFUL;
    }
    *threadHandle = reinterpret_cast<void*>(params.outThreadHandle);
    if (outThreadId) *outThreadId = params.outThreadId;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint32_t NtGetCurrentProcessorNumber() noexcept {
    return static_cast<uint32_t>(NtSyscall3(0x5A, 0, 0, 0));
}

__declspec(dllexport) uint64_t NtTerminateThread(
    void* threadHandle,
    uint64_t exitStatus
) noexcept {
    return NtSyscall3(0x5B, reinterpret_cast<uint64_t>(threadHandle), exitStatus, 0);
}

__declspec(dllexport) uint64_t NtQueryInformationThread(
    void* threadHandle,
    uint32_t threadInfoClass,
    void* threadInfoBuf,
    uint32_t threadInfoLen,
    uint32_t* /*returnLength*/
) noexcept {
    if (!threadInfoBuf || threadInfoLen < sizeof(uint32_t)) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(
        0x5C,
        reinterpret_cast<uint64_t>(threadHandle),
        threadInfoClass,
        reinterpret_cast<uint64_t>(threadInfoBuf)
    );
}

// ============================================================================
// 1b. Native NT Configuration Manager (Registry) Syscall Gateways (0x70..0x77)
// ============================================================================

struct NtRegKeyReq {
    uint64_t rootHandle;
    uint64_t subKeyAsciiPtr;
    uint64_t outHandle;
    uint32_t outDisposition;
    uint32_t reserved;
};

struct NtRegValueReq {
    uint64_t hKey;
    uint64_t valueNameAsciiPtr;
    uint64_t dataPtr;
    uint32_t type;
    uint32_t dataLen;
};

struct NtRegEnumReq {
    uint64_t hKey;
    uint32_t index;
    uint32_t outType;
    uint64_t outNamePtr;
    uint32_t nameCap;
    uint32_t dataLen;
    uint64_t outDataPtr;
};

__declspec(dllexport) uint64_t NtOpenKey(
    void** keyHandle,
    void* rootHandle,
    const char* subKeyAscii
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegKeyReq req{};
    req.rootHandle = reinterpret_cast<uint64_t>(rootHandle);
    req.subKeyAsciiPtr = reinterpret_cast<uint64_t>(subKeyAscii);
    uint64_t st = NtSyscall3(0x70, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS || req.outHandle == 0) {
        *keyHandle = nullptr;
        return (st != NT_STATUS_SUCCESS) ? st : NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *keyHandle = reinterpret_cast<void*>(req.outHandle);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtCreateKey(
    void** keyHandle,
    void* rootHandle,
    const char* subKeyAscii,
    uint32_t* outDisposition
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegKeyReq req{};
    req.rootHandle = reinterpret_cast<uint64_t>(rootHandle);
    req.subKeyAsciiPtr = reinterpret_cast<uint64_t>(subKeyAscii);
    uint64_t st = NtSyscall3(0x71, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS || req.outHandle == 0) {
        *keyHandle = nullptr;
        return (st != NT_STATUS_SUCCESS) ? st : NT_STATUS_UNSUCCESSFUL;
    }
    *keyHandle = reinterpret_cast<void*>(req.outHandle);
    if (outDisposition) *outDisposition = req.outDisposition;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtQueryValueKey(
    void* keyHandle,
    const char* valueNameAscii,
    uint32_t* outType,
    void* dataBuf,
    uint32_t* inOutDataLen
) noexcept {
    if (!keyHandle || !inOutDataLen) return NT_STATUS_INVALID_PARAMETER;
    NtRegValueReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.valueNameAsciiPtr = reinterpret_cast<uint64_t>(valueNameAscii);
    req.dataPtr = reinterpret_cast<uint64_t>(dataBuf);
    req.type = 0;
    req.dataLen = *inOutDataLen;
    uint64_t st = NtSyscall3(0x72, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS) return st;
    if (outType) *outType = req.type;
    *inOutDataLen = req.dataLen;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtSetValueKey(
    void* keyHandle,
    const char* valueNameAscii,
    uint32_t type,
    const void* dataBuf,
    uint32_t dataLen
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegValueReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.valueNameAsciiPtr = reinterpret_cast<uint64_t>(valueNameAscii);
    req.dataPtr = reinterpret_cast<uint64_t>(dataBuf);
    req.type = type;
    req.dataLen = dataLen;
    return NtSyscall3(0x73, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtDeleteValueKey(
    void* keyHandle,
    const char* valueNameAscii
) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    NtRegValueReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.valueNameAsciiPtr = reinterpret_cast<uint64_t>(valueNameAscii);
    return NtSyscall3(0x74, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtEnumerateValueKey(
    void* keyHandle,
    uint32_t index,
    char* outNameBuf,
    uint32_t nameCap,
    uint32_t* outType,
    void* outDataBuf,
    uint32_t* inOutDataLen
) noexcept {
    if (!keyHandle || !outNameBuf) return NT_STATUS_INVALID_PARAMETER;
    NtRegEnumReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.index = index;
    req.outNamePtr = reinterpret_cast<uint64_t>(outNameBuf);
    req.nameCap = nameCap;
    req.outDataPtr = reinterpret_cast<uint64_t>(outDataBuf);
    req.dataLen = inOutDataLen ? *inOutDataLen : 0;
    uint64_t st = NtSyscall3(0x75, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS) return st;
    if (outType) *outType = req.outType;
    if (inOutDataLen) *inOutDataLen = req.dataLen;
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtEnumerateKey(
    void* keyHandle,
    uint32_t index,
    char* outNameBuf,
    uint32_t nameCap
) noexcept {
    if (!keyHandle || !outNameBuf) return NT_STATUS_INVALID_PARAMETER;
    NtRegEnumReq req{};
    req.hKey = reinterpret_cast<uint64_t>(keyHandle);
    req.index = index;
    req.outNamePtr = reinterpret_cast<uint64_t>(outNameBuf);
    req.nameCap = nameCap;
    return NtSyscall3(0x76, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtFlushKey(void* keyHandle) noexcept {
    return NtSyscall3(0x77, reinterpret_cast<uint64_t>(keyHandle), 0, 0);
}

// ============================================================================
// 1c. Native NT Bare-Metal Network Socket Syscalls (0x90..0x95 -> e1000 DMA)
// ============================================================================

struct NtNetConnectReq {
    uint64_t hSocket;
    uint32_t ipv4NetOrder;
    uint16_t portHostOrder;
    uint16_t reserved;
};

struct NtNetIoReq {
    uint64_t hSocket;
    uint64_t bufPtr;
    uint32_t length;
    int32_t  outBytes;
};

struct NtNetUdpReq {
    uint64_t hSocket;
    uint32_t ipv4NetOrder;
    uint16_t portHostOrder;
    uint16_t reserved;
    uint64_t bufPtr;
    uint32_t length;
    int32_t  outBytes;
};

struct NtNetDnsReq {
    uint64_t hostnamePtr;
    uint32_t dnsServerIpNet;
    uint16_t dnsPortHost;
    uint16_t reserved;
    uint64_t outResultPtr;
};

__declspec(dllexport) uint64_t NtNetQueryAdapterInfo(void* outInfoBuf, uint32_t bufLen) noexcept {
    return NtSyscall3(0x90, reinterpret_cast<uint64_t>(outInfoBuf), bufLen, 0);
}

__declspec(dllexport) uint64_t NtNetSocketCreate(void** outSocketHandle) noexcept {
    if (!outSocketHandle) return NT_STATUS_INVALID_PARAMETER;
    uint64_t h = NtSyscall3(0x91, 1, 0, 0);
    if (h == 0) {
        *outSocketHandle = nullptr;
        return NT_STATUS_UNSUCCESSFUL;
    }
    *outSocketHandle = reinterpret_cast<void*>(h);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtNetSocketCreateTyped(void** outSocketHandle, uint32_t sockType) noexcept {
    if (!outSocketHandle) return NT_STATUS_INVALID_PARAMETER;
    uint64_t h = NtSyscall3(0x91, sockType, 0, 0);
    if (h == 0) {
        *outSocketHandle = nullptr;
        return NT_STATUS_UNSUCCESSFUL;
    }
    *outSocketHandle = reinterpret_cast<void*>(h);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t NtNetSocketConnect(void* hSocket, uint32_t ipv4NetOrder, uint16_t portHostOrder) noexcept {
    NtNetConnectReq req{reinterpret_cast<uint64_t>(hSocket), ipv4NetOrder, portHostOrder, 0};
    return NtSyscall3(0x92, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) int32_t NtNetSocketSend(void* hSocket, const void* buf, uint32_t len) noexcept {
    NtNetIoReq req{reinterpret_cast<uint64_t>(hSocket), reinterpret_cast<uint64_t>(buf), len, -1};
    uint64_t st = NtSyscall3(0x93, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytes : -1;
}

__declspec(dllexport) int32_t NtNetSocketRecv(void* hSocket, void* buf, uint32_t maxLen) noexcept {
    NtNetIoReq req{reinterpret_cast<uint64_t>(hSocket), reinterpret_cast<uint64_t>(buf), maxLen, -1};
    uint64_t st = NtSyscall3(0x94, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytes : -1;
}

__declspec(dllexport) uint64_t NtNetSocketClose(void* hSocket) noexcept {
    return NtSyscall3(0x95, reinterpret_cast<uint64_t>(hSocket), 0, 0);
}

__declspec(dllexport) int32_t NtNetUdpSendTo(
    void* hSocket, uint32_t ipv4NetOrder, uint16_t portHostOrder, const void* buf, uint32_t len
) noexcept {
    NtNetUdpReq req{
        reinterpret_cast<uint64_t>(hSocket), ipv4NetOrder, portHostOrder, 0,
        reinterpret_cast<uint64_t>(buf), len, -1
    };
    uint64_t st = NtSyscall3(0x96, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytes : -1;
}

__declspec(dllexport) int32_t NtNetUdpRecvFrom(
    void* hSocket, void* buf, uint32_t maxLen, uint32_t* outIpNet, uint16_t* outPortHost
) noexcept {
    NtNetUdpReq req{
        reinterpret_cast<uint64_t>(hSocket), 0, 0, 0,
        reinterpret_cast<uint64_t>(buf), maxLen, -1
    };
    uint64_t st = NtSyscall3(0x97, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS) return -1;
    if (outIpNet) *outIpNet = req.ipv4NetOrder;
    if (outPortHost) *outPortHost = req.portHostOrder;
    return req.outBytes;
}

__declspec(dllexport) uint64_t NtNetDnsResolve(
    const char* hostname, uint32_t dnsServerIpNet, uint16_t dnsPortHost, void* outResult
) noexcept {
    if (!hostname || !outResult) return NT_STATUS_INVALID_PARAMETER;
    NtNetDnsReq req{
        reinterpret_cast<uint64_t>(hostname), dnsServerIpNet, dnsPortHost, 0,
        reinterpret_cast<uint64_t>(outResult)
    };
    return NtSyscall3(0x98, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtNetDhcpRenew(void* outAdapterInfo, uint32_t bufLen) noexcept {
    return NtSyscall3(0x99, reinterpret_cast<uint64_t>(outAdapterInfo), bufLen, 0);
}

struct NtNetAcceptReq {
    uint64_t hListenSocket;
    uint64_t outClientSocket;
    uint32_t outPeerIpNet;
    uint16_t outPeerPortHost;
    uint16_t reserved;
};

__declspec(dllexport) uint64_t NtNetSocketBind(void* hSocket, uint16_t localPortHost) noexcept {
    return NtSyscall3(0x9A, reinterpret_cast<uint64_t>(hSocket), localPortHost, 0);
}

__declspec(dllexport) uint64_t NtNetSocketListen(void* hSocket, uint32_t backlog) noexcept {
    return NtSyscall3(0x9B, reinterpret_cast<uint64_t>(hSocket), backlog, 0);
}

__declspec(dllexport) uint64_t NtNetSocketAccept(
    void* hListenSocket, void** outClientSocket, uint32_t* outPeerIpNet, uint16_t* outPeerPortHost
) noexcept {
    if (!hListenSocket || !outClientSocket) return NT_STATUS_INVALID_PARAMETER;
    NtNetAcceptReq req{reinterpret_cast<uint64_t>(hListenSocket), 0, 0, 0, 0};
    uint64_t st = NtSyscall3(0x9C, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st != NT_STATUS_SUCCESS || req.outClientSocket == 0) {
        *outClientSocket = nullptr;
        return st ? st : 0x00000103ULL; // STATUS_PENDING (no inbound connection yet)
    }
    *outClientSocket = reinterpret_cast<void*>(req.outClientSocket);
    if (outPeerIpNet) *outPeerIpNet = req.outPeerIpNet;
    if (outPeerPortHost) *outPeerPortHost = req.outPeerPortHost;
    return NT_STATUS_SUCCESS;
}

// ============================================================================
// 1d. Native NT Bare-Metal Audio DMA Syscalls (0xA0..0xA3 -> Intel AC'97 DMA)
// ============================================================================

struct NtAudioWriteReq {
    uint64_t hStream;
    uint64_t pcmBufPtr;
    uint32_t byteLength;
    int32_t  outBytesWritten;
};

__declspec(dllexport) uint64_t NtAudioQueryDevice(void* outInfoBuf, uint32_t bufLen) noexcept {
    return NtSyscall3(0xA0, reinterpret_cast<uint64_t>(outInfoBuf), bufLen, 0);
}

__declspec(dllexport) uint64_t NtAudioOpenStream(
    void** outStreamHandle, uint32_t sampleRate, uint32_t channels, uint32_t bitsPerSample
) noexcept {
    if (!outStreamHandle) return NT_STATUS_INVALID_PARAMETER;
    uint64_t h = NtSyscall3(0xA1, sampleRate, channels, bitsPerSample);
    if (h == 0) {
        *outStreamHandle = nullptr;
        return NT_STATUS_UNSUCCESSFUL;
    }
    *outStreamHandle = reinterpret_cast<void*>(h);
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) int32_t NtAudioWritePcm(void* hStream, const void* pcmBuf, uint32_t byteLen) noexcept {
    NtAudioWriteReq req{
        reinterpret_cast<uint64_t>(hStream),
        reinterpret_cast<uint64_t>(pcmBuf),
        byteLen,
        -1
    };
    uint64_t st = NtSyscall3(0xA2, reinterpret_cast<uint64_t>(&req), 0, 0);
    return (st == NT_STATUS_SUCCESS) ? req.outBytesWritten : -1;
}

__declspec(dllexport) uint64_t NtAudioCloseStream(void* hStream) noexcept {
    return NtSyscall3(0xA3, reinterpret_cast<uint64_t>(hStream), 0, 0);
}

// ============================================================================
// 2. RTL Runtime Library Functions
// ============================================================================

__declspec(dllexport) void RtlInitUnicodeString(UnicodeString* dest, const wchar_t* source) noexcept {
    if (!dest) return;
    dest->buffer = const_cast<wchar_t*>(source);
    if (!source) {
        dest->length = 0;
        dest->maximumLength = 0;
        return;
    }
    uint16_t len = 0;
    while (source[len] != L'\0') len++;
    dest->length = static_cast<uint16_t>(len * sizeof(wchar_t));
    dest->maximumLength = static_cast<uint16_t>((len + 1) * sizeof(wchar_t));
}

__declspec(dllexport) void RtlZeroMemory(void* dest, size_t length) noexcept {
    memset(dest, 0, length);
}

__declspec(dllexport) void RtlCopyMemory(void* dest, const void* src, size_t length) noexcept {
    memcpy(dest, src, length);
}

__declspec(dllexport) void RtlMoveMemory(void* dest, const void* src, size_t length) noexcept {
    memmove(dest, src, length);
}

__declspec(dllexport) bool RtlEqualUnicodeString(const UnicodeString* s1, const UnicodeString* s2, bool caseInSensitive) noexcept {
    if (!s1 || !s2) return s1 == s2;
    if (s1->length != s2->length) return false;
    size_t chars = s1->length / sizeof(wchar_t);
    for (size_t i = 0; i < chars; ++i) {
        wchar_t c1 = s1->buffer[i];
        wchar_t c2 = s2->buffer[i];
        if (caseInSensitive) {
            if (c1 >= L'A' && c1 <= L'Z') c1 += (L'a' - L'A');
            if (c2 >= L'A' && c2 <= L'Z') c2 += (L'a' - L'A');
        }
        if (c1 != c2) return false;
    }
    return true;
}

// ============================================================================
// 2b. Milestone 60: Authentic VM-Backed Coalescing NT Process & Private Heap
//     (RtlCreateHeap / RtlDestroyHeap / RtlAllocateHeap / RtlReAllocateHeap /
//      RtlFreeHeap / RtlSizeHeap / RtlValidateHeap / RtlGetProcessHeapMica)
// ============================================================================

static constexpr uint64_t RTL_HEAP_MAGIC           = 0x4D49434148454150ULL; // "MICAHEAP"
static constexpr uint64_t RTL_HEAP_SEG_MAGIC       = 0x4D49434153454731ULL; // "MICASEG1"
static constexpr uint64_t RTL_HEAP_BLK_MAGIC       = 0x4D494341424C4B31ULL; // "MICABLK1"
static constexpr uint32_t RTL_HEAP_NO_SERIALIZE    = 0x00000001u;
static constexpr uint32_t RTL_HEAP_ZERO_MEMORY     = 0x00000008u;
static constexpr uint32_t RTL_HEAP_REALLOC_INPLACE = 0x00000010u;
static constexpr uint32_t RTL_BLK_FLAG_IN_USE      = 0x00000001u;
static constexpr uint32_t RTL_BLK_FLAG_LARGE_VM    = 0x00000002u;
static constexpr size_t   RTL_HEAP_MAX_HEAPS       = 16u;
static constexpr size_t   RTL_HEAP_DEFAULT_SEG_SZ  = 65536u;
static constexpr size_t   RTL_HEAP_LARGE_THRESHOLD = 32768u;

struct alignas(16) RtlHeapBlock {
    uint64_t      magic;
    uint32_t      heapSlot;
    uint32_t      flags;
    size_t        blockSize;      // Usable payload capacity (16-byte multiple)
    size_t        requestedSize;  // Exact caller requested size
    RtlHeapBlock* prevPhysical;   // Adjacent lower block in segment (or prev large block)
    RtlHeapBlock* nextPhysical;   // Adjacent higher block in segment (or next large block)
};
static_assert((sizeof(RtlHeapBlock) & 15u) == 0u);

struct alignas(16) RtlHeapSegment {
    uint64_t        magic;
    size_t          regionSize;
    RtlHeapSegment* nextSegment;
    RtlHeapBlock*   firstBlock;
};
static_assert((sizeof(RtlHeapSegment) & 15u) == 0u);

struct RtlHeapDescriptor {
    uint64_t          magic;
    uint32_t          inUse;
    uint32_t          options;
    volatile uint32_t lock;
    uint32_t          slotIndex;
    size_t            initialSize;
    size_t            maxSize;
    RtlHeapSegment*   firstSegment;
    RtlHeapBlock*     firstLarge;
    uint32_t          allocCount;
    uint32_t          freeCount;
    uint32_t          segmentCount;
    uint32_t          coalesceCount;
    size_t            bytesCommitted;
    size_t            bytesActive;
};

static RtlHeapDescriptor s_rtlHeaps[RTL_HEAP_MAX_HEAPS]{};
static volatile uint32_t s_rtlHeapTableLock = 0u;

static inline void RtlHeapSpinAcquire(volatile uint32_t* lk) noexcept {
    while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
    }
}

static inline void RtlHeapSpinRelease(volatile uint32_t* lk) noexcept {
    __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}

static inline size_t RtlHeapAlign16(size_t n) noexcept {
    if (n < 16u) n = 16u;
    return (n + 15u) & ~size_t{15u};
}

static inline size_t RtlHeapAlign4K(size_t n) noexcept {
    return (n + 4095u) & ~size_t{4095u};
}

static inline void RtlHeapZeroBytes(void* dst, size_t n) noexcept {
    auto* p = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}

static inline void RtlHeapCopyBytes(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

static RtlHeapDescriptor* RtlHeapEnsureProcessHeap() noexcept {
    auto* h = &s_rtlHeaps[0];
    if (__atomic_load_n(&h->inUse, __ATOMIC_ACQUIRE) == 0u) {
        RtlHeapSpinAcquire(&s_rtlHeapTableLock);
        if (h->inUse == 0u) {
            h->magic          = RTL_HEAP_MAGIC;
            h->options        = 0u;
            h->lock           = 0u;
            h->slotIndex      = 0u;
            h->initialSize    = RTL_HEAP_DEFAULT_SEG_SZ;
            h->maxSize        = 0u; // Growable
            h->firstSegment   = nullptr;
            h->firstLarge     = nullptr;
            h->allocCount     = 0u;
            h->freeCount      = 0u;
            h->segmentCount   = 0u;
            h->coalesceCount  = 0u;
            h->bytesCommitted = 0u;
            h->bytesActive    = 0u;
            __atomic_store_n(&h->inUse, 1u, __ATOMIC_RELEASE);
#if defined(__x86_64__)
            uint64_t peb = 0ULL;
            __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
            if (peb >= 0x10000ULL) {
                *reinterpret_cast<void**>(peb + 0x30) = h;
            }
#endif
        }
        RtlHeapSpinRelease(&s_rtlHeapTableLock);
    }
    return h;
}

static RtlHeapDescriptor* RtlHeapResolve(void* heapHandle) noexcept {
    if (!heapHandle) return RtlHeapEnsureProcessHeap();
    auto* h = static_cast<RtlHeapDescriptor*>(heapHandle);
    uintptr_t addr = reinterpret_cast<uintptr_t>(h);
    uintptr_t lo   = reinterpret_cast<uintptr_t>(&s_rtlHeaps[0]);
    uintptr_t hi   = reinterpret_cast<uintptr_t>(&s_rtlHeaps[RTL_HEAP_MAX_HEAPS]);
    if (addr < lo || addr >= hi) return nullptr;
    if (((addr - lo) % sizeof(RtlHeapDescriptor)) != 0u) return nullptr;
    if (h->inUse == 0u || h->magic != RTL_HEAP_MAGIC) return nullptr;
    return h;
}

static RtlHeapSegment* RtlHeapMapNewSegmentUnlocked(RtlHeapDescriptor* heap, size_t minPayloadBytes) noexcept {
    size_t want = sizeof(RtlHeapSegment) + sizeof(RtlHeapBlock) + minPayloadBytes;
    if (want < RTL_HEAP_DEFAULT_SEG_SZ) want = RTL_HEAP_DEFAULT_SEG_SZ;
    if (heap->segmentCount == 0u && heap->initialSize > want) want = heap->initialSize;
    size_t regionSz = RtlHeapAlign4K(want);
    if (heap->maxSize != 0u && (heap->bytesCommitted + regionSz) > heap->maxSize) {
        return nullptr;
    }

    void* base = nullptr;
    size_t allocSz = regionSz;
    uint64_t st = NtAllocateVirtualMemory(
        reinterpret_cast<void*>(-1), &base, 0ULL, &allocSz, 0x3000u /*MEM_COMMIT|MEM_RESERVE*/, 0x04u /*PAGE_READWRITE*/
    );
    if (st != 0ULL || !base || allocSz < sizeof(RtlHeapSegment) + sizeof(RtlHeapBlock) + 16u) {
        return nullptr;
    }

    auto* seg = static_cast<RtlHeapSegment*>(base);
    auto* blk = reinterpret_cast<RtlHeapBlock*>(static_cast<uint8_t*>(base) + sizeof(RtlHeapSegment));
    seg->magic       = RTL_HEAP_SEG_MAGIC;
    seg->regionSize  = allocSz;
    seg->nextSegment = heap->firstSegment;
    seg->firstBlock  = blk;
    heap->firstSegment = seg;
    heap->segmentCount++;
    heap->bytesCommitted += allocSz;

    blk->magic         = RTL_HEAP_BLK_MAGIC;
    blk->heapSlot      = heap->slotIndex;
    blk->flags         = 0u;
    blk->blockSize     = (allocSz - sizeof(RtlHeapSegment) - sizeof(RtlHeapBlock)) & ~size_t{15u};
    blk->requestedSize = 0u;
    blk->prevPhysical  = nullptr;
    blk->nextPhysical  = nullptr;
    return seg;
}

static void* RtlHeapAllocUnlocked(RtlHeapDescriptor* heap, uint32_t flags, size_t size) noexcept {
    if (size > (SIZE_MAX - sizeof(RtlHeapBlock) - 4096u)) return nullptr;
    size_t effSize = (size == 0u) ? 1u : size;
    size_t aligned = RtlHeapAlign16(effSize);

    // Direct VM mapping for large allocations (> 32 KiB) so PFNs return immediately on HeapFree!
    if (aligned > RTL_HEAP_LARGE_THRESHOLD) {
        size_t regionSz = RtlHeapAlign4K(sizeof(RtlHeapBlock) + aligned);
        if (heap->maxSize != 0u && (heap->bytesCommitted + regionSz) > heap->maxSize) {
            return nullptr;
        }
        void* base = nullptr;
        size_t allocSz = regionSz;
        uint64_t st = NtAllocateVirtualMemory(
            reinterpret_cast<void*>(-1), &base, 0ULL, &allocSz, 0x3000u, 0x04u
        );
        if (st != 0ULL || !base) return nullptr;

        auto* blk = static_cast<RtlHeapBlock*>(base);
        blk->magic         = RTL_HEAP_BLK_MAGIC;
        blk->heapSlot      = heap->slotIndex;
        blk->flags         = RTL_BLK_FLAG_IN_USE | RTL_BLK_FLAG_LARGE_VM;
        blk->blockSize     = allocSz - sizeof(RtlHeapBlock);
        blk->requestedSize = size;
        blk->prevPhysical  = nullptr;
        blk->nextPhysical  = heap->firstLarge;
        if (heap->firstLarge) heap->firstLarge->prevPhysical = blk;
        heap->firstLarge = blk;

        heap->allocCount++;
        heap->bytesCommitted += allocSz;
        heap->bytesActive    += blk->blockSize;
        void* payload = blk + 1;
        if ((flags & RTL_HEAP_ZERO_MEMORY) != 0u) RtlHeapZeroBytes(payload, size);
        return payload;
    }

    // First-fit scan across all mapped segments
    RtlHeapBlock* chosen = nullptr;
    for (RtlHeapSegment* seg = heap->firstSegment; seg != nullptr && !chosen; seg = seg->nextSegment) {
        for (RtlHeapBlock* blk = seg->firstBlock; blk != nullptr; blk = blk->nextPhysical) {
            if (blk->magic == RTL_HEAP_BLK_MAGIC && (blk->flags & RTL_BLK_FLAG_IN_USE) == 0u && blk->blockSize >= aligned) {
                chosen = blk;
                break;
            }
        }
    }

    if (!chosen) {
        RtlHeapSegment* seg = RtlHeapMapNewSegmentUnlocked(heap, aligned);
        if (!seg) return nullptr;
        chosen = seg->firstBlock;
    }

    // Split excess tail into a fresh free boundary-tagged block
    if (chosen->blockSize >= aligned + sizeof(RtlHeapBlock) + 16u) {
        auto* tail = reinterpret_cast<RtlHeapBlock*>(
            reinterpret_cast<uint8_t*>(chosen + 1) + aligned
        );
        tail->magic         = RTL_HEAP_BLK_MAGIC;
        tail->heapSlot      = heap->slotIndex;
        tail->flags         = 0u;
        tail->blockSize     = chosen->blockSize - aligned - sizeof(RtlHeapBlock);
        tail->requestedSize = 0u;
        tail->prevPhysical  = chosen;
        tail->nextPhysical  = chosen->nextPhysical;
        if (tail->nextPhysical) tail->nextPhysical->prevPhysical = tail;
        chosen->nextPhysical = tail;
        chosen->blockSize    = aligned;
    }

    chosen->flags         = RTL_BLK_FLAG_IN_USE;
    chosen->requestedSize = size;
    heap->allocCount++;
    heap->bytesActive += chosen->blockSize;

    void* payload = chosen + 1;
    if ((flags & RTL_HEAP_ZERO_MEMORY) != 0u) {
        RtlHeapZeroBytes(payload, size);
    }
    return payload;
}

static bool RtlHeapFreeUnlocked(RtlHeapDescriptor* heap, void* baseAddress) noexcept {
    if (!baseAddress) return true;
    auto* blk = static_cast<RtlHeapBlock*>(baseAddress) - 1;
    if (blk->magic != RTL_HEAP_BLK_MAGIC || blk->heapSlot != heap->slotIndex ||
        (blk->flags & RTL_BLK_FLAG_IN_USE) == 0u) {
        return false;
    }

    if (heap->bytesActive >= blk->blockSize) heap->bytesActive -= blk->blockSize;
    else heap->bytesActive = 0u;
    heap->freeCount++;

    if ((blk->flags & RTL_BLK_FLAG_LARGE_VM) != 0u) {
        if (blk->prevPhysical) blk->prevPhysical->nextPhysical = blk->nextPhysical;
        else heap->firstLarge = blk->nextPhysical;
        if (blk->nextPhysical) blk->nextPhysical->prevPhysical = blk->prevPhysical;

        size_t regionSz = blk->blockSize + sizeof(RtlHeapBlock);
        if (heap->bytesCommitted >= regionSz) heap->bytesCommitted -= regionSz;
        else heap->bytesCommitted = 0u;
        blk->magic = 0ULL;
        blk->flags = 0u;

        void* base = blk;
        size_t freeSz = 0u;
        (void)NtFreeVirtualMemory(reinterpret_cast<void*>(-1), &base, &freeSz, 0x8000u /*MEM_RELEASE*/);
        return true;
    }

    blk->flags &= ~RTL_BLK_FLAG_IN_USE;
    blk->requestedSize = 0u;

    // Forward boundary-tag coalescing with next physical block
    RtlHeapBlock* next = blk->nextPhysical;
    if (next && next->magic == RTL_HEAP_BLK_MAGIC && (next->flags & RTL_BLK_FLAG_IN_USE) == 0u) {
        blk->blockSize += sizeof(RtlHeapBlock) + next->blockSize;
        blk->nextPhysical = next->nextPhysical;
        if (blk->nextPhysical) blk->nextPhysical->prevPhysical = blk;
        next->magic = 0ULL;
        heap->coalesceCount++;
    }

    // Backward boundary-tag coalescing with previous physical block
    RtlHeapBlock* prev = blk->prevPhysical;
    if (prev && prev->magic == RTL_HEAP_BLK_MAGIC && (prev->flags & RTL_BLK_FLAG_IN_USE) == 0u) {
        prev->blockSize += sizeof(RtlHeapBlock) + blk->blockSize;
        prev->nextPhysical = blk->nextPhysical;
        if (prev->nextPhysical) prev->nextPhysical->prevPhysical = prev;
        blk->magic = 0ULL;
        heap->coalesceCount++;
    }
    return true;
}

static void* RtlHeapReAllocUnlocked(RtlHeapDescriptor* heap, uint32_t flags, void* baseAddress, size_t size) noexcept {
    if (!baseAddress) return nullptr;
    auto* blk = static_cast<RtlHeapBlock*>(baseAddress) - 1;
    if (blk->magic != RTL_HEAP_BLK_MAGIC || blk->heapSlot != heap->slotIndex ||
        (blk->flags & RTL_BLK_FLAG_IN_USE) == 0u) {
        return nullptr;
    }

    size_t oldReq  = blk->requestedSize;
    size_t effSize = (size == 0u) ? 1u : size;
    size_t aligned = RtlHeapAlign16(effSize);

    // Case 1: Fits in existing block capacity -> update in-place
    if (aligned <= blk->blockSize) {
        if ((flags & RTL_HEAP_ZERO_MEMORY) != 0u && size > oldReq) {
            RtlHeapZeroBytes(static_cast<uint8_t*>(baseAddress) + oldReq, size - oldReq);
        }
        blk->requestedSize = size;
        return baseAddress;
    }

    // Case 2: Try absorbing adjacent free nextPhysical block in-place
    if ((blk->flags & RTL_BLK_FLAG_LARGE_VM) == 0u) {
        RtlHeapBlock* next = blk->nextPhysical;
        if (next && next->magic == RTL_HEAP_BLK_MAGIC && (next->flags & RTL_BLK_FLAG_IN_USE) == 0u) {
            size_t combined = blk->blockSize + sizeof(RtlHeapBlock) + next->blockSize;
            if (combined >= aligned) {
                size_t oldCap = blk->blockSize;
                blk->blockSize    = combined;
                blk->nextPhysical = next->nextPhysical;
                if (blk->nextPhysical) blk->nextPhysical->prevPhysical = blk;
                next->magic = 0ULL;
                heap->coalesceCount++;

                // Split leftover tail if roomy enough
                if (blk->blockSize >= aligned + sizeof(RtlHeapBlock) + 16u) {
                    auto* tail = reinterpret_cast<RtlHeapBlock*>(
                        reinterpret_cast<uint8_t*>(blk + 1) + aligned
                    );
                    tail->magic         = RTL_HEAP_BLK_MAGIC;
                    tail->heapSlot      = heap->slotIndex;
                    tail->flags         = 0u;
                    tail->blockSize     = blk->blockSize - aligned - sizeof(RtlHeapBlock);
                    tail->requestedSize = 0u;
                    tail->prevPhysical  = blk;
                    tail->nextPhysical  = blk->nextPhysical;
                    if (tail->nextPhysical) tail->nextPhysical->prevPhysical = tail;
                    blk->nextPhysical = tail;
                    blk->blockSize    = aligned;
                }
                heap->bytesActive += (blk->blockSize - oldCap);
                if ((flags & RTL_HEAP_ZERO_MEMORY) != 0u && size > oldReq) {
                    RtlHeapZeroBytes(static_cast<uint8_t*>(baseAddress) + oldReq, size - oldReq);
                }
                blk->requestedSize = size;
                return baseAddress;
            }
        }
    }

    // Case 3: Caller forbade moving
    if ((flags & RTL_HEAP_REALLOC_INPLACE) != 0u) {
        return nullptr;
    }

    // Case 4: Allocate fresh block, copy old contents, release old block
    void* fresh = RtlHeapAllocUnlocked(heap, flags & ~RTL_HEAP_ZERO_MEMORY, size);
    if (!fresh) return nullptr;
    size_t copyLen = (oldReq < size) ? oldReq : size;
    RtlHeapCopyBytes(fresh, baseAddress, copyLen);
    if ((flags & RTL_HEAP_ZERO_MEMORY) != 0u && size > copyLen) {
        RtlHeapZeroBytes(static_cast<uint8_t*>(fresh) + copyLen, size - copyLen);
    }
    (void)RtlHeapFreeUnlocked(heap, baseAddress);
    return fresh;
}

static bool RtlHeapValidateUnlocked(const RtlHeapDescriptor* heap, const void* memPtr) noexcept {
    if (!heap || heap->magic != RTL_HEAP_MAGIC || heap->inUse == 0u) return false;
    bool foundMem = (memPtr == nullptr);
    for (const RtlHeapSegment* seg = heap->firstSegment; seg != nullptr; seg = seg->nextSegment) {
        if (seg->magic != RTL_HEAP_SEG_MAGIC || seg->regionSize < sizeof(RtlHeapSegment) + sizeof(RtlHeapBlock)) {
            return false;
        }
        const RtlHeapBlock* prev = nullptr;
        uint32_t guard = 0u;
        for (const RtlHeapBlock* blk = seg->firstBlock; blk != nullptr; blk = blk->nextPhysical) {
            if (++guard > 16384u) return false;
            if (blk->magic != RTL_HEAP_BLK_MAGIC || blk->heapSlot != heap->slotIndex) return false;
            if (blk->prevPhysical != prev) return false;
            if (memPtr != nullptr && static_cast<const void*>(blk + 1) == memPtr) {
                if ((blk->flags & RTL_BLK_FLAG_IN_USE) == 0u) return false;
                foundMem = true;
            }
            prev = blk;
        }
    }
    const RtlHeapBlock* prevL = nullptr;
    uint32_t lguard = 0u;
    for (const RtlHeapBlock* blk = heap->firstLarge; blk != nullptr; blk = blk->nextPhysical) {
        if (++lguard > 4096u) return false;
        if (blk->magic != RTL_HEAP_BLK_MAGIC || blk->heapSlot != heap->slotIndex) return false;
        if ((blk->flags & (RTL_BLK_FLAG_IN_USE | RTL_BLK_FLAG_LARGE_VM)) != (RTL_BLK_FLAG_IN_USE | RTL_BLK_FLAG_LARGE_VM)) {
            return false;
        }
        if (blk->prevPhysical != prevL) return false;
        if (memPtr != nullptr && static_cast<const void*>(blk + 1) == memPtr) foundMem = true;
        prevL = blk;
    }
    return foundMem;
}

__declspec(dllexport) void* RtlGetProcessHeapMica() noexcept {
    return RtlHeapEnsureProcessHeap();
}

__declspec(dllexport) void* RtlCreateHeap(
    uint32_t flags,
    void* /*heapBase*/,
    size_t reserveSize,
    size_t commitSize,
    void* /*lock*/,
    void* /*parameters*/
) noexcept {
    RtlHeapEnsureProcessHeap();
    RtlHeapSpinAcquire(&s_rtlHeapTableLock);
    RtlHeapDescriptor* h = nullptr;
    for (uint32_t i = 1u; i < RTL_HEAP_MAX_HEAPS; ++i) {
        if (s_rtlHeaps[i].inUse == 0u) {
            h = &s_rtlHeaps[i];
            h->magic          = RTL_HEAP_MAGIC;
            h->options        = flags;
            h->lock           = 0u;
            h->slotIndex      = i;
            h->initialSize    = (commitSize > 0u) ? RtlHeapAlign4K(commitSize) : RTL_HEAP_DEFAULT_SEG_SZ;
            h->maxSize        = (reserveSize > 0u) ? RtlHeapAlign4K(reserveSize) : 0u;
            if (h->maxSize != 0u && h->maxSize < h->initialSize) h->maxSize = h->initialSize;
            h->firstSegment   = nullptr;
            h->firstLarge     = nullptr;
            h->allocCount     = 0u;
            h->freeCount      = 0u;
            h->segmentCount   = 0u;
            h->coalesceCount  = 0u;
            h->bytesCommitted = 0u;
            h->bytesActive    = 0u;
            __atomic_store_n(&h->inUse, 1u, __ATOMIC_RELEASE);
            break;
        }
    }
    RtlHeapSpinRelease(&s_rtlHeapTableLock);
    if (!h) return nullptr;
    if (commitSize > 0u) {
        if (!RtlHeapMapNewSegmentUnlocked(h, commitSize)) {
            h->inUse = 0u;
            h->magic = 0ULL;
            return nullptr;
        }
    }
    return h;
}

__declspec(dllexport) void* RtlDestroyHeap(void* heapHandle) noexcept {
    auto* h = RtlHeapResolve(heapHandle);
    if (!h || h->slotIndex == 0u) return heapHandle; // Cannot destroy default Process Heap!

    RtlHeapSpinAcquire(&h->lock);
    // Release every direct large VM allocation back to Mm
    RtlHeapBlock* lb = h->firstLarge;
    h->firstLarge = nullptr;
    while (lb) {
        RtlHeapBlock* nxt = lb->nextPhysical;
        lb->magic = 0ULL;
        void* base = lb;
        size_t sz = 0u;
        (void)NtFreeVirtualMemory(reinterpret_cast<void*>(-1), &base, &sz, 0x8000u);
        lb = nxt;
    }
    // Release every mapped segment back to Mm
    RtlHeapSegment* seg = h->firstSegment;
    h->firstSegment = nullptr;
    while (seg) {
        RtlHeapSegment* nxt = seg->nextSegment;
        seg->magic = 0ULL;
        void* base = seg;
        size_t sz = 0u;
        (void)NtFreeVirtualMemory(reinterpret_cast<void*>(-1), &base, &sz, 0x8000u);
        seg = nxt;
    }
    h->bytesCommitted = 0u;
    h->bytesActive    = 0u;
    h->segmentCount   = 0u;
    h->magic          = 0ULL;
    __atomic_store_n(&h->inUse, 0u, __ATOMIC_RELEASE);
    RtlHeapSpinRelease(&h->lock);
    return nullptr; // NT spec: RtlDestroyHeap returns NULL on success!
}

__declspec(dllexport) void* RtlAllocateHeap(void* heapHandle, uint32_t flags, size_t size) noexcept {
    auto* h = RtlHeapResolve(heapHandle);
    if (!h) return nullptr;
    bool serialize = ((flags | h->options) & RTL_HEAP_NO_SERIALIZE) == 0u;
    if (serialize) RtlHeapSpinAcquire(&h->lock);
    void* ptr = RtlHeapAllocUnlocked(h, flags | h->options, size);
    if (serialize) RtlHeapSpinRelease(&h->lock);
    return ptr;
}

__declspec(dllexport) void* RtlReAllocateHeap(void* heapHandle, uint32_t flags, void* baseAddress, size_t size) noexcept {
    auto* h = RtlHeapResolve(heapHandle);
    if (!h) return nullptr;
    bool serialize = ((flags | h->options) & RTL_HEAP_NO_SERIALIZE) == 0u;
    if (serialize) RtlHeapSpinAcquire(&h->lock);
    void* ptr = RtlHeapReAllocUnlocked(h, flags | h->options, baseAddress, size);
    if (serialize) RtlHeapSpinRelease(&h->lock);
    return ptr;
}

__declspec(dllexport) bool RtlFreeHeap(void* heapHandle, uint32_t flags, void* baseAddress) noexcept {
    auto* h = RtlHeapResolve(heapHandle);
    if (!h) return false;
    bool serialize = ((flags | h->options) & RTL_HEAP_NO_SERIALIZE) == 0u;
    if (serialize) RtlHeapSpinAcquire(&h->lock);
    bool ok = RtlHeapFreeUnlocked(h, baseAddress);
    if (serialize) RtlHeapSpinRelease(&h->lock);
    return ok;
}

__declspec(dllexport) size_t RtlSizeHeap(void* heapHandle, uint32_t flags, const void* baseAddress) noexcept {
    auto* h = RtlHeapResolve(heapHandle);
    if (!h || !baseAddress) return ~size_t{0u};
    bool serialize = ((flags | h->options) & RTL_HEAP_NO_SERIALIZE) == 0u;
    if (serialize) RtlHeapSpinAcquire(&h->lock);
    auto* blk = static_cast<const RtlHeapBlock*>(baseAddress) - 1;
    size_t res = ~size_t{0u};
    if (blk->magic == RTL_HEAP_BLK_MAGIC && blk->heapSlot == h->slotIndex &&
        (blk->flags & RTL_BLK_FLAG_IN_USE) != 0u) {
        res = blk->requestedSize;
    }
    if (serialize) RtlHeapSpinRelease(&h->lock);
    return res;
}

__declspec(dllexport) uint32_t RtlValidateHeap(void* heapHandle, uint32_t flags, const void* baseAddress) noexcept {
    auto* h = RtlHeapResolve(heapHandle);
    if (!h) return 0u;
    bool serialize = ((flags | h->options) & RTL_HEAP_NO_SERIALIZE) == 0u;
    if (serialize) RtlHeapSpinAcquire(&h->lock);
    bool ok = RtlHeapValidateUnlocked(h, baseAddress);
    if (serialize) RtlHeapSpinRelease(&h->lock);
    return ok ? 1u : 0u;
}

__declspec(dllexport) uint32_t RtlQueryHeapStatsMica(
    void* heapHandle,
    uint32_t* outAllocCount,
    uint32_t* outFreeCount,
    uint32_t* outCoalesceCount,
    uint32_t* outSegmentCount
) noexcept {
    auto* h = RtlHeapResolve(heapHandle);
    if (!h) return 0u;
    RtlHeapSpinAcquire(&h->lock);
    if (outAllocCount)    *outAllocCount    = h->allocCount;
    if (outFreeCount)     *outFreeCount     = h->freeCount;
    if (outCoalesceCount) *outCoalesceCount = h->coalesceCount;
    if (outSegmentCount)  *outSegmentCount  = h->segmentCount;
    RtlHeapSpinRelease(&h->lock);
    return 1u;
}

struct RtlOsVersionInfoW {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    uint16_t szCSDVersion[128];
};

__declspec(dllexport) void* RtlGetCurrentPeb() noexcept {
    uint64_t peb = 0ULL;
#if defined(__x86_64__)
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
#endif
    return reinterpret_cast<void*>(peb);
}

__declspec(dllexport) uint64_t RtlGetVersion(void* lpVersionInformation) noexcept {
    if (!lpVersionInformation) return 0xC000000DULL; // STATUS_INVALID_PARAMETER
    auto* vi = static_cast<RtlOsVersionInfoW*>(lpVersionInformation);
    vi->dwMajorVersion  = 10u;
    vi->dwMinorVersion  = 0u;
    vi->dwBuildNumber   = 26100u;
    vi->dwPlatformId    = 2u; // VER_PLATFORM_WIN32_NT
    vi->szCSDVersion[0] = 0u;
    return 0ULL; // STATUS_SUCCESS
}

// ============================================================================
// 3. Native PE32+ Runtime Loader (LdrInitializeThunk / LdrLoadDll / LdrUnloadDll /
//    LdrGetDllHandle / LdrGetProcedureAddress w/ Ordinal + Forwarded Export Support)
// ============================================================================

static inline micant::abi::MicaPebLdrTable* NtGetPebLdrTable() noexcept {
#if defined(__x86_64__)
    uint64_t peb = 0ULL;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    if (peb != 0ULL) {
        auto* tbl = reinterpret_cast<micant::abi::MicaPebLdrTable*>(peb + micant::abi::MICA_PEB_LDR_TABLE_OFFSET);
        if (tbl->magic == micant::abi::MICA_PEB_LDR_MAGIC) return tbl;
    }
#endif
    return nullptr;
}

using LdrDllMainFn     = bool (*)(void*, uint32_t, void*) noexcept;
using LdrTlsCallbackFn = void (*)(void*, uint32_t, void*) noexcept;

static void LdrInvokeModuleTlsCallbacks(uint64_t imageBase, uint32_t sizeOfImage) noexcept {
    if (imageBase == 0ULL || sizeOfImage < 0x100u) return;
    const auto* base = reinterpret_cast<const uint8_t*>(imageBase);
    if (base[0] != 'M' || base[1] != 'Z') return;
    uint32_t peOff = *reinterpret_cast<const uint32_t*>(base + 0x3C);
    if (peOff + 0x108u > sizeOfImage) return;
    if (*reinterpret_cast<const uint32_t*>(base + peOff) != 0x00004550u) return;
    // PE32+ OptionalHeader starts at peOff+24; DataDirectory[9] (TLS) is at +112 + 9*8 = +184 -> peOff+208
    uint32_t tlsRva = *reinterpret_cast<const uint32_t*>(base + peOff + 24u + 112u + 9u * 8u);
    if (tlsRva == 0u || tlsRva + 40u > sizeOfImage) return;
    // IMAGE_TLS_DIRECTORY64.AddressOfCallBacks is at offset +24
    uint64_t cbArrayVa = *reinterpret_cast<const uint64_t*>(base + tlsRva + 24u);
    if (cbArrayVa < imageBase || cbArrayVa + 8u > imageBase + sizeOfImage) return;
    const auto* cbs = reinterpret_cast<const LdrTlsCallbackFn*>(cbArrayVa);
    for (uint32_t k = 0u; k < 16u && cbs[k] != nullptr; ++k) {
        cbs[k](reinterpret_cast<void*>(imageBase), micant::abi::MICA_DLL_PROCESS_ATTACH, nullptr);
    }
}

__declspec(dllexport) void LdrInitializeThunk() noexcept {
    auto* tbl = NtGetPebLdrTable();
    if (!tbl || tbl->count == 0u) {
        (void)NtSyscall3(0x01, ~0ULL, 0xC0000135ULL, 0);
        return;
    }
    uint32_t cnt = tbl->count;
    if (cnt > micant::abi::MICA_PEB_LDR_MAX_MODULES) cnt = micant::abi::MICA_PEB_LDR_MAX_MODULES;

    // 1. Run TLS callbacks & DllMain(DLL_PROCESS_ATTACH) bottom-up (dependencies before dependents, e.g. kernel32/ucrtbase before python314.dll!)
    for (uint32_t i = cnt; i > 1u; --i) {
        auto& e = tbl->entries[i - 1u];
        if (e.imageBase != 0ULL && (e.flags & micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED) == 0u) {
            e.flags |= micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED;
            if ((e.flags & micant::abi::MICA_LDR_FLAG_HAS_TLS) != 0u) {
                LdrInvokeModuleTlsCallbacks(e.imageBase, e.sizeOfImage);
            }
            if (e.entryPointVa != 0ULL) {
                auto dllMain = reinterpret_cast<LdrDllMainFn>(e.entryPointVa);
                (void)dllMain(reinterpret_cast<void*>(e.imageBase), micant::abi::MICA_DLL_PROCESS_ATTACH, nullptr);
            }
        }
    }

    // 2. Execute authentic PE32+ Static TLS Callbacks (IMAGE_DIRECTORY_ENTRY_TLS) BEFORE EXE entry!
    uint64_t exeBase = tbl->entries[0].imageBase;
    uint64_t exeEntry = tbl->entries[0].entryPointVa;
    if (tbl->reserved != 0ULL) {
        const auto* cbs = reinterpret_cast<const LdrTlsCallbackFn*>(tbl->reserved);
        for (uint32_t k = 0u; k < 16u && cbs[k] != nullptr; ++k) {
            cbs[k](reinterpret_cast<void*>(exeBase), micant::abi::MICA_DLL_PROCESS_ATTACH, nullptr);
        }
    }

    // 3. Transfer control to the real PE32+ EXE Entry Point!
    if (exeEntry != 0ULL) {
        auto mainFn = reinterpret_cast<void (*)()>(exeEntry);
        mainFn();
    }
    (void)NtSyscall3(0x01, ~0ULL, 0ULL, 0);
}

__declspec(dllexport) uint64_t LdrLoadDll(
    const wchar_t* /*pathToFile*/,
    uint32_t /*flags*/,
    UnicodeString* moduleFileName,
    void** outModuleHandle
) noexcept {
    if (!moduleFileName || !moduleFileName->buffer || !outModuleHandle) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t baseVa = NtSyscall3(0x60, reinterpret_cast<uint64_t>(moduleFileName->buffer), 0, 0);
    if (baseVa == 0) {
        *outModuleHandle = nullptr;
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *outModuleHandle = reinterpret_cast<void*>(baseVa);

    // Invoke authentic DllMain(DLL_PROCESS_ATTACH) once on first dynamic attach!
    if (auto* tbl = NtGetPebLdrTable()) {
        uint32_t cnt = tbl->count;
        if (cnt > micant::abi::MICA_PEB_LDR_MAX_MODULES) cnt = micant::abi::MICA_PEB_LDR_MAX_MODULES;
        for (uint32_t i = 1u; i < cnt; ++i) {
            auto& e = tbl->entries[i];
            if (e.imageBase == baseVa) {
                if (e.entryPointVa != 0ULL && (e.flags & micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED) == 0u) {
                    e.flags |= micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED;
                    auto dllMain = reinterpret_cast<LdrDllMainFn>(e.entryPointVa);
                    (void)dllMain(reinterpret_cast<void*>(baseVa), micant::abi::MICA_DLL_PROCESS_ATTACH, nullptr);
                }
                break;
            }
        }
    }
    return NT_STATUS_SUCCESS;
}

__declspec(dllexport) uint64_t LdrUnloadDll(void* moduleHandle) noexcept {
    if (!moduleHandle) return NT_STATUS_INVALID_PARAMETER;
    uint64_t baseVa = reinterpret_cast<uint64_t>(moduleHandle);
    auto* tbl = NtGetPebLdrTable();
    if (!tbl) return NT_STATUS_UNSUCCESSFUL;

    uint32_t cnt = tbl->count;
    if (cnt > micant::abi::MICA_PEB_LDR_MAX_MODULES) cnt = micant::abi::MICA_PEB_LDR_MAX_MODULES;
    for (uint32_t i = 1u; i < cnt; ++i) {
        auto& e = tbl->entries[i];
        if (e.imageBase != baseVa) continue;
        uint32_t loadCnt = (e.flags >> micant::abi::MICA_LDR_LOADCOUNT_SHIFT) & 0xFFFFu;
        if (loadCnt == micant::abi::MICA_LDR_LOADCOUNT_PINNED) {
            return NT_STATUS_SUCCESS; // Static load-time DLL stays pinned
        }
        if (loadCnt > 1u) {
            return NtSyscall3(0xD8, baseVa, 0, 0); // Decrement refcount only
        }
        // Final refcount reaching 0 -> invoke DllMain(DLL_PROCESS_DETACH) while still mapped!
        if (e.entryPointVa != 0ULL && (e.flags & micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED) != 0u) {
            e.flags &= ~micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED;
            auto dllMain = reinterpret_cast<LdrDllMainFn>(e.entryPointVa);
            (void)dllMain(moduleHandle, micant::abi::MICA_DLL_PROCESS_DETACH, nullptr);
        }
        return NtSyscall3(0xD8, baseVa, 1, 0);
    }
    return NT_STATUS_OBJECT_NAME_NOT_FOUND;
}

__declspec(dllexport) uint64_t LdrGetDllHandle(
    const wchar_t* /*dllPath*/,
    uint32_t* /*dllCharacteristics*/,
    UnicodeString* dllName,
    void** outModuleHandle
) noexcept {
    if (!dllName || !dllName->buffer || !outModuleHandle) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t baseVa = NtSyscall3(0x60, reinterpret_cast<uint64_t>(dllName->buffer), 1, 0);
    if (baseVa == 0) {
        *outModuleHandle = nullptr;
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *outModuleHandle = reinterpret_cast<void*>(baseVa);
    return NT_STATUS_SUCCESS;
}

static uint64_t LdrGetProcedureAddressDepth(
    void* moduleBase,
    const char* procedureName,
    uint32_t ordinal,
    void** outProcedureAddress,
    uint32_t hopDepth
) noexcept {
    if (!moduleBase || !outProcedureAddress || hopDepth >= 8u) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    *outProcedureAddress = nullptr;

    // Support Win32 MAKEINTRESOURCEA(ord) passed via procedureName!
    uintptr_t rawPtr = reinterpret_cast<uintptr_t>(procedureName);
    if (ordinal == 0u && rawPtr != 0u && rawPtr <= 0xFFFFu) {
        ordinal       = static_cast<uint32_t>(rawPtr);
        procedureName = nullptr;
    }
    if (ordinal == 0u && !procedureName) return NT_STATUS_INVALID_PARAMETER;

    const auto* base = static_cast<const uint8_t*>(moduleBase);
    uint16_t mz = *reinterpret_cast<const uint16_t*>(base);
    if (mz != 0x5A4Du) return NT_STATUS_UNSUCCESSFUL;

    int32_t lfanew = *reinterpret_cast<const int32_t*>(base + 0x3C);
    if (lfanew <= 0 || lfanew > 0x10000) return NT_STATUS_UNSUCCESSFUL;

    uint32_t peSig = *reinterpret_cast<const uint32_t*>(base + lfanew);
    if (peSig != 0x00004550u) return NT_STATUS_UNSUCCESSFUL;

    uint16_t optMagic = *reinterpret_cast<const uint16_t*>(base + lfanew + 24);
    if (optMagic != 0x020Bu) return NT_STATUS_UNSUCCESSFUL;

    uint32_t exportRva  = *reinterpret_cast<const uint32_t*>(base + lfanew + 24 + 112);
    uint32_t exportSize = *reinterpret_cast<const uint32_t*>(base + lfanew + 24 + 116);
    if (exportRva == 0) return NT_STATUS_OBJECT_NAME_NOT_FOUND;

    struct PeExportDir {
        uint32_t characteristics;
        uint32_t timeDateStamp;
        uint16_t majorVersion;
        uint16_t minorVersion;
        uint32_t name;
        uint32_t base;
        uint32_t numberOfFunctions;
        uint32_t numberOfNames;
        uint32_t addressOfFunctions;
        uint32_t addressOfNames;
        uint32_t addressOfNameOrdinals;
    };

    const auto* exp = reinterpret_cast<const PeExportDir*>(base + exportRva);
    if (exp->addressOfFunctions == 0 || exp->numberOfFunctions == 0) {
        return NT_STATUS_OBJECT_NAME_NOT_FOUND;
    }

    const auto* funcs = reinterpret_cast<const uint32_t*>(base + exp->addressOfFunctions);
    uint32_t fnRva = 0u;

    if (ordinal != 0u) {
        if (ordinal < exp->base) return NT_STATUS_OBJECT_NAME_NOT_FOUND;
        uint32_t idx = ordinal - exp->base;
        if (idx >= exp->numberOfFunctions) return NT_STATUS_OBJECT_NAME_NOT_FOUND;
        fnRva = funcs[idx];
    } else {
        if (exp->numberOfNames == 0 || exp->addressOfNames == 0 || exp->addressOfNameOrdinals == 0) {
            return NT_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        const auto* names = reinterpret_cast<const uint32_t*>(base + exp->addressOfNames);
        const auto* ords  = reinterpret_cast<const uint16_t*>(base + exp->addressOfNameOrdinals);
        for (uint32_t i = 0; i < exp->numberOfNames; ++i) {
            const char* cand = reinterpret_cast<const char*>(base + names[i]);
            size_t k = 0;
            while (cand[k] && procedureName[k] && cand[k] == procedureName[k]) ++k;
            if (cand[k] == '\0' && procedureName[k] == '\0') {
                uint16_t ordIdx = ords[i];
                if (ordIdx >= exp->numberOfFunctions) return NT_STATUS_OBJECT_NAME_NOT_FOUND;
                fnRva = funcs[ordIdx];
                break;
            }
        }
    }

    if (fnRva == 0u) return NT_STATUS_OBJECT_NAME_NOT_FOUND;

    // Authentic PE32+ Forwarded Export resolution ("TARGETDLL.FuncName" or "TARGETDLL.#Ordinal")!
    if (exportSize != 0u && fnRva >= exportRva && fnRva < exportRva + exportSize) {
        const char* fwd = reinterpret_cast<const char*>(base + fnRva);
        const char* dot = nullptr;
        for (const char* p = fwd; *p; ++p) {
            if (*p == '.') { dot = p; break; }
        }
        if (!dot || dot == fwd || dot[1] == '\0') return NT_STATUS_OBJECT_NAME_NOT_FOUND;
        wchar_t dllW[64]{};
        size_t n = static_cast<size_t>(dot - fwd);
        if (n + 5 >= 64) return NT_STATUS_OBJECT_NAME_NOT_FOUND;
        for (size_t i = 0; i < n; ++i) dllW[i] = static_cast<wchar_t>(static_cast<unsigned char>(fwd[i]));
        auto lowW = [](wchar_t c) noexcept -> wchar_t { return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c; };
        bool hasDll = (n >= 4 && lowW(dllW[n - 4]) == L'.' && lowW(dllW[n - 3]) == L'd' &&
                       lowW(dllW[n - 2]) == L'l' && lowW(dllW[n - 1]) == L'l');
        if (!hasDll) {
            dllW[n++] = L'.'; dllW[n++] = L'd'; dllW[n++] = L'l'; dllW[n++] = L'l';
        }
        dllW[n] = L'\0';
        UnicodeString uDll{static_cast<uint16_t>(n * 2), static_cast<uint16_t>((n + 1) * 2), dllW};
        void* targetMod = nullptr;
        if (LdrLoadDll(nullptr, 0, &uDll, &targetMod) != NT_STATUS_SUCCESS || !targetMod) {
            return NT_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        const char* sym = dot + 1;
        if (sym[0] == '#') {
            uint32_t fwdOrd = 0u;
            for (const char* q = sym + 1; *q >= '0' && *q <= '9'; ++q) {
                fwdOrd = fwdOrd * 10u + static_cast<uint32_t>(*q - '0');
            }
            return LdrGetProcedureAddressDepth(targetMod, nullptr, fwdOrd, outProcedureAddress, hopDepth + 1u);
        }
        return LdrGetProcedureAddressDepth(targetMod, sym, 0u, outProcedureAddress, hopDepth + 1u);
    }

    *outProcedureAddress = const_cast<uint8_t*>(base + fnRva);
    return NT_STATUS_SUCCESS;
}

// Pure Ring-3 PE32+ Export Directory Table (EAT) walker (Name + Ordinal + Forwarded Exports)!
__declspec(dllexport) uint64_t LdrGetProcedureAddress(
    void* moduleBase,
    const char* procedureName,
    uint32_t ordinal,
    void** outProcedureAddress
) noexcept {
    return LdrGetProcedureAddressDepth(moduleBase, procedureName, ordinal, outProcedureAddress, 0u);
}

// ============================================================================
// 4. Runtime Kernel Driver Loading & Device I/O (SSNs 0x7A, 0x7B)
// ============================================================================

__declspec(dllexport) uint64_t NtLoadDriver(const char* ntfsPath, const char* shortName) noexcept {
    if (!ntfsPath) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7A, reinterpret_cast<uint64_t>(ntfsPath), reinterpret_cast<uint64_t>(shortName), 0);
}

__declspec(dllexport) uint64_t NtDeviceIoControlFile(void* reqStruct) noexcept {
    if (!reqStruct) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7B, reinterpret_cast<uint64_t>(reqStruct), 0, 0);
}

__declspec(dllexport) uint64_t NtUnloadDriver(const char* driverName) noexcept {
    if (!driverName) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7C, reinterpret_cast<uint64_t>(driverName), 0, 0);
}

// ============================================================================
// 5. Hardware Performance Counter, HAL Security Telemetry & NT Exception Dispatch
//    (SSNs 0x31, 0x43, 0x44, 0x7D)
// ============================================================================

using VectoredHandlerFn = int32_t (*)(micant::abi::MicaExceptionPointers*);
static constexpr size_t MAX_VEH_HANDLERS = 8;
static VectoredHandlerFn s_vehHandlers[MAX_VEH_HANDLERS]{};

__declspec(dllexport) uint64_t NtQueryPerformanceCounter(
    uint64_t* performanceCounter,
    uint64_t* performanceFrequency
) noexcept {
    if (!performanceCounter) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaPerfCounterOut out{};
    uint64_t st = NtSyscall3(0x31, reinterpret_cast<uint64_t>(&out), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *performanceCounter = out.counter;
        if (performanceFrequency) *performanceFrequency = out.frequency;
    }
    return st;
}

__declspec(dllexport) uint64_t NtQueryHalSecurityInfo(void* infoBuf, uint32_t infoLen) noexcept {
    if (!infoBuf || infoLen < sizeof(micant::abi::MicaHalSecurityInfo)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7D, reinterpret_cast<uint64_t>(infoBuf), infoLen, 0);
}

__declspec(dllexport) uint64_t NtContinue(void* contextRecord, uint32_t testAlert) noexcept {
    if (!contextRecord) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x43, reinterpret_cast<uint64_t>(contextRecord), testAlert, 0);
}

__declspec(dllexport) uint64_t NtRaiseException(
    micant::abi::MicaExceptionRecord* excRec,
    micant::abi::MicaContext64* ctxRec,
    uint32_t firstChance
) noexcept {
    micant::abi::MicaRaiseExceptionReq req{};
    req.exceptionRecordVa = reinterpret_cast<uint64_t>(excRec);
    req.contextRecordVa   = reinterpret_cast<uint64_t>(ctxRec);
    req.firstChance       = firstChance;
    return NtSyscall3(0x45, reinterpret_cast<uint64_t>(&req), 0, 0);
}

// ============================================================================
// 5b. Milestone 40: Authentic PE32+ .pdata / .xdata x64 SEH Unwind Engine
//     (RtlCaptureContext, RtlRestoreContext, RtlAddFunctionTable,
//      RtlLookupFunctionEntry, RtlVirtualUnwind, RtlUnwindEx,
//      __C_specific_handler, RtlDispatchException, RtlRaiseException)
// ============================================================================

static_assert(__builtin_offsetof(micant::abi::MicaContext64, contextFlags) == 0x30);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, segCs)        == 0x38);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, segSs)        == 0x42);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rflags)       == 0x44);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rax)          == 0x78);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rcx)          == 0x80);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rdx)          == 0x88);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rbx)          == 0x90);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rsp)          == 0x98);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rbp)          == 0xA0);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rsi)          == 0xA8);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rdi)          == 0xB0);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r8)           == 0xB8);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r9)           == 0xC0);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r10)          == 0xC8);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r11)          == 0xD0);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r12)          == 0xD8);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r13)          == 0xE0);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r14)          == 0xE8);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, r15)          == 0xF0);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, rip)          == 0xF8);
static_assert(__builtin_offsetof(micant::abi::MicaContext64, fltSave)      == 0x100);

static inline uint64_t* SehContextRegPtr(micant::abi::MicaContext64* ctx, uint8_t regIdx) noexcept {
    switch (regIdx & 0x0Fu) {
        case 0:  return &ctx->rax;
        case 1:  return &ctx->rcx;
        case 2:  return &ctx->rdx;
        case 3:  return &ctx->rbx;
        case 4:  return &ctx->rsp;
        case 5:  return &ctx->rbp;
        case 6:  return &ctx->rsi;
        case 7:  return &ctx->rdi;
        case 8:  return &ctx->r8;
        case 9:  return &ctx->r9;
        case 10: return &ctx->r10;
        case 11: return &ctx->r11;
        case 12: return &ctx->r12;
        case 13: return &ctx->r13;
        case 14: return &ctx->r14;
        case 15: return &ctx->r15;
        default: return &ctx->rax;
    }
}

static inline uint64_t SehReadPebVa() noexcept {
#if defined(__x86_64__)
    uint64_t peb = 0;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    return peb;
#else
    return 0;
#endif
}

struct DynamicFuncTableSlot {
    bool                                    inUse;
    const micant::abi::MicaRuntimeFunction* funcTable;
    uint32_t                                entryCount;
    uint64_t                                baseAddress;
};

static constexpr size_t MAX_DYNAMIC_FUNC_TABLES = 16;
static DynamicFuncTableSlot s_dynFuncTables[MAX_DYNAMIC_FUNC_TABLES]{};

__declspec(dllexport) __attribute__((naked)) void RtlCaptureContext(micant::abi::MicaContext64* /*ctx*/) noexcept {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "movq $0, 0x00(%rcx)\n\t"
        "movq $0, 0x08(%rcx)\n\t"
        "movq $0, 0x10(%rcx)\n\t"
        "movq $0, 0x18(%rcx)\n\t"
        "movq $0, 0x20(%rcx)\n\t"
        "movq $0, 0x28(%rcx)\n\t"
        "movl $0x0010000B, 0x30(%rcx)\n\t"
        "movl $0x00001F80, 0x34(%rcx)\n\t"
        "movw $0x0033, 0x38(%rcx)\n\t"
        "movw $0x002B, 0x3A(%rcx)\n\t"
        "movw $0x002B, 0x3C(%rcx)\n\t"
        "movw $0x002B, 0x3E(%rcx)\n\t"
        "movw $0x002B, 0x40(%rcx)\n\t"
        "movw $0x002B, 0x42(%rcx)\n\t"
        "movq %rax, 0x78(%rcx)\n\t"
        "movq %rcx, 0x80(%rcx)\n\t"
        "movq %rdx, 0x88(%rcx)\n\t"
        "movq %rbx, 0x90(%rcx)\n\t"
        "leaq 8(%rsp), %rax\n\t"
        "movq %rax, 0x98(%rcx)\n\t"
        "movq %rbp, 0xA0(%rcx)\n\t"
        "movq %rsi, 0xA8(%rcx)\n\t"
        "movq %rdi, 0xB0(%rcx)\n\t"
        "movq %r8,  0xB8(%rcx)\n\t"
        "movq %r9,  0xC0(%rcx)\n\t"
        "movq %r10, 0xC8(%rcx)\n\t"
        "movq %r11, 0xD0(%rcx)\n\t"
        "movq %r12, 0xD8(%rcx)\n\t"
        "movq %r13, 0xE0(%rcx)\n\t"
        "movq %r14, 0xE8(%rcx)\n\t"
        "movq %r15, 0xF0(%rcx)\n\t"
        "movq (%rsp), %rax\n\t"
        "movq %rax, 0xF8(%rcx)\n\t"
        "pushfq\n\t"
        "popq %rax\n\t"
        "movl %eax, 0x44(%rcx)\n\t"
        "movdqu %xmm6,  0x200(%rcx)\n\t"
        "movdqu %xmm7,  0x210(%rcx)\n\t"
        "movdqu %xmm8,  0x220(%rcx)\n\t"
        "movdqu %xmm9,  0x230(%rcx)\n\t"
        "movdqu %xmm10, 0x240(%rcx)\n\t"
        "movdqu %xmm11, 0x250(%rcx)\n\t"
        "movdqu %xmm12, 0x260(%rcx)\n\t"
        "movdqu %xmm13, 0x270(%rcx)\n\t"
        "movdqu %xmm14, 0x280(%rcx)\n\t"
        "movdqu %xmm15, 0x290(%rcx)\n\t"
        "movq 0x78(%rcx), %rax\n\t"
        "retq\n\t"
    );
#endif
}

__declspec(dllexport) void RtlRestoreContext(
    micant::abi::MicaContext64* ctx,
    micant::abi::MicaExceptionRecord* /*excRec*/
) noexcept {
    if (!ctx) return;
    // Restore atomically through Ring-0 NtContinue (0x43) so inUserException is cleared
    // on hardware exception recoveries and all 16 GPRs + RSP + RIP + RFLAGS are restored cleanly.
    NtContinue(ctx, 0);
}

__declspec(dllexport) uint32_t RtlAddFunctionTable(
    const micant::abi::MicaRuntimeFunction* functionTable,
    uint32_t entryCount,
    uint64_t baseAddress
) noexcept {
    if (!functionTable || entryCount == 0 || baseAddress == 0) return 0u;
    for (size_t i = 0; i < MAX_DYNAMIC_FUNC_TABLES; ++i) {
        if (!s_dynFuncTables[i].inUse) {
            s_dynFuncTables[i].inUse       = true;
            s_dynFuncTables[i].funcTable   = functionTable;
            s_dynFuncTables[i].entryCount  = entryCount;
            s_dynFuncTables[i].baseAddress = baseAddress;
            return 1u;
        }
    }
    return 0u;
}

__declspec(dllexport) uint32_t RtlDeleteFunctionTable(
    const micant::abi::MicaRuntimeFunction* functionTable
) noexcept {
    if (!functionTable) return 0u;
    for (size_t i = 0; i < MAX_DYNAMIC_FUNC_TABLES; ++i) {
        if (s_dynFuncTables[i].inUse && s_dynFuncTables[i].funcTable == functionTable) {
            s_dynFuncTables[i] = DynamicFuncTableSlot{};
            return 1u;
        }
    }
    return 0u;
}

__declspec(dllexport) const micant::abi::MicaRuntimeFunction* RtlLookupFunctionEntry(
    uint64_t controlPc,
    uint64_t* imageBase,
    void* /*historyTable*/
) noexcept {
    if (imageBase) *imageBase = 0;
    if (controlPc < 0x10000ULL) return nullptr;

    // 1. Check dynamically registered .pdata function tables first (RtlAddFunctionTable)
    for (size_t i = 0; i < MAX_DYNAMIC_FUNC_TABLES; ++i) {
        if (!s_dynFuncTables[i].inUse) continue;
        uint64_t base = s_dynFuncTables[i].baseAddress;
        if (controlPc < base || (controlPc - base) > 0xFFFFFFFFULL) continue;
        uint32_t rva = static_cast<uint32_t>(controlPc - base);
        for (uint32_t k = 0; k < s_dynFuncTables[i].entryCount; ++k) {
            const auto& rf = s_dynFuncTables[i].funcTable[k];
            if (rva >= rf.beginAddress && rva < rf.endAddress) {
                if (imageBase) *imageBase = base;
                return &s_dynFuncTables[i].funcTable[k];
            }
        }
    }

    // 2. Zero-syscall binary search over PEB->LdrTable PE32+ .pdata tables (PEB + 0x1800)
    uint64_t pebVa = SehReadPebVa();
    if (pebVa < 0x10000ULL) return nullptr;
    const auto* tbl = reinterpret_cast<const micant::abi::MicaPebLdrTable*>(
        pebVa + micant::abi::MICA_PEB_LDR_TABLE_OFFSET
    );
    if (tbl->magic != micant::abi::MICA_PEB_LDR_MAGIC) return nullptr;

    uint32_t modCount = tbl->count;
    if (modCount > micant::abi::MICA_PEB_LDR_MAX_MODULES) modCount = micant::abi::MICA_PEB_LDR_MAX_MODULES;

    for (uint32_t m = 0; m < modCount; ++m) {
        const auto& mod = tbl->entries[m];
        if (mod.imageBase == 0 || mod.sizeOfImage == 0) continue;
        if (controlPc >= mod.imageBase && controlPc < mod.imageBase + mod.sizeOfImage) {
            if (imageBase) *imageBase = mod.imageBase;
            if (mod.pdataRva == 0 || mod.pdataSize < sizeof(micant::abi::MicaRuntimeFunction)) {
                return nullptr;
            }
            if (static_cast<uint64_t>(mod.pdataRva) + mod.pdataSize > mod.sizeOfImage) {
                return nullptr;
            }
            uint32_t rva = static_cast<uint32_t>(controlPc - mod.imageBase);
            const auto* funcs = reinterpret_cast<const micant::abi::MicaRuntimeFunction*>(
                mod.imageBase + mod.pdataRva
            );
            uint32_t lo = 0;
            uint32_t hi = mod.pdataSize / sizeof(micant::abi::MicaRuntimeFunction);
            while (lo < hi) {
                uint32_t mid = lo + ((hi - lo) >> 1);
                const auto& rf = funcs[mid];
                if (rva < rf.beginAddress) {
                    hi = mid;
                } else if (rva >= rf.endAddress) {
                    lo = mid + 1;
                } else {
                    return &funcs[mid];
                }
            }
            return nullptr;
        }
    }
    return nullptr;
}

static bool SehTryUnwindEpilog(
    uint64_t controlPc,
    uint64_t fnEndVa,
    micant::abi::MicaContext64* ctx
) noexcept {
    if (controlPc >= fnEndVa) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(controlPc);
    const auto* end = reinterpret_cast<const uint8_t*>(fnEndVa);
    if (end - p > 64) end = p + 64;

    // Probe ahead first: only simulate if the instruction sequence ends cleanly at RET (0xC3 / F3 C3 / C2).
    const uint8_t* scan = p;
    // Optional stack deallocation at start of epilog
    if (scan + 4 <= end && scan[0] == 0x48 && scan[1] == 0x83 && scan[2] == 0xC4) {
        scan += 4; // add rsp, imm8
    } else if (scan + 7 <= end && scan[0] == 0x48 && scan[1] == 0x81 && scan[2] == 0xC4) {
        scan += 7; // add rsp, imm32
    } else if (scan + 4 <= end && (scan[0] == 0x48 || scan[0] == 0x49) && scan[1] == 0x8D &&
               (scan[2] & 0x38u) == 0x20u && (scan[2] & 0xC0u) != 0xC0u) {
        uint8_t mod = scan[2] >> 6;
        uint8_t rm  = scan[2] & 7u;
        size_t instLen = 3 + (rm == 4 ? 1 : 0) + (mod == 1 ? 1 : (mod == 2 ? 4 : 0));
        if (scan + instLen <= end) scan += instLen;
    }
    // Zero or more pop r64
    while (scan < end) {
        if (scan[0] >= 0x58 && scan[0] <= 0x5F) {
            scan += 1;
        } else if (scan + 2 <= end && scan[0] == 0x41 && scan[1] >= 0x58 && scan[1] <= 0x5F) {
            scan += 2;
        } else {
            break;
        }
    }
    bool isRet = false;
    if (scan < end && scan[0] == 0xC3) isRet = true;
    else if (scan + 2 <= end && scan[0] == 0xF3 && scan[1] == 0xC3) isRet = true;
    else if (scan + 3 <= end && scan[0] == 0xC2) isRet = true;
    if (!isRet) return false;

    // Confirmed inside epilog — replay remaining epilog instructions onto ctx!
    const uint8_t* cur = p;
    if (cur + 4 <= end && cur[0] == 0x48 && cur[1] == 0x83 && cur[2] == 0xC4) {
        ctx->rsp += static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(cur[3])));
        cur += 4;
    } else if (cur + 7 <= end && cur[0] == 0x48 && cur[1] == 0x81 && cur[2] == 0xC4) {
        int32_t disp32 = 0;
        memcpy(&disp32, cur + 3, 4);
        ctx->rsp += static_cast<uint64_t>(static_cast<int64_t>(disp32));
        cur += 7;
    } else if (cur + 4 <= end && (cur[0] == 0x48 || cur[0] == 0x49) && cur[1] == 0x8D &&
               (cur[2] & 0x38u) == 0x20u && (cur[2] & 0xC0u) != 0xC0u) {
        uint8_t rexB = cur[0] & 1u;
        uint8_t mod  = cur[2] >> 6;
        uint8_t rm   = cur[2] & 7u;
        uint8_t reg  = static_cast<uint8_t>(rm | (rexB << 3));
        size_t offPos = 3 + (rm == 4 ? 1 : 0);
        int64_t disp = 0;
        if (mod == 1) {
            disp = static_cast<int8_t>(cur[offPos]);
            cur += offPos + 1;
        } else if (mod == 2) {
            int32_t d32 = 0;
            memcpy(&d32, cur + offPos, 4);
            disp = d32;
            cur += offPos + 4;
        } else {
            cur += offPos;
        }
        ctx->rsp = *SehContextRegPtr(ctx, reg) + static_cast<uint64_t>(disp);
    }
    while (cur < scan) {
        if (cur[0] >= 0x58 && cur[0] <= 0x5F) {
            uint8_t reg = static_cast<uint8_t>(cur[0] - 0x58);
            *SehContextRegPtr(ctx, reg) = *reinterpret_cast<const uint64_t*>(ctx->rsp);
            ctx->rsp += 8ULL;
            cur += 1;
        } else if (cur + 2 <= scan && cur[0] == 0x41 && cur[1] >= 0x58 && cur[1] <= 0x5F) {
            uint8_t reg = static_cast<uint8_t>(8u + (cur[1] - 0x58));
            *SehContextRegPtr(ctx, reg) = *reinterpret_cast<const uint64_t*>(ctx->rsp);
            ctx->rsp += 8ULL;
            cur += 2;
        } else {
            break;
        }
    }
    ctx->rip = *reinterpret_cast<const uint64_t*>(ctx->rsp);
    ctx->rsp += 8ULL;
    return true;
}

__declspec(dllexport) void* RtlVirtualUnwind(
    uint32_t handlerType,
    uint64_t imageBase,
    uint64_t controlPc,
    const micant::abi::MicaRuntimeFunction* functionEntry,
    micant::abi::MicaContext64* contextRecord,
    void** handlerData,
    uint64_t* establisherFrame,
    void* /*contextPointers*/
) noexcept {
    if (handlerData) *handlerData = nullptr;
    if (!functionEntry || !contextRecord) {
        if (establisherFrame && contextRecord) *establisherFrame = contextRecord->rsp;
        return nullptr;
    }

    // Follow unwind info (and any UNW_FLAG_CHAININFO chain)
    const micant::abi::MicaRuntimeFunction* curFn = functionEntry;
    const auto* primaryInfo = reinterpret_cast<const micant::abi::MicaUnwindInfoHeader*>(
        imageBase + (curFn->unwindData & ~1u)
    );
    uint32_t prologOff = (controlPc >= imageBase + curFn->beginAddress)
        ? static_cast<uint32_t>(controlPc - (imageBase + curFn->beginAddress))
        : 0u;

    uint8_t frameReg = primaryInfo->frameRegAndOff & 0x0Fu;
    uint8_t frameOff = (primaryInfo->frameRegAndOff >> 4) & 0x0Fu;

    // Determine EstablisherFrame BEFORE modifying contextRecord
    if (establisherFrame) {
        if (frameReg == 0) {
            *establisherFrame = contextRecord->rsp;
        } else {
            // Check whether SET_FPREG has executed yet (if inside prolog)
            bool fpSet = (prologOff >= primaryInfo->sizeOfProlog);
            if (!fpSet) {
                const auto* pCodes = reinterpret_cast<const micant::abi::MicaUnwindCode*>(primaryInfo + 1);
                for (uint32_t idx = 0; idx < primaryInfo->countOfCodes; ) {
                    uint8_t op   = pCodes[idx].unwindOpAndInfo & 0x0Fu;
                    uint8_t info = (pCodes[idx].unwindOpAndInfo >> 4) & 0x0Fu;
                    if (op == micant::abi::MICA_UWOP_SET_FPREG && pCodes[idx].codeOffset <= prologOff) {
                        fpSet = true;
                        break;
                    }
                    uint32_t step = 1;
                    if (op == micant::abi::MICA_UWOP_ALLOC_LARGE) step = (info == 0) ? 2u : 3u;
                    else if (op == micant::abi::MICA_UWOP_SAVE_NONVOL || op == micant::abi::MICA_UWOP_SAVE_XMM128 ||
                             op == micant::abi::MICA_UWOP_SPARE_CODE) step = 2u;
                    else if (op == micant::abi::MICA_UWOP_SAVE_NONVOL_FAR || op == micant::abi::MICA_UWOP_SAVE_XMM128_FAR) step = 3u;
                    idx += step;
                }
            }
            if (fpSet) {
                *establisherFrame = *SehContextRegPtr(contextRecord, frameReg) - static_cast<uint64_t>(frameOff) * 16ULL;
            } else {
                *establisherFrame = contextRecord->rsp;
            }
        }
    }

    // If controlPc is inside an epilog (past prolog), simulate remaining epilog directly (no handler invoked)
    if (prologOff >= primaryInfo->sizeOfProlog &&
        SehTryUnwindEpilog(controlPc, imageBase + curFn->endAddress, contextRecord)) {
        return nullptr;
    }

    bool machineFrameUnwound = false;
    bool isChained = false;
    uint32_t chainGuard = 0;
    const micant::abi::MicaUnwindInfoHeader* info = primaryInfo;
    uint32_t curPrologOff = prologOff;

    while (info && chainGuard++ < 16u) {
        const auto* codes = reinterpret_cast<const micant::abi::MicaUnwindCode*>(info + 1);
        uint8_t curFrameReg = info->frameRegAndOff & 0x0Fu;
        uint8_t curFrameOff = (info->frameRegAndOff >> 4) & 0x0Fu;

        for (uint32_t i = 0; i < info->countOfCodes; ) {
            uint8_t op     = codes[i].unwindOpAndInfo & 0x0Fu;
            uint8_t opInfo = (codes[i].unwindOpAndInfo >> 4) & 0x0Fu;
            uint32_t step = 1u;
            if (op == micant::abi::MICA_UWOP_ALLOC_LARGE) step = (opInfo == 0) ? 2u : 3u;
            else if (op == micant::abi::MICA_UWOP_SAVE_NONVOL || op == micant::abi::MICA_UWOP_SAVE_XMM128 ||
                     op == micant::abi::MICA_UWOP_SPARE_CODE) step = 2u;
            else if (op == micant::abi::MICA_UWOP_SAVE_NONVOL_FAR || op == micant::abi::MICA_UWOP_SAVE_XMM128_FAR) step = 3u;

            if (i + step > info->countOfCodes) break;

            if (!isChained && codes[i].codeOffset > curPrologOff) {
                i += step;
                continue;
            }

            switch (op) {
                case micant::abi::MICA_UWOP_PUSH_NONVOL: {
                    *SehContextRegPtr(contextRecord, opInfo) =
                        *reinterpret_cast<const uint64_t*>(contextRecord->rsp);
                    contextRecord->rsp += 8ULL;
                    break;
                }
                case micant::abi::MICA_UWOP_ALLOC_LARGE: {
                    uint64_t allocSz = 0;
                    if (opInfo == 0) {
                        uint16_t raw16 = 0;
                        memcpy(&raw16, &codes[i + 1], 2);
                        allocSz = static_cast<uint64_t>(raw16) * 8ULL;
                    } else {
                        uint32_t raw32 = 0;
                        memcpy(&raw32, &codes[i + 1], 4);
                        allocSz = static_cast<uint64_t>(raw32);
                    }
                    contextRecord->rsp += allocSz;
                    break;
                }
                case micant::abi::MICA_UWOP_ALLOC_SMALL: {
                    contextRecord->rsp += (static_cast<uint64_t>(opInfo) + 1ULL) * 8ULL;
                    break;
                }
                case micant::abi::MICA_UWOP_SET_FPREG: {
                    contextRecord->rsp = *SehContextRegPtr(contextRecord, curFrameReg) -
                                         static_cast<uint64_t>(curFrameOff) * 16ULL;
                    break;
                }
                case micant::abi::MICA_UWOP_SAVE_NONVOL: {
                    uint16_t raw16 = 0;
                    memcpy(&raw16, &codes[i + 1], 2);
                    uint64_t off = static_cast<uint64_t>(raw16) * 8ULL;
                    *SehContextRegPtr(contextRecord, opInfo) =
                        *reinterpret_cast<const uint64_t*>(contextRecord->rsp + off);
                    break;
                }
                case micant::abi::MICA_UWOP_SAVE_NONVOL_FAR: {
                    uint32_t raw32 = 0;
                    memcpy(&raw32, &codes[i + 1], 4);
                    *SehContextRegPtr(contextRecord, opInfo) =
                        *reinterpret_cast<const uint64_t*>(contextRecord->rsp + raw32);
                    break;
                }
                case micant::abi::MICA_UWOP_SAVE_XMM128: {
                    uint16_t raw16 = 0;
                    memcpy(&raw16, &codes[i + 1], 2);
                    uint64_t off = static_cast<uint64_t>(raw16) * 16ULL;
                    memcpy(contextRecord->fltSave + 0xA0u + static_cast<size_t>(opInfo) * 16u,
                           reinterpret_cast<const void*>(contextRecord->rsp + off), 16u);
                    break;
                }
                case micant::abi::MICA_UWOP_SAVE_XMM128_FAR: {
                    uint32_t raw32 = 0;
                    memcpy(&raw32, &codes[i + 1], 4);
                    memcpy(contextRecord->fltSave + 0xA0u + static_cast<size_t>(opInfo) * 16u,
                           reinterpret_cast<const void*>(contextRecord->rsp + raw32), 16u);
                    break;
                }
                case micant::abi::MICA_UWOP_PUSH_MACHFRAME: {
                    uint64_t frameBase = contextRecord->rsp + (opInfo != 0 ? 8ULL : 0ULL);
                    contextRecord->rip = *reinterpret_cast<const uint64_t*>(frameBase);
                    contextRecord->rsp = *reinterpret_cast<const uint64_t*>(frameBase + 24ULL);
                    machineFrameUnwound = true;
                    break;
                }
                default:
                    // UWOP_EPILOG, UWOP_SPARE_CODE, UWOP_SAVE_XMM128(_FAR)
                    break;
            }
            i += step;
        }

        uint8_t flags = (info->versionAndFlags >> 3) & 0x1Fu;
        if ((flags & micant::abi::MICA_UNW_FLAG_CHAININFO) != 0) {
            uint32_t alignedCodes = (static_cast<uint32_t>(info->countOfCodes) + 1u) & ~1u;
            const auto* chainedFn = reinterpret_cast<const micant::abi::MicaRuntimeFunction*>(codes + alignedCodes);
            if (chainedFn->unwindData == 0) break;
            info = reinterpret_cast<const micant::abi::MicaUnwindInfoHeader*>(
                imageBase + (chainedFn->unwindData & ~1u)
            );
            isChained = true;
            curPrologOff = 0xFFFFFFFFu;
        } else {
            break;
        }
    }

    if (!machineFrameUnwound) {
        contextRecord->rip = *reinterpret_cast<const uint64_t*>(contextRecord->rsp);
        contextRecord->rsp += 8ULL;
    }

    // Resolve language-specific exception/termination handler on primary UNWIND_INFO
    uint8_t primaryFlags = (primaryInfo->versionAndFlags >> 3) & 0x1Fu;
    if (prologOff >= primaryInfo->sizeOfProlog &&
        (primaryFlags & micant::abi::MICA_UNW_FLAG_CHAININFO) == 0 &&
        (primaryFlags & static_cast<uint8_t>(handlerType)) != 0) {
        const auto* pCodes = reinterpret_cast<const micant::abi::MicaUnwindCode*>(primaryInfo + 1);
        uint32_t alignedCodes = (static_cast<uint32_t>(primaryInfo->countOfCodes) + 1u) & ~1u;
        const auto* tail = reinterpret_cast<const uint8_t*>(pCodes + alignedCodes);
        uint32_t handlerRva = 0;
        memcpy(&handlerRva, tail, 4);
        if (handlerData) *handlerData = const_cast<uint8_t*>(tail + 4);
        if (handlerRva != 0) {
            return reinterpret_cast<void*>(imageBase + handlerRva);
        }
    }
    return nullptr;
}

using SehLanguageHandlerFn = uint32_t (*)(
    micant::abi::MicaExceptionRecord*,
    void*,
    micant::abi::MicaContext64*,
    micant::abi::MicaDispatcherContext*
);

__declspec(dllexport) void RtlUnwindEx(
    void* targetFrame,
    void* targetIp,
    micant::abi::MicaExceptionRecord* excRec,
    void* returnValue,
    micant::abi::MicaContext64* ctxRec,
    void* historyTable
) noexcept {
    micant::abi::MicaExceptionRecord localExc{};
    if (!excRec) {
        localExc.exceptionCode  = 0xC0000027u; // STATUS_UNWIND
        localExc.exceptionFlags = 0u;
        excRec = &localExc;
    }
    micant::abi::MicaContext64 localCtx{};
    if (!ctxRec) ctxRec = &localCtx;

    // Start unwinding from the provided faulting/exception context ONLY when tagged by
    // Ring-0 hardware exception delivery or RtlRaiseException (MICA_CONTEXT_HW_FAULT_TAG);
    // direct callers such as LLVM libunwind pass an uninitialized output CONTEXT buffer!
    micant::abi::MicaContext64 unwindCtx{};
    bool isFaultFrame = false;
    if (ctxRec->p6Home == micant::abi::MICA_CONTEXT_HW_FAULT_TAG &&
        (ctxRec->contextFlags & micant::abi::MICA_CONTEXT_CONTROL) != 0 &&
        ctxRec->rip >= 0x10000ULL && ctxRec->rsp >= 0x10000ULL) {
        unwindCtx = *ctxRec;
        isFaultFrame = true;
    } else {
        RtlCaptureContext(&unwindCtx);
        isFaultFrame = false;
    }

    excRec->exceptionFlags |= micant::abi::MICA_EH_UNWINDING;
    if (targetFrame == nullptr) {
        excRec->exceptionFlags |= micant::abi::MICA_EH_EXIT_UNWIND;
    }

    const uint64_t targetFrameVal = reinterpret_cast<uint64_t>(targetFrame);
    const uint64_t targetIpVal    = reinterpret_cast<uint64_t>(targetIp);

    for (uint32_t depth = 0; depth < 64u; ++depth) {
        uint64_t origPc   = unwindCtx.rip;
        if (origPc < 0x10000ULL) break;
        uint64_t lookupPc = isFaultFrame ? origPc : (origPc - 1ULL);
        uint64_t imageBase = 0;
        const auto* fn = RtlLookupFunctionEntry(lookupPc, &imageBase, historyTable);

        if (!fn) {
            // Leaf frame — pop return address from [RSP]
            uint64_t ef = unwindCtx.rsp;
            if (targetFrameVal != 0 && ef == targetFrameVal) {
                *ctxRec = unwindCtx;
                ctxRec->rip = targetIpVal;
                ctxRec->rax = reinterpret_cast<uint64_t>(returnValue);
                RtlRestoreContext(ctxRec, excRec);
            }
            if (unwindCtx.rsp < 0x10000ULL || unwindCtx.rsp >= 0x00007FFFFFFF0000ULL) break;
            unwindCtx.rip = *reinterpret_cast<const uint64_t*>(unwindCtx.rsp);
            unwindCtx.rsp += 8ULL;
            isFaultFrame = false;
            continue;
        }

        // Preserve THIS frame's exact register state before unwinding to its caller!
        micant::abi::MicaContext64 frameCtx = unwindCtx;
        void* handlerData = nullptr;
        uint64_t establisherFrame = 0;
        void* handler = RtlVirtualUnwind(
            micant::abi::MICA_UNW_FLAG_UHANDLER,
            imageBase,
            lookupPc,
            fn,
            &unwindCtx,
            &handlerData,
            &establisherFrame,
            nullptr
        );

        bool reachedTarget = (targetFrameVal != 0 && establisherFrame == targetFrameVal);
        if (reachedTarget) {
            excRec->exceptionFlags |= micant::abi::MICA_EH_TARGET_UNWIND;
        }

        if (handler != nullptr) {
            micant::abi::MicaDispatcherContext dispCtx{};
            dispCtx.controlPc        = lookupPc;
            dispCtx.imageBase        = imageBase;
            dispCtx.functionEntry    = fn;
            dispCtx.establisherFrame = establisherFrame;
            dispCtx.targetIp         = targetIpVal;
            dispCtx.contextRecord    = &frameCtx;
            dispCtx.languageHandler  = handler;
            dispCtx.handlerData      = handlerData;
            dispCtx.historyTable     = historyTable;
            dispCtx.scopeIndex       = 0;

            auto langFn = reinterpret_cast<SehLanguageHandlerFn>(handler);
            langFn(excRec, reinterpret_cast<void*>(establisherFrame), &frameCtx, &dispCtx);
        }

        if (reachedTarget) {
            *ctxRec = frameCtx;
            ctxRec->rip = targetIpVal;
            ctxRec->rax = reinterpret_cast<uint64_t>(returnValue);
            RtlRestoreContext(ctxRec, excRec);
        }
        isFaultFrame = false;
    }

    // Exit unwind or target not reached -> restore targetIp if specified
    if (targetIpVal >= 0x10000ULL) {
        *ctxRec = unwindCtx;
        ctxRec->rip = targetIpVal;
        ctxRec->rax = reinterpret_cast<uint64_t>(returnValue);
        RtlRestoreContext(ctxRec, excRec);
    }
}

__declspec(dllexport) uint32_t __C_specific_handler(
    micant::abi::MicaExceptionRecord* excRec,
    void* establisherFrame,
    micant::abi::MicaContext64* ctxRec,
    micant::abi::MicaDispatcherContext* dispCtx
) noexcept {
    if (!excRec || !dispCtx || !dispCtx->handlerData) {
        return micant::abi::MICA_DISP_CONTINUE_SEARCH;
    }
    const auto* scopeTable = reinterpret_cast<const micant::abi::MicaScopeTable*>(dispCtx->handlerData);
    const uint64_t imageBase = dispCtx->imageBase;
    const uint32_t controlRva = static_cast<uint32_t>(dispCtx->controlPc - imageBase);
    const uint32_t targetRva  = (dispCtx->targetIp >= imageBase)
        ? static_cast<uint32_t>(dispCtx->targetIp - imageBase) : 0u;

    if ((excRec->exceptionFlags & micant::abi::MICA_EH_UNWIND_MASK) == 0u) {
        // Phase 1: Exception Search — evaluate __except filters
        micant::abi::MicaExceptionPointers ep{excRec, ctxRec};
        for (uint32_t i = dispCtx->scopeIndex; i < scopeTable->count; ++i) {
            const auto& rec = scopeTable->scopeRecord[i];
            if (controlRva < rec.beginAddress || controlRva >= rec.endAddress) continue;
            if (rec.jumpTarget == 0u) continue; // __finally (termination handler) — runs in Phase 2!

            int32_t filterRes = 0;
            if (rec.handlerAddress == 1u) {
                filterRes = 1; // Constant __except(EXCEPTION_EXECUTE_HANDLER)
            } else if (rec.handlerAddress != 0u) {
                using SehFilterFn = int32_t (*)(micant::abi::MicaExceptionPointers*, void*);
                auto filt = reinterpret_cast<SehFilterFn>(imageBase + rec.handlerAddress);
                filterRes = filt(&ep, establisherFrame);
            }

            if (filterRes < 0) {
                return micant::abi::MICA_DISP_CONTINUE_EXECUTION;
            }
            if (filterRes > 0) {
                RtlUnwindEx(
                    establisherFrame,
                    reinterpret_cast<void*>(imageBase + rec.jumpTarget),
                    excRec,
                    reinterpret_cast<void*>(static_cast<uintptr_t>(excRec->exceptionCode)),
                    ctxRec,
                    dispCtx->historyTable
                );
                return micant::abi::MICA_DISP_CONTINUE_SEARCH;
            }
        }
    } else {
        // Phase 2: Unwind — invoke __finally termination handlers (abnormal_termination = 1)
        const bool isTargetFrame = (excRec->exceptionFlags & micant::abi::MICA_EH_TARGET_UNWIND) != 0u;
        for (uint32_t i = dispCtx->scopeIndex; i < scopeTable->count; ++i) {
            const auto& rec = scopeTable->scopeRecord[i];
            if (controlRva < rec.beginAddress || controlRva >= rec.endAddress) continue;

            // In target frame, stop before any scope that encloses TargetIp!
            if (isTargetFrame && targetRva >= rec.beginAddress && targetRva < rec.endAddress) {
                break;
            }

            if (rec.jumpTarget == 0u && rec.handlerAddress != 0u) {
                dispCtx->scopeIndex = i + 1u;
                using SehFinallyFn = void (*)(uint8_t, void*);
                auto fin = reinterpret_cast<SehFinallyFn>(imageBase + rec.handlerAddress);
                fin(1u, establisherFrame);
            }
        }
    }

    return micant::abi::MICA_DISP_CONTINUE_SEARCH;
}

__declspec(dllexport) uint32_t RtlDispatchException(
    micant::abi::MicaExceptionRecord* excRec,
    micant::abi::MicaContext64* ctx
) noexcept {
    if (!excRec || !ctx) return 0u;

    // 1. Vectored Exception Handlers (VEH) always execute BEFORE frame-based .pdata SEH!
    micant::abi::MicaExceptionPointers ep{excRec, ctx};
    for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
        VectoredHandlerFn fn = s_vehHandlers[i];
        if (fn) {
            int32_t action = fn(&ep);
            if (action == micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION) {
                return 1u;
            }
        }
    }

    // 2. Walk x64 call stack via PE32+ .pdata / .xdata invoking UNW_FLAG_EHANDLER language handlers
    micant::abi::MicaContext64 workCtx = *ctx;
    bool isFaultFrame = true;
    for (uint32_t depth = 0; depth < 64u; ++depth) {
        uint64_t origPc = workCtx.rip;
        if (origPc < 0x10000ULL) break;
        uint64_t lookupPc = isFaultFrame ? origPc : (origPc - 1ULL);
        uint64_t imageBase = 0;
        const auto* fn = RtlLookupFunctionEntry(lookupPc, &imageBase, nullptr);
        if (!fn) {
            if (workCtx.rsp < 0x10000ULL || workCtx.rsp >= 0x00007FFFFFFF0000ULL) break;
            workCtx.rip = *reinterpret_cast<const uint64_t*>(workCtx.rsp);
            workCtx.rsp += 8ULL;
            isFaultFrame = false;
            continue;
        }

        void* handlerData = nullptr;
        uint64_t establisherFrame = 0;
        void* handler = RtlVirtualUnwind(
            micant::abi::MICA_UNW_FLAG_EHANDLER,
            imageBase,
            lookupPc,
            fn,
            &workCtx,
            &handlerData,
            &establisherFrame,
            nullptr
        );

        if (handler != nullptr) {
            micant::abi::MicaDispatcherContext dispCtx{};
            dispCtx.controlPc        = lookupPc;
            dispCtx.imageBase        = imageBase;
            dispCtx.functionEntry    = fn;
            dispCtx.establisherFrame = establisherFrame;
            dispCtx.targetIp         = 0;
            dispCtx.contextRecord    = ctx;
            dispCtx.languageHandler  = handler;
            dispCtx.handlerData      = handlerData;
            dispCtx.historyTable     = nullptr;
            dispCtx.scopeIndex       = 0;

            auto langFn = reinterpret_cast<SehLanguageHandlerFn>(handler);
            uint32_t disp = langFn(excRec, reinterpret_cast<void*>(establisherFrame), ctx, &dispCtx);
            if (disp == micant::abi::MICA_DISP_CONTINUE_EXECUTION) {
                return 1u;
            }
        }
        isFaultFrame = false;
    }

    return 0u;
}

static VectoredHandlerFn s_unhandledExceptionFilter = nullptr;
static volatile uint32_t s_inUnhandledFilter = 0u;

__declspec(dllexport) void KiUserExceptionDispatcher(
    micant::abi::MicaExceptionRecord* excRec,
    micant::abi::MicaContext64* ctx
) noexcept;

__declspec(dllexport) void* RtlSetUnhandledExceptionFilter(void* newFilter) noexcept {
    auto fn = reinterpret_cast<VectoredHandlerFn>(newFilter);
    VectoredHandlerFn prev = __atomic_exchange_n(&s_unhandledExceptionFilter, fn, __ATOMIC_ACQ_REL);
    if (fn != nullptr) {
        // Ensure ntdll!KiUserExceptionDispatcher is armed in Ring 0 for hardware traps (#PF/#DE/#UD)
        NtSyscall3(0x44, reinterpret_cast<uint64_t>(&KiUserExceptionDispatcher), 0, 0);
    }
    return reinterpret_cast<void*>(prev);
}

__declspec(dllexport) int32_t RtlCallUnhandledExceptionFilter(micant::abi::MicaExceptionPointers* ep) noexcept {
    if (!ep) return 0; // EXCEPTION_CONTINUE_SEARCH
    VectoredHandlerFn fn = __atomic_load_n(&s_unhandledExceptionFilter, __ATOMIC_ACQUIRE);
    if (!fn) return 0;
    if (__atomic_exchange_n(&s_inUnhandledFilter, 1u, __ATOMIC_ACQ_REL) != 0u) {
        return 0; // Prevent recursive UEF loop
    }
    int32_t res = fn(ep);
    __atomic_store_n(&s_inUnhandledFilter, 0u, __ATOMIC_RELEASE);
    return res;
}

__declspec(dllexport) void RtlRaiseException(micant::abi::MicaExceptionRecord* excRec) noexcept {
    if (!excRec) return;
    micant::abi::MicaContext64 ctx{};
    RtlCaptureContext(&ctx);
    // RtlCaptureContext captured RtlRaiseException's own return site; unwind 1 frame to caller of RtlRaiseException!
    uint64_t imageBase = 0;
    uint64_t lookupPc  = ctx.rip - 1ULL;
    const auto* fn = RtlLookupFunctionEntry(lookupPc, &imageBase, nullptr);
    if (fn) {
        void* hd = nullptr;
        uint64_t ef = 0;
        RtlVirtualUnwind(0u, imageBase, lookupPc, fn, &ctx, &hd, &ef, nullptr);
    }
    if (excRec->exceptionAddress == 0) {
        excRec->exceptionAddress = ctx.rip;
    }
    ctx.p6Home = micant::abi::MICA_CONTEXT_HW_FAULT_TAG;
    if (RtlDispatchException(excRec, &ctx) != 0u) {
        RtlRestoreContext(&ctx, excRec);
    }
    // Milestone 60: Invoke process UnhandledExceptionFilter ONLY after VEH + .pdata SEH declined!
    micant::abi::MicaExceptionPointers ep{excRec, &ctx};
    int32_t uefAction = RtlCallUnhandledExceptionFilter(&ep);
    if (uefAction == micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION) {
        RtlRestoreContext(&ctx, excRec);
    }
    if (uefAction == 1 /*EXCEPTION_EXECUTE_HANDLER*/) {
        NtTerminateProcess(nullptr, excRec->exceptionCode);
    }
    NtRaiseException(excRec, &ctx, 0u);
    NtTerminateProcess(nullptr, excRec->exceptionCode);
}

// Zero-frame naked tail-jump alias for RtlCaptureContext so kernel32->ntdll captures exact caller frame!
__declspec(dllexport) __attribute__((naked)) void MicaNtCaptureContext(micant::abi::MicaContext64* /*ctx*/) noexcept {
#if defined(__x86_64__)
    __asm__ __volatile__("jmp RtlCaptureContext\n\t");
#endif
}
__declspec(dllexport) void MicaNtRestoreContext(micant::abi::MicaContext64* ctx, micant::abi::MicaExceptionRecord* e) noexcept { RtlRestoreContext(ctx, e); }
__declspec(dllexport) uint32_t MicaNtAddFunctionTable(const micant::abi::MicaRuntimeFunction* t, uint32_t c, uint64_t b) noexcept { return RtlAddFunctionTable(t, c, b); }
__declspec(dllexport) uint32_t MicaNtDeleteFunctionTable(const micant::abi::MicaRuntimeFunction* t) noexcept { return RtlDeleteFunctionTable(t); }
__declspec(dllexport) const micant::abi::MicaRuntimeFunction* MicaNtLookupFunctionEntry(uint64_t pc, uint64_t* base, void* h) noexcept { return RtlLookupFunctionEntry(pc, base, h); }
__declspec(dllexport) void* MicaNtVirtualUnwind(uint32_t ht, uint64_t b, uint64_t pc, const micant::abi::MicaRuntimeFunction* f, micant::abi::MicaContext64* c, void** hd, uint64_t* ef, void* cp) noexcept { return RtlVirtualUnwind(ht, b, pc, f, c, hd, ef, cp); }
__declspec(dllexport) void* RtlPcToFileHeader(void* pcValue, void** baseOfImage) noexcept {
    if (baseOfImage) *baseOfImage = nullptr;
    if (!pcValue) return nullptr;
    const uint64_t pc = reinterpret_cast<uint64_t>(pcValue);
    const auto* tbl = NtGetPebLdrTable();
    if (!tbl) return nullptr;
    uint32_t cnt = tbl->count;
    if (cnt > micant::abi::MICA_PEB_LDR_MAX_MODULES) cnt = micant::abi::MICA_PEB_LDR_MAX_MODULES;
    for (uint32_t i = 0u; i < cnt; ++i) {
        const auto& e = tbl->entries[i];
        if (e.imageBase != 0ULL && e.sizeOfImage != 0u &&
            pc >= e.imageBase && pc < e.imageBase + e.sizeOfImage) {
            void* base = reinterpret_cast<void*>(e.imageBase);
            if (baseOfImage) *baseOfImage = base;
            return base;
        }
    }
    return nullptr;
}

__declspec(dllexport) void RtlUnwind(
    void* targetFrame,
    void* targetIp,
    micant::abi::MicaExceptionRecord* excRec,
    void* returnValue
) noexcept {
    micant::abi::MicaContext64 ctx{};
    RtlUnwindEx(targetFrame, targetIp, excRec, returnValue, &ctx, nullptr);
}

// Milestone 145: Authentic Win64 Interlocked Singly-Linked List (SLIST_HEADER / SLIST_ENTRY)
struct NtUserSListEntry {
    NtUserSListEntry* next;
};
struct alignas(16) NtUserSListHeader {
    uint64_t alignment; // low 16 bits: depth, upper 48 bits: sequence
    uint64_t region;    // pointer to head NtUserSListEntry
};
static_assert(sizeof(NtUserSListHeader) == 16);

static volatile uint32_t s_ntSListFallbackLock = 0u;
static inline void NtSListLockAcquire() noexcept {
    while (__atomic_exchange_n(&s_ntSListFallbackLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause" ::: "memory");
#endif
    }
}
static inline void NtSListLockRelease() noexcept {
    __atomic_store_n(&s_ntSListFallbackLock, 0u, __ATOMIC_RELEASE);
}

static inline bool NtSListCas16(NtUserSListHeader* head, uint64_t& expLo, uint64_t& expHi, uint64_t newLo, uint64_t newHi) noexcept {
#if defined(__x86_64__)
    unsigned char ok = 0;
    __asm__ __volatile__(
        "lock cmpxchg16b %1\n\t"
        "sete %0\n\t"
        : "=q"(ok), "+m"(*head), "+a"(expLo), "+d"(expHi)
        : "b"(newLo), "c"(newHi)
        : "cc", "memory"
    );
    return ok != 0;
#else
    if (head->alignment == expLo && head->region == expHi) {
        head->alignment = newLo;
        head->region    = newHi;
        return true;
    }
    expLo = head->alignment;
    expHi = head->region;
    return false;
#endif
}

__declspec(dllexport) void RtlInitializeSListHead(NtUserSListHeader* listHead) noexcept {
    if (!listHead) return;
    listHead->alignment = 0ULL;
    listHead->region    = 0ULL;
}

__declspec(dllexport) NtUserSListEntry* RtlInterlockedPushEntrySList(
    NtUserSListHeader* listHead,
    NtUserSListEntry* listEntry
) noexcept {
    if (!listHead || !listEntry) return nullptr;
    if ((reinterpret_cast<uintptr_t>(listHead) & 0xFULL) != 0ULL) {
        NtSListLockAcquire();
        auto* prev = reinterpret_cast<NtUserSListEntry*>(listHead->region);
        listEntry->next = prev;
        uint64_t depth = (listHead->alignment & 0xFFFFULL) + 1ULL;
        uint64_t seq   = (listHead->alignment >> 16) + 1ULL;
        listHead->alignment = (depth & 0xFFFFULL) | (seq << 16);
        listHead->region    = reinterpret_cast<uint64_t>(listEntry);
        NtSListLockRelease();
        return prev;
    }
    uint64_t expLo = __atomic_load_n(&listHead->alignment, __ATOMIC_RELAXED);
    uint64_t expHi = __atomic_load_n(&listHead->region, __ATOMIC_RELAXED);
    for (;;) {
        auto* prev = reinterpret_cast<NtUserSListEntry*>(expHi);
        listEntry->next = prev;
        uint64_t depth = (expLo & 0xFFFFULL) + 1ULL;
        uint64_t seq   = (expLo >> 16) + 1ULL;
        uint64_t newLo = (depth & 0xFFFFULL) | (seq << 16);
        uint64_t newHi = reinterpret_cast<uint64_t>(listEntry);
        if (NtSListCas16(listHead, expLo, expHi, newLo, newHi)) return prev;
    }
}

__declspec(dllexport) NtUserSListEntry* RtlInterlockedPopEntrySList(NtUserSListHeader* listHead) noexcept {
    if (!listHead) return nullptr;
    if ((reinterpret_cast<uintptr_t>(listHead) & 0xFULL) != 0ULL) {
        NtSListLockAcquire();
        auto* first = reinterpret_cast<NtUserSListEntry*>(listHead->region);
        if (first) {
            uint64_t depth = listHead->alignment & 0xFFFFULL;
            if (depth > 0ULL) depth--;
            uint64_t seq   = (listHead->alignment >> 16) + 1ULL;
            listHead->alignment = (depth & 0xFFFFULL) | (seq << 16);
            listHead->region    = reinterpret_cast<uint64_t>(first->next);
        }
        NtSListLockRelease();
        return first;
    }
    uint64_t expLo = __atomic_load_n(&listHead->alignment, __ATOMIC_RELAXED);
    uint64_t expHi = __atomic_load_n(&listHead->region, __ATOMIC_RELAXED);
    for (;;) {
        auto* first = reinterpret_cast<NtUserSListEntry*>(expHi);
        if (!first) return nullptr;
        uint64_t depth = expLo & 0xFFFFULL;
        if (depth > 0ULL) depth--;
        uint64_t seq   = (expLo >> 16) + 1ULL;
        uint64_t newLo = (depth & 0xFFFFULL) | (seq << 16);
        uint64_t newHi = reinterpret_cast<uint64_t>(first->next);
        if (NtSListCas16(listHead, expLo, expHi, newLo, newHi)) return first;
    }
}

__declspec(dllexport) NtUserSListEntry* RtlInterlockedFlushSList(NtUserSListHeader* listHead) noexcept {
    if (!listHead) return nullptr;
    if ((reinterpret_cast<uintptr_t>(listHead) & 0xFULL) != 0ULL) {
        NtSListLockAcquire();
        auto* first = reinterpret_cast<NtUserSListEntry*>(listHead->region);
        uint64_t seq = (listHead->alignment >> 16) + 1ULL;
        listHead->alignment = (seq << 16);
        listHead->region    = 0ULL;
        NtSListLockRelease();
        return first;
    }
    uint64_t expLo = __atomic_load_n(&listHead->alignment, __ATOMIC_RELAXED);
    uint64_t expHi = __atomic_load_n(&listHead->region, __ATOMIC_RELAXED);
    for (;;) {
        auto* first = reinterpret_cast<NtUserSListEntry*>(expHi);
        if (!first) return nullptr;
        uint64_t seq   = (expLo >> 16) + 1ULL;
        uint64_t newLo = (seq << 16);
        if (NtSListCas16(listHead, expLo, expHi, newLo, 0ULL)) return first;
    }
}

__declspec(dllexport) uint16_t RtlQueryDepthSList(NtUserSListHeader* listHead) noexcept {
    if (!listHead) return 0u;
    return static_cast<uint16_t>(__atomic_load_n(&listHead->alignment, __ATOMIC_ACQUIRE) & 0xFFFFULL);
}

__declspec(dllexport) void* MicaNtPcToFileHeader(void* pc, void** base) noexcept { return RtlPcToFileHeader(pc, base); }
__declspec(dllexport) void MicaNtUnwind(void* tf, void* tip, micant::abi::MicaExceptionRecord* e, void* rv) noexcept { RtlUnwind(tf, tip, e, rv); }
__declspec(dllexport) void MicaNtUnwindEx(void* tf, void* tip, micant::abi::MicaExceptionRecord* e, void* rv, micant::abi::MicaContext64* c, void* h) noexcept { RtlUnwindEx(tf, tip, e, rv, c, h); }
__declspec(dllexport) uint32_t MicaNtCSpecificHandler(micant::abi::MicaExceptionRecord* e, void* ef, micant::abi::MicaContext64* c, micant::abi::MicaDispatcherContext* d) noexcept { return __C_specific_handler(e, ef, c, d); }

__declspec(dllexport) void KiUserExceptionDispatcher(
    micant::abi::MicaExceptionRecord* excRec,
    micant::abi::MicaContext64* ctx
) noexcept {
    if (excRec && ctx) {
        if (RtlDispatchException(excRec, ctx) != 0u) {
            NtContinue(ctx, 0);
        }
        // Milestone 60: Invoke process UnhandledExceptionFilter ONLY after VEH + .pdata SEH declined!
        micant::abi::MicaExceptionPointers ep{excRec, ctx};
        int32_t uefAction = RtlCallUnhandledExceptionFilter(&ep);
        if (uefAction == micant::abi::MICA_EXCEPTION_CONTINUE_EXECUTION) {
            NtContinue(ctx, 0);
        }
        if (uefAction == 1 /*EXCEPTION_EXECUTE_HANDLER*/) {
            NtTerminateProcess(nullptr, excRec->exceptionCode);
        }
    }
    // Unhandled exception (second-chance): report to Ring-0 for clean crash isolation & g_userCrashesIsolated++!
    NtRaiseException(excRec, ctx, 0u);
    uint32_t code = excRec ? excRec->exceptionCode : micant::abi::MICA_STATUS_ACCESS_VIOLATION;
    NtTerminateProcess(nullptr, code);
}

__declspec(dllexport) void* RtlAddVectoredExceptionHandler(uint32_t first, void* handler) noexcept {
    if (!handler) return nullptr;
    auto fn = reinterpret_cast<VectoredHandlerFn>(handler);
    size_t slot = MAX_VEH_HANDLERS;
    if (first != 0) {
        for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
            if (!s_vehHandlers[i]) { slot = i; break; }
        }
        if (slot < MAX_VEH_HANDLERS && slot > 0) {
            for (size_t k = slot; k > 0; --k) s_vehHandlers[k] = s_vehHandlers[k - 1];
            slot = 0;
        }
    } else {
        for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
            if (!s_vehHandlers[i]) { slot = i; break; }
        }
    }
    if (slot >= MAX_VEH_HANDLERS) return nullptr;
    s_vehHandlers[slot] = fn;
    // Ensure ntdll!KiUserExceptionDispatcher is registered in current process's Ring-0 slot (SSN 0x44)
    NtSyscall3(0x44, reinterpret_cast<uint64_t>(&KiUserExceptionDispatcher), 0, 0);
    return reinterpret_cast<void*>(slot + 1ULL);
}

__declspec(dllexport) uint32_t RtlRemoveVectoredExceptionHandler(void* handle) noexcept {
    uint64_t raw = reinterpret_cast<uint64_t>(handle);
    if (raw == 0 || raw > MAX_VEH_HANDLERS) return 0;
    size_t slot = static_cast<size_t>(raw - 1ULL);
    if (!s_vehHandlers[slot]) return 0;
    s_vehHandlers[slot] = nullptr;
    // Keep KiUserExceptionDispatcher permanently armed for PE32+ .pdata SEH frames!
    return 1;
}

static VectoredHandlerFn s_vchHandlers[MAX_VEH_HANDLERS]{};

__declspec(dllexport) void* RtlAddVectoredContinueHandler(uint32_t first, void* handler) noexcept {
    if (!handler) return nullptr;
    auto fn = reinterpret_cast<VectoredHandlerFn>(handler);
    size_t slot = MAX_VEH_HANDLERS;
    if (first != 0) {
        for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
            if (!s_vchHandlers[i]) { slot = i; break; }
        }
        if (slot < MAX_VEH_HANDLERS && slot > 0) {
            for (size_t k = slot; k > 0; --k) s_vchHandlers[k] = s_vchHandlers[k - 1];
            slot = 0;
        }
    } else {
        for (size_t i = 0; i < MAX_VEH_HANDLERS; ++i) {
            if (!s_vchHandlers[i]) { slot = i; break; }
        }
    }
    if (slot >= MAX_VEH_HANDLERS) return nullptr;
    s_vchHandlers[slot] = fn;
    NtSyscall3(0x44, reinterpret_cast<uint64_t>(&KiUserExceptionDispatcher), 0, 0);
    return reinterpret_cast<void*>(0x100ULL + slot + 1ULL);
}

__declspec(dllexport) uint32_t RtlRemoveVectoredContinueHandler(void* handle) noexcept {
    uint64_t raw = reinterpret_cast<uint64_t>(handle);
    if (raw <= 0x100ULL || raw > 0x100ULL + MAX_VEH_HANDLERS) return 0;
    size_t slot = static_cast<size_t>(raw - 0x101ULL);
    if (!s_vchHandlers[slot]) return 0;
    s_vchHandlers[slot] = nullptr;
    return 1;
}

// ============================================================================
// 8. Milestone 35: Authentic NT Object Manager (Ob) & Kernel Dispatcher (Ke)
//    Native Syscall Gateways (Events, Mutants, Semaphores, Timers, Dup/Query)
// ============================================================================

static void CopyWideObjectNameAscii(char* dst, size_t cap, ObjectAttributes* oa) noexcept {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!oa || !oa->objectName || !oa->objectName->buffer) return;
    const wchar_t* src = oa->objectName->buffer;
    size_t maxChars = oa->objectName->length / sizeof(wchar_t);
    size_t i = 0;
    while (i + 1 < cap && src[i] != 0 && (maxChars == 0 || i < maxChars)) {
        dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
        ++i;
    }
    dst[i] = '\0';
}

__declspec(dllexport) uint64_t NtCreateEvent(
    void** eventHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    uint32_t eventType,
    uint32_t initialState
) noexcept {
    if (!eventHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateEventReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.eventType        = eventType;
    req.initialState     = initialState;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x48, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *eventHandle = reinterpret_cast<void*>(req.outHandle);
    } else {
        *eventHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtOpenEvent(
    void** eventHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!eventHandle || !objectAttributes) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaOpenSyncObjReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.expectedKind     = 1u;
    req.handleAttributes = objectAttributes->attributes;
    uint64_t st = NtSyscall3(0x40, reinterpret_cast<uint64_t>(&req), 0, 0);
    *eventHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtSetEvent(void* eventHandle, int32_t* previousState) noexcept {
    return NtSyscall3(0x0E, reinterpret_cast<uint64_t>(eventHandle), reinterpret_cast<uint64_t>(previousState), 0);
}

__declspec(dllexport) uint64_t NtResetEvent(void* eventHandle, int32_t* previousState) noexcept {
    return NtSyscall3(0x49, reinterpret_cast<uint64_t>(eventHandle), reinterpret_cast<uint64_t>(previousState), 0);
}

__declspec(dllexport) uint64_t NtCreateMutant(
    void** mutantHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    uint32_t initialOwner
) noexcept {
    if (!mutantHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateMutantReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.initialOwner     = initialOwner;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x4B, reinterpret_cast<uint64_t>(&req), 0, 0);
    *mutantHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtOpenMutant(
    void** mutantHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!mutantHandle || !objectAttributes) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaOpenSyncObjReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.expectedKind     = 2u;
    req.handleAttributes = objectAttributes->attributes;
    uint64_t st = NtSyscall3(0x4C, reinterpret_cast<uint64_t>(&req), 0, 0);
    *mutantHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtReleaseMutant(void* mutantHandle, int32_t* previousCount) noexcept {
    return NtSyscall3(0x4D, reinterpret_cast<uint64_t>(mutantHandle), reinterpret_cast<uint64_t>(previousCount), 0);
}

__declspec(dllexport) uint64_t NtCreateSemaphore(
    void** semaphoreHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    int32_t initialCount,
    int32_t maximumCount
) noexcept {
    if (!semaphoreHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateSemaphoreReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.initialCount     = initialCount;
    req.maximumCount     = maximumCount;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x4E, reinterpret_cast<uint64_t>(&req), 0, 0);
    *semaphoreHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtOpenSemaphore(
    void** semaphoreHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes
) noexcept {
    if (!semaphoreHandle || !objectAttributes) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaOpenSyncObjReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.expectedKind     = 3u;
    req.handleAttributes = objectAttributes->attributes;
    uint64_t st = NtSyscall3(0x4F, reinterpret_cast<uint64_t>(&req), 0, 0);
    *semaphoreHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtReleaseSemaphore(
    void* semaphoreHandle,
    int32_t releaseCount,
    int32_t* previousCount
) noexcept {
    return NtSyscall3(
        0x51,
        reinterpret_cast<uint64_t>(semaphoreHandle),
        static_cast<uint64_t>(static_cast<uint32_t>(releaseCount)),
        reinterpret_cast<uint64_t>(previousCount)
    );
}

__declspec(dllexport) uint64_t NtCreateTimer(
    void** timerHandle,
    uint32_t desiredAccess,
    ObjectAttributes* objectAttributes,
    uint32_t timerType
) noexcept {
    if (!timerHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaCreateTimerReq req{};
    CopyWideObjectNameAscii(req.name, sizeof(req.name), objectAttributes);
    req.desiredAccess    = desiredAccess;
    req.timerType        = timerType;
    req.handleAttributes = objectAttributes ? objectAttributes->attributes : 0u;
    uint64_t st = NtSyscall3(0x53, reinterpret_cast<uint64_t>(&req), 0, 0);
    *timerHandle = (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0)
        ? reinterpret_cast<void*>(req.outHandle) : nullptr;
    return st;
}

__declspec(dllexport) uint64_t NtSetTimer(
    void* timerHandle,
    uint64_t dueTimeMs,
    uint32_t periodMs,
    uint32_t* previousState
) noexcept {
    micant::abi::MicaSetTimerReq req{};
    req.handle    = reinterpret_cast<uint64_t>(timerHandle);
    req.dueTimeMs = dueTimeMs;
    req.periodMs  = periodMs;
    uint64_t st = NtSyscall3(0x54, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0 && previousState) {
        *previousState = req.outPreviousState;
    }
    return st;
}

__declspec(dllexport) uint64_t NtCancelTimer(void* timerHandle, uint32_t* currentState) noexcept {
    return NtSyscall3(0x56, reinterpret_cast<uint64_t>(timerHandle), reinterpret_cast<uint64_t>(currentState), 0);
}

__declspec(dllexport) uint64_t NtDuplicateObject(
    void* sourceProcessHandle,
    void* sourceHandle,
    void* targetProcessHandle,
    void** targetHandle,
    uint32_t desiredAccess,
    uint32_t handleAttributes,
    uint32_t options
) noexcept {
    micant::abi::MicaDuplicateObjectReq req{};
    req.sourceProcessHandle = reinterpret_cast<uint64_t>(sourceProcessHandle);
    req.sourceHandle        = reinterpret_cast<uint64_t>(sourceHandle);
    req.targetProcessHandle = reinterpret_cast<uint64_t>(targetProcessHandle);
    req.desiredAccess       = desiredAccess;
    req.handleAttributes    = handleAttributes;
    req.options             = options;
    uint64_t st = NtSyscall3(0x3C, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        if (targetHandle) *targetHandle = reinterpret_cast<void*>(req.outTargetHandle);
    } else if (targetHandle) {
        *targetHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtQueryObject(
    void* handle,
    uint32_t infoClass,
    void* infoBuf,
    uint32_t infoLen,
    uint32_t* returnLength
) noexcept {
    if (!infoBuf || infoLen == 0) return NT_STATUS_INVALID_PARAMETER;
    uint64_t st = NtSyscall3(0x10, reinterpret_cast<uint64_t>(handle), infoClass, reinterpret_cast<uint64_t>(infoBuf));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0 && returnLength) {
        *returnLength = infoLen;
    }
    return st;
}

__declspec(dllexport) uint64_t NtSetInformationObject(
    void* handle,
    uint32_t mask,
    uint32_t flags
) noexcept {
    return NtSyscall3(0x57, reinterpret_cast<uint64_t>(handle), mask, flags);
}

__declspec(dllexport) uint64_t NtWaitForMultipleObjects(
    uint32_t count,
    void* const* handles,
    uint32_t waitType,
    bool alertable,
    uint64_t* timeoutMs
) noexcept {
    if (!handles || count == 0 || count > micant::abi::MICA_MAX_WAIT_OBJECTS) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaWaitMultipleReq req{};
    req.count     = count;
    req.waitType  = waitType;
    req.timeoutMs = timeoutMs ? *timeoutMs : 0xFFFFFFFFULL;
    for (uint32_t i = 0; i < count; ++i) {
        req.handles[i] = reinterpret_cast<uint64_t>(handles[i]);
    }
    return NtSyscall3(0x5D, reinterpret_cast<uint64_t>(&req), alertable ? 1ULL : 0ULL, 0);
}

// ============================================================================
// 9. Milestone 36: Thread Control, Priority/Affinity & Hardware IRQL/DPC Info
// ============================================================================

__declspec(dllexport) uint64_t NtSuspendThread(void* threadHandle, uint32_t* previousSuspendCount) noexcept {
    if ((reinterpret_cast<uint64_t>(threadHandle) & 0xFF000000ULL) == micant::abi::MICA_THREAD_HANDLE_TAG) {
        micant::abi::MicaProcVmCtxReq req{};
        req.op     = micant::abi::MICA_VMCTX_OP_SUSPEND_THREAD;
        req.handle = reinterpret_cast<uint64_t>(threadHandle);
        uint64_t st = NtSyscall3(0xED, reinterpret_cast<uint64_t>(&req), 0, 0);
        if (previousSuspendCount) *previousSuspendCount = static_cast<uint32_t>(req.outValue);
        return st;
    }
    return NtSyscall3(0x61, reinterpret_cast<uint64_t>(threadHandle), reinterpret_cast<uint64_t>(previousSuspendCount), 0);
}

__declspec(dllexport) uint64_t NtResumeThread(void* threadHandle, uint32_t* previousSuspendCount) noexcept {
    if ((reinterpret_cast<uint64_t>(threadHandle) & 0xFF000000ULL) == micant::abi::MICA_THREAD_HANDLE_TAG) {
        micant::abi::MicaProcVmCtxReq req{};
        req.op     = micant::abi::MICA_VMCTX_OP_RESUME_THREAD;
        req.handle = reinterpret_cast<uint64_t>(threadHandle);
        uint64_t st = NtSyscall3(0xED, reinterpret_cast<uint64_t>(&req), 0, 0);
        if (previousSuspendCount) *previousSuspendCount = static_cast<uint32_t>(req.outValue);
        return st;
    }
    return NtSyscall3(0x62, reinterpret_cast<uint64_t>(threadHandle), reinterpret_cast<uint64_t>(previousSuspendCount), 0);
}

__declspec(dllexport) uint64_t NtSetInformationThread(
    void* threadHandle,
    uint32_t threadInfoClass,
    void* threadInfoBuf,
    uint32_t threadInfoLen
) noexcept {
    if (!threadInfoBuf || threadInfoLen < sizeof(uint32_t)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(
        0x63,
        reinterpret_cast<uint64_t>(threadHandle),
        threadInfoClass,
        reinterpret_cast<uint64_t>(threadInfoBuf)
    );
}

__declspec(dllexport) uint64_t NtQuerySchedulerIrqlInfo(void* infoBuf, uint32_t runSelfTest) noexcept {
    if (!infoBuf) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x64, reinterpret_cast<uint64_t>(infoBuf), runSelfTest, 0);
}

// ============================================================================
// 10. Milestone 37: Authentic NT IPC (NPFS Named/Anonymous Pipes & ALPC Ports)
// ============================================================================

__declspec(dllexport) uint64_t NtCreateNamedPipeFile(micant::abi::MicaCreatePipeReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x65, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtFsControlFile(micant::abi::MicaPipeFsctlReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x66, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcCreatePort(micant::abi::MicaAlpcCreatePortReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x67, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcConnectPort(micant::abi::MicaAlpcConnectPortReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x68, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcAcceptConnectPort(micant::abi::MicaAlpcAcceptPortReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x69, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAlpcSendWaitReceivePort(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6A, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryIpcTelemetry(micant::abi::MicaIpcTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6B, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 11. Milestone 38: Authentic NT Security Reference Monitor (Se) Syscalls
// ============================================================================

__declspec(dllexport) uint64_t NtOpenProcessToken(
    void* processHandle,
    uint32_t desiredAccess,
    void** tokenHandle
) noexcept {
    if (!tokenHandle) return NT_STATUS_INVALID_PARAMETER;
    *tokenHandle = nullptr;
    micant::abi::MicaOpenTokenReq req{};
    req.processHandle = reinterpret_cast<uint64_t>(processHandle);
    req.desiredAccess = desiredAccess;
    uint64_t st = NtSyscall3(0x6C, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) >= 0) {
        *tokenHandle = reinterpret_cast<void*>(req.outTokenHandle);
    }
    return st;
}

__declspec(dllexport) uint64_t NtQueryInformationToken(
    void* tokenHandle,
    uint32_t tokenInfoClass,
    void* tokenInformation,
    uint32_t tokenInformationLength,
    uint32_t* returnLength
) noexcept {
    micant::abi::MicaQueryTokenReq req{};
    req.tokenHandle = reinterpret_cast<uint64_t>(tokenHandle);
    req.infoClass   = tokenInfoClass;
    req.bufLen      = tokenInformationLength;
    req.outBufVa    = reinterpret_cast<uint64_t>(tokenInformation);
    uint64_t st = NtSyscall3(0x6D, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (returnLength) *returnLength = req.outReturnLen;
    return st;
}

__declspec(dllexport) uint64_t NtAdjustPrivilegesToken(
    micant::abi::MicaAdjustPrivilegesReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6E, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtFilterToken(
    micant::abi::MicaFilterTokenReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x6F, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAccessCheck(
    micant::abi::MicaAccessCheckReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x78, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQuerySecurityTelemetry(
    micant::abi::MicaSrmTelemetry* outTel
) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x79, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 12. Milestone 39: Authentic NT I/O Completion Ports (IOCP) & Async OVERLAPPED
// ============================================================================

__declspec(dllexport) uint64_t NtCreateIoCompletion(micant::abi::MicaCreateIocpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7E, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtSetIoCompletion(micant::abi::MicaSetIocpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x7F, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtRemoveIoCompletion(micant::abi::MicaRemoveIocpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA4, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAsyncIoFile(micant::abi::MicaAsyncIoReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA5, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtCancelIoFileEx(micant::abi::MicaCancelIoReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA6, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryIoTelemetry(micant::abi::MicaIoTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA7, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 13. Milestone 41: Authentic NT Job Objects (PsJob) & User-Mode APCs (KeApc)
// ============================================================================

__declspec(dllexport) uint64_t NtCreateJobObject(micant::abi::MicaCreateJobReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xA8, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAssignProcessToJobObject(void* jobHandle, void* processHandle) noexcept {
    return NtSyscall3(0xA9, reinterpret_cast<uint64_t>(jobHandle), reinterpret_cast<uint64_t>(processHandle), 0);
}

__declspec(dllexport) uint64_t NtSetInformationJobObject(
    void* jobHandle,
    uint32_t infoClass,
    const void* buf,
    uint32_t bufLen
) noexcept {
    if (!buf || bufLen == 0) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaJobInfoReq req{};
    req.jobHandle = reinterpret_cast<uint64_t>(jobHandle);
    req.infoClass = infoClass;
    req.bufLen    = bufLen;
    req.bufVa     = reinterpret_cast<uint64_t>(buf);
    return NtSyscall3(0xAA, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryInformationJobObject(
    void* jobHandle,
    uint32_t infoClass,
    void* buf,
    uint32_t bufLen,
    uint32_t* returnLength
) noexcept {
    if (!buf || bufLen == 0) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaJobInfoReq req{};
    req.jobHandle = reinterpret_cast<uint64_t>(jobHandle);
    req.infoClass = infoClass;
    req.bufLen    = bufLen;
    req.bufVa     = reinterpret_cast<uint64_t>(buf);
    uint64_t st = NtSyscall3(0xAB, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (returnLength) *returnLength = req.outReturnLen;
    return st;
}

__declspec(dllexport) uint64_t NtTerminateJobObject(void* jobHandle, uint32_t exitStatus) noexcept {
    return NtSyscall3(0xAC, reinterpret_cast<uint64_t>(jobHandle), exitStatus, 0);
}

__declspec(dllexport) uint64_t NtQueueApcThread(
    void* threadHandle,
    void* apcRoutine,
    uint64_t arg1,
    uint64_t arg2,
    uint64_t arg3
) noexcept {
    if (!apcRoutine) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaQueueApcReq req{};
    req.threadHandle = reinterpret_cast<uint64_t>(threadHandle);
    req.apcRoutineVa = reinterpret_cast<uint64_t>(apcRoutine);
    req.arg1         = arg1;
    req.arg2         = arg2;
    req.arg3         = arg3;
    return NtSyscall3(0xAD, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtTestAlert() noexcept {
    return NtSyscall3(0xAE, 0, 0, 0);
}

__declspec(dllexport) uint64_t NtDelayExecution(uint32_t alertable, uint64_t delayMs) noexcept {
    return NtSyscall3(0xAF, alertable ? 1ULL : 0ULL, delayMs, 0);
}

__declspec(dllexport) uint64_t NtQueryJobApcTelemetry(micant::abi::MicaJobApcTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB1, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 11. Milestone 42: Per-CPU KPRCB Process Affinity & Telemetry (0x1C, 0xB2)
// ============================================================================

__declspec(dllexport) uint64_t NtSetInformationProcess(
    void* processHandle,
    uint32_t processInfoClass,
    const void* processInfoBuf,
    uint32_t processInfoLen
) noexcept {
    if (!processInfoBuf || processInfoLen < sizeof(uint32_t)) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    return NtSyscall3(
        0x1C,
        reinterpret_cast<uint64_t>(processHandle),
        processInfoClass,
        reinterpret_cast<uint64_t>(processInfoBuf)
    );
}

__declspec(dllexport) uint64_t NtQueryKprcbTelemetry(micant::abi::MicaKprcbTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB2, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 12. Milestone 43: Boot/HAL/CPU Security Telemetry & Hardware CSPRNG (0xB3, 0xB4)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryBootHalSecurity(micant::abi::MicaBootHalSecTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB3, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

__declspec(dllexport) uint64_t NtGenRandom(void* outBuf, uint32_t byteLen) noexcept {
    if (!outBuf || byteLen == 0) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB4, reinterpret_cast<uint64_t>(outBuf), byteLen, 0);
}

// ============================================================================
// 13. Milestone 45: Full Clean-Room Windows NT x64 HAL Telemetry (0xB5)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryHalTelemetry(micant::abi::MicaHalFullTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB5, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 14. Milestone 46: Full Clean-Room Windows NT x64 CPU Security Telemetry (0xB6)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryCpuSecurityTelemetry(micant::abi::MicaCpuSecurityTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB6, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 15. Milestone 47: Full Clean-Room Windows NT x64 Scheduler & SMP Telemetry (0xB7)
// ============================================================================

__declspec(dllexport) uint64_t NtQuerySchedulerSmpTelemetry(micant::abi::MicaSchedulerSmpTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB7, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 16. Milestone 48: HMB 2.0 + Windows NT x64 Memory Manager (Mm/VMM) (0xB8..0xBB)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryHmbMmTelemetry(micant::abi::MicaHmbMmTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xB8, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

__declspec(dllexport) uint64_t NtLockVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    size_t* regionSize,
    uint32_t* outPagesLocked
) noexcept {
    if (!baseAddress || !*baseAddress || !regionSize || *regionSize == 0) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaLockVmReq req{};
    req.baseAddress = reinterpret_cast<uint64_t>(*baseAddress);
    req.regionSize  = *regionSize;
    uint64_t st = NtSyscall3(0xB9, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (outPagesLocked) *outPagesLocked = req.outPagesAffected;
    return st;
}

__declspec(dllexport) uint64_t NtUnlockVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    size_t* regionSize,
    uint32_t* outPagesUnlocked
) noexcept {
    if (!baseAddress || !*baseAddress || !regionSize || *regionSize == 0) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaLockVmReq req{};
    req.baseAddress = reinterpret_cast<uint64_t>(*baseAddress);
    req.regionSize  = *regionSize;
    uint64_t st = NtSyscall3(0xBA, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (outPagesUnlocked) *outPagesUnlocked = req.outPagesAffected;
    return st;
}

__declspec(dllexport) uint64_t NtFlushVirtualMemory(
    void* /*processHandle*/,
    void** baseAddress,
    size_t* regionSize,
    uint32_t* outPagesFlushed
) noexcept {
    if (!baseAddress || !*baseAddress || !regionSize || *regionSize == 0) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaLockVmReq req{};
    req.baseAddress = reinterpret_cast<uint64_t>(*baseAddress);
    req.regionSize  = *regionSize;
    uint64_t st = NtSyscall3(0xBB, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (outPagesFlushed) *outPagesFlushed = req.outPagesAffected;
    return st;
}

// ============================================================================
// 17. Milestone 49: 100% Clean-Room NT Object Manager (Ob) & Modern Sync (0xBC..0xC3)
// ============================================================================

static void NtdllCopyAsciiToFixed(char* dst, size_t cap, const char* src) noexcept {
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

__declspec(dllexport) uint64_t NtQueryObFullTelemetry(micant::abi::MicaObFullTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xBC, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

__declspec(dllexport) uint64_t NtCreateDirectoryObject(
    void** directoryHandle,
    uint32_t desiredAccess,
    const char* path,
    uint32_t handleAttributes
) noexcept {
    if (!directoryHandle || !path) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaDirectoryObjReq req{};
    NtdllCopyAsciiToFixed(req.path, sizeof(req.path), path);
    req.op               = micant::abi::MICA_DIR_OP_CREATE;
    req.desiredAccess    = desiredAccess;
    req.handleAttributes = handleAttributes;
    uint64_t st = NtSyscall3(0xBD, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st == NT_STATUS_SUCCESS || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
        *directoryHandle = reinterpret_cast<void*>(req.handle);
    } else {
        *directoryHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtOpenDirectoryObject(
    void** directoryHandle,
    uint32_t desiredAccess,
    const char* path,
    uint32_t handleAttributes
) noexcept {
    if (!directoryHandle || !path) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaDirectoryObjReq req{};
    NtdllCopyAsciiToFixed(req.path, sizeof(req.path), path);
    req.op               = micant::abi::MICA_DIR_OP_OPEN;
    req.desiredAccess    = desiredAccess;
    req.handleAttributes = handleAttributes;
    uint64_t st = NtSyscall3(0xBD, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st == NT_STATUS_SUCCESS) {
        *directoryHandle = reinterpret_cast<void*>(req.handle);
    } else {
        *directoryHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtQueryDirectoryObject(
    void* directoryHandle,
    micant::abi::MicaDirectoryQueryResp* outResp
) noexcept {
    if (!directoryHandle || !outResp) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaDirectoryObjReq req{};
    req.op     = micant::abi::MICA_DIR_OP_QUERY;
    req.handle = reinterpret_cast<uint64_t>(directoryHandle);
    return NtSyscall3(0xBD, reinterpret_cast<uint64_t>(&req), reinterpret_cast<uint64_t>(outResp), 0);
}

__declspec(dllexport) uint64_t NtCreateSymbolicLinkObject(
    void** linkHandle,
    uint32_t desiredAccess,
    const char* path,
    const char* target,
    uint32_t handleAttributes
) noexcept {
    if (!linkHandle || !path || !target) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaSymlinkObjReq req{};
    NtdllCopyAsciiToFixed(req.path, sizeof(req.path), path);
    NtdllCopyAsciiToFixed(req.target, sizeof(req.target), target);
    req.op               = micant::abi::MICA_SYMLINK_OP_CREATE;
    req.desiredAccess    = desiredAccess;
    req.handleAttributes = handleAttributes;
    uint64_t st = NtSyscall3(0xBE, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st == NT_STATUS_SUCCESS || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
        *linkHandle = reinterpret_cast<void*>(req.handle);
    } else {
        *linkHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtOpenSymbolicLinkObject(
    void** linkHandle,
    uint32_t desiredAccess,
    const char* path,
    uint32_t handleAttributes
) noexcept {
    if (!linkHandle || !path) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaSymlinkObjReq req{};
    NtdllCopyAsciiToFixed(req.path, sizeof(req.path), path);
    req.op               = micant::abi::MICA_SYMLINK_OP_OPEN;
    req.desiredAccess    = desiredAccess;
    req.handleAttributes = handleAttributes;
    uint64_t st = NtSyscall3(0xBE, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st == NT_STATUS_SUCCESS) {
        *linkHandle = reinterpret_cast<void*>(req.handle);
    } else {
        *linkHandle = nullptr;
    }
    return st;
}

__declspec(dllexport) uint64_t NtQuerySymbolicLinkObject(
    void* linkHandle,
    char* outTarget,
    uint32_t targetCap
) noexcept {
    if (!linkHandle || !outTarget || targetCap == 0) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaSymlinkObjReq req{};
    req.op     = micant::abi::MICA_SYMLINK_OP_QUERY;
    req.handle = reinterpret_cast<uint64_t>(linkHandle);
    uint64_t st = NtSyscall3(0xBE, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (st == NT_STATUS_SUCCESS) {
        NtdllCopyAsciiToFixed(outTarget, targetCap, req.target);
    }
    return st;
}

__declspec(dllexport) uint64_t NtResolveSymbolicLinkChain(
    const char* path,
    char* outResolved,
    uint32_t outCap,
    uint32_t* outHopCount
) noexcept {
    if (!path || !outResolved || outCap == 0) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaSymlinkObjReq req{};
    NtdllCopyAsciiToFixed(req.path, sizeof(req.path), path);
    req.op = micant::abi::MICA_SYMLINK_OP_RESOLVE;
    uint64_t st = NtSyscall3(0xBE, reinterpret_cast<uint64_t>(&req), 0, 0);
    if (outHopCount) *outHopCount = req.outHopCount;
    if (st == NT_STATUS_SUCCESS) {
        NtdllCopyAsciiToFixed(outResolved, outCap, req.target);
    }
    return st;
}

__declspec(dllexport) uint64_t NtMakePermanentObject(void* handle) noexcept {
    return NtSyscall3(0xBF, micant::abi::MICA_PERM_OP_MAKE_PERMANENT, reinterpret_cast<uint64_t>(handle), 0);
}

__declspec(dllexport) uint64_t NtMakeTemporaryObject(void* handle) noexcept {
    return NtSyscall3(0xBF, micant::abi::MICA_PERM_OP_MAKE_TEMPORARY, reinterpret_cast<uint64_t>(handle), 0);
}

__declspec(dllexport) uint64_t NtCompareObjects(void* firstHandle, void* secondHandle) noexcept {
    return NtSyscall3(
        0xBF,
        micant::abi::MICA_PERM_OP_COMPARE_HANDLES,
        reinterpret_cast<uint64_t>(firstHandle),
        reinterpret_cast<uint64_t>(secondHandle)
    );
}

__declspec(dllexport) uint64_t NtPulseEvent(void* eventHandle, int32_t* previousState) noexcept {
    return NtSyscall3(0xC0, reinterpret_cast<uint64_t>(eventHandle), reinterpret_cast<uint64_t>(previousState), 0);
}

__declspec(dllexport) uint64_t NtSignalObjectAndWait(
    void* signalHandle,
    void* waitHandle,
    uint64_t timeoutMs,
    uint32_t alertable
) noexcept {
    micant::abi::MicaSignalAndWaitReq req{};
    req.signalHandle = reinterpret_cast<uint64_t>(signalHandle);
    req.waitHandle   = reinterpret_cast<uint64_t>(waitHandle);
    req.timeoutMs    = timeoutMs;
    req.alertable    = alertable;
    return NtSyscall3(0xC1, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtWaitOnAddress(
    const void* address,
    const void* compareAddress,
    size_t addressSize,
    uint64_t timeoutMs
) noexcept {
    if (!address || !compareAddress ||
        (addressSize != 1 && addressSize != 2 && addressSize != 4 && addressSize != 8)) {
        return NT_STATUS_INVALID_PARAMETER;
    }
    uint64_t cmpVal = 0ULL;
    memcpy(&cmpVal, compareAddress, addressSize);
    micant::abi::MicaWaitAddressReq req{};
    req.addressVa    = reinterpret_cast<uint64_t>(address);
    req.compareValue = cmpVal;
    req.valueSize    = static_cast<uint32_t>(addressSize);
    req.timeoutMs    = timeoutMs;
    return NtSyscall3(0xC2, reinterpret_cast<uint64_t>(&req), 0, 0);
}

__declspec(dllexport) uint64_t NtWakeByAddressSingle(const void* address) noexcept {
    if (!address) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xC3, reinterpret_cast<uint64_t>(address), micant::abi::MICA_WAKE_ADDR_SINGLE, 0);
}

__declspec(dllexport) uint64_t NtWakeByAddressAll(const void* address) noexcept {
    if (!address) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xC3, reinterpret_cast<uint64_t>(address), micant::abi::MICA_WAKE_ADDR_ALL, 0);
}

// ============================================================================
// 18. Milestone 50: Ob Per-Object Security & Scale Telemetry (0xC4..0xC6)
// ============================================================================

__declspec(dllexport) uint64_t NtSetSecurityObject(
    void* handle,
    const micant::abi::MicaSecurityDescriptor* securityDescriptor
) noexcept {
    if (!securityDescriptor) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xC4, reinterpret_cast<uint64_t>(handle), reinterpret_cast<uint64_t>(securityDescriptor), 0);
}

__declspec(dllexport) uint64_t NtQuerySecurityObject(
    void* handle,
    micant::abi::MicaSecurityDescriptor* outSecurityDescriptor
) noexcept {
    if (!outSecurityDescriptor) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xC5, reinterpret_cast<uint64_t>(handle), reinterpret_cast<uint64_t>(outSecurityDescriptor), 0);
}

__declspec(dllexport) uint64_t NtQueryObScaleTelemetry(micant::abi::MicaObScaleTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xC6, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// 19. Milestone 51: Dynamic NUMA/1GiB VM, CPU Sets & Modified Writer (0xC7..0xCB)
// ============================================================================

__declspec(dllexport) uint64_t NtAllocateVirtualMemoryEx(
    micant::abi::MicaAllocVmExReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xC7, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQuerySystemCpuSets(
    micant::abi::MicaCpuSetInfo* outSets,
    uint32_t maxCount,
    uint32_t* outCount
) noexcept {
    if (!outSets || maxCount == 0u || !outCount) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(
        0xC8,
        reinterpret_cast<uint64_t>(outSets),
        static_cast<uint64_t>(maxCount),
        reinterpret_cast<uint64_t>(outCount)
    );
}

__declspec(dllexport) uint64_t NtSetCpuSetInformation(
    const micant::abi::MicaSetCpuSetsReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xC9, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryMmSchedScaleTelemetry(
    micant::abi::MicaMmSchedScaleTelemetry* outTel
) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xCA, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

__declspec(dllexport) uint64_t NtFlushModifiedPagesMica(
    micant::abi::MicaFlushModifiedReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xCB, reinterpret_cast<uint64_t>(req), 0, 0);
}

// ============================================================================
// 20. Milestone 52: Boot + HAL + CPU Security Production-Scale APIs (0xCC..0xCE)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryBootHalCpuScaleTelemetry(
    micant::abi::MicaBootHalCpuScaleTelemetry* outTel,
    uint32_t runKppSelfTest
) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xCC, reinterpret_cast<uint64_t>(outTel), static_cast<uint64_t>(runKppSelfTest), 0);
}

__declspec(dllexport) uint64_t NtSetProcessValidCallTargets(
    micant::abi::MicaCfgSetTargetsReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xCD, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtCheckCfgCallTargetMica(
    micant::abi::MicaCfgCheckTargetReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xCE, reinterpret_cast<uint64_t>(req), 0, 0);
}

// ============================================================================
// 21. Milestone 53: Layered WDM I/O, PnP DevNode Tree, Power (Po) & FltMgr (0xCF..0xD1)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryIoPnpPoTelemetry(
    micant::abi::MicaIoPnpPoScaleTelemetry* outTel,
    micant::abi::MicaPnpTreeSnapshot* outTree
) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xCF, reinterpret_cast<uint64_t>(outTel), reinterpret_cast<uint64_t>(outTree), 0);
}

__declspec(dllexport) uint64_t NtSetThreadExecutionState(
    uint32_t newFlags,
    uint32_t* outPrevFlags
) noexcept {
    return NtSyscall3(0xD0, static_cast<uint64_t>(newFlags), reinterpret_cast<uint64_t>(outPrevFlags), 0);
}

__declspec(dllexport) uint64_t NtRequestDevicePowerStateMica(
    uint32_t devNodeId,
    uint32_t targetDState,
    uint32_t* outActualDState
) noexcept {
    return NtSyscall3(0xD1, static_cast<uint64_t>(devNodeId), static_cast<uint64_t>(targetDState), reinterpret_cast<uint64_t>(outActualDState));
}

// ============================================================================
// 22. Milestone 54: Configuration Manager (Cm) & PE32+ Loader (Ldr) APIs (0xD2..0xD8)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryCmLdrTelemetry(
    micant::abi::MicaCmLdrTelemetry* outTel
) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD2, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

__declspec(dllexport) uint64_t NtCreateKeyExMica(
    micant::abi::MicaCmCreateKeyExReq* req
) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD3, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtDeleteKey(void* keyHandle) noexcept {
    if (!keyHandle) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD4, reinterpret_cast<uint64_t>(keyHandle), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryKey(micant::abi::MicaCmQueryKeyReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD5, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtNotifyChangeKey(micant::abi::MicaCmNotifyKeyReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD6, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtSetKeySecurityMica(
    void* keyHandle,
    const micant::abi::MicaSecurityDescriptor* sd
) noexcept {
    if (!keyHandle || !sd) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD7, reinterpret_cast<uint64_t>(keyHandle), reinterpret_cast<uint64_t>(sd), 0);
}

__declspec(dllexport) uint64_t NtQueryKeySecurityMica(
    void* keyHandle,
    micant::abi::MicaSecurityDescriptor* outSd
) noexcept {
    if (!keyHandle || !outSd) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD7, reinterpret_cast<uint64_t>(keyHandle), reinterpret_cast<uint64_t>(outSd), 1);
}

// ============================================================================
// Milestone 55: Unified Cache Manager (Cc) & File Flush / Seek Syscalls (0xD9..0xDC)
// ============================================================================

__declspec(dllexport) uint64_t NtFlushBuffersFile(void* fileHandle) noexcept {
    if (!fileHandle) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xD9, reinterpret_cast<uint64_t>(fileHandle), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryCcTelemetryMica(micant::abi::MicaCcTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xDA, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

__declspec(dllexport) uint64_t NtSetFilePointerMica(micant::abi::MicaSetFilePointerReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xDB, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtControlCacheMica(micant::abi::MicaCcControlReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xDC, reinterpret_cast<uint64_t>(req), 0, 0);
}

// ============================================================================
// Milestone 56: Security Reference Monitor (Se), LSA, Impersonation & Audit (0xDD..0xE0)
// ============================================================================

__declspec(dllexport) uint64_t NtCreateToken(micant::abi::MicaCreateTokenReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xDD, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtImpersonateTokenMica(micant::abi::MicaImpersonateReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xDE, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQuerySecurityAuditLogMica(
    uint32_t op,
    void* outBuf,
    uint32_t* inMaxOutCount
) noexcept {
    if (!outBuf) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xDF, static_cast<uint64_t>(op), reinterpret_cast<uint64_t>(outBuf), reinterpret_cast<uint64_t>(inMaxOutCount));
}

__declspec(dllexport) uint64_t NtLogonSessionOpMica(micant::abi::MicaLogonSessionOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE0, reinterpret_cast<uint64_t>(req), 0, 0);
}

// ============================================================================
// Milestone 57: NDIS 6, AFD \Device\Afd Sockets, IPv4 Tables & ICMP (0xE1..0xE4)
// ============================================================================

__declspec(dllexport) uint64_t NtAfdSocketOpMica(micant::abi::MicaAfdOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE1, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtAfdPollMica(micant::abi::MicaAfdPollReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE2, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtNetQueryStackTablesMica(
    uint32_t selector,
    void* outBuf,
    uint32_t* inMaxOutCount
) noexcept {
    if (!outBuf) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE3, static_cast<uint64_t>(selector), reinterpret_cast<uint64_t>(outBuf), reinterpret_cast<uint64_t>(inMaxOutCount));
}

__declspec(dllexport) uint64_t NtNetLoopbackIcmpMica(
    uint32_t destIpNet,
    micant::abi::MicaNetPingReply* outReply
) noexcept {
    if (!outReply) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE4, static_cast<uint64_t>(destIpNet), reinterpret_cast<uint64_t>(outReply), 0);
}

// ============================================================================
// Milestone 58: Win32k / DWM / Hardware Input / Clipboard / WDDM Syscalls (0xE5..0xE8)
// ============================================================================
__declspec(dllexport) uint64_t NtUserWindowOpMica(micant::abi::MicaWin32kOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE5, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtUserInputOpMica(micant::abi::MicaWin32kInputReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE6, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtUserClipboardOpMica(micant::abi::MicaWin32kClipboardReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE7, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtWin32kQueryTelemetryMica(micant::abi::MicaWin32kTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE8, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// Milestone 59: Layered NT Storage Stack, PartMgr, MountMgr & Volume Syscalls (0xE9..0xEA)
// ============================================================================
__declspec(dllexport) uint64_t NtStorageStackOpMica(micant::abi::MicaStorageOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xE9, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtQueryStorageStackTelemetryMica(micant::abi::MicaStorageTelemetry* outTel) noexcept {
    if (!outTel) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xEA, reinterpret_cast<uint64_t>(outTel), 0, 0);
}

// ============================================================================
// Milestone 61: Audio / Intel HDA / PortCls & USB 3.0 xHCI Syscalls (0xEB..0xEC)
// ============================================================================
__declspec(dllexport) uint64_t NtAudioControlMica(micant::abi::MicaAudioControlReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xEB, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtUsbStackOpMica(micant::abi::MicaUsbStackReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xEC, reinterpret_cast<uint64_t>(req), 0, 0);
}

// ============================================================================
// Milestone 62: Cross-Process VM/Context, Dbgk, ETW & MDMP Syscalls (0xED..0xF0)
// ============================================================================
__declspec(dllexport) uint64_t NtProcessVmContextOpMica(micant::abi::MicaProcVmCtxReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xED, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtDebugOpMica(micant::abi::MicaDebugOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xEE, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtEtwOpMica(micant::abi::MicaEtwOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xEF, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtWriteCrashDumpMica(micant::abi::MicaCrashDumpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF0, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtReadVirtualMemory(
    void* processHandle, const void* baseAddress, void* buffer, size_t numberOfBytesToRead, size_t* numberOfBytesRead
) noexcept {
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_READ_VM;
    req.handle     = reinterpret_cast<uint64_t>(processHandle);
    req.remoteVa   = reinterpret_cast<uint64_t>(baseAddress);
    req.localBufVa = reinterpret_cast<uint64_t>(buffer);
    req.byteLength = numberOfBytesToRead;
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (numberOfBytesRead) *numberOfBytesRead = static_cast<size_t>(req.outValue);
    return st;
}

__declspec(dllexport) uint64_t NtWriteVirtualMemory(
    void* processHandle, void* baseAddress, const void* buffer, size_t numberOfBytesToWrite, size_t* numberOfBytesWritten
) noexcept {
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_WRITE_VM;
    req.handle     = reinterpret_cast<uint64_t>(processHandle);
    req.remoteVa   = reinterpret_cast<uint64_t>(baseAddress);
    req.localBufVa = reinterpret_cast<uint64_t>(buffer);
    req.byteLength = numberOfBytesToWrite;
    uint64_t st = NtProcessVmContextOpMica(&req);
    if (numberOfBytesWritten) *numberOfBytesWritten = static_cast<size_t>(req.outValue);
    return st;
}

__declspec(dllexport) uint64_t NtGetContextThread(void* threadHandle, micant::abi::MicaThreadContext64* ctx) noexcept {
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_GET_CONTEXT;
    req.handle     = reinterpret_cast<uint64_t>(threadHandle);
    req.localBufVa = reinterpret_cast<uint64_t>(ctx);
    req.byteLength = sizeof(micant::abi::MicaThreadContext64);
    return NtProcessVmContextOpMica(&req);
}

__declspec(dllexport) uint64_t NtSetContextThread(void* threadHandle, const micant::abi::MicaThreadContext64* ctx) noexcept {
    micant::abi::MicaProcVmCtxReq req{};
    req.op         = micant::abi::MICA_VMCTX_OP_SET_CONTEXT;
    req.handle     = reinterpret_cast<uint64_t>(threadHandle);
    req.localBufVa = reinterpret_cast<uint64_t>(ctx);
    req.byteLength = sizeof(micant::abi::MicaThreadContext64);
    return NtProcessVmContextOpMica(&req);
}

__declspec(dllexport) uint64_t NtCreateDebugObject(void** outDbgHandle, uint32_t /*desiredAccess*/) noexcept {
    if (!outDbgHandle) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaDebugOpReq req{};
    req.op = micant::abi::MICA_DBG_OP_CREATE_OBJECT;
    uint64_t st = NtDebugOpMica(&req);
    if (st == 0ULL) *outDbgHandle = reinterpret_cast<void*>(req.outValue);
    return st;
}

__declspec(dllexport) uint64_t NtDebugActiveProcess(uint32_t targetPid, void* dbgHandle) noexcept {
    micant::abi::MicaDebugOpReq req{};
    req.op          = micant::abi::MICA_DBG_OP_ATTACH_PROCESS;
    req.targetPid   = targetPid;
    req.debugHandle = reinterpret_cast<uint64_t>(dbgHandle);
    return NtDebugOpMica(&req);
}

__declspec(dllexport) uint64_t NtRemoveProcessDebug(uint32_t targetPid, void* dbgHandle) noexcept {
    micant::abi::MicaDebugOpReq req{};
    req.op          = micant::abi::MICA_DBG_OP_DETACH_PROCESS;
    req.targetPid   = targetPid;
    req.debugHandle = reinterpret_cast<uint64_t>(dbgHandle);
    return NtDebugOpMica(&req);
}

__declspec(dllexport) uint64_t NtWaitForDebugEvent(void* dbgHandle, micant::abi::MicaDebugEvent* outEv) noexcept {
    if (!outEv) return NT_STATUS_INVALID_PARAMETER;
    micant::abi::MicaDebugOpReq req{};
    req.op          = micant::abi::MICA_DBG_OP_WAIT_EVENT;
    req.debugHandle = reinterpret_cast<uint64_t>(dbgHandle);
    req.userBufVa   = reinterpret_cast<uint64_t>(outEv);
    req.userBufLen  = sizeof(micant::abi::MicaDebugEvent);
    return NtDebugOpMica(&req);
}

__declspec(dllexport) uint64_t NtDebugContinue(uint32_t targetPid, uint32_t targetTid, uint32_t continueStatus) noexcept {
    micant::abi::MicaDebugOpReq req{};
    req.op        = micant::abi::MICA_DBG_OP_CONTINUE_EVENT;
    req.targetPid = targetPid;
    req.targetTid = targetTid;
    req.param32   = continueStatus;
    return NtDebugOpMica(&req);
}

// ============================================================================
// Milestone 63: CNG Crypto (0xF1), DPAPI/CertStore (0xF2) & Code Integrity (0xF3)
// ============================================================================
__declspec(dllexport) uint64_t NtCngCryptoOpMica(micant::abi::MicaCngOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF1, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtDpapiCertOpMica(micant::abi::MicaDpapiCertOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF2, reinterpret_cast<uint64_t>(req), 0, 0);
}

__declspec(dllexport) uint64_t NtCodeIntegrityOpMica(micant::abi::MicaCiOpReq* req) noexcept {
    if (!req) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF3, reinterpret_cast<uint64_t>(req), 0, 0);
}

// ============================================================================
// Milestone 64: API-Set Schema v6 Resolver (PEB+0x68) & Scaling Telemetry (0xF4)
// ============================================================================
__declspec(dllexport) uint32_t LdrResolveApiSetNameMica(
    const char* contractName,
    char* outHostDll,
    uint32_t outCap
) noexcept {
    if (!contractName || !outHostDll || outCap < 8u) return 0u;
    uint64_t pebVa = SehReadPebVa();
    if (pebVa >= 0x10000ULL) {
        uint64_t apiSetPtr = *reinterpret_cast<const uint64_t*>(pebVa + micant::abi::MICA_PEB_APISET_PTR_OFFSET);
        if (apiSetPtr >= 0x10000ULL &&
            micant::abi::resolveApiSetV6InNamespace(
                reinterpret_cast<const uint8_t*>(apiSetPtr), contractName, outHostDll, outCap)) {
            return 1u;
        }
    }
    return micant::abi::resolveApiSetHostAscii(contractName, outHostDll, outCap) ? 1u : 0u;
}

__declspec(dllexport) uint64_t NtQueryScalingCompatTelemetry(
    micant::abi::MicaScalingCompatTelemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaScalingCompatTelemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF4, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 65: Hardware WoW64 Native Syscalls (SSNs 0xF5, 0xF6, 0xF7)
// ============================================================================
__declspec(dllexport) uint64_t NtQueryWow64Telemetry(
    micant::abi::MicaWow64Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaWow64Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF5, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtWow64MemoryControl(
    micant::abi::MicaWow64MemReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaWow64MemReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF6, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtWow64FsRedirControl(
    uint32_t action,
    uint64_t newVal,
    uint64_t* outPrev
) noexcept {
    return NtSyscall3(0xF7, action, newVal, reinterpret_cast<uint64_t>(outPrev));
}

// ============================================================================
// Milestone 66: Multi-Core SMP Threading & 166-Export WDK Telemetry (SSN 0xF8)
// ============================================================================
__declspec(dllexport) uint64_t NtQueryMtThreadTelemetry(
    micant::abi::MicaMtThreadTelemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaMtThreadTelemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF8, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 67: Directory Change Notification (0xF9), FS Metadata/Links (0xFA),
//               & FS67 Telemetry (0xFB)
// ============================================================================
__declspec(dllexport) uint64_t NtNotifyChangeDirectoryFile(
    micant::abi::MicaDirNotifyReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDirNotifyReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xF9, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtFsMetaControl(
    micant::abi::MicaFsMetaReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaFsMetaReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xFA, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryFs67Telemetry(
    micant::abi::MicaFs67Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaFs67Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xFB, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 68: Multi-Core Network Ecosystem Telemetry (SSN 0xFC)
__declspec(dllexport) uint64_t NtQueryNet68Telemetry(
    micant::abi::MicaNet68Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaNet68Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xFC, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 69: System Telemetry, Toolhelp32, PSAPI & 186-Export WDK Telemetry (SSN 0xFD)
__declspec(dllexport) uint64_t NtQuerySysInfo69Telemetry(
    micant::abi::MicaSysInfo69Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaSysInfo69Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xFD, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 70: Authentic Ring-0 Service Control Manager (SSN 0xFE) & Diag70 Telemetry (SSN 0xFF)
__declspec(dllexport) uint64_t NtScmOpMica(
    micant::abi::MicaScmOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaScmOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xFE, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryDiag70Telemetry(
    micant::abi::MicaDiag70Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaDiag70Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0xFF, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 71: Process Env/CWD Inheritance, CREATE_SUSPENDED & 200-Export WDK Telemetry (SSN 0x100)
__declspec(dllexport) uint64_t NtQueryProcEnv71Telemetry(
    micant::abi::MicaProcEnv71Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaProcEnv71Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x100, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 72: Authentic Ring-0 Event Log Service & Hardware UUID (SSN 0x101) + Telemetry (SSN 0x102)
__declspec(dllexport) uint64_t NtEventLogOpMica(
    micant::abi::MicaEventLogOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaEventLogOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x101, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryRpcEvt72Telemetry(
    micant::abi::MicaRpcEvt72Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaRpcEvt72Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x102, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 73: Authentic Ring-0 SSPI (SSN 0x103) & SspiOle73 Telemetry (SSN 0x104)
__declspec(dllexport) uint64_t NtSspiOpMica(
    micant::abi::MicaSspiOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaSspiOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x103, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQuerySspiOle73Telemetry(
    micant::abi::MicaSspiOle73Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaSspiOle73Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x104, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 74: Multi-TU Kernel Scaling, Dynamic VAD Slabs & 224-Export WDK Telemetry (SSN 0x105)
__declspec(dllexport) uint64_t NtQueryKernelScale74Telemetry(
    micant::abi::MicaKernelScale74Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaKernelScale74Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x105, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Milestone 75: Ring-0 Terminal Services (WTS) & LAN Manager Executive (SSN 0x106 & 0x107)
__declspec(dllexport) uint64_t NtNetWtsOpMica(
    micant::abi::MicaNetWtsOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNetWtsOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x106, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryNetWts75Telemetry(
    micant::abi::MicaNetWts75Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaNetWts75Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x107, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtPnpPowerOpMica(
    micant::abi::MicaPnpPwrOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaPnpPwrOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x108, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryPnpPwr76Telemetry(
    micant::abi::MicaPnpPwr76Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaPnpPwr76Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x109, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtDnsTrustOpMica(
    micant::abi::MicaDnsTrustOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDnsTrustOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x10A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryDnsTrust77Telemetry(
    micant::abi::MicaDnsTrust77Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaDnsTrust77Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x10B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtComRuntimeOpMica(
    micant::abi::MicaComRtOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaComRtOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x10C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryComRt78Telemetry(
    micant::abi::MicaComRt78Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaComRt78Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x10D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtDwmDxgiOpMica(
    micant::abi::MicaDwmDxgiOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDwmDxgiOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x10E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryDwmDxgi79Telemetry(
    micant::abi::MicaDwmDxgi79Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaDwmDxgi79Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x10F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtD3dD2dOpMica(
    micant::abi::MicaD3dD2dOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dD2dOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x110, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryD3dD2d80Telemetry(
    micant::abi::MicaD3dD2d80Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaD3dD2d80Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x111, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtD3d12DWriteOpMica(
    micant::abi::MicaD3d12DWriteOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3d12DWriteOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x112, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryD3d12DWrite81Telemetry(
    micant::abi::MicaD3d12DWrite81Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaD3d12DWrite81Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x113, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtKtmWnfKspOpMica(
    micant::abi::MicaKtmWnfKspOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaKtmWnfKspOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x114, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryKtmWnfKsp82Telemetry(
    micant::abi::MicaKtmWnfKsp82Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaKtmWnfKsp82Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x115, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Authentic Windows 10/11 Native Windows Notification Facility (WNF) Exports
__declspec(dllexport) uint32_t NtCreateWnfStateName(
    uint64_t*   stateName,
    uint32_t    nameLifetime,
    uint32_t    dataScope,
    uint8_t     /*persistData*/,
    const void* /*typeId*/,
    uint32_t    /*maxStateSize*/,
    const void* /*secDesc*/
) noexcept {
    if (!stateName) return 0xC000000Du;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_WNF_CREATE;
    req.param1 = (nameLifetime >= 2u || dataScope >= 2u) ? micant::abi::MICA_WNF_SCOPE_PROCESS_TEMP : dataScope;
    req.val64  = *stateName;
    uint64_t nt = NtSyscall3(0x114, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    if (req.status == 0u) *stateName = req.val64;
    return req.status;
}

__declspec(dllexport) uint32_t NtUpdateWnfStateData(
    const uint64_t* stateName,
    const void*     buffer,
    uint32_t        length,
    const void*     /*typeId*/,
    const void*     /*explicitScope*/,
    uint32_t        matchingChangeStamp,
    uint32_t        checkStamp
) noexcept {
    if (!stateName) return 0xC000000Du;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op         = micant::abi::MICA_K82_OP_WNF_UPDATE;
    req.val64      = *stateName;
    req.inBufVa    = reinterpret_cast<uint64_t>(buffer);
    req.inBufBytes = length;
    req.param1     = matchingChangeStamp;
    req.param2     = checkStamp;
    uint64_t nt = NtSyscall3(0x114, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    return req.status;
}

__declspec(dllexport) uint32_t NtQueryWnfStateData(
    const uint64_t* stateName,
    const void*     /*typeId*/,
    const void*     /*explicitScope*/,
    uint32_t*       changeStamp,
    void*           buffer,
    uint32_t*       bufferSize
) noexcept {
    if (!stateName || !bufferSize) return 0xC000000Du;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op          = micant::abi::MICA_K82_OP_WNF_QUERY;
    req.val64       = *stateName;
    req.outBufVa    = reinterpret_cast<uint64_t>(buffer);
    req.outBufBytes = *bufferSize;
    uint64_t nt = NtSyscall3(0x114, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    if (changeStamp) *changeStamp = req.param1;
    *bufferSize = req.outLen;
    return req.status;
}

__declspec(dllexport) uint32_t NtDeleteWnfStateData(
    const uint64_t* stateName,
    const void*     /*explicitScope*/
) noexcept {
    if (!stateName) return 0xC000000Du;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op    = micant::abi::MICA_K82_OP_WNF_DELETE_DATA;
    req.val64 = *stateName;
    uint64_t nt = NtSyscall3(0x114, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    return req.status;
}

__declspec(dllexport) uint32_t NtDeleteWnfStateName(const uint64_t* stateName) noexcept {
    if (!stateName) return 0xC000000Du;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op    = micant::abi::MICA_K82_OP_WNF_DELETE_NAME;
    req.val64 = *stateName;
    uint64_t nt = NtSyscall3(0x114, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    return req.status;
}

// ============================================================================
// Milestone 83: Windows 11 IoRing, Extended VM Placeholders, ShCore & UxTheme
//               Native Syscall Gateways (SSN 0x116 & 0x117)
// ============================================================================

__declspec(dllexport) uint64_t NtIoRingVmThemeOpMica(
    micant::abi::MicaIoRingVmThemeOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaIoRingVmThemeOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x116, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryIoRingVmTheme83Telemetry(
    micant::abi::MicaIoRingVmTheme83Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaIoRingVmTheme83Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x117, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint32_t NtQueryIoRingCapabilities(
    micant::abi::MicaIoRingCaps* outCaps,
    uint32_t capsLen
) noexcept {
    if (!outCaps || capsLen < sizeof(micant::abi::MicaIoRingCaps)) return 0xC000000Du;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op          = micant::abi::MICA_M83_OP_IORING_QUERY_CAPS;
    req.outBufVa    = reinterpret_cast<uint64_t>(outCaps);
    req.outBufBytes = capsLen;
    uint64_t nt = NtSyscall3(0x116, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    return req.status;
}

__declspec(dllexport) uint32_t NtCreateIoRing(
    void** outHandle,
    uint32_t version,
    uint32_t sqSize,
    uint32_t cqSize
) noexcept {
    if (!outHandle) return 0xC000000Du;
    *outHandle = nullptr;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_IORING_CREATE;
    req.param1 = sqSize;
    req.param2 = cqSize;
    req.param3 = version;
    uint64_t nt = NtSyscall3(0x116, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    if (req.status == 0u) *outHandle = reinterpret_cast<void*>(req.handle);
    return req.status;
}

__declspec(dllexport) uint32_t NtSubmitIoRing(
    void* hIoRing,
    uint32_t waitOps,
    uint32_t timeoutMs,
    uint32_t* outSubmitted
) noexcept {
    if (!hIoRing) return 0xC0000008u;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_IORING_SUBMIT;
    req.handle = reinterpret_cast<uint64_t>(hIoRing);
    req.param3 = waitOps;
    req.param4 = timeoutMs;
    uint64_t nt = NtSyscall3(0x116, reinterpret_cast<uint64_t>(&req), sizeof(req), 0);
    if (nt != 0ULL) return static_cast<uint32_t>(nt);
    if (outSubmitted) *outSubmitted = req.param4;
    return req.status;
}

// ============================================================================
// Milestone 84: ConfigMgr, USB HID, Authz & PDH Native Syscall Gateways (0x118 & 0x119)
// ============================================================================

__declspec(dllexport) uint64_t NtCfgHidAuthzPdhOpMica(
    micant::abi::MicaCfgHidAuthzPdhOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCfgHidAuthzPdhOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x118, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryCfgHidAuthzPdh84Telemetry(
    micant::abi::MicaCfgHidAuthzPdh84Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaCfgHidAuthzPdh84Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x119, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 85: WinInet, AVRT MMCSS, IMM32 & MSIMG32 Syscall Gateways (0x11A & 0x11B)
// ============================================================================

__declspec(dllexport) uint64_t NtWinInetAvrtImmMsImgOpMica(
    micant::abi::MicaWinInetAvrtImmMsImgOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaWinInetAvrtImmMsImgOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x11A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM85Telemetry(
    micant::abi::MicaM85Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM85Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x11B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 86: Compression, WNet MPR, XInput & DirectSound Gateways (0x11C & 0x11D)
// ============================================================================

__declspec(dllexport) uint64_t NtCabMprXInputDsoundOpMica(
    micant::abi::MicaCabMprXInputDsoundOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCabMprXInputDsoundOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x11C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM86Telemetry(
    micant::abi::MicaM86Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM86Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x11D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 87: Property System, WER, CryptNet & OleAcc Gateways (0x11E & 0x11F)
// ============================================================================

__declspec(dllexport) uint64_t NtPropWerCryptAccOpMica(
    micant::abi::MicaPropWerCryptAccOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaPropWerCryptAccOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x11E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM87Telemetry(
    micant::abi::MicaM87Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM87Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x11F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 88: MSWSOCK, DHCP, Native Wi-Fi & Bluetooth Gateways (0x120 & 0x121)
// ============================================================================

__declspec(dllexport) uint64_t NtNetWlanBthOpMica(
    micant::abi::MicaNetWlanBthOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNetWlanBthOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x120, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM88Telemetry(
    micant::abi::MicaM88Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM88Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x121, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 89: HTTP.SYS, URLMON, CredUI & PC/SC Smart Card Gateways (0x122 & 0x123)
// ============================================================================

__declspec(dllexport) uint64_t NtHttpUrlCredScardOpMica(
    micant::abi::MicaHttpUrlCredScardOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaHttpUrlCredScardOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x122, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM89Telemetry(
    micant::abi::MicaM89Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM89Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x123, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 90: RAS/VPN, Unicode Norm/IDNA, WCS/ICC & VHD/VHDX Gateways (0x124 & 0x125)
// ============================================================================

__declspec(dllexport) uint64_t NtRasNormCmsVhdOpMica(
    micant::abi::MicaRasNormCmsVhdOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaRasNormCmsVhdOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x124, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM90Telemetry(
    micant::abi::MicaM90Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM90Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x125, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 91: OpenGL/WGL, Direct3D 9, DirectInput 8 & ImageHlp Gateways (0x126 & 0x127)
// ============================================================================

__declspec(dllexport) uint64_t NtGlD3d9DiImgOpMica(
    micant::abi::MicaGlD3d9DiImgOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaGlD3d9DiImgOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x126, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM91Telemetry(
    micant::abi::MicaM91Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM91Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x127, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 92: Media Foundation, Windows Installer, TAPI 2.2 & SNMP (0x128 & 0x129)
// ============================================================================

__declspec(dllexport) uint64_t NtMfMsiTapiSnmpOpMica(
    micant::abi::MicaMfMsiTapiSnmpOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaMfMsiTapiSnmpOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x128, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM92Telemetry(
    micant::abi::MicaM92Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM92Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x129, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 93: D3DCompiler, XmlLite, FltLib & WFP Firewall (0x12A & 0x12B)
// ============================================================================

__declspec(dllexport) uint64_t NtD3dcXmlFltWfpOpMica(
    micant::abi::MicaD3dcXmlFltWfpOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dcXmlFltWfpOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x12A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM93Telemetry(
    micant::abi::MicaM93Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM93Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x12B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 94: XAudio2, WLDAP32, ODBC32 & WinUSB — LANDMARK 90 DLLs! (0x12C & 0x12D)
// ============================================================================

__declspec(dllexport) uint64_t NtXa2LdapOdbcWusbOpMica(
    micant::abi::MicaXa2LdapOdbcWusbOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaXa2LdapOdbcWusbOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x12C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM94Telemetry(
    micant::abi::MicaM94Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM94Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x12D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 95: ACM, GLU, Direct3D 10 & CLFS — 94 Known DLLs! (0x12E & 0x12F)
// ============================================================================

__declspec(dllexport) uint64_t NtAcmGluD3d10ClfsOpMica(
    micant::abi::MicaAcmGluD3d10ClfsOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAcmGluD3d10ClfsOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x12E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM95Telemetry(
    micant::abi::MicaM95Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM95Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x12F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 96: Uniscribe, VFW, NTDSAPI & LZ32 — 98 DLLs + 400 WDK! (0x130 & 0x131)
// ============================================================================

__declspec(dllexport) uint64_t NtUspVfwNtdsLzOpMica(
    micant::abi::MicaUspVfwNtdsLzOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaUspVfwNtdsLzOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x130, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM96Telemetry(
    micant::abi::MicaM96Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM96Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x131, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 97: LANDMARK 102 Known DLLs (rstrtmgr/slc 100th!/sfc/sensapi) + 408 WDK (0x132 & 0x133)
// ============================================================================

__declspec(dllexport) uint64_t NtRmSlcSfcSensOpMica(
    micant::abi::MicaRmSlcSfcSensOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaRmSlcSfcSensOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x132, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM97Telemetry(
    micant::abi::MicaM97Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM97Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x133, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 98: 106 Known DLLs (esent/tdh/dxva2/windowscodecs) + 416 WDK (0x134 & 0x135)
// ============================================================================

__declspec(dllexport) uint64_t NtEseTdhDxvaWicOpMica(
    micant::abi::MicaEseTdhDxvaWicOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaEseTdhDxvaWicOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x134, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM98Telemetry(
    micant::abi::MicaM98Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM98Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x135, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 99: 110 Known DLLs (gdiplus/cryptui/t2embed/faultrep) + 424 WDK (0x136 & 0x137)
// ============================================================================

__declspec(dllexport) uint64_t NtGdipCuiT2eFrepOpMica(
    micant::abi::MicaGdipCuiT2eFrepOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaGdipCuiT2eFrepOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x136, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM99Telemetry(
    micant::abi::MicaM99Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM99Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x137, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 100 CENTURY SEAL: 114 Known DLLs (oledlg/rtutils/mgmtapi/srclient) + 432 WDK (0x138 & 0x139)
// ============================================================================

__declspec(dllexport) uint64_t NtOleRtMgmtSrOpMica(
    micant::abi::MicaOleRtMgmtSrOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaOleRtMgmtSrOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x138, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM100Telemetry(
    micant::abi::MicaM100Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM100Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x139, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 101: 118 Known DLLs (tbs/wscapi/davclnt/cscapi) + LANDMARK 440 WDK (0x13A & 0x13B)
// ============================================================================

__declspec(dllexport) uint64_t NtTbsWscDavCscOpMica(
    micant::abi::MicaTbsWscDavCscOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaTbsWscDavCscOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x13A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM101Telemetry(
    micant::abi::MicaM101Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM101Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x13B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 102: LANDMARK 122 Known DLLs (newdev/loadperf #120!/odbccp32/prntvpt) + 448 WDK (0x13C & 0x13D)
// ============================================================================

__declspec(dllexport) uint64_t NtNdevLperfOdbccPtOpMica(
    micant::abi::MicaNdevLperfOdbccPtOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNdevLperfOdbccPtOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x13C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM102Telemetry(
    micant::abi::MicaM102Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM102Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x13D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 103: 126 Known DLLs (msdmo/ddraw/dcomp/dciman32) + LANDMARK 456 WDK (0x13E & 0x13F)
// ============================================================================

__declspec(dllexport) uint64_t NtDmoDdDcDciOpMica(
    micant::abi::MicaDmoDdDcDciOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDmoDdDcDciOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x13E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM103Telemetry(
    micant::abi::MicaM103Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM103Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x13F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 104: LANDMARK 130 Known DLLs (hlink/icm32/txfw32/gpedit) + 464 WDK (0x140 & 0x141)
// ============================================================================

__declspec(dllexport) uint64_t NtHlinkIcmTxfGpOpMica(
    micant::abi::MicaHlinkIcmTxfGpOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaHlinkIcmTxfGpOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x140, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM104Telemetry(
    micant::abi::MicaM104Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM104Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x141, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 105: 134 Known DLLs (avicap32/shfolder/url/rasdlg) + 0xFFxx Ext Tags + 472 WDK (0x142 & 0x143)
// ============================================================================

__declspec(dllexport) uint64_t NtAviShfUrlRasOpMica(
    micant::abi::MicaAviShfUrlRasOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAviShfUrlRasOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x142, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM105Telemetry(
    micant::abi::MicaM105Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM105Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x143, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 106: 138 Known DLLs (scarddlg/mqrt/qwave/ndfapi) + LANDMARK 153 API-Sets + LANDMARK 480 WDK (0x144 & 0x145)
// ============================================================================

__declspec(dllexport) uint64_t NtScMqQosNdfOpMica(
    micant::abi::MicaScMqQosNdfOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaScMqQosNdfOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x144, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM106Telemetry(
    micant::abi::MicaM106Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM106Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x145, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 107: LANDMARK 142 Known DLLs (140+! aclui/activeds/clusapi/traffic) + 157 API-Sets + LANDMARK 488 WDK (0x146 & 0x147)
// ============================================================================

__declspec(dllexport) uint64_t NtAclAdsClusTcOpMica(
    micant::abi::MicaAclAdsClusTcOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAclAdsClusTcOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x146, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM107Telemetry(
    micant::abi::MicaM107Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM107Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x147, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 108: 146 Known DLLs (webservices/compstui/wsock32/mfreadwrite) + 161 API-Sets + LANDMARK 496 WDK (0x148 & 0x149)
// ============================================================================

__declspec(dllexport) uint64_t NtWsCpsWskMfrwOpMica(
    micant::abi::MicaWsCpsWskMfrwOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaWsCpsWskMfrwOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x148, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM108Telemetry(
    micant::abi::MicaM108Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM108Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x149, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 109 DOUBLE LANDMARK: 150 Known DLLs (wdsclientapi/evr/p2p/schannel#150!) + 165 API-Sets + LANDMARK 504 WDK (500+!) (0x14A & 0x14B)
// ============================================================================

__declspec(dllexport) uint64_t NtWdsEvrP2pSchOpMica(
    micant::abi::MicaWdsEvrP2pSchOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaWdsEvrP2pSchOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x14A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM109Telemetry(
    micant::abi::MicaM109Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM109Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x14B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 110 LANDMARK 512 WDK (2^9!): 154 Known DLLs (mf/ntlanman/sti/samlib) + 169 API-Sets + LANDMARK 512 WDK (0x14C & 0x14D)
// ============================================================================

__declspec(dllexport) uint64_t NtMfLanStiSamOpMica(
    micant::abi::MicaMfLanStiSamOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaMfLanStiSamOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x14C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM110Telemetry(
    micant::abi::MicaM110Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM110Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x14D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 111: 158 Known DLLs (p2pgraph/mprapi/dpapi/dhcpcsvc6) + 173 API-Sets + LANDMARK 520 WDK (0x14E & 0x14F)
// ============================================================================

__declspec(dllexport) uint64_t NtP2pgMprDpDh6OpMica(
    micant::abi::MicaP2pgMprDpDh6OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaP2pgMprDpDh6OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x14E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM111Telemetry(
    micant::abi::MicaM111Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM111Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x14F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 112 LANDMARK 162 DLLs (160+!): ksuser/dbgeng#160!/avifil32/rpcns4 + 177 API-Sets + 528 WDK (0x150 & 0x151)
// ============================================================================

__declspec(dllexport) uint64_t NtKsDbgAviRnsOpMica(
    micant::abi::MicaKsDbgAviRnsOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaKsDbgAviRnsOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x150, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM112Telemetry(
    micant::abi::MicaM112Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM112Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x151, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 113: 166 Known DLLs (rtm/mspatcha/mapi32/xinput9_1_0) + 181 API-Sets + LANDMARK 536 WDK (0x152 & 0x153)
// ============================================================================

__declspec(dllexport) uint64_t NtRtmPatMapiXi9OpMica(
    micant::abi::MicaRtmPatMapiXi9OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaRtmPatMapiXi9OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x152, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM113Telemetry(
    micant::abi::MicaM113Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM113Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x153, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 114 LANDMARK 170 DLLs: xaudio2_8/d3dcompiler_43/xinput1_3/sspicli#170! + 185 API-Sets + 544 WDK (0x154 & 0x155)
// ============================================================================

__declspec(dllexport) uint64_t NtXa8D3dc43Xi3SspiOpMica(
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaXa8D3dc43Xi3SspiOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x154, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM114Telemetry(
    micant::abi::MicaM114Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM114Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x155, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 115: mi/uiautomationcore/dinput/quartz (174 DLLs) + 189 API-Sets + LANDMARK 552 WDK (0x156 & 0x157)
// ============================================================================

__declspec(dllexport) uint64_t NtMiUiaDiQtzOpMica(
    micant::abi::MicaMiUiaDiQtzOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaMiUiaDiQtzOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x156, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM115Telemetry(
    micant::abi::MicaM115Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM115Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x157, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 116: d3dxof/cryptsp/d3dcompiler_46/xinput1_2 (178 DLLs) + 193 API-Sets + LANDMARK 560 WDK (0x158 & 0x159)
// ============================================================================

__declspec(dllexport) uint64_t NtDxofCspD3dc46Xi2OpMica(
    micant::abi::MicaDxofCspD3dc46Xi2OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDxofCspD3dc46Xi2OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x158, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM116Telemetry(
    micant::abi::MicaM116Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM116Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x159, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 117 DOUBLE LANDMARK: d3dcompiler_42/xinput1_1#180/sfc_os/mscat32 (182 DLLs) + 197 API-Sets + 568 WDK (0x15A & 0x15B)
// ============================================================================

__declspec(dllexport) uint64_t NtD3dc42Xi1SfcCatOpMica(
    micant::abi::MicaD3dc42Xi1SfcCatOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dc42Xi1SfcCatOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x15A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM117Telemetry(
    micant::abi::MicaM117Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM117Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x15B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 118 LANDMARK 201 API-Sets: d3dcompiler_41/dpnet/ntdsbcli/wmi (186 DLLs) + 576 WDK (0x15C & 0x15D)
// ============================================================================

__declspec(dllexport) uint64_t NtD3dc41DpnetNtdsbWmiOpMica(
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x15C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM118Telemetry(
    micant::abi::MicaM118Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM118Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x15D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 119 LANDMARK #190 DLLs: d3dcompiler_40/dsuiext/riched20/odbcbcp + 205 API-Sets + 584 WDK (0x15E & 0x15F)
// ============================================================================

__declspec(dllexport) uint64_t NtD3dc40DsuiRichBcpOpMica(
    micant::abi::MicaD3dc40DsuiRichBcpOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dc40DsuiRichBcpOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x15E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM119Telemetry(
    micant::abi::MicaM119Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM119Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x15F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 120: d3dcompiler_39/icmp/vssapi/iprop (194 DLLs) + 209 API-Sets + 592 WDK (0x160 & 0x161)
// ============================================================================

__declspec(dllexport) uint64_t NtD3dc39IcmpVssIpropOpMica(
    micant::abi::MicaD3dc39IcmpVssIpropOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dc39IcmpVssIpropOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x160, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM120Telemetry(
    micant::abi::MicaM120Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM120Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x161, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 121 MEGA LANDMARK: d3dcompiler_38/d3dx9_43/pstorec/msftedit (198 DLLs)
//   + 213 API-Sets + #600 UNIQUE WDK EXPORTS!! (0x162 & 0x163)
// ============================================================================

__declspec(dllexport) uint64_t NtD3dc38D3dx9PstMsftOpMica(
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dc38D3dx9PstMsftOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x162, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM121Telemetry(
    micant::abi::MicaM121Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM121Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x163, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 122 DOUBLE-CENTURY LANDMARK: d3dcompiler_37/d3dx9_42(#200!)/computecore/computenetwork
//   (202 DLLs!!) + 217 API-Sets + 608 Unique WDK Exports (0x164 & 0x165)
// ============================================================================

__declspec(dllexport) uint64_t NtD3dc37Dx942HcsHcnOpMica(
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaD3dc37Dx942HcsHcnOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x164, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM122Telemetry(
    micant::abi::MicaM122Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM122Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x165, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 123: d3dx9_41/computestorage/winhvplatform/webauthn (206 DLLs)
//   + 221 API-Sets + 616 Unique WDK Exports (0x166 & 0x167)
// ============================================================================

__declspec(dllexport) uint64_t NtDx941HcsStWhpWebAuthnOpMica(
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x166, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM123Telemetry(
    micant::abi::MicaM123Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM123Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x167, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 124 LANDMARK: d3dx9_40/winhvemulation/msdrm/dismapi (#210 DLLs!)
//   + 225 API-Sets + 624 Unique WDK Exports (0x168 & 0x169)
// ============================================================================

__declspec(dllexport) uint64_t NtDx940WhveDrmDismOpMica(
    micant::abi::MicaDx940WhveDrmDismOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDx940WhveDrmDismOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x168, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM124Telemetry(
    micant::abi::MicaM124Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM124Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x169, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 125: d3dx9_39/wslapi/xapofx1_5/x3daudio1_7 (214 DLLs!)
//   + 229 API-Sets + 632 Unique WDK Exports (0x16A & 0x16B)
// ============================================================================

__declspec(dllexport) uint64_t NtDx939WslXapoX3dOpMica(
    micant::abi::MicaDx939WslXapoX3dOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDx939WslXapoX3dOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x16A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM125Telemetry(
    micant::abi::MicaM125Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM125Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x16B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 126: d3dx9_38/mfplay/bcryptprimitives/xinputuap (218 DLLs!)
//   + 233 API-Sets + 640 Unique WDK Exports (0x16C & 0x16D)
// ============================================================================

__declspec(dllexport) uint64_t NtDx938MfpBcprimXiuapOpMica(
    micant::abi::MicaDx938MfpBcprimXiuapOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDx938MfpBcprimXiuapOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x16C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM126Telemetry(
    micant::abi::MicaM126Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM126Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x16D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 127 LANDMARK: d3dx11_43/directml(#220!)/d3dx10_43/cryptbase (#222 DLLs!)
//   + 237 API-Sets + 648 Unique WDK Exports (0x16E & 0x16F)
// ============================================================================

__declspec(dllexport) uint64_t NtDx1143DmlDx1043CbaseOpMica(
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaDx1143DmlDx1043CbaseOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x16E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryM127Telemetry(
    micant::abi::MicaM127Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaM127Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x16F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 128: Deep UEFI Boot, Runtime Services, MAT W^X, 4-Core IA32_PAT
//   & Win32 Firmware Tables / Environment Variables (0x170 & 0x171)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryUefiHardening128(
    micant::abi::MicaUefi128Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaUefi128Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x170, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtFirmwareEnvAndTableOp128(
    micant::abi::MicaFirmwareOpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaFirmwareOpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x171, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 129: Deep Hardware HAL, Live Intel VT-d IOMMU (GSTS.TES=1),
//   MSI-X/Cross-Core IRQ Affinity, Deep ACPI _CRS/PM1a & 4-Core MCE/WHEA (0x172)
// ============================================================================

__declspec(dllexport) uint64_t NtQueryHalHardening129(
    micant::abi::MicaHal129Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHal129Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x172, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 130: Deep CPU Security 100% Parity (Minimal .kvacode KVA Shadow,
//   Hardware PKU PTE Enforcement, Live AMD-V SVM VMRUN/NPT HVCI & Spec Policy)
//   SSNs 0x173 & 0x174
// ============================================================================

__declspec(dllexport) uint64_t NtQueryCpuSecHardening130(
    micant::abi::MicaCpuSec130Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaCpuSec130Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x173, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtCpuSecControl130(
    micant::abi::MicaCpuSec130OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCpuSec130OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x174, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 131: UEFI Boot 100% Parity Closure (Authenticode RSA-2048/PKCS#7
//   + UEFI db/dbx + TPM 2.0 CRB/TCG2 Replay + S4 hiberfil.sys + GOP Modes)
//   SSNs 0x175 & 0x176
// ============================================================================

__declspec(dllexport) uint64_t NtQueryUefiClosure131(
    micant::abi::MicaUefi131Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaUefi131Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x175, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtUefiClosureControl131(
    micant::abi::MicaUefi131OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaUefi131OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x176, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 132: Hardware HAL 100% Parity Closure (Intel VT-d QI/IR/EIM/IRTE
//   + AMD-Vi IOMMUv2 IVRS + Deep ACPI _PRT/FACS + Intel 6300ESB Watchdog)
//   SSNs 0x177 & 0x178
// ============================================================================

__declspec(dllexport) uint64_t NtQueryHalClosure132(
    micant::abi::MicaHal132Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHal132Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x177, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtHalClosureControl132(
    micant::abi::MicaHal132OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaHal132OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x178, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 133: CPU Security 100% Parity Closure (4-Core CR4.PKS/IA32_PKRS
//   #PF.PK + 4-Core SVM VMRUN + 3 Live NPT #NPF (0x400) HVCI Traps + Kernel
//   CFG + PCID/INVPCID + Intel VMX + CET Shadow Stack + LA57/VGIF)
//   SSNs 0x179 & 0x17A
// ============================================================================

__declspec(dllexport) uint64_t NtQueryCpuSecClosure133(
    micant::abi::MicaCpuSec133Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaCpuSec133Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x179, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtCpuSecClosureControl133(
    micant::abi::MicaCpuSec133OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCpuSec133OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x17A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 134: Pillar 4: Kernel Scheduler & SMP 100% Parity Closure
//   (Windows 10/11 CPU Sets & SRAT NUMA Placement, KiBalanceSetManager Boost,
//    Deferred Ready Queue + Cross-NUMA Stealing, 4-Core MCS Queued Spinlock,
//    KeSetCoalescableTimer Timer Coalescing & 4-Core RDTSC Cycle Accounting)
//   SSNs 0x17B & 0x17C
// ============================================================================

__declspec(dllexport) uint64_t NtQuerySchedClosure134(
    micant::abi::MicaSched134Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaSched134Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x17B, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtSchedClosureControl134(
    micant::abi::MicaSched134OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaSched134OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x17C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 135: Pillar 5: Memory Manager & HMB 100% Parity Closure
//   (HMB 2.0 SMKM Virtual Memory Compression Store, NUMA Memory Partitions,
//    Hardware x86-64 MEM_WRITE_WATCH [PTE_DIRTY Bit 6], AWE Physical Windowing
//    & Kernel Pool Tag Usage Accounting) — SSNs 0x17D & 0x17E
// ============================================================================

__declspec(dllexport) uint64_t NtQueryMmClosure135(
    micant::abi::MicaMm135Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaMm135Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x17D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtMmClosureControl135(
    micant::abi::MicaMm135OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaMm135OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x17E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 136: Pillar 6: Object Manager, Synchronization, IPC & SRM Closure
//   (Private Namespaces, 4-Core EX_PUSH_LOCK/EX_RUNDOWN_REF/KGUARDED_MUTEX,
//    AppContainer LowBox Tokens + SACL Audits, Impersonation & ALPC Zero-Copy!)
//   SSNs 0x17F & 0x180
// ============================================================================

__declspec(dllexport) uint64_t NtQueryObSrmClosure136(
    micant::abi::MicaObSrm136Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaObSrm136Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x17F, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtObSrmClosureControl136(
    micant::abi::MicaObSrm136OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaObSrm136OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x180, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 137: Pillar 7: I/O Manager, Storage Stack, Cache Manager &
//   Filesystems 100% Parity Closure (Windows 11 BypassIO + FltMgr Veto,
//   Cancel-Safe IRP Queues [IoCsq*] + 3-Layer Stack Unwinding, NTFS 3.1 ADS
//   + Reparse Points, Sparse Files + USN Change Journal & Byte-Range Locks!)
//   SSNs 0x181 & 0x182
// ============================================================================

__declspec(dllexport) uint64_t NtQueryIoFsClosure137(
    micant::abi::MicaIoFs137Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaIoFs137Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x181, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtIoFsClosureControl137(
    micant::abi::MicaIoFs137OpReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaIoFs137OpReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x182, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

// ============================================================================
// Milestone 138: Pillar 5 Memory Manager & HMB 2.0 True 100% Live Hot-Path
//   (Live WriteWatch [0x183/0x184], Live Win32 AWE [0x185/0x186/0x187],
//    Live Process Memory Partitions [0x188] & Hot-Path Telemetry [0x189])
// ============================================================================

__declspec(dllexport) uint64_t NtGetWriteWatch(
    micant::abi::MicaWriteWatchReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaWriteWatchReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x183, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtResetWriteWatch(
    void* baseAddress,
    size_t regionSize
) noexcept {
    return NtSyscall3(0x184, reinterpret_cast<uint64_t>(baseAddress), static_cast<uint64_t>(regionSize), 0);
}

__declspec(dllexport) uint64_t NtAllocateUserPhysicalPages(
    micant::abi::MicaAweAllocReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAweAllocReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x185, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtMapUserPhysicalPages(
    micant::abi::MicaAweMapReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAweMapReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x186, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtFreeUserPhysicalPages(
    micant::abi::MicaAweAllocReq* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAweAllocReq)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x187, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtMmPartitionControl138(
    micant::abi::MicaMmPartition138Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaMmPartition138Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x188, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryMmHotPath138(
    micant::abi::MicaMmHotPath138Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaMmHotPath138Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x189, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 139: Pillar 7 I/O, Storage, Cache & Filesystems True 100% Live
//   Hot-Path (On-Disk Reparse [0x18A], Sparse [0x18B], $UsnJrnl [0x18C],
//   Telemetry [0x18D])
// ============================================================================

__declspec(dllexport) uint64_t NtCreateNtfsReparseSymlink139Mica(
    micant::abi::MicaNtfsReparse139Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNtfsReparse139Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x18A, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtWriteNtfsSparseFile139Mica(
    micant::abi::MicaNtfsSparse139Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNtfsSparse139Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x18B, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryNtfsUsnDisk139Mica(
    micant::abi::MicaNtfsUsnDisk139Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaNtfsUsnDisk139Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x18C, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryIoHotPath139Mica(
    micant::abi::MicaIoHotPath139Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaIoHotPath139Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x18D, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 140: Pillar 6 Object Manager, Sync, IPC & SRM True 100% Live
//   Hot-Path (LowBox [0x18E], Cross-CR3 ALPC Sections [0x18F..0x191],
//   Telemetry [0x192])
// ============================================================================

__declspec(dllexport) uint64_t NtCreateLowBoxToken140Mica(
    micant::abi::MicaCreateLowBoxToken140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaCreateLowBoxToken140Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x18E, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtAlpcCreatePortSection140Mica(
    micant::abi::MicaAlpcPortSection140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAlpcPortSection140Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x18F, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtAlpcCreateSectionView140Mica(
    micant::abi::MicaAlpcPortSection140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAlpcPortSection140Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x190, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtAlpcDeleteSectionView140Mica(
    micant::abi::MicaAlpcPortSection140Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaAlpcPortSection140Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x191, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryObHotPath140Mica(
    micant::abi::MicaObHotPath140Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaObHotPath140Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x192, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 141: Pillar 4 Kernel Scheduler & SMP True 100% Live Hot-Path [0x193]
// ============================================================================

__declspec(dllexport) uint64_t NtQuerySchedHotPath141Mica(
    micant::abi::MicaSchedHotPath141Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaSchedHotPath141Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x193, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 142: Pillar 3 CPU Security & VBS/HVCI True 100% Live Hot-Path
//   (VTL1 Service [0x194], CFG/PKS Probe [0x195], Telemetry [0x196])
// ============================================================================

__declspec(dllexport) uint64_t NtVtl1SecureService142Mica(
    micant::abi::MicaVtl1Service142Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaVtl1Service142Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x194, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtTriggerCpuSecHotPath142ProbeMica(
    micant::abi::MicaCpuSecProbe142Resp* outResp,
    uint32_t outLen
) noexcept {
    if (!outResp || outLen < sizeof(micant::abi::MicaCpuSecProbe142Resp)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x195, reinterpret_cast<uint64_t>(outResp), outLen, 0);
}

__declspec(dllexport) uint64_t NtQueryCpuSecHotPath142Mica(
    micant::abi::MicaCpuSecHotPath142Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaCpuSecHotPath142Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x196, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 143: Pillar 2 Hardware HAL & IOMMU True 100% Live Hot-Path
//   (Per-BDF VT-d Proof [0x197], Telemetry [0x198])
// ============================================================================

__declspec(dllexport) uint64_t NtRunHalHotPath143ProofMica(
    micant::abi::MicaHalHotPath143Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHalHotPath143Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x197, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

__declspec(dllexport) uint64_t NtQueryHalHotPath143Mica(
    micant::abi::MicaHalHotPath143Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaHalHotPath143Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x198, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// ============================================================================
// Milestone 144: Pillar 1 UEFI Boot & Firmware True 100% Live Hot-Path
//   (Arm Cold Reboot NVRAM+Hiber [0x199], Telemetry [0x19A])
// ============================================================================

__declspec(dllexport) uint64_t NtArmUefiColdReboot144Mica(
    micant::abi::MicaUefiArmColdReboot144Req* req,
    uint32_t reqLen
) noexcept {
    if (!req || reqLen < sizeof(micant::abi::MicaUefiArmColdReboot144Req)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x199, reinterpret_cast<uint64_t>(req), reqLen, 0);
}

__declspec(dllexport) uint64_t NtQueryUefiHotPath144Mica(
    micant::abi::MicaUefiHotPath144Telemetry* outTel,
    uint32_t outLen
) noexcept {
    if (!outTel || outLen < sizeof(micant::abi::MicaUefiHotPath144Telemetry)) return NT_STATUS_INVALID_PARAMETER;
    return NtSyscall3(0x19A, reinterpret_cast<uint64_t>(outTel), outLen, 0);
}

// Auto-armed by Ring-0 PE loader for EVERY process (runs on BSP and Physical AP Cores 1..3!).
// Chains all queued FIFO user-mode APCs with O(1) stack depth via NtContinue(ctx, testAlert=1).
__declspec(dllexport) void KiUserApcDispatcher(
    const micant::abi::MicaApcCallFrame* apc,
    micant::abi::MicaContext64* ctx
) noexcept {
    using UserApcRoutineFn = void (*)(uint64_t, uint64_t, uint64_t);
    if (apc && apc->routineVa != 0) {
        auto fn = reinterpret_cast<UserApcRoutineFn>(apc->routineVa);
        fn(apc->arg1, apc->arg2, apc->arg3);
    }
    NtContinue(ctx, 1u); // testAlert = 1 -> deliver next queued FIFO APC or restore saved context!
}

} // extern "C"
