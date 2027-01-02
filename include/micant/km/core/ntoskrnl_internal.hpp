#pragma once
/**
 * @file ntoskrnl_internal.hpp
 * @brief Internal Cross-TU Architecture Header for Freestanding Multi-TU ntoskrnl.exe
 *        (Milestone 74 Modularization: 7 Canonical NT Kernel Translation Units).
 *
 * Shared exclusively across the 7 freestanding bare-metal kernel translation units:
 *   TU 0: kernel/init/ntoskrnl.cpp       (Boot, Shared State, Core Router, PE Runner, Shell)
 *   TU 1: kernel/ex/ex_telemetry_bm.cpp  (Executive Telemetry & SysInfo Gatherers)
 *   TU 2: kernel/ke/ki_trap_irq_bm.cpp   (Hardware Syscall Entry, Exceptions, Page Faults & IRQs)
 *   TU 3: kernel/ke/ki_ap_syscall_bm.cpp (Physical AP-Core SMP Syscall Dispatch & Preemption)
 *   TU 4: kernel/mm/mm_ob_syscall_bm.cpp (MM/Sections/VM/Ob/Sync/Sched/IPC/Cm/Ldr Syscalls)
 *   TU 5: kernel/io/io_syscall_bm.cpp    (Io/Driver/Net/AFD/Cache/Win32k/Storage/Audio/USB/FS Syscalls)
 *   TU 6: kernel/se/se_syscall_bm.cpp    (Se/CNG/DPAPI/CI/Dbgk/ETW/WoW64/MT/SCM/EventLog/SSPI/Scale74 Syscalls)
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <span>
#include <array>

#include "micant/shared/ntdef.hpp"
#include "micant/shared/ntstatus.hpp"
#include "micant/km/hal/boot.hpp"
#include "micant/km/hal/bootvid.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/executive/usermode.hpp"
#include "micant/km/hal/highhalf.hpp"
#include "micant/km/hal/idt.hpp"
#include "micant/km/hal/smp.hpp"
#include "micant/km/hal/smp_baremetal.hpp"
#include "micant/km/drivers/usb/xhci_baremetal.hpp"
#include "micant/km/drivers/storage/ahci_baremetal.hpp"
#include "micant/km/drivers/storage/nvme_baremetal.hpp"
#include "micant/km/drivers/storage/storage_stack_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"
#include "micant/shared/abi/storage_stack.hpp"
#include "micant/shared/abi/proc.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/hal.hpp"
#include "micant/km/hal/smap_uaccess.hpp"
#include "micant/km/hal/acpi_baremetal.hpp"
#include "micant/km/executive/sys_loader_baremetal.hpp"
#include "micant/km/executive/pe_loader_baremetal.hpp"
#include "micant/km/executive/process_cr3_baremetal.hpp"
#include "micant/km/hal/exception_baremetal.hpp"
#include "micant/km/hal/irql_dpc_baremetal.hpp"
#include "micant/km/drivers/net/i210_baremetal.hpp"
#include "micant/km/drivers/net/e1000_baremetal.hpp"
#include "micant/km/drivers/audio/ac97_baremetal.hpp"
#include "micant/shared/abi/audio_usb.hpp"
#include "micant/km/drivers/audio/hdaudio_baremetal.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/km/executive/dbg_etw_baremetal.hpp"
#include "micant/shared/abi/cng_ci.hpp"
#include "micant/km/executive/cng_ci_baremetal.hpp"
#include "micant/km/executive/ob_baremetal.hpp"
#include "micant/km/executive/io_baremetal.hpp"
#include "micant/km/executive/pnp_po_fltmgr_baremetal.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/km/executive/section_baremetal.hpp"
#include "micant/km/executive/dispatcher_baremetal.hpp"
#include "micant/km/executive/ipc_baremetal.hpp"
#include "micant/km/executive/iocp_baremetal.hpp"
#include "micant/km/executive/job_apc_baremetal.hpp"
#include "micant/shared/abi/kprcb.hpp"
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/shared/abi/hal_full.hpp"
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/shared/abi/sched_smp.hpp"
#include "micant/shared/abi/cm_ldr.hpp"
#include "micant/shared/abi/cc.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/fs_notify.hpp"
#include "micant/shared/abi/net_ext.hpp"
#include "micant/shared/abi/sysinfo_ext.hpp"
#include "micant/km/executive/fs_notify_baremetal.hpp"
#include "micant/km/executive/scm_baremetal.hpp"
#include "micant/shared/abi/rpc_evtlog.hpp"
#include "micant/km/executive/evtlog_baremetal.hpp"
#include "micant/shared/abi/sspi_ole.hpp"
#include "micant/km/executive/sspi_baremetal.hpp"
#include "micant/shared/abi/kernel_scale74.hpp"
#include "micant/shared/abi/net_wts.hpp"
#include "micant/km/executive/net_wts_baremetal.hpp"
#include "micant/shared/abi/pnp_power76.hpp"
#include "micant/km/executive/pnp_power76_baremetal.hpp"
#include "micant/shared/abi/dns_trust77.hpp"
#include "micant/km/executive/dns_trust77_baremetal.hpp"
#include "micant/shared/abi/com_runtime78.hpp"
#include "micant/km/executive/com_runtime78_baremetal.hpp"
#include "micant/shared/abi/dwm_dxgi79.hpp"
#include "micant/km/executive/dwm_dxgi79_baremetal.hpp"
#include "micant/shared/abi/d3d_d2d80.hpp"
#include "micant/km/executive/d3d_d2d80_baremetal.hpp"
#include "micant/shared/abi/d3d12_dwrite81.hpp"
#include "micant/km/executive/d3d12_dwrite81_baremetal.hpp"
#include "micant/shared/abi/ktm_wnf_ksp82.hpp"
#include "micant/km/executive/ktm_wnf_ksp82_baremetal.hpp"
#include "micant/shared/abi/ioring_vm_theme83.hpp"
#include "micant/km/executive/ioring_vm_theme83_baremetal.hpp"
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"
#include "micant/km/executive/cfg_hid_authz_pdh84_baremetal.hpp"
#include "micant/shared/abi/wininet_avrt_imm_msimg85.hpp"
#include "micant/km/executive/wininet_avrt_imm_msimg85_baremetal.hpp"
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"
#include "micant/km/executive/cab_mpr_xinput_dsound86_baremetal.hpp"
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"
#include "micant/km/executive/propsys_wer_cryptnet_oleacc87_baremetal.hpp"
#include "micant/shared/abi/net_wlan_bth88.hpp"
#include "micant/km/executive/net_wlan_bth88_baremetal.hpp"
#include "micant/shared/abi/http_url_cred_scard89.hpp"
#include "micant/km/executive/http_url_cred_scard89_baremetal.hpp"
#include "micant/shared/abi/ras_norm_cms_vhd90.hpp"
#include "micant/km/executive/ras_norm_cms_vhd90_baremetal.hpp"
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"
#include "micant/km/executive/gl_d3d9_di_img91_baremetal.hpp"
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"
#include "micant/km/executive/mf_msi_tapi_snmp92_baremetal.hpp"
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"
#include "micant/km/executive/d3dc_xml_flt_wfp93_baremetal.hpp"
#include "micant/shared/abi/xa2_ldap_odbc_wusb94.hpp"
#include "micant/km/executive/xa2_ldap_odbc_wusb94_baremetal.hpp"
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"
#include "micant/km/executive/acm_glu_d3d10_clfs95_baremetal.hpp"
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"
#include "micant/km/executive/usp_vfw_ntds_lz96_baremetal.hpp"
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"
#include "micant/km/executive/rm_slc_sfc_sens97_baremetal.hpp"
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"
#include "micant/km/executive/ese_tdh_dxva_wic98_baremetal.hpp"
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"
#include "micant/km/executive/gdip_cui_t2e_frep99_baremetal.hpp"
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"
#include "micant/km/executive/oledlg_rt_mgmt_sr100_baremetal.hpp"
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"
#include "micant/km/executive/tbs_wsc_dav_csc101_baremetal.hpp"
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"
#include "micant/km/executive/ndev_lperf_odbcc_pt102_baremetal.hpp"
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"
#include "micant/km/executive/dmo_dd_dc_dci103_baremetal.hpp"
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"
#include "micant/km/executive/hlink_icm_txf_gp104_baremetal.hpp"
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"
#include "micant/km/executive/avicap_shf_url_ras105_baremetal.hpp"
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"
#include "micant/km/executive/scard_mq_qos_ndf106_baremetal.hpp"
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"
#include "micant/km/executive/acl_ads_clus_tc107_baremetal.hpp"
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"
#include "micant/km/executive/ws_cps_wsk_mfrw108_baremetal.hpp"
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"
#include "micant/km/executive/wds_evr_p2p_sch109_baremetal.hpp"
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"
#include "micant/km/executive/mf_lan_sti_sam110_baremetal.hpp"
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"
#include "micant/km/executive/p2pg_mpr_dp_dh6_111_baremetal.hpp"
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"
#include "micant/km/executive/ks_dbg_avi_rns112_baremetal.hpp"
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"
#include "micant/km/executive/rtm_pat_mapi_xi9_113_baremetal.hpp"
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"
#include "micant/km/executive/xaudio_d3dc43_xi3_sspi114_baremetal.hpp"
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"
#include "micant/km/executive/mi_uia_di_qtz115_baremetal.hpp"
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"
#include "micant/km/executive/dxof_csp_d3dc46_xi2_116_baremetal.hpp"
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"
#include "micant/km/executive/d3dc42_xi1_sfc_cat117_baremetal.hpp"
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"
#include "micant/km/executive/d3dc41_dpnet_ntdsb_wmi118_baremetal.hpp"
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"
#include "micant/km/executive/d3dc40_dsui_rich_bcp119_baremetal.hpp"
#include "micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp"
#include "micant/km/executive/d3dc39_icmp_vss_iprop120_baremetal.hpp"
#include "micant/shared/abi/d3dc38_d3dx9_pst_msft121.hpp"
#include "micant/km/executive/d3dc38_d3dx9_pst_msft121_baremetal.hpp"
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"
#include "micant/km/executive/d3dc37_dx942_hcs_hcn122_baremetal.hpp"
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"
#include "micant/shared/abi/uefi_hardening128.hpp"
#include "micant/km/hal/uefi_runtime128_baremetal.hpp"
#include "micant/shared/abi/hal_hardening129.hpp"
#include "micant/km/hal/vtd_iommu129_baremetal.hpp"
#include "micant/shared/abi/cpusec_hardening130.hpp"
#include "micant/km/hal/cpusec130_baremetal.hpp"
#include "micant/shared/abi/uefi_closure131.hpp"
#include "micant/km/hal/tpm2_baremetal.hpp"
#include "micant/km/hal/hiber_baremetal.hpp"
#include "micant/shared/abi/hal_closure132.hpp"
#include "micant/km/hal/amdvi_iommu132_baremetal.hpp"
#include "micant/km/hal/watchdog_i6300_baremetal.hpp"
#include "micant/shared/abi/cpusec_closure133.hpp"
#include "micant/km/hal/cpusec133_baremetal.hpp"
#include "micant/shared/abi/sched_closure134.hpp"
#include "micant/km/hal/sched_smp134_baremetal.hpp"
#include "micant/shared/abi/mm_closure135.hpp"
#include "micant/km/executive/mm_hmb135_baremetal.hpp"
#include "micant/shared/abi/ob_srm_closure136.hpp"
#include "micant/km/executive/ob_srm136_baremetal.hpp"
#include "micant/shared/abi/io_fs_closure137.hpp"
#include "micant/km/executive/io_fs137_baremetal.hpp"
#include "micant/shared/abi/mm_hotpath138.hpp"
#include "micant/km/executive/mm_hotpath138_baremetal.hpp"
#include "micant/shared/abi/io_hotpath139.hpp"
#include "micant/km/executive/io_hotpath139_baremetal.hpp"
#include "micant/shared/abi/ob_hotpath140.hpp"
#include "micant/shared/abi/sched_hotpath141.hpp"
#include "micant/shared/abi/cpusec_hotpath142.hpp"
#include "micant/shared/abi/hal_hotpath143.hpp"
#include "micant/km/hal/acpi_aml_vm143_baremetal.hpp"
#include "micant/shared/abi/uefi_hotpath144.hpp"
#include "micant/km/executive/dx941_hcsst_whp_webauthn123_baremetal.hpp"
#include "micant/km/executive/dx940_whve_drm_dism124_baremetal.hpp"
#include "micant/km/executive/dx939_wsl_xapo_x3d125_baremetal.hpp"
#include "micant/km/executive/dx938_mfp_bcprim_xiuap126_baremetal.hpp"
#include "micant/km/executive/dx1143_dml_dx1043_cbase127_baremetal.hpp"
#include "micant/km/hal/ioapic_rtc_baremetal.hpp"
#include "micant/km/hal/hal_pci_dma_baremetal.hpp"
#include "micant/km/hal/hal_clock_irq_baremetal.hpp"
#include "micant/km/hal/kernel_sec_baremetal.hpp"
#include "micant/km/hal/cpu_sec_baremetal.hpp"
#include "micant/km/executive/cm_baremetal.hpp"
#include "micant/km/executive/cc_baremetal.hpp"
#include "micant/km/executive/win32k_baremetal.hpp"

namespace micant::kernel {

inline constexpr uint64_t MICA_SYSCALL_NOT_HANDLED = 0xDEADBEEFCAFE7400ULL;

// Cross-TU Singleton Address Verification Snapshot (Milestone 74 ODR Proof)
struct KernelTuSingletonAddrs {
    uintptr_t pfnAddr;
    uintptr_t procMgrAddr;
    uintptr_t obSyncAddr;
    uintptr_t poolAddr;
};

inline KernelTuSingletonAddrs HalpCaptureLocalSingletons74() noexcept {
    return KernelTuSingletonAddrs{
        reinterpret_cast<uintptr_t>(&micant::km::mm_baremetal::BareMetalPfnAllocator::get()),
        reinterpret_cast<uintptr_t>(&micant::km::ps_baremetal::BareMetalCr3ProcessManager::get()),
        reinterpret_cast<uintptr_t>(&micant::km::ob_sync::BareMetalDispatcherManager::get()),
        reinterpret_cast<uintptr_t>(&micant::km::mm_baremetal::BareMetalHmbKernelPool::get()),
    };
}

// Port I/O & Low-Level Helpers
inline void outb(uint16_t port, uint8_t val) noexcept {
#if defined(__x86_64__)
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
#endif
}

[[noreturn]] inline void HalpColdResetServer() noexcept {
    outb(0x64, 0xFE);
    outb(0xCF9, 0x02);
    for (int i = 0; i < 50000; ++i) { __asm__ __volatile__("pause"); }
    outb(0xCF9, 0x06);
    for (int i = 0; i < 50000; ++i) { __asm__ __volatile__("pause"); }
    outb(0xCF9, 0x0E);
    while (true) {
#if defined(__x86_64__)
        __asm__ __volatile__("hlt");
#endif
    }
}

inline uint8_t inb(uint16_t port) noexcept {
    uint8_t ret = 0;
#if defined(__x86_64__)
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
#endif
    return ret;
}

inline uint64_t rdtsc() noexcept {
    uint32_t low = 0, high = 0;
#if defined(__x86_64__)
    __asm__ __volatile__("rdtsc" : "=a"(low), "=d"(high));
#endif
    return (static_cast<uint64_t>(high) << 32) | low;
}

inline uint64_t rdmsr(uint32_t msr) noexcept {
    uint32_t low = 0, high = 0;
#if defined(__x86_64__)
    __asm__ __volatile__("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
#endif
    return (static_cast<uint64_t>(high) << 32) | low;
}

inline void wrmsr(uint32_t msr, uint64_t val) noexcept {
#if defined(__x86_64__)
    uint32_t low = static_cast<uint32_t>(val);
    uint32_t high = static_cast<uint32_t>(val >> 32);
    __asm__ __volatile__("wrmsr" : : "a"(low), "d"(high), "c"(msr));
#endif
}

inline size_t strLen(const char* s) noexcept {
    if (!s) return 0;
    size_t len = 0;
    while (s[len]) ++len;
    return len;
}

inline void copyStr(char* dst, const char* src, size_t maxLen) noexcept {
    if (!dst || maxLen == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (src[i] && i < maxLen - 1) {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

inline void concatStr(char* dst, const char* src, size_t maxLen) noexcept {
    if (!dst || maxLen == 0 || !src) return;
    size_t dLen = strLen(dst);
    if (dLen >= maxLen - 1) return;
    size_t i = 0;
    while (src[i] && (dLen + i) < maxLen - 1) {
        dst[dLen + i] = src[i];
        ++i;
    }
    dst[dLen + i] = '\0';
}

inline bool strEqual(const char* a, const char* b) noexcept {
    if (!a || !b) return a == b;
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

inline uint64_t HalpReadCr3Raw() noexcept {
    uint64_t cr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
    return cr3;
}

inline void HalpWriteCr3Raw(uint64_t cr3) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3) : "memory");
#else
    (void)cr3;
#endif
}

inline uint64_t HalpToLowPhysVa(uint64_t va) noexcept {
    if ((va & 0xFFFFFF8000000000ULL) == 0xFFFFF80000000000ULL) {
        return va & 0x0000007FFFFFFFFFULL;
    }
    return va;
}

inline bool HalpIsAcgBlockedProtect(uint32_t prot) noexcept {
    uint32_t base = prot & 0xFFu;
    return base == 0x10u || base == 0x20u || base == 0x40u || base == 0x80u;
}

// COM1 UART Serial Sink
class UartSerial {
private:
    static constexpr uint16_t COM1 = 0x3F8;
public:
    static void init() noexcept {
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x80);
        outb(COM1 + 0, 0x01);
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03);
        outb(COM1 + 2, 0xC7);
        outb(COM1 + 4, 0x0B);
    }
    static bool isTransmitEmpty() noexcept { return (inb(COM1 + 5) & 0x20) != 0; }
    static void putChar(char c) noexcept {
        if (c == '\n') putChar('\r');
        uint32_t timeout = 50000;
        while (!isTransmitEmpty() && --timeout) {}
        if (timeout > 0) outb(COM1, static_cast<uint8_t>(c));
    }
    static void print(const char* s) noexcept {
        if (!s) return;
        while (*s) putChar(*s++);
    }
    static void printDec(uint32_t val) noexcept {
        if (val == 0) { putChar('0'); return; }
        char buf[12];
        int i = 0;
        while (val > 0) { buf[i++] = '0' + (val % 10); val /= 10; }
        for (int j = i - 1; j >= 0; --j) putChar(buf[j]);
    }
    static void printHex64(uint64_t val) noexcept {
        const char hex[] = "0123456789ABCDEF";
        for (int i = 60; i >= 0; i -= 4) putChar(hex[(val >> i) & 0xF]);
    }
    static void printHex32(uint32_t val) noexcept {
        const char hex[] = "0123456789ABCDEF";
        for (int i = 28; i >= 0; i -= 4) putChar(hex[(val >> i) & 0xF]);
    }
    static void printHex16(uint16_t val) noexcept {
        const char hex[] = "0123456789ABCDEF";
        for (int i = 12; i >= 0; i -= 4) putChar(hex[(val >> i) & 0xF]);
    }
    static bool tryGetChar(char& outChar) noexcept {
        if ((inb(COM1 + 5) & 1) != 0) {
            outChar = static_cast<char>(inb(COM1));
            return true;
        }
        return false;
    }
};

// Shared Core Kernel Structures
struct Ring3Telemetry {
    uint64_t userlandExecutionCount{0};
    uint64_t syscallDispatchCount{0};
    uint64_t verifiedCpl{0};
    uint64_t verifiedUserCs{0};
    uint64_t lastSyscallNumber{0};
    uint64_t lastSyscallArg1{0};
    uint64_t lastSyscallArg2{0};
    uint64_t totalFramesPresented{0};
    uint64_t totalPixelsBlitted{0};
    bool userProcessExitedCleanly{false};
};

struct BareMetalFileHandleEntry {
    bool     inUse{false};
    bool     isDirectory{false};
    bool     writable{false};
    bool     isExt4{false};
    bool     writeThrough{false};
    bool     noBuffering{false};
    bool     deleteOnClose{false};
    bool     isSymlinkHandle{false};
    uint32_t ownerPid{0};
    uint32_t ext4Inode{0};
    uint32_t ccMapIdx{micant::km::cc_baremetal::INVALID_MAP_IDX};
    char     path[128]{};
    char     origPath[128]{};
    char     adsStream[48]{};
    uint64_t mftRecordNumber{0};
    uint64_t fileSize{0};
    uint64_t cursor{0};
    uint32_t dirEnumCursor{0};
    uint32_t watchLastSeq{0};
    uint32_t dirSnapIdx{0xFFu};
    uint32_t handleFlags{0};
};

struct BareMetalDirSnapEntry {
    uint64_t fileSize;
    uint32_t fileAttributes;
    char     name[64];
};

struct BareMetalDirSnapshot {
    bool                  inUse;
    uint32_t              count;
    BareMetalDirSnapEntry entries[192];
};

inline constexpr uint32_t MAX_DIR_ENUM_SNAPS      = 16u;  // Scaled 8 -> 16 (Milestone 74)
inline constexpr size_t   MAX_KERNEL_FILE_HANDLES = 256u; // Scaled 64 -> 256 (Milestone 74)

struct ScopedSmapLockedMsiIrq {
    bool reenabled{false};
    uint64_t savedRflags{0};
    explicit ScopedSmapLockedMsiIrq(bool enableMsiIrq = true) noexcept {
        micant::km::smap::clacIfSmap();
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (enableMsiIrq) {
            __asm__ __volatile__("pushfq; popq %0; sti" : "=r"(savedRflags) : : "memory");
            reenabled = true;
        }
#else
        (void)enableMsiIrq;
#endif
    }
    ~ScopedSmapLockedMsiIrq() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (reenabled && (savedRflags & 0x200ULL) == 0) {
            __asm__ __volatile__("cli" : : : "memory");
        }
#endif
        micant::km::smap::stacIfSmap();
    }
};

struct NtDirEntryInfo {
    uint64_t fileSize;
    uint32_t fileAttributes;
    uint32_t nameLengthChars;
    uint16_t fileName[128];
};

struct WdkDriverDpcSlot {
    micant::km::irql_dpc::KdpcBareMetal dpc{};
    micant::abi::MicaWdkDpcRoutineFn    userFn{nullptr};
    void*                               userCtx{nullptr};
    volatile uint32_t                   busy{0};
};

struct UefiRuntimeTimePostBoot {
    uint16_t year{0};
    uint8_t  month{0};
    uint8_t  day{0};
    uint8_t  hour{0};
    uint8_t  minute{0};
    uint8_t  second{0};
    uint8_t  pad1{0};
    uint32_t nanosecond{0};
    int16_t  timeZone{0};
    uint8_t  daylight{0};
    uint8_t  pad2{0};
};
static_assert(sizeof(UefiRuntimeTimePostBoot) == 16, "EFI_TIME ABI size must be 16 bytes");

struct UefiRuntimeServicesPostBoot {
    uint64_t hdrSignature;
    uint32_t hdrRevision;
    uint32_t hdrSize;
    uint32_t hdrCrc32;
    uint32_t hdrReserved;
    uint64_t (*getTime)(UefiRuntimeTimePostBoot* time, void* capabilities);
};
static_assert(offsetof(UefiRuntimeServicesPostBoot, getTime) == 24, "EFI_RUNTIME_SERVICES.GetTime offset must be 24");

struct ProcEnv71Counters {
    volatile uint32_t processesCreatedWithExt{0};
    volatile uint32_t envBlocksPropagated{0};
    volatile uint32_t cwdOverridesApplied{0};
    volatile uint32_t suspendedProcessesCreated{0};
    volatile uint32_t primaryThreadsSuspended{0};
    volatile uint32_t primaryThreadsResumed{0};
};

struct SysInfo69Counters {
    volatile uint32_t sysBasicQueries{0};
    volatile uint32_t sysTimeOfDayQueries{0};
    volatile uint32_t sysHandleQueries{0};
    volatile uint32_t sysPerfCounterQueries{0};
    volatile uint32_t procListQueries{0};
    volatile uint32_t threadListQueries{0};
    volatile uint32_t procVmQueries{0};
    volatile uint32_t procModuleQueries{0};
    volatile uint32_t procImageNameQueries{0};
};

// ============================================================================
// Extern Globals (Defined in TU 0: kernel/init/ntoskrnl.cpp)
// ============================================================================
extern "C" {
    extern uint64_t s_savedUserRsp;
    extern uint64_t s_savedSyscallRet;
    extern uint64_t s_kernelStackTopVal;
    extern uint64_t s_kernelReturnRspVal;
    extern uint64_t s_kernelReturnRipVal;
    extern uint64_t s_kernelSavedGprs[8];
    extern uint64_t s_userVideoInfoVa;
    extern uint64_t s_userPresentParamsVa;
    extern uint64_t s_userSurfaceVa;
}

extern Ring3Telemetry s_ring3Telemetry;
extern micant::um::UserLoadedImageInfo s_loadedPeInfo;
extern bool s_ps2ShiftState;
extern micant::bootvid::BootVideoDriver* s_globalVideoDriver;
extern bool s_guiWindowDirtyOnGop;
extern uint32_t s_gdiRightPaneMinX;
extern bool s_ntfsMounted;
extern BareMetalDirSnapshot s_dirEnumSnaps[MAX_DIR_ENUM_SNAPS];
extern BareMetalFileHandleEntry s_kernelFileHandles[MAX_KERNEL_FILE_HANDLES];
extern uint8_t s_ntfsSyscallReadBuf[262144];
extern uint8_t s_ntfsSyscallWriteBuf[262144];
extern uint64_t s_pendingIpcBlockDeadlineMs;
extern micant::km::smp_baremetal::TicketSpinLock s_procVmLock;
extern volatile uint32_t s_apVmAllocs;
extern volatile uint32_t s_apVmFrees;
extern volatile uint32_t s_apPipeWrites;
extern volatile uint32_t s_apNestedThreadCreates;
extern ProcEnv71Counters s_procEnv71Cnt;
extern uint16_t s_envStageW[2048];
extern SysInfo69Counters s_sysInfo69Cnt;
extern micant::km::smp_baremetal::TicketSpinLock s_apUartLock;
extern micant::km::smp_baremetal::TicketSpinLock s_ntfsFsLock;
extern volatile uint32_t s_apFileSyscalls;
extern uint32_t g_kernelTuCount;
extern uint32_t g_kernelSingletonParityMask;

struct ScopedFsIrqLock {
    uint64_t savedFlags{0};
    ScopedFsIrqLock() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(savedFlags) :: "memory");
#endif
        s_ntfsFsLock.lock();
    }
    ~ScopedFsIrqLock() noexcept {
        s_ntfsFsLock.unlock();
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (savedFlags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
    }
};

// ============================================================================
// Extern Core Helpers (Defined in TU 0: kernel/init/ntoskrnl.cpp)
// ============================================================================
void LogKernel(const char* msg);
void ShellAddLine(const char* text, micant::bootvid::Color col = micant::bootvid::Color{240, 245, 255});
void RepaintRing3ConsoleGop(const char* livePrompt, const char* liveInput) noexcept;
void releaseDirSnap(uint32_t& snapIdx) noexcept;
bool extractExt4RelativePath(const char* asciiPath, char* outRel, size_t cap) noexcept;
int32_t dispatchExt4VfsIoctlLocked(uint32_t ioctlCode, void* sysBuf, uint32_t bufLen, uint64_t& outInfo) noexcept;
bool isExt4DrivePath(const char* asciiPath, const char*& outRel) noexcept;
bool readExt4FileSmapLocked(const char* asciiPath, uint8_t* dstBuf, size_t maxBytes, size_t& outBytes) noexcept;
uint64_t openNtfsKernelHandle(const char* asciiPath, uint32_t desiredAccess = 0, uint32_t creationDisposition = 3, uint32_t fileFlags = 0, uint32_t explicitOwnerPid = 0) noexcept;
uint64_t openExt4KernelHandle(const char* relName, uint32_t desiredAccess = 0, uint32_t creationDisposition = 3, uint32_t fileFlags = 0, uint32_t explicitOwnerPid = 0) noexcept;
uint64_t HalpExecuteFsMetaControlLocked(micant::abi::MicaFsMetaReq& req) noexcept;
void releaseKernelFileHandlesForPid(uint32_t pid) noexcept;
BareMetalFileHandleEntry* lookupKernelFileHandle(uint64_t handle) noexcept;
uint32_t duplicateKernelFileHandle(uint64_t srcHandle, uint32_t dstPid, uint32_t options, uint64_t& outHandle) noexcept;
uint64_t HalpQueryMonotonicMs() noexcept;
uint64_t HalpQueryLiveFileTime100ns() noexcept;
uint64_t openSymlinkKernelHandle(const char* symPath, bool isDir) noexcept;
bool HalpHasActiveSmpPeers(uint32_t ownerPid) noexcept;
bool HalpHasAnyActiveIpcPeers(uint32_t ownerPid) noexcept;
micant::km::irql_dpc::KdpcBareMetal* HalpGetClockTickDpc(uint32_t coreIdx) noexcept;
void HalpSignalOverlappedEvent(uint32_t ownerPid, uint64_t rawHEvent) noexcept;
void HalpWriteOverlappedCompletion(
    uint64_t ownerCr3, uint64_t overlappedVa, uint32_t status, uint32_t bytesTransferred,
    const uint8_t* dataBuf, uint64_t userBufVa, uint32_t dataLen
) noexcept;
void PumpPendingAsyncPipeIrps() noexcept;
bool HalpHasPendingApc(uint32_t tid) noexcept;
void HalpDispatchJobIocpBatch(const micant::km::job_apc_baremetal::JobIocpBatch& batch) noexcept;
bool HalpResolveApcTargetThread(
    uint64_t threadHandle, uint32_t callerPid, uint32_t callerTid,
    uint32_t& outTargetTid, uint32_t& outTargetPid
) noexcept;
bool HalpTryDeliverUserApcBsp(
    micant::km::ps_baremetal::TrapFrame64* frame,
    micant::km::ps_baremetal::Cr3ProcessSlot* proc
) noexcept;
void HalpMaybeDeliverDeferredApc(micant::km::ps_baremetal::TrapFrame64* frame) noexcept;
bool HalpTerminateNonCurrentProcessFull(uint32_t targetPid, uint32_t exitCode, bool forceAbnormal, uint32_t depth = 0) noexcept;
void KiDispatchReadyProcessesToIdleAps() noexcept;
bool KiRunCr3ProcessOnAp(micant::km::smp_baremetal::KpcrBareMetal64& kpcr) noexcept;
bool HalpBounceBspIfPinnedToAp(
    micant::km::ps_baremetal::BareMetalCr3ProcessManager& mp,
    micant::km::ps_baremetal::TrapFrame64* frame,
    uint8_t* fxBuf
) noexcept;
uint64_t KiSystemCall64TrapHandlerImpl(micant::km::ps_baremetal::TrapFrame64* frame, uint8_t* fxBuf);
extern "C" uint64_t KiSystemCall64Dispatcher(uint64_t ssn, uint64_t arg1, uint64_t arg2, uint64_t arg3);

// ============================================================================
// TU 1: kernel/ex/ex_telemetry_bm.cpp (Executive Telemetry & SysInfo)
// ============================================================================
void HalpFillKprcbTelemetry(micant::abi::MicaKprcbTelemetry& tel) noexcept;
void HalpFillBootHalSecTelemetry(micant::abi::MicaBootHalSecTelemetry& tel) noexcept;
void HalpFillHalFullTelemetry(micant::abi::MicaHalFullTelemetry& tel) noexcept;
void HalpFillCpuSecurityTelemetry(micant::abi::MicaCpuSecurityTelemetry& tel, uint64_t callerKernelCr3, uint32_t callerMitFlags) noexcept;
void HalpFillSchedulerSmpTelemetry(micant::abi::MicaSchedulerSmpTelemetry& tel, const micant::km::ps_baremetal::Cr3ProcessSlot* callerProc) noexcept;
void HalpFillHmbMmTelemetry(micant::abi::MicaHmbMmTelemetry& tel) noexcept;
void HalpFillMemoryStatusEx(micant::abi::MicaMemoryStatusEx& ms) noexcept;
void HalpFillMtThreadTelemetry(micant::abi::MicaMtThreadTelemetry& tel) noexcept;
void HalpFillProcEnv71Telemetry(micant::abi::MicaProcEnv71Telemetry& tel) noexcept;
void HalpFillRpcEvt72Telemetry(micant::abi::MicaRpcEvt72Telemetry& tel) noexcept;
void HalpFillSspiOle73Telemetry(micant::abi::MicaSspiOle73Telemetry& tel) noexcept;
void HalpFillKernelScale74Telemetry(micant::abi::MicaKernelScale74Telemetry& tel) noexcept;
void HalpFillNetWts75Telemetry(micant::abi::MicaNetWts75Telemetry& tel) noexcept;
void HalpFillPnpPwr76Telemetry(micant::abi::MicaPnpPwr76Telemetry& tel) noexcept;
void HalpFillDnsTrust77Telemetry(micant::abi::MicaDnsTrust77Telemetry& tel) noexcept;
void HalpFillComRt78Telemetry(micant::abi::MicaComRt78Telemetry& tel) noexcept;
void HalpFillDwmDxgi79Telemetry(micant::abi::MicaDwmDxgi79Telemetry& tel) noexcept;
void HalpFillD3dD2d80Telemetry(micant::abi::MicaD3dD2d80Telemetry& tel) noexcept;
void HalpFillD3d12DWrite81Telemetry(micant::abi::MicaD3d12DWrite81Telemetry& tel) noexcept;
void HalpFillKtmWnfKsp82Telemetry(micant::abi::MicaKtmWnfKsp82Telemetry& tel) noexcept;
void HalpFillIoRingVmTheme83Telemetry(micant::abi::MicaIoRingVmTheme83Telemetry& tel) noexcept;
void HalpFillCfgHidAuthzPdh84Telemetry(micant::abi::MicaCfgHidAuthzPdh84Telemetry& tel) noexcept;
void HalpFillM85Telemetry(micant::abi::MicaM85Telemetry& tel) noexcept;
void HalpFillM86Telemetry(micant::abi::MicaM86Telemetry& tel) noexcept;
void HalpFillM87Telemetry(micant::abi::MicaM87Telemetry& tel) noexcept;
void HalpFillM88Telemetry(micant::abi::MicaM88Telemetry& tel) noexcept;
void HalpFillM89Telemetry(micant::abi::MicaM89Telemetry& tel) noexcept;
void HalpFillM90Telemetry(micant::abi::MicaM90Telemetry& tel) noexcept;
void HalpFillM91Telemetry(micant::abi::MicaM91Telemetry& tel) noexcept;
void HalpFillM92Telemetry(micant::abi::MicaM92Telemetry& tel) noexcept;
void HalpFillM93Telemetry(micant::abi::MicaM93Telemetry& tel) noexcept;
void HalpFillM94Telemetry(micant::abi::MicaM94Telemetry& tel) noexcept;
void HalpFillM95Telemetry(micant::abi::MicaM95Telemetry& tel) noexcept;
void HalpFillM96Telemetry(micant::abi::MicaM96Telemetry& tel) noexcept;
void HalpFillM97Telemetry(micant::abi::MicaM97Telemetry& tel) noexcept;
void HalpFillM98Telemetry(micant::abi::MicaM98Telemetry& tel) noexcept;
void HalpFillM99Telemetry(micant::abi::MicaM99Telemetry& tel) noexcept;
void HalpFillM100Telemetry(micant::abi::MicaM100Telemetry& tel) noexcept;
void HalpFillM101Telemetry(micant::abi::MicaM101Telemetry& tel) noexcept;
void HalpFillM102Telemetry(micant::abi::MicaM102Telemetry& tel) noexcept;
void HalpFillM103Telemetry(micant::abi::MicaM103Telemetry& tel) noexcept;
void HalpFillM104Telemetry(micant::abi::MicaM104Telemetry& tel) noexcept;
void HalpFillM105Telemetry(micant::abi::MicaM105Telemetry& tel) noexcept;
void HalpFillM106Telemetry(micant::abi::MicaM106Telemetry& tel) noexcept;
void HalpFillM107Telemetry(micant::abi::MicaM107Telemetry& tel) noexcept;
void HalpFillM108Telemetry(micant::abi::MicaM108Telemetry& tel) noexcept;
void HalpFillM109Telemetry(micant::abi::MicaM109Telemetry& tel) noexcept;
void HalpFillM110Telemetry(micant::abi::MicaM110Telemetry& tel) noexcept;
void HalpFillM111Telemetry(micant::abi::MicaM111Telemetry& tel) noexcept;
void HalpFillM112Telemetry(micant::abi::MicaM112Telemetry& tel) noexcept;
void HalpFillM113Telemetry(micant::abi::MicaM113Telemetry& tel) noexcept;
void HalpFillM114Telemetry(micant::abi::MicaM114Telemetry& tel) noexcept;
void HalpFillM115Telemetry(micant::abi::MicaM115Telemetry& tel) noexcept;
void HalpFillM116Telemetry(micant::abi::MicaM116Telemetry& tel) noexcept;
void HalpFillM117Telemetry(micant::abi::MicaM117Telemetry& tel) noexcept;
void HalpFillM118Telemetry(micant::abi::MicaM118Telemetry& tel) noexcept;
void HalpFillM119Telemetry(micant::abi::MicaM119Telemetry& tel) noexcept;
void HalpFillM120Telemetry(micant::abi::MicaM120Telemetry& tel) noexcept;
void HalpFillM121Telemetry(micant::abi::MicaM121Telemetry& tel) noexcept;
void HalpFillM122Telemetry(micant::abi::MicaM122Telemetry& tel) noexcept;
void HalpFillM123Telemetry(micant::abi::MicaM123Telemetry& tel) noexcept;
void HalpFillM124Telemetry(micant::abi::MicaM124Telemetry& tel) noexcept;
void HalpFillM125Telemetry(micant::abi::MicaM125Telemetry& tel) noexcept;
void HalpFillM126Telemetry(micant::abi::MicaM126Telemetry& tel) noexcept;
void HalpFillM127Telemetry(micant::abi::MicaM127Telemetry& tel) noexcept;
void HalpFillUefi128Telemetry(micant::abi::MicaUefi128Telemetry& tel) noexcept;
void HalpFillHal129Telemetry(micant::abi::MicaHal129Telemetry& tel, bool isAp) noexcept;
void HalpFillCpuSec130Telemetry(micant::abi::MicaCpuSec130Telemetry& tel, uint32_t callerPid, uint64_t callerCr3Phys, bool isAp) noexcept;
uint32_t HalpExecuteCpuSecOp130(uint32_t callerPid, uint64_t callerCr3Phys, bool isAp, micant::abi::MicaCpuSec130OpReq& req) noexcept;
void HalpFillUefi131Telemetry(micant::abi::MicaUefi131Telemetry& tel, bool isAp) noexcept;
uint32_t HalpExecuteUefi131Op(bool isAp, micant::abi::MicaUefi131OpReq& req) noexcept;
void HalpFillHal132Telemetry(micant::abi::MicaHal132Telemetry& tel, bool isAp) noexcept;
uint32_t HalpExecuteHal132Op(bool isAp, micant::abi::MicaHal132OpReq& req) noexcept;
void HalpFillCpuSec133Telemetry(micant::abi::MicaCpuSec133Telemetry& tel, uint32_t callerPid, bool isAp) noexcept;
uint32_t HalpExecuteCpuSec133Op(uint32_t callerPid, bool isAp, micant::abi::MicaCpuSec133OpReq& req) noexcept;
void HalpFillSched134Telemetry(micant::abi::MicaSched134Telemetry& tel, uint32_t callerPid, bool isAp) noexcept;
uint32_t HalpExecuteSched134Op(uint32_t callerPid, bool isAp, micant::abi::MicaSched134OpReq& req) noexcept;
void HalpFillMm135Telemetry(micant::abi::MicaMm135Telemetry& tel, bool isAp) noexcept;
uint32_t HalpExecuteMm135Op(uint32_t callerPid, uint64_t callerCr3Phys, bool isAp, micant::abi::MicaMm135OpReq& req) noexcept;
void HalpFillObSrm136Telemetry(micant::abi::MicaObSrm136Telemetry& tel, bool isAp) noexcept;
uint32_t HalpExecuteObSrm136Op(uint32_t callerPid, bool isAp, micant::abi::MicaObSrm136OpReq& req) noexcept;
void HalpFillIoFs137Telemetry(micant::abi::MicaIoFs137Telemetry& tel, bool isAp) noexcept;
uint32_t HalpExecuteIoFs137Op(uint32_t callerPid, bool isAp, micant::abi::MicaIoFs137OpReq& req) noexcept;
void HalpFillMmHotPath138Telemetry(micant::abi::MicaMmHotPath138Telemetry& tel, bool isAp) noexcept;
uint32_t HalpExecuteMmPartition138Op(uint32_t callerPid, uint64_t callerCr3Phys, bool isAp, micant::abi::MicaMmPartition138Req& req) noexcept;
void HalpFillIoHotPath139Telemetry(micant::abi::MicaIoHotPath139Telemetry& tel, bool isAp) noexcept;
void HalpFillObHotPath140Telemetry(uint32_t callerPid, micant::abi::MicaObHotPath140Telemetry& tel, bool isAp) noexcept;
void HalpFillSchedHotPath141Telemetry(uint32_t callerPid, uint32_t callerTid, micant::abi::MicaSchedHotPath141Telemetry& tel, bool isAp) noexcept;
void HalpFillCpuSecHotPath142Telemetry(micant::abi::MicaCpuSecHotPath142Telemetry& tel, bool isAp) noexcept;
void HalpFillHalHotPath143Telemetry(micant::abi::MicaHalHotPath143Telemetry& tel, bool isAp) noexcept;
void HalpFillUefiHotPath144Telemetry(micant::abi::MicaUefiHotPath144Telemetry& tel, bool isAp) noexcept;
uint64_t HalpComputeProcessCommittedBytes(const micant::km::ps_baremetal::Cr3ProcessSlot& sl, bool isCurrent) noexcept;
void HalpFillSysInfoBasic(micant::abi::MicaSystemBasicInfo& out) noexcept;
void HalpFillSysInfoTimeOfDay(micant::abi::MicaSystemTimeOfDayInfo& out) noexcept;
void HalpFillSysInfoHandleSnap(micant::abi::MicaSystemHandleSnapshot& out) noexcept;
void HalpFillPerformanceInfo(micant::abi::MicaPerformanceInfo& out) noexcept;
uint32_t HalpCollectProcessList(micant::abi::MicaProcSnapEntry* dst, uint32_t maxSlots) noexcept;
uint32_t HalpCollectThreadList(micant::abi::MicaThreadSnapEntry* dst, uint32_t maxSlots) noexcept;
bool HalpFillProcessMemCounters(uint32_t targetPid, micant::abi::MicaProcessMemCounters& out) noexcept;
uint32_t HalpCollectProcessModules(uint32_t targetPid, micant::abi::MicaProcModuleEntry* dst, uint32_t maxSlots) noexcept;
void HalpFillSysInfo69Telemetry(micant::abi::MicaSysInfo69Telemetry& tel) noexcept;
KernelTuSingletonAddrs ExProbeTuSingletons74() noexcept;

// ============================================================================
// TU 2: kernel/ke/ki_trap_irq_bm.cpp (Traps, Exceptions, Page Faults & IRQs)
// ============================================================================
extern "C" {
    uint64_t KiSystemCall64TrapHandler(micant::km::ps_baremetal::TrapFrame64* frame, uint8_t* fxBuf);
    void KiSystemCall64Entry();
    void UserlandPayloadTemplate();
    void OnResilientFault(uint64_t faultRip, uint64_t faultCs, uint64_t errorCode, uint64_t faultRsp);
    void KiResilientExceptionStub();
    bool MmPageFaultHandler(uint64_t faultVa, uint64_t errorCode, uint64_t faultRip, uint64_t faultRsp);
    void KiReturnToKernelFromException();
    void KiReturnToApIdleFromException();
    void KiPageFaultStub();
    void KiClockPreemptHandler(micant::km::ps_baremetal::TrapFrame64* frame, uint8_t* fxBuf);
    void KiClockInterruptStub();
    void KiNvmeMsiHandler();
    void KiNicMsiHandler();
    void KiNicMsiInterruptStub();
    void KiNvmeMsiInterruptStub();
    void KiRtcIrqHandler();
    void KiRtcIrqStub();
    void KiKbdIrqHandler();
    void KiKbdIrqStub();
    void KiAcpiSciHandler();
    void KiAcpiSciStub();
    void KiHalDynamicVectorHandler(uint32_t vector);
    void KiHalDynVec50Stub();
    void KiHalDynVec51Stub();
    void KiHalDynVec52Stub();
    void KiHalDynVec53Stub();
    void KiHalDynVec54Stub();
    void KiHalDynVec55Stub();
    void KiHalDynVec56Stub();
    void KiHalDynVec57Stub();
    void KiHalDynVec58Stub();
    void KiHalDynVec59Stub();
    void KiHalDynVec5AStub();
    void KiHalDynVec5BStub();
    void KiHalDynVec5CStub();
    void KiHalDynVec5DStub();
    void KiHalDynVec5EStub();
    void KiHalDynVec5FStub();
    void KiApIpiHandler();
    void KiApIpiStub();
}
KernelTuSingletonAddrs KeTrapProbeTuSingletons74() noexcept;

// ============================================================================
// TU 3: kernel/ke/ki_ap_syscall_bm.cpp (Physical AP-Core SMP Syscalls & Preempt)
// ============================================================================
extern "C" {
    uint64_t KiApClockPreemptHandler(micant::km::smp_baremetal::KpcrBareMetal64* kpcr, micant::km::ps_baremetal::TrapFrame64* frame, uint8_t* fxBuf);
    void KiApClockInterruptStub();
    uint64_t KiApSyscallDispatch(micant::km::smp_baremetal::KpcrBareMetal64* kpcr, micant::km::ps_baremetal::TrapFrame64* frame, uint8_t* fxBuf);
    void KiApSystemCall64Entry();
}
KernelTuSingletonAddrs KeApProbeTuSingletons74() noexcept;

// ============================================================================
// TU 4: kernel/mm/mm_ob_syscall_bm.cpp (MM/Sections/Ob/Sync/Sched/IPC/Cm/Ldr)
// ============================================================================
uint64_t KiDispatchMmObSyscall(uint64_t ssn, uint64_t arg1, uint64_t arg2, uint64_t arg3) noexcept;
KernelTuSingletonAddrs MmObProbeTuSingletons74() noexcept;

// ============================================================================
// TU 5: kernel/io/io_syscall_bm.cpp (Driver/WDK/Net/AFD/Cache/Win32k/Storage/Audio/USB/FS)
// ============================================================================
uint64_t KiDispatchIoSubsysSyscall(uint64_t ssn, uint64_t arg1, uint64_t arg2, uint64_t arg3) noexcept;
KernelTuSingletonAddrs IoSubsysProbeTuSingletons74() noexcept;

// ============================================================================
// TU 6: kernel/se/se_syscall_bm.cpp (Se/CNG/DPAPI/CI/Dbgk/ETW/WoW64/MT/SCM/EventLog/SSPI/Scale74)
// ============================================================================
uint64_t KiDispatchSeDbgSyscall(uint64_t ssn, uint64_t arg1, uint64_t arg2, uint64_t arg3) noexcept;
uint32_t HalpExecuteNetWtsOp75(uint32_t callerPid, bool isAp, micant::abi::MicaNetWtsOpReq& req, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
uint32_t HalpExecutePnpPwrOp76(uint32_t callerPid, bool isAp, micant::abi::MicaPnpPwrOpReq& req, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
uint32_t HalpExecuteDnsTrustOp77(uint32_t callerPid, bool isAp, micant::abi::MicaDnsTrustOpReq& req, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
uint32_t HalpExecuteComRtOp78(uint32_t callerPid, bool isAp, micant::abi::MicaComRtOpReq& req, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
uint32_t HalpExecuteDwmDxgiOp79(uint32_t callerPid, bool isAp, micant::abi::MicaDwmDxgiOpReq& req, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
uint32_t HalpExecuteD3dD2dOp80(uint32_t callerPid, bool isAp, micant::abi::MicaD3dD2dOpReq& req, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
uint32_t HalpExecuteD3d12DWriteOp81(uint32_t callerPid, bool isAp, micant::abi::MicaD3d12DWriteOpReq& req, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
uint32_t HalpExecuteKtmWnfKspOp82(uint32_t callerPid, bool isAp, micant::abi::MicaKtmWnfKspOpReq& req, const uint8_t* kIn, uint32_t inBytes, uint8_t* kOut, uint32_t outCap, uint32_t& outBytes) noexcept;
struct UserCopyCtx83 {
    void* ctx;
    bool (*readUser)(void* ctx, void* kDst, uint64_t uSrcVa, size_t len) noexcept;
    bool (*writeUser)(void* ctx, uint64_t uDstVa, const void* kSrc, size_t len) noexcept;
};
uint32_t HalpExecuteIoRingVmThemeOp83(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaIoRingVmThemeOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes,
    const UserCopyCtx83& ucopy
) noexcept;
uint32_t HalpExecuteCfgHidAuthzPdhOp84(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaCfgHidAuthzPdhOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept;
uint32_t HalpExecuteM85Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaWinInetAvrtImmMsImgOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept;
uint32_t HalpExecuteM86Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaCabMprXInputDsoundOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept;
uint32_t HalpExecuteM87Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaPropWerCryptAccOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept;
uint32_t HalpExecuteM88Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaNetWlanBthOpReq& req,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept;
uint32_t HalpExecuteM89Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaHttpUrlCredScardOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept;
uint32_t HalpExecuteM90Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaRasNormCmsVhdOpReq& req,
    const uint8_t* kIn, uint32_t inBytes,
    uint8_t* kOut, uint32_t outCap, uint32_t& outBytes
) noexcept;
uint32_t HalpExecuteM91Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaGlD3d9DiImgOpReq& req
) noexcept;
uint32_t HalpExecuteM92Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaMfMsiTapiSnmpOpReq& req
) noexcept;
uint32_t HalpExecuteM93Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dcXmlFltWfpOpReq& req
) noexcept;
uint32_t HalpExecuteM94Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaXa2LdapOdbcWusbOpReq& req
) noexcept;
uint32_t HalpExecuteM95Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaAcmGluD3d10ClfsOpReq& req
) noexcept;
uint32_t HalpExecuteM96Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaUspVfwNtdsLzOpReq& req
) noexcept;
uint32_t HalpExecuteM97Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaRmSlcSfcSensOpReq& req
) noexcept;
uint32_t HalpExecuteM98Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaEseTdhDxvaWicOpReq& req
) noexcept;
uint32_t HalpExecuteM99Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaGdipCuiT2eFrepOpReq& req
) noexcept;
uint32_t HalpExecuteM100Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaOleRtMgmtSrOpReq& req
) noexcept;
uint32_t HalpExecuteM101Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaTbsWscDavCscOpReq& req
) noexcept;
uint32_t HalpExecuteM102Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaNdevLperfOdbccPtOpReq& req
) noexcept;
uint32_t HalpExecuteM103Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDmoDdDcDciOpReq& req
) noexcept;
uint32_t HalpExecuteM104Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaHlinkIcmTxfGpOpReq& req
) noexcept;
uint32_t HalpExecuteM105Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaAviShfUrlRasOpReq& req
) noexcept;
uint32_t HalpExecuteM106Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaScMqQosNdfOpReq& req
) noexcept;
uint32_t HalpExecuteM107Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaAclAdsClusTcOpReq& req
) noexcept;
uint32_t HalpExecuteM108Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaWsCpsWskMfrwOpReq& req
) noexcept;
uint32_t HalpExecuteM109Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaWdsEvrP2pSchOpReq& req
) noexcept;
uint32_t HalpExecuteM110Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaMfLanStiSamOpReq& req
) noexcept;
uint32_t HalpExecuteM111Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaP2pgMprDpDh6OpReq& req
) noexcept;
uint32_t HalpExecuteM112Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaKsDbgAviRnsOpReq& req
) noexcept;
uint32_t HalpExecuteM113Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaRtmPatMapiXi9OpReq& req
) noexcept;
uint32_t HalpExecuteM114Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq& req
) noexcept;
uint32_t HalpExecuteM115Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaMiUiaDiQtzOpReq& req
) noexcept;
uint32_t HalpExecuteM116Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDxofCspD3dc46Xi2OpReq& req
) noexcept;
uint32_t HalpExecuteM117Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc42Xi1SfcCatOpReq& req
) noexcept;
uint32_t HalpExecuteM118Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq& req
) noexcept;
uint32_t HalpExecuteM119Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc40DsuiRichBcpOpReq& req
) noexcept;
uint32_t HalpExecuteM120Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc39IcmpVssIpropOpReq& req
) noexcept;
uint32_t HalpExecuteM121Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq& req
) noexcept;
uint32_t HalpExecuteM122Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq& req
) noexcept;
uint32_t HalpExecuteM123Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq& req
) noexcept;
uint32_t HalpExecuteM124Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx940WhveDrmDismOpReq& req
) noexcept;
uint32_t HalpExecuteM125Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx939WslXapoX3dOpReq& req
) noexcept;
uint32_t HalpExecuteM126Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx938MfpBcprimXiuapOpReq& req
) noexcept;
uint32_t HalpExecuteM127Op(
    uint32_t callerPid, bool isAp,
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq& req
) noexcept;
using MicaFwCopyInFn  = bool (*)(void* ctx, void* dst, uint64_t srcUserVa, size_t len) noexcept;
using MicaFwCopyOutFn = bool (*)(void* ctx, uint64_t dstUserVa, const void* src, size_t len) noexcept;
uint32_t HalpExecuteFirmwareOp128(
    bool isAp,
    micant::abi::MicaFirmwareOpReq& req,
    MicaFwCopyInFn copyIn,
    MicaFwCopyOutFn copyOut,
    void* copyCtx
) noexcept;
KernelTuSingletonAddrs SeDbgProbeTuSingletons74() noexcept;

} // namespace micant::kernel
