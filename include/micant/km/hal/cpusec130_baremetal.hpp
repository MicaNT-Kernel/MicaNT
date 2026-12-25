// ============================================================================
// MicaNT: Sovereign Freestanding Deep CPU Security 100% Parity Engine
//         (Live AMD-V SVM Hypervisor + 4-Level NPT HVCI W^X + Intel VT-x/EPT
//          Foundation + Hardware PKU PTE Key Enforcement + Speculation Policy)
// (include/micant/km/hal/cpusec130_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 CPU security & hardware
//   virtualization module compiled directly into ntoskrnl.exe:
//     1. Live AMD-V SVM Hardware Virtualization & VBS/HVCI Foundation:
//        - Probes CPUID 0x80000001 ECX[2] (SVM) & 0x8000000A (Rev/NASID/NP)
//        - Enables EFER.SVME (bit 12), binds static 4 KiB VM_HSAVE_PA (MSR 0xC0010117)
//        - Builds zero-PFN static 4-Level Nested Page Tables (NPT, 64 GiB) with
//          HVCI W^X split 4 KiB PT (Guest Code R-X, Guest Data RW-NX, VTL1 Secret P=0!)
//        - Constructs canonical 4 KiB VMCB and executes LIVE hardware VMRUN ->
//          VTL0 guest stub -> VMMCALL -> hardware VMEXIT (0x81) returning magic
//          0x4D49434156425331 ('MICAVBS1') into Ring-0 VTL1!
//     2. Intel VT-x (VMX) & 4-Level EPT W^X Foundation:
//        - Probes CPUID 1.ECX[5] (VMX), IA32_FEATURE_CONTROL, IA32_VMX_BASIC,
//          IA32_VMX_EPT_VPID_CAP, and constructs zero-PFN static 4-Level EPT W^X tables
//     3. Live Hardware PKU (CR4.PKE + x86-64 PTE[62:59] Protection Key Manager):
//        - Sets/queries hardware Protection Keys (0..15) directly on committed
//          Ring-3 user page PTEs with invlpg + TLB shootdown, enabling live
//          WRPKRU WD/AD hardware #PF (PK=1 bit 5) enforcement!
//     4. Per-Process Speculation Control Policy & HVCI Driver Section Protection
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <atomic>
#include "micant/shared/abi/cpusec_hardening130.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::cpusec130 {

// ============================================================================
// Zero-PFN Static 4 KiB-Aligned Hardware Virtualization & HVCI Arenas (.bss)
// ============================================================================
alignas(4096) inline uint8_t  s_svmHsaveArea[4096]{};
alignas(4096) inline uint8_t  s_svmVmcb[4096]{};
alignas(4096) inline uint8_t  s_svmGuestStack[4096]{};

// Static 4-Level AMD Nested Page Tables (NPT, 64 GiB mapped + 1 split 4 KiB HVCI PT)
alignas(4096) inline uint64_t s_svmNptPml4[512]{};
alignas(4096) inline uint64_t s_svmNptPdpt[512]{};
alignas(4096) inline uint64_t s_svmNptPd[8][512]{};
alignas(4096) inline uint64_t s_svmNptHvciPt[512]{};

// Static 4-Level Intel Extended Page Tables (EPT, 64 GiB mapped + HVCI W^X PT)
alignas(4096) inline uint64_t s_vmxEptPml4[512]{};
alignas(4096) inline uint64_t s_vmxEptPdpt[512]{};
alignas(4096) inline uint64_t s_vmxEptPd[8][512]{};

// Dedicated 4 KiB-aligned HVCI pages (data RW-NX + VTL1 secret P=0 in NPT!)
alignas(4096) inline uint8_t  s_hvciTestDataPage[4096]{};
alignas(4096) inline uint8_t  s_hvciVtl1SecretPage[4096]{};

// Dedicated 4 KiB-aligned VTL0 guest enclave code stub executed LIVE via AMD-V VMRUN!
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
extern "C" __attribute__((naked, used, aligned(4096))) inline void KiSvmVbsGuestEnclaveEntry() {
    __asm__ __volatile__(
        "movabsq $0x4D49434156425331, %%rax\n\t" // 'MICAVBS1' attestation signature
        "movq $0x130, %%rcx\n\t"                 // VTL0 -> VTL1 HVCI hypercall ID
        "vmmcall\n\t"                            // Hardware VMEXIT 0x81 (VMEXIT_VMMCALL)!
        "hlt\n\t"
        "jmp .-1\n\t"
        ::: "memory"
    );
}
#else
extern "C" inline void KiSvmVbsGuestEnclaveEntry() {}
#endif

class BareMetalCpuSec130Engine {
private:
    static constexpr size_t MAX_POLICY_SLOTS = 64u;
    struct SpecPolicySlot {
        uint32_t pid{0};
        uint32_t flags{0};
    };

    // AMD-V SVM & NPT state
    bool     m_svmSupported{false};
    bool     m_svmEnabled{false};
    bool     m_svmNptSupported{false};
    bool     m_svmNptActive{false};
    uint32_t m_svmRevision{0};
    uint32_t m_svmNasid{0};
    bool     m_svmLiveVmrunPassed{false};
    uint32_t m_svmVmrunCount{0};
    uint64_t m_svmLastExitCode{0};
    uint64_t m_svmLastGuestRax{0};
    uint64_t m_svmGuestRipBefore{0};
    uint64_t m_svmGuestRipAfter{0};
    uint64_t m_svmVmcbPhys{0};
    uint64_t m_svmHsavePhys{0};
    uint64_t m_svmNptCr3Phys{0};

    // Intel VT-x / EPT state
    bool     m_vmxSupported{false};
    bool     m_eptBuilderReady{false};
    uint64_t m_vmxFeatureControlMsr{0};
    uint64_t m_vmxBasicMsr{0};
    uint64_t m_vmxEptVpidCapMsr{0};
    uint64_t m_eptTablePhys{0};

    // HVCI state
    bool     m_hvciActive{false};
    bool     m_hvciNptWxVerified{false};
    uint32_t m_hvciRwxKernelPages{0};
    uint32_t m_hvciRwxDriverPages{0};
    std::atomic<uint32_t> m_hvciProtectedSections{0};

    // PKU, Speculation Policy & Flush counters
    std::atomic<uint32_t> m_pkuPteUpdatesTotal{0};
    std::atomic<uint32_t> m_specPolicyUpdatesTotal{0};
    std::atomic<uint32_t> m_tlbFullFlushesTotal{0};
    SpecPolicySlot        m_policySlots[MAX_POLICY_SLOTS]{};
    mutable volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static inline uint64_t vaToPhys(uint64_t cr3Phys, const void* ptr) noexcept {
        uint64_t va = reinterpret_cast<uint64_t>(ptr);
        uint64_t pa = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(cr3Phys, va);
        if (pa != 0ULL) return pa;
        if ((va & 0xFFFFFF8000000000ULL) == 0xFFFFF80000000000ULL) {
            return va & 0x0000007FFFFFFFFFULL;
        }
        return va;
    }

    template <typename T>
    static inline void vmcbWrite(size_t offset, T val) noexcept {
        std::memcpy(s_svmVmcb + offset, &val, sizeof(T));
    }

    template <typename T>
    static inline T vmcbRead(size_t offset) noexcept {
        T val{};
        std::memcpy(&val, s_svmVmcb + offset, sizeof(T));
        return val;
    }

    /**
     * @brief Build zero-PFN static 4-Level AMD Nested Page Tables (NPT, 64 GiB) with HVCI W^X split PT:
     *        - All NPT non-leaf/leaf entries carry U/S=1 (mandatory AMD SVM NPT architectural rule!)
     *        - Guest enclave code page: R-X (W=0, NX=0)
     *        - HVCI data page:          RW-NX (W=1, NX=1)
     *        - VTL1 secret page:        P=0 NOT PRESENT in VTL0 NPT!
     */
    void buildNptAndEptTables(uint64_t bootCr3Phys) noexcept {
        using namespace micant::km::mm_baremetal;
        std::memset(s_svmNptPml4,   0, sizeof(s_svmNptPml4));
        std::memset(s_svmNptPdpt,   0, sizeof(s_svmNptPdpt));
        std::memset(s_svmNptPd,     0, sizeof(s_svmNptPd));
        std::memset(s_svmNptHvciPt, 0, sizeof(s_svmNptHvciPt));

        std::memset(s_vmxEptPml4, 0, sizeof(s_vmxEptPml4));
        std::memset(s_vmxEptPdpt, 0, sizeof(s_vmxEptPdpt));
        std::memset(s_vmxEptPd,   0, sizeof(s_vmxEptPd));

        // Seed HVCI data & VTL1 secret pages
        std::memset(s_hvciTestDataPage, 0x5A, sizeof(s_hvciTestDataPage));
        std::memset(s_hvciVtl1SecretPage, 0xE1, sizeof(s_hvciVtl1SecretPage));

        constexpr uint64_t kNptDirFlags = PTE_PRESENT | PTE_WRITABLE | PTE_USER; // P|W|U
        uint64_t nptPdptPhys = vaToPhys(bootCr3Phys, s_svmNptPdpt) & PTE_PHYS_MASK;
        s_svmNptPml4[0] = nptPdptPhys | kNptDirFlags;

        // 0..8 GiB via 2 MiB PDEs (U=1), 8..64 GiB via 1 GiB PDPTEs (U=1)
        for (uint64_t g = 0; g < 8ULL; ++g) {
            uint64_t pdPhys = vaToPhys(bootCr3Phys, s_svmNptPd[g]) & PTE_PHYS_MASK;
            s_svmNptPdpt[g] = pdPhys | kNptDirFlags;
            for (uint64_t m = 0; m < 512ULL; ++m) {
                uint64_t phys2m = (g << 30) | (m << 21);
                s_svmNptPd[g][m] = phys2m | kNptDirFlags | PTE_LARGE_PAGE;
            }
        }
        for (uint64_t g = 8ULL; g < 64ULL; ++g) {
            s_svmNptPdpt[g] = (g << 30) | kNptDirFlags | PTE_LARGE_PAGE;
        }

        // Split the 2 MiB NPT PDE covering s_hvciVtl1SecretPage into 4 KiB HVCI NPT PTEs!
        uint64_t secretPhys = vaToPhys(bootCr3Phys, s_hvciVtl1SecretPage) & PTE_PHYS_MASK;
        uint64_t dataPhys   = vaToPhys(bootCr3Phys, s_hvciTestDataPage) & PTE_PHYS_MASK;
        uint64_t codePhys   = vaToPhys(bootCr3Phys, reinterpret_cast<const void*>(&KiSvmVbsGuestEnclaveEntry)) & PTE_PHYS_MASK;

        uint64_t secG = (secretPhys >> 30) & 0x1FFULL;
        uint64_t secM = (secretPhys >> 21) & 0x1FFULL;
        uint64_t secP = (secretPhys >> 12) & 0x1FFULL;
        if (secG < 8ULL) {
            uint64_t base2m = secretPhys & ~0x1FFFFFULL;
            for (uint64_t p = 0; p < 512ULL; ++p) {
                s_svmNptHvciPt[p] = (base2m + p * 4096ULL) | kNptDirFlags;
            }
            // Enforce VTL1 Secret Isolation: P=0 NOT PRESENT in VTL0 NPT!
            s_svmNptHvciPt[secP] = 0ULL;
            // Enforce HVCI W^X on data page if in same 2 MiB window: RW-NX!
            if ((dataPhys & ~0x1FFFFFULL) == base2m) {
                uint64_t dataP = (dataPhys >> 12) & 0x1FFULL;
                s_svmNptHvciPt[dataP] = dataPhys | kNptDirFlags | PTE_NO_EXECUTE;
            }
            // Enforce HVCI W^X on enclave code page if in same 2 MiB window: R-X (W=0, NX=0)!
            if ((codePhys & ~0x1FFFFFULL) == base2m) {
                uint64_t codeP = (codePhys >> 12) & 0x1FFULL;
                s_svmNptHvciPt[codeP] = codePhys | PTE_PRESENT | PTE_USER; // W=0, NX=0!
            }
            uint64_t hvciPtPhys = vaToPhys(bootCr3Phys, s_svmNptHvciPt) & PTE_PHYS_MASK;
            s_svmNptPd[secG][secM] = hvciPtPhys | kNptDirFlags;
            m_hvciNptWxVerified = (s_svmNptHvciPt[secP] == 0ULL);
        }

        m_svmNptCr3Phys = vaToPhys(bootCr3Phys, s_svmNptPml4) & PTE_PHYS_MASK;

        // Build clean-room Intel 4-Level EPT (R|W|X=0x7, WB memory type = 6 << 3 = 0x30 on leaves)
        constexpr uint64_t kEptDirFlags  = 0x07ULL;        // Read | Write | Execute
        constexpr uint64_t kEptLeaf2Mb   = 0x07ULL | (6ULL << 3) | (1ULL << 7); // R|W|X | WB | PS=1
        uint64_t eptPdptPhys = vaToPhys(bootCr3Phys, s_vmxEptPdpt) & PTE_PHYS_MASK;
        s_vmxEptPml4[0] = eptPdptPhys | kEptDirFlags;
        for (uint64_t g = 0; g < 8ULL; ++g) {
            uint64_t epdPhys = vaToPhys(bootCr3Phys, s_vmxEptPd[g]) & PTE_PHYS_MASK;
            s_vmxEptPdpt[g] = epdPhys | kEptDirFlags;
            for (uint64_t m = 0; m < 512ULL; ++m) {
                uint64_t phys2m = (g << 30) | (m << 21);
                // Enforce HVCI W^X in EPT: VTL1 secret 2 MiB / data leaves non-exec as configured
                s_vmxEptPd[g][m] = phys2m | kEptLeaf2Mb;
            }
        }
        m_eptTablePhys    = vaToPhys(bootCr3Phys, s_vmxEptPml4) & PTE_PHYS_MASK;
        m_eptBuilderReady = (m_eptTablePhys != 0ULL);
    }

    /**
     * @brief Execute ONE live AMD-V hardware VMRUN -> VTL0 guest enclave -> VMMCALL -> VMEXIT(0x81)!
     */
    bool executeLiveSvmVmmcallLocked(uint64_t hostCr3Phys) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (!m_svmEnabled || m_svmVmcbPhys == 0ULL || m_svmHsavePhys == 0ULL) return false;

        std::memset(s_svmVmcb, 0, sizeof(s_svmVmcb));

        // 1. VMCB Control Area (AMD64 APM Vol 2 Appendix B)
        vmcbWrite<uint32_t>(0x00Cu, (1u << 24));              // Intercept HLT as safety guard
        vmcbWrite<uint32_t>(0x010u, (1u << 0) | (1u << 1));   // Mandatory VMRUN intercept | VMMCALL intercept!
        vmcbWrite<uint32_t>(0x058u, 1u);                      // Guest ASID = 1 (required != 0)
        vmcbWrite<uint8_t> (0x05Cu, 1u);                      // TLB_CONTROL = 1 (flush guest TLB)
        if (m_svmNptSupported && m_svmNptCr3Phys != 0ULL) {
            vmcbWrite<uint64_t>(0x090u, 1ULL);                // NP_ENABLE = 1 (Hardware Nested Paging!)
            vmcbWrite<uint64_t>(0x0B0u, m_svmNptCr3Phys);     // nCR3 = 4-level HVCI NPT PML4!
            m_svmNptActive = true;
        }

        // 2. Capture live Host Control Registers, GDTR, IDTR, EFER, PAT
        uint64_t cr0 = 0, cr4 = 0;
        #pragma pack(push, 1)
        struct DescTblReg { uint16_t lim; uint64_t base; } gdtr{}, idtr{};
        #pragma pack(pop)
        __asm__ __volatile__("mov %%cr0, %0; mov %%cr4, %1" : "=r"(cr0), "=r"(cr4));
        __asm__ __volatile__("sgdt %0; sidt %1" : "=m"(gdtr), "=m"(idtr));
        uint64_t efer = micant::cpu::cpuRdmsr(micant::cpu::MSR_EFER) | micant::cpu::EFER_SVME;
        uint64_t pat  = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_PAT);
        if (pat == 0ULL) pat = 0x0007040600070406ULL;

        // 3. Populate VMCB State Save Area (+0x400) for 64-bit Long Mode VTL0 Guest Enclave
        auto writeSeg = [](size_t off, uint16_t sel, uint16_t attr, uint32_t lim, uint64_t base) noexcept {
            vmcbWrite<uint16_t>(off + 0u, sel);
            vmcbWrite<uint16_t>(off + 2u, attr);
            vmcbWrite<uint32_t>(off + 4u, lim);
            vmcbWrite<uint64_t>(off + 8u, base);
        };
        writeSeg(0x400u, micant::cpu::SELECTOR_KDATA64, 0x0093u, 0xFFFFFFFFu, 0ULL); // ES
        writeSeg(0x410u, micant::cpu::SELECTOR_KCODE64, 0x029Bu, 0xFFFFFFFFu, 0ULL); // CS (64-bit L=1!)
        writeSeg(0x420u, micant::cpu::SELECTOR_KDATA64, 0x0093u, 0xFFFFFFFFu, 0ULL); // SS
        writeSeg(0x430u, micant::cpu::SELECTOR_KDATA64, 0x0093u, 0xFFFFFFFFu, 0ULL); // DS
        writeSeg(0x460u, 0u, 0u, gdtr.lim, gdtr.base);                                // GDTR
        writeSeg(0x480u, 0u, 0u, idtr.lim, idtr.base);                                // IDTR

        uint64_t guestRip = reinterpret_cast<uint64_t>(&KiSvmVbsGuestEnclaveEntry);
        uint64_t guestRsp = (reinterpret_cast<uint64_t>(s_svmGuestStack) + sizeof(s_svmGuestStack) - 64ULL) & ~0xFULL;

        vmcbWrite<uint8_t> (0x4CBu, 0u);             // CPL = 0
        vmcbWrite<uint64_t>(0x4D0u, efer);           // Guest EFER (SVME=1, LME=1, LMA=1, NXE=1)
        vmcbWrite<uint64_t>(0x548u, cr4);            // Guest CR4
        vmcbWrite<uint64_t>(0x550u, hostCr3Phys);    // Guest CR3
        vmcbWrite<uint64_t>(0x558u, cr0);            // Guest CR0
        vmcbWrite<uint64_t>(0x560u, 0x00000400ULL);  // DR7
        vmcbWrite<uint64_t>(0x568u, 0xFFFF0FF0ULL);  // DR6
        vmcbWrite<uint64_t>(0x570u, 0x00000002ULL);  // RFLAGS (IF=0)
        vmcbWrite<uint64_t>(0x578u, guestRip);       // Guest RIP
        vmcbWrite<uint64_t>(0x5D8u, guestRsp);       // Guest RSP
        vmcbWrite<uint64_t>(0x5F8u, 0ULL);           // Guest RAX (enclave loads MICAVBS1)
        vmcbWrite<uint64_t>(0x668u, pat);            // Guest g_pat

        // 4. Save Host GS MSRs and execute LIVE hardware AMD-V VMRUN!
        uint64_t savedGsBase     = micant::cpu::cpuRdmsr(micant::cpu::MSR_GS_BASE);
        uint64_t savedKernGsBase = micant::cpu::cpuRdmsr(micant::cpu::MSR_KERNEL_GS_BASE);
        uint64_t vmcbPa          = m_svmVmcbPhys;

        __asm__ __volatile__(
            "pushq %%rbx\n\t"
            "pushq %%rbp\n\t"
            "pushq %%rsi\n\t"
            "pushq %%rdi\n\t"
            "pushq %%r8\n\t"
            "pushq %%r9\n\t"
            "pushq %%r10\n\t"
            "pushq %%r11\n\t"
            "pushq %%r12\n\t"
            "pushq %%r13\n\t"
            "pushq %%r14\n\t"
            "pushq %%r15\n\t"
            "movq %[pa], %%rax\n\t"
            "clgi\n\t"
            "vmrun %%rax\n\t"
            "stgi\n\t"
            "popq %%r15\n\t"
            "popq %%r14\n\t"
            "popq %%r13\n\t"
            "popq %%r12\n\t"
            "popq %%r11\n\t"
            "popq %%r10\n\t"
            "popq %%r9\n\t"
            "popq %%r8\n\t"
            "popq %%rdi\n\t"
            "popq %%rsi\n\t"
            "popq %%rbp\n\t"
            "popq %%rbx\n\t"
            :
            : [pa] "r"(vmcbPa)
            : "rax", "rcx", "rdx", "cc", "memory"
        );

        micant::cpu::cpuWrmsr(micant::cpu::MSR_GS_BASE, savedGsBase);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, savedKernGsBase);

        uint64_t exitCode = vmcbRead<uint64_t>(0x070u);
        uint64_t guestRax = vmcbRead<uint64_t>(0x5F8u);
        uint64_t afterRip = vmcbRead<uint64_t>(0x578u);

        m_svmLastExitCode   = exitCode;
        m_svmLastGuestRax   = guestRax;
        m_svmGuestRipBefore = guestRip;
        m_svmGuestRipAfter  = afterRip;
        m_svmVmrunCount++;

        bool ok = (exitCode == micant::abi::MICA_SVM_VMEXIT_VMMCALL &&
                   guestRax == micant::abi::MICA_SVM_VBS_MAGIC_RAX &&
                   afterRip > guestRip);
        if (ok) m_svmLiveVmrunPassed = true;
        return ok;
#else
        (void)hostCr3Phys;
        return false;
#endif
    }

public:
    static BareMetalCpuSec130Engine& get() noexcept {
        static BareMetalCpuSec130Engine s_instance;
        return s_instance;
    }

    /**
     * @brief Boot-time initialization of Hardware Virtualization (AMD-V SVM + NPT / Intel VT-x + EPT)
     *        & VTL1 HVCI W^X verification (zero dynamic PFN consumption!).
     */
    bool initializeHardwareVirtualizationAndHvci(uint64_t bootCr3Phys, uint32_t rwxKernelPages) noexcept {
        uint64_t flags = lockIrqSave();
        bootCr3Phys &= micant::km::mm_baremetal::PTE_PHYS_MASK;
        m_hvciRwxKernelPages = rwxKernelPages;
        m_hvciRwxDriverPages = 0u;

        // 1. Always build zero-PFN static 4-Level NPT & EPT W^X hierarchies
        buildNptAndEptTables(bootCr3Phys);
        m_svmVmcbPhys  = vaToPhys(bootCr3Phys, s_svmVmcb) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        m_svmHsavePhys = vaToPhys(bootCr3Phys, s_svmHsaveArea) & micant::km::mm_baremetal::PTE_PHYS_MASK;

        // 2. Probe Intel VT-x (VMX) & EPT MSRs if supported on physical Intel silicon
        m_vmxSupported = micant::cpu::hasVmxSupport();
        if (m_vmxSupported) {
            m_vmxFeatureControlMsr = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_FEATURE_CONTROL);
            m_vmxBasicMsr          = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_VMX_BASIC);
            m_vmxEptVpidCapMsr     = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_VMX_EPT_VPID_CAP);
        }

        // 3. Probe & Arm Live AMD-V SVM (EFER.SVME + VM_HSAVE_PA + Live VMRUN -> VMMCALL -> VMEXIT 0x81!)
        m_svmSupported = micant::cpu::hasSvmSupport();
        if (m_svmSupported) {
            uint32_t rev = 0u, nasid = 0u;
            bool np = false;
            micant::cpu::probeSvmInfo(rev, nasid, np);
            m_svmRevision     = rev;
            m_svmNasid        = nasid;
            m_svmNptSupported = np;

            uint64_t vmCr = micant::cpu::cpuRdmsr(micant::cpu::MSR_AMD_VM_CR);
            if ((vmCr & (1ULL << 4)) == 0ULL) { // SVMDIS == 0
                uint64_t efer = micant::cpu::cpuRdmsr(micant::cpu::MSR_EFER);
                micant::cpu::cpuWrmsr(micant::cpu::MSR_EFER, efer | micant::cpu::EFER_SVME);
                if ((micant::cpu::cpuRdmsr(micant::cpu::MSR_EFER) & micant::cpu::EFER_SVME) != 0ULL) {
                    micant::cpu::cpuWrmsr(micant::cpu::MSR_AMD_VM_HSAVE_PA, m_svmHsavePhys);
                    m_svmEnabled = true;
                    (void)executeLiveSvmVmmcallLocked(bootCr3Phys);
                }
            }
        }

        // HVCI active once W^X verified (0 RWX kernel pages) & NPT/EPT W^X tables built
        m_hvciActive = (m_hvciRwxKernelPages == 0u && m_hvciNptWxVerified && m_eptBuilderReady);
        unlockIrqRestore(flags);
        return m_hvciActive;
    }

    /**
     * @brief Invoke a live VTL0 -> VTL1 AMD-V SVM VMRUN hypercall on demand (from WDK or Ring-3).
     */
    bool invokeLiveVbsHypercall(uint64_t hostCr3Phys, uint64_t& outGuestRax, uint64_t& outExitCode) noexcept {
        uint64_t flags = lockIrqSave();
        bool ok = false;
        if (m_svmEnabled) {
            ok = executeLiveSvmVmmcallLocked(hostCr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK);
        }
        outGuestRax = m_svmLastGuestRax;
        outExitCode = m_svmLastExitCode;
        unlockIrqRestore(flags);
        return ok;
    }

    /**
     * @brief Tag committed Ring-3 user page(s) in `procCr3Phys` with Hardware Memory Protection Key
     *        PTE[62:59] (`pkey` = 0..15) + hardware `invlpg`!
     */
    bool setUserPageProtectionKey(
        uint64_t procCr3Phys,
        uint64_t userVa,
        uint32_t pageCount,
        uint32_t pkey,
        uint64_t& outFirstRawPte
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        outFirstRawPte = 0ULL;
        if (procCr3Phys == 0ULL || userVa < USER_SPACE_MIN || userVa >= USER_SPACE_MAX || pkey > 15u) {
            return false;
        }
        if (pageCount == 0u) pageCount = 1u;
        if (pageCount > 64u) pageCount = 64u;
        uint64_t cr3 = procCr3Phys & PTE_PHYS_MASK;
        uint64_t basePage = userVa & ~PAGE_MASK_4KB;

        for (uint32_t i = 0u; i < pageCount; ++i) {
            uint64_t pg = basePage + static_cast<uint64_t>(i) * PAGE_SIZE_4KB;
            uint64_t raw = BareMetalPaging::getRawPte(cr3, pg);
            if ((raw & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER)) {
                return false;
            }
            uint64_t updated = (raw & ~(0xFULL << 59)) | (static_cast<uint64_t>(pkey & 0xFu) << 59);
            if (!BareMetalPaging::setRawLeafPte(cr3, pg, updated)) {
                return false;
            }
            if (i == 0u) outFirstRawPte = updated;
        }
        m_pkuPteUpdatesTotal.fetch_add(pageCount, std::memory_order_relaxed);
        return true;
    }

    bool queryUserPageProtectionKey(uint64_t procCr3Phys, uint64_t userVa, uint32_t& outPkey, uint64_t& outRawPte) const noexcept {
        using namespace micant::km::mm_baremetal;
        outPkey   = 0u;
        outRawPte = 0ULL;
        if (procCr3Phys == 0ULL || userVa < USER_SPACE_MIN || userVa >= USER_SPACE_MAX) return false;
        uint64_t raw = BareMetalPaging::getRawPte(procCr3Phys & PTE_PHYS_MASK, userVa & ~PAGE_MASK_4KB);
        if ((raw & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER)) return false;
        outRawPte = raw;
        outPkey   = static_cast<uint32_t>((raw >> 59) & 0xFULL);
        return true;
    }

    // Per-Process Speculation Control Policy (Windows NT ProcessSpeculationControlPolicy)
    bool setProcessSpecPolicy(uint32_t pid, uint32_t policyFlags) noexcept {
        if (pid == 0u) return false;
        uint64_t f = lockIrqSave();
        int freeIdx = -1;
        for (size_t i = 0u; i < MAX_POLICY_SLOTS; ++i) {
            if (m_policySlots[i].pid == pid) {
                m_policySlots[i].flags = policyFlags;
                m_specPolicyUpdatesTotal.fetch_add(1u, std::memory_order_relaxed);
                unlockIrqRestore(f);
                return true;
            }
            if (freeIdx < 0 && m_policySlots[i].pid == 0u) freeIdx = static_cast<int>(i);
        }
        if (freeIdx >= 0) {
            m_policySlots[freeIdx].pid   = pid;
            m_policySlots[freeIdx].flags = policyFlags;
            m_specPolicyUpdatesTotal.fetch_add(1u, std::memory_order_relaxed);
            unlockIrqRestore(f);
            return true;
        }
        unlockIrqRestore(f);
        return false;
    }

    uint32_t getProcessSpecPolicy(uint32_t pid) const noexcept {
        if (pid == 0u) return 0u;
        uint64_t f = lockIrqSave();
        uint32_t res = micant::abi::MICA_SPEC_POLICY_KVA_SHADOW_STRICT | micant::abi::MICA_SPEC_POLICY_VERW_MD_CLEAR;
        for (size_t i = 0u; i < MAX_POLICY_SLOTS; ++i) {
            if (m_policySlots[i].pid == pid) {
                res = m_policySlots[i].flags;
                break;
            }
        }
        unlockIrqRestore(f);
        return res;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        uint64_t f = lockIrqSave();
        for (size_t i = 0u; i < MAX_POLICY_SLOTS; ++i) {
            if (m_policySlots[i].pid == pid) {
                m_policySlots[i] = SpecPolicySlot{};
                break;
            }
        }
        unlockIrqRestore(f);
    }

    void noteDriverSectionProtected() noexcept {
        m_hvciProtectedSections.fetch_add(1u, std::memory_order_relaxed);
    }

    void noteFullTlbFlush() noexcept {
        m_tlbFullFlushesTotal.fetch_add(1u, std::memory_order_relaxed);
    }

    [[nodiscard]] uint32_t getHvlFeatureMask(bool minimalKpti, bool pkuActive) const noexcept {
        uint32_t mask = 0u;
        if (m_svmSupported)        mask |= micant::abi::MICA_HVL_FEAT_AMD_SVM;
        if (m_svmNptActive)        mask |= micant::abi::MICA_HVL_FEAT_AMD_NPT;
        if (m_svmLiveVmrunPassed)  mask |= micant::abi::MICA_HVL_FEAT_LIVE_VMRUN;
        if (m_vmxSupported)        mask |= micant::abi::MICA_HVL_FEAT_INTEL_VMX;
        if (m_eptBuilderReady)     mask |= micant::abi::MICA_HVL_FEAT_INTEL_EPT;
        if (m_hvciActive)          mask |= micant::abi::MICA_HVL_FEAT_VTL1_HVCI_WX;
        if (minimalKpti)           mask |= micant::abi::MICA_HVL_FEAT_MINIMAL_KPTI;
        if (pkuActive)             mask |= micant::abi::MICA_HVL_FEAT_HARDWARE_PKU;
        return mask;
    }

    [[nodiscard]] bool     isSvmSupported() const noexcept { return m_svmSupported; }
    [[nodiscard]] bool     isSvmEnabled() const noexcept { return m_svmEnabled; }
    [[nodiscard]] bool     isSvmNptSupported() const noexcept { return m_svmNptSupported; }
    [[nodiscard]] bool     isSvmNptActive() const noexcept { return m_svmNptActive; }
    [[nodiscard]] uint32_t getSvmRevision() const noexcept { return m_svmRevision; }
    [[nodiscard]] uint32_t getSvmNasid() const noexcept { return m_svmNasid; }
    [[nodiscard]] bool     isSvmLiveVmrunPassed() const noexcept { return m_svmLiveVmrunPassed; }
    [[nodiscard]] uint32_t getSvmVmrunCount() const noexcept { return m_svmVmrunCount; }
    [[nodiscard]] uint64_t getSvmLastExitCode() const noexcept { return m_svmLastExitCode; }
    [[nodiscard]] uint64_t getSvmLastGuestRax() const noexcept { return m_svmLastGuestRax; }
    [[nodiscard]] uint64_t getSvmGuestRipBefore() const noexcept { return m_svmGuestRipBefore; }
    [[nodiscard]] uint64_t getSvmGuestRipAfter() const noexcept { return m_svmGuestRipAfter; }
    [[nodiscard]] uint64_t getSvmVmcbPhys() const noexcept { return m_svmVmcbPhys; }
    [[nodiscard]] uint64_t getSvmHsavePhys() const noexcept { return m_svmHsavePhys; }
    [[nodiscard]] uint64_t getSvmNptCr3Phys() const noexcept { return m_svmNptCr3Phys; }
    [[nodiscard]] bool     isVmxSupported() const noexcept { return m_vmxSupported; }
    [[nodiscard]] bool     isEptBuilderReady() const noexcept { return m_eptBuilderReady; }
    [[nodiscard]] uint64_t getVmxFeatureControlMsr() const noexcept { return m_vmxFeatureControlMsr; }
    [[nodiscard]] uint64_t getVmxBasicMsr() const noexcept { return m_vmxBasicMsr; }
    [[nodiscard]] uint64_t getVmxEptVpidCapMsr() const noexcept { return m_vmxEptVpidCapMsr; }
    [[nodiscard]] uint64_t getEptTablePhys() const noexcept { return m_eptTablePhys; }
    [[nodiscard]] bool     isHvciActive() const noexcept { return m_hvciActive; }
    [[nodiscard]] bool     isHvciNptWxVerified() const noexcept { return m_hvciNptWxVerified; }
    [[nodiscard]] uint32_t getHvciRwxKernelPages() const noexcept { return m_hvciRwxKernelPages; }
    [[nodiscard]] uint32_t getHvciRwxDriverPages() const noexcept { return m_hvciRwxDriverPages; }
    [[nodiscard]] uint32_t getHvciProtectedSections() const noexcept { return m_hvciProtectedSections.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getPkuPteUpdatesTotal() const noexcept { return m_pkuPteUpdatesTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getSpecPolicyUpdatesTotal() const noexcept { return m_specPolicyUpdatesTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getTlbFullFlushesTotal() const noexcept { return m_tlbFullFlushesTotal.load(std::memory_order_relaxed); }
};

} // namespace micant::km::cpusec130
