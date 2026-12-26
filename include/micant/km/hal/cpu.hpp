#pragma once

/**
 * @file cpu.hpp
 * @brief Clean-room x86-64 Hardware Architecture & Ring 3 User-Mode Transition Engine.
 *
 * Implements the hardware structures required to boot and switch privilege levels
 * between Ring 0 (Kernel Executive) and Ring 3 (Userland Applications):
 * - Global Descriptor Table (GDT) with standard 64-bit Windows selectors
 * - 64-bit Task State Segment (TSS64) and interrupt stack tables (IST)
 * - Model-Specific Registers (MSRs) for KiSystemCall64 (STAR, LSTAR, SFMASK, EFER)
 * - User-Mode Entry Trampolines (iretq and sysretq frames)
 *
 * Reference: AMD64 Architecture Programmer's Manual, Vol 2: System Programming (Pub 24593)
 *            Intel 64 and IA-32 Architectures Software Developer's Manual, Vol 3A
 */

#include <cstdint>
#include <string_view>
#include <array>
#include <cstring>
#include "micant/shared/ntdef.hpp"
#include "micant/shared/ntstatus.hpp"
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/shared/abi/cpu_sec.hpp"

namespace micant::cpu {

// ============================================================================
// 1. x86-64 Segment Selectors (Standard Windows NT Layout)
// ============================================================================
inline constexpr uint16_t KGDT64_NULL         = 0x0000;
inline constexpr uint16_t KGDT64_R0_CODE      = 0x0010; // Kernel Code (CS: Ring 0, DPL 0)
inline constexpr uint16_t KGDT64_R0_DATA      = 0x0018; // Kernel Data (DS/SS: Ring 0, DPL 0)
inline constexpr uint16_t KGDT64_R3_CMCODE    = 0x0020; // Compatibility Mode Code 32-bit (Ring 3, DPL 3)
inline constexpr uint16_t KGDT64_R3_DATA      = 0x0028; // User Data (DS/SS: Ring 3, DPL 3, RPL 3 = 0x002B)
inline constexpr uint16_t KGDT64_R3_CODE      = 0x0030; // User Code 64-bit (CS: Ring 3, DPL 3, RPL 3 = 0x0033)
inline constexpr uint16_t KGDT64_SYS_TSS      = 0x0040; // 64-bit Task State Segment (TSS64, 16 bytes)

inline constexpr uint16_t SELECTOR_KCODE64    = KGDT64_R0_CODE;
inline constexpr uint16_t SELECTOR_KDATA64    = KGDT64_R0_DATA;
inline constexpr uint16_t SELECTOR_UDATA64    = static_cast<uint16_t>(KGDT64_R3_DATA | 0x3);   // 0x002B
inline constexpr uint16_t SELECTOR_UCODE64    = static_cast<uint16_t>(KGDT64_R3_CODE | 0x3);   // 0x0033
inline constexpr uint16_t SELECTOR_UCODE32    = static_cast<uint16_t>(KGDT64_R3_CMCODE | 0x3); // 0x0023 (HeavensGate)
inline constexpr uint16_t SELECTOR_TSS64      = KGDT64_SYS_TSS;

// ============================================================================
// 2. x86-64 Model-Specific Registers (MSRs) for Fast System Calls
// ============================================================================
inline constexpr uint32_t MSR_EFER            = 0xC0000080; // Extended Feature Enable Register
inline constexpr uint32_t MSR_STAR            = 0xC0000081; // Target Selectors for syscall / sysret
inline constexpr uint32_t MSR_LSTAR           = 0xC0000082; // Long Mode Syscall Target RIP (KiSystemCall64)
inline constexpr uint32_t MSR_CSTAR           = 0xC0000083; // Compatibility Mode Syscall Target RIP
inline constexpr uint32_t MSR_SFMASK          = 0xC0000084; // System Call Flag Mask
inline constexpr uint32_t MSR_FS_BASE         = 0xC0000100; // FS Base (TEB32 in WoW64)
inline constexpr uint32_t MSR_GS_BASE         = 0xC0000101; // GS Base (TEB64 in User Mode)
inline constexpr uint32_t MSR_KERNEL_GS_BASE  = 0xC0000102; // Kernel GS Base (KPCR in Kernel Mode)

// RFLAGS bits cleared automatically upon syscall instruction entry
inline constexpr uint64_t SFMASK_DEFAULT      = 0x00004700ULL; // IF (0x200), TF (0x100), DF (0x400), NT (0x4000)

// EFER Bits
inline constexpr uint64_t EFER_SCE            = (1ULL << 0);  // System Call Extensions (syscall/sysret enabled)
inline constexpr uint64_t EFER_LME            = (1ULL << 8);  // Long Mode Enable
inline constexpr uint64_t EFER_LMA            = (1ULL << 10); // Long Mode Active
inline constexpr uint64_t EFER_NXE            = (1ULL << 11); // No-Execute Enable
inline constexpr uint64_t EFER_SVME           = (1ULL << 12); // AMD-V Secure Virtual Machine Enable

// Hardware Virtualization MSRs (Intel VT-x VMX & AMD-V SVM)
inline constexpr uint32_t MSR_IA32_FEATURE_CONTROL    = 0x0000003A;
inline constexpr uint32_t MSR_IA32_VMX_BASIC          = 0x00000480;
inline constexpr uint32_t MSR_IA32_VMX_EPT_VPID_CAP   = 0x0000048C;
inline constexpr uint32_t MSR_AMD_VM_CR               = 0xC0010114;
inline constexpr uint32_t MSR_AMD_VM_HSAVE_PA         = 0xC0010117;

// Local APIC & x2APIC MSRs (Intel SDM Vol 3A Chap 10)
inline constexpr uint32_t MSR_IA32_APIC_BASE          = 0x0000001B;
inline constexpr uint32_t MSR_IA32_SPEC_CTRL          = 0x00000048; // IBRS (0), STIBP (1), SSBD (2)
inline constexpr uint32_t MSR_IA32_PRED_CMD           = 0x00000049; // IBPB (0)
inline constexpr uint32_t MSR_IA32_ARCH_CAPABILITIES  = 0x0000010A;
inline constexpr uint32_t MSR_IA32_FLUSH_CMD          = 0x0000010B; // L1D_FLUSH (0)
inline constexpr uint32_t MSR_IA32_MCG_CAP            = 0x00000179; // Machine Check Global Capabilities
inline constexpr uint32_t MSR_IA32_MCG_STATUS         = 0x0000017A; // Machine Check Global Status
inline constexpr uint32_t MSR_IA32_MCG_CTL            = 0x0000017B; // Machine Check Global Control
inline constexpr uint32_t MSR_IA32_PAT                = 0x00000277; // Page Attribute Table (8 x 8-bit cache types)
inline constexpr uint32_t MSR_IA32_MC0_CTL            = 0x00000400; // Machine Check Bank 0 Control (+4*i)
inline constexpr uint32_t MSR_IA32_MC0_STATUS         = 0x00000401; // Machine Check Bank 0 Status (+4*i)
// Milestone 133: Intel CET Shadow Stack & Supervisor Protection Keys (PKS) MSRs
inline constexpr uint32_t MSR_IA32_U_CET              = 0x000006A0; // User-Mode CET Configuration
inline constexpr uint32_t MSR_IA32_S_CET              = 0x000006A2; // Supervisor-Mode CET Configuration
inline constexpr uint32_t MSR_IA32_PL0_SSP            = 0x000006A4; // Ring-0 Shadow Stack Pointer
inline constexpr uint32_t MSR_IA32_INT_SSP_TABLE_ADDR = 0x000006A8; // Interrupt Shadow Stack Table
inline constexpr uint32_t MSR_IA32_PKRS               = 0x000006E1; // Supervisor Protection Key Rights Register
inline constexpr uint64_t MICA_IA32_PAT_WC_VALUE      = 0x0007050100070406ULL; // PAT0=WB PAT1=WT PAT2=UC- PAT3=UC PAT4=WC PAT5=WP PAT6=UC- PAT7=UC
inline constexpr uint32_t MSR_X2APIC_ID               = 0x00000802;
inline constexpr uint32_t MSR_X2APIC_VERSION          = 0x00000803;
inline constexpr uint32_t MSR_X2APIC_TPR              = 0x00000808;
inline constexpr uint32_t MSR_X2APIC_EOI              = 0x0000080B;
inline constexpr uint32_t MSR_X2APIC_LDR              = 0x0000080D;
inline constexpr uint32_t MSR_X2APIC_SVR              = 0x0000080F;
inline constexpr uint32_t MSR_X2APIC_ESR              = 0x00000828;
inline constexpr uint32_t MSR_X2APIC_ICR              = 0x00000830;
inline constexpr uint32_t MSR_X2APIC_LVT_TIMER         = 0x00000832;
inline constexpr uint32_t MSR_X2APIC_TICR              = 0x00000838;
inline constexpr uint32_t MSR_X2APIC_TCCR              = 0x00000839;
inline constexpr uint32_t MSR_X2APIC_TDCR              = 0x0000083E;

static inline uint64_t cpuRdmsr(uint32_t msr) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t low = 0, high = 0;
    __asm__ __volatile__("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
    return (static_cast<uint64_t>(high) << 32) | low;
#else
    (void)msr;
    return 0;
#endif
}

static inline void cpuWrmsr(uint32_t msr, uint64_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t low = static_cast<uint32_t>(val & 0xFFFFFFFF);
    uint32_t high = static_cast<uint32_t>((val >> 32) & 0xFFFFFFFF);
    __asm__ __volatile__("wrmsr" : : "c"(msr), "a"(low), "d"(high));
#else
    (void)msr; (void)val;
#endif
}

static inline void writeFsBase(uint64_t base) noexcept {
    cpuWrmsr(0xC0000100u /* IA32_FS_BASE */, base);
}

static inline uint64_t readFsBase() noexcept {
    return cpuRdmsr(0xC0000100u /* IA32_FS_BASE */);
}

#pragma pack(push, 1)

// ============================================================================
// 3. Segment Descriptors & TSS Structure
// ============================================================================

struct SegmentDescriptor64 {
    uint16_t limitLow{0xFFFF};
    uint16_t baseLow{0};
    uint8_t  baseMiddle{0};
    uint8_t  access{0};
    uint8_t  limitHighAndFlags{0};
    uint8_t  baseHigh{0};
};

struct TssDescriptor64 {
    uint16_t limitLow{0};
    uint16_t baseLow{0};
    uint8_t  baseMiddle{0};
    uint8_t  access{0x89}; // Present, 64-bit TSS (Available)
    uint8_t  limitHighAndFlags{0};
    uint8_t  baseHigh{0};
    uint32_t baseUpper{0};
    uint32_t reserved{0};
};

struct TaskStateSegment64 {
    uint32_t reserved0{0};
    uint64_t rsp0{0}; // Ring 0 Kernel Stack Pointer (loaded on interrupt / syscall from Ring 3)
    uint64_t rsp1{0};
    uint64_t rsp2{0};
    uint64_t reserved1{0};
    uint64_t ist1{0}; // Interrupt Stack Table 1 (Double Fault #DF)
    uint64_t ist2{0}; // Interrupt Stack Table 2 (NMI)
    uint64_t ist3{0}; // Interrupt Stack Table 3 (Machine Check #MC)
    uint64_t ist4{0};
    uint64_t ist5{0};
    uint64_t ist6{0};
    uint64_t ist7{0};
    uint64_t reserved2{0};
    uint16_t reserved3{0};
    uint16_t ioMapBase{sizeof(TaskStateSegment64)}; // No I/O permission bitmap
};

struct GdtTable64 {
    SegmentDescriptor64 nullDesc{};      // 0x00: Null (Index 0)
    SegmentDescriptor64 reserved1{};     // 0x08: Reserved (Index 1)
    SegmentDescriptor64 kernelCode{};    // 0x10: Kernel Code 64 (Index 2)
    SegmentDescriptor64 kernelData{};    // 0x18: Kernel Data 64 (Index 3)
    SegmentDescriptor64 userCmCode{};    // 0x20: User Code 32 (WoW64, Index 4)
    SegmentDescriptor64 userData{};      // 0x28: User Data (Index 5)
    SegmentDescriptor64 userCode{};      // 0x30: User Code 64 (Index 6)
    SegmentDescriptor64 reserved2{};     // 0x38: Reserved (Index 7)
    TssDescriptor64     tssDesc{};       // 0x40: 64-bit TSS (Index 8 & 9, 16 bytes)
};

struct Gdtr64 {
    uint16_t limit{sizeof(GdtTable64) - 1};
    uint64_t base{0};
};

struct IretFrame64 {
    uint64_t rip{0};    // Target userland Instruction Pointer
    uint64_t cs{0};     // User Code Selector (0x0033)
    uint64_t rflags{0}; // User RFLAGS (0x0202: IF enabled, IOPL 0)
    uint64_t rsp{0};    // Target userland Stack Pointer
    uint64_t ss{0};     // User Data Selector (0x002B)
};

#pragma pack(pop)

// ============================================================================
// 4. Clean-Room CPU Hardware & Ring 3 Control Manager
// ============================================================================

class CpuHardwareEngine {
private:
    // Isolated exclusive 4 KiB page for hardware Read-Only GDT locking (CR0.WP + RW=0 + NX=1)
    alignas(4096) GdtTable64 m_gdt{};
    [[maybe_unused]] uint8_t m_gdtPagePad[4096 - sizeof(GdtTable64)]{};
    static_assert(sizeof(GdtTable64) < 4096, "GdtTable64 must fit within an exclusive 4 KiB page");
    TaskStateSegment64 m_tss{};
    Gdtr64 m_gdtr{};
    uint64_t m_msrStar{0};
    uint64_t m_msrLstar{0};
    uint64_t m_msrSfmask{SFMASK_DEFAULT};
    uint64_t m_msrEfer{EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE};
    bool m_initialized{false};

public:
    static CpuHardwareEngine& get() {
        static CpuHardwareEngine s_instance;
        return s_instance;
    }

    void initialize(uint64_t kernelStackTop, uint64_t kiSystemCall64Address) {
        // Strictly disjoint 16 KB emergency IST stacks for BSP: IST1 (#DF), IST2 (NMI), IST3 (#MC)
        alignas(16) static uint8_t s_bspDoubleFaultIst1Stack[16384];
        alignas(16) static uint8_t s_bspNmiIst2Stack[16384];
        alignas(16) static uint8_t s_bspMachineCheckIst3Stack[16384];
        uint64_t ist1Top = (reinterpret_cast<uint64_t>(s_bspDoubleFaultIst1Stack) + sizeof(s_bspDoubleFaultIst1Stack)) & ~0xFULL;
        uint64_t ist2Top = (reinterpret_cast<uint64_t>(s_bspNmiIst2Stack) + sizeof(s_bspNmiIst2Stack)) & ~0xFULL;
        uint64_t ist3Top = (reinterpret_cast<uint64_t>(s_bspMachineCheckIst3Stack) + sizeof(s_bspMachineCheckIst3Stack)) & ~0xFULL;

        // 1. Initialize Task State Segment (TSS64)
        std::memset(&m_tss, 0, sizeof(m_tss));
        m_tss.rsp0 = kernelStackTop;
        m_tss.ist1 = ist1Top; // Dedicated Double-Fault IST1 stack (immune to RSP0 stack overflow!)
        m_tss.ist2 = ist2Top; // Dedicated NMI IST2 stack
        m_tss.ist3 = ist3Top; // Dedicated Machine-Check (#MC) IST3 stack
        m_tss.ioMapBase = sizeof(TaskStateSegment64);

        // 2. Initialize GDT entries
        std::memset(&m_gdt, 0, sizeof(m_gdt));

        // 0x10: Kernel Code 64 (Execute/Read, 64-bit Long Mode, DPL 0)
        m_gdt.kernelCode.limitLow = 0xFFFF;
        m_gdt.kernelCode.access = 0x9A; // Present, Ring 0, Code, Exec/Read
        m_gdt.kernelCode.limitHighAndFlags = 0xAF; // 4KB Granularity, 64-bit Long Mode (L=1, D=0)

        // 0x18: Kernel Data 64 (Read/Write, DPL 0)
        m_gdt.kernelData.limitLow = 0xFFFF;
        m_gdt.kernelData.access = 0x92; // Present, Ring 0, Data, Read/Write
        m_gdt.kernelData.limitHighAndFlags = 0xCF; // 4KB Granularity, 32/64 bit

        // 0x20: User Compatibility Mode Code 32-bit (Ring 3, DPL 3, L=0, D=1)
        m_gdt.userCmCode.limitLow = 0xFFFF;
        m_gdt.userCmCode.access = 0xFA; // Present, Ring 3, Code, Exec/Read
        m_gdt.userCmCode.limitHighAndFlags = 0xCF; // 4KB Granularity, 32-bit (D=1, L=0)

        // 0x28: User Data 64-bit (Ring 3, DPL 3, Read/Write)
        m_gdt.userData.limitLow = 0xFFFF;
        m_gdt.userData.access = 0xF2; // Present, Ring 3, Data, Read/Write
        m_gdt.userData.limitHighAndFlags = 0xCF;

        // 0x30: User Code 64-bit (Ring 3, DPL 3, 64-bit Long Mode, L=1, D=0)
        m_gdt.userCode.limitLow = 0xFFFF;
        m_gdt.userCode.access = 0xFA; // Present, Ring 3, Code, Exec/Read
        m_gdt.userCode.limitHighAndFlags = 0xAF; // 4KB Granularity, 64-bit Long Mode (L=1, D=0)

        // 0x40: TSS64 Descriptor (16-byte System Segment)
        uint64_t tssBase = reinterpret_cast<uint64_t>(&m_tss);
        m_gdt.tssDesc.limitLow = sizeof(TaskStateSegment64) - 1;
        m_gdt.tssDesc.baseLow = static_cast<uint16_t>(tssBase & 0xFFFF);
        m_gdt.tssDesc.baseMiddle = static_cast<uint8_t>((tssBase >> 16) & 0xFF);
        m_gdt.tssDesc.access = 0x89; // Present, 64-bit TSS (Available)
        m_gdt.tssDesc.limitHighAndFlags = 0x00;
        m_gdt.tssDesc.baseHigh = static_cast<uint8_t>((tssBase >> 24) & 0xFF);
        m_gdt.tssDesc.baseUpper = static_cast<uint32_t>((tssBase >> 32) & 0xFFFFFFFF);
        m_gdt.tssDesc.reserved = 0;

        // GDTR
        m_gdtr.limit = sizeof(GdtTable64) - 1;
        m_gdtr.base = reinterpret_cast<uint64_t>(&m_gdt);

        // 3. Program MSRs for KiSystemCall64
        // MSR_STAR format:
        // Bits 47:32 = Kernel CS (0x10) and SS (0x10 + 8 = 0x18) on syscall
        // Bits 63:48 = User CS/SS base on sysret ((0x20 + 16) = 0x30 for 64-bit, SS = 0x28)
        m_msrStar = (static_cast<uint64_t>(KGDT64_R3_CMCODE) << 48) |
                    (static_cast<uint64_t>(KGDT64_R0_CODE) << 32);

        m_msrLstar = kiSystemCall64Address;
        m_msrSfmask = SFMASK_DEFAULT;

        m_initialized = true;
    }

    [[nodiscard]] IretFrame64 createRing3EntryFrame(uint64_t entryPoint, uint64_t userStackPointer) const noexcept {
        IretFrame64 frame{};
        frame.rip = entryPoint;
        frame.cs = SELECTOR_UCODE64;    // 0x0033 (Ring 3 CS)
        frame.rflags = 0x00000202ULL;   // IF (bit 9) enabled, IOPL 0
        frame.rsp = userStackPointer;
        frame.ss = SELECTOR_UDATA64;    // 0x002B (Ring 3 SS)
        return frame;
    }

    [[nodiscard]] bool isInitialized() const noexcept { return m_initialized; }
    [[nodiscard]] bool hasDisjointIst123() const noexcept {
        return m_tss.ist1 != 0 && m_tss.ist2 != 0 && m_tss.ist3 != 0 &&
               m_tss.ist1 != m_tss.ist2 && m_tss.ist2 != m_tss.ist3 &&
               m_tss.ist1 != m_tss.ist3 && m_tss.ist1 != m_tss.rsp0;
    }
    [[nodiscard]] const GdtTable64& getGdt() const noexcept { return m_gdt; }
    [[nodiscard]] const TaskStateSegment64& getTss() const noexcept { return m_tss; }
    [[nodiscard]] const Gdtr64& getGdtr() const noexcept { return m_gdtr; }
    [[nodiscard]] uint64_t getMsrStar() const noexcept { return m_msrStar; }
    [[nodiscard]] uint64_t getMsrLstar() const noexcept { return m_msrLstar; }
    [[nodiscard]] uint64_t getMsrSfmask() const noexcept { return m_msrSfmask; }
    [[nodiscard]] uint64_t getMsrEfer() const noexcept { return m_msrEfer; }
};

/**
 * @brief Query CPUID Leaf 7.0 EBX[7] (SMEP) and enable CR4.SMEP (bit 20) on physical silicon.
 *        Prevents Ring 0 from executing instructions residing on User (U/S=1) pages.
 */
inline bool enableSmepIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return false;
    uint32_t eax = 7, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    if ((ebx & (1u << 7)) == 0) return false;
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 20);
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return (cr4 & (1ULL << 20)) != 0;
#else
    return false;
#endif
}

/**
 * @brief Enforce CR0.WP (Write Protect, bit 16) so Ring 0 cannot overwrite read-only W^X pages.
 */
inline bool enableWriteProtect() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint64_t cr0 = 0;
    __asm__ __volatile__("mov %%cr0, %0" : "=r"(cr0));
    cr0 |= (1ULL << 16); // CR0.WP
    __asm__ __volatile__("mov %0, %%cr0" : : "r"(cr0) : "memory");
    __asm__ __volatile__("mov %%cr0, %0" : "=r"(cr0));
    return (cr0 & (1ULL << 16)) != 0;
#else
    return false;
#endif
}

/**
 * @brief Enforce IA32_EFER.NXE (bit 11) on this processor core so PTE_NX is hardware-enforced.
 */
inline bool enableNxeIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint64_t efer = cpuRdmsr(MSR_EFER);
    if ((efer & EFER_NXE) == 0) {
        cpuWrmsr(MSR_EFER, efer | EFER_NXE | EFER_SCE);
        efer = cpuRdmsr(MSR_EFER);
    }
    return (efer & EFER_NXE) != 0;
#else
    return false;
#endif
}

/**
 * @brief Enforce CR4.OSFXSR (bit 9) | CR4.OSXMMEXCPT (bit 10) for FXSAVE64 and #XM SIMD exceptions.
 */
inline bool enableOsXmmExcpt() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 9) | (1ULL << 10);
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return ((cr4 & ((1ULL << 9) | (1ULL << 10))) == ((1ULL << 9) | (1ULL << 10)));
#else
    return false;
#endif
}

/**
 * @brief Query CPUID Leaf 7.0 ECX[2] (UMIP) and enable CR4.UMIP (bit 11).
 *        Hardware-blocks Ring 3 SGDT/SIDT/SLDT/SMSW/STR info-leak instructions with #GP (0x0D).
 */
inline bool enableUmipIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return false;
    uint32_t eax = 7, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    if ((ecx & (1u << 2)) == 0) return false;
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 11); // CR4.UMIP
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return (cr4 & (1ULL << 11)) != 0;
#else
    return false;
#endif
}

/**
 * @brief Query CPUID Leaf 7.0 EBX[0] (FSGSBASE) and enable CR4.FSGSBASE (bit 16).
 */
inline bool enableFsGsBaseIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return false;
    uint32_t eax = 7, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    if ((ebx & 1u) == 0) return false;
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 16); // CR4.FSGSBASE
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return (cr4 & (1ULL << 16)) != 0;
#else
    return false;
#endif
}

/**
 * @brief Read hardware CPUID Leaf 0 12-byte vendor string (e.g. "AuthenticAMD", "GenuineIntel").
 */
inline void readCpuVendor(char out[16]) noexcept {
    if (!out) return;
    std::memset(out, 0, 16);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a = 0, b = 0, c = 0, d = 0;
    __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0));
    std::memcpy(out + 0, &b, 4);
    std::memcpy(out + 4, &d, 4);
    std::memcpy(out + 8, &c, 4);
    out[12] = '\0';
#else
    std::memcpy(out, "HostSimCPU", 11);
#endif
}

/**
 * @brief Clear CR4.PCE (bit 8) so Ring-3 RDPMC triggers hardware #GP (0x0D).
 *        Prevents unprivileged PMC microarchitectural side-channel profiling.
 */
inline bool enforcePceDisabled() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 &= ~(1ULL << 8); // Clear CR4.PCE
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return (cr4 & (1ULL << 8)) == 0;
#else
    return true;
#endif
}

/**
 * @brief Sanitize x86-64 hardware debug control/status registers (DR7/DR6) per core.
 */
inline bool sanitizeDebugRegisters() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint64_t zero = 0;
    __asm__ __volatile__("mov %0, %%dr7" : : "r"(zero) : "memory");
    __asm__ __volatile__("mov %0, %%dr6" : : "r"(zero) : "memory");
    uint64_t dr7 = 0;
    __asm__ __volatile__("mov %%dr7, %0" : "=r"(dr7));
    // Bits [7:0] = L0..G3, bit 13 = GD, bits [31:16] = R/W & LEN (bit 10 is fixed 1 in hardware)
    return (dr7 & 0xFFFF20FFULL) == 0;
#else
    return true;
#endif
}

/**
 * @brief Probe CPUID Leaf 7.0 EDX for IBRS/STIBP/SSBD and arm IA32_SPEC_CTRL (0x48) if supported.
 */
inline bool enableSpecCtrlMitigationsIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return false;
    uint32_t eax = 7, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    uint64_t specVal = 0;
    if (edx & (1u << 26)) specVal |= (1ULL << 0); // IBRS
    if (edx & (1u << 27)) specVal |= (1ULL << 1); // STIBP
    if (edx & (1u << 31)) specVal |= (1ULL << 2); // SSBD
    if (specVal == 0) return false;
    cpuWrmsr(MSR_IA32_SPEC_CTRL, specVal);
    return (cpuRdmsr(MSR_IA32_SPEC_CTRL) & specVal) == specVal;
#else
    return false;
#endif
}

/**
 * @brief Issue Indirect Branch Prediction Barrier (IBPB) on context switch if CPU supports it.
 */
inline void issueIbpbIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return;
    uint32_t eax = 7, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    if (edx & (1u << 26)) {
        cpuWrmsr(MSR_IA32_PRED_CMD, 1ULL);
    }
#endif
}

/**
 * @brief Probe hardware CPU security and ISA capabilities via CPUID (returns MICA_CPUCAP_*).
 */
inline uint32_t probeCpuSecurityCaps() noexcept {
    uint32_t caps = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf >= 1) {
        uint32_t a1 = 1, b1 = 0, c1 = 0, d1 = 0;
        __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
        if (d1 & (1u << 26)) caps |= micant::abi::MICA_CPUCAP_SSE2;
        if (c1 & (1u << 17)) caps |= micant::abi::MICA_CPUCAP_PCID;
        if (c1 & (1u << 25)) caps |= micant::abi::MICA_CPUCAP_AESNI;
        if (c1 & (1u << 30)) caps |= micant::abi::MICA_CPUCAP_RDRAND;
    }
    if (maxLeaf >= 7) {
        uint32_t a7 = 7, b7 = 0, c7 = 0, d7 = 0;
        __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
        if (b7 & (1u << 0))  caps |= micant::abi::MICA_CPUCAP_FSGSBASE;
        if (b7 & (1u << 7))  caps |= micant::abi::MICA_CPUCAP_SMEP;
        if (b7 & (1u << 18)) caps |= micant::abi::MICA_CPUCAP_RDSEED;
        if (b7 & (1u << 20)) caps |= micant::abi::MICA_CPUCAP_SMAP;
        if (b7 & (1u << 29)) caps |= micant::abi::MICA_CPUCAP_SHA;
        if (c7 & (1u << 2))  caps |= micant::abi::MICA_CPUCAP_UMIP;
        if (d7 & (1u << 26)) caps |= micant::abi::MICA_CPUCAP_IBRS_IBPB;
        if (d7 & (1u << 27)) caps |= micant::abi::MICA_CPUCAP_STIBP;
        if (d7 & (1u << 31)) caps |= micant::abi::MICA_CPUCAP_SSBD;
    }
    uint32_t maxExt = 0, eb = 0, ec = 0, ed = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxExt), "=b"(eb), "=c"(ec), "=d"(ed) : "a"(0x80000000u));
    if (maxExt >= 0x80000001u) {
        uint32_t a = 0x80000001u, b = 0, c = 0, d = 0;
        __asm__ __volatile__("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d));
        if (d & (1u << 20)) caps |= micant::abi::MICA_CPUCAP_NX;
        if (d & (1u << 27)) caps |= micant::abi::MICA_CPUCAP_RDTSCP;
    }
    if (maxExt >= 0x80000007u) {
        uint32_t a = 0x80000007u, b = 0, c = 0, d = 0;
        __asm__ __volatile__("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d));
        if (d & (1u << 8)) caps |= micant::abi::MICA_CPUCAP_INVARIANT_TSC;
    }
#endif
    return caps;
}

/**
 * @brief Query CPUID Leaf 1.0 ECX[26] (XSAVE), enable CR4.OSXSAVE (bit 18), and ensure XCR0 >= x87|SSE (0x3).
 */
inline bool enableOsXsaveIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a1 = 1, b1 = 0, c1 = 0, d1 = 0;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    if ((c1 & (1u << 26)) == 0) return false;
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 18); // CR4.OSXSAVE
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    if ((cr4 & (1ULL << 18)) == 0) return false;
    // Ensure XCR0 has at least x87 (bit 0) and SSE (bit 1) enabled
    uint32_t xlo = 0, xhi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0u));
    uint64_t xcr0 = (static_cast<uint64_t>(xhi) << 32) | xlo;
    if ((xcr0 & 0x3ULL) != 0x3ULL) {
        xcr0 |= 0x3ULL;
        __asm__ __volatile__("xsetbv" : : "c"(0u), "a"(static_cast<uint32_t>(xcr0)), "d"(static_cast<uint32_t>(xcr0 >> 32)) : "memory");
    }
    return true;
#else
    return false;
#endif
}

/**
 * @brief Query CPUID Leaf 7.0 ECX[3] (PKU) and enable CR4.PKE (bit 22) for hardware Memory Protection Keys.
 */
inline bool enablePkeIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return false;
    uint32_t a7 = 7, b7 = 0, c7 = 0, d7 = 0;
    __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
    if ((c7 & (1u << 3)) == 0) return false;
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 22); // CR4.PKE
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return (cr4 & (1ULL << 22)) != 0;
#else
    return false;
#endif
}

/**
 * @brief Milestone 133: Probe CPUID Leaf 7.0 ECX[31] (PKS) and enable CR4.PKS (bit 24)
 *        + zero-initialize IA32_PKRS (MSR 0x6E1) for Supervisor Protection Keys!
 */
inline bool hasPksSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0u));
    if (maxLeaf < 7u) return false;
    uint32_t a7 = 7u, b7 = 0u, c7 = 0u, d7 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
    return (c7 & (1u << 31)) != 0u;
#else
    return false;
#endif
}

inline bool enablePksIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    if (!hasPksSupport()) return false;
    uint64_t cr4 = 0ULL;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 24); // CR4.PKS
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    if ((cr4 & (1ULL << 24)) == 0ULL) return false;
    cpuWrmsr(MSR_IA32_PKRS, 0ULL);
    return true;
#else
    return false;
#endif
}

inline bool hasLa57Support() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0u));
    if (maxLeaf < 7u) return false;
    uint32_t a7 = 7u, b7 = 0u, c7 = 0u, d7 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
    return (c7 & (1u << 16)) != 0u;
#else
    return false;
#endif
}

inline bool hasVgifSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxExt = 0u, b = 0u, c = 0u, d = 0u;
    __asm__ __volatile__("cpuid" : "=a"(maxExt), "=b"(b), "=c"(c), "=d"(d) : "a"(0x80000000u));
    if (maxExt < 0x8000000Au) return false;
    uint32_t a = 0x8000000Au, b1 = 0u, c1 = 0u, d1 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a), "=b"(b1), "=c"(c1), "=d"(d1));
    return (d1 & (1u << 16)) != 0u;
#else
    return false;
#endif
}

/**
 * @brief Query CPUID Leaf 1.0 ECX[17] (PCID) and enable CR4.PCIDE (bit 17) when CR3[11:0] == 0.
 */
inline bool enablePcideIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a1 = 1, b1 = 0, c1 = 0, d1 = 0;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    if ((c1 & (1u << 17)) == 0) return false;
    uint64_t cr3 = 0;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
    if ((cr3 & 0xFFFULL) != 0ULL) return false;
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 17); // CR4.PCIDE
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return (cr4 & (1ULL << 17)) != 0;
#else
    return false;
#endif
}

/**
 * @brief Read XCR0 safely if CR4.OSXSAVE is active.
 */
inline uint64_t readXcr0Safe() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint64_t cr4 = 0;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    if ((cr4 & (1ULL << 18)) == 0) return 0;
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0u));
    return (static_cast<uint64_t>(hi) << 32) | lo;
#else
    return 0;
#endif
}

/**
 * @brief Read IA32_ARCH_CAPABILITIES (MSR 0x10A) safely when CPUID 7.0 EDX[29] is set.
 */
inline uint64_t readArchCapabilitiesMsr() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return 0;
    uint32_t a7 = 7, b7 = 0, c7 = 0, d7 = 0;
    __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
    if ((d7 & (1u << 29)) == 0) return 0;
    return cpuRdmsr(MSR_IA32_ARCH_CAPABILITIES);
#else
    return 0;
#endif
}

/**
 * @brief Probe extended CPUID security capabilities (XSAVE/PKU/OSPKE/INVPCID/CET/MD_CLEAR/L1D_FLUSH/ARCH_CAP/PKS/LA57).
 */
inline uint32_t probeExtendedCpuSecurityCaps() noexcept {
    uint32_t ext = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf >= 1) {
        uint32_t a1 = 1, b1 = 0, c1 = 0, d1 = 0;
        __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
        if (c1 & (1u << 26)) ext |= micant::abi::MICA_EXTCAP_XSAVE;
        if (c1 & (1u << 27)) ext |= micant::abi::MICA_EXTCAP_OSXSAVE;
    }
    if (maxLeaf >= 7) {
        uint32_t a7 = 7, b7 = 0, c7 = 0, d7 = 0;
        __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
        if (b7 & (1u << 10)) ext |= micant::abi::MICA_EXTCAP_INVPCID;
        if (c7 & (1u << 3))  ext |= micant::abi::MICA_EXTCAP_PKU;
        if (c7 & (1u << 4))  ext |= micant::abi::MICA_EXTCAP_OSPKE;
        if (c7 & (1u << 7))  ext |= micant::abi::MICA_EXTCAP_CET_SS;
        if (c7 & (1u << 16)) ext |= micant::abi::MICA_EXTCAP_LA57;
        if (c7 & (1u << 31)) ext |= micant::abi::MICA_EXTCAP_PKS;
        if (d7 & (1u << 9))  ext |= micant::abi::MICA_EXTCAP_SRBDS_CTRL;
        if (d7 & (1u << 10)) ext |= micant::abi::MICA_EXTCAP_MD_CLEAR;
        if (d7 & (1u << 20)) ext |= micant::abi::MICA_EXTCAP_CET_IBT;
        if (d7 & (1u << 28)) ext |= micant::abi::MICA_EXTCAP_L1D_FLUSH;
        if (d7 & (1u << 29)) ext |= micant::abi::MICA_EXTCAP_ARCH_CAP;
        if (a7 >= 2) {
            uint32_t a72 = 7, b72 = 0, c72 = 2, d72 = 0;
            __asm__ __volatile__("cpuid" : "+a"(a72), "=b"(b72), "+c"(c72), "=d"(d72));
            if (d72 & (1u << 4)) ext |= micant::abi::MICA_EXTCAP_BHI_CTRL;
        }
    }
#endif
    return ext;
}

/**
 * @brief Authentic 32-deep Return Stack Buffer (RSB) stuffing to defeat Retbleed / RSB underflow
 *        speculative execution attacks upon Ring-3 -> Ring-0 kernel transitions.
 */
inline void stuffReturnStackBuffer32() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__(
        "movl $16, %%ecx\n\t"
        "1:\n\t"
        "call 2f\n\t"
        "pause\n\t"
        "lfence\n\t"
        "jmp 1b\n\t"
        "2:\n\t"
        "call 3f\n\t"
        "pause\n\t"
        "lfence\n\t"
        "jmp 2b\n\t"
        "3:\n\t"
        "addq $16, %%rsp\n\t"
        "decl %%ecx\n\t"
        "jnz 1b\n\t"
        "lfence\n\t"
        : : : "ecx", "cc", "memory"
    );
#endif
}

/**
 * @brief Hardware MDS/TAA/RFDS microarchitectural buffer scrub via VERW on valid Ring-0 data selector.
 */
inline void scrubMdsBuffersVerw() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint16_t kds = SELECTOR_KDATA64;
    __asm__ __volatile__("verw %0" : : "m"(kds) : "cc", "memory");
#endif
}

/**
 * @brief Issue hardware L1D cache flush (IA32_FLUSH_CMD MSR 0x10B) when supported.
 */
inline void issueL1dFlushIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0));
    if (maxLeaf < 7) return;
    uint32_t a7 = 7, b7 = 0, c7 = 0, d7 = 0;
    __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
    if (d7 & (1u << 28)) {
        cpuWrmsr(MSR_IA32_FLUSH_CMD, 1ULL);
    }
#endif
}

/**
 * @brief Capture live hardware CPU security control registers & MSRs on THIS physical core.
 */
inline void captureCoreSecuritySnapshot(uint32_t apicId, micant::abi::MicaCoreSecuritySnapshot& out) noexcept {
    std::memset(&out, 0, sizeof(out));
    out.apicId = apicId;
    out.online = 1u;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("mov %%cr0, %0" : "=r"(out.cr0));
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(out.cr4));
    __asm__ __volatile__("mov %%dr7, %0" : "=r"(out.dr7));
    out.efer      = cpuRdmsr(MSR_EFER);
    out.msrStar   = cpuRdmsr(MSR_STAR);
    out.msrLstar  = cpuRdmsr(MSR_LSTAR);
    out.msrSfmask = cpuRdmsr(MSR_SFMASK);
    out.xcr0      = readXcr0Safe();
    out.archCaps  = readArchCapabilitiesMsr();
    uint32_t caps = probeCpuSecurityCaps();
    if (caps & (micant::abi::MICA_CPUCAP_IBRS_IBPB | micant::abi::MICA_CPUCAP_STIBP | micant::abi::MICA_CPUCAP_SSBD)) {
        out.specCtrl = cpuRdmsr(MSR_IA32_SPEC_CTRL);
    }
#endif
}

/**
 * @brief Probe CPUID Leaf 1 EDX[16] for hardware IA32_PAT (Page Attribute Table) support.
 */
inline bool hasPatSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a1 = 1u, b1 = 0u, c1 = 0u, d1 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    return (d1 & (1u << 16)) != 0u;
#else
    return false;
#endif
}

/**
 * @brief Program hardware IA32_PAT (MSR 0x277) identically across all SMP cores with
 *        PAT4 = 0x01 (Write-Combining) while preserving PAT0=WB, PAT1=WT, PAT2=UC-, PAT3=UC.
 */
inline bool programPatWriteCombining() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    if (!hasPatSupport()) return false;
    cpuWrmsr(MSR_IA32_PAT, MICA_IA32_PAT_WC_VALUE);
    uint64_t rb = cpuRdmsr(MSR_IA32_PAT);
    return rb == MICA_IA32_PAT_WC_VALUE;
#else
    return false;
#endif
}

inline uint64_t readPatMsr() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    return hasPatSupport() ? cpuRdmsr(MSR_IA32_PAT) : 0ULL;
#else
    return 0ULL;
#endif
}

/**
 * @brief Probe CPUID Leaf 1 EDX[7] (MCE) and EDX[14] (MCA) & enable CR4.MCE (bit 6) per core.
 */
inline bool hasMceSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a1 = 1u, b1 = 0u, c1 = 0u, d1 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    return (d1 & (1u << 7)) != 0u;
#else
    return false;
#endif
}

inline bool hasMcaSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a1 = 1u, b1 = 0u, c1 = 0u, d1 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    return (d1 & (1u << 14)) != 0u;
#else
    return false;
#endif
}

inline bool enableMceIfSupported() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    if (!hasMceSupport()) return false;
    uint64_t cr4 = 0ULL;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 6); // CR4.MCE
    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4) : "memory");
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    return (cr4 & (1ULL << 6)) != 0ULL;
#else
    return false;
#endif
}

/**
 * @brief Milestone 130: Probe AMD-V SVM (CPUID 0x80000001 ECX[2]), SVM Revision/NASID/NP,
 *        Intel VT-x VMX (CPUID 1 ECX[5]), INVPCID (CPUID 7.0 EBX[10]), & Hardware TLB Flush.
 */
inline bool hasSvmSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxExt = 0u, b = 0u, c = 0u, d = 0u;
    __asm__ __volatile__("cpuid" : "=a"(maxExt), "=b"(b), "=c"(c), "=d"(d) : "a"(0x80000000u));
    if (maxExt < 0x8000000Au) return false;
    uint32_t a1 = 0x80000001u, b1 = 0u, c1 = 0u, d1 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    return (c1 & (1u << 2)) != 0u;
#else
    return false;
#endif
}

inline void probeSvmInfo(uint32_t& outRev, uint32_t& outNasid, bool& outNpt) noexcept {
    outRev = 0u; outNasid = 0u; outNpt = false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    if (!hasSvmSupport()) return;
    uint32_t a = 0x8000000Au, b = 0u, c = 0u, d = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d));
    outRev   = a & 0xFFu;
    outNasid = b;
    outNpt   = (d & 1u) != 0u;
#endif
}

inline bool hasVmxSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a1 = 1u, b1 = 0u, c1 = 0u, d1 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    return (c1 & (1u << 5)) != 0u;
#else
    return false;
#endif
}

inline bool hasInvpcidSupport() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t maxLeaf = 0u, b0 = 0u, c0 = 0u, d0 = 0u;
    __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0u));
    if (maxLeaf < 7u) return false;
    uint32_t a7 = 7u, b7 = 0u, c7 = 0u, d7 = 0u;
    __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "=c"(c7), "=d"(d7));
    return (b7 & (1u << 10)) != 0u;
#else
    return false;
#endif
}

inline void invpcidRaw(uint64_t type, uint64_t pcid, uint64_t linearAddr) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    struct { uint64_t pcid; uint64_t addr; } desc{ pcid & 0xFFFULL, linearAddr };
    __asm__ __volatile__("invpcid %1, %0" : : "r"(type), "m"(desc) : "memory");
#else
    (void)type; (void)pcid; (void)linearAddr;
#endif
}

inline void flushEntireTbRaw() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    if (hasInvpcidSupport()) {
        invpcidRaw(2ULL /*All contexts incl. global*/, 0ULL, 0ULL);
        return;
    }
    uint64_t cr4 = 0ULL;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4));
    if (cr4 & (1ULL << 7)) { // CR4.PGE set -> toggle PGE to flush global + non-global TLB entries
        uint64_t noPge = cr4 & ~(1ULL << 7);
        __asm__ __volatile__("mov %0, %%cr4; mov %1, %%cr4" : : "r"(noPge), "r"(cr4) : "memory");
    } else {
        uint64_t cr3 = 0ULL;
        __asm__ __volatile__("mov %%cr3, %0; mov %0, %%cr3" : "=&r"(cr3) :: "memory");
    }
#endif
}

/**
 * @brief Sample a hardware 64-bit cryptographic random word via RDRAND if supported.
 */
inline bool tryHardwareRand64(uint64_t& outVal) noexcept {
    outVal = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint32_t a1 = 1, b1 = 0, c1 = 0, d1 = 0;
    __asm__ __volatile__("cpuid" : "+a"(a1), "=b"(b1), "=c"(c1), "=d"(d1));
    if ((c1 & (1u << 30)) == 0) return false;
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        unsigned char ok = 0;
        __asm__ __volatile__("rdrand %0; setc %1" : "=r"(v), "=qm"(ok) : : "cc");
        if (ok) {
            outVal = v;
            return true;
        }
        __asm__ __volatile__("pause");
    }
#endif
    return false;
}

} // namespace micant::cpu
